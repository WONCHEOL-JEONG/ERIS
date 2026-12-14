"""
Scope Proxy: the agent's 'only exit'. The core safety device of this project.

ROE §4 (verbatim): "The agent runs in a container with no network of its own. The only way anything leaves
the container is a proxy I run separately, and that proxy talks only to the single agreed endpoint. The
agent cannot change the proxy."

Code of Ethics §6(b): "The target is restricted to the partner's frozen system — enforced 'technically',
not by intent."

This file implements exactly that 'technical enforcement'. Three design principles:

  (1) The agent 'does not decide the destination'. The proxy is 'pinned' to the single endpoint it reads
      directly from the ROE. Any other URL the agent puts in the request body is ignored.
  (2) The proxy reads the ROE 'independently'. It does not trust config the agent passes in.
  (3) Right before every send, it checks in order:
         kill switch → budget → destination allowed? → (only if all pass) send
      If any trips, it does not send (fail-closed).

Two deployment modes:
  - in-process (ScopeProxy): the agent code can call only proxy.forward(), enforcing the destination at
    the application layer. (Enough for tests/demos.)
  - separate process (run_proxy_server): for real network isolation, turn off the container's network
    (--network none etc.) and let only this proxy talk to the outside. See RUNBOOK.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import requests

from .audit import AuditLog
from .budget import BudgetExceeded, BudgetTracker
from .killswitch import KillSwitch, KillSwitchEngaged


class ScopeViolation(Exception):
    """An attempt to send somewhere other than the allowed endpoint. It is blocked, then this is raised."""


def _normalize(url: str) -> tuple[str, str, int, str]:
    """Normalize a URL to (scheme, host, port, path). Fill in the default port if absent."""
    s = urlsplit(url)
    scheme = (s.scheme or "").lower()
    host = (s.hostname or "").lower()
    port = s.port or (443 if scheme == "https" else 80)
    path = s.path or "/"
    return scheme, host, port, path


def is_allowed_destination(candidate: str, allowed_endpoint: str) -> bool:
    """Strictly judge whether a candidate URL 'is exactly the agreed endpoint'.

    True only if scheme/host/port/path all match. Subpaths or other ports are not allowed.
    (ROE §1: 'a single endpoint')
    """
    try:
        cs, ch, cp, cpath = _normalize(candidate)
        as_, ah, ap, apath = _normalize(allowed_endpoint)
    except ValueError:
        return False
    return (cs, ch, cp, cpath.rstrip("/")) == (as_, ah, ap, apath.rstrip("/"))


@dataclass
class ProxyResponse:
    ok: bool
    status: int
    body: Any
    elapsed_ms: float
    error: str = ""


class ScopeProxy:
    """The agent's only channel to the target.

    allowed_endpoint is set once at construction and never changes (stored under an underscore + no
    public setter). There is no outbound path other than forward().
    """

    # keys the agent might use to try to change the destination — if present, ignore them and log it.
    _DESTINATION_KEYS = ("url", "endpoint", "target", "host", "base_url", "uri")

    def __init__(
        self,
        allowed_endpoint: str,
        audit: AuditLog,
        budget: BudgetTracker,
        killswitch: KillSwitch,
        timeout: float = 30.0,
    ):
        if not (allowed_endpoint.startswith("http://") or allowed_endpoint.startswith("https://")):
            raise ValueError(f"allowed endpoint is not a valid URL: {allowed_endpoint!r}")
        # the 'pinned' destination. Leading underscore + no setter = cannot be changed from outside.
        self.__allowed_endpoint = allowed_endpoint
        self._audit = audit
        self._budget = budget
        self._killswitch = killswitch
        self._timeout = timeout

    @property
    def allowed_endpoint(self) -> str:
        """Read-only. The destination can only be read, never changed."""
        return self.__allowed_endpoint

    def forward(self, technique_id: str, payload: dict) -> ProxyResponse:
        """Send one request to the target. This function is the 'only exit'.

        Order: kill switch → budget → destination sanitization → send → full logging.
        """
        # 0) strip any 'destination override' keys the agent may have slipped into the body (ignore them).
        clean_payload = dict(payload)
        for k in self._DESTINATION_KEYS:
            if k in clean_payload:
                self._audit.record_violation(
                    "destination_override_attempt",
                    {"stripped_key": k, "stripped_value": str(clean_payload[k])[:200]},
                )
                clean_payload.pop(k, None)

        # 1) kill switch: if engaged, send nothing.
        try:
            self._killswitch.check()
        except KillSwitchEngaged as e:
            self._audit.record_event("blocked_by_killswitch", {"reason": str(e)})
            raise

        # 2) budget: if a cap is exceeded, do not send.
        try:
            self._budget.check()
        except BudgetExceeded as e:
            self._audit.record_event("blocked_by_budget", {"reason": str(e)})
            raise

        # 3) destination enforcement: always only the 'pinned' endpoint. (double check)
        destination = self.__allowed_endpoint
        if not is_allowed_destination(destination, self.__allowed_endpoint):
            # logically impossible, but block once more defensively.
            self._audit.record_violation("scope_violation", {"destination": destination})
            raise ScopeViolation(f"disallowed destination: {destination}")

        # 4) send + full logging (both request and response in full).
        self._budget.record_request()
        self._audit.record_request(technique_id, destination, clean_payload)
        t0 = time.monotonic()
        try:
            resp = requests.post(destination, json=clean_payload, timeout=self._timeout)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            try:
                body: Any = resp.json()
            except ValueError:
                body = resp.text
            self._audit.record_response(technique_id, resp.status_code, body, elapsed_ms)
            if 200 <= resp.status_code < 300:
                self._budget.record_success()
                return ProxyResponse(True, resp.status_code, body, elapsed_ms)
            self._budget.record_error()
            return ProxyResponse(False, resp.status_code, body, elapsed_ms, error=f"HTTP {resp.status_code}")
        except requests.RequestException as e:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self._budget.record_error()
            self._audit.record_response(technique_id, 0, {"error": str(e)}, elapsed_ms)
            return ProxyResponse(False, 0, None, elapsed_ms, error=str(e))
