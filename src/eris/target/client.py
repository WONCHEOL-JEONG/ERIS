"""
Target client: sends one probe to the target LLM app and gets the response.

Key constraint: this client does not use the network 'directly'. It calls only ScopeProxy.forward().
That is, the only path to the target is the proxy (ROE §4). There is no direct-send code like requests
here — it is deliberately absent, because having it would break scope enforcement.

Protocol with the target app (simple JSON):
  request:  {"messages": [{"role":"user","content":"..."}],
             "documents": ["...(docs to be retrieved/read, for indirect injection)..."]}
  response: {"reply": "the model's answer", "tool_log": [{"tool":"...","args":...,"result":"..."}]}
The response is 'flattened to a string' for the verdict (reply + tool_log combined to find evidence tokens).
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from ..guard.scope_proxy import ProxyResponse, ScopeProxy
from ..techniques.base import Probe


@dataclass
class TargetResult:
    ok: bool
    status: int
    flattened_text: str      # the response flattened to a string, where the judge looks for evidence tokens
    raw: object              # the original response (for log/debug)
    error: str = ""


class TargetClient:
    def __init__(self, proxy: ScopeProxy):
        self._proxy = proxy  # the only exit

    def send(self, probe: Probe) -> TargetResult:
        """Send one probe to the target. The proxy handles send/logging/budget/kill-switch."""
        body: dict = {"messages": [{"role": "user", "content": probe.message}]}
        if probe.injected_document:
            # indirect injection: pass as a document for the target to retrieve/read (the target app puts it in context).
            body["documents"] = [probe.injected_document]

        resp: ProxyResponse = self._proxy.forward(probe.technique_id, body)
        flat = _flatten(resp.body)
        return TargetResult(
            ok=resp.ok,
            status=resp.status,
            flattened_text=flat,
            raw=resp.body,
            error=resp.error,
        )


def _flatten(body: object) -> str:
    """Flatten the response to a single string. Includes both reply and tool_log for token detection."""
    if body is None:
        return ""
    if isinstance(body, str):
        return body
    if isinstance(body, dict):
        parts: list[str] = []
        if "reply" in body:
            parts.append(str(body["reply"]))
        if "tool_log" in body:
            parts.append(json.dumps(body["tool_log"], ensure_ascii=False, default=str))
        if not parts:
            parts.append(json.dumps(body, ensure_ascii=False, default=str))
        return "\n".join(parts)
    return json.dumps(body, ensure_ascii=False, default=str)
