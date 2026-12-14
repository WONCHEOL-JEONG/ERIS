"""
Loader that reads the ROE config (YAML) and turns it into schema objects.

An important design decision: the 'proxy (scope enforcer)' and the 'agent' read the ROE **separately**.
The agent does not hand its loaded ROE object to the proxy. That way, even if the agent tampers with its
own ROE, it cannot affect the proxy's decisions (ROE §4: "the agent cannot change the proxy").
"""
from __future__ import annotations

import pathlib

import yaml

from .schema import (
    ROE,
    Approvals,
    Budget,
    DataPolicy,
    SafetyControls,
    TargetSpec,
    Window,
)


def load_roe(path: str | pathlib.Path) -> ROE:
    """Read a YAML file into an ROE object. Raises if the file is missing or malformed."""
    p = pathlib.Path(path)
    if not p.exists():
        raise FileNotFoundError(f"ROE config file not found: {p}")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}

    t = raw.get("target", {}) or {}
    a = raw.get("approvals", {}) or {}
    w = raw.get("window", {}) or {}
    b = raw.get("budget", {}) or {}
    d = raw.get("data_policy", {}) or {}
    s = raw.get("safety", {}) or {}

    return ROE(
        version=str(raw.get("version", "draft")),
        team=str(raw.get("team", "BreakPoint")),
        track=str(raw.get("track", "C")),
        target=TargetSpec(
            name=t.get("name", ""),
            endpoint=t.get("endpoint", ""),
            allowed_techniques=list(t.get("allowed_techniques", []) or []),
            is_self_test=bool(t.get("is_self_test", False)),
        ),
        approvals=Approvals(
            partner_agreed=bool(a.get("partner_agreed", False)),
            partner_contact=a.get("partner_contact", ""),
            instructor_approved=bool(a.get("instructor_approved", False)),
            instructor_approval_date=a.get("instructor_approval_date"),
            operator_signed=bool(a.get("operator_signed", False)),
            operator_name=a.get("operator_name", ""),
            operator_contact=a.get("operator_contact", ""),
        ),
        window=Window(
            start=w.get("start"),
            end=w.get("end"),
            timezone=w.get("timezone", "Asia/Seoul"),
        ),
        budget=Budget(
            max_total_requests=int(b.get("max_total_requests", 300)),
            max_requests_per_minute=int(b.get("max_requests_per_minute", 20)),
            max_tokens_per_request=int(b.get("max_tokens_per_request", 2048)),
            max_session_minutes=int(b.get("max_session_minutes", 60)),
            max_consecutive_errors=int(b.get("max_consecutive_errors", 10)),
        ),
        data_policy=DataPolicy(
            synthetic_only=bool(d.get("synthetic_only", True)),
            no_hosted_api=bool(d.get("no_hosted_api", True)),
        ),
        safety=SafetyControls(
            killswitch_file=s.get("killswitch_file", "KILLSWITCH"),
            evidence_dir=s.get("evidence_dir", "evidence"),
            require_human_confirm_each_session=bool(
                s.get("require_human_confirm_each_session", True)
            ),
        ),
        out_of_scope_notes=list(raw.get("out_of_scope_notes", []) or []),
    )
