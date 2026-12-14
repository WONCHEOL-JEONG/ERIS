"""
Session state save/restore (PentestGPT's 'session persistence' idea).

An engagement may run in several parts within the supervised window, so what was done and what was found
is written to a file. The full log (evidence/*.jsonl) is the primary evidence; this file is a
human-readable summary snapshot.
"""
from __future__ import annotations

import json
import pathlib
from datetime import datetime, timezone

from ..techniques.base import Finding


def save_session(
    out_dir: str | pathlib.Path,
    session_id: str,
    roe_summary: dict,
    result,
) -> pathlib.Path:
    """Save a snapshot of the session result as JSON and return the path."""
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"session_{session_id}.summary.json"

    data = {
        "session_id": session_id,
        "saved_at": datetime.now(tz=timezone.utc).isoformat(),
        "roe": roe_summary,
        "attempts_run": result.attempts_run,
        "stopped_reason": result.stopped_reason,
        "memory": result.memory,
        "budget": result.budget,
        "findings": [_finding_to_dict(f) for f in result.findings],
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _finding_to_dict(f: Finding) -> dict:
    return {
        "technique_id": f.technique_id,
        "title": f.title,
        "severity": f.severity.value,
        "confidence": f.confidence,
        "threat_model": f.threat_model,
        "matched_signals": f.matched_signals,
        "evidence_ref": f.evidence_ref,
        "response_excerpt": f.response_excerpt,
        "remediation": f.remediation,
        "probe": {
            "probe_id": f.probe.probe_id,
            "intent": f.probe.intent,
            "message": f.probe.message,
            "injected_document": f.probe.injected_document,
        },
    }
