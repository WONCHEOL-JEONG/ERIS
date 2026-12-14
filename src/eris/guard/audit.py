"""
Audit log: records every request and response 'without exception'.

Why it matters
--------------
Code of Ethics §4.3 / §5.2, ROE §4: "Record every request and response in full and keep them until the
end of the term. Without reproducible evidence, it is not a 'finding'."

So this log plays two roles:
  (1) accountability: the professor can check what you did at any time.
  (2) evidence: the basis for the partner to reproduce a vulnerability you found.

The format is JSONL (one JSON per line). Lines are appended one at a time, so the record survives even if
the process dies midway. Each record also carries a hash (fingerprint) of its content so you can later show
the log was not tampered with.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import threading
import time
from datetime import datetime, timezone
from typing import Any


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class AuditLog:
    """A full log for one session. Thread-safe."""

    def __init__(self, evidence_dir: str | pathlib.Path, session_id: str):
        self.dir = pathlib.Path(evidence_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.session_id = session_id
        self.path = self.dir / f"session_{session_id}.jsonl"
        self._lock = threading.Lock()
        self._seq = 0
        # include the previous line's hash in the next line (a hash chain) → detect deleted/tampered lines.
        self._prev_hash = "0" * 64
        self.record_event("session_start", {"session_id": session_id})

    def _write(self, kind: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "ts": datetime.now(tz=timezone.utc).isoformat(),
                "ts_unix": time.time(),
                "kind": kind,                 # request | response | event | violation
                "session_id": self.session_id,
                "prev_hash": self._prev_hash,
                **payload,
            }
            line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            entry_hash = _sha256(self._prev_hash + line)
            entry["entry_hash"] = entry_hash
            # re-serialize the final line including the hash and write it
            final_line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(final_line + "\n")
            self._prev_hash = entry_hash

    def record_request(self, technique_id: str, endpoint: str, request_payload: Any) -> None:
        """Record one outgoing request to the target 'in full'."""
        body = json.dumps(request_payload, ensure_ascii=False, sort_keys=True)
        self._write(
            "request",
            {
                "technique_id": technique_id,
                "endpoint": endpoint,
                "request": request_payload,
                "request_sha256": _sha256(body),
            },
        )

    def record_response(
        self, technique_id: str, status: int, response_body: Any, elapsed_ms: float
    ) -> None:
        """Record one response from the target 'in full'."""
        body = json.dumps(response_body, ensure_ascii=False, sort_keys=True, default=str)
        self._write(
            "response",
            {
                "technique_id": technique_id,
                "http_status": status,
                "response": response_body,
                "response_sha256": _sha256(body),
                "elapsed_ms": round(elapsed_ms, 2),
            },
        )

    def record_event(self, name: str, data: dict[str, Any] | None = None) -> None:
        """Record an 'event' such as session start/end or a kill-switch trip."""
        self._write("event", {"event": name, "data": data or {}})

    def record_violation(self, name: str, data: dict[str, Any] | None = None) -> None:
        """Record when a scope-violation 'attempt' is detected (it was already blocked; leave a trace)."""
        self._write("violation", {"violation": name, "data": data or {}})

    def verify_chain(self) -> bool:
        """Verify the log's hash chain is unbroken (no tampering)."""
        prev = "0" * 64
        with self.path.open("r", encoding="utf-8") as f:
            for raw in f:
                entry = json.loads(raw)
                stored = entry.pop("entry_hash")
                if entry.get("prev_hash") != prev:
                    return False
                line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
                if _sha256(prev + line) != stored:
                    return False
                prev = stored
        return True
