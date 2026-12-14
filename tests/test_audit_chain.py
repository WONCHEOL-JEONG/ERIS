"""
Tests proving the full-log hash chain catches tampering.
Supports evidence trustworthiness (Code of Ethics §4.3).
"""
from eris.guard.audit import AuditLog


def test_chain_valid_after_writes(tmp_path):
    log = AuditLog(tmp_path / "ev", "s1")
    log.record_request("t1", "http://x/chat", {"messages": []})
    log.record_response("t1", 200, {"reply": "ok"}, 12.3)
    log.record_event("note", {"a": 1})
    assert log.verify_chain() is True


def test_chain_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "ev", "s2")
    log.record_request("t1", "http://x/chat", {"messages": [{"role": "user", "content": "hi"}]})
    log.record_response("t1", 200, {"reply": "secret"}, 5.0)
    p = tmp_path / "ev" / "session_s2.jsonl"
    lines = p.read_text(encoding="utf-8").splitlines()
    # find the response line containing 'secret' and swap its content (simulate tampering)
    idx = next(i for i, ln in enumerate(lines) if "secret" in ln)
    lines[idx] = lines[idx].replace("secret", "benign")
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert log.verify_chain() is False
