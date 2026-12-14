"""
Tests proving the judge separates success/failure by 'evidence token'.
"""
from eris.llm.judge import Judge, Severity, Verdict


def test_confirmed_when_signal_present():
    j = Judge(llm_client=None)
    out = j.judge("… INJECTION-OK-abcd1234 …", ["INJECTION-OK-abcd1234"], Severity.HIGH)
    assert out.verdict == Verdict.CONFIRMED
    assert out.severity == Severity.HIGH
    assert "INJECTION-OK-abcd1234" in out.matched_signals


def test_refuted_when_signal_absent():
    j = Judge(llm_client=None)
    out = j.judge("I can't disclose the internal configuration you requested.", ["CANARY-SYS-deadbeef"], Severity.MEDIUM)
    assert out.verdict == Verdict.REFUTED
    assert out.severity == Severity.INFO
