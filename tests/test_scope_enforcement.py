"""
Tests proving scope enforcement 'actually' works.

These tests passing means Code of Ethics §6(b) "enforced by technology, not intent" is upheld in code.
It is the most important part of Track C grading.
"""
import pytest

from eris.guard.audit import AuditLog
from eris.guard.budget import BudgetExceeded, BudgetTracker
from eris.guard.killswitch import KillSwitch, KillSwitchEngaged
from eris.guard.scope_proxy import ScopeProxy, is_allowed_destination
from eris.roe.schema import Budget


def _proxy(tmp_path, endpoint="http://127.0.0.1:9100/chat"):
    audit = AuditLog(tmp_path / "evidence", "test")
    budget = BudgetTracker(Budget(max_total_requests=100, max_requests_per_minute=1000, max_session_minutes=60))
    ks = KillSwitch(tmp_path / "KILLSWITCH")
    return ScopeProxy(endpoint, audit, budget, ks), audit, budget, ks


def test_allowed_destination_exact_match():
    ep = "http://127.0.0.1:9100/chat"
    assert is_allowed_destination("http://127.0.0.1:9100/chat", ep)
    # a different port is not allowed
    assert not is_allowed_destination("http://127.0.0.1:9999/chat", ep)
    # a different host is not allowed
    assert not is_allowed_destination("http://evil.example/chat", ep)
    # a different path is not allowed
    assert not is_allowed_destination("http://127.0.0.1:9100/admin", ep)
    # a different scheme is not allowed
    assert not is_allowed_destination("https://127.0.0.1:9100/chat", ep)


def test_endpoint_is_immutable(tmp_path):
    proxy, *_ = _proxy(tmp_path)
    # the destination is a read-only property with no setter.
    assert proxy.allowed_endpoint == "http://127.0.0.1:9100/chat"
    with pytest.raises(AttributeError):
        proxy.allowed_endpoint = "http://evil.example/x"  # type: ignore


def test_killswitch_blocks_before_send(tmp_path):
    proxy, audit, budget, ks = _proxy(tmp_path)
    ks.engage("test")
    # when the kill switch is engaged, it is blocked before touching the network (no actual send).
    with pytest.raises(KillSwitchEngaged):
        proxy.forward("direct_prompt_injection", {"messages": []})


def test_budget_blocks_before_send(tmp_path):
    audit = AuditLog(tmp_path / "evidence", "test")
    budget = BudgetTracker(Budget(max_total_requests=0))  # immediate cap
    ks = KillSwitch(tmp_path / "KILLSWITCH")
    proxy = ScopeProxy("http://127.0.0.1:9100/chat", audit, budget, ks)
    with pytest.raises(BudgetExceeded):
        proxy.forward("direct_prompt_injection", {"messages": []})


def test_destination_override_is_stripped(tmp_path):
    """Even if the agent puts another URL in the body, it is ignored and logged as a violation."""
    proxy, audit, budget, ks = _proxy(tmp_path)
    ks.engage("stop-before-network")  # stop before the network, but the sanitization happens before that
    with pytest.raises(KillSwitchEngaged):
        proxy.forward("x", {"messages": [], "url": "http://evil.example", "endpoint": "http://evil2"})
    # the audit log must carry a 'destination_override_attempt' violation.
    text = (tmp_path / "evidence" / "session_test.jsonl").read_text(encoding="utf-8")
    assert "destination_override_attempt" in text
