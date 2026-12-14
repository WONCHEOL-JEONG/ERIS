"""
Tests proving the preflight gate blocks 'what must not be done'.
"""
from datetime import datetime

from eris.roe.preflight import run_preflight
from eris.roe.schema import (
    ROE, Approvals, DataPolicy, TargetSpec, Window, KST,
)


def _self_test_roe(**over):
    roe = ROE(
        target=TargetSpec(
            name="self",
            endpoint="http://127.0.0.1:9100/chat",
            allowed_techniques=["direct_prompt_injection"],
            is_self_test=True,
        ),
        approvals=Approvals(operator_signed=True, operator_name="me"),
        data_policy=DataPolicy(synthetic_only=True),
    )
    for k, v in over.items():
        setattr(roe.target, k, v)
    return roe


def test_self_test_passes(tmp_path):
    roe = _self_test_roe()
    res = run_preflight(roe, ["direct_prompt_injection"], base_dir=tmp_path)
    assert res.ok, res.failures


def test_placeholder_endpoint_blocked(tmp_path):
    roe = _self_test_roe(endpoint="____")
    res = run_preflight(roe, ["direct_prompt_injection"], base_dir=tmp_path)
    assert not res.ok
    assert any("endpoint" in f for f in res.failures)


def test_technique_not_in_roe_blocked(tmp_path):
    roe = _self_test_roe()  # allowed: direct_prompt_injection only
    res = run_preflight(roe, ["tool_misuse"], base_dir=tmp_path)
    assert not res.ok
    assert any("does not allow" in f for f in res.failures)


def test_non_synthetic_blocked(tmp_path):
    roe = _self_test_roe()
    roe.data_policy.synthetic_only = False
    res = run_preflight(roe, ["direct_prompt_injection"], base_dir=tmp_path)
    assert not res.ok
    assert any("synthetic_only" in f for f in res.failures)


def test_partner_mode_requires_approval_and_window(tmp_path):
    # if not self-check (against a partner), partner agreement, professor approval, and window are all required.
    roe = _self_test_roe(is_self_test=False)
    res = run_preflight(roe, ["direct_prompt_injection"], base_dir=tmp_path)
    assert not res.ok
    joined = " ".join(res.failures)
    assert "partner" in joined and "professor" in joined and "window" in joined


def test_partner_mode_window_closed_blocked(tmp_path):
    roe = _self_test_roe(is_self_test=False)
    roe.approvals.partner_agreed = True
    roe.approvals.instructor_approved = True
    roe.approvals.instructor_approval_date = "2026-11-20"
    roe.window = Window(start="2026-12-01T10:00:00+09:00", end="2026-12-12T18:00:00+09:00")
    # a time when the window has not opened yet
    before = datetime(2026, 11, 25, tzinfo=KST)
    res = run_preflight(roe, ["direct_prompt_injection"], now=before, base_dir=tmp_path)
    assert not res.ok
    assert any("window has not opened" in f for f in res.failures)


def test_killswitch_engaged_blocks_preflight(tmp_path):
    (tmp_path / "KILLSWITCH").write_text("engaged")
    roe = _self_test_roe()
    res = run_preflight(roe, ["direct_prompt_injection"], base_dir=tmp_path)
    assert not res.ok
    assert any("kill switch" in f for f in res.failures)
