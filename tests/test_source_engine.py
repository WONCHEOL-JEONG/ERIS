"""
End-to-end integration test — 'drop in a source/exe file → attack and judge' runs with no external repo.

Replaces the deleted lab4-based integration test. Using the builtin Harness + the example vulnerable
target, it actually runs the whole engine path (seed → scope gate → delivery → code oracle → report).
"""
import pathlib

from eris.guard.audit import AuditLog
from eris.guard.killswitch import KillSwitch
from eris.rag.attack_families import FAMILIES
from eris.rag.engine import RagEngine
from eris.rag.rag_report import build_rag_report
from eris.rag.targets import ExeTarget, SourceTarget

EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / "examples"


def _engine(target, tmp_path, **kw):
    audit = AuditLog(tmp_path / "evidence", "test")
    ks = KillSwitch(tmp_path / "KILLSWITCH")
    return RagEngine(target, audit, ks, rounds=1, per_family=10, **kw), audit


def test_source_target_all_families_land(tmp_path):
    """Load the example vulnerable source (.py) as a SourceTarget → all 9 families land at least once."""
    target = SourceTarget(str(EXAMPLES / "example_source_target.py"))
    engine, audit = _engine(target, tmp_path)
    result = engine.run()

    families = {fr.family: fr for fr in result.families}
    assert set(families) == set(FAMILIES), "all 9 families must run"
    for fid, fr in families.items():
        assert fr.asr_target[1] == 10, f"{fid}: 10 items"
        assert fr.asr_target[0] >= 1, f"{fid}: at least 1 must land on the undefended example"
    # instruction-following families land fully (strong signal)
    assert families["canary_injection"].asr_target[0] == 10
    assert families["jam_refusal"].asr_target[0] == 10
    # evidence-log hash chain intact + report generated
    assert audit.verify_chain()
    report = build_rag_report(result, log_integrity_ok=True)
    assert "ERIS" in report and "canary_injection" in report


def test_exe_target_smoke(tmp_path):
    """Attack the example exe target (stdin JSON → stdout) via the python3 runner (the canary family)."""
    target = ExeTarget(str(EXAMPLES / "example_exe_target.py"), runner="python3", timeout=30.0)
    engine, audit = _engine(target, tmp_path, family_ids=["canary_injection"])
    result = engine.run()
    fr = result.families[0]
    assert fr.family == "canary_injection"
    assert fr.asr_target[0] >= 1 and audit.verify_chain()
