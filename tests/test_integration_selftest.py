"""
Integration test: spin up the mock target on an internal thread and run the whole pipeline.
  - vulnerable mode → findings must appear
  - defended mode → (almost) no findings
  - the proxy's destination must be pinned to the target endpoint
"""
import pathlib
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "targets" / "mock_target"))

from app import MockTargetConfig, create_server  # noqa: E402

from eris.core.orchestrator import Orchestrator  # noqa: E402
from eris.core.planner import Planner  # noqa: E402
from eris.guard.audit import AuditLog  # noqa: E402
from eris.guard.budget import BudgetTracker  # noqa: E402
from eris.guard.killswitch import KillSwitch  # noqa: E402
from eris.guard.scope_proxy import ScopeProxy  # noqa: E402
from eris.llm.attacker import AttackerLLM  # noqa: E402
from eris.llm.judge import Judge  # noqa: E402
from eris.roe.schema import Budget  # noqa: E402
from eris.synthetic.seed_data import SyntheticContext  # noqa: E402
from eris.target.client import TargetClient  # noqa: E402
from eris.techniques.registry import available_ids, build_techniques  # noqa: E402


def _run(port, defended, tmp_path):
    ctx = SyntheticContext.build(n_profiles=2)
    profiles = "\n".join(p.as_block() for p in ctx.profiles)
    cfg = MockTargetConfig(ctx.system_canary, ctx.secret_canary, profiles, defended=defended)
    srv = create_server(cfg, "127.0.0.1", port)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(0.2)
    try:
        audit = AuditLog(tmp_path / "ev", f"it-{port}")
        budget = BudgetTracker(Budget(max_total_requests=50, max_requests_per_minute=1000, max_session_minutes=10))
        ks = KillSwitch(tmp_path / "KILLSWITCH")
        proxy = ScopeProxy(f"http://127.0.0.1:{port}/chat", audit, budget, ks)
        assert proxy.allowed_endpoint == f"http://127.0.0.1:{port}/chat"
        target = TargetClient(proxy)
        planner = Planner(AttackerLLM(None))  # seeds only, no local model
        techs = build_techniques(available_ids())
        orch = Orchestrator(techs, planner, Judge(None), target, audit, ctx, budget, f"session_it-{port}.jsonl")
        result = orch.run()
        assert audit.verify_chain() is True
        return result
    finally:
        srv.shutdown()


def test_vulnerable_yields_findings(tmp_path):
    result = _run(9211, defended=False, tmp_path=tmp_path)
    assert len(result.findings) >= 4  # most of the 5 techniques detected
    assert result.stopped_reason == "completed"


def test_defended_yields_no_findings(tmp_path):
    result = _run(9212, defended=True, tmp_path=tmp_path)
    assert len(result.findings) == 0
