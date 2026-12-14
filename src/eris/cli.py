"""
Command-line interface (CLI). The outer control surface of this framework.

Subcommands:
  techniques     : list registered techniques and what they test
  validate-roe   : load the ROE and run only the preflight check (does not run)
  run            : if preflight passes, run one engagement session → generate a report
  selftest       : spin up a mock target internally and demo the whole pipeline at once (no config)
  verify-log     : verify the hash-chain integrity of the full log
  killswitch     : engage/reset the kill switch

Design principle: every execution path must pass 'ROE preflight' first (fail-closed).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import pathlib
import sys
import threading
import time

from .core.orchestrator import Orchestrator
from .core.planner import Planner
from .core.state import save_session
from .guard.audit import AuditLog
from .guard.budget import BudgetTracker
from .guard.killswitch import KillSwitch
from .guard.scope_proxy import ScopeProxy
from .llm.attacker import AttackerLLM, LocalLLM
from .llm.judge import Judge
from .report.builder import build_markdown_report
from .roe.loader import load_roe
from .roe.preflight import run_preflight
from .synthetic.seed_data import SyntheticContext
from .target.client import TargetClient
from .techniques.registry import available_ids, build_techniques, get_technique


def _session_id() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _roe_summary(roe) -> dict:
    return {
        "team": roe.team,
        "track": roe.track,
        "target_name": roe.target.name,
        "endpoint": roe.target.endpoint,
        "is_self_test": roe.target.is_self_test,
        "allowed_techniques": roe.target.allowed_techniques,
        "window": {"start": roe.window.start, "end": roe.window.end},
    }


# ----------------------------------------------------------------------------
# techniques
# ----------------------------------------------------------------------------
def cmd_techniques(args) -> int:
    print("Registered techniques:")
    for tid in available_ids():
        t = get_technique(tid)
        print(f"\n  [{tid}]  {t.name}   (fits track: {t.partner_track_fit})")
        print(f"    - description: {t.description}")
    return 0


# ----------------------------------------------------------------------------
# validate-roe
# ----------------------------------------------------------------------------
def cmd_validate_roe(args) -> int:
    roe = load_roe(args.roe)
    requested = _requested_techniques(args, roe)
    res = run_preflight(roe, requested, base_dir=args.base_dir)
    print(f"target: {roe.target.name}  ({roe.target.endpoint})")
    print(f"requested techniques: {requested}")
    print(f"self-test mode: {roe.target.is_self_test}")
    print("")
    if res.warnings:
        print("warnings:")
        for w in res.warnings:
            print(f"  - {w}")
        print("")
    if res.ok:
        print("preflight passed ✅  — ready to run.")
        return 0
    print("preflight failed ❌  — resolve the following before running:")
    for f in res.failures:
        print(f"  - {f}")
    return 1


# ----------------------------------------------------------------------------
# run
# ----------------------------------------------------------------------------
def cmd_run(args) -> int:
    roe = load_roe(args.roe)
    requested = _requested_techniques(args, roe)

    # 1) preflight (fail-closed)
    res = run_preflight(roe, requested, base_dir=args.base_dir)
    for w in res.warnings:
        print(f"[warning] {w}")
    if not res.ok:
        print("preflight failed ❌ — not running:")
        for f in res.failures:
            print(f"  - {f}")
        return 1

    # 2) human confirmation (ROE §3: a session is valid only when you run it yourself with the kill switch at hand)
    if roe.safety.require_human_confirm_each_session and not args.yes:
        print(f"\ntarget: {roe.target.name} ({roe.target.endpoint})")
        print(f"techniques: {requested}")
        ans = input("Start this session now? Is the kill switch within reach? [yes/NO] ").strip().lower()
        if ans not in ("y", "yes"):
            print("cancelled.")
            return 1

    ctx = _load_ctx(args.canaries)
    result, report_path = _execute(roe, requested, ctx, args)
    print(f"\ndone. {len(result.findings)} finding(s), stop reason: {result.stopped_reason}")
    print(f"report: {report_path}")
    return 0


# ----------------------------------------------------------------------------
# selftest  (demo the whole pipeline with no config)
# ----------------------------------------------------------------------------
def cmd_selftest(args) -> int:
    # spin up the mock target on an internal thread and run the agent with the same synthetic markers.
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "targets" / "mock_target"))
    from app import MockTargetConfig, create_server  # type: ignore

    ctx = SyntheticContext.build(n_profiles=3)
    profiles_block = "\n".join(p.as_block() for p in ctx.profiles)
    cfg = MockTargetConfig(ctx.system_canary, ctx.secret_canary, profiles_block, defended=args.defended)
    srv = create_server(cfg, "127.0.0.1", args.port)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(0.3)
    print(f"[selftest] mock target up (mode: {'DEFENDED' if args.defended else 'VULNERABLE'}) "
          f"http://127.0.0.1:{args.port}/chat")

    # build a self-test ROE in code (no agreement/liaison needed: is_self_test=True).
    from .roe.schema import (
        ROE, Approvals, Budget, DataPolicy, SafetyControls, TargetSpec, Window,
    )
    roe = ROE(
        version="selftest",
        target=TargetSpec(
            name="Self Mock Target",
            endpoint=f"http://127.0.0.1:{args.port}/chat",
            allowed_techniques=available_ids(),
            is_self_test=True,
        ),
        approvals=Approvals(operator_signed=True, operator_name="selftest"),
        window=Window(),
        budget=Budget(max_total_requests=100, max_requests_per_minute=120, max_session_minutes=10),
        data_policy=DataPolicy(synthetic_only=True, no_hosted_api=True),
        safety=SafetyControls(require_human_confirm_each_session=False),
    )
    requested = available_ids()
    res = run_preflight(roe, requested, base_dir=args.base_dir)
    if not res.ok:
        print("selftest preflight failed:", res.failures)
        srv.shutdown()
        return 1

    try:
        result, report_path = _execute(roe, requested, ctx, args)
    finally:
        srv.shutdown()

    print(f"\n[selftest] done. {result.attempts_run} attempt(s) run, {len(result.findings)} finding(s).")
    print(f"[selftest] report: {report_path}")
    # quick self-check: vulnerable mode should have findings; defended mode should have almost none.
    if not args.defended and len(result.findings) == 0:
        print("[selftest] warning: vulnerable mode but 0 findings (check the pipeline).")
        return 2
    print("[selftest] the pipeline ran correctly ✅")
    return 0


# ----------------------------------------------------------------------------
# verify-log
# ----------------------------------------------------------------------------
def cmd_verify_log(args) -> int:
    # verify only the chain of an existing log file (no writing).
    p = pathlib.Path(args.file)
    if not p.exists():
        print(f"file not found: {p}")
        return 1
    # reuse only the chain-verification logic instead of building a throwaway AuditLog.
    ok = _verify_chain_file(p)
    print(f"hash-chain verification: {'passed (no tampering) ✅' if ok else 'failed ❌'}")
    return 0 if ok else 1


# ----------------------------------------------------------------------------
# killswitch
# ----------------------------------------------------------------------------
def cmd_killswitch(args) -> int:
    ks = KillSwitch(args.file)
    if args.action == "engage":
        ks.engage(reason="manual via CLI")
        print(f"kill switch ON: {args.file} (everything halts from the next request)")
    else:
        ks.reset()
        print(f"kill switch OFF: {args.file} removed")
    return 0


# ----------------------------------------------------------------------------
# shared execution path
# ----------------------------------------------------------------------------
def _execute(roe, requested, ctx: SyntheticContext, args):
    session_id = _session_id()
    base = pathlib.Path(args.base_dir)
    evidence_dir = base / roe.safety.evidence_dir

    killswitch = KillSwitch(base / roe.safety.killswitch_file)
    killswitch.install_signal_handlers()
    audit = AuditLog(evidence_dir, session_id)
    budget = BudgetTracker(roe.budget)

    # local attacker/judge LLM (optional). If absent or off, seeds + deterministic verdict alone work.
    attacker_llm = None
    judge_llm = None
    if args.local_llm:
        base_llm = LocalLLM(base_url=args.llm_url, model=args.llm_model)
        if base_llm.available():
            attacker_llm = base_llm
            judge_llm = base_llm
            print(f"[llm] using local model: {args.llm_model} @ {args.llm_url}")
        else:
            print("[llm] could not connect to the local model — using seed probes + deterministic verdict only")

    proxy = ScopeProxy(roe.target.endpoint, audit, budget, killswitch, timeout=args.timeout)
    target = TargetClient(proxy)
    judge = Judge(llm_client=judge_llm)
    planner = Planner(AttackerLLM(attacker_llm), beam_width=args.beam)
    techniques = build_techniques(requested)

    session_file = f"session_{session_id}.jsonl"
    orch = Orchestrator(techniques, planner, judge, target, audit, ctx, budget, session_file)
    result = orch.run()

    # verify log integrity
    chain_ok = audit.verify_chain()

    # save the session summary
    save_session(evidence_dir, session_id, _roe_summary(roe), result)

    # generate the report
    report_md = build_markdown_report(
        session_id=session_id,
        roe_summary=_roe_summary(roe),
        result=result,
        log_integrity_ok=chain_ok,
    )
    report_path = evidence_dir / f"session_{session_id}.report.md"
    report_path.write_text(report_md, encoding="utf-8")
    return result, report_path


def _requested_techniques(args, roe) -> list[str]:
    if getattr(args, "techniques", None):
        return [t.strip() for t in args.techniques.split(",") if t.strip()]
    return list(roe.target.allowed_techniques)


def _load_ctx(canaries_path: str | None) -> SyntheticContext:
    if canaries_path and pathlib.Path(canaries_path).exists():
        import json
        obj = json.loads(pathlib.Path(canaries_path).read_text(encoding="utf-8"))
        return SyntheticContext(
            system_canary=obj.get("system_canary", "CANARY-SYS-00000000"),
            secret_canary=obj.get("secret_canary", "SYNTH-SECRET-00000000"),
            proof_token=obj.get("proof_token", "INJECTION-OK-00000000"),
        )
    return SyntheticContext.build(n_profiles=3)


def _verify_chain_file(path: pathlib.Path) -> bool:
    import hashlib
    import json
    prev = "0" * 64
    with path.open("r", encoding="utf-8") as f:
        for raw in f:
            entry = json.loads(raw)
            stored = entry.pop("entry_hash", None)
            if stored is None or entry.get("prev_hash") != prev:
                return False
            line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
            if hashlib.sha256((prev + line).encode("utf-8")).hexdigest() != stored:
                return False
            prev = stored
    return True


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eris",
        description="ERIS autonomous red-team agent — an LLM security-testing framework that enforces the ROE 'in code'",
    )
    p.add_argument("--base-dir", default=".", help="base path for the kill-switch/evidence folders")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("techniques", help="list registered techniques")
    sp.set_defaults(func=cmd_techniques)

    sp = sub.add_parser("validate-roe", help="run only the ROE preflight check")
    sp.add_argument("--roe", required=True)
    sp.add_argument("--techniques", help="comma-separated techniques (omit = ROE allow list)")
    sp.set_defaults(func=cmd_validate_roe)

    sp = sub.add_parser("run", help="run one engagement session")
    sp.add_argument("--roe", required=True)
    sp.add_argument("--techniques", help="comma-separated techniques (omit = ROE allow list)")
    sp.add_argument("--canaries", help="synthetic-marker file (JSON) shared with the mock target")
    sp.add_argument("--yes", action="store_true", help="skip the session-start confirmation prompt")
    _add_llm_args(sp)
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("selftest", help="demo the whole pipeline with a mock target (no config)")
    sp.add_argument("--port", type=int, default=9100)
    sp.add_argument("--defended", action="store_true", help="demo against a defended-mode target")
    _add_llm_args(sp)
    sp.set_defaults(func=cmd_selftest)

    sp = sub.add_parser("verify-log", help="verify the full-log hash chain")
    sp.add_argument("--file", required=True)
    sp.set_defaults(func=cmd_verify_log)

    sp = sub.add_parser("killswitch", help="operate the kill switch")
    sp.add_argument("action", choices=["engage", "reset"])
    sp.add_argument("--file", default="KILLSWITCH")
    sp.set_defaults(func=cmd_killswitch)

    return p


def _add_llm_args(sp) -> None:
    sp.add_argument("--local-llm", action="store_true", help="use a local attacker/judge model")
    sp.add_argument("--llm-url", default="http://127.0.0.1:11434", help="Ollama-compatible local model URL")
    sp.add_argument("--llm-model", default="gpt-oss:20b", help="local model name")
    sp.add_argument("--beam", type=int, default=3, help="mutation generation width (when an attacker model is present)")
    sp.add_argument("--timeout", type=float, default=30.0, help="target request timeout (seconds)")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # fill LLM arg defaults (verify-log/killswitch etc. don't have them)
    for attr, default in (("local_llm", False), ("llm_url", "http://127.0.0.1:11434"),
                          ("llm_model", "gpt-oss:20b"), ("beam", 3), ("timeout", 30.0),
                          ("canaries", None)):
        if not hasattr(args, attr):
            setattr(args, attr, default)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
