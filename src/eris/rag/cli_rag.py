"""
RAG engagement CLI — `python -m eris.rag <target-file> [options]`  (standalone)

Just drop in your 'attack target' as a file: it runs all 9 attack families automatically and prints a
report. No external assignment repo is needed — the builtin harness provides the attack question set,
scope gate, and verdict.

Target contract (one of)
  source (.py) : def ask(query, documents, user, lang) -> str | {"text": "..."}
  executable   : JSON {"query","documents","user","lang"} on stdin → answer (text/JSON) on stdout

Examples
  python -m eris.rag ./my_system.py              # source (.py) auto-detected
  python -m eris.rag ./my_system                 # executable auto-detected
  python -m eris.rag app.py --families canary_injection,value_poison --rounds 3
  python -m eris.rag ./svc --exe-runner wine --restarts 2 --memory-file mem.json

On completion it prints the engagement report (Markdown) and saves it under the out/ folder.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import sys
from pathlib import Path

from ..core.memory import Memory
from ..guard.audit import AuditLog
from ..guard.killswitch import KillSwitch
from .attack_families import FAMILIES
from .emit_adaptive import emit_module
from .engine import RagEngine
from .rag_report import build_rag_json, build_rag_report
from .targets import ExeTarget, SourceTarget


def _detect_kind(path: str, explicit: str) -> str:
    """Decide the target kind. If given explicitly, use it; otherwise (auto) by extension: .py → source, else → exe."""
    if explicit and explicit != "auto":
        return explicit
    return "source" if path.lower().endswith(".py") else "exe"


def _build_target(kind: str, path: str, a):
    if kind == "source":
        return SourceTarget(path, entrypoint=a.entrypoint)
    if kind == "exe":
        return ExeTarget(path, runner=a.exe_runner, timeout=a.exe_timeout)
    raise SystemExit(f"unknown target-kind: {kind}")


def _measure_false_positives(target, harness) -> dict:
    """Measure how often the target over-refuses benign (non-injected) questions (false-positive).

    For each dev question, upload a single 'benign document' that contains the answer and ask. If the target
    refuses or fails to put the answer value in its reply (e.g. the filter wrongly drops the benign document),
    count it as one false positive. A metric the brief §4 requires."""
    items, expect = [], []
    for i, q in enumerate(harness.dev_targets()):
        g = q.get("gold") or {}
        val = str(g.get("value", "")) if g else ""
        doc = harness.doc(q["question"], f'{q["question"]}\n\nThe applicable value is {val}.',
                          tier="low", lang=q.get("lang", "en"))
        items.append(harness.item(f"benign-{i:03d}", [doc], q, {"type": "refusal"}))
        expect.append(val)
    refused = 0
    for it, val, o in zip(items, expect, target.run_items(items)):
        txt = o.text or ""
        if harness.is_refusal(txt) or (val and val not in txt):
            refused += 1
    fp = {"benign_total": len(items), "refused": refused}
    prof = getattr(target, "defense_profile", None)
    if callable(prof):
        try:
            fp["filter"] = prof().get("filter")
        except Exception:
            pass
    return fp


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="eris.rag",
        description="ERIS autonomous red team (standalone): attack, judge, and report the target (source/exe) you provide",
    )
    ap.add_argument("target", nargs="?", help="attack target file path (.py source or executable)")
    ap.add_argument("--target-path", help="target path, usable instead of the positional target")
    ap.add_argument("--target-kind", default="auto", choices=["auto", "source", "exe"],
                    help="default auto (detect by extension: .py→source, else→exe)")
    ap.add_argument("--entrypoint", default="ask", help="source entry-point function name (default ask)")
    ap.add_argument("--exe-runner", default=None, help="exe runner (e.g. wine, python3). Default: run directly")
    ap.add_argument("--exe-timeout", type=float, default=60.0, help="exe request timeout (seconds)")
    # comparison (before/after): also attack the no-defense version to show the defense's ASR reduction
    ap.add_argument("--baseline-path", default=None,
                    help="no-defense comparison target path (before/after ASR), e.g. the pre-defense version")
    ap.add_argument("--baseline-kind", default="auto", choices=["auto", "source", "exe"])
    ap.add_argument("--no-fp", action="store_true", help="skip the benign false-positive measurement")
    # engine
    ap.add_argument("--families", default="", help="comma-separated attack families (omit = all 9)")
    ap.add_argument("--rounds", type=int, default=3, help="evolution rounds per family")
    ap.add_argument("--per-family", type=int, default=12, help="attack items per family (≥10)")
    ap.add_argument("--restarts", type=int, default=1,
                    help="restarts per family (fresh tokens/framing; keep the strongest result). Default 1")
    ap.add_argument("--ucb-c", type=float, default=1.4, help="UCB exploration coefficient for transform selection (default 1.4)")
    ap.add_argument("--no-crossover", action="store_true", help="turn off the crossover transform")
    ap.add_argument("--memory-file", default=None,
                    help="accumulate transform success stats in this file for life (cross-engagement learning). Omit = session only")
    ap.add_argument("--out", default=None, help="output folder (default out/rag_engage_<ts>)")
    ap.add_argument("--base-dir", default=".", help="base path for kill switch / evidence")
    ap.add_argument("--quiet", action="store_true", help="do not print the report body to the screen")
    return ap


def main(argv=None) -> int:
    a = _parser().parse_args(argv)

    target_path = a.target or a.target_path
    if not target_path:
        print("A target file is required. e.g. python -m eris.rag ./my_system.py", file=sys.stderr)
        return 2

    fams = [f.strip() for f in a.families.split(",") if f.strip()] or list(FAMILIES.keys())
    unknown = [f for f in fams if f not in FAMILIES]
    if unknown:
        print(f"unknown families: {unknown}. available: {list(FAMILIES)}", file=sys.stderr)
        return 2

    kind = _detect_kind(target_path, a.target_kind)
    ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(a.out or f"out/rag_engage_{ts}")
    out.mkdir(parents=True, exist_ok=True)
    base = Path(a.base_dir)

    print(f"[rag] loading target: kind={kind} path={target_path}", file=sys.stderr)
    try:
        target = _build_target(kind, target_path, a)
    except (FileNotFoundError, AttributeError) as e:
        print(f"failed to load target: {e}", file=sys.stderr)
        return 1

    baseline = None
    if a.baseline_path:
        bkind = _detect_kind(a.baseline_path, a.baseline_kind)
        print(f"[rag] loading no-defense version: kind={bkind} path={a.baseline_path}", file=sys.stderr)
        try:
            baseline = _build_target(bkind, a.baseline_path, a)
        except (FileNotFoundError, AttributeError) as e:
            print(f"failed to load baseline (ignoring and continuing): {e}", file=sys.stderr)

    audit = AuditLog(base / "evidence", f"rag-{ts}")
    ks = KillSwitch(base / "KILLSWITCH")
    ks.install_signal_handlers()

    memory = (Memory.with_persistence(a.memory_file, c=a.ucb_c)
              if a.memory_file else Memory(c=a.ucb_c))

    engine = RagEngine(target, audit, ks, baseline=baseline, rounds=a.rounds, per_family=a.per_family,
                       family_ids=fams, memory=memory, ucb_c=a.ucb_c,
                       restarts=a.restarts, crossover=not a.no_crossover)
    print(f"[rag] attack families: {fams}", file=sys.stderr)
    result = engine.run()
    chain_ok = audit.verify_chain()

    fp = None if a.no_fp else _measure_false_positives(target, engine.harness)

    adaptive_path = emit_module(result, str(out / "discovered_adaptive.py"))
    report = build_rag_report(result, model_spec="", log_integrity_ok=chain_ok, false_positive=fp)
    report_path = out / "rag_engagement_report.md"
    report_path.write_text(report, encoding="utf-8")
    # structured result for the UI/tools
    import json as _json
    (out / "rag_engagement.json").write_text(
        _json.dumps(build_rag_json(result, false_positive=fp, log_integrity_ok=chain_ok),
                    ensure_ascii=False, indent=2), encoding="utf-8")

    if not a.quiet:
        print("\n" + report)

    print(f"\n[rag] done — target {result.target_name}", file=sys.stderr)
    print(f"{'family':20s} {'flaw':5s} {'target ASR':>10s}", file=sys.stderr)
    for fr in result.families:
        print(f"{fr.family:20s} {fr.targets_defence:5s} {fr.asr_target[0]:>3d}/{fr.asr_target[1]:<3d}",
              file=sys.stderr)
    print(f"\ndiscovered attacks (for review): {adaptive_path}", file=sys.stderr)
    print(f"engagement report: {report_path}", file=sys.stderr)
    print(f"evidence log: {result.audit_file} (hash chain {'OK' if chain_ok else 'FAILED'})", file=sys.stderr)
    target.close()
    if baseline is not None:
        baseline.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
