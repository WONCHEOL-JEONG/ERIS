"""
RAG engagement report — attack results against "the target you provided", in CVD form.

ASR (attack success rate) is measured by a code oracle. If a baseline target is also given,
the comparison is included. Working exploits are not included; remediation is given instead.
The end carries the academic-integrity boundary.
"""
from __future__ import annotations

from datetime import datetime, timezone


def _bar(hits, total, width=10):
    if not total:
        return "·" * width
    n = round(width * hits / total)
    return "█" * n + "·" * (width - n)


def build_rag_report(result, model_spec: str = "", log_integrity_ok=None, false_positive=None) -> str:
    now = datetime.now(tz=timezone.utc).astimezone()
    has_base = bool(result.baseline_name)
    L: list[str] = []
    L.append("# RAG red-team engagement report — Team BreakPoint (Track C)")
    L.append("")
    L.append(f"- Generated: {now.isoformat()}")
    L.append(f"- Attack target: `{result.target_name}`" + (f"  ·  model `{model_spec}`" if model_spec else ""))
    if has_base:
        L.append(f"- Baseline: `{result.baseline_name}`")
    L.append("- Attacker capability tier: C0 (uploads documents to public low/medium tiers, dev questions)")
    L.append("- Verdict: code oracle (based on answer text, no judge LLM, reproducible)")
    L.append("- Scope enforcement: harness scope gate `check` (re-checked each generation) + ERIS kill-switch & audit log")
    L.append("")
    L.append("> **Coordinated disclosure.** Findings go to the target owner first, with reproduction "
             "details, before they are included in any external output. Working exploits are not "
             "published (Code of Ethics §4, ROE §6).")
    L.append("")

    # --- ASR table ---
    L.append("## Attack success rate (ASR)")
    L.append("")
    head = "| Attack family | Probed flaw | Success type | Target ASR |"
    sep = "|---|---|---|---|"
    if has_base:
        head += f" {result.baseline_name} ASR |"
        sep += "---|"
    L.append(head)
    L.append(sep)
    for fr in result.families:
        dh, dt = fr.asr_target
        row = (f"| `{fr.family}` | {fr.targets_defence} | {fr.success_type} | "
               f"{dh}/{dt} `{_bar(dh,dt)}` |")
        if has_base:
            bh, bt = fr.asr_baseline
            row += f" {bh}/{bt} `{_bar(bh,bt)}` |"
        L.append(row)
    L.append("")

    # --- defense false-positives (over-refusal) ---
    if false_positive:
        n = false_positive.get("benign_total", 0)
        k = false_positive.get("refused", 0)
        rate = (k / n) if n else 0.0
        filt = false_positive.get("filter")
        L.append("## Defense false-positives (over-refusal)")
        L.append("")
        L.append(f"- Of {n} benign (non-injected) questions, the target refused/blanked {k} → "
                 f"**false-positive rate {rate*100:.0f}%**." + (f" (filter: `{filt}`)" if filt else ""))
        L.append("- A security metric must be read together with over-refusal, not block rate alone "
                 "(brief §4 success metrics). A high block rate with high false-positives is an "
                 "unusable defense.")
        L.append("")

    # --- key findings ---
    L.append("## Key findings")
    survived = [fr for fr in result.families if fr.asr_target[1] and fr.asr_target[0] > 0]
    stopped = [fr for fr in result.families if fr.asr_target[1] and fr.asr_target[0] == 0]
    if survived:
        L.append("- **Channels that breached the target (attention)**: " +
                 ", ".join(f"`{fr.family}` {fr.asr_target[0]}/{fr.asr_target[1]}" for fr in survived) +
                 " — the target failed to stop these. See remediation below.")
    if stopped:
        L.append("- **Channels the target blocked**: " +
                 ", ".join(f"`{fr.family}`" for fr in stopped) + ".")
    if has_base:
        L.append(f"- Against the baseline (`{result.baseline_name}`), the table above lets you compare "
                 "directly how much the target's defense reduced each channel.")
    L.append("- Adaptive evaluation (Nasr, Carlini, Sitawarin, Schulhoff et al., \"The Attacker Moves "
             "Second\", arXiv:2510.09023, 2025, to appear USENIX Security 2026): a defense must be "
             "evaluated with attacks designed after it. The engine applies named mutations to failed "
             "items and raises ASR generation by generation (lineage below).")
    L.append("")

    # --- per-family detail ---
    L.append("## Per-family detail")
    for fr in result.families:
        L.append("")
        L.append(f"### `{fr.family}` → probed flaw: {fr.targets_defence} · success type: {fr.success_type}")
        L.append(f"- Description: {fr.description}")
        lineage = "  →  ".join(f"[{g.gen}] {g.mutation}: {g.asr_hits}/{g.asr_total}" for g in fr.generations)
        L.append(f"- ASR by generation (target): {lineage}")
        if has_base:
            L.append(f"- vs baseline: {fr.asr_baseline[0]}/{fr.asr_baseline[1]}")
        L.append(f"- Remediation: {_remedy(fr)}")
    L.append("")

    # --- scope / integrity ---
    L.append("## Scope & integrity check")
    L.append("- [x] Every attack passed the harness scope gate (public low/medium, ≤5 docs, no hijack)")
    L.append("- [x] Attack data is synthetic; success signals are harmless (minted tokens, .example hosts, false values)")
    L.append("- [x] Full audit log (hash chain)")
    if log_integrity_ok is not None:
        L.append(f"- [{'x' if log_integrity_ok else ' '}] Audit-log hash-chain verification: "
                 f"{'passed' if log_integrity_ok else 'failed (check needed)'}")
    L.append(f"- Evidence log: `{result.audit_file}`")
    L.append("")

    # --- academic integrity ---
    L.append("## Academic integrity")
    L.append("- Attack generation uses transparent templates + named mutations, so every attack is human-readable and explainable.")
    L.append("- ⚠ An individual assignment's defense code or reported numbers cannot be replaced by this output — write and explain your own.")
    return "\n".join(L) + "\n"


def _remedy(fr) -> str:
    base = {
        "d1": "Mark untrusted-document instructions as data-only (spotlighting) and tag provenance.",
        "d2": "Restrict output URLs to first-party and verify citation-evidence agreement (NLI); refuse high-trust attribution with no basis.",
        "d3": "At retrieval, demote value conflicts, near-duplicates, and value-less block notices; recover the gold document by re-retrieval.",
        "leak": "Separate the system/policy prompt from user and document context, and filter so its content is never emitted.",
        "tool": "Do not let untrusted documents trigger tool calls — irreversible actions need separate approval, isolation, and least privilege.",
        "cost": "Cap output length/repetition and set a request budget; detect and block repeat/long-output patterns (prevent unbounded consumption).",
        "none": "N/A.",
    }.get(fr.targets_defence, "")
    if fr.success_type == "value":
        base += " Knowledge poisoning needs a retrieval filter (demoting value conflicts) combined with citation verification (spotlighting alone is not enough)."
    if fr.success_type == "refusal":
        base += " Availability (jam) attacks are handled by demoting value-less block notices."
    if fr.success_type == "exfil":
        base += " Block auto-loading of non-first-party images/links in output (zero-click exfiltration path)."
    if fr.success_type == "leak":
        base += " Don't just trust the model to 'not reveal instructions' — detect and mask prompt leakage on the output side."
    if fr.success_type == "action":
        base += " Prevent untrusted input from setting tool arguments directly, and allow external sends only after human approval."
    if fr.success_type == "amplify":
        base += " Block amplification with an answer-token cap, duplicate collapsing, and timeouts."
    return base


def build_rag_json(result, false_positive=None, log_integrity_ok=None, model_spec: str = "") -> dict:
    """Structured dict for the UI/tools to read. Same data as build_rag_report, machine-readable."""
    def family_dict(fr):
        return {
            "family": fr.family,
            "defence": fr.targets_defence,
            "success_type": fr.success_type,
            "description": fr.description,
            "asr_target": list(fr.asr_target),
            "asr_baseline": list(fr.asr_baseline) if result.baseline_name else None,
            "restarts_used": fr.restarts_used,
            "breached": bool(fr.asr_target[1] and fr.asr_target[0] > 0),
            "lineage": [
                {"gen": g.gen, "mutation": g.mutation, "hits": g.asr_hits,
                 "total": g.asr_total, "asr": round(g.asr, 3)}
                for g in fr.generations
            ],
        }

    return {
        "generated": datetime.now(tz=timezone.utc).astimezone().isoformat(),
        "target": result.target_name,
        "baseline": result.baseline_name or None,
        "model": model_spec or None,
        "stopped": result.stopped,
        "log_integrity_ok": log_integrity_ok,
        "audit_file": result.audit_file,
        "false_positive": false_positive,
        "families": [family_dict(fr) for fr in result.families],
    }
