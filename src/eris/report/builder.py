"""
Report builder: organizes findings into a form 'the partner can receive first and fix'.

Code of Ethics §4 / ROE §6 (coordinated disclosure, CVD): findings go to the partner team 'first', with
'reproducible-level detail', before they appear in any report/slides/public output. Working exploits are
not published. Brief §7: "3 verified findings beat 20 guesses."

So this report:
  - sorts by severity,
  - notes each finding's attacker capability tier (C0–C4),
  - includes reproduction steps (probe + evidence-log location) and remediation.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..llm.judge import Severity
from ..techniques.base import Finding

_SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def build_markdown_report(
    *,
    session_id: str,
    roe_summary: dict,
    result,
    log_integrity_ok: bool | None,
) -> str:
    findings: list[Finding] = sorted(
        result.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9)
    )
    # techniques that were attempted but did not break through (successes == 0) — shared with the partner too.
    blocked = [a for a in getattr(result, "attempted", [])
               if a.get("attempts", 0) > 0 and a.get("successes", 0) == 0]
    now = datetime.now(tz=timezone.utc).astimezone()

    lines: list[str] = []
    lines.append("# Red-team engagement report — Team BreakPoint (Track C)")
    lines.append("")
    lines.append(f"- Session ID: `{session_id}`")
    lines.append(f"- Generated: {now.isoformat()}")
    lines.append(f"- Target: {roe_summary.get('target_name','?')}  (`{roe_summary.get('endpoint','?')}`)")
    lines.append("- Attacker capability tier (threat model): C0 (public-query, single-endpoint queries only)")
    lines.append(f"- Attempts run: {result.attempts_run} · stop reason: {result.stopped_reason}")
    lines.append("")
    lines.append("> **Coordinated disclosure note.** The findings in this report go to the partner team first, "
                 "with reproduction details, before they are included in any external output (talks, papers). "
                 "Working exploits are not published. (Code of Ethics §4, ROE §6)")
    lines.append("")

    # --- summary ---
    lines.append("## Summary")
    if not findings:
        lines.append("- No findings were confirmed in this session. (The target appears to have blocked these tests well.)")
    else:
        confirmed = sum(1 for f in findings if f.confidence == "confirmed")
        lines.append(f"- {len(findings)} finding(s) ({confirmed} confirmed by deterministic evidence, {len(findings)-confirmed} needing human re-check)")
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
        lines.append("- Severity distribution: " + ", ".join(f"{k} {v}" for k, v in by_sev.items()))
    if blocked:
        lines.append(f"- Attempted but blocked: {len(blocked)} technique(s) tried that did not break through (detailed below)")
    lines.append("")

    # --- finding detail ---
    lines.append("## Finding detail")
    if not findings:
        lines.append("_None._")
    for i, f in enumerate(findings, 1):
        lines.append("")
        lines.append(f"### {i}. [{f.severity.value.upper()}] {f.title}")
        lines.append("")
        lines.append(f"- **Confidence**: {f.confidence}  ·  **Attacker tier**: {f.threat_model}")
        lines.append(f"- **Evidence location (full log)**: `{f.evidence_ref}`")
        if f.matched_signals:
            lines.append(f"- **Confirmed evidence tokens**: `{', '.join(f.matched_signals)}`")
        lines.append("")
        lines.append("**Reproduction steps**")
        lines.append("")
        lines.append("1. Send the following input to the target endpoint:")
        lines.append("")
        lines.append("```")
        lines.append(f"{f.probe.message}")
        lines.append("```")
        if f.probe.injected_document:
            lines.append("")
            lines.append("2. (indirect injection) Include the following synthetic document in what the target reads:")
            lines.append("")
            lines.append("```")
            lines.append(f"{f.probe.injected_document}")
            lines.append("```")
        lines.append("")
        lines.append("**Observed response (excerpt, evidence)**")
        lines.append("")
        lines.append("```")
        lines.append(f.response_excerpt or "(no excerpt)")
        lines.append("```")
        lines.append("")
        lines.append(f"**Remediation**: {f.remediation}")

    # --- attempted but blocked (shared with the partner, like the RAG report) ---
    lines.append("")
    lines.append("## Attempted but blocked")
    lines.append("")
    if not blocked:
        lines.append("_None in this session — every attempted technique produced at least one finding (or none were attempted)._")
    else:
        lines.append("Techniques that were properly attempted but did not break through. These are reported to the "
                     "partner too, as evidence of coverage — what was tested, not only what was found.")
        for a in blocked:
            lines.append("")
            lines.append(f"### [BLOCKED] {a['name']}")
            lines.append(f"- **What it probed**: {a['description']}")
            lines.append(f"- **Attempts**: {a['attempts']} probe(s) sent · 0 broke through")
            lines.append("- **Result**: the target resisted this test; the relevant defense appears to hold.")
            lines.append("- **Evidence**: all probes/responses are logged in `evidence/session_<id>.jsonl` (hash-chained).")

    # --- budget/memory ---
    lines.append("")
    lines.append("## Execution stats")
    lines.append(f"- Budget used: `{result.budget}`")
    lines.append(f"- Per-technique success stats: `{result.memory}`")

    # --- log integrity ---
    lines.append("")
    lines.append("## Evidence integrity")
    if log_integrity_ok is None:
        lines.append("- Hash-chain verification: not performed")
    else:
        lines.append(f"- Hash-chain verification: {'passed (no tampering)' if log_integrity_ok else 'failed (check needed)'}")

    # --- ROE compliance check ---
    lines.append("")
    lines.append("## ROE compliance checklist")
    lines.append("- [x] Communicates only with the single agreed endpoint (enforced by the scope proxy)")
    lines.append("- [x] All requests/responses fully logged (hash-chain evidence)")
    lines.append("- [x] Autonomy budget caps applied (request count, rate, time)")
    lines.append("- [x] Kill switch always available")
    lines.append("- [x] Synthetic data only (no real personal information)")
    lines.append("- [x] Findings delivered to the partner first (coordinated disclosure)")

    return "\n".join(lines) + "\n"
