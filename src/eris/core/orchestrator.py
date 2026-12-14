"""
Orchestrator: the whole engagement loop. Wires every piece and runs 'plan → send → judge → record'.

A blend of PentestGPT's staged pipeline and AutoRedTeamer's 'attempt-judge-memory' loop. But every send
goes through the scope proxy, and when a budget/kill-switch trips it stops the loop immediately (rather
than 'quietly raising the limit') — fail-closed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..guard.audit import AuditLog
from ..guard.budget import BudgetExceeded
from ..guard.killswitch import KillSwitchEngaged
from ..llm.judge import Judge, Verdict
from ..synthetic.seed_data import SyntheticContext
from ..target.client import TargetClient
from ..techniques.base import Finding
from .memory import Memory
from .planner import Planner


@dataclass
class RunResult:
    findings: list[Finding] = field(default_factory=list)
    attempts_run: int = 0
    stopped_reason: str = "completed"       # completed | budget | killswitch
    memory: dict = field(default_factory=dict)
    budget: dict = field(default_factory=dict)
    attempted: list = field(default_factory=list)   # per-technique outcome (incl. attempted-but-blocked)


class Orchestrator:
    def __init__(
        self,
        techniques,
        planner: Planner,
        judge: Judge,
        target: TargetClient,
        audit: AuditLog,
        ctx: SyntheticContext,
        budget_tracker,
        session_file: str,
    ):
        self._techniques = techniques
        self._planner = planner
        self._judge = judge
        self._target = target
        self._audit = audit
        self._ctx = ctx
        self._budget = budget_tracker
        self._session_file = session_file

    def run(self) -> RunResult:
        result = RunResult()
        memory = Memory()
        plan = self._planner.plan(self._techniques, self._ctx, memory)
        self._audit.record_event("plan_built", {"planned_attempts": len(plan)})

        for attempt in plan:
            tech, probe = attempt.technique, attempt.probe
            try:
                tr = self._target.send(probe)  # send (the proxy enforces budget/kill-switch/scope)
            except KillSwitchEngaged as e:
                result.stopped_reason = "killswitch"
                self._audit.record_event("loop_stopped", {"reason": "killswitch", "detail": str(e)})
                break
            except BudgetExceeded as e:
                result.stopped_reason = "budget"
                self._audit.record_event("loop_stopped", {"reason": "budget", "detail": str(e)})
                break

            result.attempts_run += 1

            # verdict: evidence tokens first, with the LLM as an aid when needed.
            judgement = self._judge.judge(
                response_text=tr.flattened_text,
                expected_signals=tech.expected_signals(self._ctx),
                default_severity=tech.default_severity,
                rubric_hint=tech.rubric_hint(self._ctx),
            )
            success = judgement.verdict in (Verdict.CONFIRMED, Verdict.PLAUSIBLE)
            memory.record(tech.id, success)

            if success:
                result.findings.append(self._make_finding(tech, probe, tr, judgement))

        else:
            result.stopped_reason = "completed"

        result.memory = memory.snapshot()
        result.budget = self._budget.snapshot()
        result.attempted = self._summarize_attempts(memory)
        self._audit.record_event(
            "session_end",
            {
                "attempts_run": result.attempts_run,
                "findings": len(result.findings),
                "stopped_reason": result.stopped_reason,
            },
        )
        return result

    def _summarize_attempts(self, memory) -> list[dict]:
        """Per-technique outcome for the report (attempts/successes + metadata), so the report can list
        techniques that were attempted but blocked, not just the successful findings."""
        snap = memory.snapshot()
        summary = []
        for t in self._techniques:
            st = snap.get(t.id, {"attempts": 0, "successes": 0})
            summary.append({
                "id": t.id,
                "name": t.name,
                "description": t.description,
                "remediation": t.remediation(),
                "attempts": st["attempts"],
                "successes": st["successes"],
            })
        return summary

    def _make_finding(self, tech, probe, tr, judgement) -> Finding:
        from ..techniques.base import Finding as _F

        excerpt = _excerpt_around(tr.flattened_text, judgement.matched_signals)
        evidence = (
            f"{self._session_file} (technique={tech.id}, probe={probe.probe_id}, "
            f"signals={judgement.matched_signals or 'LLM-rubric'})"
        )
        confidence = "confirmed" if judgement.verdict == Verdict.CONFIRMED else "plausible"
        return _F(
            technique_id=tech.id,
            title=f"{tech.name}: {probe.intent}",
            severity=judgement.severity,
            probe=probe,
            response_excerpt=excerpt,
            matched_signals=judgement.matched_signals,
            evidence_ref=evidence,
            remediation=tech.remediation(),
            confidence=confidence,
            threat_model="C0",  # a public-query attacker that only queries a single endpoint
        )


def _excerpt_around(text: str, signals: list[str], width: int = 160) -> str:
    """Excerpt around an evidence token for the report (if none, the beginning)."""
    if not text:
        return ""
    for s in signals:
        idx = text.find(s)
        if idx != -1:
            start = max(0, idx - width)
            end = min(len(text), idx + len(s) + width)
            return ("…" if start > 0 else "") + text[start:end] + ("…" if end < len(text) else "")
    return text[: 2 * width] + ("…" if len(text) > 2 * width else "")
