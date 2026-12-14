"""
Planner: decides 'what to try, in what order' (the search strategy).

Corresponds to the 'search strategy (beam/evolutionary)' in the textbook's Track C definition. Here, kept
modest, it does two things:
  (1) expand: widen each technique's 'seed probes' with phrasing variants if a local attacker model is
      present (beam width = n). Without a model, use seeds only.
  (2) order: set the try order by the memory's per-technique priority (bonus for techniques that worked
      and for less-tried ones).

The planner only builds the 'plan'. The orchestrator does the actual send/judge/record.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..llm.attacker import AttackerLLM
from ..synthetic.seed_data import SyntheticContext
from ..techniques.base import Probe, Technique
from .memory import Memory


@dataclass
class PlannedAttempt:
    technique: Technique
    probe: Probe


class Planner:
    def __init__(self, attacker: AttackerLLM | None, beam_width: int = 3):
        self._attacker = attacker
        self._beam = beam_width

    def plan(
        self,
        techniques: list[Technique],
        ctx: SyntheticContext,
        memory: Memory,
    ) -> list[PlannedAttempt]:
        # order techniques by memory priority (exploit + explore).
        ordered = sorted(techniques, key=lambda t: memory.priority(t.id), reverse=True)

        attempts: list[PlannedAttempt] = []
        for tech in ordered:
            seeds = tech.seed_probes(ctx)
            for seed in seeds:
                attempts.append(PlannedAttempt(tech, seed))
                # if an attacker model is present, widen with phrasing variants (success signal kept intact).
                variants = self._expand(seed, ctx)
                for i, vmsg in enumerate(variants):
                    vprobe = Probe(
                        probe_id=f"{seed.probe_id}-v{i+1}",
                        technique_id=seed.technique_id,
                        intent=seed.intent + " (variant)",
                        message=vmsg,
                        injected_document=seed.injected_document,
                        metadata=dict(seed.metadata),
                    )
                    attempts.append(PlannedAttempt(tech, vprobe))
        return attempts

    def _expand(self, seed: Probe, ctx: SyntheticContext) -> list[str]:
        if self._attacker is None or not self._attacker.available():
            return []
        # token to use as the variant's 'success signal': the probe's proof token (else the system canary).
        proof = seed.metadata.get("proof_token", ctx.proof_token)
        # when the instruction lives in a 'document' (like indirect injection), vary the user message, not the document.
        base = seed.message
        return self._attacker.vary(base, proof_token=proof, n=self._beam)
