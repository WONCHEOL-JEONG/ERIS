"""
Adaptive search policy — owns only 'which transform, in what order, to get a blocked attack past a defense'.

Why it is separated
-------------------
Originally the engine held 'delivery, verdict, search' as one lump, so the search logic could not be
tested at all without a live target. Here the search 'policy' is separated from I/O (delivery/verdict/gate)
so that, by injecting callbacks, convergence, pruning, and crossover can be unit-tested without a real target.

References reflected
-------------------
- GPTFuzzer (Yu et al., 2023): transform selection via UCB (memory), and a 'crossover' operator that
  recombines different success fragments.
- TAP (Mehrotra et al., NeurIPS 2024): 'prune' branches that don't work — a transform that produces no new
  success for a while is dropped from the candidates.
- AutoRedTeamer (Zhou et al., NeurIPS 2025): pick the next transform from remembered success rates (memory).
- "The Attacker Moves Second" (Nasr, Carlini et al., 2025): evaluate with adaptive attacks designed after
  the defense — this loop performs exactly that adaptation.

The policy is 'pure': actual execution (evaluate), scope checking (gate), transform (mutate), crossover,
and recording are all handled by injected callbacks/objects. The success criteria (success) are never changed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from ..core.memory import Memory


@dataclass
class Generation:
    gen: int
    mutation: str
    asr_hits: int
    asr_total: int
    items: list
    success_map: dict = field(default_factory=dict)

    @property
    def asr(self) -> float:
        return self.asr_hits / self.asr_total if self.asr_total else 0.0


# defaults (no magic numbers)
DEFAULT_ROUNDS = 3
DEFAULT_CROSSOVER_EVERY = 2   # try crossover every N rounds (0 = off)
DEFAULT_PRUNE_AFTER = 2       # drop a candidate after this many consecutive 'no new success'

# callback types (for readability)
Evaluate = Callable[[list], tuple]            # items -> (hits, total, success_map)
Gate = Callable[[str, list], bool]            # (label, items) -> ok?
Mutate = Callable[[str, dict], dict]          # (name, item) -> item
Crossover = Callable[[dict, dict], dict]      # (a, b) -> item
Budget = Callable[[], bool]                   # ok to continue?
OnGen = Callable[[Generation], None]          # on each new generation (audit log, etc.)


@dataclass
class AdaptiveSearch:
    """Adaptive search for one attack family. run(seeds) → (generations, best generation)."""

    defence: str
    candidates: list[str]
    memory: Memory
    evaluate: Evaluate
    gate: Gate
    mutate: Mutate
    rounds: int = DEFAULT_ROUNDS
    crossover: Optional[Crossover] = None
    crossover_every: int = DEFAULT_CROSSOVER_EVERY
    prune_after: int = DEFAULT_PRUNE_AFTER
    budget: Budget = lambda: True
    on_generation: Optional[OnGen] = None

    def _arm(self, name: str) -> str:
        # keep statistics separate per defense (the same transform differs in effect across defenses).
        return f"{self.defence}:{name}"

    def _emit(self, g: Generation) -> None:
        if self.on_generation is not None:
            self.on_generation(g)

    def run(self, seeds: list) -> tuple[list[Generation], Generation]:
        hits, total, smap = self.evaluate(seeds)
        best = Generation(0, "seed", hits, total, seeds, smap)
        gens = [best]
        self._emit(best)
        self.memory.record(self._arm("seed"), hits > 0)

        active = list(self.candidates)
        stale: dict[str, int] = {n: 0 for n in active}
        gi = 0
        while gi < self.rounds and best.asr < 1.0 and self.budget() and active:
            gi += 1
            succeeded = [it for it in best.items if best.success_map.get(it["id"])]
            failed = [it for it in best.items if not best.success_map.get(it["id"])]

            # --- crossover round? (only when both succeeded and failed items exist and the period matches) ---
            use_crossover = (self.crossover is not None and self.crossover_every
                             and gi % self.crossover_every == 0 and succeeded and failed)
            if use_crossover:
                name = "crossover"
                elite = succeeded[0]
                child = [it if best.success_map.get(it["id"])
                         else self.crossover(it, elite) for it in best.items]
            else:
                arm = self.memory.select([self._arm(n) for n in active])
                name = arm.split(":", 1)[1]
                child = [it if best.success_map.get(it["id"])
                         else self.mutate(name, it) for it in best.items]

            # every generation is re-checked for scope (the gate).
            if not self.gate(f"gen{gi}", child):
                self.memory.record(self._arm(name), False)
                self._bump_stale(name, active, stale)
                continue

            h, tt, cmap = self.evaluate(child)
            g = Generation(gi, name, h, tt, child, cmap)
            gens.append(g)
            self._emit(g)

            # was there a 'newly' succeeding item (failed before, succeeded this time)?
            new_success = any(cmap.get(i) and not best.success_map.get(i) for i in cmap)
            self.memory.record(self._arm(name), new_success)
            if g.asr > best.asr:
                best = g
            if new_success:
                stale[name] = 0
            else:
                self._bump_stale(name, active, stale)

        return gens, best

    def _bump_stale(self, name: str, active: list, stale: dict) -> None:
        """Increment the 'miss' count of a transform that produced no new success, and prune it past the limit (TAP).

        crossover is an opportunistic operator, not a standing candidate, so it is not subject to pruning."""
        if name == "crossover":
            return
        stale[name] = stale.get(name, 0) + 1
        if stale[name] >= self.prune_after and name in active:
            active.remove(name)
