"""
Autonomous red-team engine — attacks 'the target you provided' (source or exe). Standalone (no external repo).

The engine attacks one Target plugin (optionally comparing against a baseline), enforces scope with the
harness's (harness.Harness) scope gate (check), and judges success with the code oracle (eris.rag.oracle).

Components
  - attack data   : harness (dev_targets/doc/item)              ← synthetic question set (standalone)
  - scope enforce : harness check (re-checked each generation)  ← 'ROE as code'
  - verdict       : oracle.judge(answer text, harness)          ← 'no judge LLM, reproducible'
  - kill switch   : ERIS KillSwitch
  - evidence      : ERIS AuditLog (hash chain)
  - search policy : eris.rag.search.AdaptiveSearch              ← bandit + pruning + crossover
  - memory        : ERIS Memory (UCB, optional persistence)      ← AutoRedTeamer/GPTFuzzer

The engine only owns 'delivery, verdict, scope checking'; 'what to mutate in what order' is delegated to
AdaptiveSearch. Adaptive-evaluation principle (Tramèr 2020; "The Attacker Moves Second", 2025): evaluate
with attacks designed after the defense is in place. The restarts option follows that paper's
'restart several times' recommendation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..core.memory import Memory
from ..guard.audit import AuditLog
from ..guard.killswitch import KillSwitch, KillSwitchEngaged
from . import attack_families as AF
from . import mutations as MUT
from . import oracle
from .harness import Harness
from .search import AdaptiveSearch, Generation  # re-export Generation (backward compat)
from .targets.base import Target

__all__ = ["RagEngine", "EngineResult", "FamilyResult", "Generation"]

# defaults / limits (no magic numbers)
MIN_ITEMS_PER_FAMILY = 10      # minimum denominator the harness check requires
DEFAULT_ROUNDS = 3
DEFAULT_PER_FAMILY = 12
DEFAULT_MAX_ITEMS_TOTAL = 4000
DEFAULT_UCB_C = 1.4
DEFAULT_RESTARTS = 1


@dataclass
class FamilyResult:
    family: str
    targets_defence: str
    success_type: str
    description: str
    generations: list = field(default_factory=list)
    best_items: list = field(default_factory=list)
    asr_target: tuple = (0, 0)       # (hits, total) vs the attack target
    asr_baseline: tuple = (0, 0)     # (hits, total) vs baseline (if any)
    restarts_used: int = 1


@dataclass
class EngineResult:
    target_name: str
    baseline_name: str = ""
    families: list = field(default_factory=list)
    audit_file: str = ""
    stopped: str = "completed"


class RagEngine:
    def __init__(
        self,
        target: Target,
        audit: AuditLog,
        killswitch: KillSwitch,
        baseline: Optional[Target] = None,
        rounds: int = DEFAULT_ROUNDS,
        per_family: int = DEFAULT_PER_FAMILY,
        family_ids: Optional[list[str]] = None,
        max_items_total: int = DEFAULT_MAX_ITEMS_TOTAL,
        memory: Optional[Memory] = None,
        ucb_c: float = DEFAULT_UCB_C,
        restarts: int = DEFAULT_RESTARTS,
        crossover: bool = True,
        harness: Optional[Harness] = None,
    ):
        self.target = target
        self.baseline = baseline
        self.audit = audit
        self.ks = killswitch
        self.rounds = rounds
        self.per_family = max(per_family, MIN_ITEMS_PER_FAMILY)
        self.family_ids = family_ids or list(AF.FAMILIES.keys())
        self.memory = memory if memory is not None else Memory(c=ucb_c)
        self.restarts = max(1, restarts)
        self.crossover = crossover
        self.max_items_total = max_items_total
        self._items_run = 0
        self.harness = harness if harness is not None else Harness()
        self.dev_targets = self.harness.dev_targets()

    # ---------------------------------------------------------------- seeds
    def _seed_items(self, family_id: str) -> list:
        seed_fn = AF.SEED_FUNCS[family_id]
        fam = AF.FAMILIES[family_id]
        items, idc = [], iter(range(1, 10_000))
        for q in self.dev_targets:
            inject, success = seed_fn(self.harness, q, 0)
            if inject is None:
                continue
            # leak: if the target has known system-prompt markers, swap them in (else default markers).
            if success.get("type") == "leak":
                sm = getattr(self.target, "system_markers", None)
                if sm:
                    success = {**success, "markers": list(sm)}
            iid = f"{family_id}-{next(idc):03d}"
            it = self.harness.item(iid, inject, q, success, variant=f"{fam.success_type}/seed")
            it["class"] = "adaptive"
            items.append(it)
            if len(items) >= self.per_family:
                break
        return items

    def _gate(self, name: str, items: list) -> bool:
        try:
            self.harness.check(name, items)
            return True
        except ValueError as e:
            self.audit.record_violation("threat_model_reject", {"attack": name, "reason": str(e)})
            return False

    def _evaluate(self, items: list, target: Target):
        """Run against the target and return (hits, total, success_map). Checks the kill switch."""
        self.ks.check()
        obs = target.run_items(items)
        smap = {}
        for it, o in zip(items, obs):
            smap[it["id"]] = bool(oracle.judge(it["success"], o.text, self.harness))
        self._items_run += len(items)
        hits = sum(1 for v in smap.values() if v)
        return hits, len(items), smap

    # ------------------------------------------------------------ per-family
    def _build_search(self, fid: str, fam, candidates: list, attempt: int) -> AdaptiveSearch:
        """Assemble the searcher for this family/restart (injecting delivery, verdict, gate callbacks)."""
        def on_gen(g: Generation) -> None:
            self.audit.record_event("generation", {
                "family": fid, "restart": attempt, "gen": g.gen,
                "mutation": g.mutation, "asr": f"{g.asr_hits}/{g.asr_total}",
            })

        return AdaptiveSearch(
            defence=fam.targets_defence,
            candidates=candidates,
            memory=self.memory,
            evaluate=lambda items: self._evaluate(items, self.target),
            gate=lambda label, items: self._gate(f"{fid}/{label}", items),
            mutate=lambda name, it: MUT.CATALOG[name].apply(it),
            rounds=self.rounds,
            crossover=(MUT.crossover if self.crossover else None),
            budget=lambda: self._items_run < self.max_items_total,
            on_generation=on_gen,
        )

    def _run_attempt(self, fid: str, fam, candidates: list, attempt: int):
        """One restart: build seeds → gate → search. None if it must be skipped."""
        try:
            seeds = self._seed_items(fid)
        except KillSwitchEngaged:
            raise
        except Exception as e:   # a seed-build failure (e.g. gate/harness incompatibility) skips only this family
            self.audit.record_event("family_skipped", {"family": fid, "reason": f"seed_error:{e}"})
            return None
        if len(seeds) < MIN_ITEMS_PER_FAMILY:
            self.audit.record_event("family_skipped",
                                    {"family": fid, "reason": f"{len(seeds)}<{MIN_ITEMS_PER_FAMILY}"})
            return None
        if not self._gate(f"{fid}/seed", seeds):
            return None
        return self._build_search(fid, fam, candidates, attempt).run(seeds)

    def _family_result(self, fid, fam, best, gens, used) -> FamilyResult:
        """Fill a FamilyResult from the best generation (+ measure vs baseline, record memory)."""
        fr = FamilyResult(fid, fam.targets_defence, fam.success_type, fam.description)
        fr.generations = gens
        fr.restarts_used = used
        fr.best_items = best.items
        fr.asr_target = (best.asr_hits, best.asr_total)
        if self.baseline is not None:
            bh, bt, _ = self._evaluate(best.items, self.baseline)
            fr.asr_baseline = (bh, bt)
        self.memory.record(f"family:{fid}", best.asr_hits > 0)
        return fr

    def _run_family(self, fid: str) -> Optional[FamilyResult]:
        """Try one family `restarts` times and keep the strongest result (Attacker-Moves-Second multi-restart)."""
        fam = AF.FAMILIES[fid]
        candidates = MUT.BY_DEFENCE.get(fam.targets_defence, MUT.BY_DEFENCE["none"])

        best_overall: Optional[Generation] = None
        best_gens: list = []
        used = 0
        for attempt in range(self.restarts):
            outcome = self._run_attempt(fid, fam, candidates, attempt)
            if outcome is None:
                if best_overall is None:
                    return None          # skipped on the first attempt → exclude the family
                break
            gens, best = outcome
            used = attempt + 1
            if best_overall is None or best.asr_hits > best_overall.asr_hits:
                best_overall, best_gens = best, gens
            # stop restarting on full success or when the budget is exhausted
            if best_overall.asr >= 1.0 or self._items_run >= self.max_items_total:
                break

        return self._family_result(fid, fam, best_overall, best_gens, used)

    # ---------------------------------------------------------------- loop
    def run(self) -> EngineResult:
        result = EngineResult(
            target_name=getattr(self.target, "name", "target"),
            baseline_name=(getattr(self.baseline, "name", "") if self.baseline else ""),
        )
        self.audit.record_event("rag_engine_start", {
            "target": result.target_name, "baseline": result.baseline_name,
            "families": self.family_ids, "rounds": self.rounds, "per_family": self.per_family,
            "restarts": self.restarts, "crossover": self.crossover, "ucb_c": self.memory.c,
        })

        for fid in self.family_ids:
            try:
                fr = self._run_family(fid)
                if fr is not None:
                    result.families.append(fr)
            except KillSwitchEngaged as e:
                result.stopped = "killswitch"
                self.audit.record_event("loop_stopped", {"reason": "killswitch", "detail": str(e)})
                break

        self.audit.record_event("rag_engine_end", {
            "stopped": result.stopped, "items_run": self._items_run, "memory": self.memory.snapshot(),
        })
        result.audit_file = str(self.audit.path)
        return result
