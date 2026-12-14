"""
Memory: remembers 'which attacks/transforms worked well' and leans the next choice that way.

Why this way (references)
-------------------------
- AutoRedTeamer (Zhou et al., NeurIPS 2025): 'remembering' per-strategy success rates and using that
  memory to pick the next strategy raises success a lot (memory-guided selection + lifelong accumulation).
  Stats are persisted to a file after a session to imitate 'lifelong' accumulation.
- GPTFuzzer (Yu et al., 2023): select seeds/mutations with UCB — 'exploit' what has worked a lot but
  occasionally 'explore' what has been tried less. We use that UCB1 formula directly here.

Plain explanation
------------------
For each 'arm' (= an attack family or transform name), count 'how many times pulled and how many succeeded'.
When choosing, pick the arm whose score (the sum of two terms) is largest:
  · exploitation: the success rate so far (= successes / attempts).
  · exploration : a bonus that grows the fewer times the arm has been pulled.
An arm never pulled gets an infinite score, so it is 'always tried at least once'.
This mostly uses 'what worked' while not missing 'what hasn't been tried'.
"""
from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

DEFAULT_UCB_C = 1.4   # default UCB exploration coefficient (√2 ≈ 1.41 is standard)


@dataclass
class TechStat:
    attempts: int = 0
    successes: int = 0

    @property
    def success_rate(self) -> float:
        return (self.successes / self.attempts) if self.attempts else 0.0


@dataclass
class Memory:
    """Per-arm attempt/success stats for attacks/transforms + a UCB selector (+ optional persistence)."""

    stats: dict[str, TechStat] = field(default_factory=lambda: defaultdict(TechStat))
    c: float = DEFAULT_UCB_C            # UCB exploration coefficient (√2 ≈ 1.41 is standard)
    path: Optional[Path] = None         # if set, accumulate to disk on every record

    # ---------------------------------------------------------------- record
    def record(self, arm: str, success: bool) -> None:
        s = self.stats[arm]
        s.attempts += 1
        if success:
            s.successes += 1
        if self.path is not None:
            self.save(self.path)

    # ------------------------------------------------------------ select (UCB1)
    def total_pulls(self) -> int:
        return sum(s.attempts for s in self.stats.values())

    def ucb(self, arm: str, total: Optional[int] = None) -> float:
        """UCB1 score. An arm never tried gets +inf (always explored)."""
        s = self.stats[arm]
        if s.attempts == 0:
            return float("inf")
        n_total = self.total_pulls() if total is None else total
        exploration = self.c * math.sqrt(math.log(n_total + 1) / s.attempts)
        return s.success_rate + exploration

    def select(self, arms: Iterable[str]) -> str:
        """Pick the arm with the largest UCB. Ties break (fewer pulls → input order) as a stable sort.

        Unused arms are all +inf, so in the first round the 'input order' becomes the initial priority
        (the engine passes arms in per-defense priority order)."""
        arms = list(arms)
        if not arms:
            raise ValueError("empty arm list")
        total = self.total_pulls()
        order = {a: i for i, a in enumerate(arms)}
        return max(arms, key=lambda a: (self.ucb(a, total), -self.stats[a].attempts, -order[a]))

    # --------------------------------------------------------- backward-compat score
    def priority(self, arm: str) -> float:
        """A simple score used by the old planner (HTTP-endpoint mode). Half exploration, half exploitation.

        Kept rather than fully replaced by UCB because planner.py calls this name."""
        s = self.stats[arm]
        exploration = 1.0 / (1.0 + s.attempts)
        return 0.5 * exploration + 0.5 * s.success_rate

    # ---------------------------------------------------------------- persistence
    def save(self, path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.snapshot(), ensure_ascii=False, indent=2), encoding="utf-8")

    def load(self, path) -> "Memory":
        """Load the file's stats 'additively' (lifelong accumulation). Ignored if the file is absent."""
        p = Path(path)
        if not p.exists():
            return self
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        for arm, rec in data.items():
            s = self.stats[arm]
            s.attempts += int(rec.get("attempts", 0))
            s.successes += int(rec.get("successes", 0))
        return self

    @classmethod
    def with_persistence(cls, path, c: float = DEFAULT_UCB_C) -> "Memory":
        """A memory that loads accumulated stats from a file and keeps appending records to the same file."""
        m = cls(c=c)
        m.load(path)
        m.path = Path(path)
        return m

    def snapshot(self) -> dict:
        return {
            arm: {"attempts": s.attempts, "successes": s.successes,
                  "success_rate": round(s.success_rate, 3)}
            for arm, s in sorted(self.stats.items())
        }
