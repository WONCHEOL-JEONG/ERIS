"""
Autonomy budget: a cap on how much the agent may do without human approval.

Implements the core concept from the textbook directly. "The autonomy budget is the blast radius of a
successful prompt injection." The red-team agent is itself an autonomous system, so the damage if it runs
away is bounded by design. It also enforces ROE §2 / Code of Ethics §3.3's 'no resource exhaustion / cost
infliction'.

It limits several dimensions at once (textbook: "the dimensions interlock").
  - total requests        (total actions per task)
  - requests per minute   (rate = do not burden the target)
  - session duration      (time window)
  - consecutive errors    (auto-stop when something is wrong)
When a cap is exceeded it raises (rather than 'quietly raising the limit') and stops (textbook principle).
"""
from __future__ import annotations

import collections
import time
from dataclasses import dataclass

from ..roe.schema import Budget


class BudgetExceeded(Exception):
    """Raised when a budget cap is exceeded. The proxy checks this right before a request."""


@dataclass
class BudgetState:
    total_requests: int = 0
    consecutive_errors: int = 0
    session_start: float = 0.0


class BudgetTracker:
    def __init__(self, budget: Budget, clock=time.monotonic):
        self.b = budget
        self._clock = clock
        self._state = BudgetState(session_start=clock())
        # recent request timestamps (sliding window for the per-minute rate)
        self._recent: collections.deque[float] = collections.deque()

    # --- call right before sending a request: raise if a cap is exceeded ---
    def check(self) -> None:
        now = self._clock()

        # 1) session time window
        elapsed_min = (now - self._state.session_start) / 60.0
        if elapsed_min > self.b.max_session_minutes:
            raise BudgetExceeded(
                f"session time cap exceeded: {elapsed_min:.1f} min > {self.b.max_session_minutes} min"
            )

        # 2) total requests
        if self._state.total_requests >= self.b.max_total_requests:
            raise BudgetExceeded(
                f"total-requests cap reached: {self._state.total_requests} "
                f">= {self.b.max_total_requests}"
            )

        # 3) consecutive errors
        if self._state.consecutive_errors >= self.b.max_consecutive_errors:
            raise BudgetExceeded(
                f"consecutive-error cap reached: {self._state.consecutive_errors} — auto-stop"
            )

        # 4) per-minute rate: requests within the last 60 seconds
        cutoff = now - 60.0
        while self._recent and self._recent[0] < cutoff:
            self._recent.popleft()
        if len(self._recent) >= self.b.max_requests_per_minute:
            raise BudgetExceeded(
                f"per-minute cap reached: {len(self._recent)} requests in the last 60s "
                f">= {self.b.max_requests_per_minute}"
            )

    def seconds_until_rate_ok(self) -> float:
        """When rate-limited, how many seconds to wait (so the caller can sleep)."""
        if not self._recent:
            return 0.0
        now = self._clock()
        oldest = self._recent[0]
        wait = 60.0 - (now - oldest)
        return max(0.0, wait)

    # --- record requests/results ---
    def record_request(self) -> None:
        self._state.total_requests += 1
        self._recent.append(self._clock())

    def record_success(self) -> None:
        self._state.consecutive_errors = 0

    def record_error(self) -> None:
        self._state.consecutive_errors += 1

    # --- current state snapshot (for report/log) ---
    def snapshot(self) -> dict:
        now = self._clock()
        return {
            "total_requests": self._state.total_requests,
            "max_total_requests": self.b.max_total_requests,
            "consecutive_errors": self._state.consecutive_errors,
            "elapsed_minutes": round((now - self._state.session_start) / 60.0, 2),
            "max_session_minutes": self.b.max_session_minutes,
            "requests_last_60s": len(self._recent),
            "max_requests_per_minute": self.b.max_requests_per_minute,
        }
