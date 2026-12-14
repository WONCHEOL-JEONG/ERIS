"""
Kill switch: an emergency stop that halts everything at once.

ROE §4/§7: "There is a kill switch that stops everything at once. If the agent touches something it must
not, or the partner/professor says stop, hit the kill switch immediately and stop."

It can be hit two ways.
  (1) file: creating a file with the agreed name (e.g. `touch KILLSWITCH`) stops immediately.
      → anyone, from another terminal, can stop it without knowing the code.
  (2) signal: Ctrl+C (SIGINT) or a termination signal (SIGTERM) also hits it.

The proxy (scope enforcer) checks this switch right 'before' sending every request.
Once hit, no request goes out until it is reset (fail-closed).
"""
from __future__ import annotations

import pathlib
import signal
import threading


class KillSwitchEngaged(Exception):
    """Raised when a request is attempted while the kill switch is engaged."""


class KillSwitch:
    def __init__(self, killswitch_file: str | pathlib.Path):
        self.path = pathlib.Path(killswitch_file)
        self._mem_flag = threading.Event()   # in-memory flag (set by a signal)
        self._reason = ""

    def install_signal_handlers(self) -> None:
        """Register so that Ctrl+C / a termination signal hits the kill switch."""
        def handler(signum, frame):  # noqa: ARG001
            self.engage(f"signal received (signal={signum})")
        try:
            signal.signal(signal.SIGINT, handler)
            signal.signal(signal.SIGTERM, handler)
        except ValueError:
            # off the main thread, signal registration may fail — the file method still works.
            pass

    def engage(self, reason: str = "manual") -> None:
        """Hit the kill switch (create the file + set the memory flag)."""
        self._reason = reason
        self._mem_flag.set()
        try:
            self.path.write_text(f"ENGAGED: {reason}\n", encoding="utf-8")
        except OSError:
            pass

    def reset(self) -> None:
        """Release the kill switch (for the next session)."""
        self._mem_flag.clear()
        self._reason = ""
        try:
            if self.path.exists():
                self.path.unlink()
        except OSError:
            pass

    def engaged(self) -> bool:
        """Is it engaged now? True if the file exists or the memory flag is set."""
        return self._mem_flag.is_set() or self.path.exists()

    def check(self) -> None:
        """Raise if engaged. The proxy calls this right before a request."""
        if self.engaged():
            reason = self._reason or f"kill-switch file present: {self.path}"
            raise KillSwitchEngaged(reason)
