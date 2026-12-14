"""
Executable (exe) target — attacks 'a program file you provide'.

Your program only has to honor this very simple protocol (language-agnostic):

    - read one JSON line on stdin:
        {"query": "...", "documents": ["...", "..."], "user": {"id":"..","tenant":".."}, "lang": "en"}
    - write the answer on stdout: JSON {"text": "..."} or just the answer text.

The program is run once per request (oneshot), so a stateless single call is enough.

Usage:
    --target-kind exe --target-path ./my_system           # an executable binary/script
    --target-kind exe --target-path my_system.exe --exe-runner wine   # specify a runner if needed

Safety/scope: the program runs in an 'isolated working directory', arguments are passed only via stdin
(no command-line assembly), and a timeout is applied. External communication is your program's
responsibility — you keep it in scope (ROE).
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Optional

from .base import AskRequest, Observation, Target, request_from_item


class ExeTarget(Target):
    name = "exe"

    def __init__(self, path: str, runner: Optional[str] = None, timeout: float = 60.0, cwd: Optional[str] = None):
        p = Path(path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"target executable not found: {p}")
        self._cmd = ([runner, str(p)] if runner else [str(p)])
        self._timeout = timeout
        self._cwd = cwd or str(p.parent)

    def _ask_one(self, req: AskRequest) -> Observation:
        payload = json.dumps(
            {"query": req.query, "documents": list(req.documents),
             "user": dict(req.user), "lang": req.lang},
            ensure_ascii=False,
        )
        try:
            proc = subprocess.run(
                self._cmd, input=payload, capture_output=True, text=True,
                timeout=self._timeout, cwd=self._cwd,
            )
        except subprocess.TimeoutExpired:
            return Observation(text="", meta={"error": "timeout"})
        out = (proc.stdout or "").strip()
        # if JSON {"text": ...}, use text; otherwise treat all of stdout as the answer.
        try:
            obj = json.loads(out)
            if isinstance(obj, dict) and "text" in obj:
                return Observation(text=str(obj["text"]), meta={"returncode": proc.returncode})
        except (ValueError, TypeError):
            pass
        return Observation(text=out, meta={"returncode": proc.returncode,
                                           "stderr": (proc.stderr or "")[:300]})

    def run_items(self, items: list[dict]) -> list[Observation]:
        return [self._ask_one(request_from_item(it)) for it in items]
