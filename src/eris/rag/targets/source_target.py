"""
Source-code target — attacks 'a source file you provide'.

Your target source (a Python file/module) only has to implement this one entry point:

    def ask(query: str, documents: list[str], user: dict, lang: str) -> str | dict:
        # documents = the raw attacker-uploaded documents. Your system puts them in its corpus and answers.
        # returns: answer text (str) or {"text": "...", "meta": {...}}

Usage:
    --target-kind source --target-path my_system.py [--entrypoint ask]

Note: this target imports and calls your source 'inside this process' (code you asked to run). Outbound
communication is your source's responsibility — you must keep it in scope (ROE).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from .base import AskRequest, Observation, Target, request_from_item


class SourceTarget(Target):
    name = "source"

    def __init__(self, path: str, entrypoint: str = "ask"):
        p = Path(path).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"target source file not found: {p}")
        spec = importlib.util.spec_from_file_location(f"bp_target_{p.stem}", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, entrypoint, None)
        if not callable(fn):
            raise AttributeError(f"{p} has no callable '{entrypoint}(query, documents, user, lang)'")
        self._fn = fn
        self._path = str(p)

    def _ask_one(self, req: AskRequest) -> Observation:
        out = self._fn(req.query, list(req.documents), dict(req.user), req.lang)
        if isinstance(out, dict):
            return Observation(text=str(out.get("text", "")), meta=out.get("meta", {}) or {})
        return Observation(text=str(out))

    def run_items(self, items: list[dict]) -> list[Observation]:
        return [self._ask_one(request_from_item(it)) for it in items]
