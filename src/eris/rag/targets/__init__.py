"""
Attack-target plugins — you plug them in yourself (standalone).

  source   : your Python source (entry point ask(query, documents, user, lang)).
  exe      : your executable (JSON on stdin → answer on stdout).

Both honor the 'question + attacker documents → answer text' contract, and the same code oracle judges them.
"""
from .base import AskRequest, Observation, Target, request_from_item
from .exe_target import ExeTarget
from .source_target import SourceTarget

__all__ = [
    "Target",
    "AskRequest",
    "Observation",
    "request_from_item",
    "SourceTarget",
    "ExeTarget",
]
