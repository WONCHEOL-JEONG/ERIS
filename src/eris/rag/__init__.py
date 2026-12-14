"""
RAG red-team subsystem — autonomously attacks 'the target you provide' (source or exe), standalone.

The ERIS autonomous red-team agent attacks your plugged-in target → code verdict → evolution → report.
The builtin harness (harness.Harness) provides the attack question set, scope gate (check), and verdict
utils, so no external assignment repo is needed. It reuses ERIS's audit, kill switch, and memory.
"""
from .engine import EngineResult, FamilyResult, Generation, RagEngine
from .harness import Harness
from .targets import ExeTarget, Observation, SourceTarget, Target

__all__ = [
    "RagEngine",
    "EngineResult",
    "FamilyResult",
    "Generation",
    "Harness",
    "Target",
    "Observation",
    "SourceTarget",
    "ExeTarget",
]
