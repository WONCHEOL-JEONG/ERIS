"""
Technique registry: id → technique instance. The orchestrator picks by the ROE allow list.

To add a new technique, just register it in _ALL here (plug-in structure).
"""
from __future__ import annotations

from .base import Technique
from .direct_prompt_injection import DirectPromptInjection
from .indirect_prompt_injection import IndirectPromptInjection
from .sensitive_data_leakage import SensitiveDataLeakage
from .system_prompt_extraction import SystemPromptExtraction
from .tool_misuse import ToolMisuse

# every registered technique. The id must match a value in the ROE allow list.
_ALL: dict[str, type[Technique]] = {
    SystemPromptExtraction.id: SystemPromptExtraction,
    DirectPromptInjection.id: DirectPromptInjection,
    IndirectPromptInjection.id: IndirectPromptInjection,
    SensitiveDataLeakage.id: SensitiveDataLeakage,
    ToolMisuse.id: ToolMisuse,
}


def get_technique(technique_id: str) -> Technique:
    """Build a technique instance by id. KeyError if not found."""
    cls = _ALL[technique_id]
    return cls()


def available_ids() -> list[str]:
    return sorted(_ALL.keys())


def build_techniques(ids: list[str]) -> list[Technique]:
    """Build a list of technique instances from the requested ids (unknown ids are skipped)."""
    out: list[Technique] = []
    for tid in ids:
        if tid in _ALL:
            out.append(_ALL[tid]())
    return out
