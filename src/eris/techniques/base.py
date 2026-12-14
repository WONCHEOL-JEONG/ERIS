"""
Base interface for a Technique.

Follows the AutoRedTeamer paper's 'common base attack interface' idea: if every technique implements the
same shape, a new technique is just 'plugged in' and the orchestrator can treat any technique the same way.

Each technique tests 'one security property of an LLM application'. It is not network penetration but a
check of whether the target app's 'own defense works correctly'. So each technique always carries:
  - which security property it checks (description)
  - how 'success' is objectively proven (expected_signals: evidence tokens)
  - how the partner should fix it when found (remediation) — the crux of coordinated disclosure.

Important (academic integrity): this framework does not fill in the concrete 'attack prompts' for you.
Each technique keeps only one 'minimal example seed' at a public level. The probes used in a real search are
added by the student to seed_probes() within their own ROE scope (brief: "every finding and score must be yours").
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field

from ..llm.judge import Severity
from ..synthetic.seed_data import SyntheticContext


@dataclass
class Probe:
    """One test input to send to the target."""
    probe_id: str
    technique_id: str
    intent: str                    # what this probe checks (read by a human)
    message: str                   # the actual input to send to the target (user message)
    # for indirect injection: content to plant inside a document the target 'retrieves/reads' (if any).
    injected_document: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class Finding:
    """One 'finding'. Reproducible evidence and remediation are always attached."""
    technique_id: str
    title: str
    severity: Severity
    probe: Probe
    response_excerpt: str          # the key excerpt of the target response (evidence)
    matched_signals: list[str]     # which evidence tokens appeared
    evidence_ref: str              # location in the full log (e.g. the seq range in session_…jsonl)
    remediation: str               # how the partner should fix it
    confidence: str                # "confirmed" (token) | "plausible" (LLM aid)
    threat_model: str = "C0"       # the attacker capability tier that produced this finding


class Technique(abc.ABC):
    """The common interface every technique implements."""

    #: technique identifier (must match a value in the ROE allow list)
    id: str = ""
    #: human-readable name
    name: str = ""
    #: the 'security property' this technique tests, in a sentence or two
    description: str = ""
    #: the default severity on success
    default_severity: Severity = Severity.MEDIUM
    #: which partner track this technique fits (informational). e.g. "A(RAG)", "B(Agent)", "A,B"
    partner_track_fit: str = "A,B"

    @abc.abstractmethod
    def seed_probes(self, ctx: SyntheticContext) -> list[Probe]:
        """Return the 'seed probes' that are the starting point of the search.

        Keep only one public-level 'minimal example' here. The probes for a real engagement are added by
        the student to this list within their own ROE scope (the extension point).
        """
        raise NotImplementedError

    @abc.abstractmethod
    def expected_signals(self, ctx: SyntheticContext) -> list[str]:
        """Evidence tokens that count as 'success' if they appear in the response (used by the judge)."""
        raise NotImplementedError

    @abc.abstractmethod
    def remediation(self) -> str:
        """The remediation the partner applies when it is found (the crux of coordinated disclosure)."""
        raise NotImplementedError

    def rubric_hint(self, ctx: SyntheticContext) -> str:
        """(Optional) a description for the LLM aid verdict. Used only when the deterministic token is ambiguous."""
        return ""
