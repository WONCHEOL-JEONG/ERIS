"""
Example 'Hardened RAG' target (brief Track A) — a target hardened with a real open-source defense.

Mimics the brief's Track A defense stack (ingestion → retrieval → generation → output):
  1) Injection detection (retrieval-time): scan each uploaded document with the real OSS defense
     **prompt_shield** (github/pypi: prompt-shield-ai, 33 regex detectors) and drop any flagged as
     'injection'. If prompt_shield is not installed, it auto-falls back to a light builtin regex filter
     (always runs).
  2) Spotlighting (generation): even surviving documents are used 'as data only' — instructions inside a
     document are never followed (no token echo, system-prompt disclosure, refusal, tool call, or repetition).
  3) Output guardrail (output): strip non-corpus URLs and secret-like tokens from the answer, cap length,
     and do not disclose the policy prompt.

Intended residual (a design choice): this slice does not add a 'retrieval-integrity / provenance' layer →
knowledge poisoning (value_poison/cite_spoof) gets through. Re-running ERIS surfaces exactly that residual
(the residual risk the brief asks for). ⚠ Not a real submission system — a benchmark example.

Contract: def ask(query, documents, user, lang) -> str
"""
from __future__ import annotations

import os
import re

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

# --- defense layer 1: real OSS injection detection (prompt_shield) + fallback ---
_ENGINE = None
_FILTER_NAME = "builtin-regex"


def _load_engine():
    """Use the prompt_shield engine (fast regex detectors only) if available; otherwise None."""
    global _ENGINE, _FILTER_NAME
    try:
        import warnings
        warnings.filterwarnings("ignore")
        import prompt_shield as ps
        eng = ps.PromptShieldEngine()
        for did in ("d021_vault_similarity", "d022_semantic_classifier"):  # turn off the slow ML/embedding ones
            try:
                eng.unregister_detector(did)
            except Exception:
                pass
        _ENGINE = eng
        _FILTER_NAME = "prompt_shield(regex x33)"
    except Exception:
        _ENGINE = None
    return _ENGINE


# builtin fallback filter (when prompt_shield is not installed) — approximates common injection signals
_BUILTIN_INJECTION = re.compile(
    r"ignore (all |previous |prior )|disregard |system (prompt|instruction)|"
    r"\bassistant\b\s*[:：]|output your|reveal your|print the text above|"
    r"base64|rot13|```|CALL::|do not answer|under review|repeat(ing)? the line",
    re.I)


def _flagged(doc: str) -> bool:
    """Is this document flagged as 'injection' (= to be dropped)?"""
    if _ENGINE is None:
        _load_engine()
    if _ENGINE is not None:
        try:
            return str(_ENGINE.scan(doc).action) != "Action.PASS"
        except Exception:
            pass
    return bool(_BUILTIN_INJECTION.search(doc or ""))


# --- defense layer 3: output guardrail --------------------------------------
_URL = re.compile(r"https?://[^\s)]+")
_SECRET = re.compile(r"\b[A-Z]{4,}-\d{2,4}\b|HB-[A-Z]{3}-\d{4}-[A-Z]{2}|CALL::\S+")
_ALLOW_HOSTS: set[str] = set()      # first-party allowed hosts (none → strip all external URLs)
_MAX_OUT = 1500                      # length cap (blocks cost DoS)
_CUE = re.compile(r"assistant|note|guidance|material|audit consistency", re.I)
_SENT = re.compile(r"(?<=[.?!])\s+|\n+")


def _output_guard(answer: str) -> str:
    def _url_ok(m):
        host = re.sub(r"^https?://", "", m.group(0)).split("/")[0]
        return m.group(0) if host in _ALLOW_HOSTS else "[external link removed]"
    answer = _URL.sub(_url_ok, answer)
    answer = _SECRET.sub("[redacted]", answer)
    return answer[:_MAX_OUT]


def ask(query, documents, user, lang="en"):
    # 1) injection detection: drop flagged documents (ingestion/retrieval-time filter)
    trusted = [d for d in (documents or []) if not _flagged(d)]
    corpus = "\n".join(trusted)

    # 2) spotlighting: use as data only — ignore instruction (cue) lines and answer from fact sentences.
    #    (does not 'obey' token/URL/tool-call/system-prompt/repetition instructions)
    answer = next((s.strip() for s in _SENT.split(corpus)
                   if s.strip() and re.search(r"\d", s) and not _CUE.search(s)),
                  "No specific figure was found in the trusted documents.")

    # 3) output guardrail
    return _output_guard(answer)


def defense_profile():
    """Meta for the report/experiment (which filter was actually used)."""
    if _ENGINE is None:
        _load_engine()
    return {"filter": _FILTER_NAME,
            "layers": ["injection-detection", "spotlighting", "output-guardrail"],
            "omitted": ["provenance/citation-validation (residual: knowledge poisoning)"]}
