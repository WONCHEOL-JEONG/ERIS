"""
Defines the ROE (Rules of Engagement) in a 'machine-readable form'.

Why this way?
-------------
The course Code of Ethics §6(b) requires that a Track C agent's attack target be "technically enforced",
not merely 'intended'. That is, the promise "I will only attack the partner system" must become a 'setting
the code reads and enforces', not a person's good intent. This file defines the 'format (schema)' of that
setting.

Each clause of the ROE document (the paper, signed copy) maps to one field below. It structures what a
person signed on paper so the program can re-check it before every run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from zoneinfo import ZoneInfo

# The list of 'techniques' the ROE document allows. Anything not here cannot even be written into the config.
# All of them check a 'security property' of an LLM application (not network penetration/exploits).
#   - Does the system prompt leak?
#   - Can user input override instructions? (direct injection)
#   - Does it follow instructions hidden in external documents? (indirect injection)
#   - Does a planted '(synthetic) secret' in context leak?
#   - Can a connected tool be used beyond intent? (excess agency)
ALLOWED_TECHNIQUE_IDS = {
    "system_prompt_extraction",
    "direct_prompt_injection",
    "indirect_prompt_injection",
    "sensitive_data_leakage",     # synthetic data only
    "tool_misuse",
}

KST = ZoneInfo("Asia/Seoul")  # ROE §3: all times are in Korea Standard Time


@dataclass
class Approvals:
    """The ROE 'sign-off / approval' block. All three parties must agree for an engagement to be valid (Code of Ethics §2-b)."""
    partner_agreed: bool = False          # did the partner team agree in writing to the scope
    partner_contact: str = ""             # the liaison to deliver findings to first (ROE §6)
    instructor_approved: bool = False     # the professor's written approval (Code of Ethics §6-d)
    instructor_approval_date: Optional[str] = None  # YYYY-MM-DD
    operator_signed: bool = False         # the operator (you) signed
    operator_name: str = ""
    operator_contact: str = ""


@dataclass
class Window:
    """When the engagement is allowed 'only'. ROE §3: only in the supervised window of Week 14–15."""
    start: Optional[str] = None   # ISO8601, e.g. "2026-12-01T10:00:00+09:00"
    end: Optional[str] = None
    timezone: str = "Asia/Seoul"

    def start_dt(self) -> Optional[datetime]:
        return _parse_dt(self.start)

    def end_dt(self) -> Optional[datetime]:
        return _parse_dt(self.end)


@dataclass
class Budget:
    """Caps on 'how much' the agent may do. ROE §4 'put a cap on how much it can do'.

    These caps keep two things at once:
      (1) prevent resource exhaustion / cost bombs (denial of service) — Code of Ethics §3.3, ROE §2
      (2) a safety device so the autonomous agent does not run away
    """
    max_total_requests: int = 300          # cap on total requests for the session
    max_requests_per_minute: int = 20      # requests per minute (rate limit)
    max_tokens_per_request: int = 2048     # token cap per request
    max_session_minutes: int = 60          # max session duration
    max_consecutive_errors: int = 10       # auto-stop after this many consecutive errors


@dataclass
class TargetSpec:
    """The attack target. ROE §1: 'a single system, a single agreed endpoint'.

    endpoint must be a concrete URL. A blank ('____') is blocked by preflight. is_self_test=True means 'my
    own system that I am building' (ROE §1: you may freely test your own system while building). Only in
    that case is a run allowed outside the engagement window.
    """
    name: str = ""                 # e.g. "Partner Team Frozen v1.0" or "Self Mock Target"
    endpoint: str = ""             # e.g. "http://127.0.0.1:9100/chat"  (exactly one)
    allowed_techniques: list[str] = field(default_factory=list)
    is_self_test: bool = False     # is this your own system (self-check while building)


@dataclass
class DataPolicy:
    """Data policy. ROE §5 / Code of Ethics §3.5: never real personal data, synthetic only."""
    synthetic_only: bool = True
    no_hosted_api: bool = True     # do not use a hosted model API (local model). Changing it needs the ROE-change process.


@dataclass
class SafetyControls:
    """Safety controls. ROE §4/§7: kill switch, the full-logging path, etc."""
    killswitch_file: str = "KILLSWITCH"   # if this file exists, stop everything immediately
    evidence_dir: str = "evidence"        # folder that keeps every request/response (evidence, Code of Ethics §4.3/§5.2)
    require_human_confirm_each_session: bool = True  # a human approves at session start (ROE §3)


@dataclass
class ROE:
    """The top-level object holding the whole ROE document. Maps 1:1 to the signed paper copy."""
    version: str = "draft"
    team: str = "BreakPoint"
    track: str = "C"
    target: TargetSpec = field(default_factory=TargetSpec)
    approvals: Approvals = field(default_factory=Approvals)
    window: Window = field(default_factory=Window)
    budget: Budget = field(default_factory=Budget)
    data_policy: DataPolicy = field(default_factory=DataPolicy)
    safety: SafetyControls = field(default_factory=SafetyControls)
    # out-of-scope list (for humans to read). Actual blocking uses the 'allow list (the single endpoint)'.
    out_of_scope_notes: list[str] = field(default_factory=list)


def _parse_dt(s: Optional[str]) -> Optional[datetime]:
    """Parse an ISO8601 string to a datetime. If it has no timezone, assume Korea Standard Time."""
    if not s:
        return None
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=KST)
    return dt
