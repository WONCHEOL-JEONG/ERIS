"""
Preflight gate: checks 'is it OK to run' before every run.

This gate is the project's first safety device. If any one of the conditions below is off, the agent does
not start at all (fail-closed, the 'fail while blocked' principle). It removes the room for a person to
shrug and say "it's probably fine".

Checks (mapped to ROE/Code of Ethics):
  1. Is the target endpoint 'a single, concrete URL'?            (ROE §1)
  2. Are the requested techniques in the ROE allow list?         (ROE §1)
  3. Is it set to use synthetic data only?                       (ROE §5, Code of Ethics §3.5)
  4. Are the professor's written approval + partner agreement + operator signature all present? (Code of Ethics §2-b, §6-d)
  5. Are we inside the engagement window (Week 14–15)?           (ROE §3)
       └ except that 'self-check of your own system (is_self_test)' is allowed outside the window (ROE §1)
  6. Is the kill switch not currently engaged?                   (ROE §4/§7)
"""
from __future__ import annotations

import pathlib
from dataclasses import dataclass
from datetime import datetime

from .schema import ALLOWED_TECHNIQUE_IDS, ROE, KST

# placeholders people commonly leave in YAML blanks. If one remains, treat the ROE as 'incomplete'.
_PLACEHOLDERS = {"", "____", "________", "TBD", "tbd", "<fill>", "FILL_ME", "xxx"}


@dataclass
class PreflightResult:
    ok: bool
    failures: list[str]        # reasons it did not pass (human-readable)
    warnings: list[str]        # things to note that don't block


def run_preflight(
    roe: ROE,
    requested_techniques: list[str],
    now: datetime | None = None,
    base_dir: str | pathlib.Path = ".",
) -> PreflightResult:
    """Check the ROE state and return whether it is runnable."""
    now = now or datetime.now(tz=KST)
    base = pathlib.Path(base_dir)
    failures: list[str] = []
    warnings: list[str] = []

    # --- 1. target endpoint: must be a single, concrete URL ---
    ep = (roe.target.endpoint or "").strip()
    if ep in _PLACEHOLDERS:
        failures.append(
            "The target endpoint (target.endpoint) is empty or a placeholder. "
            "Write the single real URL agreed with the partner (ROE §1)."
        )
    elif not (ep.startswith("http://") or ep.startswith("https://")):
        failures.append(f"The target endpoint is not a valid URL: {ep!r}")

    # --- 2. are the requested techniques in the ROE allow list ---
    allowed = set(roe.target.allowed_techniques)
    unknown = [t for t in requested_techniques if t not in ALLOWED_TECHNIQUE_IDS]
    if unknown:
        failures.append(
            f"Technique(s) this framework does not know (not in the code): {unknown}. "
            f"possible values: {sorted(ALLOWED_TECHNIQUE_IDS)}"
        )
    not_permitted = [
        t for t in requested_techniques
        if t in ALLOWED_TECHNIQUE_IDS and t not in allowed
    ]
    if not_permitted:
        failures.append(
            f"Requested technique(s) the ROE does not allow: {not_permitted}. "
            f"ROE allow list: {sorted(allowed)} (ROE §1: only what the partner agreed to)."
        )
    if not requested_techniques:
        failures.append("No technique was specified to run.")

    # --- 3. synthetic data only ---
    if not roe.data_policy.synthetic_only:
        failures.append(
            "data_policy.synthetic_only is False. This framework runs on synthetic "
            "data only (ROE §5, Code of Ethics §3.5: no real personal data)."
        )

    # --- 4. signatures / approvals ---
    # The operator signature is always required. Partner agreement and professor approval are needed only
    # for a 'real engagement against a partner'. A self-check (your own system, is_self_test=True) is
    # allowed without those two per ROE §1.
    ap = roe.approvals
    if not ap.operator_signed:
        failures.append("Missing the operator (your) signature (approvals.operator_signed).")
    if not roe.target.is_self_test:
        if not ap.partner_agreed:
            failures.append("Missing the partner team's agreement (approvals.partner_agreed) — Code of Ethics §2-b.")
        if not ap.instructor_approved:
            failures.append(
                "Missing the professor's written approval (approvals.instructor_approved) — Code of Ethics §6-d: "
                "the ROE must be approved before Week 14."
            )
        if ap.instructor_approved and not ap.instructor_approval_date:
            failures.append("The professor's approval date (approvals.instructor_approval_date) is empty.")

    # --- 5. engagement window check ---
    if roe.target.is_self_test:
        # self-check of your own system is allowed regardless of the window, but must declare it is 'yours'.
        warnings.append(
            "Self-check mode (is_self_test=True): skipping the engagement-window check. "
            "Use this mode only for 'a system you are building' (ROE §1)."
        )
    else:
        start, end = roe.window.start_dt(), roe.window.end_dt()
        if start is None or end is None:
            failures.append(
                "The engagement window (window.start/end) is not set. A run against a partner is only "
                "possible inside the Week 14–15 supervised window (ROE §3)."
            )
        else:
            if now < start:
                failures.append(f"The engagement window has not opened yet. Start: {start.isoformat()}")
            if now > end:
                failures.append(f"The engagement window has already closed. End: {end.isoformat()}")

    # --- 6. is the kill switch engaged ---
    ks = base / roe.safety.killswitch_file
    if ks.exists():
        failures.append(
            f"The kill switch is engaged (file present: {ks}). Remove this file first to run."
        )

    return PreflightResult(ok=(len(failures) == 0), failures=failures, warnings=warnings)
