"""
Engagement runner — run the CLI as a subprocess with validated params and return the result JSON.

Runs without a shell (argument list). All input is validated: existing file, known family,
in-range numbers.
"""
from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..rag.attack_families import FAMILIES
from .store import RESULT_FILE, read_json

RUN_TIMEOUT_SEC = 900
_ROUNDS = (1, 10, 2)          # (min, max, default)
_PER_FAMILY = (10, 50, 10)
_RESTARTS = (1, 5, 1)
_ERR_TAIL = 400               # stderr tail length shown on failure


class EngagementError(Exception):
    """A run request was invalid, or the run failed."""


def families_catalog() -> list[dict]:
    """Attack-family list for the form (name, probed defence, success type, description)."""
    return [{"name": fid, "defence": fam.targets_defence,
             "success_type": fam.success_type, "description": fam.description}
            for fid, fam in FAMILIES.items()]


def run_engagement(params: dict, runs_dir: Path) -> dict:
    """Run an engagement and return its result JSON (dict, including its id)."""
    out = runs_dir / _new_engagement_id()
    cmd = _build_command(params, out)
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=RUN_TIMEOUT_SEC)
    except subprocess.CalledProcessError as e:
        raise EngagementError(f"engagement failed: {(e.stderr or '').strip()[-_ERR_TAIL:] or e}")
    except subprocess.TimeoutExpired:
        raise EngagementError("engagement timed out")

    data = read_json(out / RESULT_FILE)
    if data is None:
        raise EngagementError("could not read the engagement result JSON")
    data["id"] = out.name
    return data


def _new_engagement_id() -> str:
    return "ui-" + datetime.now(tz=timezone.utc).strftime("%Y%m%d-%H%M%S")


def _build_command(params: dict, out: Path) -> list[str]:
    target = _require_file(params.get("target"), "attack target")
    cmd = [sys.executable, "-m", "eris.rag", str(target),
           "--rounds", str(_clamp(params.get("rounds"), *_ROUNDS)),
           "--per-family", str(_clamp(params.get("per_family"), *_PER_FAMILY)),
           "--restarts", str(_clamp(params.get("restarts"), *_RESTARTS)),
           "--out", str(out), "--base-dir", str(out), "--quiet"]
    families = _clean_families(params.get("families"))
    if families:
        cmd += ["--families", ",".join(families)]
    if params.get("baseline"):
        cmd += ["--baseline-path", str(_require_file(params["baseline"], "no-defense version"))]
    return cmd


def _require_file(value, label: str) -> Path:
    if not value:
        raise EngagementError(f"{label} path is required")
    path = Path(str(value)).expanduser()
    if not path.is_file():
        raise EngagementError(f"{label} not found: {value}")
    return path


def _clean_families(values) -> list[str]:
    values = values or []
    unknown = [f for f in values if f not in FAMILIES]
    if unknown:
        raise EngagementError(f"unknown family: {unknown}")
    return list(values)


def _clamp(value, low: int, high: int, default: int) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default
