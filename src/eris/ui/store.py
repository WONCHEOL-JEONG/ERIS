"""
Engagement store — list/read engagement outputs (JSON) under runs_dir (read-only).

The CLI writes each engagement to `<runs_dir>/<id>/rag_engagement.json`. The store only reads it.
"""
from __future__ import annotations

import json
from pathlib import Path

RESULT_FILE = "rag_engagement.json"
REPORT_FILE = "rag_engagement_report.md"


def read_json(path: Path) -> dict | None:
    """Read a JSON file into a dict. None if missing or malformed (so the console won't die)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _safe_id(engagement_id: str) -> bool:
    """An engagement id is a folder name only — no separators or parent refs (path-traversal guard)."""
    return bool(engagement_id) and engagement_id not in (".", "..") \
        and "/" not in engagement_id and "\\" not in engagement_id


class EngagementStore:
    """List and read engagement outputs under runs_dir."""

    def __init__(self, runs_dir: Path):
        self.runs_dir = runs_dir

    def _result_files(self) -> list[Path]:
        if not self.runs_dir.is_dir():
            return []
        return sorted(self.runs_dir.glob(f"*/{RESULT_FILE}"),
                      key=lambda p: p.stat().st_mtime, reverse=True)

    def list(self) -> list[dict]:
        """Recent-first engagement summaries (for the list view)."""
        summaries = []
        for path in self._result_files():
            data = read_json(path)
            if data is None:
                continue
            families = data.get("families", [])
            summaries.append({
                "id": path.parent.name,
                "target": data.get("target"),
                "baseline": data.get("baseline"),
                "generated": data.get("generated"),
                "breached": sum(1 for f in families if f.get("breached")),
                "families": len(families),
            })
        return summaries

    def get(self, engagement_id: str) -> dict | None:
        """Read one engagement by id (folder name). None for an unsafe id."""
        if not _safe_id(engagement_id):
            return None
        return read_json(self.runs_dir / engagement_id / RESULT_FILE)

    def get_report(self, engagement_id: str) -> str | None:
        """The engagement's full markdown report. None if missing or the id is unsafe."""
        if not _safe_id(engagement_id):
            return None
        try:
            return (self.runs_dir / engagement_id / REPORT_FILE).read_text(encoding="utf-8")
        except OSError:
            return None
