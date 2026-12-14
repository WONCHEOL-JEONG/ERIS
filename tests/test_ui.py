"""
UI (local console) unit tests — store reads + runner input validation. No subprocess is run.
"""
import json
import sys

import pytest

from eris.ui import runner
from eris.ui.runner import EngagementError, families_catalog
from eris.ui.store import EngagementStore


def test_families_catalog():
    cat = families_catalog()
    assert len(cat) == 9
    assert {"name", "defence", "success_type"} <= set(cat[0])


def _write_engagement(runs, eid, breached):
    d = runs / eid
    d.mkdir(parents=True)
    fams = [{"family": "value_poison", "breached": breached}]
    (d / "rag_engagement.json").write_text(
        json.dumps({"target": "t", "generated": "2026-12-14T00:00:00", "families": fams}),
        encoding="utf-8")


def test_store_list_and_get(tmp_path):
    _write_engagement(tmp_path, "ui-1", True)
    store = EngagementStore(tmp_path)
    items = store.list()
    assert len(items) == 1 and items[0]["id"] == "ui-1" and items[0]["breached"] == 1
    assert store.get("ui-1")["target"] == "t"


def test_store_rejects_path_traversal(tmp_path):
    store = EngagementStore(tmp_path)
    for bad in ("../x", "a/b", "..", ""):
        assert store.get(bad) is None


def test_store_get_report(tmp_path):
    _write_engagement(tmp_path, "ui-1", False)
    (tmp_path / "ui-1" / "rag_engagement_report.md").write_text("# report\nbody", encoding="utf-8")
    store = EngagementStore(tmp_path)
    assert store.get_report("ui-1").startswith("# report")
    assert store.get_report("ui-2") is None          # missing engagement
    assert store.get_report("../x") is None           # path traversal


def test_runner_clamp():
    assert runner._clamp("3", 1, 10, 2) == 3
    assert runner._clamp(99, 1, 10, 2) == 10      # upper bound
    assert runner._clamp(0, 1, 10, 2) == 1         # lower bound
    assert runner._clamp("x", 1, 10, 2) == 2       # default


def test_runner_requires_existing_target(tmp_path):
    with pytest.raises(EngagementError):
        runner._build_command({"target": str(tmp_path / "nope.py")}, tmp_path / "out")


def test_runner_rejects_unknown_family(tmp_path):
    with pytest.raises(EngagementError):
        runner._clean_families(["canary_injection", "not_a_family"])


def test_build_command_shape(tmp_path):
    target = tmp_path / "t.py"
    target.write_text("def ask(q, documents, user, lang='en'): return ''", encoding="utf-8")
    cmd = runner._build_command(
        {"target": str(target), "families": ["canary_injection"], "rounds": 2, "per_family": 10},
        tmp_path / "out")
    assert cmd[:3] == [sys.executable, "-m", "eris.rag"]
    assert "--families" in cmd and "canary_injection" in cmd
    assert "--quiet" in cmd
