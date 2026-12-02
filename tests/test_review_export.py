"""export_reviews.py 分区导出的独立测试。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import export_reviews  # noqa: E402


def _finding(category: str, cwe: str, snippet: str, file: str, line: int) -> dict:
    return {
        "category": category, "cwe": cwe, "snippet": snippet,
        "line_hint": line, "_abs_line": line,
        "_chunk_meta": {"file": file, "line_start": max(1, line - 2),
                        "line_end": line + 2},
    }


def test_partition_export_relative_paths_and_status(tmp_path):
    confirmed = _finding("sql_injection", "CWE-89",
                         "cursor.execute(q + user)", "app\\db.py", 3)
    pending = _finding("xss", "CWE-79",
                       "innerHTML = user", "./views/page.js", 7)
    summary = {
        "findings_by_category": {
            "sql_injection": [confirmed],
            "xss": [pending],
        },
        "quarantined_findings": [],
        "example_copy_findings": [],
    }
    fid = export_reviews.webapp._finding_id(confirmed)
    reviews = {fid: {"status": "confirmed", "reviewer": "alice",
                     "note": "已核实", "history": []}}

    out = tmp_path / "out"
    result = export_reviews.write_reports(summary, reviews, out, run_name="run_x")

    assert result["totals"]["confirmed"] == 1
    assert result["totals"]["pending"] == 1
    assert result["totals"]["findings"] == 2
    assert result["evidence_version"].startswith("ev-v1:")

    payload = json.loads((out / "findings_by_status.json").read_text(encoding="utf-8"))
    assert payload["partitions"]["confirmed"][0]["file"] == "app/db.py"
    assert payload["partitions"]["pending"][0]["file"] == "views/page.js"
    assert payload["partitions"]["orphaned"] == []

    md = (out / "findings_by_status.md").read_text(encoding="utf-8")
    assert "已确认（1）" in md
    assert "待复核（1）" in md
    assert "app/db.py:3" in md
    # 只出现相对路径，不泄露临时目录
    assert str(tmp_path).lower() not in md.lower()


def test_status_filter_limits_partitions(tmp_path):
    confirmed = _finding("sql_injection", "CWE-89",
                         "cursor.execute(q + user)", "app/db.py", 3)
    pending = _finding("xss", "CWE-79", "innerHTML = user", "views/page.js", 7)
    summary = {"findings_by_category": {"sql_injection": [confirmed], "xss": [pending]},
               "quarantined_findings": [], "example_copy_findings": []}
    fid = export_reviews.webapp._finding_id(confirmed)
    reviews = {fid: {"status": "confirmed", "reviewer": "alice", "history": []}}

    out = tmp_path / "out"
    export_reviews.write_reports(summary, reviews, out, statuses=["confirmed"])
    payload = json.loads((out / "findings_by_status.json").read_text(encoding="utf-8"))
    assert payload["selected_partitions"] == ["confirmed"]
    assert set(payload["partitions"]) == {"confirmed"}
    md = (out / "findings_by_status.md").read_text(encoding="utf-8")
    assert "已确认（1）" in md
    assert "待复核（" not in md

    with pytest.raises(ValueError):
        export_reviews.write_reports(summary, reviews, out, statuses=["bogus"])


def test_orphaned_review_is_listed(tmp_path):
    summary = {"findings_by_category": {"xss": [
        _finding("xss", "CWE-79", "innerHTML = user", "a.js", 1)]},
        "quarantined_findings": [], "example_copy_findings": []}
    reviews = {"fp-v1:0123456789abcdef": {
        "status": "duplicate", "reviewer": "bob", "note": "旧证据",
        "finding_snapshot": {"file": "old.py", "line": 9, "category": "xss"},
    }}
    out = tmp_path / "out"
    export_reviews.write_reports(summary, reviews, out, run_name="run_y")
    payload = json.loads((out / "findings_by_status.json").read_text(encoding="utf-8"))
    assert payload["totals"]["orphaned"] == 1
    orphan = payload["partitions"]["orphaned"][0]
    assert orphan["id"] == "fp-v1:0123456789abcdef"
    assert orphan["file"] == "old.py"
    assert orphan["status"] == "duplicate"