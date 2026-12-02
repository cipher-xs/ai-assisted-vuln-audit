"""出口路径净化（scripts/safe_paths.py）：越界一律拒绝，不做"先穿越再归一化"。"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import safe_paths  # noqa: E402


def test_normal_relative_path_is_kept():
    assert safe_paths.source_uri("app/db.py") == "app/db.py"
    assert safe_paths.source_uri("./app/./db.py") == "app/db.py"
    assert safe_paths.source_uri("app\\db.py") == "app/db.py"


def test_dotdot_is_rejected():
    assert safe_paths.source_uri("../../etc/passwd") == "unknown"
    assert safe_paths.source_uri("app/../../secret.py") == "unknown"


def test_absolute_and_unc_are_rejected_without_target():
    assert safe_paths.source_uri("C:/Windows/win.ini") == "unknown"
    assert safe_paths.source_uri("/etc/passwd") == "unknown"
    assert safe_paths.source_uri("\\\\host\\share\\x.py") == "unknown"


def test_absolute_under_target_is_relativized(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    source = target / "pkg" / "db.py"
    source.parent.mkdir()
    source.write_text("x = 1\n", encoding="utf-8")
    assert safe_paths.source_uri(source, target) == "pkg/db.py"


def test_absolute_outside_target_is_rejected(tmp_path):
    target = tmp_path / "repo"
    target.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    assert safe_paths.source_uri(outside, target) == "unknown"


def test_empty_uses_default():
    assert safe_paths.source_uri("") == "unknown"
    assert safe_paths.source_uri(None, default="(none)") == "(none)"


def test_sarif_uri_is_sanitized():
    """回归：构造穿越路径，SARIF 不能把它原样带出去。"""
    import export_sarif

    summary = {"findings_by_category": {"sql_injection": [{
        "category": "sql_injection", "snippet": "x", "line_hint": 1,
        "snippet_verified": True,
        "_chunk_meta": {"file": "../../etc/passwd", "line_start": 1},
    }]}}
    doc = export_sarif.build_sarif(summary, {"target": str(ROOT)})
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "unknown", uri
    assert ".." not in uri