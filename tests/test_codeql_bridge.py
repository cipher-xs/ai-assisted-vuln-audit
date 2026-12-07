"""CodeQL 桥：QL 生成、sink 抽取、SARIF 转换、缺 CLI 时的明确降级。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import codeql_bridge  # noqa: E402


def test_render_ql_per_language():
    for lang in ("python", "java", "go"):
        ql = codeql_bridge.render_ql("executeQuery", lang, "sql_injection")
        assert "executeQuery" in ql
        assert f"ai-sink/{lang}/" in ql


def test_sinks_from_audit_dedup(tmp_path):
    rows = [
        {"success": True, "chunk_meta": {"file": "a.py"},
         "parsed": {"findings": [{"snippet": "os.system(cmd)", "category": "command_injection"}]}},
        {"success": True, "chunk_meta": {"file": "b.py"},
         "parsed": {"findings": [{"snippet": "os.system(x)", "category": "command_injection"}]}},
    ]
    path = tmp_path / "r.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    sinks = codeql_bridge.sinks_from_audit(path)
    assert {s["sink"] for s in sinks} == {"system"}


def test_sarif_to_findings():
    sarif = {"runs": [{"results": [{
        "ruleId": "ai-sink/python/eval",
        "message": {"text": "sink eval"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "file:///src/a.py"},
            "region": {"startLine": 42}}}],
    }]}]}
    path = Path("_tmp_sarif.json")
    path.write_text(json.dumps(sarif), encoding="utf-8")
    try:
        findings = codeql_bridge.sarif_to_findings(path)
        assert findings[0]["file"].endswith("src/a.py")
        assert findings[0]["line"] == 42
    finally:
        path.unlink(missing_ok=True)


def test_analyze_without_codeql_reports_unavailable():
    result = codeql_bridge.analyze(Path("db"), Path("ql"), Path("out.sarif"), codeql="")
    assert result["unavailable"] is True
    assert result["ok"] is False
    assert "codeql" in result["error"].lower()

def test_garbage_calls_are_not_treated_as_sinks(tmp_path):
    rows = [{"success": True, "chunk_meta": {"file": "a.py"},
             "parsed": {"findings": [
                 {"snippet": "alert(msg)", "category": "xss"},
                 {"snippet": "cursor.executeQuery(sql)", "category": "sql_injection"},
                 {"snippet": "x = 1", "category": "xss"},
             ]}}]
    path = tmp_path / "r.jsonl"
    path.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
    sinks = {s["sink"] for s in codeql_bridge.sinks_from_audit(path)}
    assert "alert" not in sinks
    assert "executeQuery" in sinks


def test_taint_sink_field_wins(tmp_path):
    rows = [{"success": True, "chunk_meta": {"file": "a.py"},
             "parsed": {"findings": [{"snippet": "custom(x)", "category": "command_injection",
                                      "taint": {"sink": "customSink", "state": "reachable"}}]}}]
    path = tmp_path / "r.jsonl"
    path.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")
    assert [s["sink"] for s in codeql_bridge.sinks_from_audit(path)] == ["customSink"]
