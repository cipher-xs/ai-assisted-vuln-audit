import json

import pytest
from click.testing import CliRunner

import benchmark
import export_findings


def result_row(findings, file="demo_target/auth/login.py"):
    return {
        "success": True,
        "chunk_meta": {"file": file, "line_start": 1, "line_end": 100},
        "parsed": {"findings": findings},
    }


def test_absolute_line_supports_relative_and_absolute_hints():
    meta = {"_chunk_meta": {"line_start": 100, "line_end": 200}}
    assert export_findings.absolute_line({**meta, "line_hint": 20}) == 119
    assert export_findings.absolute_line({**meta, "line_hint": 120}) == 120
    assert export_findings.absolute_line({**meta, "line_hint": 250}) is None
    assert export_findings.absolute_line({**meta, "line_hint": 0}) is None


def test_export_quarantines_unverified_snippets(tmp_path):
    rows = [result_row([
        {"category": "sql_injection", "snippet": "cursor.execute(sql)", "line_hint": 20,
         "snippet_verified": True, "snippet_verification": "exact"},
        {"category": "sql_injection", "snippet": "DROP TABLE users", "line_hint": 21,
         "snippet_verified": False, "snippet_verification": "not_found"},
    ])]
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(rows[0]), encoding="utf-8")
    out_dir = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out_dir)])
    assert cli.exit_code == 0, cli.output
    summary = json.loads((out_dir / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["unique_findings_count"] == 1
    assert summary["stats"]["quarantined_findings_count"] == 1
    assert len(summary["quarantined_findings"]) == 1
    report = (out_dir / "findings_report.md").read_text(encoding="utf-8")
    assert "未通过源码校验" in report
    assert "DROP TABLE users" in report


def test_benchmark_f1_per_category_and_quarantined_exclusion(tmp_path):
    rows = [result_row([
        {"category": "SQL 注入", "snippet": "real", "line_hint": 20,
         "snippet_verified": True},
        {"category": "sql_injection", "snippet": "fabricated", "line_hint": 20,
         "snippet_verified": False},
        {"category": "sql_injection", "snippet": "other", "line_hint": 80,
         "snippet_verified": True},
    ])]
    results = tmp_path / "audit.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    truth = [{"file": "demo_target/auth/login.py", "line": 20,
              "category": "sql_injection", "desc": "拼接 SQL"}]

    metrics = benchmark.evaluate(str(results), truth)
    assert (metrics["tp"], metrics["fp"], metrics["fn"]) == (1, 1, 0)
    assert metrics["recall"] == 1.0
    assert metrics["precision"] == 0.5
    assert metrics["f1"] == pytest.approx(2 / 3)
    assert metrics["quarantined_excluded"] == 1
    assert metrics["per_category"]["sql_injection"] == {
        "tp": 1, "fp": 1, "fn": 0,
        "recall": 1.0, "precision": 0.5, "f1": pytest.approx(2 / 3),
    }


def test_external_ground_truth_json_and_validation(tmp_path):
    path = tmp_path / "truth.json"
    path.write_text(json.dumps({"ground_truth": [
        {"file": "demo_target/auth/login.py", "line": 20,
         "category": "SQL 注入", "desc": "测试"}
    ]}), encoding="utf-8")
    truth = benchmark.load_ground_truth(str(path))
    assert truth[0]["category"] == "sql_injection"
    assert truth[0]["line"] == 20

    path.write_text(json.dumps([{"file": "x.py", "line": 0, "category": "xss"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="大于 0"):
        benchmark.load_ground_truth(str(path))


def test_benchmark_empty_results_does_not_divide_by_zero(tmp_path):
    results = tmp_path / "empty.jsonl"
    results.write_text("", encoding="utf-8")
    metrics = benchmark.evaluate(str(results), [])
    assert metrics["f1"] == 0.0
    assert metrics["per_category"] == {}
