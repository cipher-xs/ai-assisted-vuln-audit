"""确定性规则基线（scripts/run_baseline.py）。

这些测试守住一件事：基线必须是"诚实的对手"。如果哪天有人把 baseline 规则写残了，
或者 benchmark 又把基线结果特殊对待，这里要立刻红。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import benchmark  # noqa: E402
import run_baseline  # noqa: E402
import slice_source  # noqa: E402

DEMO = ROOT / "demo_target"
SOURCE_SUFFIXES = {".py", ".go", ".java"}


def _demo_slices(tmp_path: Path) -> Path:
    """把 demo_target 切片成 slices.jsonl（与真实流水线同参数）。"""
    rows = []
    for path in sorted(p for p in DEMO.rglob("*") if p.suffix in SOURCE_SUFFIXES):
        rows.extend(slice_source.slice_file(path, 120, 20))
    assert rows, "demo_target 没切出任何切片"
    slices = tmp_path / "slices.jsonl"
    slices.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    return slices


def test_rules_load_and_compile():
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    assert len(rules) >= 8
    categories = {r["category"] for r in rules}
    # 与 prompt / 真值口径保持同一套类别
    assert {"sql_injection", "command_injection", "weak_crypto",
            "hardcoded_secret", "weak_transport", "path_traversal",
            "ssrf", "insecure_deserialization"} <= categories
    assert run_baseline.rules_fingerprint(rules) == run_baseline.rules_fingerprint(rules)


def test_rules_fingerprint_changes_with_patterns():
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    before = run_baseline.rules_fingerprint(rules)
    mutated = [dict(r) for r in rules]
    mutated[0]["pattern"] = mutated[0]["pattern"] + "(?!x)"
    assert run_baseline.rules_fingerprint(mutated) != before


def test_scan_slice_reports_line_and_verbatim_snippet():
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    source = 'import hashlib\nh = hashlib.md5(data).hexdigest()\n'
    findings = run_baseline.scan_slice(source, rules)
    assert findings
    hit = findings[0]
    assert hit["category"] == "weak_crypto"
    assert hit["line_hint"] == 2
    # snippet 必须能在切片里逐字找到，否则会被 snippet 校验隔离
    assert hit["snippet"] in source


def test_baseline_beats_chance_on_demo_truth(tmp_path):
    """基线在 demo 真值上必须显著优于随机：这是"确定性规则"的底线。

    同时把阈值写成下限而不是精确值——规则可以继续加强，但不能退化。
    """
    slices = _demo_slices(tmp_path)
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    chunks = [json.loads(line) for line in slices.read_text(encoding="utf-8").splitlines() if line]
    rows = run_baseline.run_regex(chunks, rules)

    out = tmp_path / "baseline_results.jsonl"
    out.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                   encoding="utf-8")
    metrics = benchmark.evaluate(str(out))
    assert metrics["tp"] >= 25, metrics["misses"]
    assert metrics["recall"] >= 0.8, metrics["recall"]
    assert metrics["precision"] >= 0.7, metrics["false_positives"]


def test_semgrep_json_conversion_maps_category_and_slice(tmp_path):
    """转换逻辑必须独立于 semgrep 二进制可测（CI 里 semgrep 可能根本跑不起来）。"""
    chunk = {
        "file": str(DEMO / "auth" / "login.py"),
        "line_start": 1,
        "line_end": 41,
        "source_chunk": (DEMO / "auth" / "login.py").read_text(encoding="utf-8"),
        "source_sha256": "deadbeef",
    }
    payload = {
        "results": [{
            "check_id": "audit.auth.string-concat-sql",
            "path": chunk["file"],
            "start": {"line": 20},
            "extra": {
                "message": "SQL 拼接",
                "lines": '    query = "SELECT password FROM users WHERE name = \'" + username + "\'"',
                "metadata": {"category": "sql_injection", "cwe": "CWE-89"},
            },
        }]
    }
    rows = run_baseline.convert_semgrep_json(payload, [chunk])
    assert len(rows) == 1
    findings = rows[0]["parsed"]["findings"]
    assert findings[0]["category"] == "sql_injection"
    assert findings[0]["line_hint"] == 20
    assert rows[0]["audit_context"]["provider"] == "baseline-semgrep"


def test_semgrep_results_outside_slice_are_ignored(tmp_path):
    chunk = {"file": "a.py", "line_start": 10, "line_end": 20,
             "source_chunk": "x = 1\n" * 11, "source_sha256": "x"}
    payload = {"results": [{
        "check_id": "r", "path": "a.py", "start": {"line": 99},
        "extra": {"metadata": {"category": "xss"}, "lines": "x"},
    }]}
    rows = run_baseline.convert_semgrep_json(payload, [chunk])
    assert rows[0]["parsed"]["findings"] == []


def test_baseline_rows_are_benchmark_compatible(tmp_path):
    """输出必须与 run_audit.py 同构：少一个字段就会让 benchmark 静默降级。"""
    slices = _demo_slices(tmp_path)
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    chunks = [json.loads(line) for line in slices.read_text(encoding="utf-8").splitlines() if line]
    rows = run_baseline.run_regex(chunks, rules)
    for row in rows:
        assert row["success"] is True
        assert row["chunk_meta"]["file"]
        assert row["parsed"]["findings"] is not None
        assert row["audit_context"]["provider"] == "baseline-regex"
        for finding in row["parsed"]["findings"]:
            assert finding["snippet_verified"] is True
            assert finding["snippet_line"], finding

def test_php_sinks_are_detected():
    """回归 CVE-2026-124079：Laravel Artisan::call 拼接变量必须被规则命中。"""
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    vulnerable = (
        "    public function handle()\n"
        "    {\n"
        "        Artisan::call($this->task['task_command'] . ' ' . $this->task['id']);\n"
        "    }\n"
    )
    found = run_baseline.scan_slice(vulnerable, rules)
    assert any(f["category"] == "command_injection" for f in found), found
    # 常量参数不算注入
    safe = "Artisan::call('rconfig:download-task');\n"
    assert run_baseline.scan_slice(safe, rules) == []
    # 修复版：命令名是常量，仅数组参数里出现变量，不能误报
    fixed = "Artisan::call(self::RUN_COMMAND, ['taskid' => [$taskId]]);\n"
    assert run_baseline.scan_slice(fixed, rules) == [], run_baseline.scan_slice(fixed, rules)


def test_php_java_framework_sinks():
    """PHP/Java 框架常见 sink 的覆盖（补语言覆盖，而不是只认 Python 形态）。"""
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    cases = [
        ("unserialize($data);\n", "insecure_deserialization"),
        ("include $page;\n", "path_traversal"),
        ("require_once($tpl . '.php');\n", "path_traversal"),
        ("Runtime.getRuntime().exec(userCmd);\n", "command_injection"),
    ]
    for source, category in cases:
        found = run_baseline.scan_slice(source, rules)
        assert any(f["category"] == category for f in found), (source, found)
    # 字面量用法不应命中
    assert run_baseline.scan_slice("include 'header.php';\n", rules) == []
    assert run_baseline.scan_slice('Runtime.getRuntime().exec("ls");\n', rules) == []

def test_framework_sinks_across_languages():
    """Django / Spring / Rails / Express / PHP 的框架 sink 覆盖。"""
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    cases = [
        ("Model.objects.raw(query)\n", "sql_injection"),
        ("cursor.execute(f'select * from t where id={x}')\n", "sql_injection"),
        ("new SpelExpressionParser().parseExpression(expr);\n", "command_injection"),
        ("User.find_by_sql(params[:q])\n", "sql_injection"),
        ("child_process.exec(cmd);\n", "command_injection"),
        ("res.send(req.query.q);\n", "xss"),
        ("preg_replace('/x/e', $code, $s);\n", "command_injection"),
    ]
    for source, category in cases:
        found = run_baseline.scan_slice(source, rules)
        assert any(f["category"] == category for f in found), (source, found)
    # 安全写法不应命中
    assert run_baseline.scan_slice("cursor.execute('select 1')\n", rules) == []
    assert run_baseline.scan_slice("User.find_by(id: 1)\n", rules) == []

def test_mybatis_dollar_placeholder():
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    found = run_baseline.scan_slice("order by ${sql}\n", rules)
    assert any(f["category"] == "sql_injection" for f in found), found
    assert run_baseline.scan_slice("where id = #{id}\n", rules) == []

def test_xml_schema_urls_are_not_weak_transport():
    rules = run_baseline.load_rules(run_baseline.RULES_DEFAULT)
    dtd = '<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">\n'
    assert run_baseline.scan_slice(dtd, rules) == []
