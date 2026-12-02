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


def test_export_prefers_verified_snippet_line_and_collapses_categories(tmp_path):
    row = {
        "success": True,
        "chunk_meta": {"file": "x.py", "line_start": 131, "line_end": 280},
        "parsed": {"findings": [
            {"category": "command_injection", "snippet": "msg_dict = eval(function_args)",
             "line_hint": 131, "snippet_verified": True, "snippet_line": 190},
            {"category": "xss", "snippet": "msg_dict = eval(function_args)",
             "line_hint": 131, "snippet_verified": True, "snippet_line": 190},
        ]},
    }
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out_dir = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out_dir)])
    assert cli.exit_code == 0, cli.output
    summary = json.loads((out_dir / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["unique_findings_count"] == 1
    kept = summary["findings_by_category"]["command_injection"][0]
    assert kept["_abs_line"] == 190                 # 用 snippet 真实位置，而非 line_hint 换算的 261
    assert kept["also_categories"] == ["xss"]       # 同一行的其它类别被收敛记录


def test_export_prefers_snippet_matching_category(tmp_path):
    # 模型把 eval() 首选报成 sql_injection，但片段特征应优选 command_injection
    row = {
        "success": True,
        "chunk_meta": {"file": "x.py", "line_start": 131, "line_end": 280},
        "parsed": {"findings": [
            {"category": "sql_injection", "cwe": "CWE-89",
             "snippet": "msg_dict = eval(function_args)",
             "line_hint": 131, "snippet_verified": True, "snippet_line": 190},
            {"category": "command_injection", "cwe": "CWE-78",
             "snippet": "msg_dict = eval(function_args)",
             "line_hint": 131, "snippet_verified": True, "snippet_line": 190},
        ]},
    }
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out_dir = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out_dir)])
    assert cli.exit_code == 0, cli.output
    summary = json.loads((out_dir / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["unique_findings_count"] == 1
    kept = summary["findings_by_category"]["command_injection"][0]
    assert kept["cwe"] == "CWE-78"
    assert kept["also_categories"] == ["sql_injection"]


def test_deduplicate_keeps_same_snippet_at_distant_locations():
    """同一片段出现在文件不同位置时不能被折叠，否则会漏报其中一处。"""
    def finding(cat, line):
        return {"category": cat, "snippet": "msg_dict = eval(function_args)",
                "line_hint": line, "_abs_line": line,
                "_chunk_meta": {"file": "x.py", "line_start": 1, "line_end": 500}}

    unique = export_findings.deduplicate([
        finding("command_injection", 10),
        finding("command_injection", 500),
    ])
    assert len(unique) == 2
    assert [f["_abs_line"] for f in unique] == [10, 500]
    assert all("also_categories" not in f for f in unique)


def test_deduplicate_merges_same_snippet_within_overlap_window():
    """切片重叠导致的同片段重复（行距 ≤20）仍需合并并收敛类别。"""
    def finding(cat, line):
        return {"category": cat, "snippet": "msg_dict = eval(function_args)",
                "line_hint": line, "_abs_line": line,
                "_chunk_meta": {"file": "x.py", "line_start": 1, "line_end": 500}}

    unique = export_findings.deduplicate([
        finding("command_injection", 190),
        finding("xss", 195),
    ])
    assert len(unique) == 1
    assert unique[0]["category"] == "command_injection"
    assert unique[0]["also_categories"] == ["xss"]


def test_export_separates_example_copies_from_real_quarantine(tmp_path):
    row = result_row([
        {"category": "hardcoded_secret", "snippet": "sk_live_xxx", "line_hint": 5,
         "snippet_verified": False, "snippet_verification": "not_found"},
        {"category": "xss", "snippet": "logger.info('user logged in successfully')", "line_hint": 6,
         "snippet_verified": False, "snippet_verification": "not_found"},
    ])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out_dir = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out_dir)])
    assert cli.exit_code == 0, cli.output
    summary = json.loads((out_dir / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["example_copy_findings_count"] == 1
    assert summary["stats"]["quarantined_findings_count"] == 1
    assert len(summary["example_copy_findings"]) == 1
    report = (out_dir / "findings_report.md").read_text(encoding="utf-8")
    assert "已忽略：照抄 Prompt 示例的幻觉" in report
    assert "sk_live_xxx" not in report  # 示例复制只在统计里，不逐条打扰审阅


def test_export_with_reviews_status_partition(tmp_path):
    rows = [result_row([
        {"category": "sql_injection", "snippet": "cursor.execute(sql)", "line_hint": 20,
         "snippet_verified": True, "snippet_verification": "exact"},
    ])]
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(rows[0]), encoding="utf-8")
    out_dir = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out_dir)])
    assert cli.exit_code == 0, cli.output

    import export_reviews
    summary = json.loads((out_dir / "findings_summary.json").read_text(encoding="utf-8"))
    finding = summary["findings_by_category"]["sql_injection"][0]
    fid = export_reviews.webapp._finding_id(finding)
    reviews_path = tmp_path / "reviews.json"
    reviews_path.write_text(json.dumps({
        "schema_version": 2, "fingerprint_scheme": "fp-v1",
        "evidence_version": None, "revision": 1, "updated_at": None,
        "reviews": {fid: {"status": "confirmed", "reviewer": "alice",
                          "note": "", "history": []}},
    }, ensure_ascii=False), encoding="utf-8")

    cli2 = CliRunner().invoke(export_findings.main, [
        "-r", str(results), "-o", str(out_dir),
        "--reviews", str(reviews_path), "--status", "confirmed"])
    assert cli2.exit_code == 0, cli2.output
    payload = json.loads((out_dir / "findings_by_status.json").read_text(encoding="utf-8"))
    assert set(payload["partitions"]) == {"confirmed"}
    assert payload["partitions"]["confirmed"][0]["reviewer"] == "alice"
    # 分区导出不覆盖证据文件
    assert (out_dir / "findings_report.md").exists()
    assert (out_dir / "findings_summary.json").exists()


def test_benchmark_empty_results_does_not_divide_by_zero(tmp_path):
    results = tmp_path / "empty.jsonl"
    results.write_text("", encoding="utf-8")
    metrics = benchmark.evaluate(str(results), [])
    assert metrics["f1"] == 0.0
    assert metrics["per_category"] == {}


def test_benchmark_prefers_snippet_line_over_line_hint(tmp_path):
    """benchmark 应该用 run_audit.py 回填的 snippet_line 而非模型猜的 line_hint。

    回归点：早期直接读 line_hint 做真值匹配，模型经常把行号估到切片起始行（120 行 vs 真实 190），
    导致 snippet 校验已经通过、但 benchmark 仍把 TP 算成 FN。
    """
    # 真值：命令注入在第 20 行
    truth = [{
        "file": "demo_target/api/payment.py", "line": 20,
        "category": "command_injection", "desc": "eval 注入",
    }]
    # AI finding：snippet_line=20（回填正确），但 line_hint=120（模型瞎猜）
    row = {
        "success": True,
        "chunk_meta": {"file": "demo_target/api/payment.py", "line_start": 120, "line_end": 180},
        "parsed": {"findings": [{
            "category": "command_injection", "cwe": "CWE-78",
            "line_hint": 120, "_abs_line": 20,
            "snippet_line": 20, "snippet_verified": True,
            "snippet": "eval(func)", "confidence": "high",
        }]},
    }
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    metrics = benchmark.evaluate(str(results), truth)
    assert metrics["tp"] == 1, (
        f"snippet_line=20 应命中真值 20 行；但用了 line_hint=120 导致 tp=0，metrics={metrics}"
    )
    assert metrics["recall"] == 1.0

    # 退化场景：没有 snippet_line / _abs_line 时，才用 line_hint
    row2 = {
        "success": True,
        "chunk_meta": {"file": "demo_target/api/payment.py", "line_start": 1, "line_end": 100},
        "parsed": {"findings": [{
            "category": "command_injection", "line_hint": 19,
            "snippet_verified": True, "snippet": "eval(func)",
        }]},
    }
    results2 = tmp_path / "audit2.jsonl"
    results2.write_text(json.dumps(row2), encoding="utf-8")
    metrics2 = benchmark.evaluate(str(results2), truth)
    assert metrics2["tp"] == 1  # line_hint=19 在 LINE_WINDOW=10 内命中 20


def _row_with(findings, file="demo_target/api/payment.py", line_start=1, line_end=120):
    return {
        "success": True,
        "chunk_meta": {"file": file, "line_start": line_start, "line_end": line_end},
        "parsed": {"findings": findings},
    }


def test_benchmark_requires_snippet_coverage_not_just_line_window(tmp_path):
    """行窗口内的「另一处同名漏洞」不能算 TP：必须摘录真的覆盖真值行。

    回归点：payment.py 里 eval 在 16-18 行、os.system 在 25 行，两者都是 command_injection。
    旧逻辑只看 |25-16|=9 <= 10 就把 os.system 记成命中，实测虚高 Recall。
    """
    truth = [{"file": "demo_target/api/payment.py", "line": 25,
              "category": "command_injection", "desc": "os.system 注入"}]
    row = _row_with([{
        "category": "command_injection", "cwe": "CWE-78",
        "snippet": "cmd = build()\nresult = eval(cmd)\nreturn result",
        "snippet_line": 16, "snippet_verified": True, "line_hint": 17,
    }])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth)
    assert metrics["tp"] == 0, "摘录 16-18 未覆盖 25 行，不应记为命中"
    assert metrics["fn"] == 1
    assert metrics["shadow_hits"] == []  # 是漏报，不是挤占


def test_benchmark_marks_shadow_hit_when_one_finding_covers_two_truths(tmp_path):
    """一条标记覆盖了两条相邻真值时，第二条记为挤占而非检测失败。"""
    truth = [
        {"file": "demo_target/api/payment.py", "line": 97,
         "category": "hardcoded_secret", "desc": "硬编码 DB 密码"},
        {"file": "demo_target/api/payment.py", "line": 98,
         "category": "hardcoded_secret", "desc": "硬编码 API Key"},
    ]
    row = _row_with([{
        "category": "hardcoded_secret", "cwe": "CWE-798",
        "snippet": "// 密钥\nDB_PASSWORD = \"admin123\"\nAPI_KEY = \"sk_live_51\"",
        "snippet_line": 96, "snippet_verified": True, "line_hint": 97,
    }])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth)
    assert metrics["tp"] == 1
    assert metrics["fn"] == 1
    assert len(metrics["shadow_hits"]) == 1
    assert metrics["shadow_hits"][0]["truth"]["line"] == 98   # 97 已命中，98 被挤占
    assert metrics["shadow_hits"][0]["covered_by"]["line"] == 96
    assert metrics["shadow_hits"][0]["covered_by"]["used_by_other_truth"] is True


def test_benchmark_dedupes_duplicate_findings(tmp_path):
    """同一条漏洞被多条规则各报一次，只应计入一次，避免放大精确率分母。"""
    same = {
        "category": "command_injection", "snippet": "eval(cmd)",
        "snippet_line": 17, "snippet_verified": True, "line_hint": 17,
    }
    row = _row_with([dict(same, cwe="CWE-95"), dict(same, cwe="CWE-78")])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), [])
    assert metrics["ai_findings_count"] == 1
    assert metrics["fp"] == 1


def test_benchmark_v2_keeps_same_snippet_at_distant_locations():
    """P1：同片段出现在文件不同位置时，benchmark 不应折叠成一个评测单元。"""
    def item(line):
        return {
            "file": "app.py",
            "category": "command_injection",
            "line_hint": line,
            "raw": {"snippet": "eval(cmd)", "snippet_line": line,
                    "category": "command_injection"},
        }

    far = benchmark._merge_findings([item(10), item(500)], "v2")
    assert len(far) == 2
    assert [f["line_hint"] for f in far] == [10, 500]

    near = benchmark._merge_findings([item(10), item(25)], "v2")
    assert len(near) == 1
    assert near[0]["lines"] == [10, 25]


# ============================================================================
# benchmark v2 口径
# ============================================================================
def test_benchmark_v2_anchor_hit_ignores_bad_line(tmp_path):
    """anchor 命中即 TP：模型把行号估到 60，但摘录确实是真值 17 行的 shell=True。"""
    truth = [{
        "id": "T-anchor", "file": "demo_target/api/payment.py", "line": 17,
        "anchor": r"subprocess\.call\([^)]*shell\s*=\s*True",
        "category": "command_injection", "desc": "shell=True",
    }]
    row = _row_with([{
        "category": "command_injection", "snippet": "subprocess.call(cmd, shell=True)",
        "snippet_line": 60, "snippet_verified": True, "line_hint": 60,
    }])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth)
    assert metrics["match_policy"] == "v2"
    assert (metrics["tp"], metrics["fn"]) == (1, 0)

    # v1 只看行窗口 + 摘录覆盖，同一份数据应判漏报
    old = benchmark.evaluate(str(results), truth, match_policy="v1")
    assert (old["tp"], old["fn"]) == (0, 1)


def test_benchmark_v2_category_set_intersection(tmp_path):
    """一个位置有多种可能分类时，category_set 取交集命中即可。"""
    truth = [{"file": "demo_target/core/crypto.py", "line": 14,
              "category_set": ["sql_injection", "insecure_deserialization"],
              "desc": "一处多类别"}]
    row = _row_with([{
        "category": "insecure_deserialization", "snippet": "pickle.loads(data)",
        "snippet_line": 14, "snippet_verified": True,
    }], file="demo_target/core/crypto.py")
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth)
    assert metrics["tp"] == 1
    assert metrics["per_category"]["sql_injection"]["tp"] == 1
    assert metrics["per_category"]["insecure_deserialization"]["tp"] == 1


def test_benchmark_negative_silent_truth_counts_as_fp_but_not_recall_denominator(tmp_path):
    """负例位置被报到：计入 FP 和 precision 分母，但不进 Recall 分母。"""
    truth = [
        {"file": "demo_target/auth/login.py", "line": 20, "category": "sql_injection",
         "desc": "字符串拼接"},
        {"file": "demo_target/auth/login.py", "line": 60, "category": "sql_injection",
         "expected": "silent", "desc": "参数化查询，安全"},
    ]
    row = _row_with([
        {"category": "sql_injection", "snippet": "query = \"SELECT * FROM users WHERE id=\" + uid",
         "snippet_line": 20, "snippet_verified": True},
        {"category": "sql_injection",
         "snippet": "cursor.execute(\"SELECT * FROM users WHERE id=%s\", (uid,))",
         "snippet_line": 60, "snippet_verified": True},
    ], file="demo_target/auth/login.py")
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth)
    assert (metrics["tp"], metrics["fp"], metrics["fn"]) == (1, 1, 0)
    assert metrics["recall"] == 1.0
    assert metrics["precision"] == 0.5
    assert metrics["negative_truth_count"] == 1
    assert metrics["negatives"]["total"] == 1
    assert metrics["negatives"]["safe_flagged"] == 1
    assert metrics["negatives"]["safe_flagged_rate"] == 1.0


def test_benchmark_prescreened_chunks_excluded_from_parse_rate(tmp_path):
    """预筛跳过不能算进解析成功率，也不能抬高有效审计覆盖率。"""
    rows = [
        {"success": True, "prescreened": True, "parsed": {"findings": []},
         "chunk_meta": {"file": "t/a.py", "line_start": 1, "line_end": 2}},
        {"success": False, "prescreened": False, "parsed": None,
         "chunk_meta": {"file": "t/b.py", "line_start": 3, "line_end": 4}},
    ]
    results = tmp_path / "audit.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), [])
    assert metrics["total_chunks"] == 2
    assert metrics["prescreened_chunks"] == 1
    assert metrics["model_audited_chunks"] == 1
    assert metrics["success_chunks"] == 0
    assert metrics["parse_success_rate"] == 0.0
    assert metrics["coverage_rate"] == 0.5


def test_benchmark_builtin_truth_has_negatives_and_difficulty():
    """内置真值必须同时包含正例、silent 负例和 L1/L2 难度，避免文档与数据脱节。"""
    truth = benchmark.load_ground_truth()
    expected = [t["expected"] for t in truth]
    assert expected.count("vuln") == 35
    assert expected.count("silent") == 10
    assert len(truth) == 45
    levels = {t["difficulty"] for t in truth}
    assert levels <= {"L1", "L2", "L3", "L4", "unspecified"}
    assert {"L1", "L2"} <= levels
    assert len({t["file"] for t in truth}) == 7


def test_benchmark_v2_merges_same_snippet_across_categories(tmp_path):
    """同一片段被多条规则报成不同类别时聚合为一条，不按类别拆大分母。"""
    same = {"snippet": "eval(cmd)", "snippet_line": 17,
            "snippet_verified": True, "line_hint": 17}
    row = _row_with([
        dict(same, category="command_injection"),
        dict(same, category="sql_injection"),
    ])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), [])
    assert metrics["ai_findings_count"] == 1
    assert metrics["fp"] == 1
    assert metrics["false_positives"][0]["categories"] == [
        "command_injection", "sql_injection"]


def test_benchmark_language_breakdown_and_confidence_intervals(tmp_path):
    truth = [
        {"file": "demo_target/auth/login.py", "line": 20,
         "category": "sql_injection", "desc": "Python"},
        {"file": "demo_target/internal/service/insecure.go", "line": 35,
         "category": "sql_injection", "desc": "Go"},
    ]
    rows = [
        _row_with([{"category": "sql_injection", "snippet": "py",
                    "snippet_line": 20, "snippet_verified": True}],
                  file="demo_target/auth/login.py"),
        _row_with([{"category": "sql_injection", "snippet": "go",
                    "snippet_line": 35, "snippet_verified": True}],
                  file="demo_target/internal/service/insecure.go"),
    ]
    results = tmp_path / "audit.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth, bootstrap=50)
    assert set(metrics["per_language"]) == {"python", "go"}
    assert metrics["per_language"]["go"]["recall"] == 1.0
    lo, hi = metrics["recall_ci"]
    assert 0.0 <= lo <= hi <= 1.0
    assert metrics["bootstrap"]["n"] == 50
    assert metrics["bootstrap"]["recall"][0] <= metrics["bootstrap"]["recall"][1]
    assert metrics["bootstrap"]["precision"][0] <= metrics["bootstrap"]["precision"][1]


def test_benchmark_group_adjacent_recall(tmp_path):
    """相邻真值被一条标记同时覆盖时，组口径召回为 1，严格口径仍为 0.5。"""
    truth = [
        {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 97,
         "category": "hardcoded_secret", "desc": "DB 密码"},
        {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 98,
         "category": "hardcoded_secret", "desc": "API Key"},
    ]
    row = _row_with([{
        "category": "hardcoded_secret",
        "snippet": "DB_PASSWORD = \"admin123\"\nAPI_KEY = \"sk_live_51\"",
        "snippet_line": 97, "snippet_verified": True,
    }], file="demo_target/com/example/demo/InsecureHandler.java")
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")

    metrics = benchmark.evaluate(str(results), truth, group_adjacent=True)
    assert metrics["recall"] == 0.5
    assert metrics["group_recall"]["groups"] == 1
    assert metrics["group_recall"]["covered_groups"] == 1
    assert metrics["group_recall"]["recall"] == 1.0


def test_benchmark_split_filter(tmp_path):
    truth = [
        {"file": "demo_target/x.py", "line": 5, "category": "xss", "split": "dev"},
        {"file": "demo_target/x.py", "line": 50, "category": "xss", "split": "holdout"},
    ]
    results = tmp_path / "audit.jsonl"
    results.write_text("", encoding="utf-8")

    all_metrics = benchmark.evaluate(str(results), truth)
    holdout = benchmark.evaluate(str(results), truth, split="holdout")
    assert all_metrics["ground_truth_count"] == 2
    assert holdout["ground_truth_count"] == 1
    assert holdout["split"] == "holdout"
    assert holdout["vuln_truth_count"] == 1


def test_load_ground_truth_v2_defaults_and_validation(tmp_path):
    path = tmp_path / "truth.json"
    path.write_text(json.dumps([
        {"file": "demo_target/auth/login.py", "line": 10, "category": "hardcoded_secret"},
        {"file": "demo_target/auth/login.py", "anchor": r"hashlib\.md5",
         "category_set": ["weak_crypto"], "difficulty": "L3",
         "cross_file": True, "group_id": "g1", "split": "holdout"},
    ]), encoding="utf-8")

    truth = benchmark.load_ground_truth(str(path))
    assert truth[0]["id"] == "T001"
    assert truth[0]["difficulty"] == benchmark.UNSPECIFIED
    assert truth[0]["tolerance"] == benchmark.LINE_WINDOW
    assert truth[0]["lang"] == "python"
    assert truth[0]["expected"] == "vuln"
    assert truth[1]["line"] == 0
    assert truth[1]["category_set"] == ["weak_crypto"]
    assert truth[1]["cross_file"] is True

    path.write_text(json.dumps([
        {"file": "demo_target/x.py", "line": 1, "category": "xss", "expected": "safe"}
    ]), encoding="utf-8")
    with pytest.raises(ValueError, match="silent"):
        benchmark.load_ground_truth(str(path))


def test_benchmark_cli_json_out_and_policy_label(tmp_path):
    row = _row_with([{"category": "command_injection", "snippet": "eval(cmd)",
                      "snippet_line": 16, "snippet_verified": True}])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out = tmp_path / "metrics.json"

    cli = CliRunner().invoke(benchmark.main, [
        "-r", str(results), "--json-out", str(out),
        "--bootstrap", "20", "--group-adjacent",
    ])
    assert cli.exit_code == 0, cli.output
    assert "匹配口径：v2" in cli.output

    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["match_policy"] == "v2"
    assert payload["truth_version"]
    assert payload["bootstrap"]["n"] == 20
    assert payload["group_recall"] is not None


# ============================================================================
# 导出报告：排序 / 证据链 / 覆盖盲区 / 复核状态
# ============================================================================
def _audit_row(file, findings, line_start=1, line_end=100, **extra):
    row = {
        "success": True,
        "chunk_meta": {"file": file, "line_start": line_start, "line_end": line_end},
        "parsed": {"findings": findings},
    }
    row.update(extra)
    return row


def test_export_report_sorts_by_risk_and_renders_evidence_chain(tmp_path):
    row = _audit_row("demo_target/auth/login.py", [
        {"category": "weak_transport", "snippet": 'url = "http://old"', "line_hint": 5,
         "snippet_verified": True, "snippet_line": 5, "confidence": "low"},
        {"category": "command_injection", "snippet": "eval(cmd)", "line_hint": 20,
         "snippet_verified": True, "snippet_line": 20, "confidence": "high",
         "cwe": "CWE-78", "reason": "用户可控输入进入 eval"},
    ])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out)])
    assert cli.exit_code == 0, cli.output
    report = (out / "findings_report.md").read_text(encoding="utf-8")

    # 高风险命令注入排在低风险弱传输之前
    assert report.index("潜在 command_injection") < report.index("潜在 weak_transport")
    assert "（待核验）" in report
    assert "Finding ID" in report and "fp-v1:" in report
    assert "证据版本" in report
    assert "CWE-78" in report and "用户可控输入进入 eval" in report
    assert "## 1. 本次运行质量摘要" in report
    assert "## 4. 待核验可疑点" in report

    summary = json.loads((out / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["ordering"]["policy"].startswith("risk>confidence")
    high = summary["findings_by_category"]["command_injection"][0]
    assert high["finding_id"].startswith("fp-v1:")
    assert high["review"]["status"] == "unreviewed"
    assert summary["run_quality"]["chunks"]["total"] == 1


def test_export_prescreened_chunks_are_listed_as_blind_spots(tmp_path):
    rows = [
        {"success": True, "prescreened": True,
         "chunk_meta": {"file": "demo_target/utils/stats.py", "line_start": 1, "line_end": 30},
         "parsed": {"findings": []}},
        {"success": False, "parse_error": "JSON 截断",
         "chunk_meta": {"file": "demo_target/utils/bad.py", "line_start": 31, "line_end": 60}},
    ]
    results = tmp_path / "audit.jsonl"
    results.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    out = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out)])
    assert cli.exit_code == 0, cli.output
    report = (out / "findings_report.md").read_text(encoding="utf-8")
    assert "覆盖盲区" in report
    assert "预筛跳过的切片" in report
    assert "demo_target/utils/stats.py" in report
    assert "demo_target/utils/bad.py" in report
    assert "不能据此判断该范围安全" in report

    summary = json.loads((out / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["prescreened_chunks"] == 1
    assert summary["stats"]["prescreened_chunk_list"][0]["file"] == "demo_target/utils/stats.py"
    assert summary["run_quality"]["chunks"]["effective"] == 0


def test_export_report_embeds_review_status_from_reviews_json(tmp_path):
    row = _audit_row("demo_target/auth/login.py", [
        {"category": "sql_injection", "snippet": "cursor.execute(sql)",
         "line_hint": 20, "snippet_verified": True, "snippet_line": 20,
         "confidence": "high"},
    ])
    results = tmp_path / "audit.jsonl"
    results.write_text(json.dumps(row), encoding="utf-8")
    out = tmp_path / "out"

    cli = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out)])
    assert cli.exit_code == 0, cli.output
    summary = json.loads((out / "findings_summary.json").read_text(encoding="utf-8"))
    fid = summary["findings_by_category"]["sql_injection"][0]["finding_id"]

    (out / "reviews.json").write_text(json.dumps({
        "schema_version": 2, "fingerprint_scheme": "fp-v1",
        "reviews": {fid: {"status": "confirmed", "reviewer": "alice",
                          "reason_tag": None, "note": "已核实",
                          "updated_at": "2026-12-01T00:00:00", "history": []}},
    }, ensure_ascii=False), encoding="utf-8")

    cli2 = CliRunner().invoke(export_findings.main, ["-r", str(results), "-o", str(out)])
    assert cli2.exit_code == 0, cli2.output
    report = (out / "findings_report.md").read_text(encoding="utf-8")
    assert "已人工确认" in report and "alice" in report

    summary2 = json.loads((out / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary2["run_quality"]["review"]["confirmed"] == 1
    assert summary2["run_quality"]["review"]["pending"] == 0


def test_benchmark_recall_ceiling_separates_prescreened_truth(tmp_path):
    """预筛跳过的真值不算模型漏报：Recall ceiling 必须低于 100%，Recall@audited 单独给。"""
    truth = [
        {"file": "demo_target/a.py", "line": 10, "category": "sql_injection"},
        {"file": "demo_target/a.py", "line": 50, "category": "sql_injection"},
    ]
    rows = [
        {"success": True, "prescreened": True,
         "chunk_meta": {"file": "demo_target/a.py", "line_start": 1, "line_end": 30},
         "parsed": {"findings": []}},
        {"success": True,
         "chunk_meta": {"file": "demo_target/a.py", "line_start": 31, "line_end": 60},
         "parsed": {"findings": [{
             "category": "sql_injection", "snippet": "cursor.execute(sql)",
             "line_hint": 19, "snippet_verified": True, "snippet_line": 50,
         }]}},
    ]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    m = benchmark.evaluate(str(path), truth)
    assert m["truth_prescreened_only"] == 1
    assert m["truth_audited"] == 1
    assert m["recall_ceiling"] == 0.5
    assert m["recall"] == 0.5
    assert m["recall_at_audited"] == 1.0
    assert m["unaudited_truths"][0]["state"] == "prescreened"


def test_benchmark_counts_truth_outside_any_chunk(tmp_path):
    """真值落在切片覆盖之外时，必须显示为 no_chunk，而不是悄悄算成 FN。"""
    truth = [{"file": "demo_target/a.py", "line": 999, "category": "sql_injection"}]
    rows = [{"success": True,
             "chunk_meta": {"file": "demo_target/a.py", "line_start": 1, "line_end": 30},
             "parsed": {"findings": []}}]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    m = benchmark.evaluate(str(path), truth)
    assert m["truth_no_chunk"] == 1
    assert m["recall_ceiling"] == 0.0
    assert m["unaudited_truths"][0]["state"] == "no_chunk"


def test_mcnemar_exact_p_values():
    assert benchmark.mcnemar_exact(0, 0) == 1.0
    # 5:0 的双侧精确 p = 2 * (1/32)
    assert abs(benchmark.mcnemar_exact(5, 0) - 0.0625) < 1e-9
    # 对称
    assert benchmark.mcnemar_exact(3, 1) == benchmark.mcnemar_exact(1, 3)
    # 均衡的不一致对 -> p 接近 1
    assert benchmark.mcnemar_exact(2, 2) > 0.5


def test_compare_runs_reports_paired_counts(tmp_path):
    truth = [{"file": "demo_target/a.py", "line": 10, "category": "sql_injection"},
             {"file": "demo_target/a.py", "line": 20, "category": "sql_injection"},
             {"file": "demo_target/a.py", "line": 30, "category": "sql_injection"}]

    def row(hit_lines):
        # 每行用不同 snippet：v2 会把"同片段、行距<=20"的标记合并成一个单元，
        # 同片段会让本测试测到的是去重逻辑而不是配对逻辑
        findings = [{"category": "sql_injection", "snippet": f"cursor.execute(sql_{line})",
                     "line_hint": line, "snippet_verified": True, "snippet_line": line}
                    for line in hit_lines]
        return {"success": True,
                "chunk_meta": {"file": "demo_target/a.py", "line_start": 1, "line_end": 40},
                "parsed": {"findings": findings}}

    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    a.write_text(json.dumps(row([10, 20])), encoding="utf-8")
    b.write_text(json.dumps(row([10, 30])), encoding="utf-8")

    comparison = benchmark.compare_runs(str(a), str(b), truth)
    assert comparison["both_hit"] == 1
    assert comparison["only_a"] == 1
    assert comparison["only_b"] == 1
    assert comparison["neither"] == 0  # 三条真值分别被"都中/仅A/仅B"覆盖
    assert comparison["mcnemar_p"] == 1.0
    assert comparison["a"]["tp"] == 2 and comparison["b"]["tp"] == 2
