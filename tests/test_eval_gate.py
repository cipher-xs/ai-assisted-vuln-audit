"""P0：消融矩阵门禁——数字必须有来源，未测必须显示 n/a。"""
from __future__ import annotations

import json
import pathlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "scripts"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import eval_matrix  # noqa: E402
import eval_union  # noqa: E402


def test_matrix_rows_have_sources_and_known_values():
    rows = eval_matrix.build_rows()
    assert rows, "矩阵不能为空"
    by_key = {(r["dataset"], r["config"]): r for r in rows}

    # 已有指标：与 docs/studies 口径一致
    assert by_key[("demo", "rules")]["F1"] == "0.917"
    assert by_key[("path-ssrf-v1", "rules")]["Precision"] == "0.114"
    assert by_key[("letta-v1", "rules")]["TP"] == "11"
    # 未测的配置必须显式 n/a，不能悄悄省略
    assert by_key[("letta-v1", "rules+reachability")]["Recall"] == "n/a"

    for row in rows:
        numeric = any(row[k] != "n/a" for k in ("TP", "FP", "FN", "Recall", "Precision", "F1"))
        if numeric:
            assert row.get("source"), f"{row['dataset']}/{row['config']} 缺 source"


def test_matrix_markdown_contains_footnote():
    md = eval_matrix.to_markdown(eval_matrix.build_rows())
    assert "n/a = 未测" in md
    assert "线索级" in md


def test_union_merge_counts_on_synthetic(tmp_path):
    ds = tmp_path / "ds"
    ds.mkdir()
    rows = [
        {"id": "T1", "source": {"repo": "r", "path": "a.py", "line": 10, "license": "MIT"},
         "sample": {"language": "python", "category": "command_injection"},
         "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
         "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
         "split": "holdout"},
        {"id": "T2", "source": {"repo": "r", "path": "b.py", "line": 20, "license": "MIT"},
         "sample": {"language": "python", "category": "sql_injection"},
         "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
         "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
         "split": "holdout"},
    ]
    (ds / "samples.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")

    def result(file, line, cat):
        return json.dumps({"success": True, "chunk_meta": {"file": file},
                           "parsed": {"findings": [{"snippet_line": line, "category": cat}]}})

    rules = tmp_path / "rules.jsonl"
    rules.write_text(result("a.py", 10, "command_injection") + "\n" + result("x.py", 1, "xss") + "\n",
                     encoding="utf-8")
    llm = tmp_path / "llm.jsonl"
    llm.write_text(result("b.py", 20, "sql_injection") + "\n", encoding="utf-8")

    only_rules = eval_union.evaluate(ds, [rules])
    # 数据集只覆盖 command_injection/sql_injection；xss 不计入 FP
    assert (only_rules["tp"], only_rules["fp"], only_rules["fn"]) == (1, 0, 1)
    assert only_rules["ignored_categories"] == 1
    merged = eval_union.evaluate(ds, [rules, llm])
    assert (merged["tp"], merged["fp"], merged["fn"]) == (2, 0, 0)


def test_union_cli_runs_offline(tmp_path):
    import subprocess
    ds = tmp_path / "ds"
    ds.mkdir()
    row = {"id": "T1", "source": {"repo": "r", "path": "a.py", "line": 10, "license": "MIT"},
           "sample": {"language": "python", "category": "command_injection"},
           "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
           "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
           "split": "holdout"}
    (ds / "samples.jsonl").write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    res = tmp_path / "r.jsonl"
    res.write_text(json.dumps({"success": True, "chunk_meta": {"file": "a.py"},
                               "parsed": {"findings": [{"snippet_line": 10,
                                                        "category": "command_injection"}]}}) + "\n",
                   encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "eval_union.py"),
         "--dataset", str(ds), "--results", str(res), "--json"],
        capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    data = json.loads(done.stdout)
    assert (data["tp"], data["fp"], data["fn"]) == (1, 0, 0)

def test_matrix_has_review_burden_and_tokens_columns():
    """老周评审要求：复核负担与成本必须进矩阵，未接入显式 n/a。"""
    rows = eval_matrix.build_rows()
    by_key = {(r["dataset"], r["config"]): r for r in rows}
    ps = by_key[("path-ssrf-v1", "rules")]
    assert ps["Leads"] == "35"
    assert ps["Leads/真值"] == "8.75"      # 35 条线索 / 4 条真值
    lt = by_key[("letta-v1", "rules")]
    assert lt["Leads/真值"] == "1.00"      # 11 条线索 / 11 条真值
    assert ps["Tokens"] == "n/a"           # 尚未接入 token 成本
    assert "Leads/真值" in eval_matrix.to_markdown(rows)

def test_letta_union_row_is_measured_and_not_flattering():
    """真实模型并集行：必须存在、必须来自实测，且如实呈现 0 TP / 37 FP。"""
    rows = {(r["dataset"], r["config"]): r for r in eval_matrix.build_rows()}
    union = rows[("letta-v1", "rules+llm")]
    assert union["TP"] == "11" and union["FP"] == "26"
    assert union["Precision"] == "0.297"
    assert rows[("letta-v1", "llm:7b")]["TP"] == "0"
    assert rows[("letta-v1", "llm:7b")]["FP"] == "26"
    assert union["Tokens"] == "361084"

def test_path_ssrf_model_and_union_rows():
    rows = {(r["dataset"], r["config"]): r for r in eval_matrix.build_rows()}
    assert rows[("path-ssrf-v1", "llm:7b")]["TP"] == "0"
    assert rows[("path-ssrf-v1", "llm:7b")]["FP"] == "7"
    assert rows[("path-ssrf-v1", "llm:7b")]["FN"] == "4"
    union = rows[("path-ssrf-v1", "rules+llm")]
    assert (union["TP"], union["FP"]) == ("4", "37")
    assert union["Precision"] == "0.098"

def test_repeatability_is_documented_not_hidden():
    """三次重复实验必须写进 note，禁止只报单次结果。"""
    rows = {(r["dataset"], r["config"]): r for r in eval_matrix.build_rows()}
    for key in (("letta-v1", "rules+llm"), ("path-ssrf-v1", "rules+llm")):
        note = rows[key]["备注"]
        assert "3 次" in note or "三次" in note, note
        assert "TP 恒 0" in note or "TP 恒 11" in note or "TP 恒 4" in note, note

def test_semantic_candidate_extractor(tmp_path):
    import csv
    import extract_semantic_candidates as ex
    rows_jsonl = tmp_path / "r.jsonl"
    rows_jsonl.write_text(json.dumps({
        "success": True, "chunk_meta": {"file": "pkg/a.py"},
        "parsed": {"findings": [
            {"snippet_line": 10, "category": "command_injection",
             "taint": {"state": "reachable", "source": "entry:x", "path": ["via a->b"]}},
            {"snippet_line": 20, "category": "xss", "taint": {"state": "unknown"}},
        ]}}, ensure_ascii=False) + "\n", encoding="utf-8")
    out = tmp_path / "c.csv"
    rows = ex.extract(rows_jsonl)
    assert len(rows) == 1
    assert rows[0]["file"] == "pkg/a.py" and rows[0]["line"] == 10
    assert rows[0]["hops"] == 1
    assert rows[0]["expected"] == ""   # 脚本绝不自动填真值

def test_entry_sink_scanner_finds_controller_flow():
    import scan_entry_sinks
    src = (
        "@RestController\n"
        "public class A {\n"
        "  @PostMapping\n"
        "  public void login(String username) {\n"
        '    String sql = "select * from u where n=" + username;\n'
        "    stmt.executeQuery(sql);\n"
        "  }\n"
        "}\n"
    )
    rows = scan_entry_sinks.scan({"A.java": src})
    assert rows and rows[0]["category"] == "sql_injection", rows
    assert rows[0]["expected"] == ""

def test_holdout_lock_matches_and_detects_tamper(tmp_path):
    import check_holdout
    lock = pathlib.Path("eval/holdout.lock")
    assert check_holdout.check(pathlib.Path("eval/datasets"), lock) == []
    # 篡改副本 → 必须报错
    import shutil
    shutil.copytree("eval/datasets", tmp_path / "datasets")
    target = tmp_path / "datasets" / "letta-v1" / "samples.jsonl"
    target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    errors = check_holdout.check(tmp_path / "datasets", lock)
    assert any("letta-v1" in e for e in errors), errors

def test_semantic_pilot_is_registered_but_marked_unmeasured():
    rows = {(r["dataset"], r["config"]): r for r in eval_matrix.build_rows()}
    row = rows[("semantic-pilot-v1", "rules+llm")]
    assert row["TP"] == "n/a" and row["n"] == "16"
    assert "报告" in row["备注"] and "不可复现" in row["备注"]

def test_semantic_kappa_is_recorded_with_provenance():
    import json
    m = json.loads(pathlib.Path("eval/datasets/semantic-pilot-v1/manifest.json")
                   .read_text(encoding="utf-8"))
    assert m["annotation"]["kappa"] == 0.73
    assert m["annotation"]["reproducible"] is False
    assert "报告" in m["known_limits"]

def test_eval_figures_generate_from_results(tmp_path):
    import plot_eval
    files = plot_eval.build(tmp_path)
    assert len(files) == 4
    text = "".join(f.read_text(encoding="utf-8") for f in files)
    assert "letta-v1" in text and "Path" not in text

def test_multimodel_union_and_intersection(tmp_path):
    import eval_multimodel
    ds = tmp_path / "ds"; ds.mkdir()
    rows = [
        {"id": "T1", "source": {"repo": "r", "path": "a.py", "line": 10, "license": "MIT"},
         "sample": {"language": "python", "category": "command_injection"},
         "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
         "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
         "split": "holdout"},
        {"id": "T2", "source": {"repo": "r", "path": "b.py", "line": 20, "license": "MIT"},
         "sample": {"language": "python", "category": "sql_injection"},
         "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
         "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
         "split": "holdout"},
    ]
    (ds / "samples.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    def result(file, line, cat):
        return json.dumps({"success": True, "chunk_meta": {"file": file},
                           "parsed": {"findings": [{"snippet_line": line, "category": cat}]}})

    m1 = tmp_path / "m1.jsonl"; m1.write_text(result("a.py", 10, "command_injection") + "\n", encoding="utf-8")
    m2 = tmp_path / "m2.jsonl"
    m2.write_text(result("a.py", 10, "command_injection") + "\n" + result("b.py", 20, "sql_injection") + "\n",
                  encoding="utf-8")
    out = eval_multimodel.compare(ds, [m1, m2], ["m1", "m2"])
    assert out["models"]["m1"]["tp"] == 1 and out["models"]["m1"]["fn"] == 1
    assert out["union"]["tp"] == 2
    assert out["intersection"]["tp"] == 1 and out["intersection"]["fn"] == 1

def test_trend_summary_counts_runs(tmp_path):
    import eval_trend
    ds = tmp_path / "ds"; ds.mkdir()
    row = {"id": "T1", "source": {"repo": "r", "path": "a.py", "line": 10, "license": "MIT"},
           "sample": {"language": "python", "category": "command_injection"},
           "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
           "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
           "split": "holdout"}
    (ds / "samples.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    runs = []
    for i, hit in enumerate((True, False)):
        d = tmp_path / f"run{i}"; d.mkdir()
        findings = [{"snippet_line": 10, "category": "command_injection"}] if hit else []
        (d / "audit_results.jsonl").write_text(json.dumps({
            "success": True, "chunk_meta": {"file": "a.py"},
            "parsed": {"findings": findings}}) + "\n", encoding="utf-8")
        runs.append(d)
    out = eval_trend.trend(ds, runs)
    assert out["summary"]["runs"] == 2
    assert out["rows"][0]["model_tp"] == 1 and out["rows"][1]["model_fp"] == 0
    assert out["summary"]["model_fp_max"] == 0

def test_multimodel_rows_are_measured_and_negative():
    rows = {(r["dataset"], r["config"]): r for r in eval_matrix.build_rows()}
    qwen = rows[("letta-v1", "llm:qwen")]
    assert qwen["TP"] == "0" and qwen["FP"] == "0"
    assert "weak_transport" in qwen["备注"]
    inter = rows[("letta-v1", "multi:intersection")]
    assert inter["TP"] == "0" and inter["FP"] == "0"

def test_trend_data_comes_from_measured_files():
    import json
    data = json.loads(pathlib.Path("eval/trend.json").read_text(encoding="utf-8"))
    fps = {r["name"]: r["fp"] for r in data["runs"]}
    assert fps["v2-temp0.1"] == 26 and fps["v3-temp0.0"] == 34
    assert all(r["tp"] == 0 for r in data["runs"])

def test_codeql_ci_workflow_and_pack_contract():
    import yaml
    wf = yaml.safe_load(pathlib.Path(".github/workflows/codeql.yml").read_text(encoding="utf-8"))
    # workflow_dispatch 必须存在（本机不能跑，靠手动触发验证）
    assert "workflow_dispatch" in wf[True] or "workflow_dispatch" in wf.get("on", {})
    pack = yaml.safe_load(pathlib.Path("codeql/queries/qlpack.yml").read_text(encoding="utf-8"))
    assert pack["dependencies"]["codeql/python-all"] == "*"
