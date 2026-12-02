import hashlib
import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

import run_audit
import run_all
import slice_source

ROOT = Path(__file__).resolve().parent.parent


def test_run_all_counts_prescreened_separately_from_model_success(tmp_path):
    """P0-1：run_all 的 gate 不能把预筛跳过算成模型审计成功。"""
    audit = tmp_path / "audit.jsonl"
    rows = [
        {"success": True, "prescreened": True},
        {"success": False, "prescreened": False},
    ]
    audit.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    total, ok, prescreened = run_all._count_audit_results(audit)
    assert (total, ok, prescreened) == (2, 0, 1)


def test_repeat_aggregate_skips_non_demo_without_ground_truth(tmp_path, capsys):
    """P1：非 demo target 且未提供真值时，repeat 汇总不能拿内置 demo 真值打分。"""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "audit_results.jsonl").write_text("{}\n", encoding="utf-8")

    run_all._aggregate_run_metrics([run_dir], tmp_path / "real_project", None)
    assert "跳过汇总" in capsys.readouterr().out


def test_repeat_aggregate_forwards_custom_ground_truth(tmp_path, monkeypatch):
    """P1：提供 --ground-truth 时，汇总必须使用该真值而不是内置 demo 真值。"""
    import benchmark

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "audit_results.jsonl").write_text("{}\n", encoding="utf-8")
    truth_path = tmp_path / "truth.json"
    truth_path.write_text("[]", encoding="utf-8")

    captured: dict = {}
    monkeypatch.setattr(benchmark, "load_ground_truth",
                        lambda p: [{"file": "x.py", "line": 1, "category_set": ["xss"]}])

    def fake_evaluate(results, truth=None):
        captured["truth"] = truth
        return {"tp": 1, "fn": 0, "fp": 0,
                "recall": 1.0, "precision": 1.0, "f1": 1.0}

    monkeypatch.setattr(benchmark, "evaluate", fake_evaluate)
    run_all._aggregate_run_metrics([run_dir], tmp_path, truth_path)

    assert captured["truth"] and captured["truth"][0]["file"] == "x.py"


def test_slice_overlap_guard_and_source_hash(tmp_path):
    source = tmp_path / "a.py"
    source.write_text("\n".join(f"line_{i}" for i in range(25)), encoding="utf-8")
    chunks = slice_source.slice_file(source, max_lines=10, overlap=10)
    assert 0 < len(chunks) <= 25  # 有限结束，不发生死循环
    for chunk in chunks:
        expected = hashlib.sha256(chunk["source_chunk"].encode("utf-8")).hexdigest()
        assert chunk["source_sha256"] == expected


def test_slice_skips_oversized_file(tmp_path):
    source = tmp_path / "big.py"
    source.write_text("x = 1\n" * 100, encoding="utf-8")
    assert slice_source.slice_file(source, max_lines=10, overlap=2, max_file_kb=0.001) == []


def write_slices(path, source="eval(user_input)\n"):
    chunk = {
        "file": "target/a.py", "line_start": 1, "line_end": 1,
        "source_chunk": source, "lang": "python",
    }
    path.write_text(json.dumps(chunk), encoding="utf-8")


def test_resume_reuses_only_identical_fingerprint(tmp_path):
    slices = tmp_path / "slices.jsonl"
    output = tmp_path / "audit.jsonl"
    write_slices(slices)
    args = ["-s", str(slices), "--provider", "mock", "--prompt", "code_audit_v5", "-o", str(output)]

    first = CliRunner().invoke(run_audit.main, args)
    assert first.exit_code == 0, first.output
    original = json.loads(output.read_text(encoding="utf-8"))
    assert original["cache_key"]

    second = CliRunner().invoke(run_audit.main, args)
    assert second.exit_code == 0, second.output
    assert "待审计 0 / 1 个切片" in second.output

    # 同文件、同行号，仅源码变化：必须重跑，不能复用旧结果
    write_slices(slices, "print('changed')\n")
    third = CliRunner().invoke(run_audit.main, args)
    assert third.exit_code == 0, third.output
    assert "待审计 1 / 1 个切片" not in third.output  # done=0 时不打印复用行
    changed = json.loads(output.read_text(encoding="utf-8"))
    assert changed["cache_key"] != original["cache_key"]
    assert changed["source_sha256"] != original["source_sha256"]


def test_mock_pipeline_end_to_end(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text('password = "supersecret"\neval(user_input)\n', encoding="utf-8")
    run_dir = tmp_path / "run"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--skip-benchmark",
    ]
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stdout + completed.stderr

    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "ok"
    assert manifest["audit_context"]["provider"] == "mock"
    assert manifest["audit_context"]["prompt_sha256"]
    audit = (run_dir / "audit_results.jsonl").read_text(encoding="utf-8").splitlines()
    assert audit
    row = json.loads(audit[0])
    assert row["cache_key"]
    assert row["snippet_stats"]["quarantined"] == 0
    summary = json.loads((run_dir / "findings_summary.json").read_text(encoding="utf-8"))
    assert summary["stats"]["unique_findings_count"] >= 1


def test_run_all_max_slices_filters_input(tmp_path):
    """--max-slices N 应让 run_all 只审前 N 个切片，加速快速验证。

    回归点：早期没有快速验证选项，用户想跑通完整流程但又不想等 13B，
    只能靠 mock provider；但 mock 不覆盖真实 Ollama 调用路径。
    """
    target = tmp_path / "target2"
    target.mkdir()
    # 生成 800 行 → 无论默认 max_lines=250 还是 config 的 120，都会产出 >2 个切片
    lines = [f"password{i} = 'secret{i}'\n" for i in range(799)]
    lines.append("eval(user_input)\n")
    (target / "big.py").write_text("".join(lines), encoding="utf-8")

    run_dir = tmp_path / "run2"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--skip-benchmark",
        "--max-slices", "2",
    ]
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=90)
    assert completed.returncode == 0, completed.stdout + completed.stderr

    # 全量 slices.jsonl 应 > 2 条，审计用截断后的 slices_first_2.jsonl
    total_slices = (run_dir / "slices.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(total_slices) > 2, f"测试文件应产出 > 2 个切片，实际 {len(total_slices)}"
    assert (run_dir / "slices_first_2.jsonl").exists()
    audit = (run_dir / "audit_results.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(audit) == 2, f"max_slices=2 应产出 2 条审计结果，实际 {len(audit)}"

    # manifest 应记录 max_slices 参数
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest.get("max_slices") == 2


def test_run_all_repeat_creates_separate_dirs_and_aggregates(tmp_path):
    """--repeat N 应产出 N 个独立 run 目录，并打印均值/标准差汇总。

    回归点：temperature>0 时同一配置 TP 会 ±1~2 波动，单次 run 无法判断改动效果；
    且 mock 秒级完成，若共用时间戳目录会互相覆盖。
    """
    target = tmp_path / "target3"
    target.mkdir()
    (target / "a.py").write_text(
        "import hashlib\npassword = 'secret123'\neval(user_input)\n"
        "def f(p):\n    return open(p)\n",
        encoding="utf-8",
    )

    truth = tmp_path / "truth.json"
    truth.write_text(json.dumps([
        {"file": "a.py", "line": 3, "category": "command_injection"},
    ]), encoding="utf-8")

    batch = tmp_path / "batch"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(batch), "--skip-benchmark", "--repeat", "2",
        "--ground-truth", str(truth),
    ]
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert completed.returncode == 0, completed.stdout + completed.stderr

    for name in ("batch_r1", "batch_r2"):
        audit = batch.parent / name / "audit_results.jsonl"
        assert audit.exists(), f"{name} 应独立产出 audit_results.jsonl"

    out = completed.stdout
    assert "[AGG]" in out
    assert "mean" in out and "std(pp)" in out
    assert "batch_r1" in out and "batch_r2" in out


def test_run_all_partition_status(tmp_path):
    """--partition-status：无 reviews.json 时跳过，有则生成指定分区。"""
    target = tmp_path / "target4"
    target.mkdir()
    (target / "a.py").write_text("password = 'secret123'\neval(user_input)\n",
                                 encoding="utf-8")
    run_dir = tmp_path / "run4"
    base_cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--skip-benchmark",
        "--partition-status",
    ]

    # 首次运行：尚无人工复核，分区导出应跳过
    first = subprocess.run(base_cmd, cwd=ROOT, capture_output=True, text=True, timeout=90)
    assert first.returncode == 0, first.stdout + first.stderr
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["steps"]["partition"]["skipped"] is True
    assert not (run_dir / "findings_by_status.md").exists()

    # 写入 reviews.json 后再次运行：只导出 pending+confirmed
    (run_dir / "reviews.json").write_text(json.dumps({
        "schema_version": 2, "fingerprint_scheme": "fp-v1",
        "evidence_version": None, "revision": 1, "updated_at": None,
        "reviews": {},
    }), encoding="utf-8")
    second = subprocess.run(base_cmd + ["pending,confirmed"], cwd=ROOT,
                            capture_output=True, text=True, timeout=90)
    assert second.returncode == 0, second.stdout + second.stderr
    manifest2 = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest2["steps"]["partition"]["ok"] is True
    payload = json.loads((run_dir / "findings_by_status.json").read_text(encoding="utf-8"))
    assert payload["selected_partitions"] == ["pending", "confirmed"]
    assert (run_dir / "findings_by_status.md").exists()
    # 证据报告不被分区导出覆盖
    assert (run_dir / "findings_report.md").exists()
