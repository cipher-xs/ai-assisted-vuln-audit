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
    # manifest 定稿后必须回填 run_quality，否则 UI 显示 unknown / 0s
    rq = summary["run_quality"]
    assert rq["status"] == "ok"
    assert rq["duration_s"] > 0
    # SARIF 是互操作契约：每次 run 都必须产出，否则 CI/代码扫描接不进来
    sarif = json.loads((run_dir / "findings.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    # 切片旁路清单：跳过/编码异常必须可见
    meta = json.loads((run_dir / "slices_meta.json").read_text(encoding="utf-8"))
    assert meta["chunks"] == manifest["steps"]["audit"]["slices_total"]
    # 基线默认随扫描产出，供 Webapp「模型/规则」双视图
    assert (run_dir / "baseline_results.jsonl").exists()
    assert manifest["steps"]["baseline"]["ok"] is True
    # P0-3：指标写进 manifest（拿不到的记 null/0，不估算）
    assert manifest["metrics"]["chunks"] >= 1
    assert manifest["metrics"]["model_calls"] >= 1
    # P0-6：报告必须含三节
    report = (run_dir / "findings_report.md").read_text(encoding="utf-8")
    for heading in ("## 6. 复核结论摘要", "## 7. 证据引用", "## 8. 局限声明"):
        assert heading in report, heading


def test_run_all_no_baseline_skips_baseline(tmp_path):
    """--no-baseline 时不应产出基线文件（给只想跑模型的场景留出口）。"""
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text('eval(x)\n', encoding="utf-8")
    run_dir = tmp_path / "run_nb"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--skip-benchmark", "--no-baseline",
    ]
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120)
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")
    assert not (run_dir / "baseline_results.jsonl").exists()


def test_pipeline_survives_gbk_console(tmp_path):
    """中文 Windows 默认代码页是 cp936；装饰性 emoji 不能让整条流水线崩掉。

    回归点：run_all.py 的 `[BUDGET] ✅ / ⚠️ / ❌` 在 cp936 控制台下抛
    UnicodeEncodeError，README 里"秒级验证工作流编排"的 mock 命令直接 exit 1、
    零产物；而 CI 设了 PYTHONUTF8=1，恰好把本地必现的问题遮住了。
    这里强制子进程用 cp936 输出，验证链路仍然跑通。
    """
    import os

    target = tmp_path / "gbk_target"
    target.mkdir()
    (target / "a.py").write_text('password = "supersecret"\neval(user_input)\n', encoding="utf-8")
    run_dir = tmp_path / "gbk_run"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--skip-benchmark",
    ]
    env = {**os.environ, "PYTHONIOENCODING": "cp936", "PYTHONUTF8": "0"}
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=90, env=env)
    output = (completed.stdout + completed.stderr).decode("cp936", errors="replace")
    assert completed.returncode == 0, output
    assert "UnicodeEncodeError" not in output
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "ok"


def test_run_all_decodes_child_output_as_utf8():
    """子进程固定按 UTF-8 输出，父进程按 UTF-8 解码，不再依赖本机 locale。"""
    assert run_all._decode("中文切片".encode("utf-8")) == "中文切片"
    assert run_all._decode(None) == ""
    assert run_all._decode("已是字符串") == "已是字符串"


def test_run_all_with_baseline_produces_head_to_head(tmp_path):
    """--with-baseline 必须真的跑规则基线，并把对比结果落进 manifest。

    这是"这些洞到底需不需要 LLM"的证据链：没有它，项目就只是"我们用了 AI"。
    """
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text(
        'import hashlib\nh = hashlib.md5(data).hexdigest()\n', encoding="utf-8")
    run_dir = tmp_path / "run_baseline"
    cmd = [
        sys.executable, str(ROOT / "scripts" / "run_all.py"),
        "--target", str(target), "--provider", "mock",
        "--output-dir", str(run_dir), "--with-baseline",
    ]
    completed = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120)
    output = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")
    assert completed.returncode == 0, output

    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["steps"]["baseline"]["ok"] is True
    assert (run_dir / "baseline_results.jsonl").exists()
    baseline_rows = [
        json.loads(line)
        for line in (run_dir / "baseline_results.jsonl").read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert baseline_rows[0]["audit_context"]["provider"] == "baseline-regex"
    assert "baseline" in manifest["artifacts"]
    # 非 demo target 默认跳 benchmark，但基线本身仍应产出
    assert manifest["artifacts"]["baseline"]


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


def test_slice_decodes_gbk_and_records_encoding(tmp_path):
    """中文遗留项目常见 GBK：必须解码正确，并把编码/替换字符记在切片里。"""
    source = tmp_path / "legacy.py"
    source.write_bytes(('# 登录模块\nname = "测试"\n').encode("gbk"))
    chunks = slice_source.slice_file(source, 120, 20)
    assert chunks
    first = chunks[0]
    assert first["encoding"] in ("gb18030", "gbk")
    assert first["replacement_chars"] == 0
    assert "测试" in first["source_chunk"]


def test_slice_sidecar_lists_skipped_files(tmp_path):
    """被跳过的文件必须进 sidecar，否则报告会看起来"全覆盖"。"""
    target = tmp_path / "repo"
    target.mkdir()
    (target / "ok.py").write_text("print(1)\n", encoding="utf-8")
    (target / "huge.py").write_text("x = 1\n" * 5000, encoding="utf-8")  # 超过 1KB 上限

    slices = tmp_path / "slices.jsonl"
    sidecar = tmp_path / "slices_meta.json"
    result = CliRunner().invoke(slice_source.main, [
        "--target", str(target), "--output", str(slices),
        "--max-file-kb", "1", "--sidecar", str(sidecar),
    ])
    assert result.exit_code == 0, result.output
    meta = json.loads(sidecar.read_text(encoding="utf-8"))
    assert meta["files_discovered"] == 2
    assert meta["files_sliced"] == 1
    assert meta["chunks"] >= 1
    assert any(item["file"].endswith("huge.py") for item in meta["skipped"])

def test_incremental_reuses_previous_run(tmp_path):
    """P0-2 验收：未改代码 + --incremental 重跑，模型调用必须为 0。"""
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("eval(x)\n", encoding="utf-8")
    base = [sys.executable, str(ROOT / "scripts" / "run_all.py"),
            "--target", str(target), "--provider", "mock", "--skip-benchmark"]
    first = tmp_path / "run1"
    assert subprocess.run(base + ["--output-dir", str(first)], cwd=ROOT,
                          capture_output=True, timeout=180).returncode == 0
    second = tmp_path / "run2"
    done = subprocess.run(base + ["--output-dir", str(second), "--incremental"], cwd=ROOT,
                          capture_output=True, timeout=180)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    manifest = json.loads((second / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["incremental"]["from"] == first.name
    assert manifest["metrics"]["model_calls"] == 0
    assert manifest["metrics"]["cache_hits"] >= 1

def test_resource_limits_fail_fast(tmp_path):
    """P0-5：超过 --max-files 时失败，错误里写清阈值与实际值。"""
    target = tmp_path / "t"
    target.mkdir()
    (target / "a.py").write_text("eval(a)\n", encoding="utf-8")
    (target / "b.py").write_text("eval(b)\n", encoding="utf-8")
    out = tmp_path / "run"
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_all.py"),
         "--target", str(target), "--provider", "mock", "--skip-benchmark",
         "--max-files", "1", "--output-dir", str(out)],
        cwd=ROOT, capture_output=True, timeout=180)
    manifest = json.loads((out / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert "--max-files" in manifest["error"] and "2 > 1" in manifest["error"]
