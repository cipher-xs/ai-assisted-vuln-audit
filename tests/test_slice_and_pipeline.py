import hashlib
import json
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

import run_audit
import slice_source

ROOT = Path(__file__).resolve().parent.parent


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
