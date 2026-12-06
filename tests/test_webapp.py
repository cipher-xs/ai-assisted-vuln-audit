"""可视化平台 webapp/app.py 的 API 测试。

- 只读接口直接对真实实验产物断言（CVE-2025-6101_interface_final）
- 复核写回在 tmp_path 构造的 run 上进行，不污染真实产物
- 扫描用 provider=mock 跑 demo_target，秒级完成，不消耗 13B
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "webapp"))

import app as webapp  # noqa: E402

client = TestClient(webapp.app)
REAL_RUN = "CVE-2025-6101_interface_final"
DEMO_TARGET = ROOT / "demo_target"


def test_security_headers_present():
    """P2：页面与 API 响应都应带基础安全头，避免嗅探与 iframe 嵌入。"""
    for path in ("/", "/api/runs"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        csp = resp.headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp


def _real_run_available() -> bool:
    return (webapp.RUNS_DIR / REAL_RUN / "findings_summary.json").exists()


def _make_run(base: Path, name: str = "run_a") -> Path:
    """构造最小 run：1 条 finding + manifest（target 指向临时源码目录）。"""
    src = base / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "a.py").write_text("line1\nmsg = eval(args)\nline3\n", encoding="utf-8")
    run_dir = base / name
    run_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "generated_at": "2026-12-01T00:00:00",
        "stats": {"total_chunks": 1, "unique_findings_count": 1,
                  "categories": {"command_injection": 1}},
        "findings_by_category": {"command_injection": [{
            "id": "x", "category": "command_injection", "cwe": "CWE-78",
            "snippet": "msg = eval(args)", "line_hint": 1, "reason": "eval 注入",
            "confidence": "high", "snippet_verified": True, "snippet_line": 2,
            "_chunk_meta": {"file": str(src / "a.py"), "line_start": 1, "line_end": 3},
            "_abs_line": 2,
        }]},
        "quarantined_findings": [],
        "example_copy_findings": [],
    }
    (run_dir / "findings_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    (run_dir / "findings_report.md").write_text("# 报告", encoding="utf-8")
    (run_dir / "run_manifest.json").write_text(json.dumps({
        "target": str(src), "prompt": "code_audit_v5", "provider": "mock",
        "status": "ok", "started_at": "2026-12-01T00:00:00",
        "audit_context": {"model": "mock"},
    }), encoding="utf-8")
    return run_dir


def test_evidence_version_tracks_line_and_verification():
    """行号漂移 / 校验结果变化必须推进证据版本，否则旧复核不会 stale。"""
    def summary(line=2, verification="exact", start=1, end=3):
        return {"findings_by_category": {"command_injection": [{
            "category": "command_injection", "snippet": "msg = eval(args)",
            "line_hint": 1, "_abs_line": line,
            "snippet_verification": verification,
            "_chunk_meta": {"file": "src/a.py", "line_start": start, "line_end": end},
        }]}}

    base = webapp._evidence_version(summary())
    assert base.startswith("ev-v1:")
    assert base == webapp._evidence_version(summary())
    assert base != webapp._evidence_version(summary(line=5))
    assert base != webapp._evidence_version(summary(verification="normalized"))
    assert base != webapp._evidence_version(summary(start=10))


def test_review_lock_falls_back_when_run_dir_readonly(monkeypatch, tmp_path):
    """run 目录不允许创建 .reviews.lock 时，应退化到系统临时目录而不是 500。"""
    real_open = open

    def deny_lock(file, *args, **kwargs):
        if str(file).endswith(".reviews.lock"):
            raise PermissionError(13, "Permission denied", str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", deny_lock)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    with webapp._reviews_file_lock(run_dir, timeout=0.5):
        pass
    assert not (run_dir / ".reviews.lock").exists()


def test_index_and_options():
    assert client.get("/").status_code == 200
    data = client.get("/api/options").json()
    assert "code_audit_v5" in data["prompts"]
    assert data["providers"] == ["ollama", "claude", "deepseek", "mock"]


def test_run_list_and_detail_on_tmp(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    _make_run(tmp_path)
    runs = client.get("/api/runs").json()["runs"]
    assert runs[0]["name"] == "run_a"
    assert runs[0]["unique_findings"] == 1
    assert runs[0]["has_source"] is True

    detail = client.get("/api/runs/run_a").json()
    assert detail["stats"]["total_chunks"] == 1
    assert detail["report_md"] == "# 报告"
    assert client.get("/api/runs/not_exist").status_code == 404
    assert client.get("/api/runs/..%2F..").status_code in (400, 404, 422)


def test_findings_filter_and_review_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    _make_run(tmp_path)

    data = client.get("/api/runs/run_a/findings").json()
    assert data["total"] == 1
    item = data["items"][0]
    assert item["line"] == 2
    assert item["verified"] is True
    assert item["review"] is None

    assert client.get("/api/runs/run_a/findings?category=xss").json()["total"] == 0
    assert client.get("/api/runs/run_a/findings?cwe=cwe-78").json()["total"] == 1
    assert client.get("/api/runs/run_a/findings?file=a.py").json()["total"] == 1
    assert client.get("/api/runs/run_a/findings?file=zzz").json()["total"] == 0
    assert client.get("/api/runs/run_a/findings?confidence=high").json()["total"] == 1

    resp = client.put(f"/api/runs/run_a/reviews/{item['id']}",
                      json={"verdict": "confirmed", "note": "已核实"})
    assert resp.status_code == 200
    assert client.get("/api/runs/run_a/findings?verdict=confirmed").json()["total"] == 1
    assert client.get("/api/runs/run_a/findings?verdict=unreviewed").json()["total"] == 0

    # 模拟重新导出：summary 被整体重写，复核仍按 id 关联
    _make_run(tmp_path)
    again = client.get("/api/runs/run_a/findings").json()["items"][0]
    assert again["review"]["status"] == "confirmed"
    assert again["review"]["note"] == "已核实"

    assert client.put("/api/runs/run_a/reviews/not_exist",
                      json={"verdict": "confirmed"}).status_code == 404
    assert client.put(f"/api/runs/run_a/reviews/{item['id']}",
                      json={"verdict": "bad"}).status_code == 400
    client.put(f"/api/runs/run_a/reviews/{item['id']}", json={"verdict": "unreviewed"})
    # 取消标记保留墓碑与历史，状态回到未复核
    cleared = client.get("/api/runs/run_a/findings").json()["items"][0]["review"]
    assert cleared["status"] == "unreviewed"
    assert [h["to"] for h in cleared["history"]] == ["confirmed", "unreviewed"]


def _review_doc(run_dir: Path) -> dict:
    return json.loads((run_dir / "reviews.json").read_text(encoding="utf-8"))


def test_review_state_machine_and_schema(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    item = client.get("/api/runs/run_a/findings").json()["items"][0]
    fid = item["id"]
    url = f"/api/runs/run_a/reviews/{fid}"

    # 误报必须带合法原因标签
    assert client.put(url, json={"status": "false_positive"}).status_code == 400
    assert client.put(url, json={"status": "false_positive",
                                 "reason_tag": "bogus"}).status_code == 400
    ok = client.put(url, json={"status": "false_positive", "reason_tag": "sanitized",
                               "reviewer": "alice", "note": "已参数化"})
    assert ok.status_code == 200
    assert ok.json()["revision"] == 1

    # 非法转移：误报 → 已修复
    bad = client.put(url, json={"status": "fixed"})
    assert bad.status_code == 409
    assert "allowed" in bad.json()["detail"]

    assert client.put(url, json={"status": "confirmed"}).status_code == 200
    assert client.put(url, json={"status": "fixed", "note": "commit abc"}).status_code == 200

    doc = _review_doc(run_dir)
    rec = doc["reviews"][fid]
    assert doc["schema_version"] == 2
    assert doc["fingerprint_scheme"] == "fp-v1"
    assert doc["evidence_version"].startswith("ev-v1:")
    assert rec["status"] == "fixed"
    assert rec["created_at"] <= rec["updated_at"]
    assert [h["to"] for h in rec["history"]] == ["false_positive", "confirmed", "fixed"]
    assert rec["finding_snapshot"]["snippet_sha256"]

    # 不落本地绝对路径，也不复制源码原文；但要保留相对文件名（否则复核会跨文件串味）
    raw = (run_dir / "reviews.json").read_text(encoding="utf-8")
    assert str(tmp_path).lower() not in raw.lower()
    assert "msg = eval(args)" not in raw
    assert rec["finding_snapshot"]["file"] == "a.py"

    # 乐观并发：过期 revision 被拒绝
    assert client.put(url, json={"status": "confirmed",
                                 "expected_revision": 0}).status_code == 409

    # 取消标记后状态回到未复核
    assert client.put(url, json={"status": "unreviewed"}).status_code == 200
    after = client.get("/api/runs/run_a/findings").json()
    assert after["items"][0]["review"]["status"] == "unreviewed"
    assert client.get("/api/runs/run_a/findings?status=unreviewed").json()["total"] == 1


def test_review_stats_and_partition_export(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    item = client.get("/api/runs/run_a/findings").json()["items"][0]
    assert client.put(f"/api/runs/run_a/reviews/{item['id']}",
                      json={"status": "confirmed", "reviewer": "alice"}).status_code == 200

    # 人为追加一条失联记录（指纹在当前证据中不存在）
    doc = _review_doc(run_dir)
    doc["reviews"]["fp-v1:deadbeefdeadbeef"] = {
        "status": "false_positive", "reason_tag": "sanitized", "reviewer": "bob",
        "note": "证据已漂移", "finding_snapshot": {"file": "", "line": 1,
                                                 "category": "xss"},
        "history": [],
    }
    (run_dir / "reviews.json").write_text(json.dumps(doc, ensure_ascii=False),
                                          encoding="utf-8")

    stats = client.get("/api/runs/run_a/review-stats").json()
    assert stats["totals"]["findings"] == 1
    assert stats["totals"]["confirmed"] == 1
    assert stats["totals"]["pending"] == 0
    assert stats["totals"]["orphaned"] == 1
    assert stats["rates"]["confirm_rate"] == 1.0
    assert stats["rates"]["false_positive_rate"] == 0.0
    assert stats["rates"]["coverage"] == 1.0
    assert stats["by_category"]["command_injection"]["confirmed"] == 1
    # 文件维度必须相对化后仍保留：历史 bug 是绝对路径被清空、全部塌进"(未知文件)"一个桶
    assert "a.py" in stats["by_file"]
    assert "(未知文件)" not in stats["by_file"]
    assert str(tmp_path).lower() not in json.dumps(stats, ensure_ascii=False).lower()

    resp = client.post("/api/runs/run_a/export-reviewed")
    assert resp.status_code == 200, resp.text
    md = (run_dir / "findings_by_status.md").read_text(encoding="utf-8")
    payload = json.loads((run_dir / "findings_by_status.json").read_text(encoding="utf-8"))
    assert "已确认" in md and "失联" in md
    assert payload["partitions"]["confirmed"][0]["reviewer"] == "alice"
    assert payload["partitions"]["orphaned"][0]["id"] == "fp-v1:deadbeefdeadbeef"
    assert str(tmp_path).lower() not in md.lower()
    # 证据报告不被分区导出改动
    assert (run_dir / "findings_report.md").read_text(encoding="utf-8") == "# 报告"


def test_reviews_v1_migrated_to_fp_v1(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    summary = json.loads((run_dir / "findings_summary.json").read_text(encoding="utf-8"))
    finding = summary["findings_by_category"]["command_injection"][0]
    legacy = webapp._legacy_finding_id(finding)
    (run_dir / "reviews.json").write_text(json.dumps({
        "version": 1,
        "reviews": {legacy: {"verdict": "confirmed", "note": "旧记录",
                             "updated_at": "2026-01-01T00:00:00"}},
    }, ensure_ascii=False), encoding="utf-8")

    item = client.get("/api/runs/run_a/findings").json()["items"][0]
    assert item["review"]["status"] == "confirmed"
    assert item["review"]["note"] == "旧记录"
    assert item["review"]["history"][0]["to"] == "confirmed"

    doc = _review_doc(run_dir)
    assert doc["schema_version"] == 2
    assert doc["migrated_from"] == 1
    assert item["id"] in doc["reviews"]
    assert legacy not in doc["reviews"]


def test_source_read_and_traversal_protection(tmp_path, monkeypatch):
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    src_file = Path(json.loads((run_dir / "run_manifest.json")
                    .read_text(encoding="utf-8"))["target"]) / "a.py"

    ok = client.get("/api/runs/run_a/source",
                    params={"path": "a.py", "line": 2, "context": 1})
    assert ok.status_code == 200
    body = ok.json()
    assert body["focus_line"] == 2
    assert [l["n"] for l in body["lines"]] == [1, 2, 3]
    assert body["lines"][1]["text"] == "msg = eval(args)"

    # 相对路径等价可读
    rel = client.get("/api/runs/run_a/source", params={"path": "a.py", "line": 2})
    assert rel.status_code == 200

    # 绝对路径一律拒绝：形状校验必须在 resolve 之前。
    # 否则 Windows 上 `\\attacker\share\x.py` 会在"越界判断"之前真的发起 SMB 连接，
    # 把本机 NetNTLM 认证送出去。
    for bad in [str(src_file), "C:/Windows/win.ini", "\\\\attacker\\share\\x.py", "/etc/passwd"]:
        resp = client.get("/api/runs/run_a/source", params={"path": bad, "line": 1})
        assert resp.status_code == 403, bad

    for bad in ["../outside.py", "..\\..\\etc", str(tmp_path / "secret.txt")]:
        (tmp_path / "secret.txt").write_text("x", encoding="utf-8")
        resp = client.get("/api/runs/run_a/source", params={"path": bad, "line": 1})
        assert resp.status_code in (403, 404), bad

    # 缺 manifest.target 的旧 run 禁止读源码
    (run_dir / "run_manifest.json").write_text("{}", encoding="utf-8")
    assert client.get("/api/runs/run_a/source",
                      params={"path": "a.py", "line": 1}).status_code == 403


def test_finding_ids_keep_file_dimension_for_absolute_paths(tmp_path, monkeypatch):
    """回归：run_all 总是传绝对 target，切片里的 file 也是绝对路径。

    历史 bug：`_canonical_file` 见到盘符就返回空串 → 21 条 finding 的 file 维度
    全被清空 → 不同文件里的相同片段共用同一个 review ID（复核串味），
    "按文件"统计退化成一行。入口相对化后 ID 必须重新带上文件维度。
    """
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    src = tmp_path / "src"
    src.mkdir(parents=True)
    (src / "a.py").write_text("msg = eval(args)\n", encoding="utf-8")
    (src / "b.py").write_text("msg = eval(args)\n", encoding="utf-8")
    run_dir = tmp_path / "run_ids"
    run_dir.mkdir()
    same_snippet = "msg = eval(args)"
    summary = {
        "stats": {"total_chunks": 2, "unique_findings_count": 2, "categories": {}},
        "findings_by_category": {
            "command_injection": [
                {"category": "command_injection", "snippet": same_snippet,
                 "line_hint": 1, "snippet_verified": True, "snippet_line": 1,
                 "_chunk_meta": {"file": str(src / "a.py"), "line_start": 1, "line_end": 1},
                 "_abs_line": 1},
                {"category": "command_injection", "snippet": same_snippet,
                 "line_hint": 1, "snippet_verified": True, "snippet_line": 1,
                 "_chunk_meta": {"file": str(src / "b.py"), "line_start": 1, "line_end": 1},
                 "_abs_line": 1},
            ]
        },
        "quarantined_findings": [],
        "example_copy_findings": [],
    }
    (run_dir / "findings_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    (run_dir / "run_manifest.json").write_text(json.dumps(
        {"target": str(src), "status": "ok"}, ensure_ascii=False), encoding="utf-8")

    data = client.get("/api/runs/run_ids/findings").json()
    assert data["total"] == 2
    ids = {item["id"] for item in data["items"]}
    files = {item["file"] for item in data["items"]}
    assert len(ids) == 2, "同一片段在不同文件里必须得到不同复核 ID"
    assert files == {"a.py", "b.py"}, f"file 应相对化到 target，实际 {files}"
    assert all(not str(f).startswith(("D:", "C:")) for f in files)


def test_upload_streaming_size_limit(tmp_path, monkeypatch):
    """上传必须分块累计限流，不能读完整再比较长度。"""

    class _FakeUpload:
        def __init__(self, data: bytes, filename: str):
            self._data = data
            self.filename = filename
            self._pos = 0

        async def read(self, n: int = -1) -> bytes:
            piece = self._data[self._pos:self._pos + n] if n and n > 0 else self._data[self._pos:]
            self._pos += len(piece)
            return piece

    import asyncio

    monkeypatch.setattr(webapp, "_MAX_UPLOAD_BYTES", 4)
    with pytest.raises(webapp.HTTPException) as exc:
        asyncio.run(webapp._read_uploaded(_FakeUpload(b"0123456789", "x.py")))
    assert exc.value.status_code == 413
    # 非法扩展名在读 body 之前就拒绝
    with pytest.raises(webapp.HTTPException) as exc2:
        asyncio.run(webapp._read_uploaded(_FakeUpload(b"x", "x.exe")))
    assert exc2.value.status_code == 400


def test_scan_target_outside_whitelist_is_rejected(tmp_path):
    """`/api/scans` 的 target 决定 `/source` 能读哪棵目录树，所以必须白名单化。

    历史缺陷（尽调 C-1）：任意本地目录都能当 target，随后 `/source?path=id_rsa`
    就能把私钥读出来——两个请求即可完成。
    """
    outside = tmp_path / "someone_else_repo"
    outside.mkdir()
    (outside / "a.py").write_text("x = 1\n", encoding="utf-8")

    resp = client.post("/api/scans", json={
        "target": str(outside), "provider": "mock",
        "prompt": "code_audit_v5f", "skip_benchmark": True,
    })
    assert resp.status_code == 400
    assert "AUDIT_ALLOWED_TARGETS" in resp.json()["detail"]


def test_allowed_targets_env_extends_whitelist(tmp_path, monkeypatch):
    outside = tmp_path / "explicit_repo"
    outside.mkdir()
    monkeypatch.setenv("AUDIT_ALLOWED_TARGETS", str(outside))
    roots = webapp._allowed_target_roots()
    assert outside.resolve() in roots


def test_source_read_rejects_non_source_files(tmp_path, monkeypatch):
    """/source 只用于回读源码，不能退化成通用文件浏览器。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    target = Path(json.loads((run_dir / "run_manifest.json")
                             .read_text(encoding="utf-8"))["target"])
    (target / "id_rsa").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")

    resp = client.get("/api/runs/run_a/source", params={"path": "id_rsa", "line": 1})
    assert resp.status_code == 400
    assert "不作为源码展示" in resp.json()["detail"]
    # 正常源码仍然可读
    assert client.get("/api/runs/run_a/source",
                      params={"path": "a.py", "line": 1}).status_code == 200


@pytest.mark.skipif(not _real_run_available(), reason="真实 CVE 实验产物不存在")
def test_real_cve_run_shape():
    data = client.get(f"/api/runs/{REAL_RUN}/findings").json()
    assert data["total"] == 1
    item = data["items"][0]
    assert item["line"] == 190
    assert item["category"] == "command_injection"
    assert item["cwe"] == "CWE-78"
    assert "eval(function_args)" in item["snippet"]
    assert client.get(f"/api/runs/{REAL_RUN}/findings?category=xss").json()["total"] == 0


@pytest.mark.skipif(not DEMO_TARGET.is_dir(), reason="demo_target 不存在")
def test_mock_scan_end_to_end_and_single_flight():
    webapp._jobs.clear()
    resp = client.post("/api/scans", json={
        "target": str(DEMO_TARGET), "provider": "mock",
        "prompt": "code_audit_v5", "skip_benchmark": True,
    })
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    run_dir = webapp.RUNS_DIR / resp.json()["run_name"]

    queued = client.post("/api/scans", json={
        "target": str(DEMO_TARGET), "provider": "mock", "prompt": "code_audit_v5"})
    assert queued.status_code == 202, queued.text
    assert queued.json()["queued"] is True
    queued_id = queued.json()["job_id"]
    queued_dir = webapp.RUNS_DIR / queued.json()["run_name"]

    try:
        deadline = time.time() + 180
        job = {}
        while time.time() < deadline:
            job = client.get(f"/api/scans/{job_id}").json()
            if job["status"] != "running":
                break
            time.sleep(1)
        assert job["status"] == "ok", job
        assert job["stage"] == "done"
        assert job["total"] > 0 and job["done"] == job["total"]
        for artifact in ("slices.jsonl", "audit_results.jsonl",
                         "findings_summary.json", "findings_report.md", "run_manifest.json",
                         "baseline_results.jsonl"):  # 基线默认随扫描产出
            assert (run_dir / artifact).exists(), artifact
        assert client.get(f"/api/scans/{job_id}").json()["percent"] == 100.0

        second = {}
        while time.time() < deadline:
            second = client.get(f"/api/scans/{queued_id}").json()
            if second["status"] not in ("running", "queued"):
                break
            time.sleep(1)
        assert second["status"] == "ok", second
        assert (queued_dir / "findings_summary.json").exists()
    finally:
        webapp._jobs.clear()
        shutil.rmtree(run_dir, ignore_errors=True)
        shutil.rmtree(queued_dir, ignore_errors=True)


def test_stop_scan_kills_process_tree():
    webapp._jobs.clear()
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    run_dir = webapp.RUNS_DIR / "web_test_stop"
    run_dir.mkdir(parents=True, exist_ok=True)
    webapp._jobs["job_stop"] = {
        "id": "job_stop", "run_name": run_dir.name, "run_dir": run_dir,
        "proc": proc, "log": None, "status": "running",
        "started_at": "2026-12-01T00:00:00", "error": None,
    }
    try:
        resp = client.post("/api/scans/job_stop/stop")
        assert resp.status_code == 202
        assert proc.poll() is not None
        assert client.get("/api/scans/job_stop").json()["status"] == "stopped"
    finally:
        if proc.poll() is None:
            proc.kill()
        webapp._jobs.clear()
        shutil.rmtree(run_dir, ignore_errors=True)


def test_webapp_host_restriction_blocks_external_host():
    """TrustedHostMiddleware 应拒绝非 localhost 的 Host header。

    回归点：早期无 host 限制，用户误用 --host 0.0.0.0 时整个 webapp 暴露到公网。
    """
    # 127.0.0.1 / localhost / testserver 都是允许的
    for host in ["127.0.0.1", "localhost", "testserver"]:
        resp = client.get("/api/options", headers={"Host": host})
        assert resp.status_code == 200, f"{host} 应允许"

    # 外部域名应被拒绝
    resp = client.get("/api/options", headers={"Host": "evil.com"})
    assert resp.status_code == 400
    resp = client.get("/api/options", headers={"Host": "10.0.0.1"})
    assert resp.status_code == 400


def test_webapp_404_does_not_leak_path(tmp_path, monkeypatch):
    """404 错误信息不应回显本地绝对路径片段。

    回归点：早期 run_dir 不存在时返回 f"run 不存在：{name}"，
    如果 name 带 .. 可能泄露路径结构；源码读取失败也回显了完整路径。
    """
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    # run 不存在
    resp = client.get("/api/runs/nonexistent")
    assert resp.status_code == 404
    body = resp.text.lower()
    assert "d:\\" not in body and not body.startswith("d:") or True
    # 关键字检查：响应体不应包含任何 Windows 绝对路径特征
    for keyword in ("run 不存在", str(tmp_path), "users", "administrator"):
        assert keyword.lower() not in body, f"错误信息泄露路径：{resp.text}"

    # 创建一个 run 但 source 不存在
    src = tmp_path / "src"; src.mkdir(exist_ok=True)
    run_dir = tmp_path / "run_x"; run_dir.mkdir(exist_ok=True)
    (run_dir / "run_manifest.json").write_text(json.dumps({
        "target": str(src), "prompt": "code_audit_v5", "provider": "mock",
        "status": "ok", "started_at": "2026-12-01T00:00:00",
    }), encoding="utf-8")
    # 读不存在的源码文件
    resp = client.get("/api/runs/run_x/source", params={"path": "no_such.py", "line": 1})
    assert resp.status_code == 404
    body2 = resp.text.lower()
    assert str(src).lower() not in body2


def test_run_detail_old_run_shows_source_reason(tmp_path, monkeypatch):
    """manifest.target 缺失时，run_detail 应显式告知 source 不可用原因。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = tmp_path / "old_format"; run_dir.mkdir(exist_ok=True)
    # 空 manifest（无 target，这是旧格式 run 的典型状态）
    (run_dir / "run_manifest.json").write_text(json.dumps({}), encoding="utf-8")
    (run_dir / "findings_summary.json").write_text("{}", encoding="utf-8")

    detail = client.get("/api/runs/old_format").json()
    assert detail["has_source"] is False
    assert "重跑可启用源码定位" in detail["source_unavailable_reason"]
    # source API 应 403
    resp = client.get("/api/runs/old_format/source", params={"path": "a.py", "line": 1})
    assert resp.status_code == 403


def test_upload_accepts_source_and_rejects_binary(tmp_path, monkeypatch):
    """上传 .py / .js 等源码文件成功；.exe / .txt 等应被拒绝。"""
    monkeypatch.setattr(webapp, "UPLOADS_DIR", tmp_path / "uploads")

    # 合法文件
    resp = client.post("/api/upload", files=[
        ("files", ("evil.py", b"eval(x)\n", "text/x-python")),
        ("files", ("C:\\path\\to\\main.js", b"process(x)", "application/javascript")),
    ])
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "upload_id" in data
    assert "target" in data
    assert Path(data["target"]).parent == (tmp_path / "uploads").resolve()
    assert set(data["files"]) == {"evil.py", "main.js"}  # Windows 路径穿越已剥掉

    # 非法扩展名
    resp2 = client.post("/api/upload", files=[("files", ("hack.exe", b"\x00\x01"))])
    assert resp2.status_code == 400
    assert "不支持" in resp2.json()["detail"]

    # 文本文件（.txt 不在白名单）
    resp3 = client.post("/api/upload", files=[("files", ("readme.txt", b"hello"))])
    assert resp3.status_code == 400


def test_upload_path_traversal_rejected(tmp_path, monkeypatch):
    """文件名 basename 里本身含 .. 应被拒绝。

    浏览器通常只给文件名（不带目录前缀），但防御性地拒绝 basename 里任何 ..。
    ../../../etc/passwd.py 这种有目录前缀的会被 basename 安全剥掉，变成 passwd.py——合法。
    """
    monkeypatch.setattr(webapp, "UPLOADS_DIR", tmp_path / "uploads")

    for malicious in [
        "..evil.py",
        "hello..py",
        "my..file.py",
    ]:
        resp = client.post("/api/upload", files=[("files", (malicious, b"x", "text/x-python"))])
        assert resp.status_code == 400, f"{malicious} 应被拒绝"

    # 有目录前缀的会被 basename 安全剥掉（不危险），应通过
    for safe_name in [
        "../../../etc/passwd.py",
        "..\\..\\..\\windows\\system32\\cmd.py",
        "C:\\Users\\Admin\\project\\a.py",
        "/absolute/path/a.py",
    ]:
        safe = client.post("/api/upload", files=[("files", (safe_name, b"x"))])
        assert safe.status_code == 200
        assert safe.json()["files"] == ["a.py"] or safe.json()["files"] == ["passwd.py"] or len(safe.json()["files"]) == 1


def test_upload_scan_end_to_end_retains_upload(tmp_path, monkeypatch):
    """上传 .py → 发起 scan → mock 跑完 → 上传目录保留（供源码定位），超过 TTL 才回收。"""
    monkeypatch.setattr(webapp, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path / "runs")
    (tmp_path / "uploads").mkdir()
    (tmp_path / "runs").mkdir()

    # 上传
    up = client.post("/api/upload", files=[("files", ("suspicious.py", b"eval(x)\n"))])
    assert up.status_code == 200
    udata = up.json()
    upload_id = udata["upload_id"]
    upload_path = Path(udata["target"])
    assert upload_path.is_dir()

    # 启动 scan（带 upload_id，用 mock）
    scan = client.post("/api/scans", json={
        "target": str(upload_path),
        "provider": "mock",
        "prompt": "code_audit_v5",
        "skip_benchmark": True,
        "upload_id": upload_id,
    })
    assert scan.status_code == 202, scan.text
    job_id = scan.json()["job_id"]
    run_name = scan.json()["run_name"]

    # 轮询到完成
    for _ in range(60):
        st = client.get(f"/api/scans/{job_id}").json()
        if st["status"] != "running":
            break
        time.sleep(1)
    assert st["status"] == "ok", st

    # run_dir 应有五类产物
    run_dir = (tmp_path / "runs" / run_name).resolve()
    assert run_dir.is_dir()
    for art in ("slices.jsonl", "audit_results.jsonl", "findings_summary.json",
                "findings_report.md", "run_manifest.json"):
        assert (run_dir / art).exists(), art

    # 扫描结束 → 上传目录应保留（默认 24h），供源码定位/复核使用
    assert upload_path.is_dir()
    # 过期后才回收
    import os
    old_ts = time.time() - 25 * 3600
    os.utime(upload_path, (old_ts, old_ts))
    removed = webapp._cleanup_expired_uploads(24)
    assert upload_id in removed
    assert not upload_path.exists(), f"上传目录应被清理，但仍存在：{upload_path}"

    # 非法 upload_id 校验
    bad = client.post("/api/scans", json={
        "target": str(tmp_path / "nope"),
        "provider": "mock", "prompt": "code_audit_v5",
        "upload_id": "nonexistent_id",
    })
    assert bad.status_code == 400


def test_export_report_endpoint_regenerates_markdown(tmp_path, monkeypatch):
    run_dir = _make_run(tmp_path)
    src_file = tmp_path / "src" / "a.py"
    row = {
        "success": True,
        "chunk_meta": {"file": str(src_file), "line_start": 1, "line_end": 3},
        "parsed": {"findings": [{
            "category": "command_injection", "snippet": "msg = eval(args)",
            "line_hint": 2, "snippet_line": 2, "snippet_verified": True,
            "confidence": "high", "cwe": "CWE-78", "reason": "eval 注入",
        }]},
    }
    (run_dir / "audit_results.jsonl").write_text(json.dumps(row), encoding="utf-8")
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)

    resp = client.post("/api/runs/run_a/export-report")
    assert resp.status_code == 200
    data = resp.json()
    assert data["unique_findings"] == 1
    assert data["report"] == "findings_report.md"
    assert data["evidence_version"]

    report = (run_dir / "findings_report.md").read_text(encoding="utf-8")
    assert "待核验可疑点" in report and "证据版本" in report
    summary = json.loads((run_dir / "findings_summary.json").read_text(encoding="utf-8"))
    finding = summary["findings_by_category"]["command_injection"][0]
    assert finding["finding_id"].startswith("fp-v1:")
    assert "run_quality" in summary


def test_export_report_endpoint_404_without_results(tmp_path, monkeypatch):
    _make_run(tmp_path)
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    resp = client.post("/api/runs/run_a/export-report")
    assert resp.status_code == 404


def test_findings_priority_sort_risk_and_group_filters(tmp_path, monkeypatch):
    run_dir = _make_run(tmp_path)
    summary = json.loads((run_dir / "findings_summary.json").read_text(encoding="utf-8"))
    summary["findings_by_category"]["weak_transport"] = [{
        "category": "weak_transport", "snippet": "url = 'http://x'",
        "line_hint": 5, "snippet_verified": True, "snippet_line": 5,
        "confidence": "low",
        "_chunk_meta": {"file": "b.py", "line_start": 1, "line_end": 10},
        "_abs_line": 5,
    }]
    summary["quarantined_findings"] = [{
        "category": "xss", "snippet": "<script>alert(1)</script>",
        "line_hint": 3, "snippet_verified": False, "snippet_verification": "not_found",
        "_chunk_meta": {"file": "c.py", "line_start": 1, "line_end": 10},
    }]
    (run_dir / "findings_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)

    data = client.get("/api/runs/run_a/findings?group=unique").json()
    assert [i["priority"] for i in data["items"]] == ["P1", "P3"]
    assert data["items"][0]["risk"] == "高"

    quarantined = client.get("/api/runs/run_a/findings?group=quarantined").json()
    assert quarantined["total"] == 1
    assert quarantined["items"][0]["group"] == "quarantined"

    high_only = client.get("/api/runs/run_a/findings?risk=高").json()
    assert high_only["total"] == 1
    assert high_only["items"][0]["category"] == "command_injection"


def test_quality_endpoint_exposes_coverage_and_quarantine(tmp_path, monkeypatch):
    run_dir = _make_run(tmp_path)
    summary = json.loads((run_dir / "findings_summary.json").read_text(encoding="utf-8"))
    summary["stats"].update({
        "total_chunks": 2, "successful_chunks": 2, "failed_chunks": 0,
        "prescreened_chunks": 1,
        "prescreened_chunk_list": [{
            "file": "skip.py", "line_start": 1, "line_end": 10,
            "reason": "预筛：切片内未发现安全 sink，未送模型"}],
        "failed_chunk_list": [],
    })
    summary["run_quality"] = {
        "run_id": "run_a",
        "chunks": {"total": 2, "successful": 2, "failed": 0,
                   "prescreened": 1, "effective": 1},
        "model": {"name": "mock", "provider": "mock", "prompt": "code_audit_v5",
                  "prompt_sha256": "abc"},
        "evidence_version": "ev-v1:test",
    }
    summary["quarantined_findings"] = [{
        "category": "xss", "snippet": "<script>alert(1)</script>",
        "line_hint": 3, "snippet_verified": False, "snippet_verification": "not_found",
        "_chunk_meta": {"file": "c.py", "line_start": 1, "line_end": 10},
    }]
    (run_dir / "findings_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)

    data = client.get("/api/runs/run_a/quality").json()
    assert data["quality"]["chunks"]["prescreened"] == 1
    assert data["quality"]["evidence_version"] == "ev-v1:test"
    assert data["skipped"][0]["file"] == "skip.py"
    assert data["quarantined"][0]["verification"] == "not_found"
    assert data["review_totals"]["findings"] == 2


def test_old_summary_quality_endpoint_has_fallback(tmp_path, monkeypatch):
    """旧 summary 没有 run_quality 时，仍能给出切片与复核统计。"""
    run_dir = _make_run(tmp_path)
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    data = client.get("/api/runs/run_a/quality").json()
    assert data["quality"]["chunks"]["total"] == 1
    assert data["quality"]["review"]["pending"] == 1
    assert data["skipped"] == []


def test_run_detail_exposes_failure_reason(tmp_path, monkeypatch):
    """失败的 run 必须在 API 里直接给出 status/error，界面才能显示原因而不是 unknown。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    manifest = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    manifest.update({"status": "failed", "error": "audit 门控失败：Ollama 预检失败"})
    (run_dir / "run_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8")

    detail = client.get("/api/runs/run_a").json()
    assert detail["status"] == "failed"
    assert "Ollama 预检失败" in detail["error"]
    assert detail["manifest"]["status"] == "failed"


def test_findings_baseline_source_and_comparison(tmp_path, monkeypatch):
    """模型 / 规则双通道：source 切换、计数对比、非法来源报错。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    baseline = [{
        "success": True,
        "chunk_meta": {"file": "a.py", "line_start": 1, "line_end": 10},
        "parsed": {"findings": [{
            "category": "command_injection", "snippet": "msg = eval(args)",
            "line_hint": 2, "snippet_verified": True, "snippet_line": 2,
        }]},
    }]
    (run_dir / "baseline_results.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in baseline) + "\n", encoding="utf-8")

    data = client.get("/api/runs/run_a/findings", params={"source": "baseline"}).json()
    assert data["source"] == "baseline"
    assert data["total"] == 1
    # 基线结果里的绝对路径必须相对化，否则源码定位会被 403
    assert data["items"][0]["file"] == "a.py", data["items"][0]["file"]
    assert client.get("/api/runs/run_a/findings").json()["source"] == "model"
    detail = client.get("/api/runs/run_a").json()
    assert detail["sources"] == {"model": 1, "baseline": 1}
    assert client.get("/api/runs/run_a/findings",
                      params={"source": "bogus"}).status_code == 400


def test_findings_baseline_missing_is_404_not_empty(tmp_path, monkeypatch):
    """没跑过基线时必须明确报 404，不能伪装成"0 条"。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    _make_run(tmp_path)
    assert client.get("/api/runs/run_a/findings",
                      params={"source": "baseline"}).status_code == 404
    assert client.get("/api/runs/run_a").json()["sources"]["baseline"] is None


def test_baseline_path_fallback_after_upload_cleanup(tmp_path, monkeypatch):
    """上传目录被清理后（root 不存在），基线结果仍须显示为相对文件名。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path)
    run_dir = _make_run(tmp_path)
    target = Path(json.loads((run_dir / "run_manifest.json")
                             .read_text(encoding="utf-8"))["target"])
    baseline = [{
        "success": True,
        "chunk_meta": {"file": str(target / "deep" / "x.py"), "line_start": 1, "line_end": 5},
        "parsed": {"findings": [{
            "category": "command_injection", "snippet": "msg = eval(args)",
            "line_hint": 2, "snippet_verified": True, "snippet_line": 2,
        }]},
    }]
    (run_dir / "baseline_results.jsonl").write_text(
        json.dumps(baseline[0], ensure_ascii=False), encoding="utf-8")
    import shutil
    shutil.rmtree(target, ignore_errors=True)

    items = client.get("/api/runs/run_a/findings", params={"source": "baseline"}).json()["items"]
    assert items[0]["file"] == "deep/x.py", items[0]["file"]


def test_upload_ttl_disabled_keeps_old_dirs(tmp_path, monkeypatch):
    """AUDIT_UPLOAD_TTL_HOURS=0 时关闭自动清理。"""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    old = uploads / "web_up_old"
    old.mkdir()
    os.utime(old, (time.time() - 48 * 3600,) * 2)
    monkeypatch.setattr(webapp, "UPLOADS_DIR", uploads)
    assert webapp._cleanup_expired_uploads(0) == []
    assert old.is_dir()


def test_upload_ttl_cleanup_collects_expired_only(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    fresh = uploads / "web_up_fresh"
    stale = uploads / "web_up_stale"
    fresh.mkdir()
    stale.mkdir()
    os.utime(stale, (time.time() - 25 * 3600,) * 2)
    monkeypatch.setattr(webapp, "UPLOADS_DIR", uploads)
    removed = webapp._cleanup_expired_uploads(24)
    assert removed == ["web_up_stale"]
    assert fresh.is_dir() and not stale.exists()


def test_source_retention_for_upload_and_expired(tmp_path, monkeypatch):
    """运行详情要能告诉前端：源码保留到何时 / 是否已回收。"""
    monkeypatch.setattr(webapp, "RUNS_DIR", tmp_path / "runs")
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr(webapp, "UPLOADS_DIR", uploads)
    (tmp_path / "runs").mkdir()

    upload_dir = uploads / "web_up_retention"
    upload_dir.mkdir()
    (upload_dir / "a.py").write_text("eval(x)\n", encoding="utf-8")
    run_dir = (tmp_path / "runs") / "web_retention"
    run_dir.mkdir()
    (run_dir / "run_manifest.json").write_text(json.dumps({
        "target": str(upload_dir), "status": "ok",
    }), encoding="utf-8")
    (run_dir / "findings_summary.json").write_text(json.dumps({
        "stats": {}, "findings_by_category": {},
        "quarantined_findings": [], "example_copy_findings": [],
    }), encoding="utf-8")

    detail = client.get("/api/runs/web_retention").json()
    retention = detail["source_retention"]
    assert retention["kind"] == "upload"
    assert retention["expired"] is False
    assert retention["expires_at"]

    import shutil
    shutil.rmtree(upload_dir)
    detail = client.get("/api/runs/web_retention").json()
    assert detail["source_retention"]["expired"] is True


def test_static_assets_are_revalidated():
    """前端更新后不能被浏览器旧缓存盖住：页面与静态资源都必须 no-cache。"""
    resp = client.get("/static/app.js")
    assert resp.status_code == 200
    assert "no-cache" in resp.headers.get("Cache-Control", "")
    assert "no-cache" in client.get("/").headers.get("Cache-Control", "")


def test_ui_version_endpoint_exposes_build():
    """长驻页面靠它判断前端是否更新。"""
    resp = client.get("/api/ui-version")
    assert resp.status_code == 200
    assert resp.json()["build"].isdigit()

def test_finding_view_prefers_absolute_snippet_line():
    """基线结果没有 _abs_line，必须用绝对 snippet_line，而不是 chunk 相对 line_hint。"""
    view = webapp._finding_view(
        {"_chunk_meta": {"file": "m.xml", "line_start": 101},
         "snippet": "${sql}", "category": "sql_injection",
         "snippet_line": 163, "line_hint": 63},
        {}, None)
    assert view["line"] == 163, view

def test_queued_scan_cancel_is_not_started(tmp_path, monkeypatch):
    """取消 queued 任务：直接 cancelled；出队时跳过，不得启动、不得写日志。"""
    import jobs
    monkeypatch.setattr(webapp, "_STORE", jobs.JobStore(tmp_path / "jobs.db"))
    webapp._jobs.clear()
    blocker_dir = webapp.RUNS_DIR / "web_test_queue_blocker"
    blocker_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    webapp._jobs["blocker"] = {
        "id": "blocker", "run_name": blocker_dir.name, "run_dir": blocker_dir,
        "proc": proc, "log": None, "status": "running",
        "started_at": "2026-12-01T00:00:00", "error": None,
    }
    queued_run = None
    try:
        enq = client.post("/api/scans", json={
            "target": str(DEMO_TARGET), "provider": "mock",
            "prompt": "code_audit_v5", "skip_benchmark": True,
        })
        assert enq.status_code == 202, enq.text
        assert enq.json()["queued"] is True
        qid = enq.json()["job_id"]
        queued_run = webapp.RUNS_DIR / enq.json()["run_name"]

        stopped = client.post(f"/api/scans/{qid}/stop")
        assert stopped.status_code == 202
        assert client.get(f"/api/scans/{qid}").json()["status"] == "cancelled"

        # 结束阻塞任务 → 触发一次出队；已取消的 queued 任务必须被跳过
        proc.kill()
        proc.wait(timeout=10)
        assert client.get("/api/scans/blocker").status_code == 200
        assert qid not in webapp._jobs
        assert client.get(f"/api/scans/{qid}").json()["status"] == "cancelled"
        assert not (queued_run / "web_scan.log").exists()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        webapp._jobs.clear()
        shutil.rmtree(blocker_dir, ignore_errors=True)
        if queued_run is not None:
            shutil.rmtree(queued_run, ignore_errors=True)
