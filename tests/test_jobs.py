"""P0-1/P0-3：任务持久化与 run 指标。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "scripts", ROOT / "webapp"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import jobs  # noqa: E402
import run_all  # noqa: E402


def test_job_store_survives_restart_and_marks_interrupted(tmp_path):
    db = tmp_path / "jobs.db"
    store = jobs.JobStore(db)
    store.create("j1", "web_run_1")
    assert store.get("j1")["status"] == "running"

    # 模拟 webapp 重启：显式 recover() 必须把 running 标成 interrupted
    reopened = jobs.JobStore(db)
    reopened.recover()
    row = reopened.get("j1")
    assert row["status"] == "interrupted"
    assert "重启" in (row["error"] or "")


def test_job_store_cancel_is_idempotent(tmp_path):
    store = jobs.JobStore(tmp_path / "jobs.db")
    store.create("j1", "run")
    assert store.request_cancel("j1") is True
    store.cancel("j1")
    # 已终态：再次取消不生效
    assert store.request_cancel("j1") is False
    assert store.get("j1")["status"] == "cancelled"


def test_collect_metrics_counts_calls_cache_and_tokens(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    rows = [
        {"prescreened": True, "success": True},
        {"success": True, "cache_key": "a"},
        {"success": True, "cache_key": "b"},
        {"success": False},
    ]
    (run_dir / "audit_results.jsonl").write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (run_dir / "usage.jsonl").write_text(
        json.dumps({"prompt_tokens": 100, "completion_tokens": 20}) + "\n", encoding="utf-8")

    metrics = run_all._collect_metrics(run_dir)
    assert metrics["chunks"] == 4
    assert metrics["prescreened"] == 1
    assert metrics["model_calls"] == 1
    assert metrics["cache_hits"] == 1          # 2 个成功非预筛 - 1 次真实调用
    assert metrics["prompt_tokens"] == 100
    assert metrics["completion_tokens"] == 20

def test_audit_log_chain_and_tamper(tmp_path):
    import audit_log
    log = audit_log.AuditLog(tmp_path / "audit.log")
    log.append("local", "scan.start", "run1")
    log.append("local", "scan.cancel", "run1")
    assert log.verify() is True
    assert log.tail(1)[0]["action"] == "scan.cancel"
    # 篡改中间一条 → 链校验失败
    lines = (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("run1", "run2")
    (tmp_path / "audit.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert log.verify() is False

def test_queue_payload_migration_and_fifo_order(tmp_path):
    """旧表补 payload 列可重入；queued 按创建顺序出队。"""
    import sqlite3
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE jobs (id TEXT PRIMARY KEY, run_name TEXT NOT NULL,"
        " status TEXT NOT NULL, stage TEXT, attempt INTEGER NOT NULL DEFAULT 1,"
        " pid INTEGER, exit_code INTEGER, error TEXT,"
        " cancel_requested INTEGER NOT NULL DEFAULT 0, timeout_s INTEGER,"
        " created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
    conn.execute("INSERT INTO jobs(id, run_name, status, created_at, updated_at)"
                 " VALUES ('old','run_old','ok','2026-01-01T00:00:00','2026-01-01T00:00:00')")
    conn.commit()
    conn.close()

    store = jobs.JobStore(db)          # 迁移
    reopened = jobs.JobStore(db)       # 可重入
    assert store.get("old")["status"] == "ok"

    reopened.enqueue("q1", "run_q1", {"cmd": ["a"]}, timeout_s=11)
    reopened.enqueue("q2", "run_q2", {"cmd": ["b"]}, timeout_s=22)
    first = reopened.next_queued()
    assert first["id"] == "q1" and first["timeout_s"] == 11
    assert json.loads(first["payload"]) == {"cmd": ["a"]}
    reopened.start_queued("q1", pid=4321)
    assert reopened.get("q1")["status"] == "running"
    assert reopened.next_queued()["id"] == "q2"
    reopened.cancel("q2")
    assert reopened.next_queued() is None
