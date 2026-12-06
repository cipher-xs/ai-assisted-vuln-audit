"""任务状态持久化：webapp 重启不丢任务，支持取消/超时/中断标记。

只做状态存储（SQLite），进程句柄仍由 app.py 内存持有；重启后
running/queued 一律标记为 interrupted，用户可重新发起或续跑。
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    run_name TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT,
    attempt INTEGER NOT NULL DEFAULT 1,
    pid INTEGER,
    exit_code INTEGER,
    error TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    timeout_s INTEGER,
    payload TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""

_TERMINAL = {"ok", "failed", "cancelled", "timeout", "interrupted"}


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


class JobStore:
    """极简 SQLite 任务存储；线程内用锁，跨进程由 SQLite 事务保证。"""

    def __init__(self, path: Path, default_timeout_s: int = 1800) -> None:
        self.path = Path(path)
        self.default_timeout_s = default_timeout_s
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as conn:
            conn.execute(_SCHEMA)
            try:  # 旧库补列；可重复执行
                conn.execute("ALTER TABLE jobs ADD COLUMN payload TEXT")
            except sqlite3.OperationalError:
                pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def create(self, job_id: str, run_name: str, timeout_s: int | None = None) -> dict[str, Any]:
        now = _now()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO jobs(id, run_name, status, stage, timeout_s, created_at, updated_at) "
                "VALUES (?, ?, 'running', 'slice', ?, ?, ?)",
                (job_id, run_name,
                 timeout_s if timeout_s is not None else self.default_timeout_s, now, now),
            )
        return self.get(job_id) or {}

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def update(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields.setdefault("updated_at", _now())
        cols = ", ".join(f"{k}=?" for k in fields)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE jobs SET {cols} WHERE id=?", (*fields.values(), job_id))

    def recover(self) -> int:
        """进程启动时调用：把上次残留的 running/queued 标为 interrupted。

        放在显式方法里而不是 __init__：任何临时 JobStore 实例（测试/工具）
        都不应该把正在运行的队列任务改写成"中断"。
        """
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE jobs SET status='interrupted', "
                "error=COALESCE(error, 'webapp 重启，任务中断'), updated_at=? "
                "WHERE status IN ('running', 'queued')",
                (_now(),),
            )
            return cur.rowcount

    def enqueue(self, job_id: str, run_name: str, payload: dict,
                timeout_s: int | None = None) -> None:
        now = _now()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO jobs(id, run_name, status, stage, timeout_s, payload,"
                " created_at, updated_at) VALUES (?, ?, 'queued', 'queued', ?, ?, ?, ?)",
                (job_id, run_name,
                 timeout_s if timeout_s is not None else self.default_timeout_s,
                 json.dumps(payload or {}, ensure_ascii=False), now, now))

    def next_queued(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE status='queued'"
                " ORDER BY created_at ASC, rowid ASC LIMIT 1").fetchone()
        return dict(row) if row else None

    def start_queued(self, job_id: str, pid: int | None) -> None:
        self.update(job_id, status="running", stage="slice", pid=pid, error=None)

    def finish(self, job_id: str, status: str, error: str | None = None,
               exit_code: int | None = None) -> None:
        assert status in _TERMINAL, status
        self.update(job_id, status=status, error=error, exit_code=exit_code)

    def request_cancel(self, job_id: str) -> bool:
        """幂等取消：已终态返回 False，否则标记并返回 True。"""
        row = self.get(job_id)
        if not row or row["status"] in _TERMINAL:
            return False
        self.update(job_id, cancel_requested=1)
        return True

    def cancel(self, job_id: str, reason: str = "用户取消") -> None:
        self.update(job_id, status="cancelled", error=reason, cancel_requested=1)

    def expire(self, job_id: str) -> None:
        self.update(job_id, status="timeout", error="任务超时，已终止")