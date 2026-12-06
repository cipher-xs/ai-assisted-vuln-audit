"""P0-4：操作审计日志（JSONL + hash 链，可校验篡改）。"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "genesis"
        last = "genesis"
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = json.loads(line).get("hash", last)
        return last

    def append(self, actor: str, action: str, target: str, **fields: Any) -> dict[str, Any]:
        entry = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "actor": actor,
            "action": action,
            "target": target,
            **fields,
        }
        entry["prev_hash"] = self._last_hash()
        entry["hash"] = hashlib.sha256(
            json.dumps({k: v for k, v in entry.items() if k != "hash"},
                       ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def tail(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = [l for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
        return [json.loads(l) for l in lines[-limit:]][::-1]

    def verify(self) -> bool:
        prev = "genesis"
        for line in self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []:
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev_hash") != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            expected = hashlib.sha256(
                json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
            if entry.get("hash") != expected:
                return False
            prev = entry["hash"]
        return True