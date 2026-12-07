"""holdout 冻结校验：数据集内容一旦入库不得静默修改。

用法：py -3.11 scripts/check_holdout.py [--datasets eval/datasets] [--lock eval/holdout.lock]
退出码 1 表示有数据集被改动（需显式升级 lock 并开新 split）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def check(datasets_dir: Path, lock_path: Path) -> list[str]:
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for name, expected in lock.items():
        ds = datasets_dir / name
        samples = ds / "samples.jsonl"
        manifest = ds / "manifest.json"
        if not samples.exists() or not manifest.exists():
            errors.append(f"{name}: 缺 samples.jsonl/manifest.json")
            continue
        actual = hashlib.sha256(samples.read_bytes()).hexdigest()
        if actual != expected["samples_sha256"]:
            errors.append(f"{name}: samples_sha256 变了（{expected['samples_sha256'][:12]} -> {actual[:12]}）")
        count = json.loads(manifest.read_text(encoding="utf-8")).get("count")
        if count != expected["count"]:
            errors.append(f"{name}: count {expected['count']} -> {count}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="holdout 冻结校验")
    parser.add_argument("--datasets", default="eval/datasets", type=Path)
    parser.add_argument("--lock", default="eval/holdout.lock", type=Path)
    args = parser.parse_args()
    errors = check(args.datasets, args.lock)
    if errors:
        for e in errors:
            print(f"[FAIL] {e}")
        print("[NEXT] 若确需改动：开新 split（如 letta-v2-holdout）并更新 lock，禁止原地改 holdout")
        return 1
    count = len(json.loads(args.lock.read_text(encoding="utf-8")))
    print(f"[OK] {count} 个 holdout 数据集未被改动")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
