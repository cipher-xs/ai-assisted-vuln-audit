"""Cohen's κ：两个标注人 CSV 的一致性（只统计双方都填了 expected 的样本）。"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path


def load(path: Path) -> dict[str, str]:
    rows = {}
    for row in csv.DictReader(open(path, encoding="utf-8")):
        label = (row.get("expected") or "").strip().lower()
        if label in ("vuln", "silent"):
            rows[row["id"]] = label
    return rows


def cohen_kappa(a: dict[str, str], b: dict[str, str]) -> tuple[float, int]:
    ids = sorted(set(a) & set(b))
    if not ids:
        return float("nan"), 0
    pairs = Counter((a[i], b[i]) for i in ids)
    total = len(ids)
    po = sum(v for (x, y), v in pairs.items() if x == y) / total
    pa = Counter(a[i] for i in ids)
    pb = Counter(b[i] for i in ids)
    pe = sum(pa[l] / total * pb[l] / total for l in ("vuln", "silent"))
    if pe >= 1:
        return 1.0, total
    return (po - pe) / (1 - pe), total


def main() -> int:
    parser = argparse.ArgumentParser(description="标注一致性 κ")
    parser.add_argument("--a", required=True, type=Path, help="标注人 A 的 CSV")
    parser.add_argument("--b", required=True, type=Path, help="标注人 B 的 CSV")
    args = parser.parse_args()
    kappa, n = cohen_kappa(load(args.a), load(args.b))
    print(f"n={n} κ={kappa:.3f}（门槛 κ≥0.6；n<20 时不可据此声称一致性）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())