"""抽取"语义类"候选：只保留跨函数（interproc 传播）可达的 sink。

这类样本是规则的单行匹配表达不了的，用来回答"LLM 协查有没有不可替代价值"。
输出 CSV 供人工标注；脚本不写 expected，避免自动生成真值。
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


def _short(path: str) -> str:
    parts = str(path).replace("\\", "/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]


def extract(results_path: Path) -> list[dict]:
    rows = []
    seen = set()
    for line in results_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not row.get("success"):
            continue
        file = _short((row.get("chunk_meta") or {}).get("file", ""))
        for finding in (row.get("parsed") or {}).get("findings") or []:
            taint = finding.get("taint") or {}
            reason = str(taint.get("reason") or "")
            if taint.get("state") != "reachable":
                continue
            key = (file, finding.get("snippet_line"), finding.get("category"))
            if key in seen:
                continue
            seen.add(key)
            hops = reason.count("->")  # 0 表示同文件/同函数可达；>0 表示经调用跳转
            rows.append({
                "id": f"SEM-{len(rows) + 1:04d}",
                "file": file,
                "line": finding.get("snippet_line"),
                "category": finding.get("category"),
                "hops": hops,
                "evidence": reason[:200],
                "snippet": str(finding.get("snippet") or "")[:120].replace("\n", " "),
                "expected": "",
                "annotator": "",
                "note": "",
            })
    rows.sort(key=lambda r: (-r["hops"], r["file"], r["line"] or 0))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="抽取跨函数可达的语义类候选")
    parser.add_argument("--results", required=True, type=Path,
                        help="run_baseline --interproc 的输出 JSONL")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows = extract(args.results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else
                                ["id", "file", "line", "category", "hops",
                                 "evidence", "snippet", "expected", "annotator", "note"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"[DONE] 语义类候选 {len(rows)} 条 → {args.output}")
    print("[NEXT] 按 eval/ANNOTATION_SEMANTIC.md 人工标注 expected=vuln/silent，不要自动填")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())