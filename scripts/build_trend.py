"""从已完成的 run 产物生成误报趋势数据（eval/trend.json）。

每个条目记录：name、audit_results 路径、模型 TP/FP、是否有并集、来源。
只登记实测文件；缺文件直接报错，不填估算值。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from eval_union import evaluate

RUNS = [
    ("v1-temp0.1", "experiments/runs/letta_llm/audit_results.jsonl"),
    ("v2-temp0.1", "experiments/runs/letta_llm/audit_results_v2.jsonl"),
    ("v3-temp0.0", "experiments/runs/letta_llm/audit_results_v3.jsonl"),
    ("boundary", "experiments/runs/letta_boundary/audit_results.jsonl"),
    ("qwen-7b", "experiments/runs/letta_qwen/audit_results.jsonl"),
]


def build(dataset: Path, out: Path) -> dict:
    rows = []
    for name, raw in RUNS:
        path = Path(raw)
        if not path.exists():
            raise SystemExit(f"缺少运行产物：{path}（趋势图不允许用估算值）")
        metrics = evaluate(dataset, [path])
        rows.append({"name": name, "audit": raw,
                     "tp": metrics["tp"], "fp": metrics["fp"], "fn": metrics["fn"],
                     "truth": metrics["truth"]})
    data = {"dataset": dataset.name, "runs": rows,
            "note": "同数据同 prompt；qwen 使用 qwen2.5-coder:7b，其余 codellama:7b"}
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="eval/datasets/letta-v1", type=Path)
    parser.add_argument("--out", default="eval/trend.json", type=Path)
    args = parser.parse_args()
    data = build(args.dataset, args.out)
    print(f"[DONE] {len(data['runs'])} 次运行 → {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())