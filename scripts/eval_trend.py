"""实验趋势：对同一数据集的多次 run 统计 TP/FP/并集 P，输出 JSON + Markdown。

用途：回答“误报是否在收敛”，而不是只看单次数字。
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

from eval_union import evaluate


def trend(dataset: Path, runs: list[Path]) -> dict:
    rows = []
    for run in runs:
        audit = run / "audit_results.jsonl"
        baseline = run / "baseline_results.jsonl"
        if not audit.exists():
            continue
        model = evaluate(dataset, [audit])
        merged = evaluate(dataset, [audit, baseline]) if baseline.exists() else None
        rows.append({
            "run": run.name,
            "model_tp": model["tp"], "model_fp": model["fp"], "model_fn": model["fn"],
            "union_tp": (merged or {}).get("tp"),
            "union_fp": (merged or {}).get("fp"),
            "union_precision": (merged or {}).get("precision"),
            "truth": model["truth"],
        })
    fps = [r["model_fp"] for r in rows]
    summary = {
        "runs": len(rows),
        "model_fp_mean": round(statistics.mean(fps), 2) if fps else None,
        "model_fp_min": min(fps) if fps else None,
        "model_fp_max": max(fps) if fps else None,
        "model_tp_all_zero": bool(fps) and all(r["model_tp"] == 0 for r in rows),
    }
    return {"dataset": dataset.name, "summary": summary, "rows": rows}


def to_markdown(result: dict) -> str:
    s = result["summary"]
    lines = [f"数据集：{result['dataset']}；运行次数：{s['runs']}",
             f"模型 FP：均值 {s['model_fp_mean']}，范围 {s['model_fp_min']}–{s['model_fp_max']}，"
             f"TP 是否恒为 0：{s['model_tp_all_zero']}", "",
             "| run | 模型 TP | 模型 FP | 并集 TP | 并集 FP | 并集 P |", "|---|---|---|---|---|---|"]
    for r in result["rows"]:
        p = "n/a" if r["union_precision"] is None else f"{r['union_precision']:.3f}"
        lines.append(f"| {r['run']} | {r['model_tp']} | {r['model_fp']} | "
                     f"{r['union_tp']} | {r['union_fp']} | {p} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="多次 run 的误报/召回趋势")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--runs", nargs="+", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = trend(args.dataset, args.runs)
    print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else to_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())