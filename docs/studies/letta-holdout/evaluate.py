"""在真实代码 holdout 上评估规则基线：总体指标 + "只看 reachable" 的复核队列指标。

为什么要单独一个脚本：
- benchmark 把未标注类别（path_traversal/ssrf）的 lead 也算误报，会不公平；
  这里先按"真值里出现过的类别"过滤，再打分；
- 更重要的是回答"人工只看 reachable 要付出多少、漏掉多少"。

用法：
    python docs/studies/letta-holdout/evaluate.py \
        --baseline experiments/runs/_holdout/baseline.jsonl \
        --ground-truth docs/studies/letta-holdout/ground_truth.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))

import benchmark  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--out", default=None, help="过滤后的结果文件（默认同目录）")
    parser.add_argument("--restrict-to-truth-sites", action="store_true",
                        help="只保留落在已标注真值附近(±10 行)的 lead：抽样真值集不能把未标注位置算成 FP")
    args = parser.parse_args()

    truth = benchmark.load_ground_truth(args.ground_truth)
    labeled = {t["category"] for t in truth}
    rows = [json.loads(line) for line in Path(args.baseline).read_text(encoding="utf-8").splitlines()
            if line]
    sites = [(t["file"], t["line"], t["category"]) for t in truth]
    for row in rows:
        findings = (row.get("parsed") or {}).get("findings") or []
        kept = [f for f in findings if f.get("category") in labeled]
        if args.restrict_to_truth_sites:
            file = row["chunk_meta"]["file"].replace("\\", "/")
            file = "/".join(file.split("/")[-2:])
            kept = [
                f for f in kept
                if any(f.get("category") == cat and file == site_file
                       and abs((f.get("snippet_line") or 0) - site_line) <= 10
                       for site_file, site_line, cat in sites)
            ]
        row["parsed"]["findings"] = kept

    out = Path(args.out) if args.out else Path(args.baseline).with_name("filtered.jsonl")
    out.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")

    metrics = benchmark.evaluate(str(out), truth)
    print("== 全量（只看已标注类别）==")
    print(f"  TP {metrics['tp']}  FP {metrics['fp']}  FN {metrics['fn']}")
    print(f"  Recall {metrics['recall'] * 100:.1f}%   Precision {metrics['precision'] * 100:.1f}%"
          f"   F1 {metrics['f1'] * 100:.1f}%")
    print(f"  Recall ceiling {metrics['recall_ceiling'] * 100:.1f}%"
          f"（切片+预筛允许的上限，未审真值 {metrics['truth_prescreened_only'] + metrics['truth_no_chunk']} 条）")

    # 复核队列：只看 reachable 时，能覆盖多少真值（用同一套匹配口径，不自己造）
    reachable_rows = []
    for row in rows:
        findings = [f for f in ((row.get("parsed") or {}).get("findings") or [])
                    if (f.get("taint") or {}).get("state") == "reachable"]
        if findings:
            reachable_rows.append({**row, "parsed": {**row["parsed"], "findings": findings}})
    reach_path = out.with_name("reachable_only.jsonl")
    reach_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in reachable_rows) + "\n",
        encoding="utf-8")
    reach = benchmark.evaluate(str(reach_path), truth)

    all_leads = sum(len((r.get("parsed") or {}).get("findings") or []) for r in rows)
    reach_leads = sum(len((r.get("parsed") or {}).get("findings") or []) for r in reachable_rows)
    print("\n== 复核队列 ==")
    print(f"  全部 lead {all_leads} 条；其中 reachable {reach_leads} 条"
          f"（{reach_leads / all_leads * 100 if all_leads else 0:.0f}%）")
    print(f"  reachable 队列：TP {reach['tp']} / Recall {reach['recall'] * 100:.1f}%"
          f"（全量 Recall {metrics['recall'] * 100:.1f}%）")
    print(f"  即：只看 reachable 能把工作量压到 {reach_leads / all_leads * 100 if all_leads else 0:.0f}%，"
          f"覆盖 {reach['tp']}/{metrics['tp']} 个已检出真值")

    print("\n== 漏报分布 ==")
    by_cat: dict[str, int] = {}
    for miss in metrics["misses"]:
        by_cat[miss["category"]] = by_cat.get(miss["category"], 0) + 1
    print("  ", by_cat or "无")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())