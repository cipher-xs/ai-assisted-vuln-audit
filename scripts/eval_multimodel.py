"""多模型对比：同一数据集上的单模型 / 并集 / 交集指标。

口径与 eval_union 一致：只对数据集覆盖的类别计分，站点匹配用 (file, line, category)，
未匹配到真值的 finding 计 FP。并集用于补漏，交集用于降噪——两者分开报告。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from eval_union import evaluate, load_findings, load_truth


def _short(path: str) -> str:
    parts = str(path).replace("\\", "/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]


def _metrics(truth: set, found: set) -> dict:
    tp = len(found & truth)
    fp = len(found - truth)
    fn = len(truth - found)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall,
            "leads": tp + fp}


def compare(dataset_dir: Path, result_paths: list[Path], labels: list[str] | None = None) -> dict:
    truth = set(load_truth(dataset_dir))
    cats = {cat for _, _, cat in truth}
    labels = labels or [p.stem for p in result_paths]
    per_model: dict[str, set] = {}
    for label, path in zip(labels, result_paths):
        found = {f for f in load_findings([path]) if f[2] in cats}
        per_model[label] = found
    union = set().union(*per_model.values()) if per_model else set()
    inter = set.intersection(*per_model.values()) if len(per_model) > 1 else set()
    return {
        "truth": len(truth),
        "models": {name: _metrics(truth, found) for name, found in per_model.items()},
        "union": _metrics(truth, union),
        "intersection": _metrics(truth, inter),
    }


def to_markdown(result: dict) -> str:
    lines = ["| 配置 | TP | FP | FN | Precision | Recall | Leads |", "|---|---|---|---|---|---|---|"]
    rows = list(result["models"].items()) + [("并集", result["union"]),
                                             ("交集", result["intersection"])]
    for name, m in rows:
        p = "n/a" if m["precision"] is None else f"{m['precision']:.3f}"
        r = "n/a" if m["recall"] is None else f"{m['recall']:.3f}"
        lines.append(f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | {p} | {r} | {m['leads']} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="多模型并集/交集对比")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--results", nargs="+", required=True, type=Path)
    parser.add_argument("--labels", nargs="*")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = compare(args.dataset, args.results, args.labels)
    print(json.dumps(result, ensure_ascii=False, indent=2) if args.json
          else to_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())