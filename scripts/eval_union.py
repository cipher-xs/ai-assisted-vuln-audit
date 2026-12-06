"""并集评测：把多条结果（规则 / 模型）合并后对数据集算 TP/FP/FN。

用法：
  py -3.11 scripts/eval_union.py --dataset eval/datasets/letta-v1 \
      --results run/audit_results.jsonl run/baseline_results.jsonl [--json]

用途：补齐消融表里的 "规则+LLM" 行。输入是 audit_results.jsonl 格式
（行内 chunk_meta.file + parsed.findings[snippet_line, category]），
不重新调用模型，可离线复跑。
"""
from __future__ import annotations

import json
from pathlib import Path


def _short(path: str) -> str:
    parts = str(path).replace("\\", "/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]


def load_findings(paths: list[Path]) -> set[tuple[str, int, str]]:
    found: set[tuple[str, int, str]] = set()
    for path in paths:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if not row.get("success"):
                continue
            file = _short((row.get("chunk_meta") or {}).get("file", ""))
            for finding in (row.get("parsed") or {}).get("findings") or []:
                line_no = finding.get("snippet_line")
                if line_no is None:
                    continue
                found.add((file, int(line_no), finding.get("category") or "unknown"))
    return found


def load_truth(dataset_dir: Path) -> list[tuple[str, int, str]]:
    truth = []
    for line in (dataset_dir / "samples.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row["truth"]["label"] != "vuln":
            continue
        src = row["source"]
        truth.append((_short(src["path"]), int(src.get("line") or 0), row["sample"]["category"]))
    return truth


def evaluate(dataset_dir: Path, result_paths: list[Path]) -> dict:
    truth = load_truth(dataset_dir)
    findings = load_findings(result_paths)
    truth_set = set(truth)
    # 只对数据集覆盖的类别计分；其它类别的 finding 不是本数据集的 FP
    categories = {cat for _, _, cat in truth_set}
    ignored = {f for f in findings if f[2] not in categories}
    findings = {f for f in findings if f[2] in categories}
    tp = len(findings & truth_set)
    fp = len(findings - truth_set)
    fn = len(truth_set - findings)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall and precision + recall else None)
    return {"truth": len(truth_set), "findings": len(findings), "ignored_categories": len(ignored),
            "tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1,
            "files": [str(p) for p in result_paths]}


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="规则/模型并集评测（离线）")
    parser.add_argument("--dataset", required=True, type=Path, help="eval/datasets/<name>")
    parser.add_argument("--results", nargs="+", required=True, type=Path,
                        help="一条或多条 audit_results.jsonl")
    parser.add_argument("--json", action="store_true", help="只输出 JSON")
    args = parser.parse_args()
    metrics = evaluate(args.dataset, args.results)
    if args.json:
        print(json.dumps(metrics, ensure_ascii=False, indent=2))
        return 0
    print(f"dataset={args.dataset.name} truth={metrics['truth']} findings={metrics['findings']}")
    print(f"TP={metrics['tp']} FP={metrics['fp']} FN={metrics['fn']}")
    print(f"Precision={metrics['precision']} Recall={metrics['recall']} F1={metrics['f1']}")
    print("（线索级；未匹配到真值站点的 finding 一律计 FP，人工复核前不代表误报）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
