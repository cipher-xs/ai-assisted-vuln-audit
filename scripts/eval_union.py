"""并集评测：把多条结果（规则 / 模型）合并后对数据集算 TP/FP/FN。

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
    tp = len(findings & truth_set)
    fp = len(findings - truth_set)
    fn = len(truth_set - findings)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall and precision + recall else None)
    return {"truth": len(truth_set), "findings": len(findings),
            "tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1,
            "files": [str(p) for p in result_paths]}