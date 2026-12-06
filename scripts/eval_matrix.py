"""消融矩阵：从 eval/results.json 生成 Markdown 表（未测显示 n/a）。

原则：所有数字必须带 source；缺 source 直接失败，防止"手填指标"。
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results.json"
COLUMNS = ["dataset", "config", "TP", "FP", "FN", "Recall", "Precision", "F1", "n", "备注"]


def _fmt(value: float | None, digits: int = 3) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _ratio(num: int | None, den: int | None) -> float | None:
    if num is None or not den:
        return None
    return num / den


def build_rows() -> list[dict]:
    data = json.loads(RESULTS.read_text(encoding="utf-8"))
    rows = []
    for row in data["rows"]:
        numeric = any(row.get(k) is not None
                      for k in ("tp", "fp", "fn", "precision", "recall", "f1"))
        if numeric and not row.get("source"):
            raise SystemExit(f"数字缺少 source：{row.get('dataset')} / {row.get('config')}")
        recall = row.get("recall")
        recall = recall if recall is not None else _ratio(row.get("tp"), row.get("truth_positives"))
        precision = row.get("precision")
        precision = precision if precision is not None else _ratio(
            row.get("tp"), (row.get("tp") or 0) + (row.get("fp") or 0) if row.get("tp") is not None else None)
        f1 = row.get("f1")
        if f1 is None and recall is not None and precision and recall + precision > 0:
            f1 = 2 * recall * precision / (recall + precision)
        rows.append({
            "dataset": row["dataset"], "config": row["config"],
            "TP": _fmt(row.get("tp"), 0), "FP": _fmt(row.get("fp"), 0),
            "FN": _fmt(row.get("fn"), 0), "Recall": _fmt(recall),
            "Precision": _fmt(precision), "F1": _fmt(f1), "n": _fmt(row.get("n"), 0),
            "备注": row.get("note", ""), "source": row.get("source"),
        })
    return rows


def to_markdown(rows: list[dict]) -> str:
    lines = [
        "| " + " | ".join(COLUMNS) + " |",
        "|" + "|".join(["---"] * len(COLUMNS)) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(row[c]) for c in COLUMNS) + " |")
    lines.append("")
    lines.append("> n/a = 未测，不代表 0；所有指标为**线索级**，样本量见 n；来源见 eval/results.json。")
    return "\n".join(lines)


def main() -> int:
    print(to_markdown(build_rows()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())