"""消融矩阵：从 eval/results.json 生成 Markdown 表（未测显示 n/a）。

新增两列（老周评审要求）：
- Leads = TP+FP（人工要看的线索数）
- Leads/真值 = 每确认 1 条真值需要看多少线索（复核负担）
- Tokens = 该配置的 token 成本（未接入则 n/a）

原则：所有数字必须带 source；缺 source 直接失败，防止"手填指标"。
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results.json"
COLUMNS = ["dataset", "config", "TP", "FP", "FN", "Recall", "Precision", "F1",
           "Leads", "Leads/真值", "Tokens", "n", "备注"]


def _fmt(value, digits: int = 3) -> str:
    return "n/a" if value is None else (f"{value:.{digits}f}" if isinstance(value, float) else str(value))


def _ratio(num, den):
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
        if precision is None and row.get("tp") is not None:
            precision = _ratio(row.get("tp"), (row.get("tp") or 0) + (row.get("fp") or 0))
        f1 = row.get("f1")
        if f1 is None and recall is not None and precision and recall + precision > 0:
            f1 = 2 * recall * precision / (recall + precision)
        tp, fp = row.get("tp"), row.get("fp")
        leads = tp + fp if tp is not None and fp is not None else None
        truth_pos = row.get("truth_positives")
        burden = (leads / truth_pos) if leads is not None and truth_pos else None
        rows.append({
            "dataset": row["dataset"], "config": row["config"],
            "TP": _fmt(tp, 0), "FP": _fmt(fp, 0), "FN": _fmt(row.get("fn"), 0),
            "Recall": _fmt(recall), "Precision": _fmt(precision), "F1": _fmt(f1),
            "Leads": _fmt(leads, 0), "Leads/真值": _fmt(burden, 2),
            "Tokens": _fmt(row.get("tokens"), 0), "n": _fmt(row.get("n"), 0),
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
    lines.append("> Leads = TP+FP（要人工看的线索数）；Leads/真值 = 复核负担；Tokens 未接入时为 n/a。")
    lines.append("> n/a = 未测，不代表 0；所有指标为**线索级**，样本量见 n；来源见 eval/results.json。")
    return "\n".join(lines)


def main() -> int:
    print(to_markdown(build_rows()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())