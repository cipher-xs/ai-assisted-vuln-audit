"""P0：消融矩阵门禁——数字必须有来源，未测必须显示 n/a。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "scripts"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import eval_matrix  # noqa: E402


def test_matrix_rows_have_sources_and_known_values():
    rows = eval_matrix.build_rows()
    assert rows, "矩阵不能为空"
    by_key = {(r["dataset"], r["config"]): r for r in rows}

    # 已有指标：与 docs/studies 口径一致
    assert by_key[("demo", "rules")]["F1"] == "0.917"
    assert by_key[("path-ssrf-v1", "rules")]["Precision"] == "0.114"
    assert by_key[("letta-v1", "rules")]["TP"] == "11"
    # 未测的配置必须显式 n/a，不能悄悄省略
    assert by_key[("letta-v1", "rules+reachability")]["Recall"] == "n/a"

    for row in rows:
        numeric = any(row[k] != "n/a" for k in ("TP", "FP", "FN", "Recall", "Precision", "F1"))
        if numeric:
            assert row.get("source"), f"{row['dataset']}/{row['config']} 缺 source"


def test_matrix_markdown_contains_footnote():
    md = eval_matrix.to_markdown(eval_matrix.build_rows())
    assert "n/a = 未测" in md
    assert "线索级" in md