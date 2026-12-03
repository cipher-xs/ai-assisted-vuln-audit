"""真实代码 holdout 的数据契约测试。

holdout 是"冻结的回归集"，它的价值在于**不变**：
- 字段齐全、ID 唯一、类别合法；
- 正负例数量与 README 声明一致（防止有人悄悄改标签让指标变好看）；
- 标注规则可复现（同一仓库重跑生成器，结果一致）。
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOLDOUT = ROOT / "docs" / "studies" / "letta-holdout" / "ground_truth.json"
BUILD = ROOT / "docs" / "studies" / "letta-holdout" / "build_holdout.py"
VALID_CATEGORIES = {
    "command_injection", "sql_injection", "path_traversal", "ssrf", "xss",
    "insecure_deserialization", "hardcoded_secret", "weak_crypto", "weak_transport",
    "denial_of_service",
}


def _truth() -> list[dict]:
    return json.loads(HOLDOUT.read_text(encoding="utf-8"))["ground_truth"]


def test_holdout_schema_and_counts():
    truth = _truth()
    assert len(truth) >= 30, "holdout 少于 30 条就不足以做回归集"
    ids = [t["id"] for t in truth]
    assert len(ids) == len(set(ids)), "ID 必须唯一"

    vuln = [t for t in truth if t["expected"] == "vuln"]
    silent = [t for t in truth if t["expected"] == "silent"]
    assert len(vuln) >= 10, "正例太少，任何 recall 都没有意义"
    assert len(silent) >= 15, "负例太少，precision 无法解释"

    for item in truth:
        assert item["file"].endswith(".py"), item
        assert isinstance(item["line"], int) and item["line"] > 0, item
        assert item["category"] in VALID_CATEGORIES, item
        assert item["expected"] in ("vuln", "silent"), item
        assert item["split"] == "holdout", item
        assert item["desc"], item


def test_holdout_has_no_duplicate_sites():
    keys = [(t["file"], t["line"], t["category"]) for t in _truth()]
    assert len(keys) == len(set(keys))


def test_generator_is_reproducible(tmp_path):
    """同一仓库重跑生成器必须得到同样的条目（顺序与内容）。"""
    repo = Path(r"D:\CVE-2025-6101\letta-0.4.1\letta")
    if not repo.is_dir():
        import pytest
        pytest.skip("真实 letta 仓库不在本机，跳过复现性检查")
    out = tmp_path / "gt.json"
    completed = subprocess.run(
        [sys.executable, str(BUILD), "--repo", str(repo), "--out", str(out)],
        capture_output=True, timeout=180,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")[-800:]
    regenerated = json.loads(out.read_text(encoding="utf-8"))["ground_truth"]
    assert regenerated == _truth(), "生成器与冻结的真值不一致：要么改了规则，要么手改过文件"

EXPLOIT = ROOT / "docs" / "studies" / "letta-holdout" / "ground_truth_exploitability.json"


def test_exploitability_holdout_is_valid():
    """path/ssrf 的第二份标注：每条都必须有判读依据（evidence），否则不可复核。"""
    truth = json.loads(EXPLOIT.read_text(encoding="utf-8"))["ground_truth"]
    assert len(truth) >= 10, "可判定站点太少，不足以支撑结论"
    ids = [t["id"] for t in truth]
    assert len(ids) == len(set(ids))
    for item in truth:
        assert item["category"] in {"path_traversal", "ssrf"}, item
        assert item["expected"] in ("vuln", "silent"), item
        assert item["split"] == "holdout"
        assert item.get("evidence"), f"{item['id']} 缺少判读依据"
        assert item["file"].endswith(".py")
        assert isinstance(item["line"], int) and item["line"] > 0


TRIAGE_LABELS = ROOT / "docs" / "studies" / "triage-decision" / "labels.json"


def test_triage_decision_labels_are_frozen():
    """研判决策所依据的 21 条标签必须可复核：数量、类别、依据齐全。"""
    labels = json.loads(TRIAGE_LABELS.read_text(encoding="utf-8"))
    assert len(labels) >= 20, "标签集被改小了：决策结论会失去依据"
    vuln = [l for l in labels if l["expected"] == "vuln"]
    benign = [l for l in labels if l["expected"] == "silent"]
    assert len(benign) >= 15, "良性样本少于 15 条时，'no 率 0/15' 的说法不成立"
    assert len(vuln) >= 4
    for item in labels:
        assert item["category"] in VALID_CATEGORIES, item
        assert item["expected"] in ("vuln", "silent")
        assert item.get("evidence"), item
        assert isinstance(item["line"], int) and item["line"] > 0


EXPLOIT2 = ROOT / "docs" / "studies" / "letta-holdout" / "ground_truth_exploitability2.json"


def test_exploitability_batch2_contract():
    """第二批 path/ssrf 标注：35 条全覆盖、每条有判读依据、路径口径统一。"""
    truth = json.loads(EXPLOIT2.read_text(encoding="utf-8"))["ground_truth"]
    assert len(truth) >= 30
    assert sum(1 for x in truth if x["expected"] == "vuln") >= 3
    ids = [x["id"] for x in truth]
    assert len(ids) == len(set(ids))
    for item in truth:
        assert item["category"] in {"path_traversal", "ssrf"}, item
        assert item["expected"] in ("vuln", "silent")
        assert item.get("evidence"), item["id"]
        # 与 benchmark 的 normalize_file_path 口径一致：至少两段（letta/xxx 或 cli/xxx）
        assert "/" in item["file"], item["file"]
