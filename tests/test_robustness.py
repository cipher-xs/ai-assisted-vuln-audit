"""鲁棒性测试：解析器面对对抗性输入、锁面对多进程。

这些路径是"输入不可信"的典型：
- `_repair_json` / `_salvage_findings` 吃的是小模型的畸形输出；
- `_reviews_file_lock` 保护的是跨进程写同一份复核记录。

之前的测试以"举几个例子"为主，这里补上性质测试与真实语料回放。
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import run_audit  # noqa: E402

RUNS_DIR = ROOT / "experiments" / "runs"


def _random_value(rng: random.Random, depth: int = 0):
    choices = ["str", "int", "bool", "null"] + ([] if depth >= 3 else ["list", "dict"])
    kind = rng.choice(choices)
    if kind == "str":
        alphabet = ['a', '"', "\\", "\n", "\t", "中", "%s", "{}", "'"]
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
    if kind == "int":
        return rng.randint(-10**6, 10**6)
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "null":
        return None
    if kind == "list":
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {f"k{i}": _random_value(rng, depth + 1) for i in range(rng.randint(0, 4))}


def test_repair_json_is_noop_on_valid_json():
    """合法 JSON 经过修复器必须保持语义不变（修复器只允许"救活坏 JSON"）。"""
    rng = random.Random(20261202)
    for _ in range(200):
        payload = {"findings": [_random_value(rng) for _ in range(rng.randint(0, 3))]}
        text = json.dumps(payload, ensure_ascii=False)
        repaired = run_audit._repair_json(text)
        assert json.loads(repaired) == payload


def test_repair_json_fixes_unescaped_quotes_and_newlines():
    broken = '{"findings": [{"snippet": "query = "SELECT * FROM t" + x", "reason": "a\nb"}]}'
    repaired = run_audit._repair_json(broken)
    parsed = json.loads(repaired)
    assert "SELECT * FROM t" in parsed["findings"][0]["snippet"]


def test_extract_json_survives_historical_raw_outputs():
    """用真实历史输出回放：解析器不允许抛异常，只能返回 dict 或 None。"""
    raws: list[str] = []
    if RUNS_DIR.is_dir():
        for path in sorted(RUNS_DIR.glob("*/audit_results.jsonl"))[:40]:
            try:
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        try:
                            row = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        raw = row.get("raw")
                        if isinstance(raw, str) and 0 < len(raw) < 200_000:
                            raws.append(raw)
            except OSError:
                continue
            if len(raws) >= 300:
                break
    if not raws:
        pytest.skip("没有历史 raw 输出可回放")

    for raw in raws[:300]:
        parsed, salvaged = run_audit.extract_json(raw)
        assert parsed is None or isinstance(parsed, dict)
        assert isinstance(salvaged, bool)
        if parsed is not None:
            assert isinstance(parsed.get("findings", []), list)


def test_salvage_never_raises_on_garbage():
    rng = random.Random(7)
    alphabet = '{}[]":,abc\\\n\t0123456789 '
    for _ in range(100):
        garbage = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 400)))
        parsed, _ = run_audit.extract_json(garbage)
        assert parsed is None or isinstance(parsed, dict)


_CHILD_CODE = r"""
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import app as webapp

counter = Path(sys.argv[2])
lockdir = Path(sys.argv[3])
for _ in range(20):
    # 超时放宽：本用例验证的是互斥，不是 5 秒内必须拿到锁（满载时 2 个进程会抢）
    with webapp._reviews_file_lock(lockdir, timeout=60):
        value = int(counter.read_text()) if counter.exists() else 0
        time.sleep(0.001)          # 放大竞争窗口
        counter.write_text(str(value + 1))
"""


def test_reviews_lock_is_cross_process(tmp_path):
    """两个进程各加 20 次，结果必须是 40：证明文件锁真的跨进程生效。"""
    counter = tmp_path / "counter.txt"
    lockdir = tmp_path / "run"
    lockdir.mkdir()
    procs = [
        subprocess.Popen([sys.executable, "-c", _CHILD_CODE,
                          str(ROOT / "webapp"), str(counter), str(lockdir)])
        for _ in range(2)
    ]
    for proc in procs:
        assert proc.wait(timeout=120) == 0
    assert int(counter.read_text()) == 40