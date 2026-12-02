"""跨文件传播的性能回归。

历史缺陷：`propagate()` 在每个 call site 重新解析整份源码，400 个函数要 2.7s，
复杂度 O(调用数 × 解析成本)。修复后每轮**每文件一次**解析。
这里用"解析次数"做确定性断言（不依赖机器速度），再加一个宽松的墙钟上限。
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import interproc  # noqa: E402


def _chain(n: int, files: int = 1) -> dict[str, str]:
    """构造 n 个函数的调用链，均匀分到 files 个文件里。"""
    per_file = max(1, n // files)
    result = {}
    for f in range(files):
        lines = []
        for i in range(f * per_file, min(n, (f + 1) * per_file)):
            lines.append(f"def f{i}(x):\n    return f{i + 1}(x)")
        result[f"m{f}.py"] = "\n".join(lines) + (
            "\ndef f%d(x):\n    return open(x)\n" % n if f == files - 1 else "\n")
    return result


def test_analyses_are_per_file_per_round():
    """解析次数必须是 O(文件数 × 轮数)，不能随调用数增长。"""
    files = _chain(400, files=4)
    index = interproc.build(files)
    stats = interproc.propagate(index)
    assert stats["analyses"] <= len(files) * stats["rounds"]
    assert stats["analyses"] <= len(files) * 5


def test_thousand_functions_finish_quickly():
    index = interproc.build(_chain(1000))
    started = time.monotonic()
    stats = interproc.propagate(index)
    elapsed = time.monotonic() - started
    assert stats["analyses"] <= 5
    # 宽松上限：CI 机器慢也不该接近分钟级
    assert elapsed < 15.0, f"1000 函数传播耗时 {elapsed:.1f}s"


def test_seed_view_is_frozen_within_round():
    """同一轮内新增种子必须留到下一轮：否则结果依赖遍历顺序。"""
    files = {
        "a.py": "def handler(request):\n    return mid(request.args[\"p\"])\n",
        "b.py": "def mid(v):\n    return sink(v)\n",
        "c.py": "def sink(p):\n    return open(p)\n",
    }
    index = interproc.build(files)
    interproc.propagate(index)
    seeds = index.seeds_for("c.py", "sink")
    assert "p" in seeds
    assert seeds["p"].state == "reachable"
    assert "via b.py:mid->sink" in seeds["p"].path[0]