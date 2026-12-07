"""跨文件数据流（scripts/interproc.py）测试。

要证明三件事：
1. 入口函数的参数可控会沿调用边传到 helper 的形参上（跨文件）；
2. 没有入口调用者的 helper 参数**不**默认可控（否则等于没分析）；
3. 传播会终止（递归/环不会死循环）。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import interproc  # noqa: E402
import taint  # noqa: E402

API = '''from flask import request

@app.route("/read")
def handler():
    return helper(request.args["p"])
'''

HELPER = '''def helper(path):
    return open(path)
'''

HELPER_ONLY = '''def helper(path):
    return open(path)


def other():
    return helper("static/config.yaml")
'''

RECURSIVE_A = '''def a(x):
    return b(x)
'''

RECURSIVE_B = '''def b(y):
    return a(y)
'''


def _index(files: dict[str, str]) -> interproc.Index:
    index = interproc.build(files)
    interproc.propagate(index)
    return index


def test_entry_param_propagates_to_helper_across_files():
    index = _index({"api.py": API, "fs.py": HELPER})
    seeds = index.seeds_for("fs.py", "helper")
    assert "path" in seeds, index.tainted_params
    assert seeds["path"].state == "reachable"
    assert "via api.py:handler->helper" in seeds["path"].path[0]

    analyzer = taint.analyze(HELPER, "python", file="fs.py", seeds_for=index)
    verdict = taint.classify_sink_line(analyzer, 2, "    return open(path)")
    assert verdict["state"] == "reachable"


def test_helper_without_entry_caller_stays_unknown():
    """只有内部调用（字面量参数）时，helper 的参数不能被判成可控。"""
    index = _index({"fs.py": HELPER_ONLY})
    seeds = index.seeds_for("fs.py", "helper")
    assert "path" not in seeds

    analyzer = taint.analyze(HELPER_ONLY, "python", file="fs.py", seeds_for=index)
    verdict = taint.classify_sink_line(analyzer, 2, "    return open(path)")
    assert verdict["state"] == "unknown"


def test_config_argument_propagates_as_config():
    files = {
        "api.py": "import sys\n\ndef handler():\n    return helper(sys.argv[1])\n",
        "fs.py": "def helper(p):\n    return open(p)\n",
    }
    index = _index(files)
    seeds = index.seeds_for("fs.py", "helper")
    assert seeds["p"].state == "config"


def test_recursion_terminates():
    index = _index({"a.py": RECURSIVE_A, "b.py": RECURSIVE_B})
    # 没有入口，不应传播；主要验证不会死循环
    assert index.tainted_params == {}


def test_single_file_mode_still_treats_params_optimistically():
    """回归：不传 seeds 时保持原行为（单文件过近似），不影响历史测试。"""
    analyzer = taint.analyze("def h(x):\n    return open(x)\n")
    verdict = taint.classify_sink_line(analyzer, 2, "    return open(x)")
    assert verdict["state"] == "reachable"


def test_entry_detection_covers_route_and_main():
    index = interproc.build({
        "api.py": API,
        "cli.py": "def main(argv):\n    return open(argv[1])\n",
    })
    assert ("api.py", "handler") in index.tainted_params
    assert ("cli.py", "main") in index.tainted_params

def test_django_view_request_param_is_entry():
    """Python 视图首参 request 应视为入口，否则 Django/Flask 代码永远播不到。"""
    files = {"views.py": "def index(request):\n    return os.system(request.GET['c'])\n"}
    index = interproc.build(files)
    seeds = index.seeds_for("views.py", "index")
    assert seeds and seeds["request"].state == "reachable"
