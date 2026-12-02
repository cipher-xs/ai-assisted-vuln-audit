"""打包与入口的一致性检查。

尽调里"无 pyproject / 无版本号 / import 依赖脚本目录"是开源性硬伤：
用户 clone 下来只能按 README 手敲路径，任何 `pip install` 都会断。
这组测试守住三件事：
1. 版本号只有一处真源（pyproject 与 scripts.__version__ 必须一致）；
2. pyproject 里声明的每个命令行入口都真实存在、可导入；
3. 两种调用方式都能起来：`python -m scripts.x` 与 `python scripts/x.py`。
"""

from __future__ import annotations

import subprocess
import sys
import tomllib

import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scripts  # noqa: E402


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_version_single_source_of_truth():
    assert _pyproject()["project"]["version"] == scripts.__version__


def test_declared_entry_points_exist():
    entries = _pyproject()["project"]["scripts"]
    assert entries, "pyproject 必须声明命令行入口"
    for name, target in entries.items():
        module_name, _, attr = target.partition(":")
        assert module_name.startswith("scripts."), (name, target)
        module = __import__(module_name, fromlist=["_"])
        assert callable(getattr(module, attr)), f"{name} 指向不存在的 {target}"


def test_required_community_files_exist():
    for name in ("LICENSE", "SECURITY.md", "CHANGELOG.md", "README.md", "pyproject.toml"):
        assert (ROOT / name).is_file(), name


def test_module_mode_help_works():
    """`python -m scripts.run_all --help` 走的是包内相对导入路径。"""
    completed = subprocess.run(
        [sys.executable, "-m", "scripts.run_all", "--help"],
        cwd=ROOT, capture_output=True, timeout=60,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")


def test_script_mode_help_works():
    """`python scripts/run_all.py --help` 走的是脚本目录在 sys.path 的路径。"""
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_all.py"), "--help"],
        cwd=ROOT, capture_output=True, timeout=60,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")

def test_editable_install_provides_console_scripts(tmp_path):
    """真实跑一次 `pip install -e .` 并验证命令行入口。

    本机缺 wheel 时跳过（editable 安装需要 bdist_wheel）；CI 的 build isolation 会自动装，
    所以这条在 CI 上是真验证，在受限环境里是显式跳过而不是假装通过。
    """
    import shutil

    if shutil.which("audit-pipeline"):
        pytest.skip("当前环境已安装该包，跳过重复安装")
    pytest.importorskip(
        "wheel", reason="editable 安装需要 wheel 包（CI 的 build isolation 会自动提供）")

    completed = subprocess.run(
        [sys.executable, "-m", "pip", "install", "-e", str(ROOT), "--no-deps", "-q"],
        cwd=ROOT, capture_output=True, timeout=300,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")[-800:]
    entry = shutil.which("audit-pipeline")
    assert entry, "安装后应生成 audit-pipeline 命令"
    helped = subprocess.run([entry, "--help"], capture_output=True, timeout=60)
    assert helped.returncode == 0
