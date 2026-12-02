"""Prompt 卫生检查：不让 prompt 变成被测代码的答案卡。

背景：v5f 曾把 demo_target 的字面量直接写进 few-shot（`open("./uploads/" + user_path)`、
`DB_PASSWORD = "supersecret"`，甚至点名 `file_io.py` 并给出标准答案）。模型只要照抄
prompt 就能命中真值，benchmark 数字因此虚高——这不是模型能力，是漏题。

这两条检查守住：默认 prompt 里不能出现 demo_target 的整行源码，也不能出现它的字符串字面量。
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / "demo_target"
SOURCE_SUFFIXES = {".py", ".go", ".java"}


def _default_prompt_text() -> str:
    return (ROOT / "prompts" / "code_audit_v5f.md").read_text(encoding="utf-8")


def _demo_sources() -> list[Path]:
    return [p for p in DEMO_DIR.rglob("*") if p.is_file() and p.suffix in SOURCE_SUFFIXES]


def test_default_prompt_does_not_quote_demo_source_lines():
    prompt = _default_prompt_text()
    leaks = []
    for path in _demo_sources():
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            # 太短的行（`return x`、`}`）没有判别力，只检查有信息量的代码行
            if len(stripped) >= 16 and stripped in prompt:
                leaks.append(f"{path.name}: {stripped}")
    assert not leaks, "prompt 复用了被测源码的整行代码，模型可以照抄命中真值：\n" + "\n".join(leaks)


def test_default_prompt_does_not_reuse_demo_string_literals():
    prompt = _default_prompt_text()
    literal_re = re.compile(r'"([^"\n]{6,})"|\'([^\'\n]{6,})\'')
    leaks = []
    for path in _demo_sources():
        text = path.read_text(encoding="utf-8")
        for match in literal_re.finditer(text):
            literal = match.group(1) or match.group(2)
            if literal and literal in prompt:
                leaks.append(f"{path.name}: {literal!r}")
    assert not leaks, "prompt 复用了被测源码的字符串字面量：\n" + "\n".join(leaks)


def test_default_prompt_does_not_name_demo_files():
    prompt = _default_prompt_text()
    named = [p.name for p in _demo_sources() if p.name in prompt]
    assert not named, f"prompt 点名了被测文件，等于告诉模型该去哪个文件找答案：{named}"