"""按函数/类边界切片（Python，标准库 ast；不引入 tree-sitter/LSP 依赖）。

非 Python 语言没有可靠的边界解析器，保持行级切片（在 slice_source 里回退）。
"""
from __future__ import annotations

import ast
import re


def top_level_ranges(source: str) -> list[tuple[int, int, str]]:
    """顶层函数/类的 (start, end, name)，行号 1-based，含装饰器。"""
    tree = ast.parse(source)
    ranges: list[tuple[int, int, str]] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        decorators = getattr(node, "decorator_list", []) or []
        start = min([d.lineno for d in decorators] + [node.lineno])
        end = int(getattr(node, "end_lineno", node.lineno))
        ranges.append((start, end, node.name))
    return sorted(ranges)


def spans(total: int, ranges: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """把符号区间补上模块级空隙，保证 1..total 全覆盖且不重叠。"""
    out: list[tuple[int, int, str]] = []
    cursor = 1
    for start, end, name in sorted(ranges):
        if start > cursor:
            out.append((cursor, start - 1, ""))
        out.append((start, max(start, end), name))
        cursor = max(cursor, end + 1)
    if cursor <= total:
        out.append((cursor, total, ""))
    return out


def windows(start: int, end: int, max_lines: int, overlap: int) -> list[tuple[int, int]]:
    """超长符号按行数开窗（保留 overlap），闭区间。"""
    length = end - start + 1
    if length <= max_lines:
        return [(start, end)]
    step = max(1, max_lines - min(overlap, max_lines - 1))
    out: list[tuple[int, int]] = []
    pos = start
    while pos <= end:
        chunk_end = min(pos + max_lines - 1, end)
        out.append((pos, chunk_end))
        if chunk_end >= end:
            break
        pos += step
    return out


def merge_spans(spans: list[tuple[int, int, str]], max_lines: int) -> list[tuple[int, int, str]]:
    """把小符号/空隙合并到不超过 max_lines，避免"一函数一片"导致切片爆炸。"""
    merged: list[tuple[int, int, str]] = []
    cur: list | None = None
    for start, end, name in spans:
        if cur is None:
            cur = [start, end, name]
        elif end - cur[0] + 1 <= max_lines:
            cur[1] = end
            if name:
                cur[2] = (cur[2] + "|" + name).strip("|")
        else:
            merged.append((cur[0], cur[1], cur[2]))
            cur = [start, end, name]
    if cur is not None:
        merged.append((cur[0], cur[1], cur[2]))
    return merged

_CONTROL = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "else", "do"}


def _mask_strings(line: str) -> str:
    """把字符串/字符字面量替换成空格，避免括号计数被字符串里的花括号干扰。"""
    out, quote, esc = [], None, False
    for ch in line:
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            out.append(" ")
            continue
        if ch in ("\"", "'", "`"):
            quote = ch
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _brace_blocks(lines: list[str], header_re) -> list[tuple[int, int, str]]:
    """从匹配 header 的行开始，按花括号深度找函数体结束行（1-based 闭区间）。"""
    blocks: list[tuple[int, int, str]] = []
    depth = 0
    start = 0
    name = ""
    for idx, raw in enumerate(lines, 1):
        line = _mask_strings(raw.split("//")[0])
        if depth == 0:
            match = header_re.match(line.strip())
            if match:
                name = match.group("name")
                if name in _CONTROL:
                    continue
                start = idx
                depth += line.count("{") - line.count("}")
                if depth <= 0 and "{" in line:
                    blocks.append((start, idx, name))
                    depth = 0
                continue
        if start:
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                blocks.append((start, idx, name))
                start, depth = 0, 0
    return blocks


_GO_HEADER = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(?P<name>\w+)\s*\(")
_JAVA_HEADER = re.compile(
    r"^(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)\s+)+"
    r"[\w<>\[\].]+\s+(?P<name>\w+)\s*\(")


def go_ranges(source: str) -> list[tuple[int, int, str]]:
    return _brace_blocks(source.splitlines(), _GO_HEADER)


def java_ranges(source: str) -> list[tuple[int, int, str]]:
    return _brace_blocks(source.splitlines(), _JAVA_HEADER)


def ranges_for(source: str, suffix: str) -> list[tuple[int, int, str]] | None:
    """按扩展名选解析器；不支持的返回 None（调用方回退行级）。"""
    if suffix == ".py":
        return top_level_ranges(source)
    if suffix == ".go":
        return go_ranges(source)
    if suffix == ".java":
        return java_ranges(source)
    return None
