"""按函数/类边界切片（Python AST）。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import slice_boundary  # noqa: E402
import slice_source  # noqa: E402

SRC = (
    "import os\n"
    "\n"
    "def a(x):\n"
    "    return x + 1\n"
    "\n"
    "class B:\n"
    "    def m(self):\n"
    "        return 2\n"
)


def test_top_level_ranges_and_spans():
    lines = SRC.splitlines()
    ranges = slice_boundary.top_level_ranges(SRC)
    assert [r[2] for r in ranges] == ["a", "B"]
    spans = slice_boundary.spans(len(lines), ranges)
    assert spans[0][0] == 1 and spans[-1][1] == len(lines)
    assert any(span[2] == "a" for span in spans)
    assert any(span[2] == "" for span in spans)  # import 行是模块级空隙


def test_slice_file_boundary_chunks_align_to_symbols(tmp_path):
    path = tmp_path / "m.py"
    path.write_text(SRC, encoding="utf-8")
    chunks = slice_source.slice_file(path, max_lines=120, overlap=20, boundary=True)
    symbols = "|".join(c["symbol"] for c in chunks)
    assert "a" in symbols and "B" in symbols
    assert all(c["line_start"] <= c["line_end"] for c in chunks)
    # 全覆盖：首个 chunk 从 1 开始，末尾到文件最后一行
    assert chunks[0]["line_start"] == 1
    assert chunks[-1]["line_end"] == len(SRC.splitlines())


def test_windows_split_long_symbol_with_overlap():
    windows = slice_boundary.windows(1, 300, max_lines=120, overlap=20)
    assert windows[0][0] == 1
    assert windows[-1][1] == 300
    assert windows[1][0] == 101  # step = 120-20+1? 开窗起点 1 + 100
    assert all(b[0] > a[0] for a, b in zip(windows, windows[1:]))


def test_unsupported_language_falls_back_to_line_mode(tmp_path):
    path = tmp_path / "m.rb"
    path.write_text("def foo\nend\n", encoding="utf-8")
    chunks = slice_source.slice_file(path, max_lines=120, overlap=20, boundary=True)
    assert chunks and all(c["symbol"] == "" for c in chunks)

def test_merge_spans_keeps_chunks_bounded():
    spans = [(1, 10, "a"), (11, 20, "b"), (21, 500, "big"), (501, 510, "")]
    merged = slice_boundary.merge_spans(spans, max_lines=120)
    assert merged[0] == (1, 20, "a|b")       # 小符号合并
    assert merged[1][2] == "big"             # 超长符号单独保留，交给 windows
    assert merged[-1][0] == 501

GO_SRC = """package demo

func alpha(x int) int {
    if x > 0 {
        return x
    }
    return 0
}

func (s *Server) beta(p string) {
    println(p)
}
"""

JAVA_SRC = """public class A {
    public void alpha(String x) {
        if (x != null) {
            System.out.println(x);
        }
    }

    private int beta(int y) {
        return y + 1;
    }
}
"""


def test_go_boundaries():
    ranges = slice_boundary.go_ranges(GO_SRC)
    names = [r[2] for r in ranges]
    assert names == ["alpha", "beta"], ranges
    assert ranges[0][2] == "alpha"


def test_java_boundaries():
    ranges = slice_boundary.java_ranges(JAVA_SRC)
    names = [r[2] for r in ranges]
    assert names == ["alpha", "beta"], ranges


def test_go_java_slice_file_boundary(tmp_path):
    go = tmp_path / "a.go"; go.write_text(GO_SRC, encoding="utf-8")
    chunks = slice_source.slice_file(go, 120, 20, boundary=True)
    assert any("alpha" in (c["symbol"] or "") for c in chunks)
    java = tmp_path / "A.java"; java.write_text(JAVA_SRC, encoding="utf-8")
    chunks = slice_source.slice_file(java, 120, 20, boundary=True)
    assert any("alpha" in (c["symbol"] or "") for c in chunks)
