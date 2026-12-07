"""
slice_source.py —— 源码切片器

策略：
1. 遍历目标目录，按 include_ext 过滤文件
2. 按行数 max_lines_per_chunk + overlap_lines 切分
3. 每个切片输出一个 JSON 对象，所有切片拼成 JSONL

输出示例（每一行）：
{
  "file": "src/auth/login.go",
  "line_start": 120,
  "line_end": 370,
  "source_chunk": "...",
  "lang": "go",
  "chunk_index": 3,
  "total_chunks": 8
}
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import click
from tqdm import tqdm

try:  # 作为包使用（pip install -e . / python -m scripts.x）
    from ._console import force_console_safe
except ImportError:  # 直接 python scripts/x.py
    from _console import force_console_safe


# ---------- 语言扩展名映射 ----------
LANG_MAP = {
    ".py": "python",
    ".go": "go",
    ".java": "java",
    ".js": "javascript",
    ".ts": "typescript",
    ".jsx": "javascript",
    ".tsx": "typescript",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
}


def discover_files(target: Path, include_ext: list[str], exclude_dir: list[str]) -> list[Path]:
    """递归发现目标目录下的源码文件。"""
    files: list[Path] = []
    exclude_set = {d.lower() for d in exclude_dir}

    for p in target.rglob("*"):
        if not p.is_file():
            continue
        # 排除目录中的文件
        parts_lower = [part.lower() for part in p.parts]
        if any(ex in parts_lower for ex in exclude_set):
            continue
        # 扩展名检查
        ext = p.suffix.lower()
        if ext not in include_ext:
            continue
        # XML 噪声太大（pom/logback/spring 配置），只收 MyBatis 映射文件
        if ext == ".xml":
            try:
                if b"<mapper" not in p.read_bytes()[:4096].lower():
                    continue
            except OSError:
                continue
        files.append(p)
    return sorted(files)


def _read_source(path: Path) -> tuple[str, str, int]:
    """读取源码并返回 (文本, 编码, 替换字符数)。

    顺序：BOM 优先 → utf-8 → gb18030 → 兜底替换。
    gb18030 是 GBK 的超集，能覆盖大量中文遗留项目；它几乎不会抛异常，
    所以必须把选中的编码和 U+FFFD 数量记录下来——否则"GBK 文件被当成
    UTF-8 读成乱码后照常送审"这件事完全不可见。
    """
    raw = path.read_bytes()
    if raw.startswith(codecs.BOM_UTF8):
        candidates: tuple[str, ...] = ("utf-8-sig",)
    elif raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        candidates = ("utf-16",)
    else:
        candidates = ("utf-8", "gb18030")
    for encoding in candidates:
        try:
            text = raw.decode(encoding)
            return text, encoding, text.count("\ufffd")
        except UnicodeDecodeError:
            continue
    text = raw.decode("utf-8", errors="replace")
    return text, "utf-8(replace)", text.count("\ufffd")


def slice_file(
    file_path: Path,
    max_lines: int,
    overlap: int,
    max_file_kb: int = 2048,
    report: dict | None = None,
    boundary: bool = False,
) -> list[dict]:
    """按行数切分单个文件。

    `report` 若给出，会记录被跳过的文件与编码异常——切片器静默丢文件时，
    报告看起来仍然"全覆盖"，这是审计工具最不该有的假象。
    """
    def _note(reason: str, **extra) -> None:
        if report is None:
            return
        report.setdefault("skipped", []).append(
            {"file": str(file_path).replace(os.sep, "/"), "reason": reason, **extra})

    try:
        if max_file_kb and file_path.stat().st_size > max_file_kb * 1024:
            click.echo(
                f"[SKIP] 文件超过 {max_file_kb}KB（压缩产物/生成代码），跳过：{file_path}",
                err=True,
            )
            _note(f"size>{max_file_kb}KB")
            return []
        content, encoding, replaced = _read_source(file_path)
    except OSError as exc:
        _note("read_error", error=str(exc)[:200])
        return []

    if replaced:
        click.echo(
            f"[WARN] {file_path} 有 {replaced} 个无法解码的字节（按 {encoding} 读取后变成 U+FFFD），"
            f"该切片的内容与实际源码不一致，审计结论需人工核对",
            err=True,
        )
        if report is not None:
            report.setdefault("encoding_issues", []).append({
                "file": str(file_path).replace(os.sep, "/"),
                "encoding": encoding,
                "replacement_chars": replaced,
            })

    lines = content.splitlines()
    total = len(lines)
    if total == 0:
        return []

    chunks: list[dict] = []

    def _make(chunk_start: int, chunk_end: int, symbol: str) -> dict:
        source_chunk = "\n".join(lines[chunk_start - 1:chunk_end])
        return {
            "file": str(file_path).replace(os.sep, "/"),
            "line_start": chunk_start,  # 人类可读，从 1 开始
            "line_end": chunk_end,
            "source_chunk": source_chunk,
            # 内容指纹：断点续跑/增量缓存必须用它识别"同文件同范围但代码已改"
            "source_sha256": hashlib.sha256(source_chunk.encode("utf-8")).hexdigest(),
            "lang": LANG_MAP.get(file_path.suffix.lower(), "unknown"),
            "encoding": encoding,
            "replacement_chars": replaced,
            "symbol": symbol,
            "boundary": bool(symbol),
            "chunk_index": 0,
            "total_chunks": 0,
        }

    boundary_spans = None
    if boundary and file_path.suffix.lower() in (".py", ".go", ".java"):
        try:
            import slice_boundary
            ranges = slice_boundary.ranges_for(content, file_path.suffix.lower())
            if ranges is None:
                raise ValueError("unsupported")
            boundary_spans = slice_boundary.merge_spans(
                slice_boundary.spans(total, ranges), max_lines)
        except Exception as exc:  # 解析失败 → 回退行级，不丢文件
            click.echo(f"[WARN] 边界切片失败，回退行级：{file_path.name}（{type(exc).__name__}）", err=True)
            boundary_spans = None

    if boundary_spans is not None:
        for seg_start, seg_end, symbol in boundary_spans:
            for win_start, win_end in slice_boundary.windows(seg_start, seg_end, max_lines, overlap):
                chunks.append(_make(win_start, win_end, symbol))
    else:
        start = 0
        # overlap 必须小于 max_lines，否则 step<=0 会无限循环
        step = max(1, max_lines - min(overlap, max_lines - 1))
        while start < total:
            end = min(start + max_lines, total)
            chunks.append(_make(start + 1, end, ""))
            if end >= total:
                break
            start += step

    for index, chunk in enumerate(chunks):
        chunk["chunk_index"] = index
        chunk["total_chunks"] = len(chunks)
    return chunks


@click.command()
@click.option("--target", "-t", required=True, type=click.Path(exists=True, file_okay=False),
              help="待切片的源码目录")
@click.option("--output", "-o", default=None, type=click.Path(),
              help="输出 JSONL 路径，默认 ./experiments/runs/<timestamp>/slices.jsonl")
@click.option("--config", "-c", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML 配置文件，默认用内置默认值")
@click.option("--boundary", is_flag=True, default=False,
              help="Python 按函数/类边界切片（其他语言回退行级）")
@click.option("--max-lines", default=250, show_default=True, help="单个切片最大行数")
@click.option("--overlap", default=20, show_default=True, help="切片间重叠行数")
@click.option("--max-file-kb", default=2048, show_default=True,
              help="单文件大小上限（KB），超过则跳过（防止把压缩/生成代码喂爆模型）")
@click.option("--sidecar", default=None, type=click.Path(),
              help="把跳过的文件、编码异常与文件计数写成 JSON，供 run_all 写进 manifest")
def main(target: str, output: str | None, config: str | None, max_lines: int,
         overlap: int, max_file_kb: int, sidecar: str | None, boundary: bool):
    """源码切片：按行数把目标目录的源码切成块，输出 JSONL。"""

    force_console_safe()

    # 可选：加载 YAML 配置覆盖默认值
    # 默认只面向后端/服务端语言，跳过前端 JS/TS（7B 模型容易在前端瞎凑漏洞）
    include_ext = [".py", ".go", ".java", ".kt", ".scala", ".rb", ".php", ".cs", ".c", ".cpp", ".rs"]
    exclude_dir = [
        "vendor", "node_modules", ".git", "build", "dist", "tests", "__pycache__",
        "static", "templates", "public", "assets", "client", "frontend", ".next", ".nuxt",
    ]

    if config:
        try:
            import yaml
            with open(config, encoding="utf-8") as f:
                cfg = yaml.safe_load(f)
            sc = cfg.get("slice", {})
            max_lines = sc.get("max_lines_per_chunk", max_lines)
            overlap = sc.get("overlap_lines", overlap)
            max_file_kb = sc.get("max_file_kb", max_file_kb)
            boundary = bool(sc.get("boundary", boundary))
            include_ext = sc.get("include_ext", include_ext)
            exclude_dir = sc.get("exclude_dir", exclude_dir)
        except ImportError:
            click.echo("[WARN] pyyaml 未安装，忽略 --config 参数", err=True)

    # 扩展名归一化：配置里可能写成 "py" / ".PY"，统一成小写带点的形式
    include_ext = [e.lower() if e.startswith(".") else f".{e.lower()}" for e in include_ext]
    if overlap >= max_lines:
        click.echo(
            f"[WARN] overlap({overlap}) >= max_lines({max_lines})，已自动收敛为 {max_lines - 1}",
            err=True,
        )
        overlap = max_lines - 1

    target_path = Path(target)
    files = discover_files(target_path, include_ext, exclude_dir)
    click.echo(
        f"[INFO] 发现 {len(files)} 个源码文件，max_lines={max_lines}, "
        f"overlap={overlap}, max_file_kb={max_file_kb}"
    )

    # 准备输出路径
    if not output:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = Path(f"./experiments/runs/{ts}")
        out_dir.mkdir(parents=True, exist_ok=True)
        output = str(out_dir / "slices.jsonl")
    else:
        Path(output).parent.mkdir(parents=True, exist_ok=True)

    # 切片并写入
    total_chunks = 0
    report: dict = {
        "target": str(target_path),
        "files_discovered": len(files),
        "files_sliced": 0,
        "chunks": 0,
        "skipped": [],
        "encoding_issues": [],
    }
    with open(output, "w", encoding="utf-8") as f_out:
        for fp in tqdm(files, desc="Slicing"):
            chunks = slice_file(fp, max_lines, overlap, max_file_kb, report, boundary=boundary)
            if chunks:
                report["files_sliced"] += 1
            for c in chunks:
                f_out.write(json.dumps(c, ensure_ascii=False) + "\n")
                total_chunks += 1
    report["chunks"] = total_chunks

    if report["skipped"]:
        click.echo(
            f"[WARN] 跳过 {len(report['skipped'])} 个文件（大小/读取失败），"
            f"这部分内容未被审计，清单见 sidecar", err=True)
    if report["encoding_issues"]:
        click.echo(
            f"[WARN] {len(report['encoding_issues'])} 个文件存在解码替换字符，"
            f"送审内容与源码不一致", err=True)

    if sidecar:
        sidecar_path = Path(sidecar)
        sidecar_path.parent.mkdir(parents=True, exist_ok=True)
        sidecar_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    click.echo(f"[DONE] {len(files)} 文件 → {total_chunks} 切片，写入 {output}")


if __name__ == "__main__":
    main()
