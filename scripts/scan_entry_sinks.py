"""从入口方法出发扫描 sink（不依赖 baseline 规则命中）。

目的：语义类候选的瓶颈是"规则先要命中"，而规则只认固定模式。这里反过来：
对每个被 interproc 播种的方法，逐行扫 sink，只保留 taint=reachable 的，
从而得到"入口 → sink"的候选流，供人工标注。
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import interproc  # noqa: E402
import run_baseline  # noqa: E402
import taint  # noqa: E402

SINK_CATEGORY = {
    "exec": "command_injection", "eval": "command_injection", "system": "command_injection",
    "popen": "command_injection", "ProcessBuilder": "command_injection",
    "executeQuery": "sql_injection", "execute": "sql_injection", "query": "sql_injection",
    "open": "path_traversal", "FileInputStream": "path_traversal",
    "FileReader": "path_traversal", "readFile": "path_traversal",
    "URL": "ssrf", "urlopen": "ssrf", "requests.get": "ssrf",
    "pickle.loads": "insecure_deserialization", "unserialize": "insecure_deserialization",
    "readObject": "insecure_deserialization",
}


def _short(path: str) -> str:
    parts = str(path).replace("\\", "/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]


def scan(files: dict[str, str]) -> list[dict]:
    index = interproc.build(files)
    interproc.propagate(index)
    seeded_files = {f for (f, _fn), params in index.tainted_params.items() if params}
    # 请求访问器本身就是源：即使文件没有入口种子，也要扫（Servlet/lesson/无注解方法）
    source_files = {
        f for f, src in files.items()
        if any(marker in src for marker in ("getParameter(", "getHeader(", "getQueryString(",
                                            "request.", "request.args", "request.GET"))
    }
    seeded_files = sorted(seeded_files | source_files)
    rows, seen = [], set()
    for file in seeded_files:
        source = files.get(file)
        if not source:
            continue
        lang = interproc._lang_of(file)
        analyzer = taint.analyze(source, lang, file=file, seeds_for=index)
        for lineno, line in enumerate(source.splitlines(), 1):
            verdict = taint.classify_sink_line(analyzer, lineno, line)
            if not verdict or verdict.get("state") != "reachable":
                continue
            category = SINK_CATEGORY.get(verdict.get("sink", ""))
            if not category:
                continue
            key = (file, lineno, category)
            if key in seen:
                continue
            seen.add(key)
            chain = verdict.get("path") or []
            rows.append({
                "file": _short(file), "line": lineno, "category": category,
                "sink": verdict.get("sink"), "arg": verdict.get("arg"),
                "hops": len(chain),
                "evidence": (chain[0] if chain else str(verdict.get("source") or ""))[:200],
                "snippet": line.strip()[:120],
                "expected": "", "annotator": "", "note": "",
            })
    rows.sort(key=lambda r: (-r["hops"], r["file"], r["line"]))
    for i, row in enumerate(rows, 1):
        row["id"] = f"SEM-{i:04d}"
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="入口方法 → sink 候选扫描")
    parser.add_argument("--slices", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows = [json.loads(l) for l in args.slices.read_text(encoding="utf-8").splitlines() if l.strip()]
    by: dict[str, list[dict]] = {}
    for row in rows:
        by.setdefault(row["file"], []).append(row)
    files = {f: run_baseline._file_source(cs) for f, cs in by.items()}
    candidates = scan(files)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = ["id", "file", "line", "category", "sink", "arg", "hops",
              "evidence", "snippet", "expected", "annotator", "note"]
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(candidates)
    print(f"[DONE] 入口→sink 候选 {len(candidates)} 条 → {args.output}")
    print(f"[INFO] 扫描文件 {len(files)}，其中有种子的文件 {len({f for (f, _), p in interproc.build(files).tainted_params.items() if p})}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())