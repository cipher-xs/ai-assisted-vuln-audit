"""复测 Go/Java 行级跨文件传播（docs/studies/go-java-holdout/ground_truth.json）。

口径与 notes.md 一致：
* 语料：`experiments/archive/downloads/spring-petclinic`（全部 .java，50 个）
  与 `experiments/archive/downloads/chi`（全部 .go，剔除 35 个 _test.go，55 个）。
* 对每条 GT 只查 `seeds_for(callee_file, callee_func)[param].state`：
  - expected=reachable：state == "reachable" 记为命中；
  - expected=unknown：state != "reachable"（含没有种子）记为判对，否则为误报。
* 命中里 path 首段是 `via ...` 的才算"按位传播"；只有 `entry:...` 的是类级注解
  （`@RestController/@Controller`）造成的入口过近似，单独计数，不冒充传播能力。

默认会从 `git show HEAD:scripts/{interproc,taint}.py` 取"修前"版本复算一遍做对比；
`--no-baseline` 可跳过，`--json` 供父进程/脚本读取结构化结果。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
GT_PATH = HERE / "ground_truth.json"
CORPORA = {
    "java": (ROOT / "experiments" / "archive" / "downloads" / "spring-petclinic", {".java"}),
    "go": (ROOT / "experiments" / "archive" / "downloads" / "chi", {".go"}),
}


def _load_impl(impl_dir: Path):
    """从指定实现目录导入 interproc（taint 由同一目录提供）。"""
    impl_dir = str(impl_dir)
    if impl_dir not in sys.path:
        sys.path.insert(0, impl_dir)
    # 同一进程只加载一份实现；基准对比走子进程，避免模块串味。
    for name in ("interproc", "taint"):
        sys.modules.pop(name, None)
    import interproc  # noqa: PLC0415 - 运行时按 --impl 选实现

    return interproc


def _sources(root: Path, exts: set[str], skip_suffix: tuple[str, ...] = ()) -> dict[str, str]:
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for name in filenames:
            if Path(name).suffix not in exts or name.endswith(skip_suffix):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                files[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return files


def _slices() -> dict[str, dict[str, str]]:
    java_root, java_exts = CORPORA["java"]
    go_root, go_exts = CORPORA["go"]
    return {
        "java": _sources(java_root, java_exts),
        "go": _sources(go_root, go_exts, skip_suffix=("_test.go",)),
    }


def _is_propagated(taint) -> bool:
    return bool(taint and any(str(step).startswith("via ") for step in taint.path))


def _eval(interproc, truth: list[dict], slices: dict[str, dict[str, str]]) -> dict:
    index = interproc.build({file: src for files in slices.values() for file, src in files.items()})
    stats = interproc.propagate(index)

    rows: list[dict] = []
    for item in truth:
        seeds = index.seeds_for(item["callee_file"], item["callee_func"])
        taint = seeds.get(item["param"])
        state = taint.state if taint is not None else "missing"
        actual = "reachable" if state == "reachable" else "unknown"
        rows.append({
            "id": item["id"],
            "lang": item["lang"],
            "expected": item["expected"],
            "state": state,
            "ok": actual == item["expected"],
            "propagated": _is_propagated(taint),
            "callee": f"{item['callee_file']}::{item['callee_func']}.{item['param']}",
        })

    def _summary(lang: str | None) -> dict:
        subset = [r for r in rows if lang is None or r["lang"] == lang]
        pos = [r for r in subset if r["expected"] == "reachable"]
        neg = [r for r in subset if r["expected"] == "unknown"]
        pos_hit = [r for r in pos if r["ok"]]
        neg_ok = [r for r in neg if r["ok"]]
        return {
            "reachable": {
                "hit": len(pos_hit),
                "total": len(pos),
                "pct": round(100 * len(pos_hit) / len(pos), 1) if pos else 0.0,
                "true_propagation": sum(1 for r in pos_hit if r["propagated"]),
            },
            "unknown": {
                "hit": len(neg_ok),
                "total": len(neg),
                "pct": round(100 * len(neg_ok) / len(neg), 1) if neg else 0.0,
            },
            "false_positives": [
                {"id": r["id"], "lang": r["lang"], "target": r["callee"], "state": r["state"]}
                for r in neg if not r["ok"]
            ],
            "false_negatives": [
                {"id": r["id"], "lang": r["lang"], "target": r["callee"], "state": r["state"]}
                for r in pos if not r["ok"]
            ],
        }

    summary = _summary(None)
    summary["by_lang"] = {lang: _summary(lang) for lang in ("java", "go")}
    return {
        "corpora": {lang: len(files) for lang, files in slices.items()},
        "propagate_stats": stats,
        "summary": summary,
    }


def _baseline() -> dict | None:
    """从 HEAD 取修复前的 interproc/taint，在独立子进程里复算。"""
    try:
        with tempfile.TemporaryDirectory(prefix="interproc-baseline-") as tmp:
            tmpdir = Path(tmp)
            for name in ("interproc.py", "taint.py"):
                shown = subprocess.run(
                    ["git", "-C", str(ROOT), "show", f"HEAD:scripts/{name}"],
                    capture_output=True,
                )
                if shown.returncode != 0:
                    return None
                (tmpdir / name).write_bytes(shown.stdout)
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--impl", str(tmpdir), "--json"],
                capture_output=True,
                text=True,
                timeout=600,
            )
            if proc.returncode != 0:
                return None
            return json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _fmt(result: dict, title: str) -> str:
    s = result["summary"]
    lines = [
        f"== {title} ==",
        "语料：Java {java} 文件 / Go {go} 文件；传播 {rounds} 轮".format(
            java=result["corpora"]["java"], go=result["corpora"]["go"],
            rounds=result["propagate_stats"].get("rounds", "?")),
        "reachable 命中：{hit}/{total} ({pct}%)，其中按位传播 {tp} 条".format(
            hit=s["reachable"]["hit"], total=s["reachable"]["total"],
            pct=s["reachable"]["pct"], tp=s["reachable"]["true_propagation"]),
        "unknown  判对：{hit}/{total} ({pct}%)".format(
            hit=s["unknown"]["hit"], total=s["unknown"]["total"], pct=s["unknown"]["pct"]),
    ]
    for lang in ("java", "go"):
        ls = s["by_lang"][lang]
        lines.append("  - {lang}: reachable {rh}/{rt} (按位 {tp})，unknown {uh}/{ut}".format(
            lang=lang, rh=ls["reachable"]["hit"], rt=ls["reachable"]["total"],
            tp=ls["reachable"]["true_propagation"],
            uh=ls["unknown"]["hit"], ut=ls["unknown"]["total"]))
    if s["false_negatives"]:
        lines.append("漏报（应 reachable 实为 unknown）：")
        lines.extend(f"  - {x['id']} {x['lang']:<4} {x['target']} [{x['state']}]"
                     for x in s["false_negatives"])
    if s["false_positives"]:
        lines.append("误报（应 unknown 实为 reachable）：")
        lines.extend(f"  - {x['id']} {x['lang']:<4} {x['target']}"
                     for x in s["false_positives"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--impl", type=Path, default=ROOT / "scripts",
                        help="interproc.py/taint.py 所在目录（默认工作区 scripts）")
    parser.add_argument("--json", action="store_true", help="只输出 JSON")
    parser.add_argument("--no-baseline", action="store_true", help="不跑 git HEAD 的修前对比")
    args = parser.parse_args(argv)

    truth = json.loads(GT_PATH.read_text(encoding="utf-8"))["ground_truth"]
    slices = _slices()
    interproc = _load_impl(args.impl)
    after = _eval(interproc, truth, slices)

    if args.json:
        print(json.dumps(after, ensure_ascii=False, indent=2))
        return 0

    print(f"真值：{len(truth)} 条（reachable "
          f"{sum(1 for t in truth if t['expected'] == 'reachable')}，unknown "
          f"{sum(1 for t in truth if t['expected'] == 'unknown')}）")
    before = None if args.no_baseline else _baseline()
    if before is not None:
        print(_fmt(before, "修前（git HEAD：interproc + taint）"))
        print()
    elif not args.no_baseline:
        print("== 修前 ==\n无法从 git HEAD 取到基线（跳过）\n")
    print(_fmt(after, "修后（当前工作区）"))

    if before is not None:
        print()
        print("== 对比（修前 → 修后）==")
        for key in ("reachable", "unknown"):
            b, a = before["summary"][key], after["summary"][key]
            print(f"{key:<10} {b['hit']}/{b['total']} → {a['hit']}/{a['total']}"
                  f"（{b['pct']}% → {a['pct']}%）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())