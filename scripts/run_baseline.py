"""确定性规则基线：把同一份切片用正则规则跑一遍，和 LLM 结果同台比对。

存在意义
--------
这套工作流真正的卖点不该是"AI 能找出 eval()"——`eval/os.system/拼接 SQL/MD5/硬编码密钥`
这些是确定性规则（Semgrep/Bandit/CodeQL）的舒适区：近 100% 召回、零 token 成本、结果可复现。
只有当 LLM 在"规则引擎漏掉的语义类"上明显更强时，才值得付它的代价。

所以先有一个不看模型的对手：

    python scripts/run_baseline.py \
      --slices  experiments/runs/<ts>/slices.jsonl \
      --output  experiments/runs/<ts>/baseline_results.jsonl

输出与 `run_audit.py` 的 audit_results.jsonl 完全同构，benchmark.py 可以直接打分：

    python scripts/benchmark.py -r experiments/runs/<ts>/baseline_results.jsonl

两种引擎
--------
1. `regex`（默认）：本文件内置的 11 条规则（baseline/rules.yaml），纯 Python，无外部依赖。
2. `semgrep`：先在本机跑

       semgrep --config baseline/semgrep --json --quiet <target> > semgrep.json
       python scripts/run_baseline.py --slices ... --output ... \
              --engine semgrep --semgrep-json semgrep.json

   这里只做"semgrep JSON → 同构结果"的转换，不负责拉二进制：CI 环境里 semgrep 不一定可用
   （受限沙箱里连证书库都读不到，会直接崩），把执行与转换解耦，两边都能单独测。
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import click

try:  # 作为包使用（pip install -e . / python -m scripts.x）
    from ._console import force_console_safe
except ImportError:  # 直接 python scripts/x.py
    from _console import force_console_safe
try:
    from . import taint as taint_mod
    from . import interproc as interproc_mod
except ImportError:
    import taint as taint_mod
    import interproc as interproc_mod

ROOT = Path(__file__).resolve().parent.parent
RULES_DEFAULT = ROOT / "baseline" / "rules.yaml"


# ----------------------------------------------------------------------------
# 规则加载与匹配
# ----------------------------------------------------------------------------
def load_rules(path: Path) -> list[dict[str, Any]]:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - 依赖缺失时给出可操作提示
        raise click.ClickException("需要 PyYAML：pip install -r requirements.txt") from exc
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules") or []
    if not rules:
        raise click.ClickException(f"规则文件没有 rules：{path}")
    for rule in rules:
        for key in ("id", "category", "pattern"):
            if not rule.get(key):
                raise click.ClickException(f"规则缺少字段 {key}：{rule}")
        re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
    return rules


def rules_fingerprint(rules: list[dict[str, Any]]) -> str:
    """规则集指纹：改规则就等于换了一个"被测系统"，历史结果不能混用。"""
    payload = json.dumps(
        [{k: r.get(k) for k in ("id", "category", "pattern")} for r in rules],
        ensure_ascii=False, sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def scan_slice(source: str, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """在单个切片文本上跑所有规则，返回去重后的 finding（行号相对切片）。"""
    lines = source.splitlines()
    seen: set[tuple[int, str]] = set()
    findings: list[dict[str, Any]] = []
    for rule in rules:
        pattern = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
        for match in pattern.finditer(source):
            line_no = source.count("\n", 0, match.start()) + 1
            if line_no > len(lines):
                continue
            key = (line_no, rule["category"])
            if key in seen:  # 同一行同一类别只报一次，避免规则互相叠加
                continue
            seen.add(key)
            snippet = lines[line_no - 1].strip()
            if not snippet:
                continue
            findings.append({
                "id": f"{rule['id']}:{line_no}",
                "category": rule["category"],
                "cwe": rule.get("cwe", "CWE-000"),
                "snippet": snippet[:200],
                "line_hint": line_no,
                "reason": rule.get("rationale") or f"命中确定性规则 {rule['id']}",
                "confidence": "high",
                "rule_id": rule["id"],
            })
    return findings


# ----------------------------------------------------------------------------
# 结果行构造（与 run_audit.py 输出同构）
# ----------------------------------------------------------------------------
def _row_for_slice(chunk: dict[str, Any], findings: list[dict[str, Any]],
                   audit_context: dict[str, Any]) -> dict[str, Any]:
    """把切片级 findings 包成 benchmark 认识的结果行。

    复用 run_audit.annotate_snippet_verification：基线的 snippet 也必须走同一套
    源码校验/行号回填，否则 benchmark 会把"没校验过的内容"和 LLM 输出区别对待。
    """
    try:  # 包模式
        from . import run_audit
    except ImportError:  # 脚本模式
        import run_audit

    parsed: dict[str, Any] = {
        "chunk_meta": {
            "file": chunk["file"],
            "line_start": chunk["line_start"],
            "line_end": chunk["line_end"],
        },
        "findings": findings,
        "notes": "确定性规则基线（regex），未经 LLM",
    }
    source = chunk.get("source_chunk") or ""
    stats = run_audit.annotate_snippet_verification(
        parsed, source, int(chunk.get("line_start") or 1))
    return {
        "chunk_meta": parsed["chunk_meta"],
        "success": True,
        "parse_error": None,
        "parsed": parsed,
        "raw": None,
        "attempt": 1,
        "cache_key": None,
        "source_sha256": chunk.get("source_sha256")
        or hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "audit_context": audit_context,
        "snippet_stats": stats,
    }


def _file_source(chunks: list[dict[str, Any]]) -> str:
    """把同一文件的切片拼回整文件（按行号落位，缺失行留空）。

    只用于污点分析的上下文，不参与输出；重叠部分取先出现的非空行。
    """
    max_end = max(int(c.get("line_end") or 0) for c in chunks)
    if max_end <= 0:
        return ""
    lines = [""] * max_end
    for chunk in chunks:
        start = int(chunk.get("line_start") or 1) - 1
        for offset, line in enumerate(str(chunk.get("source_chunk") or "").splitlines()):
            pos = start + offset
            if 0 <= pos < max_end and not lines[pos]:
                lines[pos] = line
    return "\n".join(lines)


def run_regex(slices: list[dict[str, Any]], rules: list[dict[str, Any]],
              use_taint: bool = True, use_interproc: bool = False) -> list[dict[str, Any]]:
    audit_context = {
        "provider": "baseline-regex",
        "model": "none",
        "rules_sha256": rules_fingerprint(rules),
        "rule_count": len(rules),
        "taint": use_taint,
    }
    findings_by_chunk: list[tuple[dict[str, Any], list[dict[str, Any]]]] = [
        (chunk, scan_slice(chunk.get("source_chunk") or "", rules))
        for chunk in slices
    ]
    rows = [_row_for_slice(chunk, findings, audit_context)
            for chunk, findings in findings_by_chunk]

    totals: dict[str, int] = {}
    if use_taint:
        # 注意顺序：_row_for_slice 会回填 snippet_line（绝对行号），
        # 污点分析必须用回填后的行号，否则全部落到 no-line → unknown。
        by_file: dict[str, list[dict[str, Any]]] = {}
        for chunk, _ in findings_by_chunk:
            by_file.setdefault(str(chunk.get("file")), []).append(chunk)
        file_sources = {name: _file_source(chunks) for name, chunks in by_file.items()}
        index = None
        if use_interproc:
            # 跨文件：入口函数参数 → 沿调用边传播到 helper 形参
            index = interproc_mod.build(file_sources)
            audit_context["interproc"] = interproc_mod.propagate(index)
        for row, (chunk, _findings) in zip(rows, findings_by_chunk):
            findings = row["parsed"]["findings"]
            if not findings:
                continue
            file_source = file_sources.get(str(chunk.get("file")))
            if file_source:
                counts = taint_mod.annotate_file_findings(
                    findings, file_source, str(chunk.get("lang") or "python"),
                    file=str(chunk.get("file")), seeds_for=index)
            else:
                counts = taint_mod.annotate_findings(
                    findings, chunk.get("source_chunk") or "",
                    int(chunk.get("line_start") or 1),
                    str(chunk.get("lang") or "python"))
            for state, n in counts.items():
                totals[state] = totals.get(state, 0) + n
        audit_context["taint_counts"] = totals
    return rows


# ----------------------------------------------------------------------------
# semgrep JSON → 同构结果
# ----------------------------------------------------------------------------
def _rule_category_map(payload: dict[str, Any]) -> dict[str, str]:
    """从 semgrep 输出里反推 rule_id → category。"""
    mapping: dict[str, str] = {}
    for result in payload.get("results") or []:
        check_id = str(result.get("check_id") or "")
        category = ((result.get("extra") or {}).get("metadata") or {}).get("category")
        if check_id and category:
            mapping[check_id] = str(category)
    return mapping


def convert_semgrep_json(payload: dict[str, Any],
                         slices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把 semgrep 的 JSON 结果映射回每个切片的 findings。

    纯函数、可单测：CI 里 semgrep 二进制不一定能跑（受限环境会因证书库直接崩），
    所以执行与转换分开——转换逻辑必须独立可验证。
    """
    by_file: dict[str, list[dict[str, Any]]] = {}
    for result in payload.get("results") or []:
        path = str(result.get("path") or "").replace("\\", "/")
        start = result.get("start") or {}
        line = int(start.get("line") or 0)
        if not path or not line:
            continue
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        category = metadata.get("category") or (result.get("check_id") or "").split(".")[-1]
        by_file.setdefault(path, []).append({
            "line": line,
            "category": str(category),
            "cwe": str(metadata.get("cwe") or "CWE-000"),
            "snippet": str(extra.get("lines") or "").strip()[:200],
            "reason": str(extra.get("message") or result.get("check_id") or "semgrep 命中"),
            "id": str(result.get("check_id") or ""),
        })

    audit_context = {
        "provider": "baseline-semgrep",
        "model": "none",
        "rule_count": len({r.get("check_id") for r in payload.get("results") or []}),
    }
    rows = []
    for chunk in slices:
        file_key = str(chunk.get("file") or "").replace("\\", "/")
        start, end = int(chunk.get("line_start") or 0), int(chunk.get("line_end") or 0)
        matched: list[dict[str, Any]] = []
        for result in by_file.get(file_key, []) + by_file.get("/" + file_key, []):
            if not (start <= result["line"] <= end):
                continue
            matched.append({
                "id": result["id"],
                "category": result["category"],
                "cwe": result["cwe"],
                "snippet": result["snippet"],
                "line_hint": result["line"] - start + 1,
                "reason": result["reason"],
                "confidence": "high",
            })
        rows.append(_row_for_slice(chunk, matched, audit_context))
    return rows


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


@click.command()
@click.option("--slices", "-s", required=True, type=click.Path(exists=True, dir_okay=False),
              help="切片 JSONL（slice_source.py 的输出）")
@click.option("--output", "-o", required=True, type=click.Path(),
              help="输出 JSONL（与 run_audit.py 的 audit_results.jsonl 同构）")
@click.option("--rules", "-r", default=str(RULES_DEFAULT), type=click.Path(exists=True, dir_okay=False),
              help="规则文件（默认 baseline/rules.yaml）")
@click.option("--engine", type=click.Choice(["regex", "semgrep"]), default="regex",
              show_default=True, help="regex=内置规则；semgrep=转换已有 semgrep JSON")
@click.option("--semgrep-json", default=None, type=click.Path(exists=True, dir_okay=False),
              help="--engine semgrep 时的 semgrep --json 输出文件")
@click.option("--interproc/--no-interproc", default=False,
              help="跨文件数据流：入口函数参数沿调用边传播到 helper 形参。"
                   "开启后 helper 参数不再默认可控（更准，但结论会从 reachable 变成 unknown/参数未追踪）")
def main(slices: str, output: str, rules: str, engine: str, semgrep_json: str | None,
         interproc: bool):
    """用确定性规则跑一遍切片，产出可被 benchmark.py 打分的结果。"""
    force_console_safe()

    chunk_list = _load_jsonl(Path(slices))
    if not chunk_list:
        raise click.ClickException(f"切片文件为空：{slices}")

    if engine == "semgrep":
        if not semgrep_json:
            raise click.ClickException("--engine semgrep 需要 --semgrep-json")
        payload = json.loads(Path(semgrep_json).read_text(encoding="utf-8"))
        rows = convert_semgrep_json(payload, chunk_list)
        label = "semgrep"
    else:
        rule_list = load_rules(Path(rules))
        rows = run_regex(chunk_list, rule_list, use_interproc=interproc)
        label = f"regex（{len(rule_list)} 条规则，指纹 {rules_fingerprint(rule_list)[:12]}）"

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    total = sum(len((row["parsed"] or {}).get("findings") or []) for row in rows)
    click.echo(f"[DONE] 基线引擎={label}：{len(rows)} 个切片，{total} 条标记 → {output}")
    click.echo("[NEXT] 与 LLM 同台打分："
               f"python scripts/benchmark.py -r {output} --bootstrap 200")


if __name__ == "__main__":
    main()