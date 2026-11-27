"""
export_findings.py —— 把审计结果 JSONL 导出为人工可读的清单

输出：
- findings_summary.json：结构化汇总（按 category 分组 + 去重 + 置信度排序）
- findings_report.md：人工可读的 Markdown 报告
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import click


def absolute_line(f: dict) -> int | None:
    """把 line_hint 换算成文件绝对行号；同时兼容相对切片和绝对文件两种解释。

    Prompt 约定的是相对行号，因此两种解释都合法时优先相对解释；
    但只有绝对解释合法时（例如切片 100-200、hint=120）必须接受 120，
    不能把模型给出的正确定位误判为“未定位”。
    """
    meta = f.get("_chunk_meta") or {}
    line_start = int(meta.get("line_start") or 0)
    line_end = int(meta.get("line_end") or 0)
    try:
        hint = int(f.get("line_hint") or 0)
    except (TypeError, ValueError):
        return None
    if hint <= 0 or line_start <= 0:
        return None

    relative = line_start + hint - 1
    relative_ok = relative >= line_start and (not line_end or relative <= line_end)
    absolute_ok = hint >= line_start and (not line_end or hint <= line_end)
    chunk_len = line_end - line_start + 1 if line_end else 0

    # hint 明显超出切片长度时，只可能是模型直接给了文件绝对行号
    if absolute_ok and chunk_len and hint > chunk_len:
        return hint
    if relative_ok:
        return relative
    if absolute_ok:
        return hint
    return None


def load_results(path: str) -> list[dict]:
    results = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                results.append(json.loads(line))
    return results


def flatten_findings(results: list[dict]) -> list[dict]:
    """从审计结果中提取所有 findings 扁平列表。

    兼容两种输出结构：
    - code_audit：parsed.findings[]（category / cwe / snippet / line_hint / reason）
    - vulnerability_conjecture：parsed.conjectures[]（vuln_class / attack_entry / precondition ...）
    """
    flat = []
    for r in results:
        if not r.get("success") or not r.get("parsed"):
            continue
        parsed = r["parsed"]
        chunk_meta = r.get("chunk_meta", {})

        # 结构一：代码审计的可疑点
        for f in parsed.get("findings", []):
            if not isinstance(f, dict):
                continue  # LLM 偶发抖动：跳过非 dict 元素
            f["_chunk_meta"] = chunk_meta
            f["_abs_line"] = absolute_line({**f, "_chunk_meta": chunk_meta})
            flat.append(f)

        # 结构二：漏洞猜想的攻击面
        conjectures = parsed.get("conjectures")
        if conjectures:
            target = parsed.get("target") or {}
            meta = {
                "file": chunk_meta.get("file") or target.get("file", ""),
                "line_start": chunk_meta.get("line_start") or target.get("line_start", 0),
                "line_end": chunk_meta.get("line_end") or target.get("line_end", 0),
            }
            for c in conjectures:
                flat.append({
                    "category": c.get("vuln_class", "unknown"),
                    "cwe": "",
                    "line_hint": meta["line_start"],
                    "snippet": "",
                    "reason": (
                        f"攻击入口：{c.get('attack_entry', '')}；"
                        f"前置条件：{c.get('precondition', '')}；"
                        f"建议追上游：{c.get('upstream_hint', '')}；"
                        f"建议查下游：{c.get('downstream_hint', '')}"
                    ),
                    "confidence": c.get("confidence", "low"),
                    "_chunk_meta": meta,
                })
    return flat


def _norm_snippet(text: str) -> str:
    """归一化代码片段：折叠空白，便于跨切片去重。"""
    return re.sub(r"\s+", " ", (text or "").strip())[:120]


def deduplicate(findings: list[dict]) -> list[dict]:
    """按 (文件, 类别, 归一化 snippet) 去重。

    相邻切片有 20 行重叠，同一条漏洞会被报两次且 line_hint 不同；
    用 snippet 内容做主键、行号只作兜底，才能合并这种重复。
    """
    seen = set()
    unique = []
    for f in findings:
        file = f.get("_chunk_meta", {}).get("file", "")
        cat = f.get("category", "")
        snippet = _norm_snippet(f.get("snippet"))
        if snippet:
            key = (file, cat, snippet)
        else:
            key = (file, cat, f"line:{f.get('_abs_line') or f.get('line_hint', 0)}")
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def confidence_rank(conf: str) -> int:
    return {"high": 0, "medium": 1, "low": 2}.get(conf, 3)


def build_summary_json(findings: list[dict], results: list[dict],
                       quarantined: list[dict] | None = None) -> dict:
    """构建 findings_summary.json。quarantined 为未通过源码校验、已隔离的标记。"""
    quarantined = quarantined or []
    by_category: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_category[f.get("category", "unknown")].append(f)

    # 按置信度排序每组
    for k in by_category:
        by_category[k].sort(key=lambda x: confidence_rank(x.get("confidence", "low")))

    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "stats": {
            "total_chunks": len(results),
            "successful_chunks": sum(1 for r in results if r.get("success")),
            "failed_chunks": sum(1 for r in results if not r.get("success")),
            "salvaged_chunks": sum(1 for r in results if r.get("salvaged")),
            "raw_findings_count": sum(
                len((r.get("parsed") or {}).get("findings", []))
                + len((r.get("parsed") or {}).get("conjectures", []))
                for r in results if r.get("success")
            ),
            "unique_findings_count": len(findings),
            "quarantined_findings_count": len(quarantined),
            "categories": {k: len(v) for k, v in sorted(by_category.items(), key=lambda x: -len(x[1]))},
            # 解析失败的切片：这些文件的疑点根本没被审计，必须显式列出，否则报告会"看起来全绿"
            "failed_chunk_list": [
                {
                    "file": (r.get("chunk_meta") or {}).get("file", ""),
                    "line_start": (r.get("chunk_meta") or {}).get("line_start", 0),
                    "line_end": (r.get("chunk_meta") or {}).get("line_end", 0),
                    "error": r.get("parse_error") or "",
                }
                for r in results if not r.get("success")
            ],
        },
        "findings_by_category": dict(by_category),
        # 单独隔离，绝不混入 findings_by_category：这些 snippet 不在对应源码切片中
        "quarantined_findings": quarantined,
    }


def build_report_md(summary: dict) -> str:
    """构建 findings_report.md。"""
    lines = []
    lines.append("# AI 协查结果 · 可疑点清单")
    lines.append("")
    lines.append(f"> 生成时间：{summary['generated_at']}")
    lines.append(f"> ⚠️ **边界声明**：本报告中所有可疑点均由 AI 标记，未经验证。")
    lines.append(f"> 漏洞真伪、风险等级、PoC 编写**必须由人工完成**。")
    lines.append("")

    s = summary["stats"]
    lines.append("## 概览")
    lines.append("")
    lines.append(f"| 指标 | 数值 |")
    lines.append(f"|------|------|")
    lines.append(f"| 总切片数 | {s['total_chunks']} |")
    lines.append(f"| 成功解析 | {s['successful_chunks']} |")
    lines.append(f"| 解析失败 | {s['failed_chunks']} |")
    if s.get("salvaged_chunks"):
        lines.append(f"| 降级抢救（JSON 整体损坏但救出部分结果） | {s['salvaged_chunks']} |")
    lines.append(f"| AI 原始标记 | {s['raw_findings_count']} |")
    lines.append(f"| 去重后（通过源码校验） | **{s['unique_findings_count']}** |")
    if s.get("quarantined_findings_count"):
        lines.append(f"| 已隔离（snippet 不在源码中） | **{s['quarantined_findings_count']}** |")
    lines.append("")

    failed_list = s.get("failed_chunk_list") or []
    if failed_list:
        lines.append("## ⚠️ 解析失败的切片（这些位置的疑点未被审计）")
        lines.append("")
        lines.append("| 文件 | 切片行范围 | 失败原因 |")
        lines.append("|------|-----------|----------|")
        for fc in failed_list:
            err = (fc.get("error") or "").replace("|", "\\|")[:80]
            lines.append(f"| `{fc.get('file', '')}` | {fc.get('line_start')}-{fc.get('line_end')} | {err} |")
        lines.append("")
        lines.append("> 重跑 `run_audit.py` 同一输出路径即可自动续跑补齐这些切片（已成功的会跳过）。")
        lines.append("")

    quarantined = summary.get("quarantined_findings") or []
    if quarantined:
        lines.append("## ⛔ 未通过源码校验的标记（已隔离，不计入可疑点清单）")
        lines.append("")
        lines.append("这些 snippet 无法在对应源码切片中逐字或按空白归一化找到，")
        lines.append("高度疑似模型幻觉；保留在此仅供排查，**不得当作真实可疑点**。")
        lines.append("")
        lines.append("| 文件 | 类别 | 校验结果 | snippet（截断） |")
        lines.append("|------|------|----------|-----------------|")
        for f in quarantined:
            meta = f.get("_chunk_meta") or {}
            snippet = (f.get("snippet") or "").replace("\n", " ").replace("|", "\\|")[:80]
            status = f.get("snippet_verification") or "not_found"
            lines.append(f"| `{meta.get('file', '')}` | {f.get('category', '')} | {status} | `{snippet}` |")
        lines.append("")

    if s["categories"]:
        lines.append("## 按类别分布")
        lines.append("")
        lines.append("```")
        max_count = max(s["categories"].values())
        for cat, cnt in s["categories"].items():
            bar = "█" * int(30 * cnt / max_count) if max_count else ""
            lines.append(f"  {cat:<25} {cnt:>4}  {bar}")
        lines.append("```")
        lines.append("")

    # 详细清单
    lines.append("## 详细清单（按类别）")
    lines.append("")

    for cat, items in summary["findings_by_category"].items():
        lines.append(f"### {cat}（{len(items)}）")
        lines.append("")
        for i, f in enumerate(items, 1):
            meta = f.get("_chunk_meta", {})
            conf = f.get("confidence", "low")
            conf_icon = {"high": "🔴", "medium": "🟡", "low": "🟢"}.get(conf, "⚪")
            cwe = f.get("cwe") or ""
            cwe_part = f"  CWE={cwe}" if cwe else ""
            lines.append(f"#### #{i} {conf_icon} confidence={conf}{cwe_part}")
            lines.append("")
            abs_line = f.get("_abs_line")
            if abs_line:
                loc = (f"`{meta.get('file', 'N/A')}` 行 **{abs_line}**"
                       f"（切片 {meta.get('line_start')}-{meta.get('line_end')}）")
            else:
                loc = (f"`{meta.get('file', 'N/A')}` 切片 {meta.get('line_start')}-{meta.get('line_end')}"
                       f"（AI 未给出有效行号，需人工在切片内查找）")
            lines.append(f"- **文件**：{loc}")
            lines.append(f"- **理由**：{f.get('reason', '（未提供）')}")
            snippet = f.get("snippet", "")
            if snippet:
                lines.append(f"- **代码片段**：")
                lines.append("")
                lines.append("```")
                lines.append(snippet)
                lines.append("```")
            lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("## 人工复核记录（请在此处填写）")
    lines.append("")
    lines.append("| # | 判定 | 误报类型（如误判为漏洞 / 无安全上下文） | 验证人 | 备注 |")
    lines.append("|---|------|----------------------------------------|--------|------|")
    lines.append("| 1 |      |                                        |        |      |")
    lines.append("")

    return "\n".join(lines)


@click.command()
@click.option("--results", "-r", required=True, type=click.Path(exists=True, dir_okay=False),
              help="审计结果 JSONL（run_audit.py 的输出）")
@click.option("--output-dir", "-o", required=True, type=click.Path(),
              help="输出目录（会在里面生成 findings_summary.json 和 findings_report.md）")
def main(results: str, output_dir: str):
    """导出可疑点清单：结构化 JSON + 人工可读 Markdown。"""
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    raw = load_results(results)
    flat = flatten_findings(raw)
    # snippet_verified=False 是审计阶段已证伪的 snippet；旧结果没有该字段时保留原行为
    accepted = [f for f in flat if f.get("snippet_verified") is not False]
    rejected = [f for f in flat if f.get("snippet_verified") is False]
    unique = deduplicate(accepted)
    quarantined = deduplicate(rejected)
    summary = build_summary_json(unique, raw, quarantined)
    report = build_report_md(summary)

    json_path = Path(output_dir) / "findings_summary.json"
    md_path = Path(output_dir) / "findings_report.md"

    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(report, encoding="utf-8")

    s = summary["stats"]
    click.echo(
        f"[DONE] 导出完成：{s['successful_chunks']}/{s['total_chunks']} 切片成功解析，"
        f"{s['unique_findings_count']} 条去重可疑点"
    )
    if s["failed_chunks"]:
        click.echo(
            f"[WARN] {s['failed_chunks']} 个切片解析失败，报告中已单列；"
            f"重跑 run_audit.py 同一输出路径会自动续跑补齐",
            err=True,
        )
    if s.get("quarantined_findings_count"):
        click.echo(
            f"[WARN] {s['quarantined_findings_count']} 条标记的 snippet 未通过源码校验，已隔离且不计入清单",
            err=True,
        )
    click.echo(f"       JSON  → {json_path}")
    click.echo(f"       Markdown → {md_path}")


if __name__ == "__main__":
    main()
