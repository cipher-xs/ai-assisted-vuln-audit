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


def _norm_full(text: str) -> str:
    """折叠空白并还原 JSON 转义引号（不截断），用于和 Prompt 示例做整段比对。"""
    unescaped = (text or "").replace('\\"', '"').replace("\\'", "'")
    return re.sub(r"\s+", " ", unescaped.strip()).lower()


# Prompt（v5/v6）里出现过的字面示例。模型在小切片里找不到真实危险调用时，
# 会把这些示例原样抄进 snippet，形成"示例复制"型幻觉。
KNOWN_EXAMPLE_TOKENS = (
    "sk_live_xxx",
    "hashlib.md5(...)",
    "hashlib.sha256(...)",
    "pickle.loads(x)",
    'os.system("cmd " + x)',
    'os.system("cmd " + x)',
    "select * from t where id=",
    "api_key =",
    "db_password =",
)


def is_example_copy(snippet: str) -> bool:
    """判断一条已隔离的 snippet 是否是在照抄 Prompt 示例/套模板。

    这类幻觉有明确特征，可确定性识别，与"真实代码但校验不到"区分开：
    - 命中 Prompt 里的示例字面
    - 带 {} / ... 的模板串
    - 极短的裸常量（如 "md5"、"password123"）
    """
    text = _norm_full(snippet)
    if not text:
        return False
    if any(token in text for token in KNOWN_EXAMPLE_TOKENS):
        return True
    if "{}" in text or "..." in text:
        return True
    if len(text) <= 14:
        return True
    return False


def partition_rejected(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """把未通过源码校验的标记拆成：示例复制（可确定性识别）与其它未定位。"""
    example_copies = [f for f in findings if is_example_copy(f.get("snippet"))]
    others = [f for f in findings if not is_example_copy(f.get("snippet"))]
    return example_copies, others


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
            # snippet 校验通过时，用它在源码里的真实位置作为绝对行号：
            # 模型给的 line_hint 经常是错的，不能盲信。
            snippet_line = f.get("snippet_line")
            if f.get("snippet_verified") is not False and isinstance(snippet_line, int) and snippet_line > 0:
                f["_abs_line"] = snippet_line
            else:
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


# 收敛时的类别兜底优先级（越靠前越可信）
CATEGORY_PRIORITY = [
    "command_injection", "insecure_deserialization", "sql_injection",
    "path_traversal", "ssrf", "hardcoded_secret", "weak_crypto",
    "xss", "weak_transport", "denial_of_service",
]


def snippet_category_hints(snippet: str) -> list[str]:
    """按 snippet 的代码特征给出应优先采用的类别（顺序即优先级）。

    小模型会把同一行代码贴上多个类别且首条随机，这里用确定性特征纠偏：
    例如 eval()/exec() 属于命令/代码注入，而不是 SQL 注入。
    """
    text = (snippet or "").lower()
    hints: list[str] = []
    if re.search(r"\b(eval|exec)\s*\(", text):
        hints.append("command_injection")
    if re.search(r"os\.system|subprocess\.(call|popen|run)", text):
        hints.append("command_injection")
    if re.search(r"\b(?:pickle|marshal)\.loads?\s*\(|yaml\.load\s*\(", text):
        hints.append("insecure_deserialization")
    if re.search(r"select\s+.+?\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from", text) \
            or "cursor.execute" in text:
        hints.append("sql_injection")
    if re.search(r"hashlib\.(md5|sha1)\s*\(", text):
        hints.append("weak_crypto")
    if re.search(r"open\s*\(.*\+", text):
        hints.append("path_traversal")
    if re.search(r"requests\.(get|post)|urlopen\s*\(", text):
        hints.append("ssrf")
    return hints


def choose_category(findings: list[dict]) -> str:
    """从同一 snippet 的多个候选类别中选出最匹配的一个。"""
    candidates = [f.get("category") for f in findings if f.get("category")]
    if not candidates:
        return ""
    for f in findings:
        for hint in snippet_category_hints(f.get("snippet")):
            if hint in candidates:
                return hint
    for cat in CATEGORY_PRIORITY:
        if cat in candidates:
            return cat
    return candidates[0]


def deduplicate(findings: list[dict]) -> list[dict]:
    """按 snippet 去重，并把同一片段的多个类别收敛为一条。

    相邻切片有 20 行重叠，同一条漏洞会被报两次且 line_hint 不同；
    用 snippet 内容做主键、行号只作兜底，才能合并这种重复。
    小模型还会给同一行贴多个 category（类别轮转），这里按代码特征挑最匹配的
    一个，其余记入 also_categories，避免同一处代码在报告里膨胀成 N 条。
    """
    groups: dict[tuple, list[dict]] = {}
    order: list[tuple] = []
    for f in findings:
        file = f.get("_chunk_meta", {}).get("file", "")
        cat = f.get("category", "")
        snippet = _norm_snippet(f.get("snippet"))
        if snippet:
            key = (file, snippet)
        else:
            key = (file, cat, f"line:{f.get('_abs_line') or f.get('line_hint', 0)}")
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    unique = []
    for key in order:
        items = groups[key]
        chosen = choose_category(items)
        kept = items[0]
        for item in items:
            if item.get("category") == chosen:
                kept = item
                break
        alternatives = []
        for item in items:
            cat = item.get("category")
            if cat and cat != kept.get("category") and cat not in alternatives:
                alternatives.append(cat)
        if alternatives:
            kept["also_categories"] = alternatives
        unique.append(kept)
    return unique


def confidence_rank(conf: str) -> int:
    return {"high": 0, "medium": 1, "low": 2}.get(conf, 3)


def build_summary_json(findings: list[dict], results: list[dict],
                       quarantined: list[dict] | None = None,
                       example_copies: list[dict] | None = None) -> dict:
    """构建 findings_summary.json。quarantined 为未通过源码校验、已隔离的标记。"""
    quarantined = quarantined or []
    example_copies = example_copies or []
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
            "prescreened_chunks": sum(1 for r in results if r.get("prescreened")),
            "raw_findings_count": sum(
                len((r.get("parsed") or {}).get("findings", []))
                + len((r.get("parsed") or {}).get("conjectures", []))
                for r in results if r.get("success")
            ),
            "unique_findings_count": len(findings),
            "quarantined_findings_count": len(quarantined),
            "example_copy_findings_count": len(example_copies),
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
        # 照抄 Prompt 示例的幻觉：单独归类，仅保留统计，不逐条干扰审阅
        "example_copy_findings": example_copies,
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
    if s.get("prescreened_chunks"):
        lines.append(f"| 预筛跳过（无安全 sink，未送模型） | {s['prescreened_chunks']} |")
    lines.append(f"| AI 原始标记 | {s['raw_findings_count']} |")
    lines.append(f"| 去重后（通过源码校验） | **{s['unique_findings_count']}** |")
    if s.get("quarantined_findings_count"):
        lines.append(f"| 已隔离（snippet 不在源码中） | **{s['quarantined_findings_count']}** |")
    if s.get("example_copy_findings_count"):
        lines.append(f"| 已忽略（照抄 Prompt 示例） | {s['example_copy_findings_count']} |")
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

    example_copies = summary.get("example_copy_findings") or []
    if example_copies:
        by_cat: dict[str, int] = defaultdict(int)
        for f in example_copies:
            by_cat[f.get("category", "unknown")] += 1
        cat_text = "、".join(f"{k} {v}" for k, v in sorted(by_cat.items(), key=lambda x: -x[1]))
        lines.append("## 🧹 已忽略：照抄 Prompt 示例的幻觉")
        lines.append("")
        lines.append(
            f"共 **{len(example_copies)}** 条，疑似模型把 Prompt 里的示例/模板原样抄进 snippet"
            f"（{cat_text}）。已全部丢弃，不参与可疑点与评分；详细内容见 `findings_summary.json`。"
        )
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
            also = f.get("also_categories") or []
            if also:
                lines.append(f"- **同一行被模型同时标为**：{', '.join(also)}（已按代码特征优选类别，其余收敛）")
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
    example_copies, other_rejected = partition_rejected(deduplicate(rejected))
    quarantined = other_rejected
    summary = build_summary_json(unique, raw, quarantined, example_copies)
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
