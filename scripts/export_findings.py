"""
export_findings.py —— 把审计结果 JSONL 导出为人工可读的清单

输出：
- findings_summary.json：结构化汇总（去重 + 证据链字段 + 运行质量摘要 + 复核快照）
- findings_report.md：人工可读的 Markdown 报告（按风险/置信度/文件/类别/复核状态排序）
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import click

try:  # 作为包使用（pip install -e . / python -m scripts.x）
    from ._console import force_console_safe
except ImportError:  # 直接 python scripts/x.py
    from _console import force_console_safe


# ============================================================================
# 报告口径：风险分级 / 审查优先级 / 复核状态
# 风险等级只表示「潜在影响」，不代表漏洞已被确认。
# ============================================================================
RISK_LEVELS = {
    "command_injection": "高", "sql_injection": "高",
    "insecure_deserialization": "高", "path_traversal": "高",
    "ssrf": "中", "hardcoded_secret": "中", "xss": "中",
    "weak_crypto": "低", "weak_transport": "低",
    "denial_of_service": "低", "unknown": "未知",
}
RISK_RANK = {"高": 0, "中": 1, "低": 2, "未知": 3}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
STATUS_RANK = {"unreviewed": 0, "need_context": 0, "confirmed": 1,
               "duplicate": 2, "fixed": 3, "false_positive": 4}
STATUS_LABELS = {
    "unreviewed": "待复核", "need_context": "需补上下文",
    "confirmed": "已人工确认", "duplicate": "重复",
    "fixed": "已修复", "false_positive": "误报",
}
REASON_LABELS = {
    "not_a_vuln": "误判为漏洞", "no_reachable_sink": "无可达 sink",
    "sanitized": "已有过滤/转义", "test_code": "测试/示例代码",
    "third_party": "第三方/生成代码", "tool_misreport": "工具误报",
    "other": "其它",
}
ORDERING = {
    "policy": "risk>confidence>file>category>status>line>finding_id",
    "risk_levels": list(RISK_RANK),
    "note": "风险等级表示潜在影响；所有条目均为待核验可疑点，不代表已确认漏洞",
}


def risk_level(category: str) -> str:
    return RISK_LEVELS.get(category or "unknown", "未知")


def review_priority(risk: str, confidence: str) -> str:
    """审查优先级：只用于排序，不表达真伪。"""
    if risk == "高" and confidence == "high":
        return "P1"
    if risk in ("高", "中") and confidence in ("high", "medium"):
        return "P2"
    return "P3"


def _status_of(record: dict | None) -> str:
    if not record:
        return "unreviewed"
    status = record.get("status") or record.get("verdict")
    return status if status in STATUS_LABELS else "unreviewed"


def _webapp_module():
    """复用 webapp 的 fp-v1 指纹，避免两套哈希口径漂移。"""
    try:
        import export_reviews
        return export_reviews.webapp
    except Exception:  # webapp 依赖缺失时降级，不阻断基础导出
        return None


def _fallback_finding_id(finding: dict) -> str:
    meta = finding.get("_chunk_meta") or {}
    file = str(meta.get("file") or finding.get("file") or "").replace("\\", "/")
    file = re.sub(r"^\./+", "", file).strip()
    snippet = " ".join(str(finding.get("snippet") or "").split())[:160]
    if snippet:
        basis = f"{file}\x00{snippet}"
    else:
        line = finding.get("_abs_line") or finding.get("line_hint")
        basis = f"{file}\x00\x00{finding.get('category')}\x00{line}"
    return "fp-v1:" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _finding_id(finding: dict) -> str:
    webapp = _webapp_module()
    if webapp is not None:
        try:
            return webapp._finding_id(finding)
        except Exception:
            pass
    return _fallback_finding_id(finding)


def _norm_full(text: str) -> str:
    """折叠空白并还原 JSON 转义引号（不截断），用于和 Prompt 示例做整段比对。"""
    unescaped = (text or "").replace('\\"', '"').replace("\\'", "'")
    return re.sub(r"\s+", " ", unescaped.strip()).lower()


# Prompt（v5/v6/v5e）里出现过的字面示例。模型在小切片里找不到真实危险调用时，
# 会把这些示例原样抄进 snippet，形成"示例复制"型幻觉。
# [EXAMPLE ONLY] 标记是 v5e 新增的确定性信号，is_example_copy 会优先匹配它。
KNOWN_EXAMPLE_TOKENS = (
    # 10 类 category 的正例字面（v5 中文 + v5e 英文都覆盖）
    "sk_live_xxx", "db_password =", "ghp_",
    "hashlib.md5(...)", "hashlib.sha1(...)", "hashlib.sha256(...)",
    "pickle.loads(x)", "yaml.load(x)",
    'os.system("cmd " + x)', 'os.system("cmd " + x)',
    'select * from t where id=', 'cursor.execute("..." +',
    'url = "http://api.example.com"', 'http://api.example.com',
    'open("./uploads/" + user_path)', 'open("/etc/" +',
    "requests.get(user_url)", "urllib.request.urlopen(user_url)",
    "<script>alert('xss')", "<script>alert('xss')</script>",
    'api_key =', 'db_password =',
)


def is_example_copy(snippet: str) -> bool:
    """判断一条已隔离的 snippet 是否是在照抄 Prompt 示例/套模板。

    这类幻觉有明确特征，可确定性识别，与"真实代码但校验不到"区分开：
    - 命中 Prompt v5e 里加的 [EXAMPLE ONLY] 标记（最可靠）
    - 命中 Prompt 里的示例字面（KNOWN_EXAMPLE_TOKENS）
    - 带 {} / ... 的模板串
    - 极短的裸常量（如 "md5"、"password123"）
    """
    text = _norm_full(snippet)
    if not text:
        return False
    # v5e Prompt 加的 [EXAMPLE ONLY] 标记——最可靠的识别信号
    if "example only" in text or "[example_only]" in text:
        return True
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


# 相邻切片默认重叠 20 行；只有行距不超过该窗口才视为同一处重复，
# 避免把文件中不同位置出现的相同代码片段误合并成一条。
DEDUPE_LINE_WINDOW = 20


def _finding_line(f: dict) -> int:
    """取 finding 的绝对行号，缺失或非法时返回 0。"""
    for key in ("_abs_line", "snippet_line", "line_hint"):
        try:
            value = int(f.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if value > 0:
            return value
    return 0


def deduplicate(findings: list[dict]) -> list[dict]:
    """按「snippet + 位置邻近」去重，并把同一片段的多个类别收敛为一条。

    相邻切片有 20 行重叠，同一条漏洞会被报两次且行号略有差异；
    用 snippet 内容做主键、行距在 DEDUPE_LINE_WINDOW 内才合并，
    这样既能消掉切片重叠造成的重复，又不会把文件中不同位置的相同代码
    （例如两处相同的 eval 调用）错误折叠成一条、导致漏报。
    小模型还会给同一行贴多个 category（类别轮转），这里按代码特征挑最匹配的
    一个，其余记入 also_categories，避免同一处代码在报告里膨胀成 N 条。
    """
    groups: dict[tuple, list[list[dict]]] = {}
    order: list[tuple] = []
    for f in findings:
        file = f.get("_chunk_meta", {}).get("file", "")
        cat = f.get("category", "")
        snippet = _norm_snippet(f.get("snippet"))
        if not snippet:
            key = (file, cat, f"line:{_finding_line(f)}")
            groups.setdefault(key, []).append([f])
            if key not in order:
                order.append(key)
            continue

        key = (file, snippet)
        clusters = groups.setdefault(key, [])
        if key not in order:
            order.append(key)
        line = _finding_line(f)
        for cluster in clusters:
            other = _finding_line(cluster[0])
            # 任一行号缺失时保持旧行为（合并），避免丢失跨切片的同片段重复
            if not line or not other or abs(line - other) <= DEDUPE_LINE_WINDOW:
                cluster.append(f)
                break
        else:
            clusters.append([f])

    unique = []
    for key in order:
        for items in groups[key]:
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


def _attach_traceability(findings: list[dict], reviews: dict | None) -> None:
    """给每条 finding 补 finding_id 与复核快照，保证报告可追溯。"""
    reviews = reviews or {}
    for f in findings:
        fid = _finding_id(f)
        f["finding_id"] = fid
        record = reviews.get(fid) or {}
        f["review"] = {
            "status": _status_of(record),
            "reviewer": record.get("reviewer") or "",
            "reason_tag": record.get("reason_tag"),
            "note": record.get("note") or "",
            "updated_at": record.get("updated_at"),
            "history_count": len(record.get("history") or []),
        }


def _review_totals(findings: list[dict], reviews: dict | None) -> dict:
    reviews = reviews or {}
    counts = {status: 0 for status in STATUS_LABELS}
    known = set()
    for f in findings:
        fid = f.get("finding_id") or _finding_id(f)
        known.add(fid)
        counts[_status_of(reviews.get(fid))] += 1
    reviewed = len(findings) - counts["unreviewed"]
    return {
        **counts,
        "findings": len(findings),
        "reviewed": reviewed,
        "pending": counts["unreviewed"] + counts["need_context"],
        "orphaned": sum(1 for fid in reviews if fid not in known),
        "coverage": reviewed / len(findings) if findings else 0.0,
    }


def build_run_quality(manifest: dict | None, stats: dict, review_totals: dict) -> dict:
    """汇总「本次运行质量摘要」：切片/预筛/隔离/复核/模型信息。"""
    manifest = manifest or {}
    ctx = manifest.get("audit_context") or {}
    steps = manifest.get("steps") or {}
    duration = 0.0
    for step in steps.values():
        if isinstance(step, dict):
            try:
                duration += float(step.get("duration_s") or 0)
            except (TypeError, ValueError):
                continue
    total = stats.get("total_chunks") or 0
    successful = stats.get("successful_chunks") or 0
    prescreened = stats.get("prescreened_chunks") or 0
    return {
        "run_id": Path(str(manifest.get("run_dir") or "")).name
                  or manifest.get("run_tag") or "unknown",
        "status": manifest.get("status") or "unknown",
        "target": manifest.get("target") or "",
        "started_at": manifest.get("started_at"),
        "finished_at": manifest.get("finished_at"),
        "duration_s": round(duration, 2),
        "model": {
            "provider": manifest.get("provider") or ctx.get("provider") or "",
            "name": ctx.get("model") or "",
            "digest": ctx.get("model_digest") or "",
            "prompt": manifest.get("prompt") or ctx.get("prompt") or "",
            "prompt_sha256": ctx.get("prompt_sha256") or "",
            "temperature": ctx.get("temperature"),
            "num_predict": ctx.get("num_predict"),
            "num_ctx": ctx.get("num_ctx"),
        },
        "chunks": {
            "total": total,
            "successful": successful,
            "failed": stats.get("failed_chunks") or 0,
            "salvaged": stats.get("salvaged_chunks") or 0,
            "prescreened": prescreened,
            # 有效审计切片 = 成功解析 - 预筛跳过（预筛切片未送模型）
            "effective": max(0, successful - prescreened),
        },
        "findings": {
            "raw": stats.get("raw_findings_count") or 0,
            "unique": stats.get("unique_findings_count") or 0,
            "quarantined": stats.get("quarantined_findings_count") or 0,
            "example_copy": stats.get("example_copy_findings_count") or 0,
        },
        "review": review_totals,
        "evidence_version": None,
    }


def build_summary_json(findings: list[dict], results: list[dict],
                       quarantined: list[dict] | None = None,
                       example_copies: list[dict] | None = None,
                       manifest: dict | None = None,
                       reviews: dict | None = None) -> dict:
    """构建 findings_summary.json。quarantined 为未通过源码校验、已隔离的标记。"""
    quarantined = quarantined or []
    example_copies = example_copies or []
    by_category: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        by_category[f.get("category", "unknown")].append(f)

    # 按置信度排序每组
    for k in by_category:
        by_category[k].sort(key=lambda x: confidence_rank(x.get("confidence", "low")))

    # 证据链可追溯：finding_id + 复核状态；三类 finding 都要补
    _attach_traceability(list(findings) + list(quarantined) + list(example_copies), reviews)
    review_totals = _review_totals(
        list(findings) + list(quarantined) + list(example_copies), reviews)

    stats = {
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
        # 预筛跳过的切片：未送模型，属于本次覆盖盲区
        "prescreened_chunk_list": [
            {
                "file": (r.get("chunk_meta") or {}).get("file", ""),
                "line_start": (r.get("chunk_meta") or {}).get("line_start", 0),
                "line_end": (r.get("chunk_meta") or {}).get("line_end", 0),
                "reason": "预筛：切片内未发现安全 sink，未送模型",
            }
            for r in results if r.get("prescreened")
        ],
        "review_totals": review_totals,
    }

    summary = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "stats": stats,
        "ordering": ORDERING,
        "run_quality": build_run_quality(manifest, stats, review_totals),
        "findings_by_category": dict(by_category),
        # 单独隔离，绝不混入 findings_by_category：这些 snippet 不在对应源码切片中
        "quarantined_findings": quarantined,
        # 照抄 Prompt 示例的幻觉：单独归类，仅保留统计，不逐条干扰审阅
        "example_copy_findings": example_copies,
    }

    webapp = _webapp_module()
    if webapp is not None:
        try:
            summary["run_quality"]["evidence_version"] = webapp._evidence_version(summary)
        except Exception:
            pass
    return summary


def _md_cell(text) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _finding_sort_key(f: dict) -> tuple:
    meta = f.get("_chunk_meta") or {}
    return (
        RISK_RANK.get(risk_level(f.get("category")), 3),
        confidence_rank(f.get("confidence", "low")),
        meta.get("file", ""),
        f.get("category", ""),
        STATUS_RANK.get(_status_of(f.get("review")), 0),
        f.get("_abs_line") or 0,
        f.get("finding_id") or "",
    )


def _sorted_findings(summary: dict) -> list[dict]:
    items: list[dict] = []
    for cat_items in summary["findings_by_category"].values():
        items.extend(cat_items)
    return sorted(items, key=_finding_sort_key)


def _provenance(rq: dict) -> str:
    model = rq.get("model") or {}
    prompt = model.get("prompt") or "-"
    phash = str(model.get("prompt_sha256") or "")[:8]
    name = model.get("name") or "-"
    digest = str(model.get("digest") or "")[:8]
    prompt_part = f"`{prompt}@{phash}`" if phash else f"`{prompt}`"
    model_part = f"`{name}@{digest}`" if digest else f"`{name}`"
    return f"prompt {prompt_part} / model {model_part}"


def _review_text(f: dict) -> str:
    rev = f.get("review") or {}
    status = _status_of(rev)
    text = STATUS_LABELS.get(status, status)
    if rev.get("updated_at"):
        text += f"（{rev['updated_at']}）"
    if rev.get("reviewer"):
        text += f" · 复核人 {rev['reviewer']}"
    if status in ("false_positive", "need_context") and rev.get("reason_tag"):
        text += f" · {REASON_LABELS.get(rev['reason_tag'], rev['reason_tag'])}"
    if rev.get("note"):
        text += f" · {_md_cell(rev['note'])[:120]}"
    return text


def build_report_md(summary: dict) -> str:
    """构建 findings_report.md：质量摘要 → 覆盖盲区 → 隔离清单 → 证据链 → 复核进度。"""
    s = summary["stats"]
    rq = summary.get("run_quality") or {}
    model = rq.get("model") or {}
    review = rq.get("review") or s.get("review_totals") or {}
    ev = rq.get("evidence_version") or "-"
    run_id = rq.get("run_id") or "-"

    def _val(value):
        return "-" if value in (None, "") else value

    lines: list[str] = []
    lines.append("# AI 协查结果 · 可疑点清单")
    lines.append("")
    lines.append(f"> 生成时间：{summary['generated_at']}")
    lines.append(f"> 运行：`{run_id}`　证据版本：`{ev}`")
    lines.append("> ⚠️ **边界声明**：本报告所有条目均为 AI 标记的**待核验可疑点**，不代表已确认漏洞。")
    lines.append("> 漏洞真伪、风险等级、PoC 编写**必须由人工复核完成**。")
    lines.append("")

    # ---------- 1. 运行质量摘要 ----------
    lines.append("## 1. 本次运行质量摘要")
    lines.append("")
    chunks = rq.get("chunks") or {}
    findings_stats = rq.get("findings") or {}
    lines.append("| 指标 | 数值 |")
    lines.append("|------|------|")
    lines.append(f"| 运行状态 | {rq.get('status') or '-'} |")
    lines.append(f"| 目标 | `{_md_cell(rq.get('target') or '-')}` |")
    lines.append(f"| 时间 | {rq.get('started_at') or '-'} → {rq.get('finished_at') or '-'}"
                 f"（步骤累计 {rq.get('duration_s') if rq.get('duration_s') is not None else '-'}s） |")
    lines.append(f"| 切片 | 总数 {chunks.get('total', s['total_chunks'])}"
                 f" / 成功 {chunks.get('successful', s['successful_chunks'])}"
                 f" / 失败 {chunks.get('failed', s['failed_chunks'])}"
                 f" / 降级抢救 {chunks.get('salvaged', s.get('salvaged_chunks', 0))} |")
    lines.append(f"| 预筛跳过（未送模型） | {chunks.get('prescreened', s.get('prescreened_chunks', 0))} |")
    lines.append(f"| 有效审计切片 | {chunks.get('effective', '-')}（成功解析 − 预筛跳过） |")
    lines.append(f"| AI 原始标记 | {findings_stats.get('raw', s['raw_findings_count'])} |")
    lines.append(f"| 去重后可核验可疑点 | **{findings_stats.get('unique', s['unique_findings_count'])}** |")
    lines.append(f"| 已隔离（未通过源码校验） | {findings_stats.get('quarantined', s.get('quarantined_findings_count', 0))} |")
    lines.append(f"| 已忽略（照抄 Prompt 示例） | {findings_stats.get('example_copy', s.get('example_copy_findings_count', 0))} |")
    lines.append(f"| 待复核 | **{review.get('pending', '-')}** |")
    lines.append(f"| 已人工确认 / 误报 | {review.get('confirmed', 0)} / {review.get('false_positive', 0)} |")
    coverage = review.get("coverage")
    lines.append(f"| 复核覆盖率 | {f'{coverage * 100:.1f}%' if isinstance(coverage, (int, float)) else '-'} |")
    lines.append("")
    lines.append("| 模型 / Prompt | 值 |")
    lines.append("|------|------|")
    lines.append(f"| Provider | {model.get('provider') or '-'} |")
    lines.append(f"| 模型 | `{model.get('name') or '-'}`（digest `{str(model.get('digest') or '')[:12] or '-'}`） |")
    lines.append(f"| Prompt | `{model.get('prompt') or '-'}`（sha256 `{str(model.get('prompt_sha256') or '')[:12] or '-'}`） |")
    lines.append(f"| 生成参数 | temperature={_val(model.get('temperature'))}"
                 f" · num_predict={_val(model.get('num_predict'))}"
                 f" · num_ctx={_val(model.get('num_ctx'))} |")
    lines.append("")
    lines.append(
        f"> 覆盖：{chunks.get('successful', s['successful_chunks'])}/{chunks.get('total', s['total_chunks'])} 切片成功解析，"
        f"其中 {chunks.get('prescreened', s.get('prescreened_chunks', 0))} 个切片因预筛跳过而未送模型；"
        f"本次共 {review.get('findings', s['unique_findings_count'])} 条待核验可疑点，"
        f"待复核 {review.get('pending', 0)} 条、人工确认 {review.get('confirmed', 0)} 条。")
    lines.append("")

    if s["categories"]:
        lines.append("### 类别分布")
        lines.append("")
        lines.append("```")
        max_count = max(s["categories"].values())
        for cat, cnt in s["categories"].items():
            bar = "█" * int(30 * cnt / max_count) if max_count else ""
            lines.append(f"  {cat:<25} {cnt:>4}  {bar}")
        lines.append("```")
        lines.append("")

    # ---------- 2. 覆盖盲区 ----------
    failed_list = s.get("failed_chunk_list") or []
    skipped_list = s.get("prescreened_chunk_list") or []
    if failed_list or skipped_list:
        lines.append("## 2. ⚠️ 覆盖盲区（以下内容未被模型审计）")
        lines.append("")
        if failed_list:
            lines.append("### 2.1 解析失败的切片")
            lines.append("")
            lines.append("| 文件 | 切片行范围 | 失败原因 |")
            lines.append("|------|-----------|----------|")
            for fc in failed_list:
                err = (fc.get("error") or "").replace("|", "\\|")[:80]
                lines.append(f"| `{fc.get('file', '')}` | {fc.get('line_start')}-{fc.get('line_end')} | {err} |")
            lines.append("")
            lines.append("> 重跑 `run_audit.py` 同一输出路径即可自动续跑补齐这些切片（已成功的会跳过）。")
            lines.append("")
        if skipped_list:
            lines.append("### 2.2 预筛跳过的切片（未送模型）")
            lines.append("")
            lines.append("| 文件 | 切片行范围 | 跳过原因 |")
            lines.append("|------|-----------|----------|")
            for sc in skipped_list:
                reason = (sc.get("reason") or "预筛：无安全 sink").replace("|", "\\|")
                lines.append(f"| `{sc.get('file', '')}` | {sc.get('line_start')}-{sc.get('line_end')} | {reason} |")
            lines.append("")
        lines.append("> 以上切片未经过模型审计，属于本次**覆盖盲区**，不能据此判断该范围安全。")
        lines.append("")

    # ---------- 3. 隔离清单 ----------
    quarantined = summary.get("quarantined_findings") or []
    example_copies = summary.get("example_copy_findings") or []
    if quarantined or example_copies:
        lines.append("## 3. ⛔ 隔离清单（以下内容不是可疑点，不得计入审计结论）")
        lines.append("")
        if quarantined:
            lines.append("### 3.1 未通过源码校验的标记（已隔离）")
            lines.append("")
            lines.append("这些 snippet 无法在对应源码切片中逐字或按空白归一化找到，")
            lines.append("高度疑似模型幻觉；保留在此仅供排查，**不得当作真实可疑点**。")
            lines.append("")
            lines.append("| ID | 文件 | 推断行 | 类别 | 校验结果 | snippet（截断） | 隔离原因 |")
            lines.append("|----|------|--------|------|----------|-----------------|----------|")
            for f in quarantined:
                meta = f.get("_chunk_meta") or {}
                snippet = (f.get("snippet") or "").replace("\n", " ").replace("|", "\\|")[:80]
                status = f.get("snippet_verification") or "not_found"
                reason = "snippet 不在源码中" if status == "not_found" else f"校验未通过（{status}）"
                lines.append(
                    f"| `{f.get('finding_id') or '-'}` | `{meta.get('file', '')}` "
                    f"| {f.get('_abs_line') or f.get('line_hint') or '-'} | {f.get('category', '')} "
                    f"| {status} | `{snippet}` | {reason} |")
            lines.append("")
        if example_copies:
            by_cat: dict[str, int] = defaultdict(int)
            for f in example_copies:
                by_cat[f.get("category", "unknown")] += 1
            cat_text = "、".join(f"{k} {v}" for k, v in sorted(by_cat.items(), key=lambda x: -x[1]))
            lines.append("### 3.2 🧹 已忽略：照抄 Prompt 示例的幻觉")
            lines.append("")
            lines.append(
                f"共 **{len(example_copies)}** 条，疑似模型把 Prompt 里的示例/模板原样抄进 snippet"
                f"（{cat_text}）。已全部丢弃，不参与可疑点与评分；详细内容见 `findings_summary.json`。")
            lines.append("")

    # ---------- 4. 待核验可疑点（证据链） ----------
    items = _sorted_findings(summary)
    lines.append("## 4. 待核验可疑点（按风险 → 置信度 → 文件 → 类别 → 复核状态排序）")
    lines.append("")
    if not items:
        lines.append("（无）")
        lines.append("")
    prov = _provenance(rq)
    for i, f in enumerate(items, 1):
        meta = f.get("_chunk_meta") or {}
        conf = f.get("confidence", "low")
        risk = risk_level(f.get("category"))
        prio = review_priority(risk, conf)
        abs_line = f.get("_abs_line")
        cwe = f.get("cwe") or "未标注"
        verification = f.get("snippet_verification") or (
            "exact" if f.get("snippet_verified") else "未记录")
        lines.append(f"### {i}. {prio} · {risk} · 潜在 {f.get('category', 'unknown')}（待核验）")
        lines.append("")
        lines.append(f"- **ID**：`{f.get('finding_id') or '-'}`　**证据版本**：`{ev}`　**运行**：`{run_id}`")
        if abs_line:
            loc = f"`{meta.get('file', 'N/A')}:{abs_line}`（切片 {meta.get('line_start')}-{meta.get('line_end')}）"
        else:
            loc = f"`{meta.get('file', 'N/A')}`（AI 未给出有效行号，需人工在切片内查找）"
        lines.append(f"- **位置**：{loc}")
        lines.append(f"- **类别**：{f.get('category', '')}　**CWE**：{cwe}　"
                     f"**置信度**：{conf}　**复核**：{_review_text(f)}")
        also = f.get("also_categories") or []
        if also:
            lines.append(f"- **同一位置被模型同时标为**：{', '.join(also)}（已按代码特征优选类别，其余收敛）")
        snippet = f.get("snippet", "")
        lines.append(f"- **代码证据**（校验：{verification}）：")
        lines.append("")
        if snippet:
            lines.append("```")
            lines.append(snippet)
            lines.append("```")
        else:
            lines.append("```")
            lines.append("（无代码片段）")
            lines.append("```")
        lines.append("")
        lines.append(f"- **模型理由**：{f.get('reason') or '（未提供）'}")
        lines.append(f"- **溯源**：{prov} / 生成于 {summary['generated_at']}")
        status = _status_of(f.get("review"))
        if status == "unreviewed":
            lines.append("- **人工处置**：待复核（本报告不预判真伪）")
        else:
            lines.append(f"- **人工处置**：{_review_text(f)}")
        lines.append("")

    # ---------- 5. 复核进度 ----------
    lines.append("## 5. 复核进度与统计")
    lines.append("")
    lines.append("| 状态 | 条数 |")
    lines.append("|------|------|")
    for status, label in STATUS_LABELS.items():
        lines.append(f"| {label} | {review.get(status, 0)} |")
    lines.append(f"| 待复核（未复核 + 需补上下文） | {review.get('pending', 0)} |")
    lines.append(f"| 复核覆盖率 | {f'{coverage * 100:.1f}%' if isinstance(coverage, (int, float)) else '-'} |")
    if review.get("orphaned"):
        lines.append(f"| 失联复核记录（当前证据中不存在） | {review['orphaned']} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("## 附：人工复核记录（可离线填写）")
    lines.append("")
    lines.append("| # | Finding ID | 判定 | 误报类型 | 验证人 | 备注 |")
    lines.append("|---|------------|------|----------|--------|------|")
    lines.append("| 1 |            |      |          |        |      |")
    lines.append("")

    # ---------- 6. 复核结论摘要 ----------
    review = rq.get("review") or {}
    lines.append("## 6. 复核结论摘要")
    lines.append("")
    lines.append(
        f"- 待核验：{review.get('unique_pending', review.get('pending', 0))}；"
        f"已确认：{review.get('confirmed', 0)}；误报：{review.get('false_positive', 0)}；"
        f"重复：{review.get('duplicate', 0)}；需补充：{review.get('need_context', 0)}")
    coverage = review.get("coverage")
    lines.append(f"- 复核覆盖率：{coverage:.1%}" if isinstance(coverage, (int, float)) else "- 复核覆盖率：—")
    lines.append("")

    # ---------- 7. 证据引用 ----------
    lines.append("## 7. 证据引用")
    lines.append("")
    items = []
    for arr in (summary.get("findings_by_category") or {}).values():
        items.extend(arr or [])
    items.extend(summary.get("quarantined_findings") or [])
    items.extend(summary.get("example_copy_findings") or [])
    for item in items[:200]:
        meta = item.get("_chunk_meta") or {}
        file = item.get("file") or meta.get("file") or ""
        line_no = item.get("snippet_line") or item.get("line_hint") or ""
        lines.append(
            f"- `{item.get('id', '?')}` `{file}:{line_no}` · {item.get('category', '?')}"
            f"（{_status_of(item.get('review'))}）")
    lines.append("")

    # ---------- 8. 局限声明 ----------
    lines.append("## 8. 局限声明")
    lines.append("")
    lines.append(f"- 预筛跳过 {s.get('prescreened_chunks', 0)} 个切片，未送模型；这些位置不等于安全。")
    if s.get("successful_chunks") == 0:
        lines.append("- ⚠ 本次没有任何切片成功送审，本报告不构成任何安全结论。")
    lines.append("- AI 输出仅为待核验线索，不具备漏洞确认权；确认结论以人工复核为准。")
    lines.append(f"- 证据版本：`{ev}`")
    return "\n".join(lines)


def _atomic_write(path: Path, text: str) -> None:
    """先写临时文件再替换，避免 Webapp 并发读取到半截 JSON/Markdown。"""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def export_run(results_path: str, output_dir: str,
               reviews_path: str | None = None) -> dict:
    """核心导出逻辑：CLI 与 Webapp 共用（生成 summary + Markdown 并返回 summary）。

    reviews_path 为空时自动读取 output_dir/reviews.json。
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    raw = load_results(results_path)
    flat = flatten_findings(raw)
    # snippet_verified=False 是审计阶段已证伪的 snippet；旧结果没有该字段时保留原行为
    accepted = [f for f in flat if f.get("snippet_verified") is not False]
    rejected = [f for f in flat if f.get("snippet_verified") is False]
    unique = deduplicate(accepted)
    example_copies, other_rejected = partition_rejected(deduplicate(rejected))
    quarantined = other_rejected

    # 运行质量摘要来自 run_manifest.json；复核状态来自 reviews.json（默认同目录）
    manifest: dict = {}
    manifest_path = out / "run_manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            manifest = {}
    # 旧 run 没有 manifest 时，至少用结果目录名作为 run_id
    manifest.setdefault("run_dir", str(Path(results_path).resolve().parent))

    review_records = None
    review_path = Path(reviews_path) if reviews_path else out / "reviews.json"
    if review_path.exists():
        try:
            review_doc = json.loads(review_path.read_text(encoding="utf-8"))
            review_records = review_doc.get("reviews") or {}
        except json.JSONDecodeError:
            review_records = None

    summary = build_summary_json(unique, raw, quarantined, example_copies,
                                 manifest=manifest, reviews=review_records)
    _atomic_write(out / "findings_summary.json",
                  json.dumps(summary, ensure_ascii=False, indent=2))
    _atomic_write(out / "findings_report.md", build_report_md(summary))
    return summary


@click.command()
@click.option("--results", "-r", required=True, type=click.Path(exists=True, dir_okay=False),
              help="审计结果 JSONL（run_audit.py 的输出）")
@click.option("--output-dir", "-o", required=True, type=click.Path(),
              help="输出目录（会在里面生成 findings_summary.json 和 findings_report.md）")
@click.option("--reviews", default=None, type=click.Path(exists=True, dir_okay=False),
              help="复核记录 reviews.json；提供时额外生成按复核状态分区的 findings_by_status.{md,json}")
@click.option("--status", "status_filter", default=None,
              help="与 --reviews 搭配，只导出指定分区（逗号分隔："
                   "pending,confirmed,false_positive,duplicate,fixed,orphaned）")
def main(results: str, output_dir: str, reviews: str | None,
         status_filter: str | None):
    """导出可疑点清单：结构化 JSON + 人工可读 Markdown。"""
    force_console_safe()
    summary = export_run(results, output_dir, reviews)
    json_path = Path(output_dir) / "findings_summary.json"
    md_path = Path(output_dir) / "findings_report.md"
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

    if reviews:
        # 复核分区是派生视图：只写 findings_by_status.*，不动上面两个证据文件
        try:
            import export_reviews
            reviews_doc = json.loads(Path(reviews).read_text(encoding="utf-8"))
            partition = export_reviews.write_reports(
                summary, reviews_doc.get("reviews") or {}, Path(output_dir),
                run_name=Path(output_dir).name,
                statuses=[status_filter] if status_filter else None)
        except (ValueError, json.JSONDecodeError) as exc:
            raise click.ClickException(f"复核分区导出失败：{exc}") from exc
        totals = partition["totals"]
        click.echo(
            f"[DONE] 复核分区：待复核 {totals['pending']} / 已确认 {totals['confirmed']} / "
            f"误报 {totals['false_positive']} / 失联 {totals['orphaned']}"
        )
        for name in partition["files"]:
            click.echo(f"       → {Path(output_dir) / name}")


if __name__ == "__main__":
    main()
