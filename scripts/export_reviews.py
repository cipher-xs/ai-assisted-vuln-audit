"""按复核状态分区导出（派生视图，可随时重算）。

只写 findings_by_status.md / findings_by_status.json，绝不改写
findings_summary.json、findings_report.md 或 reviews.json。

指纹与状态机复用 webapp/app.py，避免两套哈希口径漂移。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "webapp"))
import app as webapp  # noqa: E402

STATUS_LABELS = {
    "unreviewed": "未复核", "confirmed": "确认漏洞", "false_positive": "误报",
    "need_context": "需补上下文", "duplicate": "重复", "fixed": "已修复",
}
REASON_LABELS = {
    "not_a_vuln": "误判为漏洞", "no_reachable_sink": "无可达 sink",
    "sanitized": "已有过滤/转义", "test_code": "测试/示例代码",
    "third_party": "第三方/生成代码", "tool_misreport": "工具误报", "other": "其它",
}
# 报告分区顺序：待复核包含 unreviewed + need_context
PARTITIONS = [
    ("pending", "待复核"),
    ("confirmed", "已确认"),
    ("false_positive", "误报"),
    ("duplicate", "重复"),
    ("fixed", "已修复"),
    ("orphaned", "失联（当前证据中不存在）"),
]
_PENDING = ("unreviewed", "need_context")
PARTITION_KEYS = [key for key, _ in PARTITIONS]


def _normalize_statuses(statuses: list[str] | None) -> list[str]:
    """把 --status（可重复/逗号分隔）解析成分区 key 列表。"""
    if not statuses:
        return list(PARTITION_KEYS)
    selected: list[str] = []
    for raw in statuses:
        for part in str(raw).split(","):
            part = part.strip()
            if not part:
                continue
            if part not in PARTITION_KEYS:
                raise ValueError(
                    f"未知分区 {part!r}，可选：{', '.join(PARTITION_KEYS)}")
            if part not in selected:
                selected.append(part)
    return selected or list(PARTITION_KEYS)


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _base_row(finding: dict, review: dict | None) -> dict:
    meta = finding.get("_chunk_meta") or {}
    review = review or {}
    return {
        "id": webapp._finding_id(finding),
        "file": webapp._canonical_file(meta.get("file") or finding.get("file")),
        "line": finding.get("_abs_line") or finding.get("line_hint"),
        "category": finding.get("category") or "unknown",
        "cwe": finding.get("cwe") or "",
        "status": webapp._status_of(review),
        "reason_tag": review.get("reason_tag"),
        "reviewer": review.get("reviewer") or "",
        "updated_at": review.get("updated_at"),
        "note": review.get("note") or "",
        "snippet": finding.get("snippet") or "",
    }


def build_partitions(summary: dict, reviews: dict) -> tuple[dict, dict]:
    """返回 (partitions, totals)。"""
    groups: dict[str, list[dict]] = {key: [] for key, _ in PARTITIONS}
    known: set[str] = set()
    for finding in webapp._iter_findings(summary):
        row = _base_row(finding, reviews.get(row_id := webapp._finding_id(finding)))
        known.add(row_id)
        bucket = "pending" if row["status"] in _PENDING else row["status"]
        groups[bucket].append(row)

    # 复核过但新证据里已不存在的条目：显式单列，不能静默丢弃
    for fid, record in reviews.items():
        if fid in known:
            continue
        record = record or {}
        snapshot = record.get("finding_snapshot") or {}
        groups["orphaned"].append({
            "id": fid,
            "file": webapp._canonical_file(snapshot.get("file")),
            "line": snapshot.get("line"),
            "category": snapshot.get("category") or "unknown",
            "cwe": snapshot.get("cwe") or "",
            "status": webapp._status_of(record),
            "reason_tag": record.get("reason_tag"),
            "reviewer": record.get("reviewer") or "",
            "updated_at": record.get("updated_at"),
            "note": record.get("note") or "",
            "snippet": "",
        })

    for rows in groups.values():
        rows.sort(key=lambda r: (r["category"] or "", r["file"] or "", r["line"] or 0))
    totals = {key: len(rows) for key, rows in groups.items()}
    totals["findings"] = len(known)
    return groups, totals


def _md_cell(text: object) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def to_markdown(run_name: str, partitions: dict, totals: dict,
                evidence_version: str | None,
                statuses: list[str] | None = None) -> str:
    selected = statuses or PARTITION_KEYS
    now = datetime.now().isoformat(timespec="seconds")
    lines = [
        f"# 复核状态分区 · {run_name}",
        "",
        f"> 生成时间：{now}",
        f"> 证据版本：{evidence_version or '-'}",
        f"> 可疑点总数：**{totals['findings']}** 条",
        "",
        "> 本文件是派生视图，由 findings_summary.json + reviews.json 重新生成；",
        "> 证据报告 findings_report.md 与复核记录 reviews.json 均未被修改。",
        "",
        "| 分区 | 条数 |",
        "|------|------|",
    ]
    for key, title in PARTITIONS:
        if key in selected:
            lines.append(f"| {title} | {totals.get(key, 0)} |")
    lines.append("")

    for key, title in PARTITIONS:
        if key not in selected:
            continue
        rows = partitions.get(key) or []
        lines.append(f"## {title}（{len(rows)}）")
        lines.append("")
        if not rows:
            lines.append("（无）")
            lines.append("")
            continue
        lines.append("| # | 文件:行 | 类别 | 状态 | 误报标签 | 复核人 | 时间 | 备注 |")
        lines.append("|---|---------|------|------|----------|--------|------|------|")
        for i, row in enumerate(rows, 1):
            loc = f"{row['file'] or '(未知文件)'}:{row['line'] if row['line'] else '-'}"
            reason = REASON_LABELS.get(row.get("reason_tag"), row.get("reason_tag") or "")
            lines.append(
                f"| {i} | `{_md_cell(loc)}` | {_md_cell(row['category'])} "
                f"| {STATUS_LABELS.get(row['status'], row['status'])} | {_md_cell(reason)} "
                f"| {_md_cell(row['reviewer'])} | {_md_cell(row['updated_at'] or '')} "
                f"| {_md_cell(row['note'])[:120]} |")
        lines.append("")
    return "\n".join(lines)


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".export.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_reports(summary: dict, reviews: dict, output_dir: Path,
                  run_name: str | None = None,
                  statuses: list[str] | None = None) -> dict:
    """写分区报告；statuses 为空表示全部分区，否则只输出指定分区。"""
    selected = _normalize_statuses(statuses)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    all_partitions, totals = build_partitions(summary, reviews)
    partitions = {key: all_partitions[key] for key in selected}
    evidence_version = webapp._evidence_version(summary)
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "run": run_name or output_dir.name,
        "evidence_version": evidence_version,
        "selected_partitions": selected,
        "totals": totals,
        "partitions": partitions,
    }
    _atomic_write(output_dir / "findings_by_status.json",
                  json.dumps(payload, ensure_ascii=False, indent=2))
    _atomic_write(output_dir / "findings_by_status.md",
                  to_markdown(run_name or output_dir.name, partitions,
                              totals, evidence_version, statuses=selected))
    return {
        "totals": totals,
        "evidence_version": evidence_version,
        "files": ["findings_by_status.md", "findings_by_status.json"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="按复核状态分区导出可疑点")
    parser.add_argument("--summary", "-s", required=True,
                        help="findings_summary.json 路径")
    parser.add_argument("--reviews", "-r", default=None,
                        help="reviews.json 路径（缺省视为全部未复核）")
    parser.add_argument("--output-dir", "-o", default=None,
                        help="输出目录（默认与 summary 同目录）")
    parser.add_argument("--run-name", default=None, help="报告标题里的 run 名称")
    parser.add_argument("--status", action="append", default=None,
                        help="只导出指定分区，可重复或用逗号分隔："
                             "pending,confirmed,false_positive,duplicate,fixed,orphaned")
    args = parser.parse_args()

    summary_path = Path(args.summary)
    summary = _load_json(summary_path)
    reviews_path = Path(args.reviews) if args.reviews else summary_path.parent / "reviews.json"
    reviews_doc = _load_json(reviews_path)
    reviews = reviews_doc.get("reviews") if reviews_doc else {}
    output_dir = Path(args.output_dir) if args.output_dir else summary_path.parent
    try:
        result = write_reports(summary, reviews or {}, output_dir,
                               run_name=args.run_name or output_dir.name,
                               statuses=args.status)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"[DONE] 分区导出完成：待复核 {result['totals']['pending']} / "
          f"已确认 {result['totals']['confirmed']} / 误报 {result['totals']['false_positive']} / "
          f"失联 {result['totals']['orphaned']}")
    for name in result["files"]:
        print(f"       → {output_dir / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())