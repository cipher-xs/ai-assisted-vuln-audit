"""把可疑点清单导出成 SARIF 2.1.0，供 GitHub Code Scanning / DefectDojo 消费。

没有这一层，工具就永远停在"本地 HTML 报告"：结果进不了别人的 CI、进不了代码扫描
告警、也没法跟历史基线 diff。SARIF 是这类工具的最小互操作契约。

用法：

    python scripts/export_sarif.py --summary experiments/runs/<ts>/findings_summary.json \
        --output experiments/runs/<ts>/findings.sarif

结果里带 `partialFingerprints`，这样同一处问题在不同 run 之间能被平台识别为"同一个"，
而不是每次重扫都新增一条告警。
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import click

try:  # 包模式
    from ._console import force_console_safe
    from . import __version__ as TOOL_VERSION
    from .safe_paths import source_uri
except ImportError:  # 脚本模式
    from _console import force_console_safe  # type: ignore
    from safe_paths import source_uri  # type: ignore
    TOOL_VERSION = "0.0.0"

ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# category → (rule 名, 简短描述, 默认 CWE)
_RULES: dict[str, tuple[str, str, str]] = {
    "sql_injection": ("sql-injection", "SQL 语句由字符串拼接构造", "CWE-89"),
    "command_injection": ("command-injection", "外部输入进入命令执行", "CWE-78"),
    "path_traversal": ("path-traversal", "文件路径由外部输入拼接", "CWE-22"),
    "ssrf": ("ssrf", "请求目标可被外部控制", "CWE-918"),
    "xss": ("xss", "未转义输入进入 HTML 输出", "CWE-79"),
    "insecure_deserialization": ("insecure-deserialization", "反序列化外部数据", "CWE-502"),
    "hardcoded_secret": ("hardcoded-secret", "口令/密钥以字面量形式存在", "CWE-798"),
    "weak_crypto": ("weak-crypto", "使用弱摘要算法", "CWE-327"),
    "weak_transport": ("weak-transport", "明文 http:// 传输", "CWE-319"),
    "denial_of_service": ("denial-of-service", "无界循环/递归/大文件读入", "CWE-400"),
}
_RISK_BY_CATEGORY = {
    "command_injection": "高", "sql_injection": "高", "insecure_deserialization": "高",
    "path_traversal": "高", "ssrf": "中", "hardcoded_secret": "中", "xss": "中",
    "weak_crypto": "低", "weak_transport": "低", "denial_of_service": "低",
}


def _rel_uri(file: str, target: str | None) -> str:
    """SARIF 的 artifactLocation.uri 必须是**安全**的仓库相对路径。

    历史缺陷：`../../etc/passwd` 会原样进入 uri，平台侧会把告警挂错文件或拒绝。
    统一走 safe_paths：绝对路径尝试相对化，越界/穿越一律降级为 "unknown"。
    """
    return source_uri(file, target)


def _fingerprint(finding: dict[str, Any]) -> str:
    """与 webapp 的复核指纹同构：文件 + 归一化片段，跨 run 稳定。"""
    meta = finding.get("_chunk_meta") or {}
    file = str(meta.get("file") or finding.get("file") or "").replace("\\", "/")
    snippet = re.sub(r"\s+", " ", str(finding.get("snippet") or "")).strip()[:160]
    basis = f"{file}\x00{snippet}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _sarif_level(finding: dict[str, Any]) -> str:
    risk = _RISK_BY_CATEGORY.get(str(finding.get("category") or ""), "低")
    if risk == "高":
        return "error"
    if risk == "中":
        return "warning"
    return "note"


def _iter_findings(summary: dict[str, Any], include_quarantined: bool) -> list[tuple[str, dict]]:
    items: list[tuple[str, dict]] = []
    for category_findings in (summary.get("findings_by_category") or {}).values():
        for finding in category_findings or []:
            items.append(("unique", finding))
    if include_quarantined:
        for finding in summary.get("quarantined_findings") or []:
            items.append(("quarantined", finding))
    return items


def build_sarif(summary: dict[str, Any], run_meta: dict[str, Any] | None = None,
                include_quarantined: bool = False) -> dict[str, Any]:
    """构造 SARIF 文档（纯函数，便于单测）。"""
    run_meta = run_meta or {}
    used_categories = sorted({
        str(f.get("category") or "unknown")
        for _, f in _iter_findings(summary, include_quarantined)
    })
    rules = []
    for category in used_categories:
        name, description, cwe = _RULES.get(
            category, (category, f"AI 标记的可疑点：{category}", "CWE-000"))
        rules.append({
            "id": f"AUDIT-{name}",
            "name": name,
            "shortDescription": {"text": description},
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", cwe]},
            "helpUri": "https://cwe.mitre.org/data/definitions/"
                       f"{cwe.split('-')[-1]}.html" if cwe.startswith("CWE-") else None,
        })
    rule_index = {rule["id"]: i for i, rule in enumerate(rules)}

    results = []
    target = str(run_meta.get("target") or "") or None
    for group, finding in _iter_findings(summary, include_quarantined):
        meta = finding.get("_chunk_meta") or {}
        file = _rel_uri(str(meta.get("file") or finding.get("file") or ""), target)
        line = finding.get("_abs_line") or finding.get("line_hint") or meta.get("line_start")
        category = str(finding.get("category") or "unknown")
        rule_name = _RULES.get(category, (category, "", "CWE-000"))[0]
        rule_id = f"AUDIT-{rule_name}"
        message = str(finding.get("reason") or "AI 标记的可疑点，需人工核验")
        if group == "quarantined":
            message = "[snippet 未通过源码校验，仅保留排查] " + message
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index.get(rule_id, 0),
            "level": "note" if group == "quarantined" else _sarif_level(finding),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file or "unknown", "uriBaseId": "SRCROOT"},
                    "region": {"startLine": int(line or 1)},
                }
            }],
            "partialFingerprints": {"auditFindingId/v1": _fingerprint(finding)},
            "properties": {
                "category": category,
                "cwe": finding.get("cwe"),
                "confidence": finding.get("confidence"),
                "risk": _RISK_BY_CATEGORY.get(category, "低"),
                "snippetVerified": bool(finding.get("snippet_verified")),
                "group": group,
                "aiMarked": True,
            },
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ai-source-audit",
                "version": TOOL_VERSION,
                "informationUri": "https://github.com/",
                "rules": rules,
            }},
            "automationDetails": {"id": str(run_meta.get("run_tag") or "")},
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [{
                    "level": "note",
                    "message": {"text": "AI 协查结果：全部条目为待核验可疑点，不构成漏洞结论。"},
                }],
            }],
            "properties": {
                "prompt": run_meta.get("prompt"),
                "provider": run_meta.get("provider"),
                "target": run_meta.get("target"),
                "disclaimer": "AI 标记，需人工复核；真伪与风险等级由研究员判定。",
            },
            "results": results,
        }],
    }


@click.command()
@click.option("--summary", "-s", required=True, type=click.Path(exists=True, dir_okay=False),
              help="findings_summary.json")
@click.option("--output", "-o", required=True, type=click.Path(),
              help="输出 .sarif 路径")
@click.option("--manifest", default=None, type=click.Path(exists=True, dir_okay=False),
              help="run_manifest.json（可选，用于填充 provider/target 元数据）")
@click.option("--include-quarantined", is_flag=True, default=False,
              help="同时导出 snippet 未通过源码校验的标记（level=note）")
def main(summary: str, output: str, manifest: str | None, include_quarantined: bool):
    """把可疑点清单导出为 SARIF 2.1.0。"""
    force_console_safe()
    summary_data = json.loads(Path(summary).read_text(encoding="utf-8"))
    run_meta = json.loads(Path(manifest).read_text(encoding="utf-8")) if manifest else {}
    sarif = build_sarif(summary_data, run_meta, include_quarantined)

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, ensure_ascii=False, indent=2), encoding="utf-8")
    count = len(sarif["runs"][0]["results"])
    click.echo(f"[DONE] SARIF 已写入 {output}：{count} 条结果，"
               f"{len(sarif['runs'][0]['tool']['driver']['rules'])} 条规则")


if __name__ == "__main__":
    main()