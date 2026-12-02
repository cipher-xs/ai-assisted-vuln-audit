"""SARIF 导出：互操作契约的最小验证。

检查的不是"能生成文件"，而是：
1. 每个 result 有规则、位置、稳定的 partialFingerprint（跨 run 同一问题同一 ID）；
2. 隔离标记默认不导出，显式要求时降级为 note；
3. 零 findings 仍然产出合法文档（CI 不该因为"没发现问题"而报错）。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import export_sarif  # noqa: E402


def _summary() -> dict:
    return {
        "findings_by_category": {
            "sql_injection": [{
                "category": "sql_injection", "cwe": "CWE-89",
                "snippet": 'query = "SELECT * FROM t WHERE id=" + uid',
                "line_hint": 3, "reason": "SQL 拼接", "confidence": "high",
                "snippet_verified": True, "snippet_line": 42, "_abs_line": 42,
                "_chunk_meta": {"file": "app/db.py", "line_start": 40, "line_end": 60},
            }],
            "weak_transport": [{
                "category": "weak_transport", "cwe": "CWE-319",
                "snippet": 'url = "http://api.example.com"',
                "line_hint": 1, "reason": "明文 http", "confidence": "medium",
                "snippet_verified": True, "snippet_line": 7, "_abs_line": 7,
                "_chunk_meta": {"file": "app/http.py", "line_start": 1, "line_end": 20},
            }],
        },
        "quarantined_findings": [{
            "category": "xss", "cwe": "CWE-79", "snippet": "<not in source>",
            "line_hint": 0, "reason": "疑似幻觉", "snippet_verified": False,
            "_chunk_meta": {"file": "app/view.py", "line_start": 1, "line_end": 5},
        }],
        "example_copy_findings": [],
    }


def test_sarif_shape_and_locations():
    doc = export_sarif.build_sarif(_summary(), {"run_tag": "r1", "provider": "mock"})
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ai-source-audit"
    assert run["properties"]["provider"] == "mock"
    results = run["results"]
    assert len(results) == 2, "隔离标记默认不导出"
    loc = results[0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith(".py")
    assert loc["region"]["startLine"] > 0
    assert results[0]["level"] in ("error", "warning", "note")
    assert results[0]["ruleId"].startswith("AUDIT-")
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert results[0]["ruleId"] in rule_ids


def test_sarif_fingerprint_is_stable_and_unique():
    a = export_sarif.build_sarif(_summary())
    b = export_sarif.build_sarif(_summary())
    fp_a = [r["partialFingerprints"]["auditFindingId/v1"] for r in a["runs"][0]["results"]]
    fp_b = [r["partialFingerprints"]["auditFindingId/v1"] for r in b["runs"][0]["results"]]
    assert fp_a == fp_b, "同一问题跨 run 必须得到同一指纹"
    assert len(set(fp_a)) == len(fp_a), "不同问题不能共用指纹"


def test_sarif_can_include_quarantined_as_note():
    doc = export_sarif.build_sarif(_summary(), include_quarantined=True)
    results = doc["runs"][0]["results"]
    assert len(results) == 3
    quarantined = [r for r in results if r["properties"]["group"] == "quarantined"]
    assert quarantined and quarantined[0]["level"] == "note"
    assert quarantined[0]["message"]["text"].startswith("[snippet 未通过源码校验")


def test_sarif_empty_findings_is_still_valid():
    doc = export_sarif.build_sarif({"findings_by_category": {}}, {"run_tag": "empty"})
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_cli_writes_file(tmp_path):
    summary = tmp_path / "findings_summary.json"
    summary.write_text(json.dumps(_summary(), ensure_ascii=False), encoding="utf-8")
    out = tmp_path / "findings.sarif"
    from click.testing import CliRunner

    result = CliRunner().invoke(
        export_sarif.main,
        ["--summary", str(summary), "--output", str(out)],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["runs"][0]["results"]) == 2

def test_sarif_uri_is_relative_to_target(tmp_path):
    """SARIF 的 uri 必须是仓库相对路径：绝对路径既挂不上告警，也泄漏本机目录。"""
    target = tmp_path / "repo"
    target.mkdir()
    summary = {
        "findings_by_category": {"sql_injection": [{
            "category": "sql_injection", "snippet": "x", "line_hint": 3,
            "snippet_verified": True, "snippet_line": 3,
            "_chunk_meta": {"file": str(target / "pkg" / "db.py"),
                            "line_start": 1, "line_end": 10},
        }]},
        "quarantined_findings": [], "example_copy_findings": [],
    }
    doc = export_sarif.build_sarif(summary, {"target": str(target)})
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "pkg/db.py", uri
    assert ":" not in uri.split("/")[0] or uri.startswith("pkg")
