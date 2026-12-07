"""CodeQL 桥：把 AI/规则建议的 sink 生成 .ql，并在有 CodeQL 时自动跑库。

边界（刻意）：
- 生成本地 `.ql` 只做“sink 定位”，**不**自动构造 taint 配置；
- 没有 `codeql` CLI 或 `--db` 时只生成查询并明确跳过执行，不伪造结果；
- CodeQL 结果转成与审计流水线同构的 findings，供人工复核。

用法：
  py -3.11 scripts/codeql_bridge.py --audit-results run/audit_results.jsonl \
      --out-ql codeql/queries --out-jsonl run/codeql_findings.jsonl
  # 有 CodeQL 数据库时追加：
  py -3.11 scripts/codeql_bridge.py ... --db path/to/db --out-sarif run/codeql.sarif
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

_SINK_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_STOP = {"if", "for", "while", "switch", "return", "print", "len", "str", "int",
         "new", "super", "this", "function", "def", "SELECT", "FROM"}
# 只接受"像 sink"的调用名：优先用 taint.sink，否则必须是已知 sink 或常见后缀
KNOWN_SINKS = {"eval", "exec", "system", "popen", "open", "executeQuery", "execute",
               "query", "urlopen", "get", "loads", "load", "unserialize", "readObject",
               "FileInputStream", "FileReader", "readFile", "urljoin", "requests"}
SINK_SUFFIX = ("query", "exec", "open", "read", "write", "load", "run", "call")

_TEMPLATES = {
    "python": '''/**
 * @name AI-suggested sink: {sink}
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/{safe}
 */
import python

from Call c
where c.getFunc().(Name).getId() = "{sink}"
select c, "AI-suggested sink '{sink}' ({category}) called here"
''',
    "java": '''/**
 * @name AI-suggested sink: {sink}
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/java/{safe}
 */
import java

from MethodAccess ma
where ma.getMethod().getName() = "{sink}"
select ma, "AI-suggested sink '{sink}' ({category}) called here"
''',
    "go": '''/**
 * @name AI-suggested sink: {sink}
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/go/{safe}
 */
import go

from CallExpr ce
where ce.getCalleeName() = "{sink}"
select ce, "AI-suggested sink '{sink}' ({category}) called here"
''',
}


def lang_of(path: str) -> str:
    suffix = Path(path).suffix.lower()
    return {".py": "python", ".java": "java", ".go": "go"}.get(suffix, "")


def render_ql(sink: str, language: str, category: str = "unknown") -> str:
    template = _TEMPLATES.get(language)
    if not template:
        raise ValueError(f"不支持的 CodeQL 语言：{language}")
    safe = re.sub(r"[^a-z0-9]", "_", sink.lower()) or "sink"
    return template.format(sink=sink, safe=safe, category=category)


def sinks_from_audit(results_path: Path, limit: int = 20) -> list[dict]:
    """从审计结果里抽 sink 候选（只取调用名，不判断污点）。"""
    seen: dict[tuple[str, str], dict] = {}
    for line in results_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not row.get("success"):
            continue
        language = lang_of((row.get("chunk_meta") or {}).get("file", ""))
        if not language:
            continue
        for finding in (row.get("parsed") or {}).get("findings") or []:
            taint_sink = (finding.get("taint") or {}).get("sink")
            names = [taint_sink] if taint_sink else []
            if not names:
                names = [m.group(1) for m in _SINK_CALL.finditer(str(finding.get("snippet") or ""))]
            for name in names:
                if not name or name in _STOP:
                    continue
                low = name.lower()
                if not taint_sink and name not in KNOWN_SINKS and not low.endswith(SINK_SUFFIX):
                    continue
                key = (language, name)
                seen.setdefault(key, {"sink": name, "language": language,
                                      "category": finding.get("category") or "unknown"})
    return list(seen.values())[:limit]


def sarif_to_findings(sarif_path: Path, category: str = "codeql") -> list[dict]:
    """把 CodeQL SARIF 压成流水线 findings（文件/行/规则/消息）。"""
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    findings: list[dict] = []
    for run in data.get("runs", []):
        for result in run.get("results", []):
            locations = result.get("locations") or []
            uri = ""
            line = None
            if locations:
                physical = locations[0].get("physicalLocation") or {}
                uri = ((physical.get("artifactLocation") or {}).get("uri") or "")
                line = (physical.get("region") or {}).get("startLine")
            findings.append({
                "file": uri.replace("file:///", "").replace("\\", "/"),
                "line": line,
                "category": category,
                "rule": result.get("ruleId"),
                "snippet": (result.get("message") or {}).get("text", "")[:200],
            })
    return findings


def analyze(db: Path, ql_dir: Path, out_sarif: Path, codeql: str | None = None) -> dict:
    """有 CodeQL 才执行；没有就明确返回 unavailable，不伪造结果。"""
    binary = codeql or shutil.which("codeql")
    if not binary:
        return {"ok": False, "unavailable": True,
                "error": "codeql CLI 未安装：已生成 .ql，跳过执行（安装 CodeQL 后可复跑）"}
    if not db.exists():
        return {"ok": False, "unavailable": True, "error": f"数据库不存在：{db}"}
    cmd = [binary, "database", "analyze", str(db), str(ql_dir),
           "--format=sarif-latest", f"--output={out_sarif}"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return {"ok": proc.returncode == 0, "unavailable": False,
            "error": proc.stderr[-500:] if proc.returncode else None}


def main() -> int:
    parser = argparse.ArgumentParser(description="AI sink → CodeQL 查询桥")
    parser.add_argument("--audit-results", required=True, nargs="+", type=Path,
                        help="一条或多条 audit_results.jsonl / baseline_results.jsonl")
    parser.add_argument("--out-ql", default=Path("codeql/queries"), type=Path)
    parser.add_argument("--db", default=None, type=Path)
    parser.add_argument("--out-sarif", default=None, type=Path)
    parser.add_argument("--out-jsonl", default=None, type=Path)
    parser.add_argument("--codeql", default=None)
    args = parser.parse_args()

    sinks, seen = [], set()
    for path in args.audit_results:
        for item in sinks_from_audit(path):
            key = (item["language"], item["sink"])
            if key not in seen:
                seen.add(key)
                sinks.append(item)
    args.out_ql.mkdir(parents=True, exist_ok=True)
    for item in sinks:
        path = args.out_ql / f"{item['language']}_{re.sub(r'[^a-z0-9]', '_', item['sink'].lower())}.ql"
        path.write_text(render_ql(item["sink"], item["language"], item["category"]),
                        encoding="utf-8")
    print(f"[DONE] 生成 {len(sinks)} 个 CodeQL 查询 → {args.out_ql}")

    if args.db and args.out_sarif:
        result = analyze(args.db, args.out_ql, args.out_sarif, args.codeql)
        if result.get("unavailable"):
            print(f"[SKIP] {result['error']}")
        elif not result["ok"]:
            print(f"[FAIL] CodeQL 执行失败：{result['error']}")
            return 1
        else:
            findings = sarif_to_findings(args.out_sarif)
            if args.out_jsonl:
                args.out_jsonl.write_text(
                    "\n".join(json.dumps(f, ensure_ascii=False) for f in findings) + "\n",
                    encoding="utf-8")
            print(f"[DONE] CodeQL 结果 {len(findings)} 条 → {args.out_jsonl or args.out_sarif}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())