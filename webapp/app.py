"""AI 源码审计可视化平台后端。

只读本地产物（experiments/runs/<run>/），不重写任何审计逻辑：
- 浏览历史扫描、概览统计、漏洞筛选
- 源码定位（以 manifest.target 为根目录，防目录穿越）
- 人工复核写回各 run 独立的 reviews.json（重新导出 summary 不会覆盖）
- 一键调用 scripts/run_all.py 发起扫描，进度由 slices/audit_results 行数推导

启动：在项目根目录执行
    py -3.11 -m uvicorn app:app --app-dir webapp --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, UploadFile, File
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import jobs as _jobs_store
import audit_log as _audit_mod

ROOT = Path(__file__).resolve().parent.parent
RUNS_DIR = ROOT / "experiments" / "runs"
UPLOADS_DIR = ROOT / ".uploaded"
STATIC_DIR = Path(__file__).resolve().parent / "static"
RUN_ALL = ROOT / "scripts" / "run_all.py"
PROMPTS_DIR = ROOT / "prompts"
STATIC_DIR = ROOT / "webapp" / "static"
DEFAULT_CONFIG = ROOT / "config" / "config.yaml"
# 让 webapp 复用 scripts/ 下的分区导出器
sys.path.insert(0, str(ROOT / "scripts"))

_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_PROVIDERS = ("ollama", "claude", "deepseek", "mock")
# 复核状态机：unreviewed 是隐含初态，其余为显式状态
_STATUSES = ("unreviewed", "confirmed", "false_positive",
             "need_context", "duplicate", "fixed")
_REASON_TAGS = ("not_a_vuln", "no_reachable_sink", "sanitized",
                "test_code", "third_party", "tool_misreport", "other")
# 风险等级只表示潜在影响，不代表漏洞已被确认
_RISK_BY_CATEGORY = {
    "command_injection": "高", "sql_injection": "高",
    "insecure_deserialization": "高", "path_traversal": "高",
    "ssrf": "中", "hardcoded_secret": "中", "xss": "中",
    "weak_crypto": "低", "weak_transport": "低",
    "denial_of_service": "低", "unknown": "未知",
}
_RISK_SORT_RANK = {"高": 0, "中": 1, "低": 2, "未知": 3}
_CONF_SORT_RANK = {"high": 0, "medium": 1, "low": 2}
_STATUS_SORT_RANK = {"unreviewed": 0, "need_context": 0, "confirmed": 1,
                     "duplicate": 2, "fixed": 3, "false_positive": 4}
_SORT_POLICIES = ("priority", "risk", "file", "status")


def _risk_level(category: Any) -> str:
    return _RISK_BY_CATEGORY.get(str(category or "unknown"), "未知")


def _review_priority(risk: str, confidence: Any) -> str:
    """审查优先级：只用于排序，不表达真伪。"""
    conf = str(confidence or "")
    if risk == "高" and conf == "high":
        return "P1"
    if risk in ("高", "中") and conf in ("high", "medium"):
        return "P2"
    return "P3"
_TRANSITIONS: dict[str, set[str]] = {
    "unreviewed": {"confirmed", "false_positive", "need_context", "duplicate"},
    "need_context": {"confirmed", "false_positive", "duplicate", "unreviewed"},
    "confirmed": {"confirmed", "false_positive", "need_context",
                  "duplicate", "fixed", "unreviewed"},
    "false_positive": {"confirmed", "false_positive", "need_context",
                       "duplicate", "unreviewed"},
    "duplicate": {"confirmed", "duplicate", "unreviewed"},
    "fixed": {"confirmed", "fixed", "unreviewed"},
}
_FP_PREFIX = "fp-v1:"
_EV_PREFIX = "ev-v1:"
# 零宽字符会影响同一片段在不同模型输出里的哈希稳定性
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)
_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_UPLOAD_BYTES = 20 * 1024 * 1024        # 单文件 20MB
_MAX_UPLOAD_TOTAL_BYTES = 50 * 1024 * 1024   # 单次上传累计 50MB

# 上传目录保留时长：扫描结束后不立刻删，保留一段时间供"源码定位/复核"使用。
# 设 0 关闭自动清理（需要手动 DELETE /api/upload/{id}）。
UPLOAD_TTL_HOURS = float(os.environ.get("AUDIT_UPLOAD_TTL_HOURS", "24"))

# `/source` 允许回读的文件类型：与切片器的后端语言白名单一致，外加常见文本配置。
# 没有这层白名单时，任何"被允许当 target 的目录"下的私钥/凭据都能被打开展示。
_SOURCE_READ_EXTS = {
    ".py", ".go", ".java", ".kt", ".scala", ".rb", ".php", ".cs", ".c", ".h",
    ".cpp", ".hpp", ".rs", ".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte",
    ".sql", ".xml", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".md",
}

# 扫描 target 白名单：默认只允许内置样例与上传目录。
# 要扫自己的仓库，显式设置 AUDIT_ALLOWED_TARGETS（os.pathsep 分隔，例如 D:\work\repo）。
# 默认拒绝是刻意的：`/api/scans` 决定后续 `/source` 能读哪棵目录树，
# 允许任意目录 = 允许两请求读任意本地文件。
def _allowed_target_roots() -> list[Path]:
    roots = [ROOT / "demo_target", UPLOADS_DIR]
    extra = os.environ.get("AUDIT_ALLOWED_TARGETS", "")
    for item in extra.split(os.pathsep):
        if item.strip():
            roots.append(Path(item.strip()).expanduser())
    resolved = []
    for root in roots:
        try:
            resolved.append(root.resolve())
        except OSError:
            continue
    return resolved
_ALLOWED_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".rb", ".php",
    ".c", ".h", ".cpp", ".hpp", ".cs", ".kt", ".swift", ".scala",
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".sql", ".xml", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".vue", ".svelte",
}
# Windows / POSIX 都要杀的路径穿越序列
_PATH_TRAVERSAL = re.compile(r"(\.\./|\.\.\\|^/|^\\|^[A-Za-z]:)")

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # 进程启动时回收过期上传、把残留任务标中断；不阻塞服务
    _cleanup_expired_uploads()
    _STORE.recover()
    yield


app = FastAPI(title="AI 源码审计可视化平台", lifespan=_lifespan)
app.add_middleware(
    TrustedHostMiddleware,
    # "testserver" 是 FastAPI TestClient 默认 Host header，加进来方便集成测试
    allowed_hosts=["127.0.0.1", "localhost", "*.localhost", "testserver"],
)
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """本地平台也补基础安全响应头：防嗅探、防 iframe 嵌入、限制外部资源。"""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    # 静态资源每次重新校验：否则改完前端后，浏览器会继续用旧 app.js，
    # 表现为"新功能没出现/数字对不上"（已实际踩到一次）。
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'",
    )
    return response


_review_lock = threading.Lock()
_scan_lock = threading.RLock()
_jobs: dict[str, dict[str, Any]] = {}
_AUDIT = _audit_mod.AuditLog(
    Path(os.environ.get("AUDIT_LOG_PATH", str(ROOT / "experiments" / "audit.log"))))
_STORE = _jobs_store.JobStore(
    Path(os.environ.get("AUDIT_JOBS_DB", str(ROOT / "experiments" / "jobs.db"))))
_logger = logging.getLogger("webapp")
# 评测口径固定提示：内置真值样本量小，只适合看相对趋势
_BENCHMARK_NOTE = ("内置真值 45 条（35 条漏洞正例 + 10 条 silent 安全负例，"
                   "难度仅粗分 L1–L2），样本偏小，"
                   "指标更适合看相对趋势，不代表通用准确率")


# ---------- 通用读取 ----------

def _read_json(path: Path) -> Any:
    """读取 JSON；文件不存在返回 None，半截文件（正在写入）返回 409。"""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=409, detail=f"结果文件正在写入，请稍后重试：{path.name}") from e


def _run_dir(name: str) -> Path:
    if not _NAME_RE.match(name or ""):
        raise HTTPException(status_code=400, detail="非法 run 名称")
    path = (RUNS_DIR / name).resolve()
    if RUNS_DIR.resolve() not in path.parents or not path.is_dir():
        raise HTTPException(status_code=404, detail="运行记录不存在")
    return path


def _manifest(run_dir: Path) -> dict[str, Any]:
    return _read_json(run_dir / "run_manifest.json") or {}


def _summary(run_dir: Path) -> dict[str, Any]:
    summary = _read_json(run_dir / "findings_summary.json") or {}
    if summary:
        # 入口处统一相对化：finding 指纹、"按文件"统计、源码定位都依赖相对路径
        _relativize_summary(summary, _run_target_root(run_dir))
    return summary


_DISK_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s，。；]+|/(?:[\w.\-]+/)+[\w.\-]+")


def _public_error(text: Any) -> str:
    """错误文案脱敏：去掉本地绝对路径，避免把目录结构透出到页面。"""
    msg = str(text or "")
    for prefix in (str(ROOT), str(RUNS_DIR), str(Path.home())):
        if prefix:
            msg = msg.replace(prefix, "<local>")
    return _DISK_PATH_RE.sub("<path>", msg)


def _fmt_ratio(value: Any) -> float | None:
    try:
        return round(float(value), 4)
    except (TypeError, ValueError):
        return None


def _benchmark_from_metrics(data: dict[str, Any]) -> dict[str, Any]:
    """把 benchmark.py 的 JSON 指标裁剪成页面需要的字段（不做任何推算）。"""
    neg = data.get("negatives") or {}
    return {
        "available": True,
        "source": "benchmark_result.json",
        "match_policy": data.get("match_policy"),
        "truth_version": data.get("truth_version"),
        "ground_truth_count": data.get("ground_truth_count"),
        "vuln_truth_count": data.get("vuln_truth_count"),
        "negative_truth_count": data.get("negative_truth_count"),
        "total_chunks": data.get("total_chunks"),
        "prescreened_chunks": data.get("prescreened_chunks"),
        "model_audited_chunks": data.get("model_audited_chunks"),
        "coverage_rate": _fmt_ratio(data.get("coverage_rate")),
        "tp": data.get("tp"),
        "fp": data.get("fp"),
        "fn": data.get("fn"),
        "recall": _fmt_ratio(data.get("recall")),
        "precision": _fmt_ratio(data.get("precision")),
        "f1": _fmt_ratio(data.get("f1")),
        "recall_ci": data.get("recall_ci"),
        "precision_ci": data.get("precision_ci"),
        "negatives": {"total": neg.get("total"), "safe_flagged": neg.get("safe_flagged")},
        "note": _BENCHMARK_NOTE,
    }


def _benchmark_from_report(text: str) -> dict[str, Any]:
    """旧 run 只有 benchmark_report.txt 时，从文本里提取已有字段（缺失字段留空）。"""
    def num(pattern: str) -> int | None:
        m = re.search(pattern, text)
        return int(m.group(1)) if m else None

    def ratio(pattern: str) -> float | None:
        m = re.search(pattern, text)
        return round(float(m.group(1)) / 100, 4) if m else None

    truth = num(r"真值总数：(\d+)")
    if truth is None:
        return {"available": False, "note": _BENCHMARK_NOTE}
    return {
        "available": True,
        "source": "benchmark_report.txt",
        "match_policy": (re.search(r"匹配口径：(\S+)", text) or [None, None])[1],
        "truth_version": (re.search(r"真值版本：(\S+)", text) or [None, None])[1],
        "ground_truth_count": truth,
        "vuln_truth_count": num(r"（漏洞 (\d+) / 负例 \d+）"),
        "negative_truth_count": num(r"漏洞 \d+ / 负例 (\d+)"),
        "total_chunks": num(r"总切片：(\d+)"),
        "prescreened_chunks": num(r"预筛跳过（未送模型）：(\d+)"),
        "model_audited_chunks": num(r"送模型审计：(\d+)"),
        "coverage_rate": ratio(r"有效审计覆盖率：([\d.]+)%"),
        "tp": num(r"真阳性 TP（命中真值）：(\d+)"),
        "fn": num(r"假阴性 FN（漏报）：(\d+)"),
        "fp": num(r"假阳性 FP（误报）：(\d+)"),
        "recall": ratio(r"召回率 Recall：([\d.]+)%"),
        "precision": ratio(r"精确率 Precision：([\d.]+)%"),
        "f1": ratio(r"F1：([\d.]+)%"),
        "recall_ci": None,
        "precision_ci": None,
        "negatives": {
            "total": num(r"负例总数：(\d+)"),
            "safe_flagged": num(r"被误报：(\d+)"),
        },
        "note": _BENCHMARK_NOTE,
    }


def _read_benchmark(run_dir: Path) -> dict[str, Any] | None:
    """benchmark 结果：优先 JSON 指标文件，回退解析文本报告。"""
    json_path = run_dir / "benchmark_result.json"
    if json_path.exists():
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            return _benchmark_from_metrics(data)
        except (OSError, json.JSONDecodeError):
            pass
    txt_path = run_dir / "benchmark_report.txt"
    if txt_path.exists():
        try:
            return _benchmark_from_report(txt_path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return None
    return None


def _canonical_file(path: Any) -> str:
    """相对路径规范化：统一分隔符、去 ./ 前缀；绝对路径/穿越一律返回空串。

    复核记录只允许相对路径，避免落盘本地目录结构。
    注意：绝对路径必须在上游（`_relativize_file`）先转成相对路径，否则这里会
    退化成空串——历史 bug 是 21 条 finding 的 file 维度全被清空，导致跨文件同名
    片段共用同一个复核 ID。
    """
    p = str(path or "").replace("\\", "/").strip()
    p = re.sub(r"^\./+", "", p)
    if not p or re.match(r"^[A-Za-z]:", p) or p.startswith("/"):
        return ""
    if ".." in p.split("/"):
        return ""
    return p


def _run_target_root(run_dir: Path) -> Path | None:
    """run 的源码根目录；缺失/非法时返回 None。"""
    target = (_manifest(run_dir) or {}).get("target")
    if not target:
        return None
    try:
        root = Path(str(target)).resolve()
    except (OSError, ValueError):
        return None
    return root if root.is_dir() else None


def _relativize_file(path: Any, root: Path | None) -> Any:
    """把切片里的绝对路径转成相对 target 的路径。

    run_all 总是传绝对 target，slice_source 就原样把绝对路径写进 slices.jsonl，
    于是 finding 的 file 全是 `D:/...`：`_canonical_file` 会把它清空，
    复核指纹丢掉文件维度（跨文件相同片段串味、"按文件"统计退化成一个桶）。
    在读取 summary 的入口统一相对化，下游全部用相对路径。
    """
    if root is None:
        return path
    text = str(path or "").replace("\\", "/")
    if not text:
        return path
    try:
        candidate = Path(text)
        if not candidate.is_absolute():
            return path
        return candidate.resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return path


def _relativize_summary(summary: dict[str, Any], root: Path | None) -> None:
    """就地相对化 summary 里所有 finding 的文件路径（含 _chunk_meta）。"""
    if root is None or not isinstance(summary, dict):
        return
    groups = (
        summary.get("findings_by_category") or {},
        {"quarantined": summary.get("quarantined_findings") or []},
        {"example_copy": summary.get("example_copy_findings") or []},
    )
    for by_cat in groups:
        for findings in by_cat.values():
            for finding in findings or []:
                if not isinstance(finding, dict):
                    continue
                if finding.get("file"):
                    finding["file"] = _relativize_file(finding["file"], root)
                meta = finding.get("_chunk_meta")
                if isinstance(meta, dict) and meta.get("file"):
                    meta["file"] = _relativize_file(meta["file"], root)


def _canonical_snippet(text: Any) -> str:
    """片段规范化：去零宽字符、折叠空白，截前 160 字符。

    不替换代码里的反斜杠（那会改变语义）；截断只为让 ID 对尾部噪声不敏感。
    """
    t = str(text or "").translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", t).strip()[:160]


def _finding_id(finding: dict[str, Any]) -> str:
    """fp-v1 指纹 = 相对路径 + 规范化片段。

    刻意不含 category / line：换 prompt 后类别重收敛、行号漂移都不该让复核失联。
    空片段（漏洞猜想）退化为 file+category+line。
    """
    meta = finding.get("_chunk_meta") or {}
    file = _canonical_file(meta.get("file") or finding.get("file"))
    snippet = _canonical_snippet(finding.get("snippet"))
    if snippet:
        basis = f"{file}\x00{snippet}"
    else:
        line = finding.get("_abs_line") or finding.get("line_hint")
        basis = f"{file}\x00\x00{finding.get('category')}\x00{line}"
    return _FP_PREFIX + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _legacy_finding_id(finding: dict[str, Any]) -> str:
    """v1 指纹（仅迁移用）：file|完整规范化片段，保留绝对路径原样。"""
    meta = finding.get("_chunk_meta") or {}
    file = str(meta.get("file") or finding.get("file") or "").replace("\\", "/")
    snippet = " ".join(str(finding.get("snippet") or "").split())
    basis = f"{file}|{snippet}"
    if not snippet:
        line = finding.get("_abs_line") or finding.get("line_hint")
        basis += f"|{finding.get('category')}|{line}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _snippet_digest(finding: dict[str, Any]) -> str:
    return hashlib.sha256(
        _canonical_snippet(finding.get("snippet")).encode("utf-8")).hexdigest()


def _evidence_version(summary: dict[str, Any]) -> str:
    """当前证据集版本。

    除 finding 指纹外，还纳入绝对行号、snippet 校验结果和切片行范围：
    源码局部变化或行号漂移时，旧复核会被标记 stale，而不是继续误认为有效。
    相同证据集重导出时版本不变。
    """
    parts = []
    for f in _iter_findings(summary):
        meta = f.get("_chunk_meta") or {}
        line = f.get("_abs_line") or f.get("line_hint") or "-"
        parts.append("\x00".join([
            _finding_id(f),
            str(line),
            str(f.get("snippet_verification") or "-"),
            str(meta.get("line_start") or "-"),
            str(meta.get("line_end") or "-"),
        ]))
    payload = sorted(parts)
    return _EV_PREFIX + hashlib.sha256("\n".join(payload).encode("utf-8")).hexdigest()[:16]


def _iter_findings(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """汇总三类 finding，并标注分组。"""
    items: list[dict[str, Any]] = []
    groups = (
        ("unique", summary.get("findings_by_category") or {}),
        ("quarantined", {"quarantined": summary.get("quarantined_findings") or []}),
        ("example_copy", {"example_copy": summary.get("example_copy_findings") or []}),
    )
    for group, by_cat in groups:
        for findings in by_cat.values():
            for f in findings or []:
                item = dict(f)
                item["_group"] = group
                items.append(item)
    return items


def _source_retention(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """源码保留信息：上传目录按 TTL 保留，本地目录不自动清理。

    前端据此显示"源码保留至 ..."或"已回收"，避免用户点定位时才发现文件没了。
    """
    target = manifest.get("target")
    if not target:
        return None
    try:
        tpath = Path(str(target)).resolve()
        uploads_root = UPLOADS_DIR.resolve()
    except (OSError, ValueError):
        return None
    inside_uploads = tpath == uploads_root or uploads_root in tpath.parents
    if not inside_uploads:
        return {"kind": "local", "expired": False, "expires_at": None,
                "ttl_hours": UPLOAD_TTL_HOURS}
    if UPLOAD_TTL_HOURS <= 0:
        return {"kind": "upload", "expired": not tpath.is_dir(), "expires_at": None,
                "ttl_hours": 0}
    if not tpath.is_dir():
        return {"kind": "upload", "expired": True, "expires_at": None,
                "ttl_hours": UPLOAD_TTL_HOURS}
    try:
        mtime = tpath.stat().st_mtime
    except OSError:
        return {"kind": "upload", "expired": False, "expires_at": None,
                "ttl_hours": UPLOAD_TTL_HOURS}
    expires = datetime.fromtimestamp(mtime + UPLOAD_TTL_HOURS * 3600)
    return {"kind": "upload", "expired": False,
            "expires_at": expires.isoformat(timespec="seconds"),
            "ttl_hours": UPLOAD_TTL_HOURS}


def _ui_build() -> str:
    """前端构建指纹：静态文件 mtime 的最大值。

    给长驻标签页用：刷新提示依赖它，避免"改了前端但页面还是旧逻辑"。
    """
    latest = 0.0
    if STATIC_DIR.is_dir():
        for name in ("app.js", "index.html", "style.css"):
            path = STATIC_DIR / name
            try:
                latest = max(latest, path.stat().st_mtime)
            except OSError:
                continue
    return str(int(latest))


@app.get("/api/ui-version")
def ui_version() -> dict[str, str]:
    return {"build": _ui_build()}


def _baseline_items(run_dir: Path) -> list[dict[str, Any]] | None:
    """读取确定性基线结果（baseline_results.jsonl），与模型结果同构。

    文件不存在时返回 None（表示"没跑过基线"，而不是"0 条"）。
    """
    path = run_dir / "baseline_results.jsonl"
    if not path.exists():
        return None
    root = _run_target_root(run_dir)
    # 上传目录在成功扫描后会被清理，root 可能已不存在；此时按 manifest.target 前缀做字符串相对化
    raw_target = str((_manifest(run_dir) or {}).get("target") or "").replace("\\", "/").rstrip("/")
    items: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not row.get("success"):
                continue
            meta = row.get("chunk_meta") or {}
            raw_file = str(meta.get("file") or "").replace("\\", "/")
            if raw_file:
                if root:
                    rel_file = _relativize_file(raw_file, root)
                elif raw_target and raw_file.startswith(raw_target + "/"):
                    rel_file = raw_file[len(raw_target) + 1:]
                else:
                    rel_file = raw_file.rsplit("/", 1)[-1]
                meta = {**meta, "file": rel_file}
            for finding in (row.get("parsed") or {}).get("findings") or []:
                item = dict(finding)
                item["_chunk_meta"] = meta
                item["_source"] = "baseline"
                if item.get("snippet_verified") is False:
                    item["_group"] = "quarantined"
                else:
                    item["_group"] = "unique"
                items.append(item)
    # 切片重叠会产生同一处标记的副本：按 (文件, 绝对行, 类别) 去重
    seen = set()
    deduped = []
    for item in items:
        key = (str((item.get("_chunk_meta") or {}).get("file")),
               item.get("snippet_line"), item.get("category"), item.get("_group"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def _source_counts(run_dir: Path, summary: dict[str, Any]) -> dict[str, Any]:
    """模型 / 规则两条通道的独有可疑点数量；baseline=None 表示没跑过基线。"""
    baseline = _baseline_items(run_dir)
    return {
        "model": (summary.get("stats") or {}).get("unique_findings_count") or 0,
        "baseline": None if baseline is None
        else sum(1 for f in baseline if f.get("_group") == "unique"),
    }


def _finding_view(f: dict[str, Any], reviews: dict[str, Any],
                  evidence_version: str | None = None) -> dict[str, Any]:
    meta = f.get("_chunk_meta") or {}
    fid = _finding_id(f)
    review = reviews.get(fid)
    if review and evidence_version and \
            review.get("evidence_version_at_review") not in (None, evidence_version):
        # 证据集已变化（模型重跑/换 prompt），旧判定可能不再成立
        review = {**review, "stale": True}
    return {
        "id": fid,
        "file": meta.get("file"),
        "line": f.get("_abs_line") or f.get("snippet_line") or f.get("line_hint"),
        "line_hint": f.get("line_hint"),
        "chunk": {"line_start": meta.get("line_start"), "line_end": meta.get("line_end")},
        "category": f.get("category"),
        "cwe": f.get("cwe"),
        "confidence": f.get("confidence"),
        "risk": _risk_level(f.get("category")),
        "priority": _review_priority(_risk_level(f.get("category")), f.get("confidence")),
        "snippet": f.get("snippet"),
        "reason": f.get("reason"),
        "snippet_verification": f.get("snippet_verification"),
        "also_categories": f.get("also_categories") or [],
        "verified": bool(f.get("snippet_verified")),
        "group": f.get("_group"),
        "review": review,
    }


# ---------- 复核记录：v2 schema / 迁移 / 原子写 / 跨进程锁 ----------

def _empty_reviews_doc(run_dir: Path, evidence_version: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "run_id": run_dir.name,
        "fingerprint_scheme": "fp-v1",
        "evidence_version": evidence_version,
        "revision": 0,
        "updated_at": None,
        "reviews": {},
    }


def _status_of(record: dict[str, Any] | None) -> str:
    """读取记录状态，兼容 v1 的 verdict 字段。"""
    if not record:
        return "unreviewed"
    status = record.get("status")
    if status in _STATUSES:
        return status
    verdict = record.get("verdict")
    if verdict in _STATUSES:
        return verdict
    return "unreviewed"


def _normalize_record(record: dict[str, Any], fallback_at: str | None) -> dict[str, Any]:
    """把任意历史形态的记录补齐成 v2 结构（含 history）。"""
    status = _status_of(record)
    at = record.get("updated_at") or fallback_at or \
        datetime.now().isoformat(timespec="seconds")
    history = record.get("history")
    if not isinstance(history, list) or not history:
        history = [{
            "at": at, "from": "unreviewed", "to": status,
            "reviewer": record.get("reviewer") or "",
            "reason_tag": record.get("reason_tag"),
            "note": record.get("note") or "",
            "evidence_version": record.get("evidence_version_at_review"),
        }]
    return {
        "status": status,
        "reason_tag": record.get("reason_tag"),
        "reviewer": record.get("reviewer") or "",
        "note": record.get("note") or "",
        "created_at": record.get("created_at") or at,
        "updated_at": at,
        "evidence_version_at_review": record.get("evidence_version_at_review"),
        "finding_snapshot": record.get("finding_snapshot"),
        "history": history,
    }


def _load_reviews_doc(run_dir: Path,
                      summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """读取 reviews.json；v1 自动迁移到 v2 并原子落盘。"""
    data = _read_json(run_dir / "reviews.json")
    if not data:
        return _empty_reviews_doc(
            run_dir, _evidence_version(summary) if summary is not None else None)
    if data.get("schema_version") == 2 and data.get("fingerprint_scheme") == "fp-v1":
        data.setdefault("reviews", {})
        return data

    if summary is None:
        summary = _summary(run_dir)
    # v1 的指纹是按"原始 file 字段"算的，而 summary 在入口已经被相对化。
    # 所以用磁盘原文再算一遍 legacy 指纹，再按下标与当前 finding 配对，
    # 保证老 reviews.json 里的绝对路径键能迁移到新的相对路径键上。
    raw_summary = _read_json(run_dir / "findings_summary.json") or summary
    current_findings = _iter_findings(summary)
    legacy_map: dict[str, str] = {}
    for raw, cur in zip(_iter_findings(raw_summary), current_findings):
        legacy_map[_legacy_finding_id(raw)] = _finding_id(cur)
    # 兜底：历史 summary 已是相对路径时，两种口径重合
    for cur in current_findings:
        legacy_map.setdefault(_legacy_finding_id(cur), _finding_id(cur))
    fallback_at = data.get("updated_at") or datetime.now().isoformat(timespec="seconds")
    migrated: dict[str, Any] = {}
    for legacy_id, record in (data.get("reviews") or {}).items():
        migrated[legacy_map.get(legacy_id, legacy_id)] = _normalize_record(record, fallback_at)
    doc = _empty_reviews_doc(run_dir, _evidence_version(summary))
    doc["reviews"] = migrated
    doc["revision"] = int(data.get("revision") or 0)
    doc["migrated_from"] = 1
    try:
        _save_reviews_doc(run_dir, doc)
    except OSError:
        # 目录只读时仍返回迁移后的视图，不阻断浏览
        pass
    return doc


def _save_reviews_doc(run_dir: Path, doc: dict[str, Any]) -> None:
    """原子写：临时文件 + fsync + os.replace，读者只会看到完整快照。"""
    doc["revision"] = int(doc.get("revision") or 0) + 1
    doc["updated_at"] = datetime.now().isoformat(timespec="seconds")
    payload = json.dumps(doc, ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=str(run_dir), prefix=".reviews.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, run_dir / "reviews.json")
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _lock_candidates(run_dir: Path) -> list[Path]:
    """锁文件候选路径：run 目录优先，系统临时目录兜底。"""
    key = hashlib.sha256(str(run_dir).encode("utf-8")).hexdigest()[:16]
    fallback = Path(tempfile.gettempdir()) / "ai-audit-locks" / f"{key}.lock"
    return [run_dir / ".reviews.lock", fallback]


@contextmanager
def _reviews_file_lock(run_dir: Path, timeout: float = 5.0):
    """跨进程互斥锁：Windows 用 msvcrt，POSIX 用 flock。

    锁文件优先放在 run 目录；该目录不可写（只读挂载、受限沙箱、ACL 限制）时，
    退化到系统临时目录下按 run 路径哈希命名的锁文件，保证复核仍可用。
    进程内另有 _review_lock，两层合起来覆盖多线程 + 多 worker。
    """
    fh = None
    last_error: OSError | None = None
    for candidate in _lock_candidates(run_dir):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            fh = open(candidate, "a+b")
            break
        except OSError as e:
            last_error = e
    if fh is None:
        _logger.warning("复核锁文件创建失败：%s", last_error)
        raise HTTPException(
            status_code=503,
            detail="无法创建复核锁文件，请检查 run 目录或临时目录权限")

    try:
        if fh.seek(0, os.SEEK_END) == 0:
            fh.write(b"\0")
            fh.flush()
        fh.seek(0)
        deadline = time.monotonic() + timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise HTTPException(status_code=503,
                                        detail="复核文件被占用，请稍后重试")
                time.sleep(0.05)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


def _finding_snapshot(finding: dict[str, Any]) -> dict[str, Any]:
    """记录复核时的证据快照；不落源码原文，只存摘要。"""
    meta = finding.get("_chunk_meta") or {}
    return {
        "file": _canonical_file(meta.get("file") or finding.get("file")),
        "line": finding.get("_abs_line") or finding.get("line_hint"),
        "category": finding.get("category"),
        "cwe": finding.get("cwe"),
        "snippet_sha256": _snippet_digest(finding),
    }


def _count_jsonl(path: Path) -> tuple[int, int, int]:
    """返回 (可解析行数, 成功数, 失败数)，忽略半截行。"""
    total = success = failed = 0
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                total += 1
                if row.get("success"):
                    success += 1
                else:
                    failed += 1
    except FileNotFoundError:
        pass
    return total, success, failed


def _count_lines(path: Path) -> int:
    try:
        with open(path, encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())
    except FileNotFoundError:
        return 0


# ---------- 拖拽上传 ----------

def _sanitize_filename(raw: str) -> str:
    r"""杀路径穿越序列，保留文件名本体。

    浏览器拖进来的文件名可能带 C:\path\to\file.py，
    这里把 \ 和 / 全换掉，用最后一段 basename。
    """
    if not raw:
        raise HTTPException(status_code=400, detail="文件名为空")
    # 去掉任何分隔符前缀
    cleaned = raw.replace("\\", "/")
    # 取最后一段 basename
    basename = cleaned.rsplit("/", 1)[-1]
    # 防御性：任何位置出现 ".." 片段（包括文件名本体如 ..hidden.py）都拒绝
    if ".." in basename:
        raise HTTPException(status_code=400, detail="文件名包含非法字符")
    if _PATH_TRAVERSAL.search(basename):
        raise HTTPException(status_code=400, detail="文件名包含非法字符")
    if not basename or basename in (".", ".."):
        raise HTTPException(status_code=400, detail="文件名非法")
    # Windows 非法字符过滤
    basename = re.sub(r'[<>:"|?*\x00-\x1f]', "_", basename)
    return basename


async def _read_uploaded(uf: UploadFile) -> tuple[str, bytes]:
    """安全读取一个上传文件：分块累计 + 大小限制 + 扩展名白名单。

    不能 `await uf.read()` 读完整再比较长度：那样一个伪造 filename 的超大 multipart
    会先把整个 body 读进内存，20MB 限制在 OOM 之后才生效。
    """
    name = _sanitize_filename(uf.filename or "unnamed")
    ext = Path(name).suffix.lower()
    if ext not in _ALLOWED_EXTS:
        raise HTTPException(status_code=400, detail=f"不支持的文件类型：{ext or '(无扩展名)'}，仅接受源码文件")
    pieces: list[bytes] = []
    total = 0
    while True:
        piece = await uf.read(1 << 20)
        if not piece:
            break
        total += len(piece)
        if total > _MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"{name} 超过单文件 20MB 上限")
        pieces.append(piece)
    if total == 0:
        raise HTTPException(status_code=400, detail="空文件")
    return name, b"".join(pieces)


@app.post("/api/upload")
async def upload_files(files: list[UploadFile] = File(...)) -> dict[str, Any]:
    """接收 1 个或多个源码文件，存到隔离的临时目录，返回可直接用作 target 的路径。

    浏览器不能直接读你电脑上的绝对路径（沙箱限制），所以走上传。
    后端把文件放到 .uploaded/<run_name>/ 下，scan 的 --target 就用这个临时目录。
    扫描结束后后端自动清理。
    """
    if not files:
        raise HTTPException(status_code=400, detail="至少上传 1 个文件")
    if len(files) > 30:
        raise HTTPException(status_code=400, detail="单次最多 30 个文件")

    run_name = "web_up_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    upload_dir = UPLOADS_DIR / run_name
    upload_dir.mkdir(parents=True, exist_ok=True)

    written: list[str] = []
    total = 0
    seen_names: set[str] = set()
    for uf in files:
        name, data = await _read_uploaded(uf)
        # 同名文件去重（浏览器拖目录时常见）
        if name in seen_names:
            stem = Path(name).stem
            ext = Path(name).suffix
            i = 2
            while f"{stem}_{i}{ext}" in seen_names:
                i += 1
            name = f"{stem}_{i}{ext}"
        seen_names.add(name)
        # 累计大小
        if total + len(data) > _MAX_UPLOAD_TOTAL_BYTES:
            shutil.rmtree(upload_dir, ignore_errors=True)
            raise HTTPException(status_code=413, detail=f"累计上传超过 50MB 上限，已清理")
        target = upload_dir / name
        target.write_bytes(data)
        written.append(name)
        total += len(data)

    _cleanup_expired_uploads()
    _AUDIT.append("local", "upload.create", run_name, files=len(written), bytes=total)

    return {
        "upload_id": run_name,
        "target": str(upload_dir),
        "files": written,
        "total_bytes": total,
        "message": f"已存入临时目录，扫描完成后自动清理",
    }


@app.delete("/api/upload/{upload_id}")
def cleanup_upload(upload_id: str) -> dict[str, Any]:
    """手动清理某个上传目录（扫描完成后可删，也会自动删）。"""
    if not _NAME_RE.match(upload_id):
        raise HTTPException(status_code=400, detail="非法 upload_id")
    path = (UPLOADS_DIR / upload_id).resolve()
    if path.parent != UPLOADS_DIR.resolve() or not path.is_dir():
        raise HTTPException(status_code=404, detail="上传目录不存在")
    shutil.rmtree(path, ignore_errors=True)
    _AUDIT.append("local", "upload.delete", upload_id)
    return {"upload_id": upload_id, "cleaned": True}


@app.get("/api/uploads")
def list_uploads() -> dict[str, Any]:
    """列出所有未清理的上传目录（会顺带回收过期目录）。"""
    _cleanup_expired_uploads()
    if not UPLOADS_DIR.is_dir():
        return {"uploads": []}
    uploads = []
    for d in sorted(UPLOADS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if d.is_dir() and _NAME_RE.match(d.name):
            size = sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
            uploads.append({"id": d.name, "files": len(list(d.glob("*"))), "bytes": size})
    return {"uploads": uploads}


# ---------- 只读 API ----------

@app.get("/api/options")
def get_options() -> dict[str, Any]:
    prompts = sorted(p.stem for p in PROMPTS_DIR.glob("*.md")) if PROMPTS_DIR.is_dir() else []
    return {
        "prompts": prompts,
        "providers": list(_PROVIDERS),
        "default_prompt": "code_audit_v5f" if "code_audit_v5f" in prompts else (prompts[0] if prompts else None),
        "default_provider": "ollama",
        "default_config": str(DEFAULT_CONFIG) if DEFAULT_CONFIG.exists() else None,
        "default_target": str(ROOT / "demo_target"),
    }


@app.get("/api/runs")
def list_runs() -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    if RUNS_DIR.is_dir():
        dirs = [d for d in RUNS_DIR.iterdir() if d.is_dir() and _NAME_RE.match(d.name)]
        dirs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
        for d in dirs:
            try:
                manifest = _manifest(d)
                summary = _summary(d)
            except HTTPException:
                manifest, summary = {}, {}
            stats = summary.get("stats") or {}
            runs.append({
                "name": d.name,
                "status": manifest.get("status") or ("ok" if summary else "incomplete"),
                "target": manifest.get("target"),
                "prompt": manifest.get("prompt"),
                "provider": manifest.get("provider"),
                "model": (manifest.get("audit_context") or {}).get("model"),
                "started_at": manifest.get("started_at")
                or datetime.fromtimestamp(d.stat().st_mtime).isoformat(timespec="seconds"),
                "unique_findings": stats.get("unique_findings_count"),
                "total_chunks": stats.get("total_chunks"),
                "has_source": bool(manifest.get("target")),
            })
    return {"runs": runs}


@app.get("/api/runs/{name}")
def run_detail(name: str) -> dict[str, Any]:
    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    manifest = _manifest(run_dir)
    source_reason = None
    if not manifest.get("target"):
        source_reason = "该 run 为旧格式，缺少 run_manifest.json 或 target；重跑可启用源码定位"
    report = ""
    detail_status = manifest.get("status") or ("ok" if summary else "unknown")
    detail_error = manifest.get("error")
    report_path = run_dir / "findings_report.md"
    if report_path.exists():
        report = report_path.read_text(encoding="utf-8", errors="replace")
    review_doc = _load_reviews_doc(run_dir, summary)
    return {
        "name": name,
        "manifest": manifest,
        "stats": summary.get("stats") or {},
        "report_md": report,
        "reviews": review_doc.get("reviews") or {},
        "review_meta": {
            "schema_version": review_doc.get("schema_version"),
            "fingerprint_scheme": review_doc.get("fingerprint_scheme"),
            "evidence_version": review_doc.get("evidence_version"),
            "revision": review_doc.get("revision") or 0,
            "updated_at": review_doc.get("updated_at"),
        },
        "has_source": bool(manifest.get("target")),
        "source_unavailable_reason": source_reason,
        "status": detail_status,
        "error": detail_error,
        "sources": _source_counts(run_dir, summary),
        "metrics": manifest.get("metrics"),
        "source_retention": _source_retention(manifest),
        "benchmark": _read_benchmark(run_dir),
    }


@app.get("/api/runs/{name}/findings")
def run_findings(
    name: str,
    source: str = "model",
    category: str | None = None,
    cwe: str | None = None,
    file: str | None = None,
    confidence: str | None = None,
    verdict: str | None = None,
    status: str | None = None,
    group: str | None = None,
    risk: str | None = None,
    sort: str = "priority",
) -> dict[str, Any]:
    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    review_doc = _load_reviews_doc(run_dir, summary)
    reviews = review_doc.get("reviews") or {}
    evidence_version = review_doc.get("evidence_version") or _evidence_version(summary)
    source_used = (source or "model").lower()
    if source_used not in ("model", "baseline"):
        raise HTTPException(status_code=400, detail="source 只能是 model 或 baseline")
    if source_used == "baseline":
        baseline_items = _baseline_items(run_dir)
        if baseline_items is None:
            raise HTTPException(
                status_code=404,
                detail="该 run 没有基线结果：先运行 scripts/run_baseline.py 生成 baseline_results.jsonl")
        items = [_finding_view(f, reviews, evidence_version) for f in baseline_items]
    else:
        items = [_finding_view(f, reviews, evidence_version)
                 for f in _iter_findings(summary)]
    wanted_status = status or verdict
    if group == "quarantine":
        wanted_groups = {"quarantined", "example_copy"}
    elif group:
        wanted_groups = {group}
    else:
        wanted_groups = None

    def match(item: dict[str, Any]) -> bool:
        if category and item["category"] != category:
            return False
        if cwe and (item["cwe"] or "").upper() != cwe.upper():
            return False
        if confidence and item["confidence"] != confidence:
            return False
        if risk and item["risk"] != risk:
            return False
        if wanted_groups is not None and item["group"] not in wanted_groups:
            return False
        if file and file.lower() not in (item["file"] or "").lower():
            return False
        if wanted_status and _status_of(item["review"]) != wanted_status:
            return False
        return True

    def sort_key(item: dict[str, Any]) -> tuple:
        status_rank = _STATUS_SORT_RANK.get(_status_of(item["review"]), 9)
        risk_rank = _RISK_SORT_RANK.get(item["risk"], 3)
        conf_rank = _CONF_SORT_RANK.get(item["confidence"] or "", 3)
        file_key = item["file"] or ""
        line_key = item["line"] or 0
        if sort == "file":
            return (file_key, line_key, item["id"])
        if sort == "status":
            return (status_rank, item["priority"], file_key, line_key, item["id"])
        if sort == "risk":
            return (risk_rank, conf_rank, file_key, item["category"] or "",
                    status_rank, line_key, item["id"])
        # 默认：审查优先级 → 风险 → 置信度 → 文件 → 类别 → 复核状态 → 行号
        return (item["priority"], risk_rank, conf_rank, file_key,
                item["category"] or "", status_rank, line_key, item["id"])

    matched = [i for i in items if match(i)]
    matched.sort(key=sort_key)
    return {"total": len(matched), "items": matched, "source": source_used,
            "sort": sort if sort in _SORT_POLICIES else "priority"}


# ---------- 源码定位 ----------

@app.get("/api/runs/{name}/source")
def read_source(
    name: str,
    path: str,
    line: int = 1,
    context: int = Query(default=20, ge=0, le=100),
) -> dict[str, Any]:
    run_dir = _run_dir(name)
    manifest = _manifest(run_dir)
    target = manifest.get("target")
    if not target:
        raise HTTPException(status_code=403, detail="该 run 缺少 target，禁止读取源码")
    root = Path(target).resolve()

    # 先做纯字符串层面的形状校验，再碰文件系统。
    # 顺序很关键：对绝对路径直接 resolve(strict=True) 会真的去打开目标——
    # Windows 上 `\\attacker\share\x.py` 会发起 SMB 连接并触发 NTLM 认证，
    # 校验放在 resolve 之后就等于"先泄漏再拒绝"。这里只允许 target 下的相对路径。
    path_text = str(path or "").strip()
    if not path_text:
        raise HTTPException(status_code=400, detail="path 不能为空")
    if path_text.startswith(("\\\\", "\\", "/")) or re.match(r"^[A-Za-z]:", path_text):
        raise HTTPException(status_code=403, detail="只允许 target 内的相对路径")
    candidate = Path(path_text)
    if candidate.is_absolute():
        raise HTTPException(status_code=403, detail="只允许 target 内的相对路径")
    if ".." in candidate.parts:
        raise HTTPException(status_code=403, detail="路径越界，拒绝访问")

    full = root / candidate
    try:
        resolved = full.resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise HTTPException(status_code=404, detail="源码文件不存在") from e
    try:
        resolved.relative_to(root)
    except ValueError as e:
        raise HTTPException(status_code=403, detail="路径越界，拒绝访问") from e
    if not resolved.is_file():
        raise HTTPException(status_code=404, detail="源码文件不存在")
    if resolved.stat().st_size > _MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail="文件过大，拒绝读取")
    if resolved.suffix.lower() not in _SOURCE_READ_EXTS:
        # 只允许回读源码/配置文本：target 可以作为扫描根，但不能变成通用文件浏览器
        raise HTTPException(status_code=400, detail="该文件类型不作为源码展示")

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    focus = max(1, min(line or 1, max(len(lines), 1)))
    start = max(1, focus - context)
    end = min(len(lines), focus + context)
    try:
        rel_path = resolved.relative_to(root).as_posix()
    except ValueError:  # 理论上不会发生（上面已校验越界）
        rel_path = resolved.name
    return {
        "path": str(resolved),
        "rel_path": rel_path,
        "focus_line": focus,
        "total_lines": len(lines),
        "lines": [{"n": n, "text": lines[n - 1]} for n in range(start, end + 1)],
    }


# ---------- 人工复核 ----------

class ReviewBody(BaseModel):
    status: str | None = None
    verdict: str | None = None  # v1 兼容别名，内部转成 status
    reason_tag: str | None = None
    reviewer: str = Field(default="", max_length=100)
    note: str = Field(default="", max_length=2000)
    duplicate_of: str | None = None
    fix_ref: str | None = Field(default=None, max_length=200)
    expected_revision: int | None = None


@app.put("/api/runs/{name}/reviews/{finding_id}")
def put_review(name: str, finding_id: str, body: ReviewBody) -> dict[str, Any]:
    target = body.status or body.verdict
    if target not in _STATUSES:
        raise HTTPException(status_code=400, detail=f"status 必须是 {_STATUSES}")
    if body.reason_tag is not None and body.reason_tag not in _REASON_TAGS:
        raise HTTPException(status_code=400, detail=f"reason_tag 必须是 {_REASON_TAGS}")

    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    findings = {_finding_id(f): f for f in _iter_findings(summary)}
    finding = findings.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="finding 不存在，可能已重新导出")
    if body.duplicate_of and body.duplicate_of not in findings:
        raise HTTPException(status_code=400, detail="duplicate_of 指向的 finding 不存在")
    evidence_version = _evidence_version(summary)

    with _review_lock:
        with _reviews_file_lock(run_dir):
            doc = _load_reviews_doc(run_dir, summary)
            if body.expected_revision is not None and \
                    body.expected_revision != int(doc.get("revision") or 0):
                raise HTTPException(status_code=409, detail={
                    "message": "复核记录已被他人更新，请刷新后重试",
                    "revision": doc.get("revision") or 0,
                })
            reviews = doc.setdefault("reviews", {})
            previous = reviews.get(finding_id)
            current = _status_of(previous)
            if target == "unreviewed" and current == "unreviewed":
                return {"id": finding_id, "review": None,
                        "revision": doc.get("revision") or 0,
                        "status": "unreviewed", "verdict": "unreviewed"}
            allowed = _TRANSITIONS.get(current, {"unreviewed"})
            if target not in allowed:
                raise HTTPException(status_code=409, detail={
                    "message": f"非法状态转移：{current} → {target}",
                    "allowed": sorted(allowed),
                })
            if target in ("false_positive", "need_context") and not body.reason_tag:
                raise HTTPException(
                    status_code=400,
                    detail="标为误报或需补上下文时必须提供 reason_tag")

            now = datetime.now().isoformat(timespec="seconds")
            history = list((previous or {}).get("history") or [])
            history.append({
                "at": now, "from": current, "to": target,
                "reviewer": body.reviewer, "reason_tag": body.reason_tag,
                "note": body.note, "evidence_version": evidence_version,
            })
            record: dict[str, Any] = {
                "status": target,
                "reason_tag": body.reason_tag,
                "reviewer": body.reviewer,
                "note": body.note,
                "created_at": (previous or {}).get("created_at") or now,
                "updated_at": now,
                "evidence_version_at_review": evidence_version,
                "finding_snapshot": _finding_snapshot(finding),
                "history": history,
            }
            if body.duplicate_of:
                record["duplicate_of"] = body.duplicate_of
            if body.fix_ref:
                record["fix_ref"] = body.fix_ref
            reviews[finding_id] = record
            doc["evidence_version"] = evidence_version
            try:
                _save_reviews_doc(run_dir, doc)
            except OSError as e:
                # 不把本地绝对路径回显给前端，只给可操作提示
                _logger.warning("复核写入失败：%s", e)
                raise HTTPException(
                    status_code=503,
                    detail="复核文件写入失败：run 目录不可写，请检查权限") from e
        _AUDIT.append("local", "review.update", name, finding_id=finding_id,
                      status=target, revision=doc["revision"])
    return {"id": finding_id, "review": record, "revision": doc["revision"],
            "status": target, "verdict": target}


@app.get("/api/runs/{name}/review-stats")
def review_stats(name: str) -> dict[str, Any]:
    """复核统计：确认率/误报率/覆盖率/待复核，以及按类别、按文件分布。"""
    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    review_doc = _load_reviews_doc(run_dir, summary)
    reviews = review_doc.get("reviews") or {}
    evidence_version = review_doc.get("evidence_version") or _evidence_version(summary)

    items = [_finding_view(f, reviews, evidence_version)
             for f in _iter_findings(summary)]
    counts = {status: 0 for status in _STATUSES}
    by_category: dict[str, dict[str, Any]] = {}
    by_file: dict[str, dict[str, Any]] = {}
    stale = 0

    def bucket(key: str, table: dict[str, dict[str, Any]]) -> dict[str, Any]:
        entry = table.setdefault(key, {"total": 0, **{s: 0 for s in _STATUSES}})
        entry["total"] += 1
        return entry

    for item in items:
        status = _status_of(item["review"])
        counts[status] += 1
        if (item["review"] or {}).get("stale"):
            stale += 1
        bucket(item["category"] or "unknown", by_category)[status] += 1
        # 文件维度只暴露相对路径，避免泄露本地目录结构
        bucket(_canonical_file(item["file"]) or "(未知文件)", by_file)[status] += 1

    for table in (by_category, by_file):
        for entry in table.values():
            entry["pending"] = entry["unreviewed"] + entry["need_context"]

    total = len(items)
    reviewed = total - counts["unreviewed"]
    decided = (counts["confirmed"] + counts["false_positive"]
               + counts["duplicate"] + counts["fixed"])

    known = {item["id"] for item in items}
    unique_items = [item for item in items if item.get("group") == "unique"]
    unique_pending = sum(
        1 for item in unique_items
        if _status_of(item.get("review")) in ("unreviewed", "need_context"))
    return {
        "run": name,
        "evidence_version": evidence_version,
        "totals": {
            **counts,
            "findings": total,
            "reviewed": reviewed,
            "pending": counts["unreviewed"] + counts["need_context"],
            "unique_total": len(unique_items),
            "unique_pending": unique_pending,
            "orphaned": sum(1 for fid in reviews if fid not in known),
        },
        "rates": {
            "confirm_rate": round(counts["confirmed"] / decided, 4) if decided else None,
            "false_positive_rate": round(counts["false_positive"] / decided, 4) if decided else None,
            "coverage": round(reviewed / total, 4) if total else 0.0,
        },
        "stale": stale,
        "by_category": by_category,
        "by_file": by_file,
    }


@app.get("/api/runs/{name}/quality")
def run_quality(name: str) -> dict[str, Any]:
    """本次运行质量摘要 + 覆盖盲区 + 隔离清单（供报告页与导出对齐）。"""
    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    manifest = _manifest(run_dir)
    review_doc = _load_reviews_doc(run_dir, summary)
    reviews = review_doc.get("reviews") or {}
    evidence_version = review_doc.get("evidence_version") or _evidence_version(summary)
    stats = summary.get("stats") or {}

    items = [_finding_view(f, reviews, evidence_version)
             for f in _iter_findings(summary)]
    known = {item["id"] for item in items}
    counts = {s: 0 for s in _STATUSES}
    for item in items:
        counts[_status_of(item["review"])] += 1
    unique_items = [item for item in items if item.get("group") == "unique"]
    unique_pending = sum(
        1 for item in unique_items
        if _status_of(item.get("review")) in ("unreviewed", "need_context"))
    review_totals = {
        **counts,
        "findings": len(items),
        "reviewed": len(items) - counts["unreviewed"],
        "pending": counts["unreviewed"] + counts["need_context"],
        # "待核验"只应统计真正待核验的可疑点；隔离/照抄示例单独计数
        "unique_total": len(unique_items),
        "unique_pending": unique_pending,
        "orphaned": sum(1 for fid in reviews if fid not in known),
    }

    quality = summary.get("run_quality")
    if quality:
        # 旧 run 的 run_quality 是在 manifest 定稿前生成的：状态/耗时/target 以 manifest 为准
        if manifest.get("status"):
            quality["status"] = manifest["status"]
        if manifest.get("target"):
            quality["target"] = manifest["target"]
        for key in ("started_at", "finished_at"):
            if manifest.get(key):
                quality[key] = manifest[key]
        if not quality.get("duration_s"):
            try:
                start = datetime.fromisoformat(str(manifest.get("started_at")))
                end = datetime.fromisoformat(str(manifest.get("finished_at")))
                quality["duration_s"] = round((end - start).total_seconds(), 1)
            except (TypeError, ValueError):
                pass
    if not quality:
        ctx = manifest.get("audit_context") or {}
        successful = stats.get("successful_chunks") or 0
        prescreened = stats.get("prescreened_chunks") or 0
        quality = {
            "run_id": name,
            "status": manifest.get("status") or "unknown",
            "target": manifest.get("target") or "",
            "started_at": manifest.get("started_at"),
            "finished_at": manifest.get("finished_at"),
            "duration_s": None,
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
                "total": stats.get("total_chunks") or 0,
                "successful": successful,
                "failed": stats.get("failed_chunks") or 0,
                "salvaged": stats.get("salvaged_chunks") or 0,
                "prescreened": prescreened,
                "effective": max(0, successful - prescreened),
            },
            "findings": {
                "raw": stats.get("raw_findings_count") or 0,
                "unique": stats.get("unique_findings_count") or 0,
                "quarantined": stats.get("quarantined_findings_count") or 0,
                "example_copy": stats.get("example_copy_findings_count") or 0,
            },
            "evidence_version": evidence_version,
        }
    quality = {**quality, "review": review_totals,
               "evidence_version": quality.get("evidence_version") or evidence_version}

    def brief(f: dict[str, Any], group: str) -> dict[str, Any]:
        meta = f.get("_chunk_meta") or {}
        verification = (f.get("snippet_verification")
                        or ("example_copy" if group == "example_copy" else "not_found"))
        return {
            "id": _finding_id(f),
            "file": meta.get("file"),
            "line": f.get("_abs_line") or f.get("snippet_line") or f.get("line_hint"),
            "category": f.get("category"),
            "verification": verification,
            "snippet": (f.get("snippet") or "")[:200],
            "group": group,
            "reason": ("照抄 Prompt 示例" if group == "example_copy"
                       else "snippet 不在对应源码切片中"),
        }

    quarantined = [
        brief(f, "quarantined") for f in (summary.get("quarantined_findings") or [])
    ] + [
        brief(f, "example_copy") for f in (summary.get("example_copy_findings") or [])
    ]
    failed = [
        {**row, "error": _public_error(row.get("error"))} if row.get("error") else row
        for row in (stats.get("failed_chunk_list") or [])
    ]
    return {
        "run": name,
        "quality": quality,
        "review_totals": review_totals,
        "skipped": stats.get("prescreened_chunk_list") or [],
        "failed": failed,
        "quarantined": quarantined,
    }


@app.post("/api/runs/{name}/export-report")
def export_report(name: str) -> dict[str, Any]:
    """用 export_findings 的导出器重生成 Markdown/JSON（含最新复核状态）。"""
    run_dir = _run_dir(name)
    audit_path = run_dir / "audit_results.jsonl"
    if not audit_path.exists():
        raise HTTPException(404, "该 run 缺少 audit_results.jsonl，无法导出")
    import export_findings
    try:
        summary = export_findings.export_run(str(audit_path), str(run_dir))
    except (ValueError, OSError) as exc:
        # 不把异常文本/本地路径直接透给前端，详细堆栈只进服务端日志
        _logger.exception("导出报告失败 run=%s", name)
        raise HTTPException(500, "导出失败，请检查该 run 的审计产物后重试") from exc
    stats = summary.get("stats") or {}
    _AUDIT.append("local", "export.report", name)
    return {
        "run": name,
        "generated_at": summary.get("generated_at"),
        "unique_findings": stats.get("unique_findings_count", 0),
        "report": "findings_report.md",
        "summary": "findings_summary.json",
        "evidence_version": (summary.get("run_quality") or {}).get("evidence_version"),
    }


@app.post("/api/runs/{name}/export-reviewed")
def export_reviewed(name: str) -> dict[str, Any]:
    """重新生成按复核状态分区的派生报告（不触碰证据报告与 reviews.json）。"""
    run_dir = _run_dir(name)
    summary = _summary(run_dir)
    review_doc = _load_reviews_doc(run_dir, summary)
    try:
        import export_reviews  # 延迟导入，避免 webapp ↔ 导出器的循环依赖
        result = export_reviews.write_reports(
            summary, review_doc.get("reviews") or {}, run_dir, run_name=name)
    except OSError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"写入分区报告失败：{exc.__class__.__name__}") from exc
    return {"run": name, **result}


# ---------- 扫描任务 ----------

class ScanBody(BaseModel):
    target: str
    prompt: str = "code_audit_v5f"
    provider: str = "ollama"
    config: str | None = None
    skip_benchmark: bool = True
    baseline: bool = True  # 默认同时跑确定性基线，供「模型/规则」双视图
    max_files: int = 0
    max_total_bytes: int = 0
    boundary: bool = False
    upload_id: str | None = None  # 由上传接口返回的临时目录 id；扫描后保留 UPLOAD_TTL_HOURS（默认 24h）


def _cleanup_expired_uploads(ttl_hours: float | None = None) -> list[str]:
    """删除超过 TTL 的上传目录；返回被删的目录名。

    TTL <= 0 表示关闭自动清理。只处理 UPLOADS_DIR 下一层的合法目录名，
    不跟随符号链接，避免误删。
    """
    ttl = UPLOAD_TTL_HOURS if ttl_hours is None else ttl_hours
    if ttl <= 0 or not UPLOADS_DIR.is_dir():
        return []
    cutoff = time.time() - ttl * 3600
    removed: list[str] = []
    for entry in UPLOADS_DIR.iterdir():
        if not entry.is_dir() or entry.is_symlink() or not _NAME_RE.match(entry.name):
            continue
        try:
            if entry.stat().st_mtime >= cutoff:
                continue
        except OSError:
            continue
        shutil.rmtree(entry, ignore_errors=True)
        removed.append(entry.name)
    if removed:
        _logger.info("清理过期上传目录 %d 个：%s", len(removed), ", ".join(removed))
    return removed


def _kill_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                       capture_output=True, text=True)
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            proc.kill()
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _start_next_queued() -> None:
    """出队最老 queued 任务；启动失败/已取消则回滚并继续。无后台线程。"""
    with _scan_lock:
        for job in list(_jobs.values()):
            if (job.get("status") == "running" and job.get("proc") is not None
                    and job["proc"].poll() is None):
                return
        while True:
            row = _STORE.next_queued()
            if row is None:
                return
            if row.get("cancel_requested"):
                _STORE.cancel(row["id"])
                continue
            try:
                payload = json.loads(row.get("payload") or "{}")
            except (TypeError, ValueError):
                payload = {}
            cmd = payload.get("cmd")
            if not isinstance(cmd, list) or not cmd:
                _STORE.finish(row["id"], "failed", error="队列任务缺少启动参数(payload.cmd)，已跳过")
                continue
            run_dir = RUNS_DIR / row["run_name"]
            run_dir.mkdir(parents=True, exist_ok=True)
            log_file = open(run_dir / "web_scan.log", "a", encoding="utf-8")
            kwargs: dict[str, Any] = {"env": {**os.environ, **(payload.get("env") or {})}}
            if os.name != "nt":
                kwargs["start_new_session"] = True
            try:
                proc = subprocess.Popen(cmd, cwd=payload.get("cwd") or str(ROOT),
                                        stdout=log_file, stderr=subprocess.STDOUT, **kwargs)
            except Exception as exc:  # noqa: BLE001
                try:
                    log_file.close()
                except OSError:
                    pass
                _STORE.finish(row["id"], "failed",
                              error=f"队列任务启动失败：{exc.__class__.__name__}")
                continue
            job = {
                "id": row["id"], "run_name": row["run_name"], "run_dir": run_dir,
                "proc": proc, "log": log_file, "status": "running",
                "started_at": datetime.now().isoformat(timespec="seconds"),
                "error": None, "upload_id": payload.get("upload_id"),
                "timeout_s": row.get("timeout_s") or _STORE.default_timeout_s,
            }
            _jobs[row["id"]] = job
            _STORE.start_queued(row["id"], proc.pid)
            _AUDIT.append("local", "scan.dequeue", row["run_name"])
            return


def _job_view(job: dict[str, Any]) -> dict[str, Any]:
    run_dir: Path = job["run_dir"]
    proc: subprocess.Popen | None = job.get("proc")
    status = job["status"]
    finished = False
    if proc is not None:
        returncode = proc.poll()
        if status == "running" and returncode is not None:
            status = "ok" if returncode == 0 else "failed"
            job["status"] = status
            _STORE.finish(job["id"], status, exit_code=returncode)
            job["upload_retained"] = bool(job.get("upload_id"))
            finished = True
        if status == "running":
            timeout_s = job.get("timeout_s") or _STORE.default_timeout_s
            try:
                started = datetime.fromisoformat(job["started_at"])
            except (TypeError, ValueError):
                started = None
            if started and (datetime.now() - started).total_seconds() > timeout_s:
                _kill_process_tree(proc)
                status = "timeout"
                job["status"] = status
                _STORE.expire(job["id"])
                finished = True
    manifest = _read_json(run_dir / "run_manifest.json") or {}
    if manifest.get("status") and status != "running":
        status = manifest["status"]
    if manifest.get("error") and status != "running":
        job["error"] = manifest["error"]
        if job.get("proc") is not None and job["status"] in ("failed", "timeout"):
            _STORE.update(job["id"], error=manifest["error"])

    total = _count_lines(run_dir / "slices.jsonl")
    done, success, failed = _count_jsonl(run_dir / "audit_results.jsonl")
    if (run_dir / "findings_summary.json").exists():
        stage = "export" if status == "running" else "done"
    elif (run_dir / "audit_results.jsonl").exists():
        stage = "audit"
    elif status in ("failed", "stopped", "partial"):
        # 失败时不要继续显示"切片中"：那会让用户以为还在跑
        stage = "failed"
    else:
        stage = "slice"
    if finished:
        _start_next_queued()
    return {
        "job_id": job["id"],
        "run_name": job["run_name"],
        "status": status,
        "stage": stage,
        "total": total,
        "done": done,
        "success": success,
        "failed": failed,
        "percent": round(done / total * 100, 1) if total else 0,
        "started_at": job["started_at"],
        "error": job.get("error") or manifest.get("error"),
    }


def _stored_view(row: dict[str, Any]) -> dict[str, Any]:
    """webapp 重启后从 SQLite 还原任务视图（没有进程句柄）。"""
    run_dir = RUNS_DIR / row["run_name"]
    manifest = _read_json(run_dir / "run_manifest.json") or {}
    status = manifest.get("status") or row["status"]
    total = _count_lines(run_dir / "slices.jsonl")
    done, success, failed = _count_jsonl(run_dir / "audit_results.jsonl")
    if (run_dir / "findings_summary.json").exists():
        stage = "done" if status != "running" else "export"
    elif (run_dir / "audit_results.jsonl").exists():
        stage = "audit"
    elif status in ("failed", "stopped", "partial", "cancelled", "timeout", "interrupted"):
        stage = "failed"
    else:
        stage = "slice"
    return {
        "job_id": row["id"],
        "run_name": row["run_name"],
        "status": status,
        "stage": stage,
        "total": total,
        "done": done,
        "success": success,
        "failed": failed,
        "percent": round(done / total * 100, 1) if total else 0,
        "started_at": row.get("created_at"),
        "error": row.get("error") or manifest.get("error"),
        "restored": True,
    }


@app.get("/api/scans")
def list_scans() -> dict[str, Any]:
    with _scan_lock:
        live = [_job_view(j) for j in _jobs.values()]
    seen = {item["job_id"] for item in live}
    stored = [_stored_view(r) for r in _STORE.list() if r["id"] not in seen]
    return {"jobs": live + stored}


@app.get("/api/scans/{job_id}")
def scan_status(job_id: str) -> dict[str, Any]:
    job = _jobs.get(job_id)
    if job:
        return _job_view(job)
    row = _STORE.get(job_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    return _stored_view(row)


@app.post("/api/scans", status_code=202)
def start_scan(body: ScanBody) -> dict[str, Any]:
    target = Path(body.target).expanduser()
    if not target.is_dir():
        raise HTTPException(status_code=400, detail="target 目录不存在或不可访问")
    try:
        resolved_target = target.resolve()
    except OSError as e:
        raise HTTPException(status_code=400, detail="target 无法解析") from e
    allowed_roots = _allowed_target_roots()
    if not any(resolved_target == root or root in resolved_target.parents
               for root in allowed_roots):
        raise HTTPException(
            status_code=400,
            detail="target 不在允许扫描的目录内。默认只允许 demo_target 与上传目录；"
                   "要扫描其他目录请设置环境变量 AUDIT_ALLOWED_TARGETS（os.pathsep 分隔）",
        )
    if body.provider not in _PROVIDERS:
        raise HTTPException(status_code=400, detail=f"provider 必须是 {_PROVIDERS}")
    if not _NAME_RE.match(body.prompt) or not (PROMPTS_DIR / f"{body.prompt}.md").exists():
        raise HTTPException(status_code=400, detail=f"prompt 不存在：{body.prompt}")

    with _scan_lock:
        busy = any(
            job.get("status") == "running" and job.get("proc") is not None
            and job["proc"].poll() is None for job in list(_jobs.values()))

        # 如果用了上传目录，校验其在 .uploaded/ 下且确实存在
        upload_id = body.upload_id
        if upload_id:
            if not _NAME_RE.match(upload_id):
                raise HTTPException(status_code=400, detail="非法 upload_id")
            upload_dir = (UPLOADS_DIR / upload_id).resolve()
            if upload_dir.parent != UPLOADS_DIR.resolve() or not upload_dir.is_dir():
                raise HTTPException(status_code=400, detail="上传目录不存在或已清理，请重新上传")
            # target 应该等于上传目录（上传接口已返回）
            if Path(body.target).resolve() != upload_dir:
                raise HTTPException(status_code=400, detail="target 与 upload_id 不匹配")

        run_name = "web_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        run_dir = RUNS_DIR / run_name
        suffix = 1
        while run_dir.exists():
            suffix += 1
            run_dir = RUNS_DIR / f"{run_name}_{suffix}"
        run_dir.mkdir(parents=True)

        config = Path(body.config) if body.config else DEFAULT_CONFIG
        cmd = [
            sys.executable, str(RUN_ALL),
            "--target", str(target.resolve()),
            "--prompt", body.prompt,
            "--provider", body.provider,
            "--output-dir", str(run_dir),
        ]
        if config and config.exists():
            cmd += ["--config", str(config)]
        if body.skip_benchmark:
            cmd.append("--skip-benchmark")
        cmd.append("--baseline" if body.baseline else "--no-baseline")
        if body.max_files:
            cmd += ["--max-files", str(body.max_files)]
        if body.max_total_bytes:
            cmd += ["--max-total-bytes", str(body.max_total_bytes)]
        if body.boundary:
            cmd.append("--boundary")

        job_id = uuid.uuid4().hex[:12]
        timeout_s = _STORE.default_timeout_s
        if busy:
            payload = {"cmd": cmd, "cwd": str(ROOT), "upload_id": upload_id,
                       "timeout_s": timeout_s,
                       "env": {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}}
            _STORE.enqueue(job_id, run_dir.name, payload, timeout_s)
            _AUDIT.append("local", "scan.enqueue", run_dir.name,
                          provider=body.provider, target_path=str(target.resolve()))
            return {"job_id": job_id, "run_name": run_dir.name, "queued": True}

        log_file = open(run_dir / "web_scan.log", "w", encoding="utf-8")
        popen_kwargs: dict[str, Any] = {
            # 子进程固定 UTF-8：中文 Windows 下 run_all/benchmark 的 emoji 输出
            # 会以 cp936 编码写日志，重定向时抛 UnicodeEncodeError，扫描直接失败。
            "env": {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"},
        }
        if os.name != "nt":
            # POSIX 下放入独立进程组，停止时能一并结束 run_all 派生的子步骤
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(
            cmd, cwd=str(ROOT), stdout=log_file, stderr=subprocess.STDOUT,
            **popen_kwargs,
        )
        job = {
            "id": job_id,
            "run_name": run_dir.name,
            "run_dir": run_dir,
            "proc": proc,
            "log": log_file,
            "status": "running",
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "error": None,
            "upload_id": upload_id,
            "timeout_s": timeout_s,
        }
        _jobs[job["id"]] = job
        _STORE.create(job["id"], run_dir.name)
        _STORE.update(job["id"], pid=proc.pid)
    _AUDIT.append("local", "scan.start", run_dir.name,
                  provider=body.provider, target_path=str(target.resolve()))
    return {"job_id": job["id"], "run_name": job["run_name"], "queued": False}


@app.post("/api/scans/{job_id}/stop", status_code=202)
def stop_scan(job_id: str) -> dict[str, Any]:
    job = _jobs.get(job_id)
    if job is None:
        row = _STORE.get(job_id)
        if not row:
            raise HTTPException(status_code=404, detail="任务不存在")
        if not _STORE.request_cancel(job_id):
            return {"job_id": job_id, "status": row["status"], "run_name": row["run_name"]}
        _STORE.cancel(job_id)
        return {"job_id": job_id, "status": "cancelled", "run_name": row["run_name"]}
    _kill_process_tree(job["proc"])
    job["status"] = "stopped"
    _STORE.cancel(job_id)
    _AUDIT.append("local", "scan.cancel", job.get("run_name") or job_id)
    return {"job_id": job_id, "status": "stopped", "run_name": job["run_name"]}


_EXPERIMENTS = [
    {"title": "demo：规则 vs mock", "conclusion": "规则 F1 91.7 vs mock 71.4",
     "sample": "单行模式型真值", "rerun": "py -3.11 scripts/run_all.py --provider mock --with-baseline"},
    {"title": "letta 真实代码", "conclusion": "规则 TP 11 / FP 0；可达性只覆盖 2/11",
     "sample": "39 条真值", "rerun": "py -3.11 docs/studies/letta-holdout/evaluate.py"},
    {"title": "CVE-2025-6101", "conclusion": "补 eval( 规则后 2/2；7B/13B 均 0/2",
     "sample": "真实 CVE 代码", "rerun": "py -3.11 scripts/run_baseline.py --slices docs/studies/cve-2025-6101/slices.jsonl"},
    {"title": "研判通道（已关闭）", "conclusion": "13B AUC 0.5；良性 no 0/15",
     "sample": "21 条标注 lead", "rerun": "py -3.11 docs/studies/triage-decision/evaluate.py"},
    {"title": "path/ssrf", "conclusion": "规则 Precision 11.4%（线索级）",
     "sample": "35 条人工标注", "rerun": "py -3.11 docs/studies/letta-holdout/evaluate.py --restrict-to-truth-sites"},
    {"title": "Go/Java 可达性", "conclusion": "50 条真值：37/37、13/13、0 误报",
     "sample": "chi + spring-petclinic", "rerun": "py -3.11 docs/studies/go-java-holdout/evaluate.py"},
]


@app.get("/api/experiments")
def experiments() -> dict[str, Any]:
    """只读的实验结论卡片；数字必须能在 docs/studies 复跑。"""
    return {"cards": _EXPERIMENTS}


@app.get("/api/audit")
def read_audit(limit: int = Query(default=100, ge=1, le=1000),
               target: str | None = None) -> dict[str, Any]:
    entries = _AUDIT.tail(limit)
    if target:
        entries = [e for e in entries if e.get("target") == target]
    return {"entries": entries, "chain_ok": _AUDIT.verify()}


# ---------- 静态页面 ----------

@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
