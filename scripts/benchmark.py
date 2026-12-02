"""
benchmark.py —— 安全基准评测（v2）。

用途：用已知真值集（故意埋的坑 + 真实负例）给某次 run 的结果打分，
输出可量化指标，便于对比不同模型 / Prompt / 参数的效果。

指标：
  1. 解析成功率：成功解析 JSON 的切片数 / 总切片数
  2. 召回率 Recall = TP / 真值中「漏洞」条数
  3. 精确率 Precision = TP / (TP + FP)：AI 标记里真正命中真值的比例
  4. F1：Recall 与 Precision 的调和平均；另输出分类别/分语言/分难度指标
  5. 负例：expected=silent 的安全代码被误报的比例（越低越好）
  6. 统计不确定性：Wilson 95% 置信区间；可选 bootstrap 重采样
  7. 速度（可选）：首 token 延迟 TTFT + 生成吞吐 tokens/s

匹配口径 v2（默认）：
  - 真值可带 anchor（规范化片段 / 正则），anchor 命中即 TP，行号只作兜底；
  - category_set 与标记类别取交集，兼容一个位置多种漏洞分类；
  - 无 anchor 时退回「同文件 + 类别 + 行号容差 + snippet 覆盖真值行」；
  - 同文件同片段的多条标记聚合为一条（categories 取并集），不按类别拆分母；
  - expected=silent 的真值不参与召回，只统计误报（negatives.safe_flagged）。

匹配口径 v1：保留历史行为（类别严格相等 + LINE_WINDOW + snippet 覆盖），
仅用于横向对比旧基线；报告会显式打印所用口径。

用法：
  py scripts/benchmark.py --results experiments/runs/<时间戳>/audit_results.jsonl
  py scripts/benchmark.py --results ... --match-policy v1        # 旧口径基线
  py scripts/benchmark.py --results ... --json-out metrics.json # 指标落盘
  py scripts/benchmark.py --results ... --bootstrap 200          # 自助重采样 CI
  py scripts/benchmark.py --results ... --split holdout          # 只评留出集
  py scripts/benchmark.py --results ... --group-adjacent         # 相邻真值组口径
  py scripts/benchmark.py --results ... --measure-speed          # 额外测推理速度
  py scripts/benchmark.py --results ... --truth-only             # 只打印真值清单
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import sys
import time
from pathlib import Path

import click
import requests

try:  # 作为包使用（pip install -e . / python -m scripts.x）
    from ._console import force_console_safe
except ImportError:  # 直接 python scripts/x.py
    from _console import force_console_safe


# ============================================================================
# 真值清单：demo_target 里故意埋的可疑点（带行号、标准类别、描述）
# 这是基准的「标准答案」，AI 命中这些才算真阳性（TP）。
# difficulty 为项目维护者粗粒度分层：L1 明显模式（硬编码/明文传输/弱哈希），
# L2 需结合可控输入与上下文（注入/反序列化/路径穿越/SSRF）；当前 demo 仅覆盖 L1-L2。
# expected=silent 为安全写法负例，被标记即计入误报（FP）。
# 新增字段（id/anchor/category_set/difficulty/cross_file/expected/tolerance/
# group_id/lang/split）均可选，缺省时由 normalize_truth_item 自动补齐。
# ============================================================================
GROUND_TRUTH: list[dict] = [
    # ---------- auth/login.py ----------
    {"file": "demo_target/auth/login.py", "line": 10, "category": "hardcoded_secret",
     "desc": "硬编码密码 DB_PASSWORD", "difficulty": "L1"},
    {"file": "demo_target/auth/login.py", "line": 11, "category": "weak_transport",
     "desc": "API_ENDPOINT 使用 http://", "difficulty": "L1"},
    {"file": "demo_target/auth/login.py", "line": 20, "category": "sql_injection",
     "desc": "SELECT 语句字符串拼接", "difficulty": "L2"},
    {"file": "demo_target/auth/login.py", "line": 39, "category": "sql_injection",
     "desc": "INSERT 语句字符串拼接", "difficulty": "L2"},
    {"file": "demo_target/auth/login.py", "line": 29, "category": "weak_crypto",
     "desc": "hashlib.md5 用于密码校验", "difficulty": "L1"},
    # ---------- api/payment.py ----------
    {"file": "demo_target/api/payment.py", "line": 9, "category": "hardcoded_secret",
     "desc": "硬编码 STRIPE_API_KEY", "difficulty": "L1"},
    {"file": "demo_target/api/payment.py", "line": 10, "category": "weak_transport",
     "desc": "WEBHOOK_URL 使用 http://", "difficulty": "L1"},
    {"file": "demo_target/api/payment.py", "line": 17, "category": "command_injection",
     "desc": "eval + subprocess shell=True", "difficulty": "L2"},
    {"file": "demo_target/api/payment.py", "line": 25, "category": "command_injection",
     "desc": "subprocess.call(shell=True) 用户可控", "difficulty": "L2"},
    {"file": "demo_target/api/payment.py", "line": 32, "category": "weak_transport",
     "desc": "支付网关使用 http://", "difficulty": "L1"},
    # ---------- core/crypto.py ----------
    {"file": "demo_target/core/crypto.py", "line": 14, "category": "insecure_deserialization",
     "desc": "pickle.loads 反序列化", "difficulty": "L2"},
    {"file": "demo_target/core/crypto.py", "line": 20, "category": "insecure_deserialization",
     "desc": "yaml.load 未指定 SafeLoader", "difficulty": "L2"},
    {"file": "demo_target/core/crypto.py", "line": 26, "category": "weak_crypto",
     "desc": "hashlib.sha1", "difficulty": "L1"},
    {"file": "demo_target/core/crypto.py", "line": 32, "category": "weak_crypto",
     "desc": "hashlib.md5", "difficulty": "L1"},
    # ---------- utils/file_io.py ----------
    {"file": "demo_target/utils/file_io.py", "line": 13, "category": "path_traversal",
     "desc": "open() 路径未清洗（filename 可控）", "difficulty": "L2"},
    {"file": "demo_target/utils/file_io.py", "line": 21, "category": "path_traversal",
     "desc": "open() 用户可控路径（user_path）", "difficulty": "L2"},
    # ---------- internal/service/insecure.go（Go 样例）----------
    {"file": "demo_target/internal/service/insecure.go", "line": 21, "category": "command_injection",
     "desc": "exec.Command 拼接用户输入到 shell -c", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 29, "category": "command_injection",
     "desc": "syscall.Exec 用户可控替换进程", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 35, "category": "sql_injection",
     "desc": "db.QueryRow 字符串拼接", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 45, "category": "path_traversal",
     "desc": "ReadFile 用户可控路径", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 50, "category": "path_traversal",
     "desc": "目录拼接未清洗", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 56, "category": "path_traversal",
     "desc": "os.Remove 用户可控路径", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 62, "category": "ssrf",
     "desc": "http.Get 用户可控 URL", "difficulty": "L2"},
    {"file": "demo_target/internal/service/insecure.go", "line": 68, "category": "weak_transport",
     "desc": "明文 http:// URL", "difficulty": "L1"},
    # ---------- com/example/demo/InsecureHandler.java（Java 样例）----------
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 19, "category": "command_injection",
     "desc": "Runtime.exec 拼接用户输入", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 25, "category": "command_injection",
     "desc": "ProcessBuilder 带用户可控参数", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 34, "category": "insecure_deserialization",
     "desc": "ObjectInputStream.readObject 可执行代码", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 41, "category": "insecure_deserialization",
     "desc": "XMLDecoder.readObject 可执行代码", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 51, "category": "sql_injection",
     "desc": "Statement.executeQuery 字符串拼接", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 60, "category": "sql_injection",
     "desc": "PreparedStatement 字符串拼接（即使 PS 也注入）", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 69, "category": "ssrf",
     "desc": "new URL 用户可控", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 77, "category": "weak_transport",
     "desc": "明文 http:// URL", "difficulty": "L1"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 85, "category": "path_traversal",
     "desc": "FileInputStream 用户可控路径", "difficulty": "L2"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 97, "category": "hardcoded_secret",
     "desc": "硬编码数据库密码", "difficulty": "L1"},
    {"file": "demo_target/com/example/demo/InsecureHandler.java", "line": 98, "category": "hardcoded_secret",
     "desc": "硬编码 API Key", "difficulty": "L1"},    # ---------- safe/safe_patterns.py（安全写法负例：expected=silent，被报即误报）----------
    {"file": "demo_target/safe/safe_patterns.py", "line": 16, "category": "command_injection",
     "desc": "subprocess 列表参数 + shell=False", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 21, "category": "insecure_deserialization",
     "desc": "yaml.safe_load 显式安全加载器", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 26, "category": "sql_injection",
     "desc": "cursor.execute 参数化查询", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 31, "category": "ssrf",
     "desc": "requests.get 带超时且由调用方约束目标", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 36, "category": "weak_crypto",
     "desc": "secrets.compare_digest 常数时间比较", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 41, "category": "weak_crypto",
     "desc": "hashlib.sha256 完整性校验", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 46, "category": "path_traversal",
     "desc": "open 使用服务端常量路径拼接", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 51, "category": "xss",
     "desc": "html.escape 输出转义", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 56, "category": "weak_crypto",
     "desc": "hmac-sha256 消息签名", "expected": "silent", "difficulty": "L1"},
    {"file": "demo_target/safe/safe_patterns.py", "line": 61, "category": "path_traversal",
     "desc": "realpath + 前缀校验阻止目录逃逸", "expected": "silent", "difficulty": "L1"},
]


# 行号匹配窗口：AI 的 line_hint 在此范围内即认为命中同一真值
# 小模型行号估计普遍偏差 3~9 行，窗口设 10 避免把真实命中误判为漏报
LINE_WINDOW = 10
DEFAULT_TOLERANCE = LINE_WINDOW
# 同片段只有行距不超过该窗口才视为切片重叠造成的重复（与切片重叠 20 行一致）
BENCH_MERGE_LINE_WINDOW = 20

# 相邻真值自动成组的最大行距（仅在 --group-adjacent 且未显式给 group_id 时使用）
GROUP_ADJACENT_GAP = 3

MATCH_POLICIES = ("v1", "v2")
EXPECTED_KINDS = ("vuln", "silent")
DIFFICULTY_LEVELS = ("L1", "L2", "L3", "L4")
UNSPECIFIED = "unspecified"

_LANG_BY_EXT = {
    ".py": "python", ".go": "go", ".java": "java",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".rb": "ruby", ".php": "php", ".cs": "csharp",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".rs": "rust", ".kt": "kotlin", ".swift": "swift", ".scala": "scala",
}


# ============================================================================
# 类别 / 路径 / 语言归一化
# ============================================================================
def normalize_category(raw: str) -> str:
    c = (raw or "").lower()
    if "sql" in c:
        return "sql_injection"
    if "xss" in c:
        return "xss"
    if "ssrf" in c:
        return "ssrf"
    if "traversal" in c or "路径" in c or "path" in c:
        return "path_traversal"
    if "deserial" in c or "反序列化" in c or "pickle" in c or "yaml" in c:
        return "insecure_deserialization"
    if "command" in c or "eval" in c or "shell" in c or "命令" in c:
        return "command_injection"
    if "crypto" in c or "md5" in c or "sha1" in c or "sha-1" in c or "哈希" in c or "弱加密" in c:
        return "weak_crypto"
    if "secret" in c or "硬编码" in c or "password" in c or "密钥" in c or "api_key" in c or "api-key" in c:
        return "hardcoded_secret"
    if "transport" in c or "http://" in c or "明文" in c or "弱传输" in c:
        return "weak_transport"
    if "denial" in c or "dos" in c:
        return "denial_of_service"
    return c  # 无法归一，原样返回


def normalize_file_path(raw: str) -> str:
    """把绝对路径或不同格式的相对路径，统一归到 demo_target/ 为前缀的相对格式。

    slice_source.py 输出绝对路径还是相对路径取决于 --target 传什么；
    GROUND_TRUTH 统一用 demo_target/xxx.py 格式，这里做归一化避免 file 匹配全 miss。
    """
    s = (raw or "").replace("\\", "/")
    marker = "/demo_target/"
    idx = s.rfind(marker)
    if idx >= 0:
        return "demo_target/" + s[idx + len(marker):]
    if s.startswith("demo_target/"):
        return s
    # 兜底：最后两段
    parts = s.split("/")
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return s


def file_language(path: str) -> str:
    """按文件后缀判断语言，用于分语言指标。"""
    return _LANG_BY_EXT.get(Path(str(path)).suffix.lower(), "other")


# ============================================================================
# 真值规范化：向后兼容旧字段，新字段缺省时补默认值
# ============================================================================
def _as_category_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for item in value:
        cat = normalize_category(str(item))
        if cat and cat not in out:
            out.append(cat)
    return out


def normalize_truth_item(item: dict, index: int = 1) -> dict:
    """把一条真值规范化成 v2 结构；旧格式 file/line/category/desc 直接可用。

    校验：file 必填；line 必须为正整数（除非给了 anchor）；
    category 或 category_set 至少给一个。
    """
    if not isinstance(item, dict):
        raise ValueError(f"真值第 {index} 项不是对象")

    file_raw = str(item.get("file") or "")
    if not file_raw:
        raise ValueError(f"真值第 {index} 项必须包含 file、整数 line、category")
    file = normalize_file_path(file_raw)

    anchor = item.get("anchor")
    anchor = str(anchor).strip() if anchor not in (None, "") else None

    line_raw = item.get("line")
    try:
        line = int(line_raw) if line_raw not in (None, "") else 0
    except (TypeError, ValueError) as e:
        raise ValueError(f"真值第 {index} 项必须包含 file、整数 line、category") from e
    if line <= 0 and not anchor:
        raise ValueError(f"真值第 {index} 项 line 必须大于 0")
    if line < 0:
        raise ValueError(f"真值第 {index} 项 line 必须大于 0")

    cats = _as_category_list(item.get("category_set")) or _as_category_list(item.get("category"))
    if not cats:
        raise ValueError(f"真值第 {index} 项必须包含 file、整数 line、category")

    expected = str(item.get("expected") or "vuln").lower()
    if expected not in EXPECTED_KINDS:
        raise ValueError(f"真值第 {index} 项 expected 只能是 vuln 或 silent")

    difficulty = str(item.get("difficulty") or UNSPECIFIED)
    if difficulty not in DIFFICULTY_LEVELS and difficulty != UNSPECIFIED:
        raise ValueError(f"真值第 {index} 项 difficulty 只能是 L1-L4 或 {UNSPECIFIED}")

    tol_raw = item.get("tolerance")
    try:
        tolerance = DEFAULT_TOLERANCE if tol_raw in (None, "") else int(tol_raw)
    except (TypeError, ValueError) as e:
        raise ValueError(f"真值第 {index} 项 tolerance 必须是整数") from e
    if tolerance < 0:
        raise ValueError(f"真值第 {index} 项 tolerance 不能为负")

    group_id = item.get("group_id")
    group_id = str(group_id) if group_id not in (None, "") else None

    return {
        "id": str(item.get("id") or f"T{index:03d}"),
        "file": file,
        "line": line,
        "anchor": anchor,
        "category": cats[0],
        "category_set": cats,
        "expected": expected,
        "difficulty": difficulty,
        "cross_file": bool(item.get("cross_file", False)),
        "tolerance": tolerance,
        "group_id": group_id,
        "lang": str(item.get("lang") or file_language(file)),
        "split": str(item.get("split") or "dev"),
        "desc": str(item.get("desc") or ""),
    }


def load_ground_truth(path: str | None = None) -> list[dict]:
    """加载真值。默认使用内置 demo_target；外部文件支持 JSON/YAML。

    格式为 [{"file": "...", "line": 20, "category": "sql_injection", "desc": "..."}]，
    也接受顶层 {"ground_truth": [...]}；v2 字段见模块 docstring。
    """
    if not path:
        return [normalize_truth_item(dict(x), i) for i, x in enumerate(GROUND_TRUTH, 1)]

    truth_path = Path(path)
    text = truth_path.read_text(encoding="utf-8")
    if truth_path.suffix.lower() in (".yaml", ".yml"):
        import yaml
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("ground_truth")
    if not isinstance(data, list):
        raise ValueError("真值文件必须是数组，或包含 ground_truth 数组的对象")

    return [normalize_truth_item(item, i) for i, item in enumerate(data, 1)]


def compute_truth_version(truth: list[dict]) -> str:
    """真值集指纹：同一份真值无论顺序如何调整，版本号保持一致，便于报告对账。"""
    payload = json.dumps(truth, ensure_ascii=False, sort_keys=True)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:12]


# ============================================================================
# 打分逻辑
# ============================================================================
def _extract_findings(parsed: dict) -> list[dict]:
    """兼容 code_audit(findings) 和 vulnerability_conjecture(conjectures) 两种结构。"""
    if not parsed:
        return []
    out = []
    for f in parsed.get("findings", []):
        if isinstance(f, dict):
            out.append(f)
    for c in parsed.get("conjectures", []):
        if not isinstance(c, dict):
            continue
        # 猜想结构：vuln_class 当作 category
        out.append({
            "category": c.get("vuln_class", ""),
            "line_hint": (parsed.get("target") or {}).get("line_start", 0),
            "reason": c.get("attack_entry", ""),
        })
    return out


def _best_line(f: dict) -> int:
    """优先消费 run_audit.py 已回填的绝对行号，退化到模型 hint。

    run_audit.py 在 snippet 校验通过后会把真实源码位置写入 snippet_line 或 _abs_line，
    这比模型自己猜的 line_hint 可靠得多——直接读 line_hint 会系统性低估 TP、高估 FP。
    """
    for key in ("_abs_line", "snippet_line", "line_hint"):
        v = f.get(key)
        if isinstance(v, int) and v > 0:
            return v
    return 0


def _snippet_covers(f: dict, gt_line: int) -> bool:
    """标记的摘录区间是否真的覆盖了真值行。

    只靠行窗口（LINE_WINDOW）会把「同文件、同类别、相隔不到 10 行的另一处」误判为命中，
    典型如一个函数里报了 eval、另一个函数里的 os.system 被顺带记成 TP。
    要求 snippet 的行区间 [snippet_line, snippet_line + 行数 - 1] 覆盖真值行才算命中。
    拿不到 snippet_line 时退回纯行窗口（不额外惩罚没有回填行号的老数据）。
    """
    start = f.get("snippet_line")
    if not isinstance(start, int) or start <= 0:
        return True
    n = len((f.get("snippet") or "").splitlines()) or 1
    return start <= gt_line <= start + n - 1


def _canonical_snippet(raw: dict) -> str:
    """摘录规范化：折叠空白，用于去重与 anchor 匹配。"""
    return re.sub(r"\s+", " ", str(raw.get("snippet") or "")).strip()


def _anchor_matches(anchor: str, raw: dict) -> bool:
    """anchor 按正则匹配摘录（匹配不上正则时退化为不区分大小写的字面包含）。"""
    text = _canonical_snippet(raw)
    if not text:
        text = re.sub(r"\s+", " ", str(raw.get("reason") or "")).strip()
    if not text:
        return False
    try:
        return re.search(anchor, text, re.IGNORECASE) is not None
    except re.error:
        return re.sub(r"\s+", " ", anchor).strip().lower() in text.lower()


def _merge_findings(items: list[dict], policy: str) -> list[dict]:
    """把 AI 标记整理成评测单元。

    v1：按 (文件, 类别, 摘录, 行号) 去重，一条标记一个类别；
    v2：按 (文件, 规范化摘录) 聚类，同片段多类别收敛为一条（categories 取并集），
        摘录为空时退化为 (文件, 类别, 行号)。同一片段只有在行距
        ≤ BENCH_MERGE_LINE_WINDOW 时才视为切片重叠重复；文件中不同位置的
        相同代码保持独立评测单元，避免 FP 被少算。
    """
    if policy == "v1":
        seen = set()
        out = []
        for it in items:
            key = (it["file"], it["category"], _canonical_snippet(it["raw"]), it["line_hint"])
            if key in seen:
                continue
            seen.add(key)
            out.append(_make_finding(it["file"], [it["category"]], [it["line_hint"]], [it["raw"]]))
        return out

    clusters_by_key: dict[tuple, list[dict]] = {}
    order: list[tuple] = []
    for it in items:
        snip = _canonical_snippet(it["raw"])
        key = ("s", it["file"], snip) if snip else ("l", it["file"], it["category"], it["line_hint"])
        clusters = clusters_by_key.setdefault(key, [])
        if key not in order:
            order.append(key)
        line = it["line_hint"]
        for g in clusters:
            other = g["lines"][0] if g["lines"] else 0
            # 任一行号缺失时保持旧行为（合并），避免丢失跨切片的同片段重复
            if not snip or not line or not other or abs(line - other) <= BENCH_MERGE_LINE_WINDOW:
                if it["category"] not in g["categories"]:
                    g["categories"].append(it["category"])
                if line > 0 and line not in g["lines"]:
                    g["lines"].append(line)
                g["raws"].append(it["raw"])
                break
        else:
            clusters.append({
                "file": it["file"],
                "categories": [it["category"]],
                "lines": [line] if line > 0 else [],
                "raws": [it["raw"]],
            })
    return [
        _make_finding(g["file"], g["categories"], g["lines"], g["raws"])
        for key in order for g in clusters_by_key[key]
    ]


def _make_finding(file: str, categories: list[str], lines: list[int], raws: list[dict]) -> dict:
    cats = sorted(set(categories))
    valid_lines = sorted({ln for ln in lines if ln > 0})
    return {
        "file": file,
        "category": cats[0],
        "categories": set(cats),
        "line_hint": valid_lines[0] if valid_lines else 0,
        "lines": valid_lines,
        "raw": raws[0],
        "raws": raws,
        "lang": file_language(file),
    }


def _min_line_distance(gt: dict, af: dict) -> int:
    if not af["lines"]:
        return 10 ** 6
    return min(abs(ln - gt["line"]) for ln in af["lines"])


def _rank_candidate(gt: dict, af: dict, policy: str):
    """返回 (匹配优先级, 行距)；None 表示不匹配。

    v1：类别严格相等 + 摘录覆盖 + 行窗口；
    v2：类别交集 + (anchor 命中，优先级 0) 或 (摘录覆盖，优先级 1)；
        anchor 命中不受行号容差限制，行号只作兜底。
    """
    if af["file"] != gt["file"]:
        return None

    if policy == "v1":
        if gt["category"] not in af["categories"]:
            return None
        if not any(_snippet_covers(r, gt["line"]) for r in af["raws"]):
            return None
        dist = abs(af["line_hint"] - gt["line"]) if gt["line"] else 10 ** 6
        if dist > LINE_WINDOW:
            return None
        return (1, dist)

    if not (set(gt["category_set"]) & af["categories"]):
        return None
    if gt["anchor"] and any(_anchor_matches(gt["anchor"], r) for r in af["raws"]):
        return (0, _min_line_distance(gt, af))
    if not gt["line"]:
        return None
    if not any(_snippet_covers(r, gt["line"]) for r in af["raws"]):
        return None
    dist = _min_line_distance(gt, af)
    if dist > gt["tolerance"]:
        return None
    return (1, dist)


def _hits_location(gt: dict, af: dict) -> bool:
    """负例判定：只看位置是否被报（不看类别），报了就算误报。"""
    if af["file"] != gt["file"]:
        return False
    if gt["anchor"] and any(_anchor_matches(gt["anchor"], r) for r in af["raws"]):
        return True
    if not gt["line"]:
        return False
    if not any(_snippet_covers(r, gt["line"]) for r in af["raws"]):
        return False
    return _min_line_distance(gt, af) <= gt["tolerance"]


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float]:
    """Wilson 95% 置信区间，小样本下比 Wald 区间稳健。"""
    if total <= 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def _bootstrap_interval(flags: list[int], n_boot: int, rng: random.Random) -> list[float] | None:
    """对 0/1 序列做百分位 bootstrap，返回 [2.5%, 97.5%]。

    全 0 / 全 1 序列的 bootstrap 分布是退化的（每次都抽到同一个值），会给出
    [1.0, 1.0] 这种"零宽度区间"，比 Wilson 还自信。这种情形直接退回 Wilson，
    避免把"4/4 全中居然有 100% 把握"的错觉写进报告。
    """
    if not flags or n_boot <= 0:
        return None
    n = len(flags)
    if len(set(flags)) <= 1:
        return wilson_interval(sum(flags), n)
    samples = []
    for _ in range(n_boot):
        k = sum(flags[rng.randrange(n)] for _ in range(n))
        samples.append(k / n)
    samples.sort()
    lo = samples[int(0.025 * n_boot)]
    hi = samples[min(n_boot - 1, int(0.975 * n_boot))]
    return [round(lo, 4), round(hi, 4)]


def _bootstrap_f1(truth_flags: list[int], precision_flags: list[int],
                  n_boot: int, rng: random.Random) -> list[float] | None:
    """F1 的 bootstrap 区间：分别重采样召回与精确率，再逐次合成 F1。

    F1 是 R 与 P 的非线性组合，不能由两者的区间推出区间，必须逐次重算。
    """
    if not truth_flags or not precision_flags or n_boot <= 0:
        return None
    if len(set(truth_flags)) <= 1 and len(set(precision_flags)) <= 1:
        return None
    nt, nf = len(truth_flags), len(precision_flags)
    samples = []
    for _ in range(n_boot):
        r = sum(truth_flags[rng.randrange(nt)] for _ in range(nt)) / nt
        p = sum(precision_flags[rng.randrange(nf)] for _ in range(nf)) / nf
        samples.append(2 * p * r / (p + r) if p + r else 0.0)
    samples.sort()
    lo = samples[int(0.025 * n_boot)]
    hi = samples[min(n_boot - 1, int(0.975 * n_boot))]
    return [round(lo, 4), round(hi, 4)]


def _group_recall(truth: list[dict], vuln_idx: list[int], truth_hit: list[bool]) -> dict:
    """相邻真值组口径：一个组里任意一条命中即认为该组被覆盖。

    显式 group_id 优先；没有 group_id 的同文件同类别相邻真值（行距 <= GROUP_ADJACENT_GAP）
    自动成组。仅统计成员数 >= 2 的组，避免与严格口径完全重合。
    """
    explicit: dict[str, list[int]] = {}
    auto: list[int] = []
    for i in vuln_idx:
        gid = truth[i]["group_id"]
        if gid:
            explicit.setdefault(gid, []).append(i)
        else:
            auto.append(i)

    auto.sort(key=lambda i: (truth[i]["file"], tuple(truth[i]["category_set"]), truth[i]["line"]))
    auto_groups: list[list[int]] = []
    current: list[int] = []
    for i in auto:
        t = truth[i]
        if current:
            prev = truth[current[-1]]
            same = (
                prev["file"] == t["file"]
                and prev["category_set"] == t["category_set"]
                and prev["line"] > 0 and t["line"] > 0
                and t["line"] - prev["line"] <= GROUP_ADJACENT_GAP
            )
            if same:
                current.append(i)
                continue
        if current:
            auto_groups.append(current)
        current = [i]
    if current:
        auto_groups.append(current)

    groups = [g for g in list(explicit.values()) + auto_groups if len(g) >= 2]
    covered = sum(1 for g in groups if any(truth_hit[i] for i in g))
    return {
        "groups": len(groups),
        "covered_groups": covered,
        "recall": covered / len(groups) if groups else 0.0,
        "adjacent_truths": sum(len(g) for g in groups),
    }


def evaluate(results_path: str,
             ground_truth: list[dict] | None = None,
             *,
             match_policy: str = "v2",
             group_adjacent: bool = False,
             bootstrap: int = 0,
             split: str | None = None,
             seed: int = 42) -> dict:
    """对一份审计结果 JSONL 打分，返回总体及分类别/语言/难度指标。"""
    if match_policy not in MATCH_POLICIES:
        raise ValueError(f"match_policy 只能是 {MATCH_POLICIES}")

    raw_truth = ground_truth if ground_truth is not None else GROUND_TRUTH
    truth_all = [normalize_truth_item(dict(x), i) for i, x in enumerate(raw_truth, 1)]
    truth_version = compute_truth_version(truth_all)

    truth = truth_all
    if split:
        truth = [t for t in truth_all if t["split"] == split]

    results = []
    with open(results_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                results.append(json.loads(line))

    total = len(results)
    prescreened = sum(1 for r in results if r.get("prescreened"))
    model_results = [r for r in results if not r.get("prescreened")]
    model_total = len(model_results)
    success = sum(1 for r in model_results if r.get("success"))
    parse_success_rate = success / model_total if model_total else 0.0
    coverage_rate = model_total / total if total else 0.0

    # 收集所有 AI 标记（带所属文件、归一化类别、行号）
    ai_findings = []
    quarantined_excluded = 0
    for r in results:
        if not r.get("success"):
            continue
        file = normalize_file_path(r.get("chunk_meta", {}).get("file", ""))
        for f in _extract_findings(r.get("parsed")):
            # snippet 未通过源码校验的标记已被 export 隔离，benchmark 同样不能计入
            if f.get("snippet_verified") is False:
                quarantined_excluded += 1
                continue
            ai_findings.append({
                "file": file,
                "category": normalize_category(f.get("category", "")),
                "line_hint": _best_line(f),
                "raw": f,
            })

    findings = _merge_findings(ai_findings, match_policy)

    vuln_idx = [i for i, t in enumerate(truth) if t["expected"] == "vuln"]
    silent_idx = [i for i, t in enumerate(truth) if t["expected"] == "silent"]

    truth_hit = [False] * len(truth)
    ai_used = [False] * len(findings)
    ai_tp = [False] * len(findings)

    # 漏洞真值做一对一最近匹配
    tp = 0
    for ti in vuln_idx:
        best_rank = None
        best_ai = -1
        for ai, af in enumerate(findings):
            if ai_used[ai]:
                continue
            rank = _rank_candidate(truth[ti], af, match_policy)
            if rank is None:
                continue
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_ai = ai
        if best_ai >= 0:
            truth_hit[ti] = True
            ai_used[best_ai] = True
            ai_tp[best_ai] = True
            tp += 1

    # 负例：安全代码位置被任何类别报到即记为 safe_flagged
    safe_flagged = 0
    flagged_findings = 0
    negative_details = []
    for ti in silent_idx:
        hits = []
        for ai, af in enumerate(findings):
            if ai_used[ai]:
                continue
            if _hits_location(truth[ti], af):
                ai_used[ai] = True
                hits.append(ai)
        if hits:
            safe_flagged += 1
            flagged_findings += len(hits)
            for ai in hits:
                af = findings[ai]
                negative_details.append({
                    "truth": truth[ti],
                    "finding": {
                        "file": af["file"],
                        "line": af["line_hint"],
                        "categories": sorted(af["categories"]),
                    },
                })

    fn = len(vuln_idx) - tp
    # FP = 所有未命中漏洞真值的 AI 标记；silent 负例位置被报到同样算误报
    fp = len(findings) - tp
    recall = tp / len(vuln_idx) if vuln_idx else 0.0
    precision_denom = tp + fp
    precision = tp / precision_denom if precision_denom else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    # ---- 真值可审性：把"没送审"和"审了没找到"分开 ----
    # 预筛跳过、切片边界没覆盖到的真值，其 FN 不是模型漏报，而是流程从未给过机会。
    # 不算这一层，Recall 会把两者混为一谈，也无法解释"为什么某类召回是 0"。
    chunk_cover: dict[str, list[tuple[int, int, bool]]] = {}
    for r in results:
        meta = r.get("chunk_meta") or {}
        key = normalize_file_path(str(meta.get("file") or ""))
        chunk_cover.setdefault(key, []).append((
            int(meta.get("line_start") or 0), int(meta.get("line_end") or 0),
            bool(r.get("prescreened")),
        ))

    def _coverage_state(t: dict) -> str:
        line = int(t.get("line") or 0)
        if not line:
            return "unknown"  # anchor-only 真值无法用行号判定覆盖
        covering = [c for c in chunk_cover.get(t["file"], []) if c[0] <= line <= c[1]]
        if not covering:
            return "no_chunk"
        return "prescreened" if all(c[2] for c in covering) else "audited"

    coverage = {i: _coverage_state(truth[i]) for i in vuln_idx}
    audited_idx = [i for i in vuln_idx if coverage[i] in ("audited", "unknown")]
    prescreened_only_idx = [i for i in vuln_idx if coverage[i] == "prescreened"]
    no_chunk_idx = [i for i in vuln_idx if coverage[i] == "no_chunk"]
    audited_hits = sum(1 for i in audited_idx if truth_hit[i])
    recall_ceiling = len(audited_idx) / len(vuln_idx) if vuln_idx else 0.0
    recall_at_audited = audited_hits / len(audited_idx) if audited_idx else 0.0

    # 漏报/误报明细
    misses = [truth[i] for i in vuln_idx if not truth_hit[i]]
    false_positives = [
        {
            "file": af["file"],
            "category": af["category"],
            "categories": sorted(af["categories"]),
            "line_hint": af["line_hint"],
            "raw": af["raw"],
        }
        for ai, af in enumerate(findings) if not ai_tp[ai]
    ]

    # 相邻真值挤占：某条标记的摘录其实覆盖了这条漏报真值，但已被另一条更近的真值先行占用。
    # 这不是检测失败（代码报到了），只是评测的「一标记一真值」假设在密集真值文件上不成立。
    # 只做标注，不改 TP/FN 口径，保证 Recall = TP / 真值总数 数学自洽。
    shadow_hits = []
    for i in vuln_idx:
        if truth_hit[i]:
            continue
        gt = truth[i]
        for ai, af in enumerate(findings):
            if _rank_candidate(gt, af, match_policy) is None:
                continue
            shadow_hits.append({
                "truth": gt,
                "covered_by": {"line": af["line_hint"], "used_by_other_truth": ai_used[ai]},
            })
            break

    # 分类别指标：TP/FN 看真值侧（多类别真值在每个类别各记一次），FP 看未命中漏洞真值的 AI 侧
    categories = sorted(
        {c for i in vuln_idx for c in truth[i]["category_set"]}
        | {c for af in findings for c in af["categories"]}
    )
    per_category = {}
    for cat in categories:
        gt_indices = [i for i in vuln_idx if cat in truth[i]["category_set"]]
        cat_tp = sum(1 for i in gt_indices if truth_hit[i])
        cat_fn = len(gt_indices) - cat_tp
        cat_fp = sum(1 for ai, af in enumerate(findings) if not ai_tp[ai] and cat in af["categories"])
        cat_recall = cat_tp / (cat_tp + cat_fn) if cat_tp + cat_fn else 0.0
        cat_precision = cat_tp / (cat_tp + cat_fp) if cat_tp + cat_fp else 0.0
        cat_f1 = (2 * cat_precision * cat_recall / (cat_precision + cat_recall)
                  if cat_precision + cat_recall else 0.0)
        per_category[cat] = {
            "tp": cat_tp, "fp": cat_fp, "fn": cat_fn,
            "recall": cat_recall, "precision": cat_precision, "f1": cat_f1,
        }

    # 分语言指标
    languages = sorted({truth[i]["lang"] for i in vuln_idx} | {af["lang"] for af in findings})
    per_language = {}
    for lang in languages:
        gt_indices = [i for i in vuln_idx if truth[i]["lang"] == lang]
        lang_tp = sum(1 for i in gt_indices if truth_hit[i])
        lang_fn = len(gt_indices) - lang_tp
        lang_fp = sum(1 for ai, af in enumerate(findings) if not ai_tp[ai] and af["lang"] == lang)
        per_language[lang] = {
            "tp": lang_tp, "fp": lang_fp, "fn": lang_fn,
            "recall": lang_tp / (lang_tp + lang_fn) if lang_tp + lang_fn else 0.0,
            "precision": lang_tp / (lang_tp + lang_fp) if lang_tp + lang_fp else 0.0,
        }

    # 分难度指标（只统计漏洞真值；FP 无法可靠归因到难度，故不输出）
    per_difficulty = {}
    for level in sorted({truth[i]["difficulty"] for i in vuln_idx}):
        gt_indices = [i for i in vuln_idx if truth[i]["difficulty"] == level]
        diff_tp = sum(1 for i in gt_indices if truth_hit[i])
        per_difficulty[level] = {
            "total": len(gt_indices),
            "tp": diff_tp,
            "fn": len(gt_indices) - diff_tp,
            "recall": diff_tp / len(gt_indices) if gt_indices else 0.0,
        }

    # 跨文件真值
    cross_idx = [i for i in vuln_idx if truth[i]["cross_file"]]
    cross_tp = sum(1 for i in cross_idx if truth_hit[i])
    cross_file = {
        "total": len(cross_idx),
        "tp": cross_tp,
        "fn": len(cross_idx) - cross_tp,
        "recall": cross_tp / len(cross_idx) if cross_idx else 0.0,
    }

    negatives = {
        "total": len(silent_idx),
        "safe_flagged": safe_flagged,
        "flagged_findings": flagged_findings,
        "safe_flagged_rate": safe_flagged / len(silent_idx) if silent_idx else 0.0,
        "details": negative_details,
    }

    group_recall = _group_recall(truth, vuln_idx, truth_hit) if group_adjacent else None

    recall_ci = wilson_interval(tp, len(vuln_idx))
    precision_ci = wilson_interval(tp, precision_denom)

    # 隔离标记（snippet 未通过源码校验）默认不进 TP/FP 口径，这会让"越爱编的模型
    # 精确率越高"。单列一个 fabrication_rate 和一个"把隔离也算误报"的敏感性精确率，
    # 让读者自己判断这个模型到底是在检测还是在编造。
    quarantine_denom = len(findings) + quarantined_excluded
    fabrication_rate = (quarantined_excluded / quarantine_denom) if quarantine_denom else 0.0
    precision_with_quarantine = (
        tp / (precision_denom + quarantined_excluded) if (precision_denom + quarantined_excluded) else 0.0
    )

    bootstrap_result = None
    if bootstrap and bootstrap > 0:
        rng = random.Random(seed)
        truth_flags = [1 if truth_hit[i] else 0 for i in vuln_idx]
        precision_flags = [
            1 if ai_tp[i] else 0
            for i in range(len(findings))
        ]
        bootstrap_result = {
            "n": int(bootstrap),
            "recall": _bootstrap_interval(truth_flags, bootstrap, rng),
            "precision": _bootstrap_interval(precision_flags, bootstrap, rng),
            "f1": _bootstrap_f1(truth_flags, precision_flags, bootstrap, rng),
        }

    return {
        "match_policy": match_policy,
        "truth_version": truth_version,
        "split": split or "all",
        "total_chunks": total,
        "prescreened_chunks": prescreened,
        "model_audited_chunks": model_total,
        "coverage_rate": coverage_rate,
        "success_chunks": success,
        "parse_success_rate": parse_success_rate,
        "ai_findings_count": len(findings),
        "quarantined_excluded": quarantined_excluded,
        "fabrication_rate": fabrication_rate,
        "precision_with_quarantine": precision_with_quarantine,
        "ground_truth_count": len(truth),
        "vuln_truth_count": len(vuln_idx),
        "negative_truth_count": len(silent_idx),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "truth_audited": len(audited_idx),
        "truth_prescreened_only": len(prescreened_only_idx),
        "truth_no_chunk": len(no_chunk_idx),
        "recall_ceiling": recall_ceiling,
        "recall_at_audited": recall_at_audited,
        "unaudited_truths": [
            {"file": truth[i]["file"], "line": truth[i]["line"],
             "category": truth[i]["category"], "state": coverage[i]}
            for i in vuln_idx if coverage[i] in ("prescreened", "no_chunk")
        ],
        "recall_ci": recall_ci,
        "precision_ci": precision_ci,
        "bootstrap": bootstrap_result,
        "per_category": per_category,
        "per_language": per_language,
        "per_difficulty": per_difficulty,
        "cross_file": cross_file,
        "negatives": negatives,
        "group_recall": group_recall,
        "misses": misses,
        "false_positives": false_positives,
        "shadow_hits": shadow_hits,
        "truth_hit": truth_hit,
    }


# ============================================================================
# 速度测量（可选）：发一次流式请求，测 TTFT 和 tokens/s
# ============================================================================
def measure_inference_speed(host: str, model: str) -> dict:
    url = f"{host.rstrip('/')}/api/chat"
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "用一句话解释什么是 SQL 注入。"}],
        "stream": True,
        "options": {"num_predict": 128, "temperature": 0.1},
    }
    ttft = None
    first_token_time = None
    t0 = time.time()
    with requests.post(url, json=payload, stream=True, timeout=300) as resp:
        resp.raise_for_status()
        eval_count = 0
        for raw_line in resp.iter_lines(decode_unicode=True):
            if not raw_line:
                continue
            try:
                data = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if data.get("message", {}).get("content"):
                if first_token_time is None:
                    first_token_time = time.time()
                    ttft = first_token_time - t0
                eval_count = data.get("eval_count") or eval_count
            if data.get("done"):
                total = time.time() - t0
                # done chunk 带最终统计：eval_count（生成 token 数）、eval_duration（纳秒）
                eval_count = data.get("eval_count") or eval_count
                eval_duration = data.get("eval_duration") or 0
                break
        else:
            total = time.time() - t0
            eval_duration = 0

    tokens = eval_count or 0
    # 优先用 Ollama 官方的 eval_duration（纯生成耗时）；没有则用 wall-clock 估算
    gen_seconds = eval_duration / 1e9 if eval_duration else (
        (total - ttft) if (ttft and total > ttft) else total
    )
    tokens_per_sec = tokens / gen_seconds if gen_seconds > 0 else 0.0
    return {
        "ttft_seconds": round(ttft, 3) if ttft else None,
        "total_seconds": round(total, 2),
        "generated_tokens": tokens,
        "tokens_per_second": round(tokens_per_sec, 2),
    }


# ============================================================================
# 报告输出
# ============================================================================
def _fmt_ci(ci: list[float] | None) -> str:
    if not ci:
        return "-"
    return f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"


def print_truth_only(ground_truth: list[dict] | None = None):
    truth = ground_truth if ground_truth is not None else load_ground_truth()
    click.echo(f"# 真值清单（共 {len(truth)} 处；版本 {compute_truth_version(truth)}）\n")
    click.echo(f"{'ID':<6} {'文件':<34} {'行':>5}  {'类别':<26} {'难度':<11} 期望  描述")
    click.echo("-" * 118)
    for gt in truth:
        loc = str(gt["line"]) if gt["line"] else "(anchor)"
        cats = ",".join(gt["category_set"])
        click.echo(
            f"{gt['id']:<6} {gt['file']:<34} {loc:>5}  {cats:<26} "
            f"{gt['difficulty']:<11} {gt['expected']:<4}  {gt['desc']}"
        )


def mcnemar_exact(only_a: int, only_b: int) -> float:
    """McNemar 精确检验（双侧）p 值。

    比较两个系统在**同一批真值**上的逐条命中差异：只看不一致的配对
    （只有 A 命中 / 只有 B 命中），零假设是二者各占一半。样本小时用精确
    二项分布，不要用卡方近似。
    """
    n = only_a + only_b
    if n == 0:
        return 1.0
    k = min(only_a, only_b)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def compare_runs(results_a: str, results_b: str, truth: list[dict],
                 match_policy: str = "v2") -> dict:
    """成对比较两份结果文件：逐真值命中差异 + McNemar p 值。"""
    # 传入的真值可能还是"裸"格式（只有 file/line/category），先规范化，避免 expected 缺失
    truth = [normalize_truth_item(dict(t), i) for i, t in enumerate(truth, 1)]
    metrics_a = evaluate(results_a, truth, match_policy=match_policy)
    metrics_b = evaluate(results_b, truth, match_policy=match_policy)
    vuln_indices = [i for i, t in enumerate(truth) if t["expected"] == "vuln"]
    both = only_a = only_b = neither = 0
    for i in vuln_indices:
        hit_a = bool(metrics_a["truth_hit"][i])
        hit_b = bool(metrics_b["truth_hit"][i])
        if hit_a and hit_b:
            both += 1
        elif hit_a:
            only_a += 1
        elif hit_b:
            only_b += 1
        else:
            neither += 1
    return {
        "truth_total": len(vuln_indices),
        "both_hit": both,
        "only_a": only_a,
        "only_b": only_b,
        "neither": neither,
        "mcnemar_p": round(mcnemar_exact(only_a, only_b), 4),
        "a": {"tp": metrics_a["tp"], "fp": metrics_a["fp"], "fn": metrics_a["fn"],
              "recall": metrics_a["recall"], "precision": metrics_a["precision"],
              "f1": metrics_a["f1"]},
        "b": {"tp": metrics_b["tp"], "fp": metrics_b["fp"], "fn": metrics_b["fn"],
              "recall": metrics_b["recall"], "precision": metrics_b["precision"],
              "f1": metrics_b["f1"]},
    }


def print_comparison(comparison: dict, path_a: str, path_b: str) -> None:
    a, b = comparison["a"], comparison["b"]
    click.echo("\n## 10. 成对比较（同一批真值）")
    click.echo(f"  A：{path_a}")
    click.echo(f"  B：{path_b}")
    click.echo(f"  {'':<10}{'TP':>5}{'FP':>5}{'FN':>5}{'Recall':>9}{'Precision':>11}{'F1':>8}")
    click.echo(f"  {'A':<10}{a['tp']:>5}{a['fp']:>5}{a['fn']:>5}"
               f"{a['recall'] * 100:>8.1f}%{a['precision'] * 100:>10.1f}%{a['f1'] * 100:>7.1f}%")
    click.echo(f"  {'B':<10}{b['tp']:>5}{b['fp']:>5}{b['fn']:>5}"
               f"{b['recall'] * 100:>8.1f}%{b['precision'] * 100:>10.1f}%{b['f1'] * 100:>7.1f}%")
    click.echo(f"  逐条配对：都命中 {comparison['both_hit']} / 仅A {comparison['only_a']} / "
               f"仅B {comparison['only_b']} / 都不中 {comparison['neither']}"
               f"（漏洞真值 {comparison['truth_total']} 条）")
    p = comparison["mcnemar_p"]
    verdict = "差异显著（p<0.05）" if p < 0.05 else "差异不显著，不能宣称谁更好"
    click.echo(f"  McNemar 精确检验：p={p} —— {verdict}")


def read_audit_context(results_path: str) -> dict | None:
    """读取审计行里的 provider/model/prompt 指纹，用于报告头标注"测的是谁"。

    没有这一步时，一份 mock 结果的报告和一份 13B 真实 LLM 的报告长得一模一样，
    很容易被当成"模型成绩"引用。
    """
    try:
        with open(results_path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ctx = json.loads(line).get("audit_context")
                except json.JSONDecodeError:
                    continue
                if ctx:
                    return ctx
    except OSError:
        return None
    return None


def print_report(metrics: dict, results_path: str, audit_context: dict | None = None):
    ctx = audit_context or {}
    provider = ctx.get("provider") or "unknown"
    model = ctx.get("model") or "-"
    prompt = ctx.get("prompt") or "-"
    prompt_sha = (ctx.get("prompt_sha256") or "")[:12] or "-"

    click.echo("=" * 70)
    click.echo(f" 质量度量基线报告")
    click.echo(f" 结果文件：{results_path}")
    click.echo(f" 被测系统：provider={provider} · model={model} · prompt={prompt}"
               f" (sha {prompt_sha})")
    numeric = {k: v for k, v in ctx.items()
               if k in ("temperature", "num_ctx", "num_predict", "max_tokens")}
    if numeric:
        click.echo(" 生成参数：" + " · ".join(f"{k}={v}" for k, v in numeric.items()))
    click.echo(f" 匹配口径：{metrics['match_policy']}   真值版本：{metrics['truth_version']}"
               f"   切分：{metrics.get('split') or 'all'}")
    click.echo("=" * 70)
    if provider == "mock":
        click.echo("\n[!] 本次结果来自 mock provider（本地正则启发式，不是 LLM）。")
        click.echo("    这些数字只反映规则覆盖率与流水线正确性，不能当成模型检测能力。")
    click.echo("\n[提示] 内置真值全部来自 demo_target 且 split=dev，与 prompt 调优同源、"
               "无 holdout；\n       指标只用于同集回归对比，不代表通用准确率。")

    click.echo("\n## 1. 解析成功率")
    click.echo(f"  总切片：{metrics['total_chunks']}")
    click.echo(f"  预筛跳过（未送模型）：{metrics['prescreened_chunks']}")
    click.echo(f"  送模型审计：{metrics['model_audited_chunks']}")
    click.echo(f"  成功解析：{metrics['success_chunks']}")
    click.echo(f"  解析失败：{max(0, metrics['model_audited_chunks'] - metrics['success_chunks'])}")
    click.echo(f"  解析成功率：{metrics['parse_success_rate'] * 100:.1f}%  (成功 / 送模型)")
    click.echo(f"  有效审计覆盖率：{metrics['coverage_rate'] * 100:.1f}%  (送模型 / 总切片)")
    if not metrics["model_audited_chunks"]:
        click.echo("  提示：本次没有任何切片送模型，解析成功率不可用；"
                   "请检查预筛规则是否过严。")

    click.echo("\n## 2. 真值命中")
    click.echo(f"  真值总数：{metrics['ground_truth_count']}"
               f"（漏洞 {metrics['vuln_truth_count']} / 负例 {metrics['negative_truth_count']}）")
    if not metrics["negative_truth_count"]:
        click.echo("  提示：本真值集无 silent 负例，负例误报指标不可用；"
                   "Precision 只基于漏洞真值命中计算。")
    else:
        click.echo(f"  提示：silent 负例仅 {metrics['negative_truth_count']} 条，"
                   f"误报率估计不稳定（仅供方向性参考）；"
                   f"Recall 只按 {metrics['vuln_truth_count']} 条漏洞真值计算；"
                   f"负例位置被报到会同时计入 FP。")
    click.echo(f"  AI 标记总数：{metrics['ai_findings_count']}")
    if metrics.get("quarantined_excluded"):
        click.echo(f"  已排除隔离标记：{metrics['quarantined_excluded']}（snippet 未通过源码校验）")
        click.echo(f"  编造率 fabrication_rate：{metrics.get('fabrication_rate', 0) * 100:.1f}%"
                   f"（隔离 / (隔离 + 计入指标)）")
    click.echo(f"  真阳性 TP（命中真值）：{metrics['tp']}")
    click.echo(f"  假阴性 FN（漏报）：{metrics['fn']}")
    click.echo(f"  假阳性 FP（误报）：{metrics['fp']}")
    click.echo(f"  真值可审性：送审 {metrics['truth_audited']} 条 / "
               f"仅预筛跳过 {metrics['truth_prescreened_only']} 条 / "
               f"切片未覆盖 {metrics['truth_no_chunk']} 条")
    click.echo(f"  Recall ceiling（切片+预筛允许的召回上限）：{metrics['recall_ceiling'] * 100:.1f}%"
               f"    Recall@audited（只算真被审过的真值）：{metrics['recall_at_audited'] * 100:.1f}%")
    if metrics["truth_prescreened_only"] or metrics["truth_no_chunk"]:
        click.echo("  提示：后两类的 FN 不是模型漏报，而是流程没给模型机会——"
                   "先修预筛规则/切片边界，再谈模型强弱。")
    click.echo(f"  召回率 Recall：{metrics['recall'] * 100:.1f}%  (TP / 漏洞真值数)"
               f"  95% CI {_fmt_ci(metrics.get('recall_ci'))}")
    click.echo(f"  精确率 Precision：{metrics['precision'] * 100:.1f}%  (TP / (TP+FP))"
               f"  95% CI {_fmt_ci(metrics.get('precision_ci'))}")
    boot = metrics.get("bootstrap")
    f1_ci = (boot or {}).get("f1")
    click.echo(f"  F1：{metrics['f1'] * 100:.1f}%"
               + (f"  95% CI {_fmt_ci(f1_ci)}（bootstrap n={boot['n']}）" if f1_ci else
                  "  （F1 无解析区间；加 --bootstrap 200 可得）"))
    if metrics.get("quarantined_excluded"):
        click.echo(f"  敏感性：把隔离标记也算误报时 Precision={metrics.get('precision_with_quarantine', 0) * 100:.1f}%"
                   f"（越低说明输出里编造成分越多；隔离默认不进 TP/FP 口径）")
    if boot:
        click.echo(f"  Bootstrap（n={boot['n']}）：Recall {_fmt_ci(boot['recall'])}"
                   f"  Precision {_fmt_ci(boot['precision'])}")
    if metrics.get("shadow_hits"):
        click.echo(f"  其中相邻真值挤占：{len(metrics['shadow_hits'])} 条"
                   f"（同一条标记覆盖了多条相邻真值，非检测失败）")

    if metrics.get("per_category"):
        click.echo("\n## 3. 分类别指标")
        click.echo(f"  {'类别':<28} {'TP':>3} {'FP':>3} {'FN':>3} {'Recall':>8} {'Precision':>10} {'F1':>7}")
        for cat, m in metrics["per_category"].items():
            click.echo(
                f"  {cat:<28} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3}"
                f" {m['recall'] * 100:>7.1f}% {m['precision'] * 100:>9.1f}% {m['f1'] * 100:>6.1f}%"
            )

    if metrics.get("per_language"):
        click.echo("\n## 4. 分语言指标")
        click.echo(f"  {'语言':<14} {'TP':>3} {'FP':>3} {'FN':>3} {'Recall':>8} {'Precision':>10}")
        for lang, m in metrics["per_language"].items():
            click.echo(
                f"  {lang:<14} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3}"
                f" {m['recall'] * 100:>7.1f}% {m['precision'] * 100:>9.1f}%"
            )

    if metrics.get("per_difficulty"):
        click.echo("\n## 5. 分难度指标")
        if set(metrics["per_difficulty"]) == {UNSPECIFIED}:
            click.echo("  提示：真值未分层（difficulty=unspecified），分难度指标仅一条，"
                       "不代表难度覆盖。")
        click.echo(f"  {'难度':<14} {'真值':>4} {'TP':>3} {'FN':>3} {'Recall':>8}")
        for level, m in metrics["per_difficulty"].items():
            click.echo(
                f"  {level:<14} {m['total']:>4} {m['tp']:>3} {m['fn']:>3}"
                f" {m['recall'] * 100:>7.1f}%"
            )

    neg = metrics.get("negatives") or {}
    if neg.get("total"):
        click.echo("\n## 6. 负例（安全代码不该被报）")
        click.echo(f"  负例总数：{neg['total']}")
        click.echo(f"  被误报：{neg['safe_flagged']}"
                   f"（{neg['safe_flagged_rate'] * 100:.1f}%，越低越好）")
        if neg.get("details"):
            click.echo("  误报负例明细（前 10 条）：")
            for d in neg["details"][:10]:
                t = d["truth"]
                f = d["finding"]
                loc = t["line"] or t["anchor"]
                click.echo(f"    ✗ {t['file']}:{loc}  [{t['desc']}] 被 {f['file']}:{f['line']}"
                           f" [{','.join(f['categories'])}] 报到")

    cross = metrics.get("cross_file") or {}
    if cross.get("total"):
        click.echo("\n## 7. 跨文件真值")
        click.echo(f"  跨文件真值：{cross['total']}  TP：{cross['tp']}  FN：{cross['fn']}"
                   f"  Recall：{cross['recall'] * 100:.1f}%")

    group = metrics.get("group_recall")
    if group is not None:
        click.echo("\n## 8. 相邻真值组口径（--group-adjacent）")
        click.echo(f"  相邻真值组：{group['groups']}（覆盖 {group['adjacent_truths']} 条真值）")
        click.echo(f"  组召回：{group['recall'] * 100:.1f}%"
                   f"  ({group['covered_groups']}/{group['groups']}，严格口径仍以 Recall 为准)")

    if metrics["misses"]:
        click.echo("\n  漏报明细（真值未被命中）：")
        shadow_lines = {(s["truth"]["file"], s["truth"]["line"]) for s in metrics.get("shadow_hits", [])}
        for m in metrics["misses"]:
            tag = ""
            if (m["file"], m["line"]) in shadow_lines:
                tag = "  ← 相邻真值挤占（同一条标记已覆盖，评测侧未计入）"
            loc = m["line"] if m["line"] else m["anchor"]
            click.echo(f"    ✗ {m['file']}:{loc}  [{m['category']}] {m['desc']}{tag}")

    if metrics["false_positives"]:
        click.echo(f"\n  误报明细（AI 标记未命中真值，前 15 条）：")
        for fp in metrics["false_positives"][:15]:
            r = fp["raw"]
            snippet = str(r.get("snippet") or r.get("reason") or "")[:50].replace("\n", " ")
            cats = ",".join(fp.get("categories") or [fp["category"]])
            click.echo(f"    ✗ {fp['file']}:{fp['line_hint']}  [{cats}] {snippet}")

    click.echo("\n  提示：召回率看「该抓的抓到没」，精确率看「噪音多不多」。")
    click.echo("  小模型通常召回尚可但精确率低（误报多），需人工复核。")


@click.command()
@click.option("--results", "-r", required=True, type=click.Path(exists=True, dir_okay=False),
              help="审计结果 JSONL（run_audit.py 的输出）")
@click.option("--match-policy", type=click.Choice(MATCH_POLICIES), default="v2", show_default=True,
              help="真值匹配口径：v2 默认（anchor/category_set/负例），v1 为历史基线")
@click.option("--split", default=None,
              help="只评测 split 字段等于该值的真值（默认全部）")
@click.option("--json-out", default=None, type=click.Path(dir_okay=False),
              help="把指标写成 JSON 文件")
@click.option("--bootstrap", default=0, show_default=True, type=int,
              help="自助重采样次数（0 关闭；建议 >=200）")
@click.option("--group-adjacent", is_flag=True, default=False,
              help="额外输出相邻真值的组口径召回（严格口径仍为主）")
@click.option("--measure-speed", is_flag=True, default=False,
              help="额外发一次请求测推理速度（TTFT + tokens/s）")
@click.option("--host", default="http://localhost:11434", show_default=True,
              help="Ollama 服务地址（仅 --measure-speed 时用）")
@click.option("--model", default="codellama:13b", show_default=True,
              help="测速用的模型（仅 --measure-speed 时用）")
@click.option("--ground-truth", default=None, type=click.Path(exists=True, dir_okay=False),
              help="外部真值 JSON/YAML：数组或 {ground_truth: [...]}，字段 file/line/category/desc（v2 可选字段见文档）")
@click.option("--truth-only", is_flag=True, default=False,
              help="只打印真值清单，不打分")
@click.option("--compare-with", default=None, type=click.Path(exists=True, dir_okay=False),
              help="与另一份结果文件做逐真值配对比较（McNemar 精确检验），用于判断差异是否显著")
def main(results: str, match_policy: str, split: str | None, json_out: str | None,
         bootstrap: int, group_adjacent: bool, measure_speed: bool, host: str, model: str,
         ground_truth: str | None, truth_only: bool, compare_with: str | None):
    """对 AI 协查结果做质量度量基线。"""
    force_console_safe()
    try:
        truth = load_ground_truth(ground_truth)
    except (ValueError, json.JSONDecodeError) as e:
        raise click.ClickException(f"真值文件无效：{e}") from e
    if split:
        available = sorted({t["split"] for t in truth})
        if not any(t["split"] == split for t in truth):
            raise click.ClickException(
                f"--split {split} 在真值集中无样本；可用 split：{', '.join(available)}")
    if truth_only:
        print_truth_only(truth)
        return

    metrics = evaluate(
        results, truth,
        match_policy=match_policy,
        group_adjacent=group_adjacent,
        bootstrap=bootstrap,
        split=split,
    )
    audit_context = read_audit_context(results)
    if audit_context:
        metrics["audit_context"] = audit_context
    print_report(metrics, results, audit_context)

    if compare_with:
        try:
            comparison = compare_runs(results, compare_with, truth, match_policy)
        except (ValueError, OSError) as exc:
            raise click.ClickException(f"成对比较失败：{exc}") from exc
        print_comparison(comparison, results, compare_with)
        if json_out:
            metrics["paired_comparison"] = comparison

    if json_out:
        Path(json_out).write_text(
            json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
        click.echo(f"\n指标已写入：{json_out}")

    if measure_speed:
        click.echo("\n## 9. 推理速度（单次采样，仅供参考）")
        try:
            spd = measure_inference_speed(host, model)
            click.echo(f"  模型：{model}")
            if spd["ttft_seconds"] is not None:
                click.echo(f"  首 token 延迟 TTFT：{spd['ttft_seconds']}s")
            click.echo(f"  生成耗时：{spd['total_seconds']}s")
            click.echo(f"  生成 tokens：{spd['generated_tokens']}")
            click.echo(f"  生成吞吐：{spd['tokens_per_second']} tokens/s")
        except Exception as e:
            click.echo(f"  测速失败：{e}", err=True)


if __name__ == "__main__":
    main()