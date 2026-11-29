"""
run_audit.py —— 把切片喂给 AI 模型，输出审计结果

支持两种 provider：
- ollama：本地模型，通过 HTTP API（默认 http://localhost:11434）
- claude：Anthropic Claude API，通过官方 messages endpoint

输入：JSONL（slice_source.py 的输出）
输出：JSONL（每行一个审计结果）
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import click
import requests
from tqdm import tqdm


# ---------- Mock 启发式匹配规则（仅用于演示，非真实 LLM 输出） ----------
MOCK_RULES: list[tuple[str, str, str, str]] = [
    # (regex, category, cwe, reason)
    (r"\beval\s*\(", "command_injection", "CWE-95", "发现 eval() 调用，需确认是否有用户可控输入"),
    (r"\bexec\s*\(", "command_injection", "CWE-95", "发现 exec() 调用，需确认是否有用户可控输入"),
    (r"subprocess\.(Popen|call|run)", "command_injection", "CWE-78", "subprocess 调用，需检查 shell=True 或列表拼接"),
    (r"os\.system\s*\(", "command_injection", "CWE-78", "os.system() 直接执行 shell 命令"),
    (r"SELECT\s+.*\+", "sql_injection", "CWE-89", "SQL 语句通过 + 字符串拼接构造，可能有注入风险"),
    (r"INSERT\s+.*\+", "sql_injection", "CWE-89", "SQL 语句通过 + 字符串拼接构造，可能有注入风险"),
    (r"UPDATE\s+.*\+", "sql_injection", "CWE-89", "SQL 语句通过 + 字符串拼接构造，可能有注入风险"),
    (r"password\s*=\s*[\"'][^\"']+[\"']", "hardcoded_secret", "CWE-798", "疑似硬编码密码常量"),
    (r"api[_-]?key\s*=\s*[\"'][a-zA-Z0-9_\-]{16,}[\"']", "hardcoded_secret", "CWE-798", "疑似硬编码 API Key"),
    (r"http://", "weak_transport", "CWE-319", "使用 HTTP 而非 HTTPS 传输"),
    (r"open\s*\(\s*[\"'][^\"']+[\"']\s*\)", "path_traversal", "CWE-22", "open() 打开文件，需确认路径是否经过清洗"),
    (r"pickle\.loads", "insecure_deserialization", "CWE-502", "pickle.loads 反序列化不可信输入可能 RCE"),
    (r"yaml\.load\s*\(\s*[^,\)]+\)", "insecure_deserialization", "CWE-502", "yaml.load 未指定 Loader=yaml.SafeLoader"),
    (r"hashlib\.md5\s*\(", "weak_crypto", "CWE-327", "MD5 不应用于安全相关目的"),
    (r"hashlib\.sha1\s*\(", "weak_crypto", "CWE-327", "SHA1 不应用于安全相关目的"),
]


# ---------- Prompt 加载 ----------
PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"


def load_prompt(prompt_name: str = "code_audit") -> tuple[str, str]:
    """从 prompts/ 目录加载 System Prompt 和 User Prompt 模板。

    约定：Markdown 里 System Prompt 块用 ``` 包裹，User Prompt 模板里的 {{var}} 占位符会被替换。
    """
    md_path = PROMPTS_DIR / f"{prompt_name}.md"
    if not md_path.exists():
        click.echo(f"[ERROR] 提示词文件不存在：{md_path}", err=True)
        sys.exit(1)

    text = md_path.read_text(encoding="utf-8")

    # System Prompt：找 "``` ... ```" 里 System Prompt 小节的代码块
    sys_match = re.search(
        r"## System Prompt.*?```(?:\w+)?\s*(.*?)```",
        text,
        re.DOTALL,
    )
    system_prompt = sys_match.group(1).strip() if sys_match else ""

    # User Prompt：截取 "## User Prompt" 到下一个 "## " 小节之间，去掉外层围栏
    user_match = re.search(
        r"## User Prompt[^\n]*\n(.*?)(?=\n## |\Z)",
        text,
        re.DOTALL,
    )
    if user_match:
        block = user_match.group(1)
        # 去掉外层 ``` 围栏（保留内部 ```{{lang}} 源码块）
        block = re.sub(r"^\s*```[^\n]*\n", "", block, count=1)
        block = re.sub(r"\n```\s*$", "", block, count=1)
        user_template = block.strip()
    else:
        user_template = ""

    return system_prompt, user_template


# ---------- Provider 抽象 ----------
class BaseProvider:
    def chat(self, system_prompt: str, user_message: str, source_chunk: str | None = None) -> str:
        """与模型对话。

        Args:
            system_prompt: 系统提示词
            user_message: 用户消息（已填充占位符的完整模板）
            source_chunk: 切片源码原始内容（MockProvider 需要直接访问，真实 LLM 会忽略）
        """
        raise NotImplementedError


class OllamaProvider(BaseProvider):
    def __init__(self, host: str, model: str, timeout: int,
                 temperature: float = 0.1, num_predict: int = 1536,
                 num_ctx: int = 8192, keep_alive: str = "30m"):
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.temperature = temperature
        self.num_predict = num_predict
        self.num_ctx = num_ctx
        # 默认 5m 会在多切片之间卸载模型，13B 重新加载要几十秒；拉长到 30m
        self.keep_alive = keep_alive
        # 记录实际 prompt token 峰值，用于判断是否触发上下文截断
        self.max_prompt_tokens = 0
        self.model_digest = ""
        self._stats_lock = threading.Lock()

    def preflight(self, timeout: int = 10) -> str:
        """启动前检查 Ollama 服务和模型，返回模型 digest（没有则为空字符串）。

        必须在发起任何切片请求前调用：服务没起/模型没装时立即失败，
        避免每个切片都等到 timeout 才发现问题。digest 同时用于缓存指纹。
        """
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=timeout)
            resp.raise_for_status()
            models = resp.json().get("models", [])
        except (requests.RequestException, ValueError) as e:
            raise RuntimeError(
                f"无法连接 Ollama：{self.host}/api/tags（{e}）。"
                "请先启动 ollama serve，并确认 host 配置正确。"
            ) from e

        candidates = {self.model}
        if ":" not in self.model:
            candidates.add(f"{self.model}:latest")
        for item in models:
            if item.get("name") in candidates or item.get("model") in candidates:
                self.model_digest = item.get("digest", "") or ""
                return self.model_digest

        available = ", ".join(m.get("name", "?") for m in models) or "（无）"
        raise RuntimeError(
            f"Ollama 中未安装模型 {self.model}。可用模型：{available}。"
            f"请先执行：ollama pull {self.model}"
        )

    def _post(self, system_prompt: str, user_message: str, json_mode: bool) -> str:
        url = f"{self.host}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": self.temperature,
                # Ollama 默认 num_ctx=4096。中文 prompt + 源码很容易超过 4096，
                # 超出部分会被静默截断，导致模型丢失 schema/规则、输出类别错乱。
                "num_ctx": self.num_ctx,
                # num_predict 设太大会让 prompt+生成长度超过 n_ctx，Ollama 直接返回 500。
                "num_predict": self.num_predict,
            },
        }
        if json_mode:
            # 让 Ollama 在采样层约束输出为合法 JSON，避免小模型输出裸引号/裸换行
            payload["format"] = "json"
        resp = requests.post(url, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        # Ollama 会返回 prompt_eval_count：prompt 实际占用的上下文 token 数。
        # 它接近 num_ctx 时说明源码/提示词正在被截断（模型会丢规则、乱归类）。
        with self._stats_lock:
            used = data.get("prompt_eval_count") or 0
            if used > self.max_prompt_tokens:
                self.max_prompt_tokens = used
        return data.get("message", {}).get("content", "")

    def chat(self, system_prompt: str, user_message: str, source_chunk: str | None = None) -> str:
        try:
            content = self._post(system_prompt, user_message, json_mode=True)
            if content.strip():
                return content
        except requests.RequestException:
            # 小模型在 JSON 约束下可能陷入 token 重复，Ollama 会报
            # "prediction aborted, token repeat limit reached"（HTTP 500）
            pass
        # 降级为普通模式再试一次
        return self._post(system_prompt, user_message, json_mode=False)


class ClaudeProvider(BaseProvider):
    def __init__(self, api_key: str, model: str, timeout: int, max_tokens: int = 4096):
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens

    def chat(self, system_prompt: str, user_message: str, source_chunk: str | None = None) -> str:
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_message}],
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()
        # Claude 可能返回多块 content，合并 text
        return "".join(
            block.get("text", "") for block in data.get("content", []) if block.get("type") == "text"
        )


class MockProvider(BaseProvider):
    """本地启发式匹配，无需任何 LLM 后端。仅用于演示和集成测试。"""

    def chat(self, system_prompt: str, user_message: str, source_chunk: str | None = None) -> str:
        # 直接用传入的源码块，不再从 user_message 里解析
        source = source_chunk or ""

        findings = []
        for pattern, category, cwe, reason in MOCK_RULES:
            m = re.search(pattern, source, re.IGNORECASE)
            if m:
                snippet_lines = source.splitlines()
                line_hint = 0
                matched_text = m.group(0)
                for i, sl in enumerate(snippet_lines, 1):
                    if matched_text.lower() in sl.lower():
                        line_hint = i
                        break
                # 取匹配行前后各 1 行作为 snippet
                snippet = "\n".join(
                    l for l in snippet_lines[max(0, line_hint - 2):line_hint + 1]
                ).strip()
                confidence = "high" if category in (
                    "hardcoded_secret", "insecure_deserialization", "weak_crypto"
                ) else "medium"
                findings.append({
                    "id": f"mock-{category}-{len(findings) + 1}",
                    "category": category,
                    "cwe": cwe,
                    "snippet": snippet[:200],
                    "line_hint": line_hint,
                    "reason": reason,
                    "confidence": confidence,
                })

        # 从 user_message 里提取 file 元信息
        file_match = re.search(r"文件路径：(.+?)\n", user_message)
        line_start_match = re.search(r"行号范围：\s*(\d+)", user_message)
        line_end_match = re.search(r"行号范围：\s*\d+\s*-\s*(\d+)", user_message)

        result = {
            "chunk_meta": {
                "file": file_match.group(1).strip() if file_match else "unknown",
                "line_start": int(line_start_match.group(1)) if line_start_match else 0,
                "line_end": int(line_end_match.group(1)) if line_end_match else 0,
            },
            "findings": findings,
            "notes": f"Mock 启发式匹配，命中 {len(findings)} 条规则（仅供演示，非真实 LLM 输出）",
        }
        time.sleep(0.05)
        return json.dumps(result, ensure_ascii=False)


# ---------- 结果解析 ----------
def _repair_json(s: str) -> str:
    """修复模型输出的常见 JSON 语法错误。

    主要处理：字符串值内部出现未转义的双引号（例如把 SQL 拼接代码原样贴进 snippet），
    以及字符串值内部的裸换行/制表符。
    判断依据：字符串内的 `"` 若后方第一个非空白字符不是 `:` `,` `}` `]`，则视为内部引号。
    """
    out = []
    in_str = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_str and ch == "\\":
            out.append(s[i:i + 2])
            i += 2
            continue
        if ch == '"':
            if not in_str:
                in_str = True
                out.append(ch)
            else:
                j = i + 1
                while j < n and s[j] in " \t\r\n":
                    j += 1
                if j < n and s[j] in ":,}]":
                    in_str = False
                    out.append(ch)
                else:
                    out.append('\\"')
            i += 1
            continue
        if in_str and ch in "\n\r\t":
            out.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _salvage_findings(raw: str) -> list[dict]:
    """从被截断/乱码的模型输出里硬抢救 findings 数组。

    当模型输出的 JSON 整体不合法（被截断、中间转义损坏、尾部字符乱码）时，
    尝试用正则逐个提取 findings 数组里的元素。每个 finding 对象的字段分别匹配，
    不依赖对象括号成对闭合。返回能成功提取的 findings 列表。

    设计思路：7B 模型的问题集中在 JSON 的**尾部**（输出到一半 token 用完了）
    或**字符串内部转义**（源码里的 %s、{} 等符号干扰了模型的转义输出）。
    但模型通常能正确生成前几个 finding 的 category / snippet / reason 等字段。
    """
    findings: list[dict] = []

    # 先尝试定位 findings 数组的开始位置，只扫描前 10000 字符避免卡死
    scan_text = raw[:10000]
    arr_start = scan_text.find('"findings"')
    if arr_start == -1:
        arr_start = 0
    scan_from = scan_text.find("[", arr_start)
    if scan_from == -1:
        scan_from = arr_start
    chunk = scan_text[scan_from:]

    # 用正则找每个 finding 对象的开始（匹配 "category": "xxx"）
    # 这样能绕过对象边界错误，只在 category 关键字处"锚定"
    for m in re.finditer(
        r'"category"\s*:\s*"([^"]+)"',
        chunk,
    ):
        cat = m.group(1).strip()
        if not cat or len(cat) > 30:
            continue
        pos = m.start()

        # 从这个位置向后扫描（最多 2000 字符），收集同属一个 finding 的字段
        window = chunk[pos:pos + 2000]
        snippet = ""
        reason = ""
        line_hint = 0
        confidence = "medium"

        # snippet：找 "snippet" 字段，值可能被截断也没关系
        sm = re.search(r'"snippet"\s*:\s*"((?:[^"\\]|\\.)*)"', window, re.DOTALL)
        if sm:
            snippet = sm.group(1).strip()[:500]

        # reason
        rm = re.search(r'"reason"\s*:\s*"((?:[^"\\]|\\.)*)"', window, re.DOTALL)
        if rm:
            reason = rm.group(1).strip()

        # line_hint（整数）
        lm = re.search(r'"line_hint"\s*:\s*(\d+)', window)
        if lm:
            line_hint = int(lm.group(1))

        # confidence
        cm = re.search(r'"confidence"\s*:\s*"([^"]+)"', window)
        if cm:
            conf_val = cm.group(1).strip().lower()
            if conf_val in ("high", "medium", "low"):
                confidence = conf_val

        findings.append({
            "id": f"salvaged-{len(findings) + 1}",
            "category": cat,
            "cwe": "CWE-000",
            "snippet": snippet,
            "line_hint": line_hint,
            "reason": reason or "（解析降级抢救，原 reason 未能提取）",
            "confidence": confidence,
            "_salvaged": True,  # 标记这条是降级抢救出来的
        })

        if len(findings) >= 5:  # 上限，避免无限提取
            break

    return findings


def extract_json(text: str) -> tuple[dict | None, bool]:
    """从模型输出中贪婪地提取第一个完整 JSON 对象。

    注意：小模型常在 JSON 字符串里输出真实换行符或未转义引号，
    因此先尝试 strict=False，失败后再尝试 _repair_json 修复。
    如果所有 JSON 解析都失败，返回 (抢救后的 dict, True) 或 (None, False)。

    Returns:
        (parsed_dict, was_salvaged) —— was_salvaged=True 表示走了降级抢救路径
    """
    # 先尝试直接解析
    try:
        return json.loads(text, strict=False), False
    except json.JSONDecodeError:
        pass
    # 再尝试找 ```json ... ``` 包裹的
    m = re.search(r"```json\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if m:
        try:
            return json.loads(m.group(1).strip(), strict=False), False
        except json.JSONDecodeError:
            pass
    # 截取第一个 { 到最后一个 } 并尝试修复
    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last != -1 and last > first:
        candidate = text[first:last + 1]
        try:
            return json.loads(candidate, strict=False), False
        except json.JSONDecodeError:
            pass
        try:
            return json.loads(_repair_json(candidate), strict=False), False
        except json.JSONDecodeError:
            pass

    # === 全部严格解析失败，走降级抢救 ===
    salvaged = _salvage_findings(text)
    if salvaged:
        # 尝试从原始文本里也救一点 chunk_meta 信息
        chunk_meta = {}
        fm = re.search(r'"file"\s*:\s*"([^"]+)"', text)
        if fm:
            chunk_meta["file"] = fm.group(1)
        sm = re.search(r'"line_start"\s*:\s*(\d+)', text)
        if sm:
            chunk_meta["line_start"] = int(sm.group(1))
        em = re.search(r'"line_end"\s*:\s*(\d+)', text)
        if em:
            chunk_meta["line_end"] = int(em.group(1))

        result: dict[str, object] = {
            "chunk_meta": chunk_meta,
            "findings": salvaged,
            "notes": f"⚠️ JSON 整体解析失败，降级抢救出 {len(salvaged)} 条 finding。原输出可能被截断或转义损坏。",
            "_salvaged": True,
        }
        return result, True

    return None, False


# ---------- 内容指纹与断点续跑 ----------
def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def chunk_source_hash(chunk: dict) -> str:
    """切片内容哈希。旧 slices.jsonl 没有该字段时现场计算，保证行为一致。"""
    return chunk.get("source_sha256") or sha256_text(chunk.get("source_chunk") or "")


def provider_cache_identity(provider: BaseProvider) -> dict:
    """会改变模型输出的 provider 身份与参数，全部纳入缓存指纹。"""
    if isinstance(provider, OllamaProvider):
        return {
            "provider": "ollama",
            "model": provider.model,
            "model_digest": provider.model_digest,
            "temperature": provider.temperature,
            "num_predict": provider.num_predict,
            "num_ctx": provider.num_ctx,
        }
    if isinstance(provider, ClaudeProvider):
        return {
            "provider": "claude",
            "model": provider.model,
            "max_tokens": provider.max_tokens,
        }
    # Mock 规则变化也会改变输出，不能因为它不是真模型就绕过指纹
    return {
        "provider": "mock",
        "rules_sha256": sha256_text(json.dumps(MOCK_RULES, ensure_ascii=False)),
    }


def build_audit_context(provider: BaseProvider, prompt_name: str,
                        system_prompt: str, user_template: str) -> dict:
    return {
        "prompt": prompt_name,
        "prompt_sha256": sha256_text(f"{system_prompt}\n{user_template}"),
        **provider_cache_identity(provider),
    }


def make_cache_key(chunk: dict, audit_context: dict) -> str:
    """结果可复用的唯一条件：同文件范围 + 同源码 + 同 Prompt + 同模型与参数。

    只用 file/line_start/line_end 会在代码或 Prompt 改动后错误复用旧结果，
    所以旧格式（没有 cache_key）的结果一律不续用，宁可重跑也不串数据。
    """
    identity = {
        "file": chunk.get("file", ""),
        "line_start": int(chunk.get("line_start") or 0),
        "line_end": int(chunk.get("line_end") or 0),
        "source_sha256": chunk_source_hash(chunk),
        "audit": audit_context,
    }
    canonical = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_text(canonical)


def _load_done(output: Path, valid_keys: set[str]) -> dict[str, dict]:
    """读取可安全复用的成功结果，键为完整 cache_key。

    失败行、缺少 cache_key 的旧格式行、指纹不匹配的行都会被忽略并重新审计。
    """
    done: dict[str, dict] = {}
    if not output.exists():
        return done
    with open(output, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = row.get("cache_key")
            if row.get("success") is True and key in valid_keys:
                done[key] = row
    return done


# ---------- snippet 源码校验 ----------
def normalize_code(text: str) -> str:
    """只折叠空白，不做模糊匹配：避免把模型编造的相似代码误判为真实摘录。"""
    return re.sub(r"\s+", " ", text or "").strip()


# 预筛：切片里连一个高危 sink 都没有时，模型只会照着 Prompt 示例编造可疑点，
# 直接跳过可同时省下大量 token 和幻觉。词表刻意覆盖全部 category 的典型调用，
# 宁可多放行（漏筛）也不要误杀真实漏洞。
SECURITY_SINK_PATTERN = re.compile(
    r"\b(?:eval|exec)\s*\(|os\.system|subprocess\.(?:call|popen|run|check_output)|"
    r"\b(?:pickle|marshal)\.loads?\s*\(|yaml\.load\s*\(|"
    r"hashlib\.(?:md5|sha1|md4)\s*\(|http://|"
    r"requests\.(?:get|post|put|delete)|urlopen\s*\(|"
    r"\.execute\s*\(|executemany\s*\(|"
    r"select\s+.+?\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from|"
    r"open\s*\(|<script|innerHTML|while\s+True\b",
    re.IGNORECASE | re.DOTALL,
)


def has_security_sink(source: str) -> bool:
    """切片是否包含值得送模型审计的高危调用；不含则预筛跳过。"""
    return bool(SECURITY_SINK_PATTERN.search(source or ""))


def verify_snippet(snippet: str, source: str) -> str:
    """返回 exact / normalized / empty / not_found。"""
    if not snippet or not snippet.strip():
        return "empty"
    if snippet in source:
        return "exact"
    normalized = normalize_code(snippet)
    if normalized and normalized in normalize_code(source):
        return "normalized"
    return "not_found"


def locate_snippet_line(snippet: str, source: str, line_start: int) -> int | None:
    """返回 snippet 在源码切片中的绝对起始行号；定位不到返回 None。

    模型给的 line_hint 经常是错的（例如直接回填切片起始行），
    因此只要 snippet 校验通过，就用它在源码里的真实位置覆盖行号。
    """
    if not snippet or not snippet.strip():
        return None
    idx = source.find(snippet)
    if idx != -1:
        return line_start + source.count("\n", 0, idx)
    # 空白被模型改写时：按归一化后的整行做滑动窗口匹配
    target = [normalize_code(line) for line in snippet.splitlines()]
    target = [line for line in target if line]
    if not target:
        return None
    source_lines = [normalize_code(line) for line in source.splitlines()]
    window = len(target)
    for i in range(len(source_lines) - window + 1):
        if source_lines[i:i + window] == target:
            return line_start + i
    return None


# 模型常照抄 Prompt 里的占位符 CWE-000，这里按类别给确定性映射兜底
CWE_BY_CATEGORY = {
    "hardcoded_secret": "CWE-798",
    "weak_crypto": "CWE-327",
    "insecure_deserialization": "CWE-502",
    "command_injection": "CWE-78",
    "sql_injection": "CWE-89",
    "weak_transport": "CWE-319",
    "path_traversal": "CWE-22",
    "ssrf": "CWE-918",
    "xss": "CWE-79",
    "denial_of_service": "CWE-400",
}
_INVALID_CWE = {"", "CWE-000", "CWE-0", "CWE-XXX", "N/A", "NONE"}


def annotate_snippet_verification(parsed: dict, source: str,
                                  line_start: int = 1) -> dict[str, int]:
    """给每条 finding 写入 snippet_verified / snippet_verification / snippet_line。

    不在这里静默删除：伪造内容必须留痕，由 export 隔离展示、benchmark 排除。
    校验通过时用 snippet 的真实位置回填行号，并补齐缺失/无效的 CWE。
    """
    stats = {"verified": 0, "quarantined": 0}
    for finding in parsed.get("findings", []):
        if not isinstance(finding, dict):
            continue
        snippet = str(finding.get("snippet") or "")
        status = verify_snippet(snippet, source)
        finding["snippet_verification"] = status
        finding["snippet_verified"] = status in ("exact", "normalized")
        if finding["snippet_verified"]:
            finding["snippet_line"] = locate_snippet_line(snippet, source, line_start)
            stats["verified"] += 1
        else:
            finding["snippet_line"] = None
            stats["quarantined"] += 1

        category = str(finding.get("category") or "").strip()
        cwe = str(finding.get("cwe") or "").strip().upper()
        if category in CWE_BY_CATEGORY and cwe in _INVALID_CWE:
            finding["cwe"] = CWE_BY_CATEGORY[category]
    return stats


# ---------- 主流程 ----------
def process_one_chunk(
    chunk: dict,
    provider: BaseProvider,
    system_prompt: str,
    user_template: str,
    retry_times: int,
    save_raw: bool = True,
    cache_key: str | None = None,
    audit_context: dict | None = None,
) -> dict:
    """处理单个切片，返回带审计结果的 dict。"""

    # 填充 User Prompt 占位符
    user_message = user_template.replace("{{file_path}}", chunk["file"])
    user_message = user_message.replace("{{line_start}}", str(chunk["line_start"]))
    user_message = user_message.replace("{{line_end}}", str(chunk["line_end"]))
    user_message = user_message.replace("{{module_hint}}", chunk.get("module_hint") or "None")
    user_message = user_message.replace("{{symbol_name}}", chunk.get("symbol") or "None")
    user_message = user_message.replace("{{lang}}", chunk.get("lang", "unknown"))
    user_message = user_message.replace("{{source_chunk}}", chunk["source_chunk"])

    # 重试：请求异常和 JSON 解析失败都重试（7B 偶发把 JSON 截断，重跑一次常能拿到完整结构）
    last_err = None
    last_raw: str | None = None
    for attempt in range(retry_times + 1):
        try:
            raw = provider.chat(
                system_prompt, user_message,
                source_chunk=chunk.get("source_chunk"),
            )
            if not raw or not raw.strip():
                raise ValueError("模型返回空内容")
            last_raw = raw
            parsed, was_salvaged = extract_json(raw)
            if parsed is None:
                raise ValueError("JSON 解析失败")
            # LLM 偶发抖动：过滤 findings / conjectures 数组里混入的非 dict 元素
            if isinstance(parsed, dict):
                for arr_key in ("findings", "conjectures"):
                    arr = parsed.get(arr_key)
                    if isinstance(arr, list):
                        parsed[arr_key] = [x for x in arr if isinstance(x, dict)]
                snippet_stats = annotate_snippet_verification(
                    parsed, chunk["source_chunk"], chunk.get("line_start", 1)
                )
            else:
                snippet_stats = {"verified": 0, "quarantined": 0}
            result = {
                "chunk_meta": {
                    "file": chunk["file"],
                    "line_start": chunk["line_start"],
                    "line_end": chunk["line_end"],
                },
                "success": True,
                "parse_error": None,
                "parsed": parsed,
                "raw": raw if save_raw else None,
                "attempt": attempt + 1,
                "cache_key": cache_key,
                "source_sha256": chunk_source_hash(chunk),
                "audit_context": audit_context,
                "snippet_stats": snippet_stats,
            }
            if was_salvaged:
                result["salvaged"] = True
            return result
        except Exception as e:
            last_err = str(e)
            if attempt < retry_times:
                time.sleep(1.5 * (attempt + 1))

    return {
        "chunk_meta": {
            "file": chunk["file"],
            "line_start": chunk["line_start"],
            "line_end": chunk["line_end"],
        },
        "success": False,
        "parse_error": f"审计失败：{last_err}",
        "parsed": None,
        # 失败时保留最后一次原始输出，便于人工排查是截断还是转义问题
        "raw": last_raw if save_raw else None,
        "attempt": retry_times + 1,
        "cache_key": cache_key,
        "source_sha256": chunk_source_hash(chunk),
        "audit_context": audit_context,
    }


@click.command()
@click.option("--slices", "-s", required=True, type=click.Path(exists=True, dir_okay=False),
              help="切片 JSONL（slice_source.py 的输出）")
@click.option("--config", "-c", default=None, type=click.Path(exists=True, dir_okay=False),
              help="YAML 配置文件")
@click.option("--provider", type=click.Choice(["ollama", "claude", "mock"]), default=None,
              help="覆盖配置里的 provider（mock=本地启发式，无 LLM 后端）")
@click.option("--prompt", default="code_audit_v5", show_default=True,
              help="使用哪个提示词模板（prompts/ 下的文件名，不带 .md）")
@click.option("--output", "-o", required=True, type=click.Path(),
              help="审计结果 JSONL 输出路径")
@click.option("--overwrite", is_flag=True, default=False,
              help="忽略已有输出全部重跑（默认断点续跑：跳过已成功的切片，只补失败/新增的）")
def main(slices: str, config: str | None, provider: str | None, prompt: str,
         output: str, overwrite: bool):
    """把切片批量喂给 AI，输出审计结果 JSONL。"""

    # ---------- 加载配置 ----------
    cfg = {}
    if config:
        try:
            import yaml
            with open(config, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
        except ImportError:
            click.echo("[WARN] pyyaml 未安装，忽略 --config", err=True)

    rt_cfg = cfg.get("runtime", {})
    provider_cfg = cfg.get("provider", "ollama")
    if provider:
        provider_cfg = provider

    retry_times = rt_cfg.get("retry_times", 2)
    max_workers = rt_cfg.get("max_workers", 4)
    temperature = rt_cfg.get("temperature", 0.1)
    delay_ms = rt_cfg.get("request_delay_ms", 500)
    save_raw = (cfg.get("output") or {}).get("save_raw", True)

    # ---------- 初始化 Provider ----------
    if provider_cfg == "mock":
        prov = MockProvider()
        click.echo("[WARN] 使用 MockProvider：启发式匹配，非真实 LLM 输出，仅用于演示/集成测试")
    elif provider_cfg == "ollama":
        oc = cfg.get("ollama", {})
        prov = OllamaProvider(
            host=oc.get("host", "http://localhost:11434"),
            model=oc.get("model", "codellama:13b"),
            timeout=oc.get("timeout_seconds", 1200),
            temperature=temperature,
            num_predict=oc.get("num_predict", 1536),
            num_ctx=oc.get("num_ctx", 8192),
            keep_alive=str(oc.get("keep_alive", "30m")),
        )
    elif provider_cfg == "claude":
        cc = cfg.get("claude", {})
        api_key = os.environ.get("ANTHROPIC_API_KEY") or cc.get("api_key")
        if not api_key:
            click.echo("[ERROR] Claude 需要 ANTHROPIC_API_KEY 环境变量或 config 里的 api_key", err=True)
            sys.exit(1)
        # 支持 ${VAR} 占位符
        if api_key.startswith("${") and api_key.endswith("}"):
            env_var = api_key[2:-1]
            api_key = os.environ.get(env_var, "")
        prov = ClaudeProvider(
            api_key=api_key,
            model=cc.get("model", "claude-sonnet-4-20250514"),
            timeout=cc.get("timeout_seconds", 180),
            max_tokens=cc.get("max_tokens", 4096),
        )
    else:
        click.echo(f"[ERROR] 未知 provider：{provider_cfg}", err=True)
        sys.exit(1)

    # 真实后端先做启动预检：服务没起/模型没装时立即失败，不等切片逐个超时
    if isinstance(prov, OllamaProvider):
        try:
            digest = prov.preflight()
            click.echo(f"[INFO] Ollama 预检通过：{prov.model}（digest={digest or 'unknown'}）")
        except RuntimeError as e:
            click.echo(f"[ERROR] Ollama 预检失败：{e}", err=True)
            sys.exit(1)

    click.echo(f"[INFO] Provider={provider_cfg}, Prompt={prompt}, Workers={max_workers}")

    # ---------- 加载 Prompt ----------
    system_prompt, user_template = load_prompt(prompt)
    if not system_prompt or not user_template:
        click.echo("[ERROR] 提示词模板解析失败", err=True)
        sys.exit(1)

    # ---------- 读切片 ----------
    chunk_list = []
    with open(slices, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                chunk_list.append(json.loads(line))
    click.echo(f"[INFO] 读取 {len(chunk_list)} 个切片")

    # ---------- 并发审计（默认断点续跑，完整内容指纹防串数据） ----------
    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    audit_context = build_audit_context(prov, prompt, system_prompt, user_template)
    expected = {make_cache_key(c, audit_context): c for c in chunk_list}
    done = {} if overwrite else _load_done(output_path, set(expected))
    pending = [c for key, c in expected.items() if key not in done]
    if done:
        click.echo(
            f"[INFO] 断点续跑：{len(done)} 条结果指纹匹配可复用，"
            f"待审计 {len(pending)} / {len(chunk_list)} 个切片"
        )
    elif not overwrite and output_path.exists() and output_path.stat().st_size > 0 and pending:
        click.echo(
            "[INFO] 已有输出与当前源码/Prompt/模型指纹不匹配，相关切片将全部重跑",
            err=True,
        )
    success_count = len(done)
    fail_count = 0

    # 预筛：无高危 sink 的切片不送模型，直接落一条空结果（可续跑、可追溯）
    prescreened = {
        key: c for key, c in expected.items()
        if key not in done and not has_security_sink(c.get("source_chunk", ""))
    }
    to_audit = {
        key: c for key, c in expected.items()
        if key not in done and key not in prescreened
    }
    if prescreened:
        click.echo(f"[INFO] 预筛跳过 {len(prescreened)} 个无安全 sink 的切片（不送模型）")

    def _prescreened_result(c: dict, key: str) -> dict:
        return {
            "chunk_meta": {
                "file": c["file"],
                "line_start": c["line_start"],
                "line_end": c["line_end"],
            },
            "success": True,
            "parse_error": None,
            "parsed": {"findings": []},
            "raw": None,
            "attempt": 0,
            "cache_key": key,
            "source_sha256": chunk_source_hash(c),
            "audit_context": audit_context,
            "snippet_stats": {"verified": 0, "quarantined": 0},
            "prescreened": True,
        }

    # 按 slices.jsonl 的顺序重写可复用结果，保证输出稳定；失败/过期行全部重跑
    with open(output_path, "w", encoding="utf-8") as f_out:
        for key in expected:
            if key in done:
                f_out.write(json.dumps(done[key], ensure_ascii=False) + "\n")
        for key, c in prescreened.items():
            f_out.write(json.dumps(_prescreened_result(c, key), ensure_ascii=False) + "\n")
        success_count += len(prescreened)
        f_out.flush()

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(
                    process_one_chunk, c, prov, system_prompt, user_template,
                    retry_times, save_raw, key, audit_context,
                ): key
                for key, c in to_audit.items()
            }
            for fut in tqdm(as_completed(futures), total=len(to_audit), desc="Auditing"):
                result = fut.result()
                # 每条都立即 flush：长跑任务被中断时已完成的切片不会丢
                f_out.write(json.dumps(result, ensure_ascii=False) + "\n")
                f_out.flush()
                if result["success"]:
                    success_count += 1
                else:
                    fail_count += 1
                time.sleep(delay_ms / 1000.0)  # 防止限流

    click.echo(f"[DONE] 审计完成：成功 {success_count} / 失败 {fail_count}，写入 {output}")

    # ---------- 上下文预算自检 ----------
    if isinstance(prov, OllamaProvider) and prov.max_prompt_tokens:
        budget = max(0, prov.num_ctx - prov.num_predict)
        click.echo(
            f"[INFO] 实测最大 prompt token={prov.max_prompt_tokens}"
            f"（num_ctx={prov.num_ctx}，num_predict={prov.num_predict}，预算 {budget}）"
        )
        if prov.max_prompt_tokens > budget:
            click.echo(
                "[WARN] prompt 已超出上下文预算，源码/规则可能被静默截断。"
                "建议调小 slice.max_lines_per_chunk，或在内存允许时调大 ollama.num_ctx",
                err=True,
            )

    # 退出码：0=全部成功，2=部分失败（可续跑补齐），1=全部失败
    if fail_count:
        sys.exit(1 if success_count == 0 else 2)


if __name__ == "__main__":
    main()
