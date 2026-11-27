"""
mock_ollama_server.py —— 模拟 Ollama HTTP API 响应

只实现 /api/chat 端点，返回固定的启发式审计结果。
用于验证 OllamaProvider 的 HTTP 通信代码路径。
"""

import json
import re
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler


# 与 scripts/run_audit.py 里相同的启发式规则
MOCK_RULES = [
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


def mock_audit(source: str) -> dict:
    """对源码跑启发式匹配，返回 Ollama 风格的 response.content。"""
    findings = []
    for pattern, category, cwe, reason in MOCK_RULES:
        m = re.search(pattern, source, re.IGNORECASE)
        if m:
            findings.append({
                "id": f"ollama-mock-{len(findings)+1}",
                "category": category,
                "cwe": cwe,
                "snippet": m.group(0)[:200],
                "line_hint": 0,
                "reason": reason,
                "confidence": "high" if category in (
                    "hardcoded_secret", "insecure_deserialization", "weak_crypto"
                ) else "medium",
            })
    return {
        "chunk_meta": {"file": "ollama-mock", "line_start": 0, "line_end": 0},
        "findings": findings,
        "notes": f"Mock Ollama: 命中 {len(findings)} 条规则",
    }


class MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # 静默，不要噪音
        pass

    def do_GET(self):
        if self.path == "/api/tags":
            self._send_json({"models": [{"name": "codellama:7b", "size": 4_100_000_000}]})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/chat":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                self.send_response(400)
                self.end_headers()
                return

            # 从 messages 里找最后一个 user message，提取其中的源码块
            source = ""
            for msg in reversed(payload.get("messages", [])):
                if msg.get("role") == "user":
                    text = msg.get("content", "")
                    # 正确提取 fenced blocks：opening fence 带可选语言，closing fence 不带语言
                    blocks = []
                    # 先找所有 fence 位置和类型
                    fence_positions = []  # [(pos, has_lang)]
                    for m in re.finditer(r"(?m)^```(\w*)", text):
                        fence_positions.append((m.start(), bool(m.group(1))))
                    # 匹配 opening (has_lang=True 或 has_lang=False 但这行是开启) → closing
                    # 规则：opening = ```(可选语言)，closing = ```(无语言)
                    for i in range(len(fence_positions)):
                        pos_open, has_lang_open = fence_positions[i]
                        # 如果有语言，肯定是 opening
                        # 如果没语言，需要找下一个 fence 才能判断
                        for j in range(i + 1, len(fence_positions)):
                            pos_close, has_lang_close = fence_positions[j]
                            # closing fence = 下一个没有语言的 fence
                            if not has_lang_close:
                                # 提取内容
                                open_line_end = text.find('\n', pos_open)
                                close_line_start = pos_close
                                if open_line_end != -1 and close_line_start > open_line_end:
                                    blocks.append(text[open_line_end + 1:close_line_start])
                                break
                    if blocks:
                        source = max(blocks, key=len)
                    else:
                        source = text
                    break

            result = mock_audit(source)
            # Ollama /api/chat 响应格式
            ollama_response = {
                "model": payload.get("model", "codellama:7b"),
                "message": {"role": "assistant", "content": json.dumps(result, ensure_ascii=False)},
                "done": True,
            }
            self._send_json(ollama_response)
        else:
            self.send_response(404)
            self.end_headers()

    def _send_json(self, data: dict):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 11434
    server = HTTPServer(("127.0.0.1", port), MockHandler)
    print(f"[MockOllama] Listening on http://127.0.0.1:{port}/api/chat")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
