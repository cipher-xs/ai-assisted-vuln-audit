"""从真实代码生成 holdout 真值（语义标注，不是人工利用验证）。

标注规则（先定死，再看结果，避免"看完结果改标签"）：

| 类别 | 判为漏洞（expected=vuln） | 判为安全（expected=silent） |
|---|---|---|
| command_injection | `eval(X)` / `exec(X)`（X 不是字面量）、`os.system(`、`subprocess(...shell=True)` | `subprocess.run([...])` 列表参数 |
| insecure_deserialization | `pickle.loads(`、`yaml.load(` 且无 Loader | `yaml.safe_load(`、`json.loads(` |
| weak_transport | `"http://` 且 host 不是回环 | `"http://127.0.0.1` / `localhost` |
| weak_crypto | —（md5/sha1 是否用于安全目的需上下文，本集合不标） | `hashlib.sha256(` |
| hardcoded_secret | 变量名含 password/secret/token/api_key 且赋值字符串 ≥8 字符 | — |

已知局限：这是**按 sink 语义**标注，不是按"是否可被利用"标注；路径穿越/SSRF 这类
需要数据流才能定性的类别不进本集合（否则会把自己的分析当答案）。

用法：
    python docs/studies/letta-holdout/build_holdout.py --repo <letta 目录>
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

VULN_RULES: list[tuple[str, str, re.Pattern]] = [
    ("command_injection", "CWE-95", re.compile(r"\beval\s*\(\s*(?![\"'])\S")),
    ("command_injection", "CWE-95", re.compile(r"\bexec\s*\(\s*(?![\"'])\S")),
    ("command_injection", "CWE-78", re.compile(r"\bos\.system\s*\(")),
    ("command_injection", "CWE-78", re.compile(r"subprocess\.\w+\([^)\n]*shell\s*=\s*True")),
    ("insecure_deserialization", "CWE-502", re.compile(r"\bpickle\.loads?\s*\(")),
    ("insecure_deserialization", "CWE-502",
     re.compile(r"\byaml\.load\s*\((?![^)\n]*Loader)")),
    ("weak_transport", "CWE-319",
     re.compile(r"""["']http://(?!127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])""")),
    ("hardcoded_secret", "CWE-798",
     re.compile(r"(?i)\b\w*(?:password|passwd|secret|api[_-]?key|token)\w*\s*=\s*[\"'][^\"'\n]{8,}[\"']")),
]
SAFE_RULES: list[tuple[str, str, re.Pattern]] = [
    ("insecure_deserialization", "CWE-502", re.compile(r"\byaml\.safe_load\s*\(")),
    ("insecure_deserialization", "CWE-502", re.compile(r"\bjson\.loads\s*\(")),
    ("command_injection", "CWE-78", re.compile(r"subprocess\.\w+\(\s*\[")),
    ("weak_transport", "CWE-319", re.compile(r"""["']http://(?:127\.0\.0\.1|localhost|\[::1\])""")),
    ("weak_crypto", "CWE-327", re.compile(r"\bhashlib\.sha256\s*\(")),
]


_PROTOCOL_CHECK_RE = re.compile(
    r"(?:startswith|endswith|\.replace|==|!=|\bin\s*\(|\bif\s+not\s+)")


def _is_protocol_check(line: str) -> bool:
    """`startswith(("http://", ...))` / `.replace("http://", "")` 是协议判断，不是弱传输。"""
    return bool(_PROTOCOL_CHECK_RE.search(line))


def _inside_string(line: str, pos: int) -> bool:
    """粗略判断匹配是否落在字符串字面量里（避免把文档字符串当代码）。"""
    prefix = line[:pos]
    return prefix.count('"') % 2 == 1 or prefix.count("'") % 2 == 1


def scan(repo: Path) -> list[dict]:
    items: list[dict] = []
    for path in sorted(repo.rglob("*.py")):
        if any(part in ("tests", "test", "__pycache__") for part in path.parts):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for category, cwe, pattern in VULN_RULES:
                m = pattern.search(line)
                if category == "weak_transport" and _is_protocol_check(line):
                    continue
                if m and not _inside_string(line, m.start()):
                    items.append({
                        "file": "/".join(path.as_posix().split("/")[-2:]),
                        "line": lineno, "category": category, "cwe": cwe,
                        "expected": "vuln", "difficulty": "L2", "split": "holdout",
                        "desc": stripped[:120],
                    })
                    break
            else:
                for category, cwe, pattern in SAFE_RULES:
                    m = pattern.search(line)
                    if m and not _inside_string(line, m.start()):
                        items.append({
                            "file": "/".join(path.as_posix().split("/")[-2:]),
                            "line": lineno, "category": category, "cwe": cwe,
                            "expected": "silent", "difficulty": "L2", "split": "holdout",
                            "desc": stripped[:120],
                        })
                        break
    # 同文件同行同类别去重，并分配稳定 ID
    seen = set()
    unique = []
    for item in items:
        key = (item["file"], item["line"], item["category"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    for index, item in enumerate(unique, 1):
        item["id"] = f"H{index:03d}"
    return unique


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent / "ground_truth.json"))
    args = parser.parse_args()

    items = scan(Path(args.repo))
    vuln = [i for i in items if i["expected"] == "vuln"]
    silent = [i for i in items if i["expected"] == "silent"]
    Path(args.out).write_text(
        json.dumps({"ground_truth": items}, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"holdout 真值：{len(items)} 条（vuln {len(vuln)} / silent {len(silent)}）→ {args.out}")
    by_cat: dict[str, int] = {}
    for item in items:
        by_cat[f'{item["category"]}:{item["expected"]}'] = by_cat.get(
            f'{item["category"]}:{item["expected"]}', 0) + 1
    for key, count in sorted(by_cat.items()):
        print(f"  {key:<40} {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())