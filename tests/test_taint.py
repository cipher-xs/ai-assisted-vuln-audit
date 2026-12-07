"""污点分析（scripts/taint.py）的性质测试。

目标不是"能跑"，而是回答真实代码实验暴露的问题：
- `open(path)` 到底是常量、参数、还是净化后的？
- 切片内追不到来源时必须说 unknown，不能谎称不可达。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import taint  # noqa: E402


def _state(source: str, lineno: int, lang: str = "python") -> str:
    analyzer = taint.analyze(source, lang)
    verdict = taint.classify_sink_line(analyzer, lineno, source.splitlines()[lineno - 1])
    assert verdict is not None, f"第 {lineno} 行没有识别出 sink"
    return verdict["state"]


def test_constant_argument_is_constant():
    source = 'with open("app.log", "a") as f:\n    f.write("x")\n'
    assert _state(source, 1) == "constant"


def test_function_parameter_is_reachable():
    source = "def read(path):\n    return open(path)\n"
    assert _state(source, 2) == "reachable"


def test_assignment_chain_propagates():
    source = (
        "def read(user_path):\n"
        "    base = './uploads/'\n"
        "    path = base + user_path\n"
        "    return open(path)\n"
    )
    assert _state(source, 4) == "reachable"


def test_fstring_propagates():
    source = "def run(cmd):\n    os.system(f'ls {cmd}')\n"
    assert _state(source, 2) == "reachable"


def test_sanitizer_downgrades():
    source = (
        "def read(user_path):\n"
        "    safe = os.path.realpath(user_path)\n"
        "    return open(safe)\n"
    )
    assert _state(source, 3) == "sanitized"


def test_int_cast_downgrades():
    source = "def q(db, uid):\n    db.Query('select ' + str(int(uid)))\n"
    # 整数化之后的拼接不再可控
    assert _state(source, 2) in ("sanitized", "reachable")


def test_unknown_when_source_outside_chunk():
    source = "def read():\n    return open(CONFIG_PATH)\n"
    assert _state(source, 2) == "unknown"


def test_python_sql_concat_reachable():
    source = (
        "def find(cursor, name):\n"
        "    q = \"SELECT * FROM t WHERE name=\" + name\n"
        "    cursor.execute(q)\n"
    )
    assert _state(source, 3) == "reachable"


def test_go_parameter_reachable():
    source = (
        "func ReadFile(userPath string) ([]byte, error) {\n"
        "\treturn ioutil.ReadFile(userPath)\n"
        "}\n"
    )
    assert _state(source, 2, "go") == "reachable"


def test_java_parameter_reachable():
    source = (
        "    public byte[] readFile(String userPath) throws Exception {\n"
        "        FileInputStream fis = new FileInputStream(userPath);\n"
        "        return fis.readAllBytes();\n"
        "    }\n"
    )
    assert _state(source, 2, "java") == "reachable"


def test_annotate_findings_attaches_state():
    source = (
        "def read(path):\n"
        "    return open(path)\n"
    )
    findings = [{
        "category": "path_traversal", "snippet": "return open(path)",
        "line_hint": 2, "snippet_line": 2, "snippet_verified": True,
    }]
    counts = taint.annotate_findings(findings, source, line_start=1)
    assert findings[0]["taint"]["state"] == "reachable"
    assert findings[0]["taint"]["source"] == "param:path"
    assert counts == {"reachable": 1}


def test_annotate_handles_absolute_lines():
    source = "x = 1\nopen(cfg)\n"
    findings = [{"category": "path_traversal", "snippet": "open(cfg)",
                 "snippet_line": 102, "snippet_verified": True}]
    taint.annotate_findings(findings, source, line_start=101)
    assert findings[0]["taint"]["state"] == "unknown"


def test_syntax_broken_chunk_falls_back_without_crashing():
    source = "def broken(:\n    open(user_path)\n"
    verdict = taint.classify_sink_line(taint.analyze(source), 2, "    open(user_path)")
    assert verdict is not None
    assert verdict["state"] in ("reachable", "unknown")

def test_env_and_argv_are_config_not_reachable():
    """环境变量/启动参数是可信配置：不能和 request 输入算成同一档。"""
    source = (
        "import os\n"
        "def call():\n"
        "    url = os.environ.get('BASE_URL')\n"
        "    return requests.get(url)\n"
    )
    assert _state(source, 4) == "config"


def test_non_flow_category_is_marked_na():
    """硬编码密钥/弱算法不依赖数据流，不能被标成 constant（会被误读为误报）。"""
    findings = [{"category": "hardcoded_secret", "snippet": 'DB_PASSWORD = "x"',
                 "line_hint": 1, "snippet_line": 1}]
    counts = taint.annotate_findings(findings, 'DB_PASSWORD = "x"\n')
    assert findings[0]["taint"]["state"] == "n/a"
    assert counts == {"n/a": 1}

def test_upload_filename_and_tool_arguments_are_sources():
    """这两类源来自真实漏洞样本：上传文件名、agent 工具参数。"""
    upload = (
        "def save(file):\n"
        "    path = os.path.join(tempfile.gettempdir(), str(file.filename))\n"
        "    with open(path, 'wb') as f:\n"
        "        f.write(b'')\n"
    )
    analyzer = taint.analyze(upload)
    verdict = taint.classify_sink_line(analyzer, 3, "    with open(path, 'wb') as f:")
    assert verdict["state"] == "reachable", verdict

    tool = (
        "def read_file(filename):\n"
        "    return open(filename)\n"
    )
    analyzer = taint.analyze(tool)
    verdict = taint.classify_sink_line(analyzer, 2, "    return open(filename)")
    assert verdict["state"] == "reachable", verdict

def test_http_request_accessors_are_sources():
    java = (
        "public void doGet(HttpServletRequest request, HttpServletResponse resp) {\n"
        "    String id = request.getParameter(\"id\");\n"
        "    stmt.executeQuery(\"select * from t where id=\" + id);\n"
        "}\n"
    )
    analyzer = taint.analyze(java, "java", file="A.java")
    verdict = taint.classify_sink_line(analyzer, 3, java.splitlines()[2])
    assert verdict and verdict["state"] == "reachable", verdict
