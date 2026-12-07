"""轻量污点分析：回答"这个 sink 的输入是否可控"。

存在意义
--------
真实代码实验（docs/studies/2026-12-02-cve-real-code.md）暴露了纯正则的两个问题：
1. `open(path)` / `requests.post(url)` 这类规则只看"是不是变量"，不看变量从哪来；
2. 于是真实仓库上 81 条 leads 里大量是常量 URL / 常量路径。

LLM 不适合回答"这个变量是否可控"（它给不出可复现路径），这本来就是数据流的活。
这里做的是**切片内**的轻量数据流：函数参数与已知输入源 → 赋值传播 → sink。
不做跨函数、不做跨文件；因此结论只允许三档：

    reachable  —— 追到攻击者可控的输入（函数参数/request/input 等）
    config     —— 追到环境变量/启动参数/配置，属可信配置而非攻击者输入
    sanitized  —— 传播路径上经过 realpath/转义/整数化等净化
    constant   —— sink 参数是字面量，确定性误报
    unknown    —— 参数是变量但切片内没找到来源（可能来自切片外，不能判死）

刻意不输出 "unreachable"：切片边界外的数据流看不到，说"不可达"就是撒谎。

支持 Python（ast，精确到语句顺序）与 Go/Java（行级启发式）。

Go/Java 的跨文件模式
--------------------
`analyze(source, "go"|"java", file=..., seeds_for=...)` 会走行级启发式，并按
`seeds_for(file, 函数名)` 只把**被传播到**的形参当可控；不传 `seeds_for` 时保持
单文件过近似（所有形参视为可控）。行级近似不做类型解析，同名重载/同文件多函数
共用作用域等已知误差见 `interproc` 模块 docstring。
"""

from __future__ import annotations

import ast
import re
from typing import Any

# 常见输入源：名字像外部输入的，直接视为可控
_SOURCE_NAME_RE = re.compile(
    r"(?:^|_)(?:user|input|untrusted|request|req|args|kwargs|params|payload|body|"
    r"upload|files|arguments|tool_call|"
    r"query|form|msg|message|text|raw|content|cmd|command|function_args|"
    r"tool_input|tool_source)(?:$|_)",
    re.IGNORECASE,
)
_SOURCE_ATTRS = (
    "request.", "self.request.", "flask.request.", "req.", "os.environ", "sys.argv",
    "input(", "raw_input(", "kwargs", "args.get", "request.args", "request.form",
    # Servlet/Spring/Flask 请求访问器：不依赖入口参数被传进来
    "getParameter(", "getHeader(", "getQueryString(", "getInputStream(", "getCookies(",
    "request.GET", "request.POST", "request.get_json", "request.values",
    # 上传文件名与 agent 工具参数：真实漏洞样本（letta sources.py / extras.py）的主要来源
    ".filename", "request.files", "files[", ".arguments", "tool_call",
    "request.json", "request.data", "params[", "argv[",
)
_SANITIZER_RE = re.compile(
    r"(?:\brealpath\b|\bsecure_filename\b|\bshlex\.quote\b|\bhtml\.escape\b|"
    r"\bescape\b|\bquote\b|\bint\s*\(|\bfloat\s*\(|\bbool\s*\(|\bisdigit\b|"
    r"\buuid\.UUID\b|\bbasename\b|\bnormpath\b|\burlencode\b)",
    re.IGNORECASE,
)

# sink 名 → 取第几个参数做"可控性"判断（0 起）
_SINKS: dict[str, int] = {
    "eval": 0, "exec": 0, "os.system": 0, "os.popen": 0,
    "open": 0, "io.open": 0,
    "requests.get": 0, "requests.post": 0, "requests.put": 0, "requests.delete": 0,
    "urllib.request.urlopen": 0, "urlopen": 0, "http.Get": 0, "http.Post": 0,
    "new URL": 0, "new File": 0, "new FileInputStream": 0, "new FileReader": 0,
    "os.Open": 0, "os.Remove": 0, "ioutil.ReadFile": 0, "Files.readAllBytes": 0,
    "subprocess.run": 0, "subprocess.call": 0, "subprocess.Popen": 0,
    "Runtime.getRuntime().exec": 0, "exec.Command": 0, "syscall.Exec": 0,
    "cursor.execute": 0, "executeQuery": 0, "db.Query": 0, "db.QueryRow": 0,
}
_SINK_CALL_RE = re.compile(
    r"(?P<sink>" + "|".join(re.escape(s) for s in sorted(_SINKS, key=len, reverse=True)) + r")"
    r"\s*\(\s*(?P<arg>[^,)]{0,120})",
)


class Taint:
    """单条变量的污点信息。"""

    __slots__ = ("state", "source", "path")

    def __init__(self, state: str, source: str = "", path: list[str] | None = None):
        self.state = state
        self.source = source
        self.path = path or []

    def extend(self, step: str) -> "Taint":
        return Taint(self.state, self.source, [step, *self.path][:6])

    def as_dict(self) -> dict[str, Any]:
        return {"state": self.state, "source": self.source, "path": self.path}


class _PyAnalyzer:
    """Python 切片内的顺序数据流；按行记录快照。"""

    def __init__(self, source: str, file: str | None = None, seeds_for=None):
        self.source = source
        self.file = file
        self.seeds_for = seeds_for          # 跨文件模式：None=参数默认可控（单文件过近似）
        self.snapshots: dict[int, dict[str, Taint]] = {}
        self.tree = None
        try:
            self.tree = ast.parse(source)
        except SyntaxError:
            # 切片可能从函数中间开始，语法不完整：退化为行级启发式
            self.tree = None

    # ---- 表达式求值 ----
    def _name(self, node: ast.AST, env: dict[str, Taint]) -> Taint | None:
        if not isinstance(node, ast.Name):
            return None
        if node.id in env:
            return env[node.id]
        if _SOURCE_NAME_RE.search(node.id):
            return Taint("reachable", f"name:{node.id}")
        return None

    def _taint_of(self, node: ast.AST | None, env: dict[str, Taint]) -> Taint | None:
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return None  # 字面量：常量，不是可控输入
        if isinstance(node, ast.Name):
            return self._name(node, env)
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    found = self._taint_of(value.value, env)
                    if found:
                        return found.extend("f-string")
            return None
        if isinstance(node, ast.BinOp):
            for side in (node.left, node.right):
                found = self._taint_of(side, env)
                if found:
                    return found.extend("concat")
            return None
        if isinstance(node, ast.Subscript):
            return self._taint_of(node.value, env)
        if isinstance(node, ast.Attribute):
            # request.args / self.request.json 之类
            text = _unparse(node)
            if text.startswith(("os.environ", "sys.argv")) or "getenv" in text:
                # 环境变量/启动参数是"配置"而不是"攻击者输入"：算成 reachable 会让
                # 所有读配置的 SSRF/路径 lead 都显得紧急。
                return Taint("config", f"attr:{text[:40]}")
            if any(text.startswith(prefix) or prefix in text for prefix in _SOURCE_ATTRS):
                return Taint("reachable", f"attr:{text[:40]}")
            base = self._taint_of(node.value, env)
            return base.extend("attr") if base else None
        if isinstance(node, ast.Call):
            text = _unparse(node.func)
            if _SANITIZER_RE.search(text):
                for arg in node.args:
                    found = self._taint_of(arg, env)
                    if found:
                        return Taint("sanitized", found.source, ["sanitized:" + text[:30]])
                return Taint("sanitized", f"call:{text[:30]}")
            if any(key in text for key in ("environ", "getenv", "argv")):
                # 同上：配置来源不算攻击者可控
                return Taint("config", f"call:{text[:40]}")
            if text in ("input", "raw_input"):
                return Taint("reachable", f"call:{text[:40]}")
            for arg in node.args:
                found = self._taint_of(arg, env)
                if found:
                    return found.extend(f"call:{text[:30]}")
            return None
        if isinstance(node, (ast.Compare, ast.BoolOp, ast.IfExp)):
            for child in ast.iter_child_nodes(node):
                found = self._taint_of(child, env)
                if found:
                    return found
        return None

    def _assign(self, target: ast.AST, value: ast.AST | None, env: dict[str, Taint]) -> None:
        if isinstance(target, ast.Name):
            found = self._taint_of(value, env)
            if found:
                env[target.id] = found.extend(f"assign:{target.id}")
            else:
                env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._assign(item, value, env)

    # ---- 语句 ----
    def _walk(self, stmts: list[ast.stmt], env: dict[str, Taint]) -> None:
        for stmt in stmts:
            self.snapshots[stmt.lineno] = dict(env)
            self._statement(stmt, env)

    def _statement(self, stmt: ast.stmt, env: dict[str, Taint]) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner = dict(env)
            seeds = {}
            if self.seeds_for is not None and self.file:
                seeds = self.seeds_for.seeds_for(self.file, stmt.name)
            for arg in [*stmt.args.args, *stmt.args.kwonlyargs]:
                if arg.arg in ("self", "cls"):
                    continue
                if arg.arg in seeds:
                    inner[arg.arg] = seeds[arg.arg]
                elif self.seeds_for is None:
                    # 单文件模式的过近似：参数一律视为可控
                    inner[arg.arg] = Taint("reachable", f"param:{arg.arg}")
                # 跨文件模式下未被传播到的参数保持 unknown
            self._walk(stmt.body, inner)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                self._assign(target, stmt.value, env)
        elif isinstance(stmt, ast.AnnAssign):
            self._assign(stmt.target, stmt.value, env)
        elif isinstance(stmt, ast.AugAssign):
            found = self._taint_of(stmt.value, env)
            if isinstance(stmt.target, ast.Name) and found:
                env[stmt.target.id] = found.extend(f"augassign:{stmt.target.id}")
        elif isinstance(stmt, (ast.If, ast.For, ast.While, ast.With, ast.Try)):
            for field in ("body", "orelse", "finalbody", "handlers"):
                block = getattr(stmt, field, None)
                if not block:
                    continue
                if field == "handlers":
                    for handler in block:
                        self._walk(getattr(handler, "body", []), dict(env))
                else:
                    self._walk(block, dict(env))
            if isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name):
                found = self._taint_of(stmt.iter, env)
                if found:
                    env[stmt.target.id] = found.extend("for-item")
        elif isinstance(stmt, ast.Return):
            self._taint_of(stmt.value, env)
        else:
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.Call):
                    self._taint_of(child, env)

    # ---- 对外 ----
    def taint_at(self, lineno: int, node: ast.AST | None) -> Taint | None:
        """在指定行处对表达式求值（跨文件传播用）。"""
        keys = [k for k in self.snapshots if k <= lineno]
        env = self.snapshots[max(keys)] if keys else {}
        return self._taint_of(node, env)

    def state_at(self, lineno: int, var: str | None) -> Taint:
        keys = [k for k in self.snapshots if k <= lineno]
        env = self.snapshots[max(keys)] if keys else {}
        if var and var in env:
            return env[var]
        if var and _SOURCE_NAME_RE.search(var):
            return Taint("reachable", f"name:{var}")
        if var is None:
            return Taint("constant", "literal")
        return Taint("unknown", f"var:{var}")

    def taint_text(self, lineno: int, text: str) -> Taint | None:
        """对一段源码文本求值（Go/Java 没有 ast，只能看标识符）。

        先去掉字符串字面量（`Get("p")` 里的 `p` 不是变量），再按出现顺序找
        第一个在环境里的标识符。找不到就返回 None（切片外来源 → 不传播）。
        """
        if not text or not text.strip():
            return None
        body = _STRING_LITERAL_RE.sub('""', text)
        if _SANITIZER_RE.search(body):
            return Taint("sanitized", f"expr:{text.strip()[:40]}")
        keys = [k for k in self.snapshots if k <= lineno]
        env = self.snapshots[max(keys)] if keys else {}
        for ident in re.findall(r"[A-Za-z_]\w*", body):
            if ident in env:
                return env[ident].extend(f"arg:{ident}")
        return None


def _unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001 - 反解析失败不应影响分析
        return ""


# ----------------------------------------------------------------------------
# 行级启发式（Go / Java 等无 ast 的语言）
# ----------------------------------------------------------------------------
# `func(` 是匿名函数字面量（defer/go/return/赋值），不是方法头，不能重置形参环境。
_GO_ANON_FUNC_LINE_RE = re.compile(r"\bfunc\s*\(")
# 不要求同一行闭合的方法头：跨行签名由 `_paren_match` 拼接后再取形参。
_GO_FUNC_HEAD_RE = re.compile(
    r"^\s*func\s+(?:\(\s*(?P<recv>[^)]*?)\s*\)\s*)?"
    r"(?P<name>(?!func\b)[A-Za-z_]\w*)\s*\("
)
_JAVA_FUNC_HEAD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|"
    r"native|default|strictfp)\s+)+(?P<head>[^(){};=]*?)\s*\("
)
# 匿名 http handler：`func(w http.ResponseWriter, r *http.Request)`。
# 它不是具名函数（拿不到函数名做种子查询），但 w/r 由 net/http 注入，
# 属于"入口参数"，因此行级直接当可控源处理（与具名入口同一档）。
_GO_HTTP_HANDLER_RE = re.compile(
    r"\bfunc\s*\(\s*(?P<w>[A-Za-z_]\w*)\s+http\.ResponseWriter\s*,"
    r"\s*(?P<r>[A-Za-z_]\w*)\s+\*?\s*http\.Request\s*\)"
)
# 赋值：`name = expr` / `name := expr`，以及 Go 一类的多赋值 `a, b := expr`。
# 多赋值的左值只收标识符列表：`a[0], b = ...` 这类下标左值行级不跟踪（宁可不猜）。
_ASSIGN_RE = re.compile(
    r"^\s*(?:let|var|const)?\s*(?P<names>[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
    r"\s*(?::=|=)\s*(?P<expr>.+)$"
)
# Java/Go 的类型声明：`String sql = ...` / `final int x = ...` / `var s string = ...`
_ASSIGN_TYPED_RE = re.compile(
    r"^\s*(?:final\s+)?(?:[A-Za-z_][\w.<>\[\], ]*?)\s+"
    r"(?P<names>[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
    r"\s*(?::=|=)\s*(?P<expr>.+)$"
)
_STRING_LITERAL_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`", re.S)
_ANNOTATION_SRC = r"@[A-Za-z_]\w*(?:\s*\([^)]*\))?"


def strip_line_comment(line: str) -> str:
    """去掉 `//` 行注释（引号内的 `//` 不算，如 "http://..."）。

    行级分析里注释掉的代码不是调用边/形参，必须去掉；块注释暂不处理（已知限制）。
    """
    quote = ""
    i = 0
    while i < len(line):
        char = line[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char == "/" and line[i + 1:i + 2] == "/":
            return line[:i]
        i += 1
    return line


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """按顶层分隔符切分，忽略 <> () [] {} 与字符串里的分隔符。"""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in text or "":
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("\"", "'"):
            quote = ch
            buf.append(ch)
            continue
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _strip_annotations(text: str) -> str:
    """删除 Java 注解（含嵌套括号与默认值），如 @RequestParam(defaultValue = "false")。"""
    out: list[str] = []
    i = 0
    while i < len(text):
        if text[i] != "@":
            out.append(text[i])
            i += 1
            continue
        i += 1
        while i < len(text) and (text[i].isalnum() or text[i] in "._"):
            i += 1
        if i < len(text) and text[i] == "(":
            depth = 0
            while i < len(text):
                if text[i] == "(":
                    depth += 1
                elif text[i] == ")":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
    return "".join(out)


def _strip_generics(text: str) -> str:
    previous = None
    while previous != text:
        previous = text
        text = re.sub(r"<[^<>]*>", "", text)
    return text


def param_names(text: str, lang: str = "go") -> list[str]:
    """把形参列表拆成形参名（行级近似）。

    修复点（2026-12-03）：
    - Java 注解含嵌套括号/默认值时先整体删除，再把泛型去掉后取最后一个标识符；
    - 顶层逗号切分（`Map<String, Integer> m` 不再被拆成两段）；
    - Go 多参数同类型（`a, b string`）与可变参数（`args ...string`）保持原行为。
    """
    names: list[str] = []
    cleaned = _strip_annotations(text or "")
    for item in _split_top_level(cleaned):
        item = item.strip()
        if not item:
            continue
        if lang == "java":
            item = _strip_generics(item)
        tokens = item.split()
        if not tokens:
            continue
        name = tokens[0] if lang != "java" else tokens[-1]
        name = name.strip().strip("*&[]").rstrip(".")
        if re.fullmatch(r"[A-Za-z_]\w*", name or ""):
            names.append(name)
    return names


def _paren_match(text: str, open_index: int) -> tuple[int, int]:
    """从 `text[open_index] == '('` 起配对括号，忽略字符串/字符字面量。"""
    depth = 0
    quote = ""
    i = open_index
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return 0, i
        i += 1
    return depth, -1


def _java_head_name(head: str) -> str:
    """方法头里取方法名；只有一个词说明是构造器（没有返回类型），不识别。"""
    tokens = (head or "").split()
    if len(tokens) < 2:
        return ""
    name = tokens[-1].strip()
    return name if re.fullmatch(r"[A-Za-z_]\w*", name or "") else ""


def _is_comma_ok_expr(expr: str) -> bool:
    """右值是否"逗号-ok"形态（map/切片索引、类型断言、通道接收）。

    这类右值只产出一个值，多赋值里的第二位是 ok 布尔，不是可控数据：
    `method, ok := methodMap[key]` 中 `ok` 不能跟 `method` 一起标成可控。
    """
    text = (expr or "").strip().rstrip(";").strip()
    if not text:
        return False
    if text.startswith("<-"):
        return True
    if re.search(r"\.\s*\(\s*[^()]*\)\s*$", text):
        return True
    return text.endswith("]") and "[" in text


def _assign_expr(env: dict[str, Taint], name: str, expr: str) -> None:
    """把单个 `name = expr` 的求值结果写进环境（`name == "_"` 时跳过）。"""
    if not name or name == "_":
        return
    if _SANITIZER_RE.search(expr):
        env[name] = Taint("sanitized", f"sanitized:{name}")
        return
    matched = next((key for key in env if re.search(rf"\b{re.escape(key)}\b", expr)), None)
    if matched:
        env[name] = env[matched].extend(f"assign:{name}")
    elif any(prefix in expr for prefix in _SOURCE_ATTRS) or _SOURCE_NAME_RE.search(expr):
        env[name] = Taint("reachable", f"expr:{expr[:40]}")
    else:
        env.pop(name, None)


def _assign_multi(env: dict[str, Taint], names: list[str], expr: str) -> None:
    """多赋值：能按位置对上就按位置绑定，否则整体下发给各左值。

    位置绑定：`a, b := f(x), g(y)`（左右个数相同）逐个求值。
    整体下发：`a, b := f(x)` 这种多返回值，行级拿不到返回位次，RHS 含污点时
    全部左值记为污点；`_` 跳过，逗号-ok 的 ok 位不算可控。
    """
    right = [part.strip() for part in _split_top_level(expr) if part.strip()]
    if len(names) > 1 and len(right) == len(names):
        for name, part in zip(names, right):
            _assign_expr(env, name, part)
        return
    comma_ok = len(names) > 1 and _is_comma_ok_expr(expr)
    for index, name in enumerate(names):
        if name == "_":
            continue
        if comma_ok and index > 0:
            env.pop(name, None)      # ok 标志：显式清掉上一轮残留，绝不标可控
            continue
        _assign_expr(env, name, expr)


def _line_heuristic(source: str, file: str | None = None, seeds_for=None) -> _PyAnalyzer:
    """Go/Java 的降级路径：按行传播赋值。

    不带 `seeds_for` 时函数参数视为可控源（单文件过近似）；带 `seeds_for` 时
    只把跨文件传播到的参数当可控，其余保持 unknown（与 Python 跨文件模式一致）。

    跨行签名：从方法头行起累计括号（忽略字符串），拼齐后再取形参；Java 的
    `@PathVariable(...)` 由 `param_names` 的注解剥离处理。

    赋值支持多左值（`a, b := expr` / `a, b = expr`）：左右个数相同按位置绑定；
    多返回值（`a, b := f(x)`）在 RHS 含污点时各左值都记污点；`_` 跳过；逗号-ok
    形态（`method, ok := m[key]`）只有第一个左值是值，`ok` 不算可控。
    """
    analyzer = _PyAnalyzer.__new__(_PyAnalyzer)
    analyzer.source = source
    analyzer.file = file
    analyzer.seeds_for = seeds_for
    analyzer.tree = None
    analyzer.snapshots = {}
    env: dict[str, Taint] = {}
    injected: set[str] = set()
    lines = source.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        line = strip_line_comment(lines[i])
        analyzer.snapshots[lineno] = dict(env)
        handler = _GO_HTTP_HANDLER_RE.search(line)
        if handler:
            for name in (handler.group("w"), handler.group("r")):
                env[name] = Taint("reachable", f"entry:http-handler:{name}")
            injected.update((handler.group("w"), handler.group("r")))
            i += 1
            continue
        header_name = ""
        is_go = False
        header = _GO_FUNC_HEAD_RE.match(line)
        if header:
            header_name = header.group("name")
            is_go = True
        elif not _GO_ANON_FUNC_LINE_RE.search(line):
            header = _JAVA_FUNC_HEAD_RE.match(line)
            if header:
                header_name = _java_head_name(header.group("head"))
        if header_name and header is not None:
            open_index = header.end() - 1
            joined = line
            depth, close = _paren_match(joined, open_index)
            while depth > 0 and i + 1 < len(lines):
                i += 1
                analyzer.snapshots[i + 1] = dict(env)
                joined += " " + strip_line_comment(lines[i]).strip()
                depth, close = _paren_match(joined, open_index)
            args = (joined[open_index + 1:close] if close >= 0
                    else joined[open_index + 1:])
            seeds: dict[str, Taint] = {}
            if seeds_for is not None:
                # 换函数就换作用域：先摘掉上一个函数注入的形参，避免跨函数串味
                for name in injected:
                    env.pop(name, None)
                injected = set()
                if file:
                    seeds = seeds_for.seeds_for(file, header_name) or {}
            for name in param_names(args or "", "go" if is_go else "java"):
                if seeds_for is None:
                    env[name] = Taint("reachable", f"param:{name}")
                elif name in seeds:
                    env[name] = seeds[name]
                if seeds_for is not None:
                    injected.add(name)
            i += 1
            continue
        assigned = _ASSIGN_RE.match(line) or _ASSIGN_TYPED_RE.match(line)
        if assigned:
            names = [part.strip() for part in assigned.group("names").split(",") if part.strip()]
            _assign_multi(env, names or [], assigned.group("expr"))
        i += 1
    return analyzer


# ----------------------------------------------------------------------------
# 对外接口
# ----------------------------------------------------------------------------
# 行级启发式的语言（没有可用的 ast 解析器）
LINE_LEVEL_LANGS = {"go", "golang", "java"}
# 会用到跨文件种子的语言：其他语言（js/php/...）interproc 不建图，传了种子只会
# 把形参从"单文件过近似 = reachable"降成 unknown，属于无谓的行为变化。
SEEDED_LANGS = LINE_LEVEL_LANGS | {"python", "py"}


def analyze(source: str, lang: str = "python", file: str | None = None,
            seeds_for=None) -> _PyAnalyzer:
    language = str(lang or "").lower()
    if language in LINE_LEVEL_LANGS:
        # Go/Java 显式走行级启发式：不要靠"ast.parse 恰好失败"来决定路径
        return _line_heuristic(source, file=file, seeds_for=seeds_for)
    analyzer = _PyAnalyzer(source, file=file, seeds_for=seeds_for)
    if analyzer.tree is not None:
        analyzer._walk(analyzer.tree.body, {})
        return analyzer
    # 语法不完整（切片从函数中间开始）或根本不是 Python：退回行级启发式
    return _line_heuristic(source, file=file,
                           seeds_for=seeds_for if language in SEEDED_LANGS else None)


def taint_of_expr(analyzer, lineno: int, expr) -> Taint | None:
    """对调用点实参求污点：Python 传 ast 节点，Go/Java 传源码文本。"""
    if isinstance(expr, str):
        return analyzer.taint_text(lineno, expr)
    return analyzer.taint_at(lineno, expr)


_SINK_ARG_RE = re.compile(
    r"(?P<sink>" + "|".join(re.escape(s) for s in sorted(_SINKS, key=len, reverse=True)) + r")"
    r"\s*\(\s*(?P<arg>[^,)\n]{0,120})",
    re.IGNORECASE,
)


def _first_identifier(expr: str) -> str | None:
    expr = expr.strip()
    if not expr or expr[0] in "\"'":
        return None
    match = re.match(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", expr)
    return match.group(0) if match else None


_STR_PREFIX_RE = re.compile(r"^(?P<prefix>[bBfFrRuU]{0,2})(?P<quote>['\"])")


def _classify_arg(analyzer, lineno: int, arg: str) -> Taint:
    """解析 sink 的实参表达式：字面量 / f-string / 字面量+变量 / 纯变量。"""
    text = arg.strip()
    if not text:
        return Taint("unknown", "empty")
    match = _STR_PREFIX_RE.match(text)
    if match:
        prefix = match.group("prefix")
        if "f" in prefix.lower():
            idents = re.findall(r"\{\s*([A-Za-z_]\w*)", text)
            for ident in idents:
                info = analyzer.state_at(lineno, ident)
                if info.state in ("reachable", "sanitized"):
                    return info
            # f-string 里出现了变量但追不到来源：可能是切片外传入，不能说"常量"
            return Taint("unknown", "f-string-var") if idents else Taint("constant", "f-string")
        if "+" in text:
            tail = text.split("+", 1)[1]
            if _SANITIZER_RE.search(tail):
                return Taint("sanitized", "literal+cast")
            idents = re.findall(r"[A-Za-z_]\w*", tail)
            for ident in idents:
                info = analyzer.state_at(lineno, ident)
                if info.state in ("reachable", "sanitized"):
                    return info
            if idents:
                return Taint("unknown", "literal+var")
        return Taint("constant", "literal")
    var = _first_identifier(text)
    if var is None:
        return Taint("constant", "literal")
    return analyzer.state_at(lineno, var)


def classify_sink_line(analyzer, lineno: int, line_text: str) -> dict[str, Any] | None:
    """判断某一行里的 sink 参数是否可控；没有 sink 返回 None。"""
    match = _SINK_ARG_RE.search(line_text)
    if not match:
        return None
    sink = match.group("sink")
    arg = match.group("arg").strip()
    info = _classify_arg(analyzer, lineno, arg)
    return {"sink": sink, "arg": arg[:80], "state": info.state,
            "source": info.source, "path": info.path}


# 只有"值会流到 sink"的类别才适合用污点分析判断；
# 硬编码密钥 / 弱算法 / 明文传输本身就是字面量，标成 constant 会被误读为误报。
FLOW_CATEGORIES = {
    "command_injection", "sql_injection", "path_traversal", "ssrf", "xss",
    "insecure_deserialization",
}


def _skip_non_flow(finding: dict[str, Any], counts: dict[str, int]) -> bool:
    category = str(finding.get("category") or "")
    if category in FLOW_CATEGORIES:
        return False
    finding["taint"] = {"state": "n/a", "source": "category", "path": [],
                        "reason": "该类别不依赖数据流（字面量本身即问题）"}
    counts["n/a"] = counts.get("n/a", 0) + 1
    return True


def annotate_findings(findings: list[dict[str, Any]], source: str,
                      line_start: int = 1, lang: str = "python") -> dict[str, int]:
    """给每条 finding 挂上 taint 结论（reachable / sanitized / constant / unknown）。

    返回各状态计数，便于在 CLI 里汇总。
    """
    analyzer = analyze(source, lang)
    counts: dict[str, int] = {}
    lines = source.splitlines()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if _skip_non_flow(finding, counts):
            continue
        line_no = finding.get("snippet_line")
        if line_no:
            rel = int(line_no) - int(line_start) + 1
        else:
            rel = int(finding.get("line_hint") or 0)
        if not (1 <= rel <= len(lines)):
            finding["taint"] = {"state": "unknown", "source": "no-line", "path": []}
        else:
            verdict = classify_sink_line(analyzer, rel, lines[rel - 1])
            finding["taint"] = verdict or {
                "state": "unknown", "sink": "", "arg": "", "source": "sink-not-found", "path": []}
        state = finding["taint"]["state"]
        counts[state] = counts.get(state, 0) + 1
    return counts

def annotate_file_findings(findings: list[dict[str, Any]], file_source: str,
                           lang: str = "python", file: str | None = None,
                           seeds_for=None) -> dict[str, int]:
    """按**整文件**做污点分析，再回填每条 finding 的绝对行。

    切片从函数中间开始时，切片级分析看不到参数定义，只能给 unknown；
    把同一文件的切片拼回文件后，参数/赋值链就完整了。
    """
    analyzer = analyze(file_source, lang, file=file, seeds_for=seeds_for)
    lines = file_source.splitlines()
    counts: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if _skip_non_flow(finding, counts):
            continue
        line_no = int(finding.get("snippet_line") or 0)
        if not (1 <= line_no <= len(lines)):
            finding["taint"] = {"state": "unknown", "source": "no-line", "path": []}
        else:
            finding["taint"] = classify_sink_line(
                analyzer, line_no, lines[line_no - 1]) or {
                "state": "unknown", "sink": "", "arg": "", "source": "sink-not-found", "path": []}
        state = finding["taint"]["state"]
        counts[state] = counts.get(state, 0) + 1
    return counts
