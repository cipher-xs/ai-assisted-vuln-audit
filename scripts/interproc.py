"""跨文件数据流：用调用图把"入口参数可控"传播到下游函数的参数上。

为什么需要
----------
`taint.py` 只在单个文件内分析。真实仓库里大量 sink 在 helper 里：

    # api.py
    def handler(request):
        return helper(request.args["p"])

    # fs.py
    def helper(path):
        return open(path)          # 文件内看：path 是参数 → unknown

结果是 47/81 条 lead 停在 unknown，人工没法只看 reachable。

做法（刻意保守）
----------------
1. 只把**入口函数**的参数当作可控：路由装饰器、`main`、`__main__` 里的调用、
   以及 request/argv 这类直接源。普通 helper 的参数不默认可控——过近似会把
   所有参数都变成 reachable，等于没分析。
2. 沿调用边按位传参：caller 里第 i 个实参可控 → callee 第 i 个形参可控。
3. 迭代到不动点（默认 5 轮），每轮的路径记下"由谁传入"。
4. 每轮每个文件只解析/分析一次（`stats["analyses"]` 是回归断言点）。

支持的语言
----------
* **Python**：`ast` 精确解析（函数、嵌套定义、调用实参都是语法树节点）。
* **Go / Java**：**行级近似**（正则），不做类型解析、不做跨行签名拼接。

  - Go 函数/方法：`func Name(params)` 与 `func (recv) Name(params)`。
    入口：`main`、`ServeHTTP`、形参里带 `http.ResponseWriter` + `http.Request`、
    以及 `HandleFunc("...", name)` 注册进去的具名 handler；
    匿名 `func(w http.ResponseWriter, r *http.Request)` 记为伪函数
    `__go_http_handler__`（它的 w/r 由 net/http 注入，行级直接算可控）。
  - Java 方法：`修饰符 返回类型 Name(params)`（构造器与多行签名不识别）。
    入口：`main`、以及注解 `@GetMapping/@PostMapping/@RequestMapping/
    @RestController/@Controller/@Path` 覆盖的方法。`@RestController/@Controller`
    是类级注解，行级拿不到类边界，因此当它出现后，**该文件中后续方法一律视为入口**
    （偏过近似，宁可多标 reachable 也不漏）。
  - 按位传参的实参求值走 `taint.taint_text()`：去掉字符串字面量后，按标识符
    在当行环境里的污点取值（Go/Java 没有 ast，这是能给出的最强证据）。

已知限制（明确降级，不假装支持）
--------------------------------
* 行级近似：跨行签名、跨行调用实参、多行表达式解析不了——参数/实参错位时宁可
  不传播（不猜）。
* Java 重载：同名方法共享一个种子桶，且按位置映射到**所有**同名 callee；重载
  参数个数不同时只传播两者都存在的位。
* Java 构造器（无返回类型）、泛型签名里的逗号、注解里的逗号会拆错形参。
* Go 方法接收者：只按方法名建边，不区分接收者类型；接口动态派发不处理。
* Go/Java 的调用图是"按名字匹配"的（和 Python 分支一致），跨包同名函数会被
  视作同一个 callee——偏过近似；但**跨语言不建边**（`.py` 里调 `helper` 不会把
  `helper.go` 的形参标成可控），否则混合仓库会凭空多出可控。
* 只做参数种子，不做返回值/字段/全局变量传播。

产物：`param_seeds[(file, func_name)] = {param_name: Taint}`，
交给 `taint.analyze(..., seeds_for=index)` / `annotate_file_findings(..., seeds_for=index)`
使用。
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from taint import Taint, _unparse, param_names, strip_line_comment
import taint as taint_mod

_ENTRY_DECORATORS = (
    "route", "get", "post", "put", "delete", "patch", "websocket",
    "command", "listen", "on_event", "handler", "api_view",
)
_ENTRY_NAMES = {"main", "handler", "handle", "run_server", "serve", "app"}

# ---------------------------------------------------------------------------
# 语言判定 / 行级正则
# ---------------------------------------------------------------------------
_GO_ENTRY_NAMES = {"main", "ServeHTTP"}
_GO_HTTP_ANON_NAME = "__go_http_handler__"
_GO_FUNC_RE = re.compile(
    r"^\s*func\s+(?:\(\s*(?P<recv>[^)]*?)\s*\)\s*)?"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)"
)
_GO_HTTP_ANON_RE = re.compile(
    r"\bfunc\s*\(\s*(?P<w>[A-Za-z_]\w*)\s+http\.ResponseWriter\s*,"
    r"\s*(?P<r>[A-Za-z_]\w*)\s+\*?\s*http\.Request\s*\)"
)
_GO_HANDLER_REG_RE = re.compile(
    r"\bHandleFunc\s*\(\s*[^,()]+,\s*(?P<name>[A-Za-z_]\w*)\s*\)"
)

_JAVA_ENTRY_ANNOTATIONS = (
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
    "RequestMapping", "RestController", "Controller", "Path",
)
# 类级注解：行级拿不到类边界，出现后本文件后续方法都算入口（过近似）
_JAVA_STICKY_ANNOTATIONS = {"restcontroller", "controller"}
_JAVA_ANNOTATION_RE = re.compile(
    r"@(?P<name>" + "|".join(_JAVA_ENTRY_ANNOTATIONS) + r")\b"
)
_JAVA_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|"
    r"native|default|strictfp)\s+)+"
    r"(?:<[^>]{1,80}>\s*)?[\w<>\[\]]+\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)"
)

_CALL_RE = re.compile(r"\b(?P<callee>[A-Za-z_]\w*)\s*\(")
_SKIP_CALLEES = {
    # 控制流/声明关键字：不是函数调用
    "if", "for", "foreach", "while", "switch", "return", "else", "new", "case",
    "catch", "do", "try", "finally", "throw", "throws", "assert", "select",
    "defer", "go", "func", "range", "var", "const", "type", "package", "import",
    "class", "interface", "enum", "struct", "public", "private", "protected",
    "static", "final", "abstract", "synchronized", "super", "this", "when",
    "sizeof", "instanceof", "typeof", "await", "yield", "elif",
    # 内建/常见非用户函数：没有 FuncInfo 也会被跳过，这里只减少噪声
    "make", "len", "cap", "append", "panic", "recover", "print", "println",
    "delete", "copy", "string", "int", "byte", "rune", "float64", "float32",
    "bool", "error", "System", "String", "Integer", "Long", "Double", "Boolean",
}

_EXT_LANG = {".go": "go", ".java": "java", ".py": "python", ".pyi": "python"}


def _lang_of(file: str) -> str:
    """按扩展名判定语言；未知扩展名仍按 Python 处理（保持历史行为）。"""
    name = str(file).lower()
    for suffix, lang in _EXT_LANG.items():
        if name.endswith(suffix):
            return lang
    return "python"


@dataclass
class FuncInfo:
    file: str
    name: str
    lineno: int
    params: list[str]
    node: ast.AST | None = None
    is_entry: bool = False
    qualname: str = ""
    recv: str = ""       # Go 方法接收者（仅行级近似，不参与建边）
    lang: str = "python"


@dataclass
class CallSite:
    file: str
    func: str            # 调用发生的所在函数
    callee: str          # 被调函数名
    args: list[Any]      # Python: ast 节点；Go/Java: 实参源码文本
    lineno: int
    lang: str = "python"


@dataclass
class Index:
    files: dict[str, str] = field(default_factory=dict)
    functions: dict[str, list[FuncInfo]] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    tainted_params: dict[tuple[str, str], dict[str, Taint]] = field(default_factory=dict)

    def seeds_for(self, file: str, func: str) -> dict[str, Taint]:
        return self.tainted_params.get((file, func), {})


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------
def _decorator_names(node: ast.AST) -> list[str]:
    names = []
    for deco in getattr(node, "decorator_list", []) or []:
        target = deco.func if isinstance(deco, ast.Call) else deco
        names.append(_unparse(target).lower())
    return names


def _is_entry(node: ast.FunctionDef | ast.AsyncFunctionDef, file: str) -> bool:
    if node.name in _ENTRY_NAMES or node.name.endswith(("_handler", "_view", "_endpoint")):
        return True
    return any(token in deco for deco in _decorator_names(node) for token in _ENTRY_DECORATORS)


def _collect_python(file: str, source: str, index: Index) -> None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return

    def visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in [*node.args.args, *node.args.kwonlyargs]
                      if a.arg not in ("self", "cls")]
            info = FuncInfo(file=file, name=node.name, lineno=node.lineno,
                            params=params, node=node, is_entry=_is_entry(node, file),
                            lang="python")
            index.functions.setdefault(node.name, []).append(info)
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    callee = _unparse(child.func).split(".")[-1]
                    if callee:
                        index.calls.append(CallSite(file=file, func=node.name, callee=callee,
                                                    args=list(child.args), lineno=child.lineno,
                                                    lang="python"))
            # 继续遍历嵌套定义
            for child in node.body:
                visit(child)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)


# ---------------------------------------------------------------------------
# Go / Java（行级）
# ---------------------------------------------------------------------------
def _split_call_args(text: str, start: int) -> list[str]:
    """从 `(` 之后（text[start]）按顶层逗号切实参；括号/引号内的逗号不算。

    行级近似：跨行实参会切不完整——此时返回整段剩余文本，交给 `taint_text`
    兜底（找不到环境变量就不传播，不猜）。
    """
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    closed = False
    i = start
    while i < len(text):
        char = text[i]
        if quote:
            buf.append(char)
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in "\"'`":
            quote = char
            buf.append(char)
            i += 1
            continue
        if char in "([{":
            depth += 1
            buf.append(char)
        elif char in ")]}":
            if depth == 0:
                closed = True
                break
            depth -= 1
            buf.append(char)
        elif char == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(char)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    if not closed and depth > 0:
        # 跨行调用：行尾还没闭合，整段当一个实参（不假装能解析）
        return [text[start:].strip()]
    return [arg for arg in args if arg]


def _iter_calls(line: str):
    """按出现顺序产出 (callee, args, col)。跳过关键字、`new X(`、注解 `@X(`。"""
    for match in _CALL_RE.finditer(line):
        callee = match.group("callee")
        if callee in _SKIP_CALLEES:
            continue
        before = line[:match.start()].rstrip()
        if before.endswith(("new", "@")):
            continue
        yield callee, _split_call_args(line, match.end()), match.start()


def _collect_go(file: str, source: str, index: Index) -> None:
    current = ""
    registered: set[str] = set()
    for lineno, line in enumerate(source.splitlines(), 1):
        line = strip_line_comment(line)
        # `HandleFunc("/x", namedHandler)` 注册的具名 handler 由 net/http 调用 → 入口
        for reg in _GO_HANDLER_REG_RE.finditer(line):
            registered.add(reg.group("name"))
        anonymous = _GO_HTTP_ANON_RE.search(line)
        if anonymous:
            params = [anonymous.group("w"), anonymous.group("r")]
            # 每个匿名 handler 用唯一名字，避免同文件多个 handler 共享种子
            anon_name = f"{_GO_HTTP_ANON_NAME}:{lineno}"
            index.functions.setdefault(anon_name, []).append(
                FuncInfo(file=file, name=anon_name, lineno=lineno,
                         params=params, is_entry=True, lang="go"))
            continue
        header = _GO_FUNC_RE.match(line)
        if header:
            name = header.group("name")
            params = param_names(header.group("params") or "", "go")
            index.functions.setdefault(name, []).append(
                FuncInfo(file=file, name=name, lineno=lineno, params=params,
                         is_entry=_go_is_entry(name, header.group("params") or ""),
                         recv=(header.group("recv") or "").strip(), lang="go"))
            current = name
            scan_from = header.end()
        else:
            scan_from = 0
        for callee, args, _col in _iter_calls(line[scan_from:]):
            index.calls.append(CallSite(file=file, func=current, callee=callee,
                                        args=args, lineno=lineno, lang="go"))
    # `HandleFunc("/x", namedHandler)` 注册的具名 handler 由 net/http 调用 → 入口
    for name in registered:
        for info in index.functions.get(name, []):
            if info.file == file and info.lang == "go":
                info.is_entry = True


def _go_is_entry(name: str, params_text: str) -> bool:
    if name in _GO_ENTRY_NAMES:
        return True
    return "http.ResponseWriter" in params_text and "http.Request" in params_text


def _collect_java(file: str, source: str, index: Index) -> None:
    current = ""
    pending_entry = False
    sticky_entry = False
    for lineno, line in enumerate(source.splitlines(), 1):
        line = strip_line_comment(line)
        for annotation in _JAVA_ANNOTATION_RE.finditer(line):
            if annotation.group("name").lower() in _JAVA_STICKY_ANNOTATIONS:
                sticky_entry = True
            pending_entry = True
        header = _JAVA_METHOD_RE.match(line)
        if header:
            name = header.group("name")
            params = param_names(header.group("params") or "", "java")
            index.functions.setdefault(name, []).append(
                FuncInfo(file=file, name=name, lineno=lineno, params=params,
                         is_entry=sticky_entry or pending_entry or name == "main",
                         lang="java"))
            pending_entry = False
            current = name
            scan_from = header.end()
        else:
            scan_from = 0
        for callee, args, _col in _iter_calls(line[scan_from:]):
            index.calls.append(CallSite(file=file, func=current, callee=callee,
                                        args=args, lineno=lineno, lang="java"))


_COLLECTORS = {"python": _collect_python, "go": _collect_go, "java": _collect_java}


def _collect(file: str, source: str, index: Index, lang: str | None = None) -> None:
    collector = _COLLECTORS.get(lang or _lang_of(file), _collect_python)
    collector(file, source, index)


def build(files: dict[str, str]) -> Index:
    """files: {相对路径: 源码}。返回已建图（未传播）的 Index。

    语言按扩展名判定（`.py`/`.go`/`.java`），未知扩展名仍按 Python 处理。
    """
    index = Index(files=dict(files))
    for file, source in files.items():
        _collect(file, source, index, _lang_of(file))
    # 入口函数：参数默认可控（这是唯一"白给"的可控来源）
    for funcs in index.functions.values():
        for info in funcs:
            if info.is_entry:
                index.tainted_params.setdefault((info.file, info.name), {}).update({
                    param: Taint("reachable", f"entry:{info.file}:{info.name}")
                    for param in info.params
                })
    return index


class _SeedView:
    """某一轮传播使用的**冻结**种子视图。

    同一轮内对同一文件只解析一次，分析结果必须稳定；因此把种子快照下来，
    本轮新增的传播结果留到下一轮生效（仍是不动点迭代，收敛性不变）。
    """

    def __init__(self, snapshot: dict[tuple[str, str], dict[str, Taint]]):
        self._snapshot = snapshot

    def seeds_for(self, file: str, func: str) -> dict[str, Taint]:
        return self._snapshot.get((file, func), {})


def propagate(index: Index, rounds: int = 5) -> dict[str, Any]:
    """沿调用边按位传参，迭代到不动点；返回统计信息。

    性能约束：每轮**每个文件只解析/分析一次**（历史实现是每个 call site 重新解析，
    400 个函数要 2.7s，且随函数数平方增长）。`analyses` 用于回归测试断言这一点。

    Go/Java 的实参是源码文本，经 `taint.taint_of_expr` 求值；Python 仍是 ast 节点。
    """
    stats: dict[str, Any] = {"rounds": 0, "propagated": 0, "analyses": 0}
    calls_by_file: dict[str, list[CallSite]] = {}
    for call in index.calls:
        calls_by_file.setdefault(call.file, []).append(call)

    for round_no in range(1, rounds + 1):
        snapshot = {(file, name): dict(seeds)
                    for (file, name), seeds in index.tainted_params.items()}
        view = _SeedView(snapshot)
        changed = 0
        for file, calls in calls_by_file.items():
            source = index.files.get(file)
            if source is None:
                continue
            analyzer = taint_mod.analyze(source, _lang_of(file), file=file, seeds_for=view)
            stats["analyses"] += 1
            for call in calls:
                callees = index.functions.get(call.callee)
                if not callees:
                    continue
                for callee in callees:
                    if callee.lang != call.lang:
                        # 只绑定同语言的 callee：跨语言同名函数（utils.py / utils.go）
                        # 不是同一条调用边，绑上会平白把对方的形参标成可控。
                        continue
                    for position, arg in enumerate(call.args):
                        if position >= len(callee.params):
                            break
                        param = callee.params[position]
                        if not param:
                            continue
                        info = taint_mod.taint_of_expr(analyzer, call.lineno, arg)
                        if info is None or info.state not in ("reachable", "config"):
                            continue
                        bucket = index.tainted_params.setdefault((callee.file, callee.name), {})
                        existing = bucket.get(param)
                        if existing is not None and existing.state == info.state:
                            continue
                        bucket[param] = Taint(
                            info.state, info.source,
                            [f"via {call.file}:{call.func}->{callee.name}", *info.path][:6])
                        changed += 1
        stats["rounds"] = round_no
        stats["propagated"] += changed
        if not changed:
            break
    return stats