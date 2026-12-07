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
* **Go / Java**：**行级近似**（正则），不做类型解析；Java 跨行签名会按括号配对拼接。
  函数种子按"文件 + 接收者类型/类名"分桶，调用点先解析接收者再按位传参。

  - Go 函数/方法：`func Name(params)` 与 `func (recv) Name(params)`。
    入口：`main`、`ServeHTTP`、形参里带 `http.ResponseWriter` + `http.Request`、
    以及 `HandleFunc("...", name)` 注册进去的具名 handler；
    匿名 `func(w http.ResponseWriter, r *http.Request)` 记为伪函数
    `__go_http_handler__`（它的 w/r 由 net/http 注入，行级直接算可控）。
    `defer func()` / `return func(...)` / `go func(...)` 是匿名函数字面量，
    不会被当成方法头，也不改变当前所在函数。
  - Java 方法：`修饰符 返回类型 Name(params)`；签名跨行时从方法头起累计括号
    （忽略字符串）拼齐后再取形参（构造器仍不识别）。入口：`main`、以及注解
    `@GetMapping/@PostMapping/@RequestMapping/@RestController/@Controller/@Path`
    覆盖的方法。`@RestController/@Controller` 是类级注解：按花括号深度跟类体，
    粘性只作用于该类体内部的方法（嵌套的普通类不继承；类外的后续方法不再算入口）。
  - 按位传参的实参求值走 `taint.taint_text()`：去掉字符串字面量后，按标识符
    在当行环境里的污点取值（Go/Java 没有 ast，这是能给出的最强证据）。

已知限制（明确降级，不假装支持）
--------------------------------
* 行级近似：跨行调用实参、多行表达式解析不了——参数/实参错位时宁可不传播（不猜）。
* Java 重载：同一个类里的同名方法共享一个种子桶，按位置映射到所有同名 callee；
  重载参数个数不同时只传播两者都存在的位。
* Java 构造器（无返回类型）、泛型签名里的逗号、注解里的逗号会拆错形参。
* Go 方法接收者：种子桶带接收者类型，调用点只做词法解析（接收者变量/包名/
  参数个数）；接口动态派发、字段链的静态类型不处理，解析不到时按参数个数回退。
* 调用图仍非类型系统：Java 继承来的方法（如 `Pet.setName` 实际定义在
  `NamedEntity`）解析不到类内时按同名/参数个数回退；Go 自由函数按目录/包名
  隔离，外部包（如 `context.WithValue`）不会落到本仓库同名函数上。**跨语言不建边**
  （`.py` 里调 `helper` 不会把 `helper.go` 的形参标成可控）。
* 只做参数种子，不做返回值/字段/全局变量传播。

产物：`tainted_params[(file, 桶键)] = {param_name: Taint}`；桶键对自由函数是裸名，
对方法带接收者类型/类名（`(*Context).URLParam`、`Owner#addPet`）。
`Index.seeds_for(file, func_name)` 仍可按裸名查询（同文件内解析到具体桶），
交给 `taint.analyze(..., seeds_for=index)` / `annotate_file_findings(...)` 使用。
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

from taint import (
    Taint,
    _split_top_level,
    _strip_annotations,
    _strip_generics,
    _unparse,
    param_names,
    strip_line_comment,
)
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
    # `func` 不能作为方法名：匿名函数字面量不是方法头。
    r"(?P<name>(?!func\b)[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)"
)
# 匿名函数字面量（defer/go/return/赋值）不是方法头：`func(` 后面紧跟的
# 括号组之后没有"方法名 + `(`"。具名方法 `func (recv) Name(` 不在此列。
_GO_ANON_FUNC_RE = re.compile(
    r"\bfunc\s*\((?![^()]*\)\s*[A-Za-z_]\w*\s*\()"
)
_GO_HTTP_ANON_RE = re.compile(
    r"\bfunc\s*\(\s*(?P<w>[A-Za-z_]\w*)\s+http\.ResponseWriter\s*,"
    r"\s*(?P<r>[A-Za-z_]\w*)\s+\*?\s*http\.Request\s*\)"
)
_GO_HANDLER_REG_RE = re.compile(
    r"\bHandleFunc\s*\(\s*[^,()]+,\s*(?P<name>[A-Za-z_]\w*)\s*\)"
)
_GO_PACKAGE_RE = re.compile(r"^\s*package\s+(?P<name>[A-Za-z_]\w*)")
_GO_IMPORT_RE = re.compile(r'(?:(?P<alias>[A-Za-z_]\w*)\s+)?"(?P<path>[^"]+)"')

_JAVA_ENTRY_ANNOTATIONS = (
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
    "RequestMapping", "RestController", "Controller", "Path",
)
# 类级注解：粘性只覆盖被注解的类体（按花括号深度跟类边界），不跨类
_JAVA_STICKY_ANNOTATIONS = {"restcontroller", "controller"}
_JAVA_ANNOTATION_RE = re.compile(
    r"@(?P<name>" + "|".join(_JAVA_ENTRY_ANNOTATIONS) + r")\b"
)
# 方法头（不要求同一行出现 `)`）：修饰符 + （泛型/返回类型）+ 方法名 + `(`。
# 构造器没有返回类型（head 只有一个词），行级保持不识别（与历史行为一致）。
_JAVA_METHOD_HEAD_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|"
    r"native|default|strictfp)\s+)+"
    r"(?P<head>[^(){};=]*?)\s*\("
)
_JAVA_CLASS_RE = re.compile(
    r"\b(?:class|record|interface|enum)\s+(?P<name>[A-Za-z_]\w*)"
)
_JAVA_TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|transient|volatile)\s+)*"
    r"(?P<type>[A-Z][\w.$]*)\s+(?P<name>[A-Za-z_]\w*)\s*(?:=|;|\[)"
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
    recv: str = ""       # Go 方法接收者原文（如 `c *Context`）
    owner: str = ""      # Go: 接收者类型（`*Context`）；Java: 类名
    lang: str = "python"


@dataclass
class CallSite:
    file: str
    func: str            # 调用发生的所在函数
    callee: str          # 被调函数名
    args: list[Any]      # Python: ast 节点；Go/Java: 实参源码文本
    lineno: int
    lang: str = "python"
    recv: str = ""              # 选择器接收者原文（`chi`/`c`/`this.owners`）
    enclosing_owner: str = ""   # 所在函数/类的 owner（Go 接收者类型 / Java 类名）
    enclosing_recv: str = ""    # 所在 Go 方法的接收者变量（`mx`）


@dataclass
class Index:
    files: dict[str, str] = field(default_factory=dict)
    functions: dict[str, list[FuncInfo]] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    tainted_params: dict[tuple[str, str], dict[str, Taint]] = field(default_factory=dict)
    go_package: dict[str, str] = field(default_factory=dict)            # file -> package
    go_imports: dict[str, set[str]] = field(default_factory=dict)       # file -> 导入包名
    go_packages: dict[str, set[str]] = field(default_factory=dict)      # package -> 目录集合
    java_classes: set[str] = field(default_factory=set)
    java_types: dict[str, dict[str, str]] = field(default_factory=dict)  # file -> 变量类型

    def seeds_for(self, file: str, func: str) -> dict[str, Taint]:
        """按 `(file, 函数名)` 取种子；同名方法分桶后仍支持裸函数名查询。

        优先返回自由函数（无接收者/类名）的桶；否则找本文件里裸名相同的
        方法桶（唯一或有多个时合并）。不回退到其他文件，避免跨包/跨语言同名污染。
        """
        return _lookup_seeds(self.tainted_params, file, func)


def _bucket_key(lang: str, owner: str, name: str) -> str:
    """函数桶键：自由函数用裸名；方法带接收者类型/类名，避免同名合并。"""
    if not owner:
        return name
    return f"({owner}).{name}" if lang == "go" else f"{owner}#{name}"


def _bare_func(bucket: str) -> str:
    if "#" in bucket:
        return bucket.rsplit("#", 1)[1]
    if bucket.startswith("(") and ")." in bucket:
        return bucket.rsplit(").", 1)[1]
    return bucket.rsplit(".", 1)[-1]


def _merge_seeds(buckets: list[dict[str, Taint]]) -> dict[str, Taint]:
    if len(buckets) == 1:
        return buckets[0]
    merged: dict[str, Taint] = {}
    for bucket in buckets:
        for param, info in bucket.items():
            merged.setdefault(param, info)
    return merged


def _lookup_seeds(table, file: str, func: str) -> dict[str, Taint]:
    direct = table.get((file, func))
    if direct is not None:
        return direct
    same_file = [seeds for (f, bucket), seeds in table.items()
                 if f == file and _bare_func(bucket) == func]
    if same_file:
        return _merge_seeds(same_file)
    # 不做跨文件回退：同名函数（尤其跨语言/跨包）不是同一条边，回退会平白污染。
    return {}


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
    # Django/Flask 视图：首参是 request/req 即视为外部入口（否则靶场/业务代码一条都播不到）
    args = [a.arg for a in getattr(node.args, "args", [])]
    if args and args[0] in ("request", "req"):
        return True
    if node.name in ("do_GET", "do_POST", "do_PUT", "do_DELETE", "do_HEAD") or \
            node.name == "index" and args and args[0] == "self":
        return True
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


def _selector_before(line: str, col: int) -> str:
    """取调用名之前的接收者/包限定表达式（`c`、`chi`、`this.owners`）。

    只做词法回退：允许标识符、`.`、`$`；连续链（`mx.tree`）整体返回，
    由调用点解析时再看根名字。
    """
    i = col - 1
    while i >= 0 and line[i].isspace():
        i -= 1
    if i < 0 or line[i] != ".":
        return ""
    i -= 1
    while i >= 0 and line[i].isspace():
        i -= 1
    end = i + 1
    while i >= 0 and (line[i].isalnum() or line[i] in "_$."):
        i -= 1
    return line[i + 1:end]


def _iter_calls(line: str):
    """按出现顺序产出 (callee, args, col, receiver)。跳过关键字/注解/`new X(`。"""
    for match in _CALL_RE.finditer(line):
        callee = match.group("callee")
        if callee in _SKIP_CALLEES:
            continue
        before = line[:match.start()].rstrip()
        if before.endswith(("new", "@")):
            continue
        yield (callee, _split_call_args(line, match.end()), match.start(),
               _selector_before(line, match.start()))


def _pkg_dir(file: str) -> str:
    return str(file).replace("\\", "/").rsplit("/", 1)[0] if "/" in str(file) else ""


def _go_owner(recv: str) -> str:
    """`c *Context` / `c Context` / `*Context` → 接收者类型（保留 `*`）。"""
    parts = (recv or "").replace("\t", " ").split()
    if not parts:
        return ""
    return parts[-1].strip()


def _go_recv_var(recv: str) -> str:
    parts = (recv or "").replace("\t", " ").split()
    return parts[0] if len(parts) >= 2 else ""


def _collect_go_imports(file: str, line: str, index: Index, open_block: bool) -> bool:
    """收集 import 里的包名，返回是否仍处于 `import (` 块内。"""
    for match in _GO_IMPORT_RE.finditer(line):
        path = match.group("path")
        if path.startswith(("C", "embed")) and "/" not in path:
            continue
        segments = [seg for seg in path.split("/") if seg]
        names: set[str] = set()
        alias = match.group("alias")
        if alias and alias not in (".", "_"):
            names.add(alias)
        if segments:
            last = segments[-1]
            if re.fullmatch(r"v\d+", last) and len(segments) >= 2:
                last = segments[-2]
            token = re.match(r"[A-Za-z_]\w*", last)
            if token:
                names.add(token.group(0))
        index.go_imports.setdefault(file, set()).update(names)
    return open_block and ")" not in line


def _record_calls(index: Index, file: str, text: str, func: str, lineno: int,
                  lang: str, owner: str = "", recv_var: str = "") -> None:
    for callee, args, _col, recv in _iter_calls(text):
        index.calls.append(CallSite(file=file, func=func, callee=callee, args=args,
                                    lineno=lineno, lang=lang, recv=recv,
                                    enclosing_owner=owner, enclosing_recv=recv_var))


def _collect_go(file: str, source: str, index: Index) -> None:
    current = ""
    current_owner = ""
    current_recv = ""
    registered: set[str] = set()
    in_import = False
    for lineno, raw in enumerate(source.splitlines(), 1):
        line = strip_line_comment(raw)
        stripped = line.strip()
        package = _GO_PACKAGE_RE.match(line)
        if package:
            index.go_package[file] = package.group("name")
            in_import = False
            continue
        if in_import:
            in_import = _collect_go_imports(file, line, index, True)
            continue
        if stripped.startswith("import"):
            block = "(" in stripped and ")" not in stripped
            body = stripped[len("import"):] if not block else stripped
            _collect_go_imports(file, body, index, False)
            in_import = block
            continue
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
            # 匿名 handler 不改变 current：body 里的调用仍记在外层函数名下。
            continue
        header = _GO_FUNC_RE.match(line)
        if header is not None and _GO_ANON_FUNC_RE.search(line):
            # 匿名函数字面量不得改变 current；`func (recv) Name(` 正常匹配。
            header = None
        if header:
            name = header.group("name")
            recv_raw = (header.group("recv") or "").strip()
            params = param_names(header.group("params") or "", "go")
            index.functions.setdefault(name, []).append(
                FuncInfo(file=file, name=name, lineno=lineno, params=params,
                         is_entry=_go_is_entry(name, header.group("params") or ""),
                         recv=recv_raw, owner=_go_owner(recv_raw), lang="go"))
            current = name
            current_owner = _go_owner(recv_raw)
            current_recv = _go_recv_var(recv_raw)
            scan_from = header.end()
        else:
            scan_from = 0
        _record_calls(index, file, line[scan_from:], current, lineno, "go",
                      current_owner, current_recv)
    # `HandleFunc("/x", namedHandler)` 注册的具名 handler 由 net/http 调用 → 入口
    for name in registered:
        for info in index.functions.get(name, []):
            if info.file == file and info.lang == "go":
                info.is_entry = True


def _go_is_entry(name: str, params_text: str) -> bool:
    if name in _GO_ENTRY_NAMES:
        return True
    return "http.ResponseWriter" in params_text and "http.Request" in params_text


def _paren_scan(text: str, open_index: int) -> tuple[int, int]:
    """从 `text[open_index] == '('` 起配对括号；忽略字符串/字符字面量。

    返回 (未闭合深度, 匹配的 `)` 下标)；没闭合时下标为 -1。Java 签名跨行时
    用它对拼接后的文本重新计数。
    """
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


def _java_method_name(head: str) -> str:
    tokens = (head or "").split()
    if len(tokens) < 2:      # 构造器：没有返回类型，保持不识别
        return ""
    name = tokens[-1].strip()
    return name if re.fullmatch(r"[A-Za-z_]\w*", name or "") else ""


def _java_param_types(text: str) -> dict[str, str]:
    types: dict[str, str] = {}
    for item in _split_top_level(_strip_annotations(text or "")):
        clean = _strip_generics(item).strip()
        tokens = clean.split()
        if len(tokens) < 2:
            continue
        name = tokens[-1].strip("*&[]")
        type_name = tokens[0].strip("*&[]")
        if re.fullmatch(r"[A-Za-z_]\w*", name or "") and type_name:
            types[name] = type_name
    return types


def _strip_block_comments(line: str, in_block: bool) -> tuple[str, bool]:
    """去掉块注释（`/* ... */`），跨行用返回的 in_block 续传。

    字符串/字符字面量里的 `/*` 不算注释；行注释仍交给 `strip_line_comment`。
    Java 的类边界要按花括号数，注释里的 `{` / "class X" 不能参与，所以单独做一遍。
    """
    out: list[str] = []
    quote = ""
    i = 0
    while i < len(line):
        char = line[i]
        if in_block:
            if char == "*" and line[i + 1:i + 2] == "/":
                in_block = False
                i += 2
                continue
            out.append(" ")
            i += 1
            continue
        if quote:
            out.append(char)
            if char == "\\":
                out.append(line[i + 1:i + 2])
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in "\"'":
            quote = char
            out.append(char)
            i += 1
            continue
        if char == "/" and line[i + 1:i + 2] == "*":
            in_block = True
            i += 2
            continue
        out.append(char)
        i += 1
    return "".join(out), in_block


def _brace_events(line: str) -> list[tuple[int, str]]:
    """一行里（已去注释的）花括号的位置；忽略字符串/字符字面量里的括号。"""
    events: list[tuple[int, str]] = []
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
        elif char in "\"'":
            quote = char
        elif char in "{}":
            events.append((i, char))
        i += 1
    return events


def _collect_java(file: str, source: str, index: Index) -> None:
    current = ""
    current_class = ""
    pending_entry = False
    pending_sticky = False     # 已见类级入口注解，等下一个 class 声明绑定
    class_pending = False      # 已见 class 声明，等它的类体 `{`
    class_sticky = False       # 这个类体是否类级入口（@Controller/@RestController）
    class_frames: list[tuple[int, bool]] = []   # (类体开括号后的深度, 是否类级入口)
    depth = 0
    type_env = index.java_types.setdefault(file, {})
    # 统一去注释（块注释跨行续传）：类边界按花括号数，注释里的 `{` 与
    # `class Xxx` 字样不能参与，否则会把类帧提前弹出/误开。
    code_lines: list[str] = []
    in_block = False
    for raw in source.splitlines():
        code, in_block = _strip_block_comments(raw, in_block)
        code_lines.append(strip_line_comment(code))

    def apply_braces(text: str) -> None:
        nonlocal depth, class_pending
        for _, brace in _brace_events(text):
            if brace == "{":
                depth += 1
                if class_pending:
                    # class 声明后的第一个 `{` 才是类体；方法体的 `{` 只加深度
                    class_frames.append((depth, class_sticky))
                    class_pending = False
            else:
                depth = max(0, depth - 1)
                while class_frames and depth < class_frames[-1][0]:
                    class_frames.pop()

    i = 0
    while i < len(code_lines):
        line = code_lines[i]
        lineno = i + 1
        for annotation in _JAVA_ANNOTATION_RE.finditer(line):
            if annotation.group("name").lower() in _JAVA_STICKY_ANNOTATIONS:
                # 类级注解：粘性只作用于紧随其后的那个类体，不跨类
                pending_sticky = True
            else:
                pending_entry = True
        cls = _JAVA_CLASS_RE.search(line)
        if cls:
            current_class = cls.group("name")
            index.java_classes.add(current_class)
            class_pending = True
            class_sticky = pending_sticky
            pending_sticky = False
        # 按花括号深度跟踪类体：深度回落到类体开括号之前时出栈。
        apply_braces(line)
        # 只有最内层类体是 @Controller/@RestController 类时才是 sticky 入口：
        # 嵌套的普通类（含类外方法）不继承外层的粘性。
        sticky_entry = bool(class_frames and class_frames[-1][1])
        declared = _JAVA_TYPE_DECL_RE.match(line)
        if declared:
            type_env[declared.group("name")] = declared.group("type")
        header = _JAVA_METHOD_HEAD_RE.match(line)
        name = _java_method_name(header.group("head")) if header else ""
        if not name:
            _record_calls(index, file, line, current, lineno, "java", current_class)
            i += 1
            continue
        open_index = header.end() - 1
        joined = line
        paren_depth, close = _paren_scan(joined, open_index)
        while paren_depth > 0 and i + 1 < len(code_lines):
            i += 1
            # 跨行签名被吃掉的这些行里的 `{`/`}` 也要计数：方法的 `{` 丢了会让
            # 后面的 `}` 把类帧提前弹出（class 边界就失效了）。
            apply_braces(code_lines[i])
            joined += " " + code_lines[i].strip()
            paren_depth, close = _paren_scan(joined, open_index)
        params_text = (joined[open_index + 1:close] if close >= 0
                       else joined[open_index + 1:])
        params = param_names(params_text, "java")
        type_env.update(_java_param_types(params_text))
        index.functions.setdefault(name, []).append(
            FuncInfo(file=file, name=name, lineno=lineno, params=params,
                     is_entry=(sticky_entry or pending_entry or name == "main"
                          or name in ("doGet", "doPost", "doPut", "doDelete")
                          or "HttpServletRequest" in (params_text or "")),
                     owner=current_class, lang="java"))
        pending_entry = False
        current = name
        if close >= 0:
            _record_calls(index, file, joined[close + 1:], name, i + 1, "java",
                          current_class)
        i += 1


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
    for file, package in index.go_package.items():
        index.go_packages.setdefault(package, set()).add(_pkg_dir(file))
    # 入口函数：参数默认可控（这是唯一"白给"的可控来源）
    for funcs in index.functions.values():
        for info in funcs:
            if info.is_entry:
                bucket = index.tainted_params.setdefault(
                    (info.file, _bucket_key(info.lang, info.owner, info.name)), {})
                bucket.update({
                    param: Taint("reachable", f"entry:{info.file}:{info.name}")
                    for param in info.params
                })
    # 名称全局唯一的方法额外挂一个裸函数名别名（同一个 dict 对象），
    # 兼容 `seeds_for(file, "ServeHTTP")` 这类历史查询，同时不丢接收者/类名分桶。
    counts: dict[str, int] = {}
    for funcs in index.functions.values():
        for info in funcs:
            counts[info.name] = counts.get(info.name, 0) + 1
    for funcs in index.functions.values():
        for info in funcs:
            if counts.get(info.name) != 1:
                continue
            key = (info.file, _bucket_key(info.lang, info.owner, info.name))
            bucket = index.tainted_params.get(key)
            if bucket is not None:
                index.tainted_params[(info.file, info.name)] = bucket
    return index


def _candidates_by_arity(infos: list[FuncInfo], args: list[Any]) -> list[FuncInfo]:
    """按实参个数过滤重载；没有精确匹配时保留全部（行级近似不猜）。"""
    exact = [info for info in infos if len(info.params) == len(args)]
    return exact or infos


def _resolve_owner(index: Index, call: CallSite) -> str:
    """尽力解析选择器接收者的类型：Go 接收者变量 / Java this、类名、变量声明。"""
    if not call.recv:
        return ""
    root = call.recv.split(".")[0]
    if call.lang == "go":
        if call.enclosing_recv and root == call.enclosing_recv:
            return call.enclosing_owner
        return ""
    if root in ("this", "super"):
        return call.enclosing_owner
    known = index.java_types.get(call.file, {})
    if root in known:
        return known[root]
    if root in index.java_classes:
        return root
    return ""


def _resolve_callees(index: Index, call: CallSite) -> list[FuncInfo]:
    """把调用点解析到具体函数：接收者类型/类名、包限定、目录、参数个数。"""
    infos = [info for info in index.functions.get(call.callee, [])
             if info.lang == call.lang]
    if not infos:
        return []
    if call.lang == "python":
        return infos

    recv = call.recv
    if call.lang == "go" and recv:
        root = recv.split(".")[0]
        if root == recv and root in index.go_packages:
            dirs = index.go_packages[root]
            pkg_funcs = [info for info in infos
                         if not info.owner and _pkg_dir(info.file) in dirs]
            return _candidates_by_arity(pkg_funcs, call.args) if pkg_funcs else []
        if root == recv and root in index.go_imports.get(call.file, set()):
            # `context.WithValue(...)` 这类外部包调用不是本仓库同名函数的边。
            return []

    owner = _resolve_owner(index, call)
    if owner:
        same = [info for info in infos if info.owner == owner]
        if same:
            return _candidates_by_arity(same, call.args)

    if recv:
        methods = [info for info in infos if info.owner]
        if methods:
            return _candidates_by_arity(methods, call.args)
        # 未知接收者 + 自由函数：只认同目录，避免跨包同名函数互相污染。
        same_dir = [info for info in infos
                    if not info.owner and _pkg_dir(info.file) == _pkg_dir(call.file)]
        return _candidates_by_arity(same_dir, call.args) if same_dir else []

    if call.lang == "java":
        same_class = [info for info in infos if info.owner == call.enclosing_owner]
        if same_class:
            return _candidates_by_arity(same_class, call.args)
    for pool in (
        [info for info in infos if info.file == call.file],
        [info for info in infos if _pkg_dir(info.file) == _pkg_dir(call.file)],
        infos if len(infos) == 1 else [],
    ):
        if pool:
            return _candidates_by_arity(pool, call.args)
    return []


class _SeedView:
    """某一轮传播使用的**冻结**种子视图。

    同一轮内对同一文件只解析一次，分析结果必须稳定；因此把种子快照下来，
    本轮新增的传播结果留到下一轮生效（仍是不动点迭代，收敛性不变）。
    """

    def __init__(self, snapshot: dict[tuple[str, str], dict[str, Taint]]):
        self._snapshot = snapshot

    def seeds_for(self, file: str, func: str) -> dict[str, Taint]:
        return _lookup_seeds(self._snapshot, file, func)


def propagate(index: Index, rounds: int = 5) -> dict[str, Any]:
    """沿调用边按位传参，迭代到不动点；返回统计信息。

    性能约束：每轮**每个文件只解析/分析一次**（历史实现是每个 call site 重新解析，
    400 个函数要 2.7s，且随函数数平方增长）。`analyses` 用于回归测试断言这一点。

    Go/Java 的实参是源码文本，经 `taint.taint_of_expr` 求值；Python 仍是 ast 节点。
    每条调用边先解析到具体函数（接收者类型/类名），再按位置映射形参。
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
                callees = _resolve_callees(index, call)
                for callee in callees:
                    for position, arg in enumerate(call.args):
                        if position >= len(callee.params):
                            break
                        param = callee.params[position]
                        if not param:
                            continue
                        info = taint_mod.taint_of_expr(analyzer, call.lineno, arg)
                        if info is None or info.state not in ("reachable", "config"):
                            continue
                        bucket = index.tainted_params.setdefault(
                            (callee.file, _bucket_key(callee.lang, callee.owner, callee.name)), {})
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