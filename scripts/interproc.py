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
4. 只处理 Python（ast）。Go/Java 的跨文件传播需要类型解析，当前不做，明确返回空。

产物：`param_seeds[(file, func_name)] = {param_name: Taint}`，
交给 `taint.analyze(..., param_seeds=...)` 使用。
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

from taint import Taint, _unparse
import taint as taint_mod

_ENTRY_DECORATORS = (
    "route", "get", "post", "put", "delete", "patch", "websocket",
    "command", "listen", "on_event", "handler", "api_view",
)
_ENTRY_NAMES = {"main", "handler", "handle", "run_server", "serve", "app"}


@dataclass
class FuncInfo:
    file: str
    name: str
    lineno: int
    params: list[str]
    node: ast.AST
    is_entry: bool = False
    qualname: str = ""


@dataclass
class CallSite:
    file: str
    func: str            # 调用发生的所在函数
    callee: str          # 被调函数名
    args: list[ast.AST]
    lineno: int


@dataclass
class Index:
    files: dict[str, str] = field(default_factory=dict)
    functions: dict[str, list[FuncInfo]] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    tainted_params: dict[tuple[str, str], dict[str, Taint]] = field(default_factory=dict)

    def seeds_for(self, file: str, func: str) -> dict[str, Taint]:
        return self.tainted_params.get((file, func), {})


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


def _collect(file: str, source: str, index: Index) -> None:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return

    def visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in [*node.args.args, *node.args.kwonlyargs]
                      if a.arg not in ("self", "cls")]
            info = FuncInfo(file=file, name=node.name, lineno=node.lineno,
                            params=params, node=node, is_entry=_is_entry(node, file))
            index.functions.setdefault(node.name, []).append(info)
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    callee = _unparse(child.func).split(".")[-1]
                    if callee:
                        index.calls.append(CallSite(file=file, func=node.name, callee=callee,
                                                    args=list(child.args), lineno=child.lineno))
            # 继续遍历嵌套定义
            for child in node.body:
                visit(child)
            return
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)


def build(files: dict[str, str]) -> Index:
    """files: {相对路径: 源码}。返回已建图（未传播）的 Index。"""
    index = Index(files=dict(files))
    for file, source in files.items():
        _collect(file, source, index)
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
            analyzer = taint_mod.analyze(source, "python", file=file, seeds_for=view)
            stats["analyses"] += 1
            for call in calls:
                callees = index.functions.get(call.callee)
                if not callees:
                    continue
                for callee in callees:
                    for position, arg in enumerate(call.args):
                        if position >= len(callee.params):
                            break
                        info = analyzer.taint_at(call.lineno, arg)
                        if info is None or info.state not in ("reachable", "config"):
                            continue
                        bucket = index.tainted_params.setdefault((callee.file, callee.name), {})
                        param = callee.params[position]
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