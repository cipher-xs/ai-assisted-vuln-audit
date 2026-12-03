"""跨文件数据流在 Go / Java 上的契约（行级近似）。

要证明四件事：
1. Go 的 http 入口（`http.ResponseWriter`/`*http.Request`、`ServeHTTP`、匿名
   `HandleFunc` handler）与 Java 的注解入口（`@GetMapping` 等）参数可控；
2. 按位传参能把入口实参传到 helper 的形参（多文件，迭代到不动点）；
3. 没有入口调用者的 helper 形参**不**默认可控（行级模式同样不能过近似）；
4. `taint.analyze(..., seeds_for=...)` 在 Go/Java 下能读到这些种子，并给出
   reachable / unknown 的 sink 结论；Python 既有行为不变。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import interproc  # noqa: E402
import taint  # noqa: E402

GO_API = '''package main

import (
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	helper(r.URL.Query().Get("p"))
}

func main() {
	http.HandleFunc("/read", handler)
}
'''

GO_FS = '''package main

import "os"

func helper(path string) {
	os.Open(path)
}
'''

GO_FS_ORPHAN = '''package main

import "os"

func helper(path string) {
	os.Open(path)
}

func other() {
	helper("static/config.yaml")
}
'''

GO_MULTI_PARAM = '''package main

import (
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	wrap("static/config.yaml", r.URL.Query().Get("p"))
}
'''

GO_MULTI_PARAM_HELPER = '''package main

import "os"

func wrap(a, b string) {
	os.Open(a)
	os.Open(b)
}
'''

GO_ANONYMOUS = '''package main

import (
	"net/http"
	"os"
)

func main() {
	http.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("p")
		os.Open(path)
	})
}
'''

GO_SERVE_HTTP = '''package main

import (
	"net/http"
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	helper(r.URL.Query().Get("p"))
}
'''

JAVA_CONTROLLER = '''package demo;

@RestController
public class FileController {
    @GetMapping("/read")
    public void handler(HttpServletRequest req) {
        service(req.getParameter("p"));
    }
}
'''

JAVA_SERVICE = '''package demo;

public class FileService {
    public void service(String path) throws Exception {
        new FileInputStream(path);
    }
}
'''

JAVA_SERVICE_ORPHAN = '''package demo;

public class FileService {
    public void service(String path) throws Exception {
        new FileInputStream(path);
    }

    public void other() {
        service("static/config.yaml");
    }
}
'''

JAVA_MULTI_PARAM = '''package demo;

@RestController
public class PairController {
    @PostMapping("/pair")
    public void handler(HttpServletRequest req) {
        pair("static", req.getParameter("p"));
    }
}
'''

JAVA_MULTI_PARAM_HELPER = '''package demo;

public class PairService {
    public void pair(String a, int b) throws Exception {
        new FileInputStream(a);
        new FileInputStream(String.valueOf(b));
    }
}
'''


def _index(files: dict[str, str]) -> interproc.Index:
    index = interproc.build(files)
    interproc.propagate(index)
    return index


def _sink_state(source: str, file: str, index, needle: str, lang: str) -> str:
    """在整文件里找含 needle 的行，返回该行 sink 的可控性结论。"""
    analyzer = taint.analyze(source, lang, file=file, seeds_for=index)
    for lineno, line in enumerate(source.splitlines(), 1):
        if needle in line:
            verdict = taint.classify_sink_line(analyzer, lineno, line)
            assert verdict is not None, f"{needle!r} 未被识别成 sink: {line!r}"
            return verdict["state"]
    raise AssertionError(f"没找到包含 {needle!r} 的行")


# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------
def test_go_http_handler_propagates_to_helper():
    index = _index({"api.go": GO_API, "fs.go": GO_FS})

    seeds = index.seeds_for("fs.go", "helper")
    assert "path" in seeds, index.tainted_params
    assert seeds["path"].state == "reachable"
    assert "via api.go:handler->helper" in seeds["path"].path[0]

    assert _sink_state(GO_FS, "fs.go", index, "os.Open", "go") == "reachable"


def test_go_servehttp_and_handlefunc_are_entries():
    index = _index({"api.go": GO_API, "server.go": GO_SERVE_HTTP, "fs.go": GO_FS})
    # main（无参数）与 ServeHTTP 都算入口
    assert ("api.go", "main") in index.tainted_params
    assert ("server.go", "ServeHTTP") in index.tainted_params
    assert "r" in index.seeds_for("server.go", "ServeHTTP")
    # HandleFunc("/read", handler) 注册的具名 handler 也算入口
    assert "r" in index.seeds_for("api.go", "handler")


def test_go_anonymous_http_handler_seeds_its_params():
    index = _index({"main.go": GO_ANONYMOUS})
    sentinel = interproc._GO_HTTP_ANON_NAME
    # 每个匿名 handler 现在有独立名字（__go_http_handler__:<line>），避免同文件共享种子
    keys = [name for (file, name) in index.tainted_params
            if file == "main.go" and name.startswith(sentinel)]
    assert keys, index.tainted_params
    seeds = index.seeds_for("main.go", keys[0])
    assert set(seeds) == {"w", "r"}, index.tainted_params
    assert seeds["r"].state == "reachable"
    # 匿名 handler 里的 path := r… → os.Open(path) 必须判 reachable
    assert _sink_state(GO_ANONYMOUS, "main.go", index, "os.Open", "go") == "reachable"


def test_go_multi_param_same_type_maps_by_position():
    index = _index({"api.go": GO_MULTI_PARAM, "fs.go": GO_MULTI_PARAM_HELPER})
    seeds = index.seeds_for("fs.go", "wrap")
    # `a, b string`：只有第 2 位（b）来自 r，第 1 位是字面量
    assert "b" in seeds and seeds["b"].state == "reachable", seeds
    assert "a" not in seeds, seeds
    analyzer = taint.analyze(GO_MULTI_PARAM_HELPER, "go", file="fs.go", seeds_for=index)
    lines = GO_MULTI_PARAM_HELPER.splitlines()
    a_line = next(i for i, line in enumerate(lines, 1) if "os.Open(a)" in line)
    b_line = next(i for i, line in enumerate(lines, 1) if "os.Open(b)" in line)
    assert taint.classify_sink_line(analyzer, a_line, lines[a_line - 1])["state"] == "unknown"
    assert taint.classify_sink_line(analyzer, b_line, lines[b_line - 1])["state"] == "reachable"


def test_go_method_with_receiver_is_collected():
    index = interproc.build({"server.go": GO_SERVE_HTTP})
    infos = index.functions.get("ServeHTTP", [])
    assert infos and infos[0].recv == "s *Server"
    assert infos[0].params == ["w", "r"]


def test_go_helper_without_entry_caller_stays_unknown():
    index = _index({"fs.go": GO_FS_ORPHAN})
    assert index.seeds_for("fs.go", "helper") == {}
    assert _sink_state(GO_FS_ORPHAN, "fs.go", index, "os.Open", "go") == "unknown"


def test_commented_out_call_does_not_create_edge():
    """行级近似也不能把注释掉的调用当成调用边（否则平白多出可控）。"""
    source = '''package main

import (
	"net/http"
	"os"
)

func handler(w http.ResponseWriter, r *http.Request) {
	// helper(r.URL.Query().Get("p"))
	_ = "http://example.com//x"
}
'''
    index = _index({"api.go": source, "fs.go": GO_FS})
    assert index.seeds_for("fs.go", "helper") == {}
    assert _sink_state(GO_FS, "fs.go", index, "os.Open", "go") == "unknown"


# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------
def test_java_annotation_entry_propagates_to_service():
    index = _index({"FileController.java": JAVA_CONTROLLER, "FileService.java": JAVA_SERVICE})

    seeds = index.seeds_for("FileService.java", "service")
    assert "path" in seeds, index.tainted_params
    assert seeds["path"].state == "reachable"
    assert "via FileController.java:handler->service" in seeds["path"].path[0]

    assert _sink_state(JAVA_SERVICE, "FileService.java", index,
                       "new FileInputStream", "java") == "reachable"


def test_java_multi_param_parses_declarator_order():
    index = _index({"PairController.java": JAVA_MULTI_PARAM,
                    "PairService.java": JAVA_MULTI_PARAM_HELPER})
    seeds = index.seeds_for("PairService.java", "pair")
    # `String a, int b`：第 2 位 b 来自 req，第 1 位是字面量
    assert "b" in seeds and seeds["b"].state == "reachable", seeds
    assert "a" not in seeds, seeds


def test_java_entry_detection_covers_mapping_annotations():
    index = interproc.build({"Ctrl.java": JAVA_CONTROLLER})
    assert ("Ctrl.java", "handler") in index.tainted_params
    assert "req" in index.seeds_for("Ctrl.java", "handler")


def test_java_multiline_signature_keeps_pathvariable_params():
    """跨行签名 + `@PathVariable(...)`：形参表必须拼齐，id 不能丢。"""
    controller = '''package demo;

public class MultiController {
    @PostMapping("/x")
    public String process(@PathVariable("id") int id,
            @RequestParam int page,
            Model model) {
        return service(id, page);
    }
}
'''
    service = '''package demo;

public class MultiService {
    public String service(int id, int page) {
        return "";
    }
}
'''
    index = _index({"MultiController.java": controller, "MultiService.java": service})
    seeds = index.seeds_for("MultiService.java", "service")
    assert seeds.get("id") and seeds["id"].state == "reachable", seeds
    assert seeds.get("page") and seeds["page"].state == "reachable", seeds


# ---------------------------------------------------------------------------
# Go：匿名函数不得当方法头；同名函数/方法/跨包函数不得互相污染
# ---------------------------------------------------------------------------
GO_ANON_FUNCS = '''package main

import (
	"net/http"
	"os"
)

func handler(w http.ResponseWriter, r *http.Request) {
	defer func() {
		helper(r.URL.Query().Get("p"))
	}()
	go func(x string) {
		helper(x)
	}(r.URL.Query().Get("q"))
}

func helper(path string) {
	os.Open(path)
}
'''


def test_go_defer_and_go_func_do_not_clear_outer_handler_seeds():
    """`defer func()` / `go func(...)` 不是方法头，不能清掉外层 handler 的 w/r。"""
    index = _index({"main.go": GO_ANON_FUNCS})
    seeds = index.seeds_for("main.go", "helper")
    assert "path" in seeds and seeds["path"].state == "reachable", seeds
    assert _sink_state(GO_ANON_FUNCS, "main.go", index, "os.Open", "go") == "reachable"


GO_SAME_NAME = '''package main

import (
	"context"
	"net/http"
)

func URLParam(r *http.Request, key string) string {
	return URLParamFromCtx(r.Context(), key)
}

func URLParamFromCtx(ctx context.Context, key string) string {
	return ""
}

type Context struct{}

func (x *Context) URLParam(key string) string {
	return ""
}

func WithValue(key, val any) string {
	return ""
}

func handler(w http.ResponseWriter, r *http.Request) {
	_ = URLParam(r, "id")
	var c *Context
	_ = c.URLParam("literal")
	_ = context.WithValue(r.Context(), "k", "v")
}
'''


def test_go_same_name_function_and_method_do_not_share_params():
    """`URLParam(r,key)` 与 `(*Context).URLParam(key)` 分桶；外部 context.WithValue 不绑本地同名函数。"""
    index = _index({"main.go": GO_SAME_NAME})
    free = index.seeds_for("main.go", "URLParam")
    assert free.get("r") and free["r"].state == "reachable", free
    assert "key" not in free or free["key"].state != "reachable", free

    buckets = {key: seeds for (file, key), seeds in index.tainted_params.items()
               if file == "main.go"}
    method = next((seeds for key, seeds in buckets.items()
                   if key.endswith(").URLParam")), {})
    assert "key" not in method or method["key"].state != "reachable", method
    # context.WithValue 是外部包调用，不能落到本地 middleware/main 的同名自由函数
    assert index.seeds_for("main.go", "WithValue") == {}, buckets


def test_java_helper_without_entry_caller_stays_unknown():
    index = _index({"FileService.java": JAVA_SERVICE_ORPHAN})
    assert index.seeds_for("FileService.java", "service") == {}
    assert _sink_state(JAVA_SERVICE_ORPHAN, "FileService.java", index,
                       "new FileInputStream", "java") == "unknown"


# ---------------------------------------------------------------------------
# 回归：Python 不受影响 / 性能约束仍成立
# ---------------------------------------------------------------------------
def test_python_behaviour_unchanged_in_mixed_build():
    api = "from flask import request\n\n@app.route('/r')\ndef handler():\n    return helper(request.args['p'])\n"
    helper = "def helper(path):\n    return open(path)\n"
    index = _index({"api.py": api, "fs.py": helper, "fs.go": GO_FS, "Svc.java": JAVA_SERVICE})
    seeds = index.seeds_for("fs.py", "helper")
    assert seeds["path"].state == "reachable"
    assert "via api.py:handler->helper" in seeds["path"].path[0]
    # 同一份 Go/Java 文件没有被误判成 Python：helper 参数仍保持 unknown
    assert index.seeds_for("fs.go", "helper") == {}
    assert index.seeds_for("Svc.java", "service") == {}


def test_analyses_stay_per_file_per_round_for_go_and_java():
    files = dict({"api.go": GO_API, "fs.go": GO_FS,
                  "FileController.java": JAVA_CONTROLLER, "FileService.java": JAVA_SERVICE})
    index = interproc.build(files)
    stats = interproc.propagate(index)
    assert stats["analyses"] <= len(files) * stats["rounds"]
    assert stats["analyses"] <= len(files) * 5


# ---------------------------------------------------------------------------
# 回归：Go 多赋值按位置绑定（逗号-ok 的 ok 不算可控）
# ---------------------------------------------------------------------------
GO_MULTI_ASSIGN = '''package main

import (
	"net/http"
	"os"
)

func routeHTTP(w http.ResponseWriter, r *http.Request) {
	method, ok := methodMap[r.Method]
	if !ok {
		return
	}
	handle(method, ok)
	os.Open(method)
}

func handle(method string, ok bool) {
	os.Open(method)
}
'''


def test_go_multi_assign_binds_value_but_not_comma_ok_flag():
    """`method, ok := methodMap[key]`：method 进环境，ok 不能跟着变可控。"""
    index = _index({"mux.go": GO_MULTI_ASSIGN})
    seeds = index.seeds_for("mux.go", "handle")
    assert seeds.get("method") and seeds["method"].state == "reachable", seeds
    # 逗号-ok 的第二位是布尔标志，不是可控数据
    assert "ok" not in seeds or seeds["ok"].state != "reachable", seeds
    # 行内环境：method 可控 → 同文件 sink 判 reachable
    assert _sink_state(GO_MULTI_ASSIGN, "mux.go", index, "os.Open(method)", "go") == "reachable"

    analyzer = taint.analyze(GO_MULTI_ASSIGN, "go", file="mux.go", seeds_for=index)
    ok_line = next(i for i, line in enumerate(GO_MULTI_ASSIGN.splitlines(), 1)
                   if "func handle" in line)
    assert analyzer.state_at(ok_line, "ok").state != "reachable"


def test_go_multi_assign_skips_blank_and_spreads_multi_return():
    """`_` 不进环境；多返回值解析不到位次时，RHS 含污点则各左值都算污点。"""
    source = '''package main

import "os"

func read(userPath string) {
	_, err := os.Open(userPath)
	a, b := lookup(userPath)
	os.Open(a)
	os.Open(b)
	os.Open(err)
}
'''
    analyzer = taint.analyze(source, "go")
    lines = source.splitlines()
    for name, expected in (("os.Open(a)", "reachable"), ("os.Open(b)", "reachable")):
        lineno = next(i for i, line in enumerate(lines, 1) if name in line)
        verdict = taint.classify_sink_line(analyzer, lineno, lines[lineno - 1])
        assert verdict["state"] == expected, (name, verdict)
    err_line = next(i for i, line in enumerate(lines, 1) if "os.Open(err)" in line)
    # `_` 被跳过；err 由多返回值整体下发时也带污点（保守），但至少 `_` 没进环境
    assert analyzer.state_at(err_line, "_").state != "reachable"


# ---------------------------------------------------------------------------
# 回归：Java 类级 @Controller 的粘性只覆盖该类体
# ---------------------------------------------------------------------------
JAVA_TWO_CLASSES = '''package demo;

import java.io.FileInputStream;

@RestController
public class ApiController {
    private final String brace = "}";

    @GetMapping("/read")
    public void handler(HttpServletRequest req) {
        service(req.getParameter("p"));
    }

    private void localHelper(String path) throws Exception {
        new FileInputStream(path);
    }
}

/* 类外注释里的假声明：class Ghost {
   public void compute(String path) {} }
*/
class PlainUtil {
    public void compute(String path) throws Exception {
        new File(path);
    }
}
'''

JAVA_TWO_CLASSES_SERVICE = '''package demo;

public class FileService {
    public void service(String path) throws Exception {
        new FileInputStream(path);
    }
}
'''


def test_java_sticky_entry_stops_at_class_boundary():
    """`@Controller` 只让本类体内的方法成为入口，类外方法必须回到普通 helper。"""
    index = _index({"TwoClasses.java": JAVA_TWO_CLASSES,
                    "FileService.java": JAVA_TWO_CLASSES_SERVICE})
    functions = {info.name: info for info in index.functions.get("compute", [])}
    assert functions and functions["compute"].is_entry is False
    assert index.seeds_for("TwoClasses.java", "compute") == {}
    assert _sink_state(JAVA_TWO_CLASSES, "TwoClasses.java", index,
                       "new File(path)", "java") == "unknown"


def test_java_sticky_entry_covers_methods_inside_the_controller_class():
    """类体内的方法（含字符串里出现 `}`）仍算入口，不被花括号误判打断。"""
    index = _index({"TwoClasses.java": JAVA_TWO_CLASSES})
    helper = index.functions["localHelper"][0]
    assert helper.is_entry is True
    assert index.seeds_for("TwoClasses.java", "localHelper")["path"].state == "reachable"
    # handler 的实参按位传到 service
    service_index = _index({"TwoClasses.java": JAVA_TWO_CLASSES,
                            "FileService.java": JAVA_TWO_CLASSES_SERVICE})
    seeds = service_index.seeds_for("FileService.java", "service")
    assert seeds["path"].state == "reachable"
    assert "via TwoClasses.java:handler->service" in seeds["path"].path[0]