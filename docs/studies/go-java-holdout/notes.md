# Go / Java 入口可达性真值集（只读分析）

> 目的：验证 `scripts/interproc.py` 的"入口函数形参 → 按位传播到 helper 形参"，**不是**找漏洞。
> 语料为 `experiments/archive/downloads/{spring-petclinic,chi}`（已有本地克隆，未重新下载）。
> 未修改任何 `.py` / `prompts/` / `baseline/`，未 git commit。

## 规模

| 项 | Java (petclinic) | Go (chi) | 合计 |
|---|---|---|---|
| 条目 | 20 | 30 | **50** |
| expected=reachable | 15 | 22 | **37** |
| expected=unknown | 5 | 8 | **13** |
| 实测命中 reachable | 11/15 | 18/22 | **29/37 (78.4%)** |
| 实测判为 unknown | 5/5 | 6/8 | **11/13**（2 条误报 reachable） |

语料范围：Java 全仓库 50 个 `.java`（另用 `src/main/java` 30 文件复跑）；Go 全仓库 90 个 `.go`（另剔除 35 个 `_test.go`、55 文件复跑）。两种范围**逐条结论完全一致**，说明命中不依赖测试代码。统计：Java `rounds=2 propagated=4`，Go `rounds=5 propagated=76`。

字段约定：`file` 是**入口所在文件**（负例在语料内无入口调用路径，故为 `""`；`GJ-049` 的 `main` 在样例目录）；`callee_file`/`callee_func`/`param` 是被验证的下游形参，命中判定只看 `seeds_for(callee_file, callee_func)[param].state`。Go 的入口是匿名 `func(w http.ResponseWriter, r *http.Request)`，`entry_func` 写外层函数名（RealIP / RequestLogger / Recoverer / BasicAuth / ThrottleWithOpts / CleanPath / Mount），工具内部记为 `__go_http_handler__:<行号>`。

复现（`seeds_for` 直接核对，命中 = 该形参 state 为 `reachable`）：

```python
import os, sys; sys.path.insert(0, "scripts"); import interproc
root = "experiments/archive/downloads/chi"; exts = {".go"}   # Java 换成 petclinic + {".java"}
files = {os.path.relpath(os.path.join(d,f), root).replace("\\","/"): open(os.path.join(d,f), encoding="utf-8", errors="replace").read()
         for d,_,fs in os.walk(root) if ".git" not in d for f in fs if os.path.splitext(f)[1] in exts}
idx = interproc.build(files); interproc.propagate(idx)
print(idx.seeds_for("context.go", "URLParam"))   # {"r": reachable, "key": reachable}
```

## 命中 / 失配归因（实测，不是推测）

- **Java 11 条 reachable 命中里只有 4 条是真正的按位传播**（GJ-001~004，`PetController.updatePetDetails` → `setName/setBirthDate/setType/addPet`）；另 7 条（GJ-005~011）是 `@Controller` 类级注解把**同类体内的方法全部当入口**（v2 已把范围收到类体，见下节），callee 自己已是入口，与传播无关。这是 over-approximation，不是能力。
- **Java 4 条应可达却 unknown**：多行方法签名被截断。`findPet`/`processNewVisitForm`（首行无 `)`）根本没有 FuncInfo；`processUpdateOwnerForm` 在 `@PathVariable(...)` 的 `)` 处被截断，`ownerId` 丢失。因此 `Owner.getPet(id)`、`Owner.addVisit(petId/visit)`、`BaseEntity.setId(id)` 全部拿不到种子。
- **Go 18 条命中全部来自按位传播**（含 2 跳：`RequestLogger→NewLogEntry→GetReqID/GetClientIP`，`routeHTTP→FindRoute→findRoute`）。
- **Go 4 条应可达却 unknown**：(a) `defer func() {` / `return func(next http.Handler)...` 被 `_GO_JAVA_PARAM_RE` 的 Java 分支误判成"名为 `func` 的方法头"，把外层 handler 的 `w/r` 种子清掉（GJ-025、GJ-028）；(b) `method, ok := methodMap[...]` 多赋值不进入环境 → `method` 形参不可达（GJ-038、GJ-041）。
- **2 条误报（应为 unknown 却 reachable）**：GJ-047 `URLParam`——自由函数 `URLParam(r, key)` 与方法 `(*Context).URLParam(key)` 同名合并，实参位 0 的 `r` 落到方法的唯一形参 `key`，再经 `URLParamFromCtx(r.Context(), key)` 二次污染；GJ-050 `middleware.WithValue`——与 `context.WithValue(...)` 跨包同名合并（`mux.go:87`）。

## 修复复测（2026-12-03，v2）

复测口径与命令不变（`py -3.11 docs/studies/go-java-holdout/evaluate.py`，自动对比 HEAD）。

| 项 | 修前 | 修后 |
|---|---|---|
| reachable 命中 | 35/37 (94.6%) | **37/37 (100%)** |
| unknown 判对 | 13/13 | **13/13 (100%)** |
| 误报 | 0 | **0** |
| 按位传播（path 首段 `via`） | 28/35 | **30/37**（Go 22，Java 8） |

改动只两处：

1. `scripts/taint.py::_line_heuristic` 支持多赋值（`_assign_multi`）：左右个数相同按位置绑定；`a, b := f(x)` 这类多返回值在 RHS 含污点时各左值都记污点；`_` 跳过；逗号-ok 形态（`method, ok := m[key]`、`x.(T)`、`<-ch`）只有左值第一位是值，`ok` 显式**不**标可控。据此 `GJ-038`（`FindRoute.method`）、`GJ-041`（`findRoute.method`）从 `missing` → `reachable`，路径是 `via mux.go:routeHTTP->FindRoute` / `via tree.go:FindRoute->findRoute`，属按位传播而非入口兜底。
2. `scripts/interproc.py::_collect_java` 用花括号深度跟踪类体（`_strip_block_comments` 先去块注释、`_brace_events` 忽略字符串里的括号；跨行签名被吃掉的行也计数）：类级 `@Controller/@RestController` 的粘性只覆盖该类体，类体闭合（深度回落到开括号之前）即重置，类外/嵌套普通类的方法不再继承粘性。另修掉一处变量复用 bug：方法签名括号配对结果曾覆盖花括号深度 `depth`。

**语义变化说明（无 GT 变动）**：Java 仍 15/15 命中、按位 8 条，没有任何 GT 从命中变漏。被移除的过近似是"**类外/后续其他类**的方法也算入口"——本次语料 50 个 Java 文件里没有 GT 依赖这一点，故 GT 无变化；类体内 7 条（GJ-005~011）仍在，因为它们本来就在各自 `@Controller` 类的类体里，语义上确属类级入口，仍不计入按位传播。新增 4 条回归测试（`tests/test_interproc_langs.py`：Go 多赋值按位/逗号-ok、`_` 与多返回值、Java 类外方法不算入口、类体内方法仍算入口），pytest 223 passed / 3 skipped。

## 跳过的站点与原因（未写入真值）

1. **Spring Data 仓库接口**：`OwnerRepository.findByLastNameStartingWith/findById/save`、`VetRepository.findAll`、`PetTypeRepository.findPetTypes` —— 无方法体，按位映射不适用（题面示例里的 `findByLastNameStartingWith` 正因此跳过）。
2. **框架回调/反射派发**：`Formatter.parse/print`、`Validator.validate/supports`、`@InitBinder`/`@ModelAttribute` 注册、Bean 表单绑定 setter —— 无调用点，写进真值会把"调用图无路径"包装成缺陷。
3. **Go 接口/函数值派发**：`Router`/`Middlewares`/`LogFormatter`/`render.Renderer`（`r.With(paginate)`、`render.Bind(r,data)`、`f.NewLogEntry`、`next.ServeHTTP`）—— 按名匹配会把不同实现混成一条边。
4. **需要返回值/字段传播的值**：`pet.getId()`、`owner.getLastName()`、`r.Header.Get(...)`、`chi.URLParam(...)` 返回值 —— `interproc` docstring 明确不做返回值/字段传播，单列会被误判为缺陷。
5. 跨行调用实参（`_split_call_args` 不闭合时整段当一个实参）、块注释内的代码。

## 三个例子

1. **GJ-004（真传播命中）** `PetController.java:197 owner.addPet(pet)` → `Owner.addPet.pet`，`pet` 是入口方法形参，位 0 映射成立，实测 `reachable`。
2. **GJ-013（语义可达、实测漏）** `VisitController.java:108 owner.addVisit(petId, visit)`，`petId` 为 `@PathVariable int`，语义应可达；但 `processNewVisitForm` 多行签名未识别，实测 `unknown`。
3. **GJ-050（语义应 unknown、实测误报）** `middleware/value.go:9 WithValue(key, val any)` 在 production 代码无调用点，只被 `value_test.go` 用；实测 `reachable`，来源是 `mux.go:87` 的 `context.WithValue(...)` 同名跨包合并。

## 局限（≤400 字）

语料小（50 / 90 文件）、两个仓库本身很"干净"，真值只覆盖"入口形参 → 下游形参"这一层，不涉及返回值、字段、全局与容器元素；因此**不能**用来评估漏洞检出率。结论绑定本机当前 `interproc`/`taint` 实现与声明的文件集合（含/不含测试两种范围逐条一致，但换切片参数不保证一致）。Java 侧 7/15 的命中来自类级 `@Controller` 过近似而非按位传播，"78% 命中"不等于传播准；真正可归因于按位传播的 Java 样本只有 4 条，不足以给精度结论。负例的"unknown"只表示**调用图内无可达路径**，Spring 绑定、框架派发在运行期确实接收用户数据，故本真值不得当作"该形参不可控"的证据。另新观察到两处系统性偏差（Go `defer func()` 被当方法头、同名函数/方法/跨包合并导致位错位），建议修复后再评估 precision。

（另：`GJ-047` / `GJ-050` 两条负例是在排查上述位错位问题时按"调用图无入口可达路径"的标准补入的。）