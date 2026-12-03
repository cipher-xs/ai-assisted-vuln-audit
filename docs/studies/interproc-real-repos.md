# 跨文件传播（Go/Java）在真实仓库上的冒烟结果

> 日期：2026-12-03 · 目的：验证 `interproc.py` 的 Go/Java 支持在真实代码上是否可用（此前只在合成样例上测过）。
> 注意：这两个仓库**没有真值**，本文只报告"是否跑通 + 入口/传播是否合理"，不构成精度结论。

## 语料

| 仓库 | 语言 | commit | 文件 / 切片 |
|---|---|---|---|
| [go-chi/chi](https://github.com/go-chi/chi) | Go | `c64ed7d` | 90 / 172 |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | Java | `89f5693` | 50 / 64 |

均浅克隆到 `experiments/archive/downloads/`（gitignored，不入库），用仓库默认切片参数。

## 结果

```
GO/chi         : rounds=5 propagated=76 analyses=435 | seeded funcs 161 | findings 2（n/a 1, unknown 1）
JAVA/petclinic : rounds=2 propagated=4  analyses=80  | seeded funcs 22  | findings 0
```

- **入口判定有效**：Go 的 `func(w http.ResponseWriter, r *http.Request)` 被识别为 `__go_http_handler__`（w/r 种子为可控）；Java 的 `@Controller` 类方法被识别为入口（`OwnerController`/`VisitController`/`PetController` 等 22 个函数）。
- **传播有效**：Go 76 次、Java 4 次按位传播，两轮/五轮内收敛（Java 2 轮）。
- **没有足够 finding 来验证效果**：chi 只有 2 条（一条 n/a、一条 unknown），petclinic 0 条——这两个仓库本身很干净，规则层几乎无输出，因此**无法**用它们评估误报/漏报。

## 修复后复测（2026-12-03）

- **Java 形参解析已修**：注解（含嵌套括号/默认值）先整体剥离、泛型去重、按顶层逗号切分；
  `findOwner` 不再出现 `false`，样例：`addPaginationModel(page, model, paginated)`、
  `processCreationForm(owner, result, redirectAttributes)`。
- **Go 匿名 handler 独立种子**：名字改为 `__go_http_handler__:<行号>`（chi 上 362 条目 / 275 个不同名字），
  同文件多个 handler 不再共享 w/r。
- **rounds=5 不是缺陷**：用 `rounds=10` 复跑仍在第 5 轮停止（第 5 轮已无新增），属正常收敛。

仍未解决：Go 方法接收者不区分类型（Java 类级注解的粘性已在 2026-12-03 的 v2 收到类体内，
见 `go-java-holdout/notes.md` 的"修复复测"一节）。这两条写在 `interproc.py` docstring 的已知限制里。

## 修复前的实现缺陷（按影响排序）

1. **Java 形参解析被注解污染**：`findOwner` 的形参被解析成 `false`（把注解/默认值当成了参数名）。
   docstring 已声明"注解里的逗号会拆错"，但实际是**参数名整体取错**，会让按位映射错位。
2. **Go 伪函数聚合**：所有 `func(w,r)` 匿名/具名 handler 都映射到同一个 `__go_http_handler__`，
   `seeded funcs 161` 里大部分来自样例目录的 handler；同文件多个 handler 会共享种子。
3. **Go 5 轮才收敛**：`rounds=5` 说明还有未收敛的传播（上限默认 5），需要确认是否存在环导致的重复标记。
4. 两个仓库都几乎无 finding，说明**规则覆盖**而非数据流是当前瓶颈；跨语言传播的价值要等规则产出更多 lead 才能体现。

## 结论

- B（Go/Java 入口建模）在真实仓库上**能跑通、入口识别合理**，但 Java 形参解析和 Go 伪函数聚合会在真实项目里引入错位传播；
- 在修好这两点、并且有一份 Go/Java 真值集之前，**不建议把 `--interproc` 的 reachable 结论用于过滤**（与 Python 侧结论一致：队列取 reachable ∪ unknown）。

## 复现

```bash
git clone --depth 1 https://github.com/go-chi/chi.git experiments/archive/downloads/chi
git clone --depth 1 https://github.com/spring-projects/spring-petclinic.git experiments/archive/downloads/spring-petclinic
py -3.11 scripts/slice_source.py --target experiments/archive/downloads/chi --output experiments/runs/_real/go_slices.jsonl --config config/config.yaml
py -3.11 scripts/run_baseline.py --slices experiments/runs/_real/go_slices.jsonl --output experiments/runs/_real/go_baseline.jsonl --interproc
# Java 同理
```