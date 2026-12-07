# 语义类真值集：预注册标注协议

## 为什么要单独做

规则能表达的是"单行危险模式"；LLM 若要有不可替代价值，只能体现在**规则写不出来的语义类**：
跨函数污点、二次注入、鉴权缺失/越权、状态机绕过。当前所有实验（CVE 0/2、研判 AUC 0.5、
letta 三次并集 0 新增 TP）都不能证明这类价值，因为**没有对应真值**。

## 候选来源（脚本自动，不自动判定）

```powershell
py -3.11 scripts/run_baseline.py --slices experiments/runs/letta_llm/slices.jsonl `
  --output experiments/runs/letta_llm/baseline_interproc.jsonl --interproc
py -3.11 scripts/extract_semantic_candidates.py `
  --results experiments/runs/letta_llm/baseline_interproc.jsonl `
  --output eval/annotation/semantic-candidates.csv
```

只保留 `taint.state=reachable` 且 `reason` 含跨函数路径（`a->b`）的 sink。

## 预注册判定口径（标注前写死，不得事后改）

- `expected=vuln`：数据从入口（HTTP/工具/公共 API 参数）经 **≥1 跳**到达 sink，且中途无净化；
- `expected=silent`：任一跳被常量/配置/校验截断，或入口不接受外部输入；
- `expected=unknown`：跨模块动态派发、反射、序列化框架导致无法静态确认；**不计入分母**；
- 每条必须写 `note`：决定性代码行 + 为什么跨函数仍可达（≤200 字）。

## 质量门槛

- 双人独立标注，Cohen's κ ≥ 0.6 才入库；
- 首批目标 50 条；**当前试点 17 个不同站点**（letta 5 + WebGoat 9 + pygoat 2 + DSVW 1）；VulnerableApp / JavaVulnerableLab 试过无候选——它的 sink 在无参 helper 里、请求经 `self.path`/全局访问，当前行级传播不跟踪全局/属性，属已知限制，由 `scripts/scan_entry_sinks.py` 从入口方法直接扫 sink 得到（不依赖规则命中）（letta/chi/petclinic 语料中 reachable 且去重后的全部），
  先跑通 A/B 双标 + κ 流程，再扩语料。**瓶颈已定位并部分解决**：类型声明赋值曾导致 Java 传播失效（已修）；当前候选通过"入口方法→sink 扫描"得到 14 条，距 20 条还差语料/入口覆盖；n<20 时 κ 只能证明流程可用，不能当一致性结论。
- 仲裁由第三人完成，分歧样本保留 `annotator` 字段；
- 入库后转成 `eval/datasets/semantic-v1/`，走统一 schema 与 `manifest.json` 哈希。

## 禁止

- 用模型/规则输出直接填 `expected`；
- 在 holdout 上调 prompt；
- 把 `unknown` 算成 silent 来"降低误报"。

## 试点一致性记录

- n = 17；A 标注人（lead）已完成；
- 第二标注人报告 **κ = 0.73**（Cohen's κ），达到预注册门槛 0.6；
- **可复现性**：B 原始 CSV 在 16→17 扩样重建模板时被覆盖，仓库内无法复算；
  manifest 中标记 `reproducible: false`，对外只能表述为“标注人报告的 0.73”，
  不能表述为“脚本可复算的 0.73”；
- 按 17 条 / 15 vuln / 2 silent 的分布，κ≈0.73 对应约 1 条分歧；分歧最可能来自
  `cli/cli_config.py` 两条（CLI 选项算不算外部输入）或靶场端点是否算 vuln；
- 后续扩样（50 条）会新建 `semantic-pilot2-A/B.csv`，并先冻结 B 再计算 κ。

