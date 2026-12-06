# 标注协议（v1）

目标：让"线索级"标注可复核、可仲裁、可复跑。当前数据集均来自 `legacy-truth` 机械转换，
**不是**双人独立标注；扩样时必须按本协议重标。

## 1. 标注单元

- 以 **站点** 为单位：`(file, snippet_line, category)`；
- `truth.label`：`vuln`（可利用/应报）或 `silent`（不应报）；
- `truth.exploitability` 六档：`reachable / config / sanitized / constant / unknown / n/a`；
- `difficulty`：L1（模式明显）、L2（需看 1 跳调用）、L3（跨文件/需业务上下文）。

## 2. 独立标注流程

1. 两名标注人**独立**标注同一批样本，不得交流；
2. 都标注后计算 Cohen's κ；κ ≥ 0.6 方可入库；
3. 分歧样本由第三人仲裁，仲裁结论与理由写入 `annotation.rationale`；
4. `annotation.agreement`：`both`（一致）或 `resolved`（仲裁）；
5. 每批标注记录 `date` 与 `annotators`（姓名/代号）。

## 3. 判定口径（必须写在样本 rationale 里）

- `vuln`：值可追到不可信输入，且 sink 可达；**不要求**写出 PoC，但必须给出 1–2 行决定性代码；
- `silent`：值来自常量/配置/CLI 参数/内部枚举，或 sink 前有净化；
- 不确定：标 `unknown` 并跳过，不计入分母；
- 禁止"看起来危险"作为理由。

## 4. 数据泄漏纪律

- holdout 样本入库后冻结，哈希写入 `manifest.json`；
- 调 prompt / 改规则期间禁止查看 holdout 结果做定向修改；
- 任何 holdout 代码片段不得出现在 `prompts/*.md`（CI 已检查）；
- 同一代码片段只允许出现在一个 split。

## 5. 扩样成本（估算）

- 熟练标注人：约 **2–4 分钟/样本**（含读调用方）；
- 100 条/数据集 ≈ **4–7 人时**，双人 + 仲裁约 **10–15 人时**；
- 本机自动化只能做"候选抽取 + 预填"，判定必须人工。