# 数据集扩展计划（P1）

现状与目标（只写已有事实；目标为计划，不是已达成）：

| 数据集 | 当前 | 目标 | 用途 | 优先级 |
|---|---|---|---|---|
| letta-v1 | 39（11 vuln / 28 silent） | 100+ | 规则/LLM/可达性/研判四类结论共用 | P0 |
| path-ssrf-v1 | 35（4 vuln / 31 silent） | 100+ | 收紧 P=11.4% 的置信区间 | P0 |
| Go/Java 可达性 | 50（chi + spring-petclinic） | 100+ | 跨语言传播精度 | P1 |
| CVE 集 | 1 个 CVE（2 站点） | 10 个 CVE | 真实世界说服力 | P1 |
| 研判 21 条 | 21（6 真 / 15 良） | 60 | 仅当重开通道时 | P2 |

## 流程

1. **候选抽取**（自动）：用 `run_baseline --interproc` 在目标仓库生成 lead，去重后导出 CSV；
2. **独立标注**（人工）：按 `eval/ANNOTATION.md`，双人独立 + κ；
3. **入库**：`scripts/build_eval_datasets.py` 的映射函数扩展为新格式，`manifest.json` 记录标注人与 κ；
4. **验收**：`pytest tests/test_eval_schema.py` 绿；`scripts/eval_matrix.py` 出现新行且带 source；README 更新区间。

## 语义类真值集（缺口）

规则能表达的类别已覆盖；**规则表达不了的语义类**（跨函数污点、二次注入、业务逻辑越权）尚无真值。
计划：从 letta 与 RuoYi 中抽取 150+ 站点，预注册判定口径（"值是否跨 2 跳仍可控"），
用于回答"LLM 协查是否有不可替代的价值"。在真值完成前，矩阵中该配置保持 `n/a`。

## 不做什么

- 不把 demo 扩到 100（它是冒烟集）；
- 不用模型自动生成真值（会污染评测）；
- 不在 holdout 上调 prompt。