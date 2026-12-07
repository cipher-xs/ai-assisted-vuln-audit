# 多模型对比实验：codellama:7b vs qwen2.5-coder:7b

## 设置

- 数据：letta 0.4.1，337 切片，同一份切片、同一 prompt（`code_audit_v5f`）
- 模型：`codellama:7b`（letta_llm）与 `qwen2.5-coder:7b`（letta_qwen）
- 真值：`eval/datasets/letta-v1`（11 vuln / 28 silent）
- 口径：`scripts/eval_multimodel.py`，类别过滤 + 站点匹配

## 结果

| 配置 | TP | FP | FN | Precision | Leads |
|---|---|---|---|---|---|
| codellama:7b | 0 | 26 | 11 | 0.000 | 26 |
| qwen2.5-coder:7b | 0 | **0** | 11 | n/a | **0** |
| 并集 | 0 | 26 | 11 | 0.000 | 26 |
| 交集 | 0 | 0 | 11 | n/a | 0 |

qwen 的 82 次调用共产出 **25 条标记**，但：
- **23 条未通过源码校验**（snippet 在源码中找不到）；
- 类别分布：`weak_transport` 20、`hardcoded_secret` 3、`insecure_deserialization` 1、`path_traversal` 1；
- 与本数据集相关的 flow 类（command/sql/path/ssrf/deser）**0 条有效 lead**。

## 结论

1. **并集没有补漏**：TP 仍是 0；
2. **交集为空**：两个模型没有任何共同 lead，交集降噪的同时把信息也降没了；
3. **换模型没有解决“模型不产 flow 类有效线索”这个根本问题**——qwen 更“保守”，但保守不等于正确。

## token

- codellama：305,006 prompt + 56,078 completion（v2 运行）；
- qwen：241,909 prompt + 9,476 completion；
- 两者调用次数相同（82），qwen 输出更短。

## 复跑

```powershell
py -3.11 scripts/run_all.py --target <letta> --provider ollama `
  --config experiments/runs/_holdout/config_qwen_audit.yaml `
  --prompt code_audit_v5f --skip-benchmark --output-dir experiments/runs/letta_qwen
py -3.11 scripts/eval_multimodel.py --dataset eval/datasets/letta-v1 `
  --results experiments/runs/letta_llm/audit_results_v2.jsonl `
            experiments/runs/letta_qwen/audit_results.jsonl `
  --labels codellama-7b qwen-7b
```

## 说明

- 运行数据在 `experiments/runs/`（不入库）；配置与本文入库；
- 本次只测两个 7B 模型；换 13B/更大模型是另一笔实验，不能从本文外推。