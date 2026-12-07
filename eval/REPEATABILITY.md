# 重复性实验：同一模型、同一数据、三次运行

目的：验证"模型指标是否可复现"，而不是挑一次好看的结果。

- 代码：letta 0.4.1（337 切片，82 片送审，255 片预筛跳过）
- 模型：codellama:7b；prompt：code_audit_v5f
- 真值：`eval/datasets/letta-v1`（11 vuln / 28 silent）、`path-ssrf-v1`（4 / 31）
- 评测：`scripts/eval_union.py`（类别过滤，未匹配真值站点计 FP）

| 运行 | 温度 | letta 模型 FP | letta 并集 P | path/ssrf 模型 FP | path/ssrf 并集 P | 新增 TP |
|---|---|---|---|---|---|---|
| v1 | 0.1 | 37 | 0.229 | 0 | 0.114 | 0 |
| v2 | 0.1 | 26 | 0.297 | 7 | 0.098 | 0 |
| v3 | **0.0** | 34 | 0.244 | 2 | 0.108 | 0 |

## 结论

1. **TP 恒为 0**：三次运行、两种温度，模型在 letta 上没有命中任何一条真值——这个结论对随机性稳健。
2. **误报数不可复现**：即使 temperature=0，letta FP 仍在 26–37 之间波动（path/ssrf 0–7）。
   单次运行的 Precision 不能当作"模型精度"，只能当作一个样本。
3. **token 相对稳定**：prompt 每次都是 305,006（同切片同 prompt）；completion 53,672–56,078，随输出长度波动。
4. **矩阵口径**：`eval/results.json` 记录 v2 作为代表运行，note 写明三次范围；
   任何对外引用都必须带"3 次重复、FP 26–37、TP 恒 0"，不能只报一次。

## 复跑

```powershell
py -3.11 scripts/run_audit.py --slices experiments/runs/letta_llm/slices.jsonl `
  --output experiments/runs/letta_llm/audit_results_v3.jsonl `
  --provider ollama --prompt code_audit_v5f `
  --config experiments/runs/letta_llm/config_temp0.yaml `
  --usage-log experiments/runs/letta_llm/usage_v3.jsonl --overwrite
py -3.11 scripts/eval_union.py --dataset eval/datasets/letta-v1 `
  --results experiments/runs/letta_llm/audit_results_v3.jsonl `
            experiments/runs/letta_llm/baseline_results.jsonl
```

> 运行数据在 `experiments/runs/`（不入库）；脚本、配置与本文入库，保证可复跑。