# 实验：按函数/类边界切片（Python AST）

## 设置

- 代码：letta 0.4.1（150 个 `.py`）
- 模型：codellama:7b，prompt `code_audit_v5f`，temperature 0.1
- 对照：行级切片的 `letta_llm`（337 片，82 送审）vs 边界切片的 `letta_boundary`（378 片，76 送审）
- 评测：`scripts/eval_union.py`（类别过滤 + 站点匹配）

## 结果

| 指标 | 行级（letta_llm） | 边界（letta_boundary） |
|---|---|---|
| 切片数 | 337 | 378 |
| 带 symbol 的切片 | 0 | 328 |
| 送审切片 | 82 | 76 |
| prompt / completion tokens | 305,006 / 56,078 | 274,489 / 47,063 |
| 规则 TP / FP / FN | 11 / 0 / 0 | 11 / 0 / 0 |
| 模型 TP / FP | 0 / 26–37（三次） | 0 / 37 |
| 并集 P / R | 0.229–0.297 / 1.0 | 0.229 / 1.0 |
| path/ssrf 并集 P | 0.098–0.114 | 0.089 |

## 结论

1. **边界切片没有改善召回**：模型 TP 仍是 0；规则 TP 不变（11）。
2. **模型调用略降**（82 → 76）、token 约降 10%，但 path/ssrf 误报反而从 31–37 升到 41，并集精确率更低。
3. **真正的收获是一个 bug**：边界切片让同一片里出现两行完全相同的 `eval(...)`，暴露出
   `locate_snippet_line` 总是返回第一处匹配——导致 `interface.py:216` 被错记成 `:190`
   并被去重吞掉。已修复（按出现顺序分配行号，`tests/test_audit_core.py` 有回归）。
4. **默认不开启边界切片**：目前没有证据表明它提升结果；保留 `--boundary` 作为可选能力。

## 复跑

```powershell
py -3.11 scripts/run_all.py --target <letta> --provider ollama --boundary `
  --skip-benchmark --output-dir experiments/runs/letta_boundary
py -3.11 scripts/eval_union.py --dataset eval/datasets/letta-v1 `
  --results experiments/runs/letta_boundary/audit_results.jsonl `
            experiments/runs/letta_boundary/baseline_results.jsonl
```

> 运行数据在 `experiments/runs/`（不入库），脚本与本文入库。