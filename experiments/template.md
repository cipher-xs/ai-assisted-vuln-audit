# 实验日志：<实验名称>

> 创建日期：YYYY-MM-DD
> 记录人：<你的名字>

---

## 1. 输入

| 项目 | 值 |
|------|-----|
| 目标仓库 | `<path or GitHub URL>` |
| 分支 / Commit | `<git rev-parse HEAD>` |
| 切片参数 | `max_lines=150, overlap=20, strategy=lines` |
| Prompt 文件 | `prompts/code_audit_v5.md` |
| 模型 | `ollama codellama:13b` |
| 温度 | `0.1` |
| 并发数 | `1` |
| 备注 | `首次对该项目跑；或：调了 prompt 里的 confidence 门槛` |

### 目标项目概览

- 技术栈：Go + Gin + MySQL
- 代码规模：~12000 行源码，切片后 N 块
- 重点关注模块：`auth/`, `payment/`, `file_upload/`

---

## 2. AI 输出摘要

| 指标 | 值 |
|------|-----|
| 总切片数 | N |
| 成功解析 | N |
| 解析失败 | N |
| AI 原始标记 findings | N |
| 去重后 | N |

### 置信度分布

| 置信度 | 数量 | 备注 |
|--------|------|------|
| high | N | |
| medium | N | |
| low | N | |

### 类别分布（AI 原始标记）

```
hardcoded_secret   12
sql_injection       8
path_traversal      5
ssrf                3
...
```

---

## 3. 你的验证结论（逐条）

> 把 findings_report.md 里的清单抄过来，每条填判定。
> 判定可选：**TRUE POSITIVE**（是漏洞）/ **FALSE POSITIVE**（误报）/ **NEEDS_DEEPER_DIVE**（还没确定）

| # | 类别 | 文件 + 行号 | 判定 | 理由 | 风险等级 |
|---|------|------------|------|------|---------|
| 1 | hardcoded_secret | config.go:42 | FALSE POSITIVE | 是测试用假密码，只在 _test.go 里 | — |
| 2 | sql_injection | user.go:128 | TRUE POSITIVE | 字符串拼接 + exec()，用户可控 name 参数 | HIGH |
| 3 | path_traversal | upload.go:77 | NEEDS_DEEPER_DIVE | 要看下游有没有做 clean path，待追 | — |
| ... | ... | ... | ... | ... | ... |

---

## 4. 误报统计（False Positive Analysis）

| 误报类型 | 数量 | 典型场景 | 可优化方向 |
|----------|------|---------|-----------|
| 硬编码假密钥 / 测试常量 | 8 | `secret := "test"` | prompt 里可以加"跳过 _test.go 和明显的测试常量" |
| 用户可控其实不可控 | 3 | 参数看起来从请求进来，实际在更上游已做白名单 | AI 没有全量上下文，属于正常局限 |
| 安全 API 被误判 | 2 | `html.EscapeString` 被标成 XSS 入口 | 可以补 sanitizer 列表 |
| ... | ... | ... | ... |

**总体误报率**：FP / (TP + FP) = N%

---

## 5. 本次学到的（What I Learned）

1. codellama:7b 对 Go 项目的 hardcoded_secret 召回率不错，但 sql_injection 的误报多
2. 切片重叠 20 行对跨函数的污点传播没帮助——需要换成符号级切片
3. 这次 prompt 没告诉 AI "跳过 _test.go"，下次加一句
4. （其他）

---

## 6. 下次实验计划

- [ ] 把 prompt 里加"排除 *_test.go"
- [ ] 尝试 vulnerability_conjecture.md 针对 payment/ 模块
- [ ] 换 codellama:13b 对比召回率变化
- [ ] （其他）
