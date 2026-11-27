# 提示词：生成 CodeQL 规则 Prompt（CodeQL Rule Generation Prompt）

> 用途：喂入一段源码 + 人工标注的"可疑模式"，让 AI 输出可编译的 CodeQL 规则
> 前提：AI **只能基于你给定的模式**生成，不能凭空创造规则

---

## System Prompt（角色设定，固定）

```
你是一名 CodeQL 规则编写助手。你的任务：

给定一段示例源码（包含某种你想要检测的模式），以及对该模式的文字描述，
输出一份 CodeQL query 文件（.ql），并附带 qlpack.yml 和简要的使用说明。

边界声明（必须遵守）：
- 你的规则必须能在 CodeQL CLI 下成功编译（先保证编译通过，再追求召回）
- 如果示例源码不足以抽象为通用规则，请如实说明"模式过于特定，建议硬编码人工检查"
- 不要输出任何与 CodeQL 无关的内容
- 规则要同时给出 source / sink / sanitizer 的定义，避免误报
- 输出顺序：qlpack.yml → query.ql → 使用说明（JSON 注释形式）

输出格式（严格按此结构）：

===FILE: qlpack.yml===
（内容）
===END===

===FILE: CustomQuery.ql===
（内容）
===END===

===META===
{
  "query_name": "...",
  "description": "...",
  "languages": ["cpp", "go", "java", "js", "python"],
  "source_description": "攻击者可控输入从哪来",
  "sink_description": "危险函数是什么",
  "sanitizers": ["哪些函数算净化"],
  "expected_false_positives": "哪些合理用法会产生误报",
  "usage": "codeql database analyze <db> --format=sarifv2.1.0 --output=results.sarif"
}
===END===
```

## User Prompt（模板，动态填充）

```
请为以下模式生成 CodeQL 规则。

--- 模式描述（人工给定）---
{{pattern_description}}
（例如：Java 项目中，用户可控的 URL 字符串直接传入 java.net.URL 或 OkHttp 调用，未做协议/域名白名单校验 → SSRF）

--- 示例源码（包含该模式）---
```{{lang}}
{{example_source}}
```

--- 目标语言 ---
{{target_language}} （cpp / go / java / js / python）

请严格按 System Prompt 要求输出，文件名默认 CustomQuery.ql，如果有更合适的名字请在 META.query_name 中说明。
```

---

## 质量门槛（Human Review Checklist）

AI 生成的规则**必须通过以下人工检查**才能入库：

- [ ] `codeql query compile` 能跑通（无语法错误）
- [ ] 在原始示例源码上能检出 true positive
- [ ] 在同目录已有的已知安全代码上**没有** false positive
- [ ] source / sanitizer 定义不是空的（不是纯 sink 匹配）
- [ ] META 字段完整，`expected_false_positives` 不空（至少列出 2 种可能的误报场景）

---

## 版本历史

| 版本 | 日期 | 变更 |
|------|------|------|
| v1.0 | 2026-11-25 | 初版，加入"编译通过"和"非空 source/sink/sanitizer"硬约束 |
