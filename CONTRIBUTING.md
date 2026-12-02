# 贡献指南

这是一个**单人维护的安全工具原型**，欢迎问题报告与小修复；不接受会改变评测口径的
"顺手优化"，因为那会让我们无法比较历史结果。

## 先读这三份

1. [README.md](README.md)：能力边界与安全声明；
2. [docs/studies/2026-12-02-cve-real-code.md](docs/studies/2026-12-02-cve-real-code.md)：真实代码实验与结论；
3. [docs/studies/triage-decision/README.md](docs/studies/triage-decision/README.md)：为什么模型研判只作调试。

## 提交前必须通过

```bash
pip install -e ".[dev]"
pytest tests -q                 # 必须全绿
coverage run -m pytest tests -q && coverage report   # scripts/ 覆盖率不低于阈值
```

## 改动约定

- **改行为必须新增失败用例**：先写一个在旧代码上失败的测试，再改实现。历史上出现过"测试断言了 bug 行为"的问题。
- **评测口径不可静默变更**：动了 `benchmark.py` 的匹配/去重、真值集、prompt 示例，
  必须在 `CHANGELOG.md` 记录，并说明旧结果是否失效。
- **新增真值/标签**：放进 `docs/studies/*/`，字段与现有数据集一致（含 `evidence`），
  并补一条数据契约测试（参考 `tests/test_holdout.py`）。
- **新增对外产出（报告/SARIF/路径）**：路径必须经过 `scripts/safe_paths.py`，不允许把绝对路径或 `..` 写进产物。
- **安全边界**：任何让 webapp 能读写白名单外路径的改动都需要先讨论；模板注入（`{{...}}`）只允许来自 `prompts/`。

## 报告安全问题

见 [SECURITY.md](SECURITY.md)。不要在公开 issue 里贴利用细节。