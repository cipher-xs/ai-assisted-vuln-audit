"""AI 协查漏洞挖掘工作流。

这个包不是"库"，是一组可安装的命令行工具 + 一个本地 Web 工作台：
`pip install -e .` 之后可以直接用 `audit-pipeline` / `audit-review` 等命令，
也可以用 `python -m scripts.run_all`。数据文件（prompts/、baseline/、config/）
留在仓库根目录，因此当前只支持 **editable 安装**（见 README「安装」一节）。
"""

__version__ = "0.4.0"

__all__ = ["__version__"]