"""控制台编码兜底。

背景：中文 Windows 的默认代码页是 cp936（GBK），`print()` 一个 GBK 编不出来的
字符（例如 ✅ / ⚠️ / ❌）会抛 UnicodeEncodeError，整个进程直接退出——流水线在
切片刚结束、最重要的一步之前就崩掉，而且因为崩在 print 里，连像样的错误信息
都没有。

策略：不改终端编码（GBK 下中文照常显示），只把无法编码的字符降级成 `?`。
装饰性 emoji 永远不该让业务失败。
"""

from __future__ import annotations

import sys


def force_console_safe() -> None:
    """让 stdout/stderr 对无法编码的字符降级而不是抛异常。

    幂等；对非文本流（已被重定向为 bytes、或被测试框架替换）静默跳过。
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            # 流已关闭、被替换成非 TextIOWrapper，或平台不支持 reconfigure
            pass