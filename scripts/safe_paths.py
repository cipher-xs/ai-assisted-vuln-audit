"""出口路径净化：所有对外产出的文件路径（SARIF/报告/指纹）都必须经过这里。

为什么单独一个模块
------------------
路径相对化散落在 webapp / SARIF / benchmark 三处，口径已经出现过差异；其中
`../../etc/passwd` 能原样进入 SARIF 的 `artifactLocation.uri`（实测），
平台侧会把告警挂到错误文件，甚至被用来伪造位置。统一成"接受相对、拒绝越界"。

规则（白名单式，失败即返回占位符，不做猜测）：
1. 反斜杠统一成 `/`，去掉空段与 `./`；
2. 绝对路径（`C:`、`/`、`//host`）先尝试相对化到 target；失败了就拒绝；
3. 任何 `..` 段直接拒绝（不允许"先穿越再归一化"）；
4. 空结果返回调用方给的占位符。
"""

from __future__ import annotations

import re
from pathlib import Path

_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def source_uri(raw: object, target: object | None = None, default: str = "unknown") -> str:
    text = str(raw or "").replace("\\", "/").strip()
    if not text:
        return default

    if target:
        try:
            text = Path(text).resolve().relative_to(Path(str(target)).resolve()).as_posix()
        except (ValueError, OSError):
            pass

    if _DRIVE_RE.match(text) or text.startswith(("/", "//")):
        return default
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return default
    return "/".join(parts)