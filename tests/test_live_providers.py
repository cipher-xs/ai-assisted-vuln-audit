"""可选的真实 Provider 冒烟测试。

默认跳过；只有显式设置 RUN_LIVE_PROVIDER_TESTS=1 且对应 API Key 存在时才执行：

    $env:RUN_LIVE_PROVIDER_TESTS = "1"
    $env:DEEPSEEK_API_KEY = "sk-..."
    py -3.11 -m pytest tests/test_live_providers.py -q

注意：会真实调用云端 API 并产生费用，且会把测试 Prompt 发送到对应服务商。
"""

import os

import pytest

from run_audit import ClaudeProvider, DeepSeekProvider

_LIVE = os.environ.get("RUN_LIVE_PROVIDER_TESTS") == "1"

_SYSTEM = "只输出一个 JSON 对象，不要输出解释或 Markdown。"
_USER = '输出 {"ok": true}'


@pytest.mark.skipif(
    not _LIVE or not os.environ.get("DEEPSEEK_API_KEY"),
    reason="需要 RUN_LIVE_PROVIDER_TESTS=1 且设置 DEEPSEEK_API_KEY",
)
def test_deepseek_live_smoke():
    prov = DeepSeekProvider(
        os.environ["DEEPSEEK_API_KEY"],
        os.environ.get("DEEPSEEK_MODEL", "deepseek-chat"),
        60,
        retry_times=1,
        retry_backoff_seconds=2,
    )
    assert prov.chat(_SYSTEM, _USER).strip()


@pytest.mark.skipif(
    not _LIVE or not os.environ.get("ANTHROPIC_API_KEY"),
    reason="需要 RUN_LIVE_PROVIDER_TESTS=1 且设置 ANTHROPIC_API_KEY",
)
def test_claude_live_smoke():
    prov = ClaudeProvider(
        os.environ["ANTHROPIC_API_KEY"],
        os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-20250514"),
        60,
        max_tokens=64,
        retry_times=1,
        retry_backoff_seconds=2,
    )
    assert prov.chat(_SYSTEM, _USER).strip()