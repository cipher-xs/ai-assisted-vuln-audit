"""Lead 研判：把"规则发现"降噪成"值得人看的几条"。

定位（不要越界）
---------------
规则引擎负责发现 sink，污点分析负责回答"变量是否来自外部"，这个脚本只回答
**最后一步**：不可信的一方能不能碰到这个值（业务/入口判断）。
它不重新扫描代码，不产出新 lead，也不给漏洞结论。

用法：

    python scripts/run_triage.py \
      --baseline experiments/runs/<ts>/baseline_results.jsonl \
      --slices   experiments/runs/<ts>/slices.jsonl \
      --provider mock --output triage.jsonl

输出：每条 lead 一行，含 verdict（yes/no/unknown）、entry_point、reasoning、confidence；
以及 `triage_summary.json`（按 verdict / 静态污点状态统计）。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import click
import yaml

try:  # 包模式
    from ._console import force_console_safe
    from . import run_audit as audit_mod
except ImportError:  # 脚本模式
    from _console import force_console_safe  # type: ignore
    import run_audit as audit_mod  # type: ignore

ROOT = Path(__file__).resolve().parent.parent
PROMPTS_DIR = ROOT / "prompts"


# ----------------------------------------------------------------------------
# Prompt 渲染
# ----------------------------------------------------------------------------
def load_triage_prompt(name: str = "lead_triage") -> tuple[str, str]:
    """复用 run_audit 的 Markdown 解析（System / User 两段）。"""
    return audit_mod.load_prompt(name)


def render_user_prompt(template: str, lead: dict[str, Any], context: str,
                       context_start: int, context_end: int, lang: str) -> str:
    fence = audit_mod._fence_for(context)
    taint = lead.get("taint") or {}
    source = f"（源：{taint.get('source')}）" if taint.get("source") else ""
    text = template.replace("{{src_fence}}", fence)
    replacements = {
        "{{sink}}": str(taint.get("sink") or lead.get("rule_id") or "unknown"),
        "{{category}}": str(lead.get("category") or "unknown"),
        "{{file}}": str((lead.get("_chunk_meta") or {}).get("file") or lead.get("file") or "unknown"),
        "{{line}}": str(lead.get("snippet_line") or lead.get("line_hint") or "?"),
        "{{rule_reason}}": str(lead.get("reason") or ""),
        "{{taint_state}}": str(taint.get("state") or "unknown"),
        "{{taint_source}}": source,
        "{{context_start}}": str(context_start),
        "{{context_end}}": str(context_end),
        "{{lang}}": lang,
        "{{source_chunk}}": context,
    }
    for key, value in replacements.items():
        text = text.replace(key, value)
    return text


# ----------------------------------------------------------------------------
# Provider（mock 用于测试；ollama/deepseek 复用 run_audit 的实现）
# ----------------------------------------------------------------------------
class MockTriageProvider:
    """确定性启发式：按静态污点状态给答案，便于在 CI 里验证管线。"""

    name = "mock"

    def chat(self, system_prompt: str, user_message: str, source_chunk: str | None = None) -> str:
        taint_state = ""
        for line in user_message.splitlines():
            if line.startswith("Static taint hint:"):
                taint_state = line.split(":", 1)[1].strip()
                break
        context = source_chunk or ""
        if taint_state.startswith("reachable"):
            verdict, entry = "yes", "internal call"
        elif taint_state.startswith("config"):
            verdict, entry = "no", "config"
        elif taint_state.startswith("sanitized"):
            verdict, entry = "no", "sanitized"
        elif any(token in context for token in ("request", "input(", "argv", "payload", "message")):
            verdict, entry = "yes", "HTTP handler"
        else:
            verdict, entry = "unknown", "not visible in context"
        return json.dumps({
            "untrusted_input": verdict,
            "entry_point": entry,
            "reasoning": f"静态污点状态为 {taint_state or 'unknown'}；上下文未提供更强的入口证据。",
            "confidence": "medium",
        }, ensure_ascii=False)


def build_provider(provider: str, config_path: Path | None) -> Any:
    if provider == "mock":
        return MockTriageProvider()
    cfg: dict[str, Any] = {}
    if config_path and config_path.exists():
        cfg = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if provider == "ollama":
        oc = cfg.get("ollama") or {}
        prov = audit_mod.OllamaProvider(
            host=oc.get("host", "http://localhost:11434"),
            model=oc.get("model", "codellama:13b"),
            timeout=int(oc.get("timeout_seconds", 900)),
            temperature=0.0,
            num_predict=int(oc.get("num_predict", 512)),
            num_ctx=int(oc.get("num_ctx", 6144)),
            keep_alive=str(oc.get("keep_alive", "30m")),
        )
        prov.preflight()
        return prov
    if provider == "deepseek":
        dc = cfg.get("deepseek") or {}
        key = os.environ.get("DEEPSEEK_API_KEY") or dc.get("api_key")
        if not key or str(key).startswith("${"):
            raise click.ClickException("deepseek 需要 DEEPSEEK_API_KEY 环境变量")
        return audit_mod.DeepSeekProvider(
            api_key=str(key), model=dc.get("model", "deepseek-chat"),
            timeout=int(dc.get("timeout_seconds", 300)),
            base_url=dc.get("base_url", "https://api.deepseek.com"),
        )
    raise click.ClickException(f"不支持的 provider：{provider}（可选 mock/ollama/deepseek）")


# ----------------------------------------------------------------------------
# 主流程
# ----------------------------------------------------------------------------
def _file_lines(slices: list[dict[str, Any]]) -> dict[str, list[str]]:
    """按文件重建源码行（与 run_baseline._file_source 同一思路）。"""
    files: dict[str, list[str]] = {}
    for chunk in slices:
        name = str(chunk.get("file"))
        max_end = int(chunk.get("line_end") or 0)
        lines = files.setdefault(name, [""] * max(max_end, 1))
        if len(lines) < max_end:
            lines.extend([""] * (max_end - len(lines)))
        start = int(chunk.get("line_start") or 1) - 1
        for offset, line in enumerate(str(chunk.get("source_chunk") or "").splitlines()):
            pos = start + offset
            if 0 <= pos < len(lines) and not lines[pos]:
                lines[pos] = line
    return files


def iter_leads(baseline: list[dict[str, Any]]) -> list[dict[str, Any]]:
    leads = []
    for row in baseline:
        for finding in ((row.get("parsed") or {}).get("findings") or []):
            item = dict(finding)
            item["_chunk_meta"] = row.get("chunk_meta") or {}
            leads.append(item)
    return leads


@click.command()
@click.option("--baseline", "-b", required=True, type=click.Path(exists=True, dir_okay=False),
              help="run_baseline.py 的输出（带 taint 字段）")
@click.option("--slices", "-s", required=True, type=click.Path(exists=True, dir_okay=False),
              help="对应切片，用于取上下文")
@click.option("--output", "-o", required=True, type=click.Path())
@click.option("--provider", type=click.Choice(["mock", "ollama", "deepseek"]), default="mock",
              show_default=True, help="mock=确定性启发式（测试用）；ollama/deepseek=真实模型")
@click.option("--config", "-c", default=None, type=click.Path(exists=True, dir_okay=False))
@click.option("--prompt", default="lead_triage", show_default=True)
@click.option("--context-lines", default=8, show_default=True,
              help="sink 上下各取多少行作为上下文")
@click.option("--only-states", default="unknown",
              help="只研判这些静态污点状态（逗号分隔）。默认只研判 unknown："
                   "reachable/config/sanitized 已经由确定性分析给出答案，"
                   "再把它们交给模型只会引入不稳定的转述（见真实代码实验）")
def main(baseline: str, slices: str, output: str, provider: str, config: str | None,
         prompt: str, context_lines: int, only_states: str):
    """对规则 lead 做单条研判（不可信输入能否到达）。"""
    force_console_safe()

    system_prompt, user_template = load_triage_prompt(prompt)
    if not system_prompt or not user_template:
        raise click.ClickException(f"提示词解析失败：{prompt}")

    slice_rows = [json.loads(line) for line in Path(slices).read_text(encoding="utf-8").splitlines()
                  if line]
    baseline_rows = [json.loads(line) for line in Path(baseline).read_text(encoding="utf-8").splitlines()
                     if line]
    files = _file_lines(slice_rows)
    wanted = {s.strip() for s in only_states.split(",") if s.strip()}
    leads = [lead for lead in iter_leads(baseline_rows)
             if (lead.get("taint") or {}).get("state", "unknown") in wanted]

    engine = build_provider(provider, Path(config) if config else None)
    counts: dict[str, dict[str, int]] = {"verdict": {}, "state": {}}
    out_rows = []
    for lead in leads:
        taint = lead.get("taint") or {}
        line = int(lead.get("snippet_line") or taint.get("line") or 0)
        chunk_meta = lead.get("_chunk_meta") or {}
        file = str(chunk_meta.get("file") or lead.get("file") or "")
        lines = files.get(file)
        if not lines or not line or line > len(lines):
            verdict = {"untrusted_input": "unknown", "entry_point": "no-context",
                       "reasoning": "没有可用的上下文行", "confidence": "low"}
        else:
            lo = max(1, line - context_lines)
            hi = min(len(lines), line + context_lines)
            context = "\n".join(lines[lo - 1:hi])
            user_message = render_user_prompt(
                user_template, lead, context, lo, hi,
                str((slice_rows[0].get("lang") if slice_rows else "python") or "python"))
            raw = engine.chat(system_prompt, user_message, source_chunk=context)
            parsed, _ = audit_mod.extract_json(raw)
            if not isinstance(parsed, dict) or "untrusted_input" not in parsed:
                verdict = {"untrusted_input": "unknown", "entry_point": "parse-error",
                           "reasoning": "模型输出无法解析为约定 JSON", "confidence": "low"}
            else:
                verdict = parsed
        out_rows.append({
            "lead_id": lead.get("id"),
            "file": file,
            "line": lead.get("snippet_line") or lead.get("line_hint"),
            "category": lead.get("category"),
            "sink": taint.get("sink"),
            "taint": taint,
            "verdict": verdict,
            "provider": getattr(engine, "name", provider),
        })
        counts["verdict"][verdict["untrusted_input"]] = \
            counts["verdict"].get(verdict["untrusted_input"], 0) + 1
        state = str(taint.get("state") or "unknown")
        counts["state"][state] = counts["state"].get(state, 0) + 1

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in out_rows) + ("\n" if out_rows else ""),
        encoding="utf-8")
    summary = {"leads": len(out_rows), "provider": getattr(engine, "name", provider), **counts}
    out_path.with_name("triage_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    click.echo(f"[DONE] 研判 {len(out_rows)} 条 lead（provider={summary['provider']}）"
               f" → {output}")
    click.echo(f"       判定分布：{counts['verdict']}；静态污点分布：{counts['state']}")
    if out_rows and len(counts["verdict"]) == 1:
        only = next(iter(counts["verdict"]))
        click.echo(f"[WARN] 全部 {len(out_rows)} 条都判成 {only}——模型没有区分度，"
                   f"这次研判不应作为任何门槛（真实样本上 7B 对已知良性与真值一律答 yes）",
                   err=True)


if __name__ == "__main__":
    main()