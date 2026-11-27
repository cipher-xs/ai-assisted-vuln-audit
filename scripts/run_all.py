"""run_all.py — AI 协查漏洞挖掘工作流一键入口。

串联：slice_source.py → run_audit.py → export_findings.py → benchmark.py

设计原则：
- 纯 subprocess 编排层，不重写任何子脚本逻辑。
- 每步门控：前序产物存在校验 + 成功条数匹配。
- 一致返回协议：任何失败分支都返回结构化 dict，避免 bool/None 短路。
- run_dir 内沉淀完整 artefact：slices.jsonl / audit_results.jsonl /
  findings_summary.json / findings_report.md / benchmark_report.txt / run_manifest.json。
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


# ---------- 工具函数 ----------

def _now_tag() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _run_step(name: str, cmd: list[str], cwd: Path, timeout: int = 600) -> dict[str, Any]:
    """执行一个子脚本，返回结构化结果 dict。"""
    t0 = time.monotonic()
    print(f"\n{'=' * 60}")
    print(f"[STEP] {name}")
    print(f"[CMD]  {' '.join(cmd)}")
    print(f"{'=' * 60}")
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "name": name,
            "ok": False,
            "exit_code": None,
            "duration_s": time.monotonic() - t0,
            "error": f"Timeout after {timeout}s",
            "stdout": (e.stdout or "")[:2000],
            "stderr": (e.stderr or "")[:2000],
        }

    duration = time.monotonic() - t0
    if proc.stdout:
        print(proc.stdout, end="" if proc.stdout.endswith("\n") else "\n")
    if proc.stderr:
        print(proc.stderr, file=sys.stderr, end="" if proc.stderr.endswith("\n") else "\n")

    return {
        "name": name,
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "duration_s": round(duration, 2),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def _gate_check(path: Path, min_bytes: int = 1) -> tuple[bool, str]:
    """门控：文件存在 + 非空。"""
    if not path.exists():
        return False, f"文件不存在：{path}"
    try:
        size = path.stat().st_size
    except OSError as e:
        return False, f"读取文件失败：{e}"
    if size < min_bytes:
        return False, f"文件过小（< {min_bytes} 字节）：{path}"
    return True, "OK"


def _read_audit_context(audit_jsonl: Path) -> dict | None:
    """读取审计行里的 Prompt/模型/参数指纹，写入 manifest 便于严格复现。"""
    with open(audit_jsonl, encoding="utf-8") as f:
        for line in f:
            try:
                context = json.loads(line).get("audit_context")
            except json.JSONDecodeError:
                continue
            if context:
                return context
    return None


def _count_success_slices(audit_jsonl: Path) -> tuple[int, int]:
    """从审计结果里数 slices 总数和 success 数。"""
    total = 0
    ok = 0
    with open(audit_jsonl, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                row = json.loads(line)
                if row.get("success") is True:
                    ok += 1
            except json.JSONDecodeError:
                pass
    return total, ok


def _read_manifest_or_default(config_path: Path | None, key: str, default: str) -> str:
    """从 YAML 配置读一个简单 key，pypyyaml 没装或 key 缺失就用默认值。"""
    if not config_path or not config_path.exists():
        return default
    try:
        import yaml  # type: ignore
    except ImportError:
        return default
    try:
        with open(config_path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        return str(cfg.get(key, default))
    except Exception:
        return default


def _read_nested_cfg(config_path: Path | None, *keys: str) -> Any:
    """按层级读取 YAML 配置（如 runtime.audit_timeout_seconds），失败返回 None。"""
    if not config_path or not config_path.exists():
        return None
    try:
        import yaml  # type: ignore
    except ImportError:
        return None
    try:
        with open(config_path, encoding="utf-8") as f:
            node: Any = yaml.safe_load(f) or {}
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return None
            node = node[k]
        return node
    except Exception:
        return None


def _resolve_audit_timeout(config: Path | None, slice_count: int,
                           override: int | None) -> int:
    """计算 audit 步骤的整体超时。

    优先级：CLI --audit-timeout > config.runtime.audit_timeout_seconds
            > ollama.timeout_seconds * 切片数 + 300 缓冲
            > 600（兜底）

    13B 纯 CPU/部分 GPU 下单切片可能要 3-5 分钟，硬编码 600s 会让 4 切片必然超时。
    """
    if override:
        return int(override)
    configured = _read_nested_cfg(config, "runtime", "audit_timeout_seconds")
    if configured:
        try:
            return int(configured)
        except (TypeError, ValueError):
            pass
    per_request = _read_nested_cfg(config, "ollama", "timeout_seconds")
    try:
        per_request_int = int(per_request) if per_request else 600
    except (TypeError, ValueError):
        per_request_int = 600
    return per_request_int * max(1, slice_count) + 300


# ---------- 主流程 ----------

def run_pipeline(
    target: Path,
    config: Path | None = None,
    prompt: str = "code_audit_v5",
    provider: str | None = None,
    skip_benchmark: bool = False,
    output_dir: Path | None = None,
    audit_timeout: int | None = None,
) -> dict[str, Any]:
    """执行完整工作流，返回结构化的 run_manifest dict。"""

    run_tag = _now_tag()
    run_dir = output_dir or (ROOT / "experiments" / "runs" / run_tag)
    run_dir.mkdir(parents=True, exist_ok=True)

    # 从 config 推断 provider（CLI provider 参数优先）
    effective_provider = provider or _read_manifest_or_default(config, "provider", "ollama")

    manifest: dict[str, Any] = {
        "run_tag": run_tag,
        "run_dir": str(run_dir),
        "target": str(target),
        "config": str(config) if config else None,
        "prompt": prompt,
        "provider": effective_provider,
        "started_at": datetime.now().isoformat(),
        "steps": {},
    }

    # ---------- Step 1: 切片 ----------
    slices_path = run_dir / "slices.jsonl"
    step1 = _run_step(
        "slice",
        [sys.executable, str(SCRIPTS / "slice_source.py"),
         "--target", str(target),
         "--output", str(slices_path)] +
        (["--config", str(config)] if config and config.exists() else []),
        ROOT,
    )
    manifest["steps"]["slice"] = {
        "ok": step1["ok"],
        "exit_code": step1["exit_code"],
        "duration_s": step1["duration_s"],
    }
    if step1.get("error"):
        manifest["steps"]["slice"]["error"] = step1["error"]
    gate_ok, gate_msg = _gate_check(slices_path)
    if not gate_ok:
        manifest["status"] = "failed"
        manifest["error"] = f"slice 门控失败：{gate_msg}"
        manifest["finished_at"] = datetime.now().isoformat()
        _write_manifest(run_dir, manifest)
        return manifest

    # ---------- Step 2: 审计 ----------
    audit_path = run_dir / "audit_results.jsonl"
    audit_cmd = [
        sys.executable, str(SCRIPTS / "run_audit.py"),
        "--slices", str(slices_path),
        "--prompt", prompt,
        "--output", str(audit_path),
    ]
    if config and config.exists():
        audit_cmd += ["--config", str(config)]
    if provider:  # CLI 显式指定覆盖 config
        audit_cmd += ["--provider", provider]

    # 13B 单切片 3-5 分钟，按切片数动态放大超时（固定 600s 会让多切片必然超时）
    audit_step_timeout = _resolve_audit_timeout(config, _count_slices(slices_path), audit_timeout)
    step2 = _run_step("audit", audit_cmd, ROOT, timeout=audit_step_timeout)
    manifest["steps"]["audit"] = {
        "ok": step2["ok"],
        "exit_code": step2["exit_code"],
        "duration_s": step2["duration_s"],
        "prompt": prompt,
        "provider": effective_provider,
        "timeout_s": audit_step_timeout,
    }
    if step2.get("error"):
        # 超时等异常要落进 manifest，否则外部只能看到 ok=False 不知道原因
        manifest["steps"]["audit"]["error"] = step2["error"]
    gate_ok, gate_msg = _gate_check(audit_path)
    if not gate_ok:
        manifest["status"] = "failed"
        manifest["error"] = f"audit 门控失败：{gate_msg}"
        manifest["finished_at"] = datetime.now().isoformat()
        _write_manifest(run_dir, manifest)
        return manifest

    # 校验审计 success 条数 == slices 条数
    audit_total, audit_ok = _count_success_slices(audit_path)
    slice_count = _count_slices(slices_path)
    manifest["steps"]["audit"]["slices_total"] = slice_count
    manifest["steps"]["audit"]["success_count"] = audit_ok
    audit_context = _read_audit_context(audit_path)
    if audit_context:
        manifest["audit_context"] = audit_context
    if audit_ok < slice_count:
        manifest["steps"]["audit"]["note"] = (
            f"audit success={audit_ok} 少于 slices={slice_count}，"
            f"有 {slice_count - audit_ok} 条切片审计失败（将继续跑 export/benchmark）"
        )

    # ---------- Step 3: 导出清单 ----------
    step3 = _run_step(
        "export",
        [sys.executable, str(SCRIPTS / "export_findings.py"),
         "--results", str(audit_path),
         "--output-dir", str(run_dir)],
        ROOT,
    )
    manifest["steps"]["export"] = {
        "ok": step3["ok"],
        "exit_code": step3["exit_code"],
        "duration_s": step3["duration_s"],
    }
    for fname in ("findings_summary.json", "findings_report.md"):
        gate_ok, gate_msg = _gate_check(run_dir / fname)
        manifest["steps"]["export"][f"{fname}_exists"] = gate_ok
        if not gate_ok:
            manifest["steps"]["export"][f"{fname}_note"] = gate_msg

    # ---------- Step 4: benchmark（可选） ----------
    bench_report_path = run_dir / "benchmark_report.txt"
    if skip_benchmark:
        manifest["steps"]["benchmark"] = {"skipped": True}
    else:
        step4 = _run_step(
            "benchmark",
            [sys.executable, str(SCRIPTS / "benchmark.py"),
             "--results", str(audit_path)],
            ROOT,
        )
        # 把 benchmark 的 stdout 存成报告文件（benchmark.py 本身不写文件）
        with open(bench_report_path, "w", encoding="utf-8") as f:
            f.write(step4.get("stdout", ""))
            if step4.get("stderr"):
                f.write("\n--- STDERR ---\n")
                f.write(step4["stderr"])
        manifest["steps"]["benchmark"] = {
            "ok": step4["ok"],
            "exit_code": step4["exit_code"],
            "duration_s": step4["duration_s"],
            "report_path": str(bench_report_path),
        }

    # ---------- 最终状态汇总 ----------
    step_flags = [
        manifest["steps"][k].get("ok", False)
        for k in ("slice", "audit", "export", "benchmark")
        if k in manifest["steps"] and not manifest["steps"][k].get("skipped")
    ]
    if step_flags and not all(step_flags):
        failed = [k for k, v in manifest["steps"].items()
                  if isinstance(v, dict) and not v.get("skipped") and v.get("ok") is False]
        non_audit_failed = [f for f in failed if f != "audit"]
        if not non_audit_failed and audit_ok > 0:
            # 只有 audit 有切片失败、且拿到部分结果：记 partial（退出码 1），可重跑续跑补齐
            manifest["status"] = "partial"
            manifest["error"] = (
                f"audit 部分切片失败（success={audit_ok}/{slice_count}），"
                f"重跑同一 run_dir 会跳过已成功切片继续补"
            )
        else:
            manifest["status"] = "failed"
            manifest["error"] = f"以下步骤失败：{', '.join(failed)}"
    else:
        manifest["status"] = "ok"
    manifest["finished_at"] = datetime.now().isoformat()
    manifest["artifacts"] = {
        "slices": str(slices_path),
        "audit": str(audit_path),
        "summary": str(run_dir / "findings_summary.json"),
        "report": str(run_dir / "findings_report.md"),
        "benchmark": str(bench_report_path) if bench_report_path.exists() else None,
    }
    _write_manifest(run_dir, manifest)
    return manifest


def _count_slices(slices_path: Path) -> int:
    n = 0
    with open(slices_path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                n += 1
    return n


def _write_manifest(run_dir: Path, manifest: dict[str, Any]) -> None:
    with open(run_dir / "run_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)


# ---------- CLI 入口 ----------

def main() -> int:
    """CLI：run_all.py --target demo_target [--config config/config.yaml] [--prompt code_audit_v5] [--provider ollama] [--skip-benchmark] [--output-dir ...]"""
    import argparse

    p = argparse.ArgumentParser(
        description="AI 协查漏洞挖掘工作流一键入口（slice → audit → export → benchmark）"
    )
    p.add_argument("--target", "-t", default=str(ROOT / "demo_target"),
                   help="待审计的源码目录（默认 demo_target）")
    p.add_argument("--config", "-c", default=str(ROOT / "config" / "config.yaml"),
                   help="YAML 配置文件（默认 config/config.yaml）")
    p.add_argument("--prompt", default="code_audit_v5",
                   help="审计 prompt（prompts/ 下的文件名，不带 .md；默认 code_audit_v5）")
    p.add_argument("--provider", choices=["ollama", "claude", "mock"], default=None,
                   help="覆盖配置里的 provider（默认读 config.yaml）")
    p.add_argument("--skip-benchmark", action="store_true",
                   help="跳过 benchmark 质量度量（LLM 测速会慢）")
    p.add_argument("--output-dir", "-o", default=None,
                   help="输出目录（默认 experiments/runs/<timestamp>/）")
    p.add_argument("--audit-timeout", type=int, default=None,
                   help="audit 步骤整体超时秒数（默认按 config 的 ollama.timeout_seconds × 切片数 + 300 推算）")
    args = p.parse_args()

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"[FATAL] target 不存在：{target}", file=sys.stderr)
        return 2

    config = Path(args.config).resolve() if args.config else None

    manifest = run_pipeline(
        target=target,
        config=config,
        prompt=args.prompt,
        provider=args.provider,
        skip_benchmark=args.skip_benchmark,
        output_dir=Path(args.output_dir).resolve() if args.output_dir else None,
        audit_timeout=args.audit_timeout,
    )

    # 收尾：打印摘要 + 写 manifest
    status = manifest.get("status", "unknown")
    print(f"\n{'=' * 60}")
    print(f"[DONE] run_all.py 状态: {status}")
    print(f"  run_dir: {manifest.get('run_dir')}")
    print(f"  prompt:  {manifest.get('prompt')}")
    print(f"  provider: {manifest.get('provider')}")
    for step_name, step in manifest.get("steps", {}).items():
        if isinstance(step, dict):
            if step.get("skipped"):
                print(f"  [{step_name}] skipped")
            else:
                print(f"  [{step_name}] ok={step.get('ok')}  exit={step.get('exit_code')}  {step.get('duration_s', '?')}s")
    if manifest.get("error"):
        print(f"  error: {manifest['error']}")

    # 退出码：ok=0, partial=1, failed=2
    return {"ok": 0, "partial": 1, "failed": 2}.get(status, 3)


if __name__ == "__main__":
    sys.exit(main())
