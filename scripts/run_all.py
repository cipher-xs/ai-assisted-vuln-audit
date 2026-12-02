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


def _last_error_line(stderr: str | None) -> str:
    """取子进程 stderr 里最后一条 [ERROR]/Error 行，用于门控失败时暴露真实原因。

    否则预检失败（如 Ollama 未启动）只会显示"文件不存在"，掩盖了可操作的报错。
    """
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if "error" in ln.lower():
            return ln[:400]
    return lines[-1][:400] if lines else ""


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


def _count_audit_results(audit_jsonl: Path) -> tuple[int, int, int]:
    """返回 (切片总数, 送模型成功数, 预筛跳过数)。

    预筛切片本身 success=True，但并没有经过模型；单独计数，
    避免"所有模型调用失败、仅预筛成功"被当成 partial/ok。
    """
    total = 0
    ok = 0
    prescreened = 0
    with open(audit_jsonl, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("prescreened"):
                prescreened += 1
            elif row.get("success") is True:
                ok += 1
    return total, ok, prescreened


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
    prompt: str = "code_audit_v5f",
    provider: str | None = None,
    skip_benchmark: bool = False,
    output_dir: Path | None = None,
    audit_timeout: int | None = None,
    max_slices: int = 0,
    partition_status: str | None = None,
    ground_truth: Path | None = None,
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

    # ---------- Step 1.5: max_slices 快速验证 ----------
    if max_slices and max_slices > 0:
        current_count = _count_slices(slices_path)
        if current_count > max_slices:
            slices_path = _truncate_jsonl(slices_path, max_slices, run_dir)
            print(f"[INFO] --max-slices {max_slices}: 已截断 slices.jsonl 到前 {max_slices} 个切片（原 {current_count}）")
        else:
            print(f"[INFO] --max-slices {max_slices}: 切片总数 {current_count} ≤ N，不截断")
    manifest["max_slices"] = max_slices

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

    # --- 上下文预算预检查（run_audit.py 末尾还有 post-check 用实测 prompt_eval_count 验证） ---
    _print_context_budget_warning(prompt, config)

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
        reason = _last_error_line(step2.get("stderr"))
        manifest["error"] = f"audit 门控失败：{gate_msg}" + (f"｜子进程报错：{reason}" if reason else "")
        manifest["finished_at"] = datetime.now().isoformat()
        _write_manifest(run_dir, manifest)
        return manifest

    # 校验审计 success 条数 == slices 条数
    audit_total, audit_ok, audit_prescreened = _count_audit_results(audit_path)
    slice_count = _count_slices(slices_path)
    audit_expected = max(0, slice_count - audit_prescreened)
    manifest["steps"]["audit"]["results_total"] = audit_total
    manifest["steps"]["audit"]["slices_total"] = slice_count
    manifest["steps"]["audit"]["prescreened_count"] = audit_prescreened
    manifest["steps"]["audit"]["model_expected"] = audit_expected
    manifest["steps"]["audit"]["success_count"] = audit_ok
    audit_context = _read_audit_context(audit_path)
    if audit_context:
        manifest["audit_context"] = audit_context
    if audit_expected == 0:
        manifest["steps"]["audit"]["note"] = (
            f"全部 {audit_prescreened} 个切片都被预筛跳过，0 个送模型；"
            f"本次结果不代表代码安全，请结合预筛清单人工确认"
        )
    elif audit_ok < audit_expected:
        manifest["steps"]["audit"]["note"] = (
            f"送模型切片={audit_expected}，成功={audit_ok}，"
            f"有 {audit_expected - audit_ok} 条模型审计失败"
            f"（预筛跳过 {audit_prescreened} 条；将继续跑 export/benchmark）"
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

    # ---------- Step 3.5: 复核分区导出（派生视图，可选） ----------
    if partition_status is not None:
        reviews_path = run_dir / "reviews.json"
        if not reviews_path.exists():
            manifest["steps"]["partition"] = {
                "ok": True,
                "skipped": True,
                "note": "reviews.json 不存在（尚无人工复核），跳过分区导出",
            }
        else:
            partition_cmd = [
                sys.executable, str(SCRIPTS / "export_reviews.py"),
                "--summary", str(run_dir / "findings_summary.json"),
                "--reviews", str(reviews_path),
                "--output-dir", str(run_dir),
                "--run-name", run_dir.name,
            ]
            wanted = (partition_status or "").strip()
            if wanted and wanted.lower() != "all":
                partition_cmd += ["--status", wanted]
            step35 = _run_step("partition", partition_cmd, ROOT)
            manifest["steps"]["partition"] = {
                "ok": step35["ok"],
                "exit_code": step35["exit_code"],
                "duration_s": step35["duration_s"],
            }
            if step35.get("error"):
                manifest["steps"]["partition"]["error"] = step35["error"]
            if not step35["ok"]:
                # 派生视图失败不阻断主流程，证据结果仍然有效
                manifest["steps"]["partition"]["note"] = "分区导出失败，不影响证据结果"

    # ---------- Step 4: benchmark（可选） ----------
    bench_report_path = run_dir / "benchmark_report.txt"
    bench_json_path = run_dir / "benchmark_result.json"
    demo_dir = (ROOT / "demo_target").resolve()
    try:
        is_demo_target = target.resolve().is_relative_to(demo_dir)
    except (ValueError, OSError):
        is_demo_target = False
    if skip_benchmark:
        manifest["steps"]["benchmark"] = {"skipped": True}
    elif ground_truth is None and not is_demo_target:
        # 内置真值只覆盖 demo_target；对真实项目硬跑只会输出无意义指标
        manifest["steps"]["benchmark"] = {
            "skipped": True,
            "note": "target 非内置 demo_target，已跳过 benchmark；"
                    "如需评测请用 --ground-truth 指定真值文件",
        }
    else:
        bench_cmd = [
            sys.executable, str(SCRIPTS / "benchmark.py"),
            "--results", str(audit_path),
            "--json-out", str(bench_json_path),
        ]
        if ground_truth is not None:
            bench_cmd += ["--ground-truth", str(ground_truth)]
        step4 = _run_step("benchmark", bench_cmd, ROOT)
        # 把 benchmark 的 stdout 存成报告文件（benchmark.py 本身不写文本报告）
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
            "result_path": str(bench_json_path) if bench_json_path.exists() else None,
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
                f"audit 部分切片失败（送模型 success={audit_ok}/{audit_expected}），"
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
        "benchmark_result": str(bench_json_path) if bench_json_path.exists() else None,
    }
    _write_manifest(run_dir, manifest)
    return manifest


def _truncate_jsonl(path: Path, n: int, run_dir: Path) -> Path:
    """把 JSONL 文件截断到前 n 行，写入同 run_dir 下一个新文件返回其路径。

    保留原 slices.jsonl 不删除，便于事后对比全量 vs 快速验证的差异。
    """
    out = run_dir / f"slices_first_{n}.jsonl"
    written = 0
    with open(path, encoding="utf-8") as src, open(out, "w", encoding="utf-8") as dst:
        for line in src:
            if not line.strip():
                continue
            dst.write(line if line.endswith("\n") else line + "\n")
            written += 1
            if written >= n:
                break
    return out


def _count_slices(slices_path: Path) -> int:
    n = 0
    with open(slices_path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                n += 1
    return n


def _print_context_budget_warning(prompt: str, config: Path | None) -> None:
    """审计前打印上下文预算估算——让用户一眼看出 prompt+源码会不会被静默截断。

    预算 = num_ctx - num_predict（留 num_predict 给模型输出）。
    预估 prompt token 用硬编码值（v5 中文 3562 / v5e 英文 1500），源码 token 按 13 token/行 × max_lines_per_chunk 估算。
    这是粗估，run_audit.py 末尾会用 Ollama 实测 prompt_eval_count 做 post-check。
    """
    try:
        import yaml  # type: ignore
    except ImportError:
        return

    if not config or not config.exists():
        return

    try:
        cfg = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except Exception:
        return

    # 只读与预算相关的字段
    oc = cfg.get("ollama", {})
    num_ctx = int(oc.get("num_ctx", 4096))
    num_predict = int(oc.get("num_predict", 1024))
    budget = num_ctx - num_predict

    sc = cfg.get("slice", {})
    max_lines = int(sc.get("max_lines_per_chunk", 150))

    # Prompt token 硬编码（prompts/ 下文件里注释的实测值）
    prompt_token_map = {
        "code_audit_v5": 3562,    # 中文，含 System Prompt + User 模板
        "code_audit_v5e": 1500,   # 英文，压缩版
        "code_audit_v5f": 1560,   # v5e + weak_transport 修复（多~60 token）
        "code_audit_v2": 3000,
        "code_audit_v3": 3200,
        "code_audit_v4": 3100,
        "code_audit_v6": 3800,
    }
    est_prompt = prompt_token_map.get(prompt, 3000)
    # User 模板填充的元信息（文件路径 + 行号等）约 300 token
    est_meta = 300
    # 源码：按 13 token/行 估算（英文源码 token 密度略高，中文更高，但保守给 13）
    est_source = max_lines * 13
    total_est = est_prompt + est_meta + est_source

    print(f"\n[BUDGET] Prompt={prompt} (≈{est_prompt} tok), "
          f"元信息≈{est_meta} tok, 源码≈{est_source} tok ({max_lines} 行 × 13)")
    print(f"[BUDGET] 预估总计 ≈{total_est} tok  |  num_ctx={num_ctx}, num_predict={num_predict}, "
          f"预算={budget} tok")

    if total_est <= budget:
        print(f"[BUDGET] ✅ 预估 {total_est} ≤ 预算 {budget}，不会被截断")
    elif total_est <= budget + 200:
        print(f"[BUDGET] ⚠️  预估 {total_est} 略超预算 {budget}，源码可能被截断部分行")
    else:
        print(f"[BUDGET] ❌ 预估 {total_est} 远超预算 {budget}！源码会被静默截断，"
              f"模型只能看到前 ~{budget - est_prompt - est_meta} 行")
        print(f"[BUDGET]    建议：把 max_lines_per_chunk 减到 {max(10, (budget - est_prompt - est_meta) // 13)} 行，"
              f"或把 num_ctx 提到 {num_predict + total_est + 200}+")
    print()


def _write_manifest(run_dir: Path, manifest: dict[str, Any]) -> None:
    with open(run_dir / "run_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)


def _print_run_summary(manifest: dict[str, Any]) -> None:
    """打印单次 run 的步骤摘要。"""
    print(f"\n{'=' * 60}")
    print(f"[DONE] run_all.py 状态: {manifest.get('status', 'unknown')}")
    print(f"  run_dir: {manifest.get('run_dir')}")
    print(f"  prompt:  {manifest.get('prompt')}")
    print(f"  provider: {manifest.get('provider')}")
    for step_name, step in manifest.get("steps", {}).items():
        if isinstance(step, dict):
            if step.get("skipped"):
                note = f"  {step['note']}" if step.get("note") else ""
                print(f"  [{step_name}] skipped{note}")
            else:
                print(f"  [{step_name}] ok={step.get('ok')}  exit={step.get('exit_code')}  {step.get('duration_s', '?')}s")
    if manifest.get("error"):
        print(f"  error: {manifest['error']}")


def _aggregate_run_metrics(run_dirs: list[Path], target: Path,
                           ground_truth: Path | None = None) -> None:
    """汇总多次 run 的 benchmark 指标，给出均值与标准差。

    temperature>0 时同一配置的 TP/F1 会有 ±1~2 条波动，单次 run 不足以判断改动效果；
    这里对已有的 audit_results.jsonl 直接打分（不调模型，无额外耗时）。
    非 demo target 且未提供 --ground-truth 时跳过，避免拿 demo 真值给真实项目打分。
    """
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    import benchmark  # 延迟导入：仅 repeat>1 时用到

    demo_dir = (ROOT / "demo_target").resolve()
    try:
        is_demo_target = target.resolve().is_relative_to(demo_dir)
    except (OSError, ValueError):
        is_demo_target = False
    if ground_truth is None and not is_demo_target:
        print("\n[AGG] target 非内置 demo_target 且未提供 --ground-truth，"
              "跳过汇总（避免用 demo 真值打分）")
        return

    truth = benchmark.load_ground_truth(str(ground_truth)) if ground_truth else None
    rows: list[dict[str, Any]] = []
    for d in run_dirs:
        audit = d / "audit_results.jsonl"
        if not audit.exists():
            continue
        m = benchmark.evaluate(str(audit), truth)
        rows.append({"run": d.name, "tp": m["tp"], "fn": m["fn"], "fp": m["fp"],
                     "recall": m["recall"], "precision": m["precision"], "f1": m["f1"]})
    if not rows:
        print("\n[AGG] 没有可汇总的结果文件，跳过")
        return

    keys = ("recall", "precision", "f1")
    n = len(rows)
    truth_count = len(truth) if truth else len(benchmark.GROUND_TRUTH)
    print(f"\n{'=' * 70}")
    print(f"[AGG] {n} 次运行汇总（{truth_count} 条真值）")
    print(f"  {'run':<22}{'TP':>5}{'FN':>5}{'FP':>5}{'Recall':>9}{'Precision':>11}{'F1':>8}")
    print("  " + "-" * 65)
    for r in rows:
        print(f"  {r['run']:<22}{r['tp']:>5}{r['fn']:>5}{r['fp']:>5}"
              f"{r['recall'] * 100:>8.1f}%{r['precision'] * 100:>10.1f}%{r['f1'] * 100:>7.1f}%")
    print("  " + "-" * 65)

    mean = {k: sum(r[k] for r in rows) / n for k in keys}
    tp_m = sum(r["tp"] for r in rows) / n
    fn_m = sum(r["fn"] for r in rows) / n
    fp_m = sum(r["fp"] for r in rows) / n
    print(f"  {'mean':<22}{tp_m:>5.1f}{fn_m:>5.1f}{fp_m:>5.1f}"
          f"{mean['recall'] * 100:>8.1f}%{mean['precision'] * 100:>10.1f}%{mean['f1'] * 100:>7.1f}%")
    if n > 1:
        def _std(vals: list[float]) -> float:
            mu = sum(vals) / len(vals)
            return (sum((v - mu) ** 2 for v in vals) / (len(vals) - 1)) ** 0.5

        print(f"  {'std(pp)':<22}{'':>15}"
              f"{_std([r['recall'] for r in rows]) * 100:>8.1f}"
              f"{_std([r['precision'] for r in rows]) * 100:>10.1f}"
              f"{_std([r['f1'] for r in rows]) * 100:>7.1f}")
    print("\n  说明：std 反映同配置下的波动；判断改动效果请看 mean，不要用单次 run 下结论。")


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
    p.add_argument("--prompt", default="code_audit_v5f",
                   help="审计 prompt（prompts/ 下的文件名，不带 .md；默认 code_audit_v5f，约 1560 token，能塞进 5120 num_ctx）")
    p.add_argument("--provider", choices=["ollama", "claude", "deepseek", "mock"], default=None,
                   help="覆盖配置里的 provider（默认读 config.yaml）")
    p.add_argument("--skip-benchmark", action="store_true",
                   help="跳过 benchmark 质量度量（LLM 测速会慢）")
    p.add_argument("--output-dir", "-o", default=None,
                   help="输出目录（默认 experiments/runs/<timestamp>/）")
    p.add_argument("--audit-timeout", type=int, default=None,
                   help="audit 步骤整体超时秒数（默认按 config 的 ollama.timeout_seconds × 切片数 + 300 推算）")
    p.add_argument("--max-slices", type=int, default=0,
                   help="只审前 N 个切片（0=不限；快速验证用，避免等完整扫描）")
    p.add_argument("--repeat", type=int, default=1,
                   help="重复执行 N 次并汇总 Recall/Precision/F1 的均值与标准差（默认 1）")
    p.add_argument("--partition-status", nargs="?", const="all", default=None,
                   help="生成按复核状态分区的报告（需 run 目录已有 reviews.json）；"
                        "不带值=全部分区，也可传逗号分隔：pending,confirmed,...")
    p.add_argument("--ground-truth", default=None,
                   help="benchmark 用的外部真值 JSON/YAML；不传则仅当 target 是内置 demo_target 时才跑 benchmark")
    args = p.parse_args()

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"[FATAL] target 不存在：{target}", file=sys.stderr)
        return 2

    config = Path(args.config).resolve() if args.config else None
    ground_truth = Path(args.ground_truth).resolve() if args.ground_truth else None
    if ground_truth is not None and not ground_truth.exists():
        print(f"[FATAL] ground-truth 不存在：{ground_truth}", file=sys.stderr)
        return 2

    repeats = max(1, args.repeat)
    base_out = Path(args.output_dir).resolve() if args.output_dir else None
    batch_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dirs: list[Path] = []
    statuses: list[str] = []

    for i in range(repeats):
        if repeats > 1:
            print(f"\n{'#' * 60}\n[REPEAT] 第 {i + 1}/{repeats} 次\n{'#' * 60}")
        out = None
        if base_out:
            # 多次运行时给每个 run 独立目录，避免互相覆盖
            out = base_out if repeats == 1 else base_out.parent / f"{base_out.name}_r{i + 1}"
        elif repeats > 1:
            # 没指定输出目录时也要显式分目录：mock 秒级完成会让时间戳撞车
            out = ROOT / "experiments" / "runs" / f"{batch_tag}_r{i + 1}"
        manifest = run_pipeline(
            target=target,
            config=config,
            prompt=args.prompt,
            provider=args.provider,
            skip_benchmark=args.skip_benchmark,
            output_dir=out,
            audit_timeout=args.audit_timeout,
            max_slices=args.max_slices,
            partition_status=args.partition_status,
            ground_truth=ground_truth,
        )
        _print_run_summary(manifest)
        statuses.append(manifest.get("status", "unknown"))
        if manifest.get("run_dir"):
            run_dirs.append(Path(manifest["run_dir"]))

    if repeats > 1:
        _aggregate_run_metrics(run_dirs, target, ground_truth)

    # 退出码：任一次 failed → 2；有 partial → 1；否则 0
    if "failed" in statuses:
        return 2
    if "partial" in statuses:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
