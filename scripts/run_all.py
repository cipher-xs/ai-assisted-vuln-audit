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
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

try:  # 作为包使用（pip install -e . / python -m scripts.x）
    from ._console import force_console_safe
except ImportError:  # 直接 python scripts/x.py
    from _console import force_console_safe

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

# 子进程统一用 UTF-8 输出：本进程按字节捕获后显式按 UTF-8 解码。
# 不这么做的话，子进程在中文 Windows 上会以 cp936 编码输出，中文/emoji 混排时
# 要么在子进程里 UnicodeEncodeError，要么在父进程解码时变成乱码。
_CHILD_ENV = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}


# ---------- 工具函数 ----------

def _now_tag() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _decode(data: bytes | str | None) -> str:
    """把子进程输出统一解成字符串。

    text=False 捕获回来的是 bytes；旧调用点/测试可能塞 str 进来，一并兼容。
    解码失败按 utf-8 + replace 处理：宁可出现 `?`，也不要因为日志编码让整条
    流水线失败。
    """
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", errors="replace")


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
            timeout=timeout,
            env=_CHILD_ENV,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "name": name,
            "ok": False,
            "exit_code": None,
            "duration_s": time.monotonic() - t0,
            "error": f"Timeout after {timeout}s",
            "stdout": _decode(e.stdout)[:2000],
            "stderr": _decode(e.stderr)[:2000],
        }

    proc_stdout = _decode(proc.stdout)
    proc_stderr = _decode(proc.stderr)

    duration = time.monotonic() - t0
    if proc_stdout:
        print(proc_stdout, end="" if proc_stdout.endswith("\n") else "\n")
    if proc_stderr:
        print(proc_stderr, file=sys.stderr, end="" if proc_stderr.endswith("\n") else "\n")

    return {
        "name": name,
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "duration_s": round(duration, 2),
        "stdout": proc_stdout,
        "stderr": proc_stderr,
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
    with_baseline: bool = True,
    incremental: bool = False,
    boundary: bool = False,
    max_files: int = 0,
    max_total_bytes: int = 0,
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
    slices_meta_path = run_dir / "slices_meta.json"
    step1 = _run_step(
        "slice",
        [sys.executable, str(SCRIPTS / "slice_source.py"),
         "--target", str(target),
         "--output", str(slices_path),
         "--sidecar", str(slices_meta_path)] +
        (["--config", str(config)] if config and config.exists() else []) +
        (["--boundary"] if boundary else []),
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
    if not gate_ok and slices_path.exists() and slices_path.stat().st_size == 0:
        # 空产物几乎总是"没有任何文件命中 include_ext"，报"文件过小"会误导
        gate_msg = ("0 个切片：目标里没有匹配 include_ext 的源码文件"
                    "（XML 只收录含 <mapper> 的 MyBatis 映射文件；"
                    "其它语言需在 config.yaml 的 slice.include_ext 中开启）")
    if not gate_ok:
        manifest["status"] = "failed"
        manifest["error"] = f"slice 门控失败：{gate_msg}"
        manifest["finished_at"] = datetime.now().isoformat()
        _write_manifest(run_dir, manifest)
        return manifest

    # 切片器旁路清单：被跳过的文件、编码异常的文件——不落进 manifest 就等于"报告看起来全覆盖"
    if slices_meta_path.exists():
        try:
            manifest["slices_meta"] = json.loads(
                slices_meta_path.read_text(encoding="utf-8"))
            meta = manifest["slices_meta"]
            manifest["steps"]["slice"]["skipped_files"] = len(meta.get("skipped") or [])
            manifest["steps"]["slice"]["encoding_issues"] = len(meta.get("encoding_issues") or [])
            for item in (meta.get("skipped") or [])[:5]:
                print(f"[WARN] 未审计文件：{item.get('file')}（{item.get('reason')}）")
        except (OSError, json.JSONDecodeError) as exc:
            manifest["steps"]["slice"]["sidecar_error"] = str(exc)[:200]

    # ---------- Step 1.5: max_slices 快速验证 ----------
    if max_slices and max_slices > 0:
        current_count = _count_slices(slices_path)
        if current_count > max_slices:
            slices_path = _truncate_jsonl(slices_path, max_slices, run_dir)
            print(f"[INFO] --max-slices {max_slices}: 已截断 slices.jsonl 到前 {max_slices} 个切片（原 {current_count}）")
        else:
            print(f"[INFO] --max-slices {max_slices}: 切片总数 {current_count} ≤ N，不截断")
    manifest["max_slices"] = max_slices

    usage_log = run_dir / "usage.jsonl"
    if usage_log.exists():
        usage_log.unlink()
    os.environ["AUDIT_USAGE_LOG"] = str(usage_log)

    limit_error = _check_limits(run_dir, max_files, max_total_bytes)
    if limit_error:
        manifest["status"] = "failed"
        manifest["error"] = limit_error
        manifest["finished_at"] = datetime.now().isoformat()
        _write_manifest(run_dir, manifest)
        return manifest

    if incremental:
        previous = _find_previous_run(run_dir, manifest)
        if previous is not None:
            shutil.copyfile(previous / "audit_results.jsonl", run_dir / "audit_results.jsonl")
            manifest["incremental"] = {"from": previous.name}
            print(f"[INFO] 增量：复用 {previous.name} 的审计结果（按 cache_key 校验）")

    # ---------- Step 2: 审计 ----------
    audit_path = run_dir / "audit_results.jsonl"
    audit_cmd = [
        sys.executable, str(SCRIPTS / "run_audit.py"),
        "--slices", str(slices_path),
        "--prompt", prompt,
        "--output", str(audit_path),
        "--usage-log", str(run_dir / "usage.jsonl"),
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
    manifest["metrics"] = _collect_metrics(
        run_dir, assume_cached=bool(incremental and manifest.get("incremental")))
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

    # ---------- Step 3.4: SARIF（互操作契约，始终产出） ----------
    # 没有 SARIF，结果就进不了 GitHub Code Scanning / DefectDojo，也谈不上基线 diff。
    # 用进程内调用而不是子进程：这样能直接把本次 manifest 的 provider/target 写进元数据。
    sarif_path = run_dir / "findings.sarif"
    summary_path = run_dir / "findings_summary.json"
    if summary_path.exists():
        sarif_started = time.monotonic()
        try:
            if str(SCRIPTS) not in sys.path:
                sys.path.insert(0, str(SCRIPTS))
            import export_sarif  # 延迟导入，避免 SARIF 逻辑影响主流程启动
            sarif_doc = export_sarif.build_sarif(
                json.loads(summary_path.read_text(encoding="utf-8")), manifest)
            sarif_path.write_text(
                json.dumps(sarif_doc, ensure_ascii=False, indent=2), encoding="utf-8")
            manifest["steps"]["sarif"] = {
                "ok": True,
                "exit_code": 0,
                "duration_s": round(time.monotonic() - sarif_started, 2),
                "results": len(sarif_doc["runs"][0]["results"]),
                "path": str(sarif_path),
            }
        except Exception as exc:  # SARIF 失败不该让证据结果作废
            manifest["steps"]["sarif"] = {
                "ok": False, "exit_code": 1,
                "duration_s": round(time.monotonic() - sarif_started, 2),
                "error": f"{type(exc).__name__}: {exc}",
            }
    else:
        manifest["steps"]["sarif"] = {"skipped": True, "note": "findings_summary.json 缺失"}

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
    bench_ran = False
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
        bench_ran = True
        bench_cmd = [
            sys.executable, str(SCRIPTS / "benchmark.py"),
            "--results", str(audit_path),
            "--json-out", str(bench_json_path),
            # F1 是 R/P 的非线性组合，没有解析区间；每次 run 都带上 bootstrap，
            # 免得单次 F1 被当成确定结论引用。
            "--bootstrap", "200",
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

    # ---------- Step 4.5: 确定性规则基线（可选，但强烈建议跑一次） ----------
    # 回答"这些洞到底需不需要 LLM"：同一份切片、同一套真值，用规则跑一遍同台对比。
    # 基线失败不阻断主流程，只记录状态。
    if with_baseline:
        baseline_path = run_dir / "baseline_results.jsonl"
        step_b = _run_step(
            "baseline",
            [sys.executable, str(SCRIPTS / "run_baseline.py"),
             "--slices", str(slices_path),
             "--output", str(baseline_path)],
            ROOT,
        )
        manifest["steps"]["baseline"] = {
            "ok": step_b["ok"],
            "exit_code": step_b["exit_code"],
            "duration_s": step_b["duration_s"],
            "note": "确定性规则基线（无 LLM），与模型结果同切片同真值",
        }
        if step_b.get("error"):
            manifest["steps"]["baseline"]["error"] = step_b["error"]
        if step_b["ok"] and baseline_path.exists() and bench_ran:
            baseline_metrics = run_dir / "baseline_metrics.json"
            baseline_report = run_dir / "benchmark_baseline_report.txt"
            b_cmd = [
                sys.executable, str(SCRIPTS / "benchmark.py"),
                "--results", str(baseline_path),
                "--json-out", str(baseline_metrics),
                "--bootstrap", "200",
            ]
            if ground_truth is not None:
                b_cmd += ["--ground-truth", str(ground_truth)]
            step_bb = _run_step("baseline_benchmark", b_cmd, ROOT)
            with open(baseline_report, "w", encoding="utf-8") as f:
                f.write(step_bb.get("stdout", ""))
            manifest["steps"]["baseline"]["benchmark_ok"] = step_bb["ok"]
            manifest["steps"]["baseline"]["report_path"] = str(baseline_report)
            manifest["steps"]["baseline"]["result_path"] = (
                str(baseline_metrics) if baseline_metrics.exists() else None)
            if step_bb["ok"]:
                _print_head_to_head(run_dir)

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
        "sarif": str(sarif_path) if sarif_path.exists() else None,
        "benchmark": str(bench_report_path) if bench_report_path.exists() else None,
        "benchmark_result": str(bench_json_path) if bench_json_path.exists() else None,
        "baseline": str(run_dir / "baseline_results.jsonl")
        if (run_dir / "baseline_results.jsonl").exists() else None,
        "baseline_report": str(run_dir / "benchmark_baseline_report.txt")
        if (run_dir / "benchmark_baseline_report.txt").exists() else None,
    }
    _write_manifest(run_dir, manifest)
    # export 发生在 manifest 定稿之前，summary 里的 run_quality 会停在 "unknown/0s"。
    # manifest 定稿后回填一次，保证 UI 显示的状态/耗时/target 与真实运行一致。
    _sync_run_quality(run_dir, manifest)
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
        "code_audit_v5f": 1640,   # v5e + weak_transport 修复 + 不可信输入声明/动态围栏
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
        print(f"[BUDGET][OK]   预估 {total_est} ≤ 预算 {budget}，不会被截断")
    elif total_est <= budget + 200:
        print(f"[BUDGET][WARN] 预估 {total_est} 略超预算 {budget}，源码可能被截断部分行")
    else:
        print(f"[BUDGET][FAIL] 预估 {total_est} 远超预算 {budget}！源码会被静默截断，"
              f"模型只能看到前 ~{budget - est_prompt - est_meta} 行")
        print(f"[BUDGET]    建议：把 max_lines_per_chunk 减到 {max(10, (budget - est_prompt - est_meta) // 13)} 行，"
              f"或把 num_ctx 提到 {num_predict + total_est + 200}+")
    print()


def _print_head_to_head(run_dir: Path) -> None:
    """打印"模型 vs 确定性规则"的同台对比。

    这是整个项目最该有的一张表：如果规则基线在召回/精确上都不输，
    那 LLM 的 token 成本就需要别的理由来证明（例如语义类、跨函数）。
    """
    try:
        llm = json.loads((run_dir / "benchmark_result.json").read_text(encoding="utf-8"))
        base = json.loads((run_dir / "baseline_metrics.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[H2H] 跳过对比：{exc}")
        return

    ctx = llm.get("audit_context") or {}
    llm_name = f"{ctx.get('provider', 'llm')}:{ctx.get('model', '-')}"
    rows = [(llm_name, llm), ("baseline-regex", base)]
    print(f"\n{'=' * 62}")
    print(" [H2H] 同切片 / 同真值：模型 vs 确定性规则")
    print(f"{'=' * 62}")
    print(f"  {'system':<26}{'TP':>4}{'FP':>4}{'FN':>4}{'Recall':>9}{'Precision':>11}{'F1':>8}")
    print("  " + "-" * 58)
    for name, m in rows:
        print(f"  {name[:26]:<26}{m['tp']:>4}{m['fp']:>4}{m['fn']:>4}"
              f"{m['recall'] * 100:>8.1f}%{m['precision'] * 100:>10.1f}%{m['f1'] * 100:>7.1f}%")
    delta = (base["f1"] - llm["f1"]) * 100
    verdict = "规则基线更高" if delta > 0 else "模型更高"
    print(f"\n  F1 差：{delta:+.1f}pp（{verdict}）。"
          "基线更大的意义在于成本：它不花 token，也不会有幻觉。")
    print("  注意：当前真值全是\"单行 sink\"型，正好是规则引擎的舒适区；"
          "结论不能外推到语义类漏洞。")


def _write_manifest(run_dir: Path, manifest: dict[str, Any]) -> None:
    with open(run_dir / "run_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)


def _find_previous_run(run_dir: Path, manifest: dict) -> Path | None:
    """找最近一次 target/prompt/provider 相同且已有审计结果的 run。"""
    for candidate in sorted(run_dir.parent.iterdir(), reverse=True):
        if not candidate.is_dir() or candidate == run_dir:
            continue
        path = candidate / "run_manifest.json"
        results = candidate / "audit_results.jsonl"
        if not path.exists() or not results.exists() or results.stat().st_size == 0:
            continue
        try:
            other = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (other.get("target") == manifest.get("target")
                and other.get("prompt") == manifest.get("prompt")
                and other.get("provider") == manifest.get("provider")):
            return candidate
    return None


def _check_limits(run_dir: Path, max_files: int, max_total_bytes: int) -> str | None:
    """切片后立即检查资源上限；返回错误信息或 None。"""
    if not max_files and not max_total_bytes:
        return None
    path = run_dir / "slices.jsonl"
    if not path.exists():
        return None
    files: set[str] = set()
    total = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        files.add(str(row.get("file")))
        total += len(row.get("source_chunk") or "")
    if max_files and len(files) > max_files:
        return f"资源上限：文件数 {len(files)} > {max_files}（--max-files）"
    if max_total_bytes and total > max_total_bytes:
        return f"资源上限：源码字节上界 {total} > {max_total_bytes}（--max-total-bytes）"
    return None


def _collect_metrics(run_dir: Path, assume_cached: bool = False) -> dict[str, int | float | None]:
    """汇总本次 run 的成本/缓存指标；拿不到的记 null，不估算。"""
    metrics: dict[str, int | float | None] = {
        "chunks": 0, "prescreened": 0, "model_calls": 0, "cache_hits": 0,
        "prompt_tokens": 0, "completion_tokens": 0,
    }
    rows = []
    audit = run_dir / "audit_results.jsonl"
    if audit.exists():
        for line in audit.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    metrics["chunks"] = len(rows)
    audited = 0
    for row in rows:
        if row.get("prescreened"):
            metrics["prescreened"] += 1
        elif row.get("success"):
            audited += 1
    usage = run_dir / "usage.jsonl"
    calls = 0
    if not usage.exists():
        # 没装用量旁路（mock / 其它 provider）时，至少把成功审计数当调用数，
        # 不伪造 token；增量复用场景则全部算缓存命中（没有真实调用）。
        calls = 0 if assume_cached else audited
    if usage.exists():
        for line in usage.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            calls += 1
            if item.get("prompt_tokens") is not None:
                metrics["prompt_tokens"] += int(item["prompt_tokens"])
            if item.get("completion_tokens") is not None:
                metrics["completion_tokens"] += int(item["completion_tokens"])
    metrics["model_calls"] = calls
    metrics["cache_hits"] = max(0, audited - calls)
    return metrics


def _sync_run_quality(run_dir: Path, manifest: dict[str, Any]) -> None:
    """把定稿 manifest 的运行元数据回填进 findings_summary.json 的 run_quality。"""
    path = run_dir / "findings_summary.json"
    if not path.exists():
        return
    try:
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    try:
        if str(SCRIPTS) not in sys.path:
            sys.path.insert(0, str(SCRIPTS))
        import export_findings
        stats = summary.get("stats") or {}
        review_totals = (summary.get("run_quality") or {}).get("review") or {}
        summary["run_quality"] = export_findings.build_run_quality(manifest, stats, review_totals)
        path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as exc:  # 回填失败不影响证据结果
        manifest.setdefault("steps", {}).setdefault("export", {})[
            "quality_sync_error"] = f"{type(exc).__name__}: {exc}"[:200]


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
    force_console_safe()
    import argparse

    p = argparse.ArgumentParser(
        description="AI 协查漏洞挖掘工作流一键入口（slice → audit → export → benchmark）"
    )
    p.add_argument("--target", "-t", default=str(ROOT / "demo_target"),
                   help="待审计的源码目录（默认 demo_target）")
    p.add_argument("--config", "-c", default=str(ROOT / "config" / "config.yaml"),
                   help="YAML 配置文件（默认 config/config.yaml）")
    p.add_argument("--prompt", default="code_audit_v5f",
                   help="审计 prompt（prompts/ 下的文件名，不带 .md；默认 code_audit_v5f，约 1640 token，能塞进 5120 num_ctx）")
    p.add_argument("--provider", choices=["ollama", "claude", "deepseek", "mock"], default=None,
                   help="覆盖配置里的 provider（默认读 config.yaml）")
    p.add_argument("--skip-benchmark", action="store_true",
                   help="跳过 benchmark 质量度量（LLM 测速会慢）")
    p.add_argument("--output-dir", "-o", default=None,
                   help="输出目录（默认 experiments/runs/<timestamp>/）")
    p.add_argument("--audit-timeout", type=int, default=None,
                   help="audit 步骤整体超时秒数（默认按 config 的 ollama.timeout_seconds × 切片数 + 300 推算）")
    p.add_argument("--max-files", type=int, default=0,
                   help="切片阶段的最大文件数，超过即失败（0=不限制）")
    p.add_argument("--max-total-bytes", type=int, default=0,
                   help="切片源码总字节上限（按切片内容上界估算，0=不限制）")
    p.add_argument("--boundary", action="store_true",
                   help="Python 按函数/类边界切片（其他语言回退行级）")
    p.add_argument("--incremental", action="store_true",
                   help="复用最近一次相同目标的审计结果（按 cache_key 校验，未变文件不重复调用模型）")
    p.add_argument("--max-slices", type=int, default=0,
                   help="只审前 N 个切片（0=不限；快速验证用，避免等完整扫描）")
    p.add_argument("--repeat", type=int, default=1,
                   help="重复执行 N 次并汇总 Recall/Precision/F1 的均值与标准差（默认 1）")
    p.add_argument("--partition-status", nargs="?", const="all", default=None,
                   help="生成按复核状态分区的报告（需 run 目录已有 reviews.json）；"
                        "不带值=全部分区，也可传逗号分隔：pending,confirmed,...")
    p.add_argument("--ground-truth", default=None,
                   help="benchmark 用的外部真值 JSON/YAML；不传则仅当 target 是内置 demo_target 时才跑 benchmark")
    p.add_argument("--baseline", dest="with_baseline", action="store_true", default=True,
                   help="跑一遍确定性规则基线（默认开启，产出 baseline_results.jsonl，"
                        "供 Webapp 的「模型/规则」双视图使用；不花 token）")
    p.add_argument("--no-baseline", dest="with_baseline", action="store_false",
                   help="关闭基线（仅跑模型）")
    p.add_argument("--with-baseline", dest="with_baseline", action="store_true",
                   help="兼容旧参数，等价于 --baseline")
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
            with_baseline=args.with_baseline,
            incremental=args.incremental,
            boundary=args.boundary,
            max_files=args.max_files,
            max_total_bytes=args.max_total_bytes,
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
