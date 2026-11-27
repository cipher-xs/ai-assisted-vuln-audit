"""
benchmark.py —— 对 AI 协查结果做质量度量基线。

用途：用 demo_target 的已知真值（故意埋的坑）给某次 run 的结果打分，
输出可量化指标，便于对比不同模型 / Prompt / 参数的效果，避免「凭感觉调」。

指标：
  1. 解析成功率：成功解析 JSON 的切片数 / 总切片数
  2. 召回率 Recall = TP / (TP + FN)：真值里被命中的比例
  3. 精确率 Precision = TP / (TP + FP)：AI 标记里真正命中真值的比例
  4. F1：Recall 与 Precision 的调和平均；另输出分类别 TP/FP/FN
  5. 速度（可选）：首 token 延迟 TTFT + 生成吞吐 tokens/s

用法：
  py scripts/benchmark.py --results experiments/runs/<时间戳>/audit_results.jsonl
  py scripts/benchmark.py --results ... --measure-speed        # 额外测推理速度
  py scripts/benchmark.py --results ... --truth-only           # 只打印真值清单，不打分
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import click
import requests


# ============================================================================
# 真值清单：demo_target 里故意埋的可疑点（带行号、标准类别、描述）
# 这是基准的「标准答案」，AI 命中这些才算真阳性（TP）。
# ============================================================================
GROUND_TRUTH: list[dict] = [
    # ---------- auth/login.py ----------
    {"file": "demo_target/auth/login.py", "line": 10, "category": "hardcoded_secret",
     "desc": "硬编码密码 DB_PASSWORD"},
    {"file": "demo_target/auth/login.py", "line": 11, "category": "weak_transport",
     "desc": "API_ENDPOINT 使用 http://"},
    {"file": "demo_target/auth/login.py", "line": 20, "category": "sql_injection",
     "desc": "SELECT 语句字符串拼接"},
    {"file": "demo_target/auth/login.py", "line": 39, "category": "sql_injection",
     "desc": "INSERT 语句字符串拼接"},
    {"file": "demo_target/auth/login.py", "line": 29, "category": "weak_crypto",
     "desc": "hashlib.md5 用于密码校验"},
    # ---------- api/payment.py ----------
    {"file": "demo_target/api/payment.py", "line": 9, "category": "hardcoded_secret",
     "desc": "硬编码 STRIPE_API_KEY"},
    {"file": "demo_target/api/payment.py", "line": 10, "category": "weak_transport",
     "desc": "WEBHOOK_URL 使用 http://"},
    {"file": "demo_target/api/payment.py", "line": 17, "category": "command_injection",
     "desc": "eval + subprocess shell=True"},
    {"file": "demo_target/api/payment.py", "line": 25, "category": "command_injection",
     "desc": "subprocess.call(shell=True) 用户可控"},
    {"file": "demo_target/api/payment.py", "line": 32, "category": "weak_transport",
     "desc": "支付网关使用 http://"},
    # ---------- core/crypto.py ----------
    {"file": "demo_target/core/crypto.py", "line": 14, "category": "insecure_deserialization",
     "desc": "pickle.loads 反序列化"},
    {"file": "demo_target/core/crypto.py", "line": 20, "category": "insecure_deserialization",
     "desc": "yaml.load 未指定 SafeLoader"},
    {"file": "demo_target/core/crypto.py", "line": 26, "category": "weak_crypto",
     "desc": "hashlib.sha1"},
    {"file": "demo_target/core/crypto.py", "line": 32, "category": "weak_crypto",
     "desc": "hashlib.md5"},
    # ---------- utils/file_io.py ----------
    {"file": "demo_target/utils/file_io.py", "line": 13, "category": "path_traversal",
     "desc": "open() 路径未清洗（filename 可控）"},
    {"file": "demo_target/utils/file_io.py", "line": 21, "category": "path_traversal",
     "desc": "open() 用户可控路径（user_path）"},
]

# 行号匹配窗口：AI 的 line_hint 在此范围内即认为命中同一真值
# 小模型行号估计普遍偏差 3~9 行，窗口设 10 避免把真实命中误判为漏报
LINE_WINDOW = 10


# ============================================================================
# 类别归一化：把 AI 五花八门的说法归到标准类别，便于和真值匹配
# ============================================================================
def normalize_category(raw: str) -> str:
    c = (raw or "").lower()
    if "sql" in c:
        return "sql_injection"
    if "xss" in c:
        return "xss"
    if "ssrf" in c:
        return "ssrf"
    if "traversal" in c or "路径" in c or "path" in c:
        return "path_traversal"
    if "deserial" in c or "反序列化" in c or "pickle" in c or "yaml" in c:
        return "insecure_deserialization"
    if "command" in c or "eval" in c or "shell" in c or "命令" in c:
        return "command_injection"
    if "crypto" in c or "md5" in c or "sha1" in c or "sha-1" in c or "哈希" in c or "弱加密" in c:
        return "weak_crypto"
    if "secret" in c or "硬编码" in c or "password" in c or "密钥" in c or "api_key" in c or "api-key" in c:
        return "hardcoded_secret"
    if "transport" in c or "http://" in c or "明文" in c or "弱传输" in c:
        return "weak_transport"
    if "denial" in c or "dos" in c:
        return "denial_of_service"
    return c  # 无法归一，原样返回


def normalize_file_path(raw: str) -> str:
    """把绝对路径或不同格式的相对路径，统一归到 demo_target/ 为前缀的相对格式。

    slice_source.py 输出绝对路径还是相对路径取决于 --target 传什么；
    GROUND_TRUTH 统一用 demo_target/xxx.py 格式，这里做归一化避免 file 匹配全 miss。
    """
    s = (raw or "").replace("\\", "/")
    marker = "/demo_target/"
    idx = s.rfind(marker)
    if idx >= 0:
        return "demo_target/" + s[idx + len(marker):]
    if s.startswith("demo_target/"):
        return s
    # 兜底：最后两段
    parts = s.split("/")
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return s


def load_ground_truth(path: str | None = None) -> list[dict]:
    """加载真值。默认使用内置 demo_target；外部文件支持 JSON/YAML。

    格式为 [{"file": "...", "line": 20, "category": "sql_injection", "desc": "..."}]，
    也接受顶层 {"ground_truth": [...]}，便于团队维护独立真值集。
    """
    if not path:
        return [dict(x) for x in GROUND_TRUTH]

    truth_path = Path(path)
    text = truth_path.read_text(encoding="utf-8")
    if truth_path.suffix.lower() in (".yaml", ".yml"):
        import yaml
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("ground_truth")
    if not isinstance(data, list):
        raise ValueError("真值文件必须是数组，或包含 ground_truth 数组的对象")

    truth = []
    for i, item in enumerate(data, 1):
        if not isinstance(item, dict):
            raise ValueError(f"真值第 {i} 项不是对象")
        try:
            line = int(item["line"])
            file = str(item["file"])
            category = str(item["category"])
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"真值第 {i} 项必须包含 file、整数 line、category") from e
        if line <= 0:
            raise ValueError(f"真值第 {i} 项 line 必须大于 0")
        truth.append({
            "file": normalize_file_path(file),
            "line": line,
            "category": normalize_category(category),
            "desc": str(item.get("desc") or ""),
        })
    return truth


# ============================================================================
# 打分逻辑
# ============================================================================
def _extract_findings(parsed: dict) -> list[dict]:
    """兼容 code_audit(findings) 和 vulnerability_conjecture(conjectures) 两种结构。"""
    if not parsed:
        return []
    out = []
    for f in parsed.get("findings", []):
        if isinstance(f, dict):
            out.append(f)
    for c in parsed.get("conjectures", []):
        if not isinstance(c, dict):
            continue
        # 猜想结构：vuln_class 当作 category
        out.append({
            "category": c.get("vuln_class", ""),
            "line_hint": (parsed.get("target") or {}).get("line_start", 0),
            "reason": c.get("attack_entry", ""),
        })
    return out


def evaluate(results_path: str, ground_truth: list[dict] | None = None) -> dict:
    """对一份审计结果 JSONL 打分，返回总体及分类别指标。"""
    truth = [dict(x) for x in (ground_truth if ground_truth is not None else GROUND_TRUTH)]
    results = []
    with open(results_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                results.append(json.loads(line))

    total = len(results)
    success = sum(1 for r in results if r.get("success"))
    parse_success_rate = success / total if total else 0.0

    # 收集所有 AI 标记（带所属文件、归一化类别、行号）
    ai_findings = []
    quarantined_excluded = 0
    for r in results:
        if not r.get("success"):
            continue
        file = normalize_file_path(r.get("chunk_meta", {}).get("file", ""))
        for f in _extract_findings(r.get("parsed")):
            # snippet 未通过源码校验的标记已被 export 隔离，benchmark 同样不能计入
            if f.get("snippet_verified") is False:
                quarantined_excluded += 1
                continue
            ai_findings.append({
                "file": file,
                "category": normalize_category(f.get("category", "")),
                "line_hint": f.get("line_hint", 0) or 0,
                "raw": f,
            })

    # 匹配真值：每个真值找最近的一个 AI 标记（同文件、类别一致、行号在窗口内）
    truth_hit = [False] * len(truth)
    ai_used = [False] * len(ai_findings)
    tp = 0
    for ti, gt in enumerate(truth):
        best_idx = -1
        best_dist = LINE_WINDOW + 1
        for ai, af in enumerate(ai_findings):
            if ai_used[ai]:
                continue
            if af["file"] != gt["file"]:
                continue
            if af["category"] != gt["category"]:
                continue
            dist = abs(af["line_hint"] - gt["line"])
            if dist <= LINE_WINDOW and dist < best_dist:
                best_dist = dist
                best_idx = ai
        if best_idx >= 0:
            truth_hit[ti] = True
            ai_used[best_idx] = True
            tp += 1

    fn = len(truth) - tp                  # 漏报：真值没命中
    fp = len(ai_findings) - tp            # 误报：AI 标记没命中任何真值
    recall = tp / len(truth) if truth else 0.0
    precision = tp / len(ai_findings) if ai_findings else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    # 漏报/误报明细
    misses = [truth[i] for i, hit in enumerate(truth_hit) if not hit]
    false_positives = [ai_findings[i] for i, used in enumerate(ai_used) if not used]

    # 分类别指标：TP/FN 看真值侧，FP 看未被任何真值使用的 AI 侧
    categories = sorted({gt["category"] for gt in truth} | {af["category"] for af in ai_findings})
    per_category = {}
    for cat in categories:
        gt_indices = [i for i, gt in enumerate(truth) if gt["category"] == cat]
        cat_tp = sum(1 for i in gt_indices if truth_hit[i])
        cat_fn = len(gt_indices) - cat_tp
        cat_fp = sum(1 for i, af in enumerate(ai_findings)
                     if af["category"] == cat and not ai_used[i])
        cat_recall = cat_tp / (cat_tp + cat_fn) if cat_tp + cat_fn else 0.0
        cat_precision = cat_tp / (cat_tp + cat_fp) if cat_tp + cat_fp else 0.0
        cat_f1 = (2 * cat_precision * cat_recall / (cat_precision + cat_recall)
                  if cat_precision + cat_recall else 0.0)
        per_category[cat] = {
            "tp": cat_tp, "fp": cat_fp, "fn": cat_fn,
            "recall": cat_recall, "precision": cat_precision, "f1": cat_f1,
        }

    return {
        "total_chunks": total,
        "success_chunks": success,
        "parse_success_rate": parse_success_rate,
        "ai_findings_count": len(ai_findings),
        "quarantined_excluded": quarantined_excluded,
        "ground_truth_count": len(truth),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "per_category": per_category,
        "misses": misses,
        "false_positives": false_positives,
        "truth_hit": truth_hit,
    }


# ============================================================================
# 速度测量（可选）：发一次流式请求，测 TTFT 和 tokens/s
# ============================================================================
def measure_inference_speed(host: str, model: str) -> dict:
    url = f"{host.rstrip('/')}/api/chat"
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "用一句话解释什么是 SQL 注入。"}],
        "stream": True,
        "options": {"num_predict": 128, "temperature": 0.1},
    }
    ttft = None
    first_token_time = None
    t0 = time.time()
    with requests.post(url, json=payload, stream=True, timeout=300) as resp:
        resp.raise_for_status()
        eval_count = 0
        for raw_line in resp.iter_lines(decode_unicode=True):
            if not raw_line:
                continue
            try:
                data = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if data.get("message", {}).get("content"):
                if first_token_time is None:
                    first_token_time = time.time()
                    ttft = first_token_time - t0
                eval_count = data.get("eval_count") or eval_count
            if data.get("done"):
                total = time.time() - t0
                # done chunk 带最终统计：eval_count（生成 token 数）、eval_duration（纳秒）
                eval_count = data.get("eval_count") or eval_count
                eval_duration = data.get("eval_duration") or 0
                break
        else:
            total = time.time() - t0
            eval_duration = 0

    tokens = eval_count or 0
    # 优先用 Ollama 官方的 eval_duration（纯生成耗时）；没有则用 wall-clock 估算
    gen_seconds = eval_duration / 1e9 if eval_duration else (
        (total - ttft) if (ttft and total > ttft) else total
    )
    tokens_per_sec = tokens / gen_seconds if gen_seconds > 0 else 0.0
    return {
        "ttft_seconds": round(ttft, 3) if ttft else None,
        "total_seconds": round(total, 2),
        "generated_tokens": tokens,
        "tokens_per_second": round(tokens_per_sec, 2),
    }


# ============================================================================
# 报告输出
# ============================================================================
def print_truth_only(ground_truth: list[dict] | None = None):
    truth = ground_truth if ground_truth is not None else GROUND_TRUTH
    click.echo(f"# 真值清单（共 {len(truth)} 处）\n")
    click.echo(f"{'文件':<32} {'行':>4}  {'类别':<28} 描述")
    click.echo("-" * 100)
    for gt in truth:
        click.echo(f"{gt['file']:<32} {gt['line']:>4}  {gt['category']:<28} {gt['desc']}")


def print_report(metrics: dict, results_path: str):
    click.echo("=" * 70)
    click.echo(f" 质量度量基线报告")
    click.echo(f" 结果文件：{results_path}")
    click.echo("=" * 70)

    click.echo("\n## 1. 解析成功率")
    click.echo(f"  总切片：{metrics['total_chunks']}")
    click.echo(f"  成功解析：{metrics['success_chunks']}")
    click.echo(f"  解析失败：{metrics['total_chunks'] - metrics['success_chunks']}")
    click.echo(f"  解析成功率：{metrics['parse_success_rate'] * 100:.1f}%")

    click.echo("\n## 2. 真值命中")
    click.echo(f"  真值总数：{metrics['ground_truth_count']}")
    click.echo(f"  AI 标记总数：{metrics['ai_findings_count']}")
    if metrics.get("quarantined_excluded"):
        click.echo(f"  已排除隔离标记：{metrics['quarantined_excluded']}（snippet 未通过源码校验）")
    click.echo(f"  真阳性 TP（命中真值）：{metrics['tp']}")
    click.echo(f"  假阴性 FN（漏报）：{metrics['fn']}")
    click.echo(f"  假阳性 FP（误报）：{metrics['fp']}")
    click.echo(f"  召回率 Recall：{metrics['recall'] * 100:.1f}%  (TP / 真值总数)")
    click.echo(f"  精确率 Precision：{metrics['precision'] * 100:.1f}%  (TP / AI 标记总数)")
    click.echo(f"  F1：{metrics['f1'] * 100:.1f}%")

    if metrics.get("per_category"):
        click.echo("\n## 3. 分类别指标")
        click.echo(f"  {'类别':<28} {'TP':>3} {'FP':>3} {'FN':>3} {'Recall':>8} {'Precision':>10} {'F1':>7}")
        for cat, m in metrics["per_category"].items():
            click.echo(
                f"  {cat:<28} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3}"
                f" {m['recall'] * 100:>7.1f}% {m['precision'] * 100:>9.1f}% {m['f1'] * 100:>6.1f}%"
            )

    if metrics["misses"]:
        click.echo("\n  漏报明细（真值未被命中）：")
        for m in metrics["misses"]:
            click.echo(f"    ✗ {m['file']}:{m['line']}  [{m['category']}] {m['desc']}")

    if metrics["false_positives"]:
        click.echo(f"\n  误报明细（AI 标记未命中真值，前 15 条）：")
        for fp in metrics["false_positives"][:15]:
            r = fp["raw"]
            snippet = str(r.get("snippet") or r.get("reason") or "")[:50].replace("\n", " ")
            click.echo(f"    ✗ {fp['file']}:{fp['line_hint']}  [{fp['category']}] {snippet}")

    click.echo("\n  提示：召回率看「该抓的抓到没」，精确率看「噪音多不多」。")
    click.echo("  小模型通常召回尚可但精确率低（误报多），需人工复核。")


@click.command()
@click.option("--results", "-r", required=True, type=click.Path(exists=True, dir_okay=False),
              help="审计结果 JSONL（run_audit.py 的输出）")
@click.option("--measure-speed", is_flag=True, default=False,
              help="额外发一次请求测推理速度（TTFT + tokens/s）")
@click.option("--host", default="http://localhost:11434", show_default=True,
              help="Ollama 服务地址（仅 --measure-speed 时用）")
@click.option("--model", default="codellama:13b", show_default=True,
              help="测速用的模型（仅 --measure-speed 时用）")
@click.option("--ground-truth", default=None, type=click.Path(exists=True, dir_okay=False),
              help="外部真值 JSON/YAML：数组或 {ground_truth: [...]}，字段 file/line/category/desc")
@click.option("--truth-only", is_flag=True, default=False,
              help="只打印真值清单，不打分")
def main(results: str, measure_speed: bool, host: str, model: str,
         ground_truth: str | None, truth_only: bool):
    """对 AI 协查结果做质量度量基线。"""
    try:
        truth = load_ground_truth(ground_truth)
    except (ValueError, json.JSONDecodeError) as e:
        raise click.ClickException(f"真值文件无效：{e}") from e
    if truth_only:
        print_truth_only(truth)
        return

    metrics = evaluate(results, truth)
    print_report(metrics, results)

    if measure_speed:
        click.echo("\n## 4. 推理速度（单次采样，仅供参考）")
        try:
            spd = measure_inference_speed(host, model)
            click.echo(f"  模型：{model}")
            if spd["ttft_seconds"] is not None:
                click.echo(f"  首 token 延迟 TTFT：{spd['ttft_seconds']}s")
            click.echo(f"  生成耗时：{spd['total_seconds']}s")
            click.echo(f"  生成 tokens：{spd['generated_tokens']}")
            click.echo(f"  生成吞吐：{spd['tokens_per_second']} tokens/s")
        except Exception as e:
            click.echo(f"  测速失败：{e}", err=True)


if __name__ == "__main__":
    main()
