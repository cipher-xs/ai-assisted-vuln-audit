"""从 eval/results.json 生成三张评测图（纯 SVG，无第三方依赖）。

图 1：消融对比（Precision，按数据集/配置）
图 2：复核负担（Leads/真值）
图 3：可达性覆盖（letta：reachable 2/11 vs unknown 9/11）
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results.json"
OUT = ROOT / "docs" / "figures"


def _rows() -> list[dict]:
    return json.loads(RESULTS.read_text(encoding="utf-8"))["rows"]


def _bar_svg(title: str, items: list[tuple[str, float]], fmt: str = "{:.3f}",
             width: int = 900) -> str:
    items = [(k, v) for k, v in items if v is not None]
    if not items:
        items = [("n/a", 0.0)]
    bar_h, gap, left, top = 26, 10, 300, 60
    height = top + len(items) * (bar_h + gap) + 40
    max_v = max(v for _, v in items) or 1.0
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
             f'<text x="20" y="32" font-size="18" fill="#111">{title}</text>']
    for i, (label, value) in enumerate(items):
        y = top + i * (bar_h + gap)
        w = max(2, int((width - left - 120) * value / max_v))
        color = "#c2410c" if value >= 0.9 else ("#b45309" if value >= 0.5 else "#64748b")
        parts.append(f'<text x="20" y="{y + 18}" font-size="13" fill="#222">{label}</text>')
        parts.append(f'<rect x="{left}" y="{y}" width="{w}" height="{bar_h}" fill="{color}" rx="3"/>')
        parts.append(f'<text x="{left + w + 8}" y="{y + 18}" font-size="12" fill="#333">{fmt.format(value)}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def _coverage_svg() -> str:
    total, reachable = 11, 2
    width, height = 720, 150
    bar_w = width - 80
    reach_w = int(bar_w * reachable / total)
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
        '<text x="20" y="30" font-size="18" fill="#111">letta 39 条真值：可达性只覆盖 2/11（真值口径）</text>',
        f'<rect x="20" y="55" width="{bar_w}" height="34" fill="#e5e7eb" rx="4"/>',
        f'<rect x="20" y="55" width="{reach_w}" height="34" fill="#0f766e" rx="4"/>',
        '<text x="28" y="78" font-size="13" fill="#fff">reachable 2</text>',
        f'<text x="{20 + reach_w + 10}" y="78" font-size="13" fill="#334155">unknown/config/sanitized 9</text>',
        '<text x="20" y="118" font-size="12" fill="#64748b">只取 reachable 会漏 9/11；复核队列应为 reachable ∪ unknown</text>',
        "</svg>",
    ])


def _trend_svg() -> str:
    data = json.loads((ROOT / "eval" / "trend.json").read_text(encoding="utf-8"))
    runs = data["runs"]
    width, height = 900, 380
    left, top, bar_w, gap = 80, 60, 90, 40
    max_fp = max((r["fp"] for r in runs), default=1) or 1
    plot_h = height - top - 70
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
             '<text x="20" y="30" font-size="18" fill="#111">图4 误报趋势（同一 letta 数据集，5 次运行；TP 恒为 0）</text>']
    for i, run in enumerate(runs):
        x = left + i * (bar_w + gap)
        h = max(2, int(plot_h * run["fp"] / max_fp))
        y = top + plot_h - h
        parts.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{h}" fill="#b45309" rx="3"/>')
        parts.append(f'<text x="{x}" y="{y - 6}" font-size="12" fill="#333">FP {run["fp"]}</text>')
        parts.append(f'<text x="{x}" y="{top + plot_h + 18}" font-size="11" fill="#444">{run["name"]}</text>')
        parts.append(f'<text x="{x}" y="{top + plot_h + 34}" font-size="10" fill="#777">TP {run["tp"]}</text>')
    parts.append(f'<line x1="{left - 6}" y1="{top + plot_h}" x2="{width - 20}" y2="{top + plot_h}" stroke="#94a3b8"/>')
    parts.append("</svg>")
    return "\n".join(parts)


def build(out_dir: Path = OUT) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = _rows()
    precision = []
    for r in rows:
        if r.get("tp") is None:
            continue
        denom = (r.get("tp") or 0) + (r.get("fp") or 0)
        if denom:
            precision.append((f"{r['dataset']} / {r['config']}", r["tp"] / denom))
    burden = []
    for r in rows:
        tp, fp, pos = r.get("tp"), r.get("fp"), r.get("truth_positives")
        if tp is not None and fp is not None and pos:
            burden.append((f"{r['dataset']} / {r['config']}", (tp + fp) / pos))
    files = []
    for name, svg in (
        ("ablation-precision.svg", _bar_svg("图1 线索级 Precision（n/a 配置已省略）", precision)),
        ("review-burden.svg", _bar_svg("图2 复核负担：每确认 1 条真值需看的线索数", burden, fmt="{:.2f}")),
        ("reachability-coverage.svg", _coverage_svg()),
        ("fp-trend.svg", _trend_svg()),
    ):
        path = out_dir / name
        path.write_text(svg, encoding="utf-8")
        files.append(path)
    return files


def main() -> int:
    for path in build():
        print(f"[DONE] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())