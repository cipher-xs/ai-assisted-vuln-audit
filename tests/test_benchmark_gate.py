"""P1：benchmark 回归门禁——指标退化即失败（CI 直接跑 pytest 即可）。"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_baseline_metrics_do_not_regress(tmp_path):
    """demo 集上：规则基线 F1 不得低于 0.90（即 90%），且不得低于 mock provider。"""
    out = tmp_path / "gate"
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_all.py"),
         "--provider", "mock", "--with-baseline", "--output-dir", str(out)],
        cwd=ROOT, capture_output=True, timeout=300,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    model_path = out / "benchmark_result.json"
    base_path = out / "baseline_metrics.json"
    assert model_path.exists() and base_path.exists(), "缺少 benchmark 产物"
    model = json.loads(model_path.read_text(encoding="utf-8"))
    baseline = json.loads(base_path.read_text(encoding="utf-8"))
    assert baseline["f1"] >= 0.90, f"规则基线 F1 退化：{baseline['f1']:.3f}"
    assert baseline["f1"] >= model["f1"], "规则基线不应低于 mock provider"