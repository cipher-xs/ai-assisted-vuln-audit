"""P0：数据集 schema 校验与防泄漏。"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "eval") not in sys.path:
    sys.path.insert(0, str(ROOT / "eval"))

import schema  # noqa: E402


def test_all_datasets_validate():
    datasets = sorted((ROOT / "eval" / "datasets").iterdir())
    assert datasets, "至少应有一个数据集"
    for path in datasets:
        errors = schema.validate_dataset(path, ROOT / "prompts")
        assert errors == [], f"{path.name}: {errors}"


def test_disjoint_splits_and_annotations():
    for path in sorted((ROOT / "eval" / "datasets").iterdir()):
        _, rows = schema.load_dataset(path)
        ids = [r["id"] for r in rows]
        assert len(ids) == len(set(ids))
        for row in rows:
            assert row["split"] in schema.SPLITS
            assert row["annotation"]["annotators"]


def test_leakage_detection(tmp_path):
    """holdout 代码出现在 prompt 中必须报错。"""
    ds = tmp_path / "ds"
    ds.mkdir()
    code = "def f(x):\n    return eval(user_input)\n"
    row = {
        "id": "L-1", "source": {"repo": "r", "path": "a.py", "license": "MIT"},
        "sample": {"language": "python", "category": "command_injection", "code": code},
        "truth": {"label": "vuln", "exploitability": "unknown", "difficulty": "L2"},
        "annotation": {"annotators": ["a"], "agreement": "resolved", "confidence": "high"},
        "split": "holdout",
    }
    payload = json.dumps(row, ensure_ascii=False) + "\n"
    (ds / "samples.jsonl").write_bytes(payload.encode("utf-8"))
    (ds / "manifest.json").write_text(json.dumps({
        "schema_version": "1.0", "name": "ds", "license": "MIT",
        "created_at": "2026-12-06", "count": 1,
        "samples_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    }), encoding="utf-8")
    prompts = tmp_path / "prompts"
    prompts.mkdir()
    (prompts / "x.md").write_text(f"示例：\n{code}", encoding="utf-8")

    errors = schema.validate_dataset(ds, prompts)
    assert any("泄漏" in e for e in errors), errors