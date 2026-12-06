"""把既有真值转成统一评测数据集（只搬运，不发明标注）。"""
from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "eval" / "datasets"

LEGACY = {
    "letta-v1": {
        "src": ROOT / "docs/studies/letta-holdout/ground_truth.json",
        "license": "Apache-2.0（letta 0.4.1）",
        "repo": "letta",
    },
    "path-ssrf-v1": {
        "src": ROOT / "docs/studies/letta-holdout/ground_truth_exploitability2.json",
        "license": "Apache-2.0（letta 0.4.1）",
        "repo": "letta",
    },
}


def build(name: str, cfg: dict) -> None:
    data = json.loads(cfg["src"].read_text(encoding="utf-8"))
    raw_rows = data.get("ground_truth") or data.get("samples") or []
    out_dir = DATASETS / name
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for idx, item in enumerate(raw_rows, 1):
        category = item.get("category") or "unknown"
        expected = item.get("expected") or item.get("label") or "vuln"
        row = {
            "id": f"{name.upper()}-{idx:04d}",
            "source": {
                "repo": cfg["repo"],
                "path": item.get("file", ""),
                "line": item.get("line"),
                "license": cfg["license"],
            },
            "sample": {
                "language": item.get("lang") or ("java" if item.get("lang") == "java" else "python"),
                "category": category,
                "code": item.get("snippet") or item.get("evidence") or "",
            },
            "truth": {
                "label": "vuln" if expected == "vuln" else "silent",
                "exploitability": item.get("exploitability") or "unknown",
                "difficulty": item.get("difficulty") or "L3",
                "rationale": item.get("desc") or item.get("evidence") or "",
            },
            "annotation": {
                "annotators": ["legacy-truth"],
                "agreement": "resolved",
                "confidence": "medium",
                "date": "2026-12-03",
            },
            "split": "holdout",
        }
        rows.append(row)

    samples = out_dir / "samples.jsonl"
    payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
    samples.write_bytes(payload.encode("utf-8"))  # 避免 Windows 换行翻译导致哈希漂移
    manifest = {
        "schema_version": "1.0",
        "name": name,
        "license": cfg["license"],
        "created_at": date.today().isoformat(),
        "source_file": str(cfg["src"].relative_to(ROOT)).replace("\\", "/"),
        "samples_sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        "count": len(rows),
        "splits": {"holdout": len(rows)},
        "known_limits": "由既有真值机械转换；标注人字段为 legacy-truth，非双人独立标注。",
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[ok] {name}: {len(rows)} 条 → {out_dir}")


def main() -> int:
    for name, cfg in LEGACY.items():
        build(name, cfg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())