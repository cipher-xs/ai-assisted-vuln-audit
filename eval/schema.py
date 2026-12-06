"""评测数据集统一 schema 与校验（P0）。

每个数据集目录：
  manifest.json   # 名称/许可证/样本文件哈希/样本数/切分
  samples.jsonl   # 一行一个样本

校验目标：字段齐全、枚举合法、id 唯一、哈希一致、不泄漏到 prompt。
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

SCHEMA_VERSION = "1.0"
LABELS = {"vuln", "silent"}
EXPLOITABILITY = {"reachable", "config", "sanitized", "constant", "unknown", "n/a"}
SPLITS = {"demo", "holdout", "regression"}
DIFFICULTY = {"L1", "L2", "L3"}
CONFIDENCE = {"high", "medium", "low"}
AGREEMENT = {"both", "resolved"}


def normalize(text: str) -> str:
    return "".join((text or "").split())


def sha256_text(text: str) -> str:
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()


def validate_sample(sample: dict, where: str = "") -> list[str]:
    errors: list[str] = []
    required = ("id", "source", "sample", "truth", "annotation", "split")
    for key in required:
        if not isinstance(sample.get(key), (dict, str)):
            errors.append(f"{where}: 缺少字段 {key}")
    if not isinstance(sample.get("id"), str) or not sample["id"]:
        errors.append(f"{where}: id 必须是非空字符串")
    src = sample.get("source") or {}
    if not isinstance(src, dict) or not src.get("repo") or not src.get("path"):
        errors.append(f"{where}: source 需要 repo 与 path")
    sam = sample.get("sample") or {}
    if not isinstance(sam, dict) or not sam.get("language") or not sam.get("category"):
        errors.append(f"{where}: sample 需要 language 与 category")
    truth = sample.get("truth") or {}
    if truth.get("label") not in LABELS:
        errors.append(f"{where}: truth.label 必须是 {sorted(LABELS)}")
    if truth.get("exploitability") not in EXPLOITABILITY:
        errors.append(f"{where}: truth.exploitability 必须是 {sorted(EXPLOITABILITY)}")
    if truth.get("difficulty") not in DIFFICULTY:
        errors.append(f"{where}: truth.difficulty 必须是 {sorted(DIFFICULTY)}")
    ann = sample.get("annotation") or {}
    if not isinstance(ann.get("annotators"), list) or not ann.get("annotators"):
        errors.append(f"{where}: annotation.annotators 必须是非空数组")
    if ann.get("agreement") not in AGREEMENT:
        errors.append(f"{where}: annotation.agreement 必须是 {sorted(AGREEMENT)}")
    if ann.get("confidence") not in CONFIDENCE:
        errors.append(f"{where}: annotation.confidence 必须是 {sorted(CONFIDENCE)}")
    if sample.get("split") not in SPLITS:
        errors.append(f"{where}: split 必须是 {sorted(SPLITS)}")
    return errors


def load_dataset(path: Path) -> tuple[dict, list[dict]]:
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    rows: list[dict] = []
    samples_path = path / "samples.jsonl"
    for line in samples_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return manifest, rows


def validate_dataset(path: Path, prompts_dir: Path | None = None) -> list[str]:
    """返回错误列表；空列表表示通过。"""
    errors: list[str] = []
    if not (path / "manifest.json").exists():
        return [f"{path}: 缺少 manifest.json"]
    if not (path / "samples.jsonl").exists():
        return [f"{path}: 缺少 samples.jsonl"]
    manifest, rows = load_dataset(path)

    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"{path}: schema_version 必须是 {SCHEMA_VERSION}")
    for key in ("name", "license", "created_at", "samples_sha256", "count"):
        if key not in manifest:
            errors.append(f"{path}: manifest 缺少 {key}")
    if manifest.get("count") != len(rows):
        errors.append(f"{path}: manifest.count={manifest.get('count')} 与样本数 {len(rows)} 不一致")

    raw = (path / "samples.jsonl").read_bytes()
    if manifest.get("samples_sha256") != hashlib.sha256(raw).hexdigest():
        errors.append(f"{path}: samples_sha256 与文件不一致（数据集被改动？）")

    seen: set[str] = set()
    for idx, sample in enumerate(rows, 1):
        where = f"{path.name}#{idx}({sample.get('id', '?')})"
        errors.extend(validate_sample(sample, where))
        sid = sample.get("id")
        if sid in seen:
            errors.append(f"{where}: id 重复")
        seen.add(sid)

    # 泄漏检查：holdout 样本的自带代码不得出现在任何 prompt 中
    if prompts_dir and prompts_dir.is_dir():
        prompt_text = "\n".join(
            p.read_text(encoding="utf-8", errors="replace")
            for p in sorted(prompts_dir.glob("*.md")))
        for sample in rows:
            if sample.get("split") != "holdout":
                continue
            code = ((sample.get("sample") or {}).get("code") or "")
            if len(normalize(code)) >= 20 and normalize(code) in normalize(prompt_text):
                errors.append(f"{sample.get('id')}: holdout 代码出现在 prompts/ 中（数据泄漏）")
    return errors