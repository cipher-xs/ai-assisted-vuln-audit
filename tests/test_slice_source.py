"""切片器的文件发现规则。"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import slice_source  # noqa: E402


def test_xml_only_mapper_files_are_sliced(tmp_path):
    """XML 只收 MyBatis mapper，避免 pom/logback 等噪声进入审计。"""
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    (tmp_path / "Mapper.xml").write_text(
        '<mapper namespace="x"><select id="q">select * from t order by ${sql}</select></mapper>',
        encoding="utf-8")
    found = slice_source.discover_files(tmp_path, [".xml"], [])
    assert [f.name for f in found] == ["Mapper.xml"], found
