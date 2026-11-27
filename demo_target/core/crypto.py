"""
core/crypto.py —— 故意带可疑点的 demo 文件
（仅供演示 AI 协查工作流，请勿在真实项目中复制此代码）
"""

import pickle
import hashlib
import yaml


def deserialize_settings(raw_bytes: bytes) -> dict:
    """反序列化用户上传的配置。"""
    # ⚠️ 故意用 pickle.loads（mock 规则会命中）
    return pickle.loads(raw_bytes)


def parse_remote_config(text: str) -> dict:
    """解析远程拉取的 YAML 配置。"""
    # ⚠️ 故意 yaml.load 未指定 SafeLoader（mock 规则会命中）
    return yaml.load(text)


def legacy_hash(s: str) -> str:
    """遗留代码里的哈希函数。"""
    # ⚠️ 故意 SHA1（mock 规则会命中）
    return hashlib.sha1(s.encode()).hexdigest()


def simple_checksum(s: str) -> str:
    """简单校验和（非安全目的，只是演示规则）。"""
    # ⚠️ 故意 MD5（mock 规则会命中）
    return hashlib.md5(s.encode()).hexdigest()
