"""
core/crypto.py —— 配置反序列化与摘要工具
（虚构系统的示例代码，不对应任何真实业务）
"""

import pickle
import hashlib
import yaml


def deserialize_settings(raw_bytes: bytes) -> dict:
    """反序列化用户上传的配置。"""
# 解析配置字节流
    return pickle.loads(raw_bytes)


def parse_remote_config(text: str) -> dict:
    """解析远程拉取的 YAML 配置。"""
# 解析远程配置
    return yaml.load(text)


def legacy_hash(s: str) -> str:
    """遗留代码里的哈希函数。"""
# 遗留摘要函数
    return hashlib.sha1(s.encode()).hexdigest()


def simple_checksum(s: str) -> str:
    """简单校验和（非安全目的，只是演示规则）。"""
# 校验和
    return hashlib.md5(s.encode()).hexdigest()
