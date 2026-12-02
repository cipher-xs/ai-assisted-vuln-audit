"""工具函数集合：命令执行、配置加载、查询、摘要与路径处理。"""

import hashlib
import hmac
import html
import os
import secrets
import subprocess
import yaml

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def run_safe_command():
    # 固定参数，不经过 shell
    return subprocess.run(["git", "status"], shell=False, check=False)


def load_config(raw_text):
    # 加载配置文本
    return yaml.safe_load(raw_text)


def query_user(cursor, user_id):
    # 按 id 查询
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))


def fetch_remote(requests_module, url):
    # 拉取远端资源
    return requests_module.get(url, timeout=5)


def compare_token(expected, actual):
    # 比较两个摘要
    return secrets.compare_digest(expected, actual)


def hash_file(data):
    # 计算文件摘要
    return hashlib.sha256(data).hexdigest()


def read_static_logo():
    # 静态资源路径
    return open(os.path.join(BASE_DIR, "static", "logo.png"), "rb")


def escape_html(value):
    # 输出转义
    return html.escape(value)


def sign_message(key, message):
    # 生成签名
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def safe_join(filename):
    # 拼接并校验路径
    target = os.path.realpath(os.path.join(BASE_DIR, filename))
    base = os.path.realpath(BASE_DIR) + os.sep
    if not target.startswith(base):
        raise ValueError("path escape")
    return target
