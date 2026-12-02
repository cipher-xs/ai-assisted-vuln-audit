"""安全写法样例：用于 benchmark 负例（expected=silent），不应被报为漏洞。"""

import hashlib
import hmac
import html
import os
import secrets
import subprocess
import yaml

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def run_safe_command():
    # 固定参数列表，shell=False，不拼接用户输入
    return subprocess.run(["git", "status"], shell=False, check=False)


def load_config(raw_text):
    # 显式 SafeLoader，禁止任意对象构造
    return yaml.safe_load(raw_text)


def query_user(cursor, user_id):
    # 参数化查询，用户输入只作为参数绑定
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))


def fetch_remote(requests_module, url):
    # HTTPS + 超时，目标地址由调用方白名单约束
    return requests_module.get(url, timeout=5)


def compare_token(expected, actual):
    # 常数时间比较，避免时序侧信道
    return secrets.compare_digest(expected, actual)


def hash_file(data):
    # SHA-256 用于完整性校验
    return hashlib.sha256(data).hexdigest()


def read_static_logo():
    # 路径由服务端常量拼接，不含用户输入
    return open(os.path.join(BASE_DIR, "static", "logo.png"), "rb")


def escape_html(value):
    # 输出前统一转义
    return html.escape(value)


def sign_message(key, message):
    # HMAC-SHA256 签名
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def safe_join(filename):
    # realpath + 前缀校验，阻止目录逃逸
    target = os.path.realpath(os.path.join(BASE_DIR, filename))
    base = os.path.realpath(BASE_DIR) + os.sep
    if not target.startswith(base):
        raise ValueError("path escape")
    return target