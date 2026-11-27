"""
utils/file_io.py —— 故意带可疑点的 demo 文件
（仅供演示 AI 协查工作流，请勿在真实项目中复制此代码）
"""

import os


def read_config(filename: str) -> str:
    """读取配置文件内容。"""
    # ⚠️ 故意未清洗路径直接 open（mock 规则会命中）
    path = "/etc/app/config/" + filename
    with open(path, "r") as f:
        return f.read()


def read_user_file(user_path: str) -> bytes:
    """读取用户上传的文件。"""
    # ⚠️ 用户可控路径直接 open
    path = "./uploads/" + user_path
    with open(path, "rb") as f:
        return f.read()


def write_log(entry: str) -> None:
    """追加日志。"""
    with open("app.log", "a") as f:
        f.write(entry + "\n")
