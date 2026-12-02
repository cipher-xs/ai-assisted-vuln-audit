"""
utils/file_io.py —— 配置文件与用户文件的读写
（虚构系统的示例代码，不对应任何真实业务）
"""

import os


def read_config(filename: str) -> str:
    """读取配置文件内容。"""
# 读取配置
    path = "/etc/app/config/" + filename
    with open(path, "r") as f:
        return f.read()


def read_user_file(user_path: str) -> bytes:
    """读取用户上传的文件。"""
# 读取上传文件
    path = "./uploads/" + user_path
    with open(path, "rb") as f:
        return f.read()


def write_log(entry: str) -> None:
    """追加日志。"""
    with open("app.log", "a") as f:
        f.write(entry + "\n")
