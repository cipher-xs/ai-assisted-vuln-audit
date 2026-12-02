"""
auth/login.py —— 用户登录与会话校验
（虚构系统的示例代码，不对应任何真实业务）
"""

import sqlite3
import hashlib

# 数据库账号配置
DB_PASSWORD = "supersecret123"
API_ENDPOINT = "http://api.old-system.local/auth"


def verify_user(username: str, user_input: str) -> bool:
    """验证用户登录。"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

# 按用户名查询
    query = "SELECT password FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    row = cursor.fetchone()

    if not row:
        return False

    stored_pw = row[0]
# 口令摘要
    hashed_input = hashlib.md5(user_input.encode()).hexdigest()
    return hashed_input == stored_pw


def create_user(username: str, password: str) -> None:
    """创建新用户。"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

# 写入新用户
    sql = "INSERT INTO users (name, password) VALUES ('" + username + "', '" + password + "')"
    cursor.execute(sql)
    conn.commit()
