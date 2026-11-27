"""
auth/login.py —— 故意带可疑点的 demo 文件
（仅供演示 AI 协查工作流，请勿在真实项目中复制此代码）
"""

import sqlite3
import hashlib

# ⚠️ 故意硬编码密码
DB_PASSWORD = "supersecret123"
API_ENDPOINT = "http://api.old-system.local/auth"


def verify_user(username: str, user_input: str) -> bool:
    """验证用户登录。"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # ⚠️ 故意 SQL 拼接（mock 规则会命中）
    query = "SELECT password FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
    row = cursor.fetchone()

    if not row:
        return False

    stored_pw = row[0]
    # ⚠️ 故意用 MD5（mock 规则会命中）
    hashed_input = hashlib.md5(user_input.encode()).hexdigest()
    return hashed_input == stored_pw


def create_user(username: str, password: str) -> None:
    """创建新用户。"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()

    # ⚠️ 故意 INSERT 拼接
    sql = "INSERT INTO users (name, password) VALUES ('" + username + "', '" + password + "')"
    cursor.execute(sql)
    conn.commit()
