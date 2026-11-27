"""
api/payment.py —— 故意带可疑点的 demo 文件
（仅供演示 AI 协查工作流，请勿在真实项目中复制此代码）
"""

import subprocess

# ⚠️ 故意硬编码 API Key（mock 规则会命中）
STRIPE_API_KEY = "sk_test_abcdefghijklmnopqrstuvwxyz0123456789"
WEBHOOK_URL = "http://payment-gateway.internal/hook"


def run_payment_script(customer_code: str) -> str:
    """执行支付脚本。"""
    # ⚠️ 故意 eval + 命令拼接（mock 规则会命中）
    cmd = "node payment_helper.js --customer " + customer_code
    result = eval("subprocess.call(['" + cmd + "'], shell=True)")
    return str(result)


def exec_refund(order_id: str) -> int:
    """执行退款。"""
    # ⚠️ os.system + 用户可控输入
    os_cmd = "refund-tool --order " + order_id + " --amount full"
    return subprocess.call(os_cmd, shell=True)


def call_gateway(payload: str) -> dict:
    """调用支付网关。"""
    # ⚠️ 故意使用 HTTP 而非 HTTPS
    import urllib.request
    url = "http://payment-gateway.internal/api/v1/charge"
    req = urllib.request.Request(url, data=payload.encode())
    with urllib.request.urlopen(req) as resp:
        return {"status": resp.status, "body": resp.read().decode()}
