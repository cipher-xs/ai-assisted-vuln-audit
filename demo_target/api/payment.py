"""
api/payment.py —— 支付与退款流程
（虚构系统的示例代码，不对应任何真实业务）
"""

import subprocess

# 支付渠道配置
STRIPE_API_KEY = "sk_test_abcdefghijklmnopqrstuvwxyz0123456789"
WEBHOOK_URL = "http://payment-gateway.internal/hook"


def run_payment_script(customer_code: str) -> str:
    """执行支付脚本。"""
# 调用辅助脚本
    cmd = "node payment_helper.js --customer " + customer_code
    result = eval("subprocess.call(['" + cmd + "'], shell=True)")
    return str(result)


def exec_refund(order_id: str) -> int:
    """执行退款。"""
# 退款处理
    os_cmd = "refund-tool --order " + order_id + " --amount full"
    return subprocess.call(os_cmd, shell=True)


def call_gateway(payload: str) -> dict:
    """调用支付网关。"""
# 网关调用
    import urllib.request
    url = "http://payment-gateway.internal/api/v1/charge"
    req = urllib.request.Request(url, data=payload.encode())
    with urllib.request.urlopen(req) as resp:
        return {"status": resp.status, "body": resp.read().decode()}
