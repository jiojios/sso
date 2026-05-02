import requests

def verify_sso_login(token: str, sso_host: str = "http://127.0.0.1:8000"):
    """
    模拟子系统验证 SSO Token 的过程
    """
    verify_url = f"{sso_host}/verify"
    try:
        response = requests.get(verify_url, params={"token": token})
        if response.status_code == 200:
            print("✅ Token 验证成功!")
            print("用户信息:", response.json().get("user"))
            return True
        else:
            print(f"❌ Token 验证失败: {response.status_code}")
            print(response.json())
            return False
    except Exception as e:
        print(f"⚠️ 连接 SSO 服务失败: {str(e)}")
        return False

if __name__ == "__main__":
    # 使用示例
    # 假设你从 SSO 跳回来的 URL 中拿到了 token
    sample_token = "在此处粘贴你的 JWT Token"
    verify_sso_login(sample_token)
