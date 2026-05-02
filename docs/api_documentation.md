# 极光 SSO 接口对接指南

本文档旨在指导外部业务子系统（如 CRM、ERP）如何接入本 SSO 中心实现单点登录。

## 1. 登录流程概览

1.  **用户访问子系统**：未登录用户访问您的子系统受保护页面。
2.  **重定向至 SSO**：子系统发现用户未登录，将其重定向至 SSO 的登录页面，并携带 `redirect_uri`。
3.  **用户认证**：用户在 SSO 页面完成登录，SSO 在其根域名下种下 Cookie，然后携带着 Token（或依赖跨域 Cookie）重定向回子系统的 `redirect_uri`。
4.  **后端验证**：子系统后端拦截到用户请求，提取 Token，向 SSO 发起服务器间的验证请求（`/api/verify`）。
5.  **验证通过**：验证通过后，子系统在自己的会话中标记该用户已登录，允许访问。

---

## 2. 核心对接接口

### 2.1 用户登录重定向 (SSO Login)

当您的系统发现用户未登录时，应重定向至此 URL。

*   **URL**: `http://<sso-domain>/login`
*   **Method**: `GET`
*   **Query 参数**:
    *   `redirect_uri` (必需): 用户在 SSO 登录成功后，SSO 将跳转回的子系统 URL。
    *   `app_key` (可选): 您在 SSO 中注册的子系统标识，用于 SSO 记录来源或执行特殊校验。

**示例**：
```http
GET http://127.0.0.1:8001/login?redirect_uri=http://crm.yourcompany.com/dashboard
```

---

### 2.2 子系统后端实时核验 (Verify Token)

**这是最重要的安全防线**。您的子系统在处理关键业务或初始化 Session 前，**必须**调用此接口核验 Token 的有效性。此接口不仅验证 JWT 签名，还会进行强业务状态校验（黑名单、账号冻结、主账号授权等）。

*   **URL**: `http://<sso-domain>/api/verify`
*   **Method**: `POST`
*   **Content-Type**: `application/json`
*   **Body 参数**:
    *   `token` (必需, string): 从 Cookie 或 Header 中提取的 JWT。
    *   `app_key` (必需, string): SSO 分配给您的子系统标识。
    *   `app_secret` (必需, string): SSO 分配给您的子系统密钥（**切勿在前端泄露**）。

**请求示例**：
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "app_key": "crm_prod",
  "app_secret": "YkPoD9qzpIguD3-5_1aHIGzUpwa3E5kqvu2wSq66N7E"
}
```

**成功响应 (200 OK)**：
```json
{
  "valid": true,
  "user": "tangchen",
  "type": "main" 
}
```
*注：`type` 可能为 `main` (主账号) 或 `sub` (子账号)。*

**失败响应 (401 Unauthorized)**：
出现 401 说明 Token 伪造、已过期、已被强制踢下线（登出/改密）、或账号被冻结。
```json
{
  "detail": "Token has been revoked (cache)"
}
```

---

### 2.3 纯 API 登录模式 (Headless Login)

如果您的子系统希望使用自己的 UI 来绘制登录框，可以直接通过此 API 进行登录获取 Token。

*   **URL**: `http://<sso-domain>/api/login`
*   **Method**: `POST`
*   **Content-Type**: `application/json`
*   **Body 参数**:
    *   `username` (必需, string)
    *   `password` (必需, string)

**成功响应 (200 OK)**：
```json
{
  "access_token": "eyJhbGciOiJI...",
  "token_type": "bearer"
}
```
拿到 Token 后，由子系统前端自行处理存储与鉴权请求。

---

## 3. 安全性建议

1.  **服务端验证**：始终使用您的后端服务器发起 `/api/verify` 请求，绝不要在浏览器端发起。
2.  **密钥保管**：`app_secret` 视同数据库密码，必须妥善保管于后端环境变量中。
3.  **登出处理**：当用户在您的子系统中点击“退出登录”时，请将其重定向至 `http://<sso-domain>/logout` 以确保全局会话被彻底作废。
