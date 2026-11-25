# FWPT 统一登录认证中心 (OneID 2.0)

基于 Go 1.22 实现的轻量级统一认证中心，通过单一托管模板与 OIDC / OAuth 2.0 + PKCE (`S256`) + RS256 JWKS 赋能 FWPT 全产品线（小悦笔记 XyNote、海马智慧门店 Seahorse、PacerSQL、WM-ERP、磐石密码本等）。

## 核心特性
- **单一模板多端适配**：按 `client_id` 动态渲染品牌配色、Slogan、认证方式与扩展链接。
- **跨云零 RPC 验签**：发布 `GET /auth/.well-known/jwks.json`，业务后端本地校验 RS256 签名。
- **平滑密码迁移**：兼容国密 SM3（原 OneID 1.0）与 BCrypt（原海马），登录成功无感升级 Argon2id。
- **安全令牌生命周期**：15 分钟短 Access Token + Refresh Token 轮换防重放 + SSO 单点登出。
