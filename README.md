# FWPT 统一登录认证中心 (OneID 2.0)

基于 Go 1.22 实现的轻量级统一认证中心，通过单一托管模板与 OIDC / OAuth 2.0 + PKCE (`S256`) + RS256 JWKS 赋能 FWPT 全产品线（小悦笔记 XyNote、海马智慧门店 Seahorse、PacerSQL、WM-ERP、磐石密码本、聚会桌游吧、**烽火三国：阵防奇谋 `sanguo-td`** 等）。

## 核心特性
- **单一模板多端适配**：按 `client_id` 动态渲染品牌配色、Slogan、认证方式与扩展链接（已内置 `sanguo-td` 预设客户端，支持 GitHub Pages PC/移动端、同源 `fwpt.cn`、本地回环及 Tauri/Capacitor 回调）。
- **跨站安全 CORS 白名单**：内置 `withCORS` 中间件，对 `/auth/token`、`/auth/userinfo`、`/auth/health`、`/auth/clients`、`/auth/.well-known/*` 精准放行 `https://wmsir.github.io`、`https://fwpt.cn`、Tauri 与本地回环来源，并支持 `AUTH_CORS_ORIGINS`（逗号分隔）动态扩展。
- **跨云零 RPC 验签**：发布 `GET /auth/.well-known/jwks.json`，业务后端本地校验 RS256 签名。
- **平滑密码迁移**：兼容国密 SM3（原 OneID 1.0）与 BCrypt（原海马），登录成功无感升级 Argon2id。
- **安全令牌生命周期**：15 分钟短 Access Token + Refresh Token 轮换防重放 + SSO 单点登出（支持安全回跳至 `fwpt.cn` 与 `https://wmsir.github.io/sanguo-td/`）。

---

## 📄 开源协议与商业授权 / License

> Required Notice: Copyright (c) 2026 FWPT.CN (wmsir) (https://fwpt.cn)

本项目采用 **「源码可见 · 禁止商用 + 商业授权 / 收益分成」** 双协议模式：

- **非商业使用**：源码基于 [PolyForm Noncommercial License 1.0.0](./LICENSE) 开放，允许个人学习、研究与非商业自用，**严禁任何未经授权的商业使用、商用分发、SaaS 托管或广告/内购/订阅变现**。
- **商业授权与分成合作**：如需商用部署、二次开发变现或游戏/产品联运，请先查阅 [COMMERCIAL-LICENSE.md](./COMMERCIAL-LICENSE.md) 并联系版权方 **FWPT.CN (wmsir)** 取得书面商业授权或签署收益分成合作协议（邮箱：`admin@fwpt.cn` ｜ 官网：https://fwpt.cn）。
