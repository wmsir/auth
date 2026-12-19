package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	authcrypto "fwpt-auth/internal/crypto"
	"fwpt-auth/internal/store"
)

const (
	defaultWeChatClientID = "rockvault-app"
	oauthBindTicketTTL    = 5 * time.Minute
	oauthQRSessionTTL     = 120 * time.Second
)

func (s *Server) WeChatEnabled() bool {
	return s != nil && s.WeChat != nil && s.WeChat.Enabled()
}

func (s *Server) AlipayEnabled() bool {
	return s != nil && s.Alipay != nil && s.Alipay.Enabled()
}

func (s *Server) resolveOAuthClient(clientID string) (*store.ClientApp, error) {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		cid = defaultWeChatClientID
	}
	return s.Store.GetClient(cid)
}

func (s *Server) respondWithTokensAndMeta(
	w http.ResponseWriter,
	ctx context.Context,
	client *store.ClientApp,
	user *store.AuthUser,
	sid string,
	scope string,
	issueRT bool,
	extra map[string]any,
) {
	jti, _ := authcrypto.RandomURLSafe(12)
	accessTTL := time.Duration(client.AccessTTLSec) * time.Second
	if accessTTL <= 0 {
		accessTTL = 15 * time.Minute
	}
	var legacyID int64
	if user.LegacyOneID != nil {
		legacyID = *user.LegacyOneID
	}
	accessTok, err := s.Keys.SignAccessToken(user.ID, client.ClientID, sid, jti, user.DisplayName, user.Email, user.Role, accessTTL, legacyID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "签发令牌失败"})
		return
	}
	var idTok string
	if hasScope(scope, "openid") {
		idTok, err = s.Keys.SignIDToken(user.ID, client.ClientID, user.DisplayName, user.Email, legacyID, accessTTL)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "签发身份令牌失败"})
			return
		}
	}
	var rt string
	if issueRT {
		rt, err = s.Store.IssueRefreshToken(ctx, "", user.ID, client.ClientID, sid, time.Duration(client.RefreshTTLSec)*time.Second)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "签发刷新令牌失败"})
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	userPayload := map[string]any{
		"sub":   user.ID,
		"name":  user.DisplayName,
		"email": user.Email,
		"phone": user.Phone,
		"role":  user.Role,
	}
	if legacyID > 0 {
		userPayload["legacy_oneid_id"] = legacyID
	}
	resp := map[string]any{
		"code":         0,
		"token_type":   "Bearer",
		"access_token": accessTok,
		"expires_in":   int(accessTTL.Seconds()),
		"user":         userPayload,
	}
	if idTok != "" {
		resp["id_token"] = idTok
	}
	if rt != "" {
		resp["refresh_token"] = rt
	}
	for k, v := range extra {
		resp[k] = v
	}
	writeJSON(w, http.StatusOK, resp)
}

func maskIPHint(ip string) string {
	ip = strings.TrimSpace(ip)
	if idx := strings.LastIndex(ip, ":"); idx > 0 && !strings.Contains(ip, "]") && strings.Count(ip, ":") == 1 {
		ip = ip[:idx]
	}
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return parts[0] + "." + parts[1] + ".*.*"
	}
	if len(ip) > 12 {
		return ip[:8] + "..."
	}
	if ip == "" {
		return "未知来源"
	}
	return ip
}

// ============================================================================
// 1. WeChat Mini Program Direct Login, 1-to-1 Bind & Quick Register
// ============================================================================

func (s *Server) handleWeChatLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信登录参数"})
		return
	}
	var req struct {
		Code     string `json:"code"`
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	client, err := s.resolveOAuthClient(req.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}
	wxSess, err := s.WeChat.Code2Session(r.Context(), req.Code)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"code": 502, "error": "wechat_exchange_failed", "message": err.Error()})
		return
	}

	binding, user, err := s.Store.GetOAuthBindingByOpenID(r.Context(), store.ProviderWeChatMP, wxSess.OpenID)
	if errors.Is(err, store.ErrAccountDisabled) {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": store.ErrAccountDisabled.Error()})
		return
	}
	if errors.Is(err, store.ErrOAuthNotBound) {
		ticket, tErr := authcrypto.RandomURLSafe(24)
		if tErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建绑定票据失败"})
			return
		}
		if sErr := s.Store.SaveOAuthBindTicket(r.Context(), store.OAuthBindTicket{
			Ticket:    ticket,
			Provider:  store.ProviderWeChatMP,
			OpenID:    wxSess.OpenID,
			UnionID:   wxSess.UnionID,
			ClientID:  client.ClientID,
			ExpiresAt: time.Now().Add(oauthBindTicketTTL),
		}); sErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "保存绑定票据失败"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":           0,
			"bound":          false,
			"provider":       store.ProviderWeChatMP,
			"bind_ticket":    ticket,
			"expires_in":     int(oauthBindTicketTTL.Seconds()),
			"allow_register": client.TemplateConfig.AllowRegister,
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "查询绑定状态失败"})
		return
	}

	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 30*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建登录会话失败"})
		return
	}
	s.Store.RecordAudit(r.Context(), user.ID, client.ClientID, "OAUTH_LOGIN", clientIP(r), "SUCCESS", "provider=wechat_mp")
	s.respondWithTokensAndMeta(w, r.Context(), client, user, sid, "openid profile offline_access", true, map[string]any{
		"bound":    true,
		"provider": store.ProviderWeChatMP,
		"binding": map[string]any{
			"provider":   binding.Provider,
			"nickname":   binding.Nickname,
			"created_at": binding.CreatedAt.Format(time.RFC3339),
		},
	})
}

func (s *Server) handleWeChatBind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信登录参数"})
		return
	}
	var req struct {
		BindTicket  string `json:"bind_ticket"`
		Account     string `json:"account"`
		Password    string `json:"password"`
		Code        string `json:"code"`
		ClientID    string `json:"client_id"`
		Nickname    string `json:"nickname"`
		DisplayName string `json:"display_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}

	// Path A: Logged-in OneID user binding their current WeChat via wx.login code
	if strings.TrimSpace(req.BindTicket) == "" && strings.TrimSpace(req.Code) != "" {
		user, ok := s.requireBearerUser(w, r)
		if !ok {
			return
		}
		wxSess, err := s.WeChat.Code2Session(r.Context(), req.Code)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"code": 502, "error": "wechat_exchange_failed", "message": err.Error()})
			return
		}
		binding, err := s.Store.BindOAuthStrict(r.Context(), user.ID, store.ProviderWeChatMP, wxSess.OpenID, wxSess.UnionID, nonEmpty(req.Nickname, user.DisplayName), "", clientIP(r))
		if err != nil {
			writeOAuthBindError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":    0,
			"bound":   true,
			"message": "已成功一对一绑定当前微信",
			"binding": map[string]any{
				"provider":   binding.Provider,
				"nickname":   binding.Nickname,
				"created_at": binding.CreatedAt.Format(time.RFC3339),
			},
		})
		return
	}

	// Path B: Unbound WeChat bind_ticket + existing OneID account/password
	ticket, err := s.Store.PeekOAuthBindTicket(r.Context(), req.BindTicket)
	if err != nil || ticket.Provider != store.ProviderWeChatMP {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": store.ErrTicketInvalid.Error()})
		return
	}
	client, err := s.resolveOAuthClient(nonEmpty(req.ClientID, ticket.ClientID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}
	user, err := s.Store.AuthenticatePassword(r.Context(), req.Account, req.Password, clientIP(r))
	if err != nil {
		status := http.StatusUnauthorized
		errCode := "invalid_credentials"
		if errors.Is(err, store.ErrRateLimited) {
			status = http.StatusTooManyRequests
			errCode = "rate_limited"
		} else if errors.Is(err, store.ErrAccountDisabled) {
			status = http.StatusForbidden
			errCode = "account_disabled"
		}
		writeJSON(w, status, map[string]any{"code": status, "error": errCode, "message": err.Error()})
		return
	}
	binding, err := s.Store.BindOAuthStrict(r.Context(), user.ID, store.ProviderWeChatMP, ticket.OpenID, ticket.UnionID, nonEmpty(req.Nickname, user.DisplayName), ticket.AvatarURL, clientIP(r))
	if err != nil {
		writeOAuthBindError(w, err)
		return
	}
	_, _ = s.Store.ConsumeOAuthBindTicket(r.Context(), req.BindTicket)

	qrConfirmed := false
	if ticket.QRTicket != "" {
		if _, qErr := s.confirmQRSessionForUser(r.Context(), ticket.QRTicket, store.ProviderWeChatMP, user.ID); qErr == nil {
			qrConfirmed = true
		}
	}

	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 30*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建登录会话失败"})
		return
	}
	s.respondWithTokensAndMeta(w, r.Context(), client, user, sid, "openid profile offline_access", true, map[string]any{
		"bound":        true,
		"provider":     store.ProviderWeChatMP,
		"qr_confirmed": qrConfirmed,
		"binding": map[string]any{
			"provider":   binding.Provider,
			"nickname":   binding.Nickname,
			"created_at": binding.CreatedAt.Format(time.RFC3339),
		},
	})
}

func (s *Server) handleWeChatRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信登录参数"})
		return
	}
	var req struct {
		BindTicket  string `json:"bind_ticket"`
		DisplayName string `json:"display_name"`
		ClientID    string `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	ticket, err := s.Store.PeekOAuthBindTicket(r.Context(), req.BindTicket)
	if err != nil || ticket.Provider != store.ProviderWeChatMP {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": store.ErrTicketInvalid.Error()})
		return
	}
	client, err := s.resolveOAuthClient(nonEmpty(req.ClientID, ticket.ClientID))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}
	if !client.TemplateConfig.AllowRegister {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "register_disabled", "message": "当前应用未开放自主注册"})
		return
	}
	user, binding, err := s.Store.RegisterUserWithOAuth(r.Context(), store.ProviderWeChatMP, ticket.OpenID, ticket.UnionID, nonEmpty(req.DisplayName, ticket.Nickname), ticket.AvatarURL, clientIP(r))
	if err != nil {
		writeOAuthBindError(w, err)
		return
	}
	_, _ = s.Store.ConsumeOAuthBindTicket(r.Context(), req.BindTicket)

	qrConfirmed := false
	if ticket.QRTicket != "" {
		if _, qErr := s.confirmQRSessionForUser(r.Context(), ticket.QRTicket, store.ProviderWeChatMP, user.ID); qErr == nil {
			qrConfirmed = true
		}
	}

	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 30*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建登录会话失败"})
		return
	}
	bindingPayload := map[string]any{"provider": store.ProviderWeChatMP, "nickname": user.DisplayName}
	if binding != nil {
		bindingPayload["created_at"] = binding.CreatedAt.Format(time.RFC3339)
	}
	s.respondWithTokensAndMeta(w, r.Context(), client, user, sid, "openid profile offline_access", true, map[string]any{
		"bound":        true,
		"provider":     store.ProviderWeChatMP,
		"qr_confirmed": qrConfirmed,
		"binding":      bindingPayload,
	})
}

func writeOAuthBindError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrOAuthAlreadyBound):
		writeJSON(w, http.StatusConflict, map[string]any{"code": 409, "error": "oauth_already_bound", "message": err.Error()})
	case errors.Is(err, store.ErrUserAlreadyBoundProvider):
		writeJSON(w, http.StatusConflict, map[string]any{"code": 409, "error": "user_already_bound", "message": err.Error()})
	case errors.Is(err, store.ErrCannotUnbindLastLogin):
		writeJSON(w, http.StatusConflict, map[string]any{"code": 409, "error": "cannot_unbind_last_login", "message": err.Error()})
	case errors.Is(err, store.ErrOAuthNotBound):
		writeJSON(w, http.StatusNotFound, map[string]any{"code": 404, "error": "oauth_not_bound", "message": err.Error()})
	case errors.Is(err, store.ErrRateLimited):
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"code": 429, "error": "rate_limited", "message": err.Error()})
	case errors.Is(err, store.ErrAccountDisabled):
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": err.Error()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "bind_failed", "message": err.Error()})
	}
}

// ============================================================================
// 2. Unified OAuth Binding Inspection & Safe Unbind (WeChat + Alipay)
// ============================================================================

func (s *Server) handleProviderBinding(w http.ResponseWriter, r *http.Request, provider string) {
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		b, err := s.Store.GetOAuthBindingByUser(r.Context(), user.ID, provider)
		if errors.Is(err, store.ErrOAuthNotBound) {
			writeJSON(w, http.StatusOK, map[string]any{
				"code":     0,
				"provider": provider,
				"bound":    false,
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "查询绑定状态失败"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":     0,
			"provider": provider,
			"bound":    true,
			"binding": map[string]any{
				"provider":   b.Provider,
				"nickname":   b.Nickname,
				"avatar_url": b.AvatarURL,
				"created_at": b.CreatedAt.Format(time.RFC3339),
			},
		})

	case http.MethodDelete:
		if err := s.Store.UnbindOAuthStrict(r.Context(), user.ID, provider, clientIP(r)); err != nil {
			writeOAuthBindError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":     0,
			"provider": provider,
			"bound":    false,
			"message":  "已安全解除绑定",
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
	}
}

func (s *Server) handleWeChatBinding(w http.ResponseWriter, r *http.Request) {
	s.handleProviderBinding(w, r, store.ProviderWeChatMP)
}

func (s *Server) handleAlipayBinding(w http.ResponseWriter, r *http.Request) {
	s.handleProviderBinding(w, r, store.ProviderAlipay)
}

func (s *Server) handleOAuthBindings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	list, err := s.Store.ListOAuthBindingsByUser(r.Context(), user.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "查询第三方绑定失败"})
		return
	}
	bindings := map[string]any{
		store.ProviderWeChatMP: map[string]any{"bound": false},
		store.ProviderAlipay:   map[string]any{"bound": false},
	}
	for _, b := range list {
		bindings[b.Provider] = map[string]any{
			"bound":      true,
			"provider":   b.Provider,
			"nickname":   b.Nickname,
			"avatar_url": b.AvatarURL,
			"created_at": b.CreatedAt.Format(time.RFC3339),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":     0,
		"bindings": bindings,
		"providers": map[string]bool{
			"wechat_mp_enabled": s.WeChatEnabled(),
			"alipay_enabled":    s.AlipayEnabled(),
		},
	})
}

func (s *Server) handleOAuthUnbind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	provider := strings.TrimSpace(r.URL.Query().Get("provider"))
	if provider == "" && r.Body != nil {
		var body struct {
			Provider string `json:"provider"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&body)
		provider = strings.TrimSpace(body.Provider)
	}
	if !store.IsValidOAuthProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_provider", "message": "不支持的第三方平台类型"})
		return
	}
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	if err := s.Store.UnbindOAuthStrict(r.Context(), user.ID, provider, clientIP(r)); err != nil {
		writeOAuthBindError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":     0,
		"provider": provider,
		"bound":    false,
		"message":  "已安全解除绑定",
	})
}

// ============================================================================
// 3. Website QR Login — Shared Helpers & WeChat Mini Program QR Endpoints
// ============================================================================

func (s *Server) confirmQRSessionForUser(ctx context.Context, ticket, provider, userID string) (*store.OAuthQRSession, error) {
	return s.Store.UpdateOAuthQRSession(ctx, ticket, func(sess *store.OAuthQRSession) error {
		if sess.Provider != provider || sess.DirectWebOnly {
			return store.ErrTicketInvalid
		}
		if sess.Status == store.QRStatusCanceled || sess.Status == store.QRStatusConfirmed {
			return errors.New("二维码状态已结束，请在电脑端刷新二维码")
		}
		sess.Status = store.QRStatusConfirmed
		sess.UserID = userID
		return nil
	})
}

func (s *Server) handleWeChatQRCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信扫码登录"})
		return
	}
	var req authSubmitReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	client, status, errCode, errMsg := s.validateSubmitPreconditions(r, &req)
	if status != 0 {
		writeJSON(w, status, map[string]any{"code": status, "error": errCode, "message": errMsg})
		return
	}
	// 18 random bytes -> 24 URL-safe chars; "t=" + 24 = 26 chars <= 32-char WeChat scene limit.
	ticket, err := authcrypto.RandomURLSafe(18)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "生成二维码票据失败"})
		return
	}
	now := time.Now()
	sess := store.OAuthQRSession{
		Ticket:        ticket,
		Provider:      store.ProviderWeChatMP,
		ClientID:      client.ClientID,
		RedirectURI:   req.RedirectURI,
		State:         req.State,
		CodeChallenge: req.CodeChallenge,
		Scope:         req.Scope,
		AppName:       nonEmpty(client.TemplateConfig.AppName, client.AppName),
		ClientIP:      clientIP(r),
		Status:        store.QRStatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(oauthQRSessionTTL),
	}
	if err := s.Store.CreateOAuthQRSession(r.Context(), sess); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "保存扫码会话失败"})
		return
	}

	resp := map[string]any{
		"code":       0,
		"provider":   store.ProviderWeChatMP,
		"ticket":     ticket,
		"expires_in": int(oauthQRSessionTTL.Seconds()),
		"qr_content": "rockvault://qr-login?t=" + ticket,
	}
	if imgBytes, imgErr := s.WeChat.GetWxaCodeUnlimit(r.Context(), "t="+ticket, ""); imgErr == nil && len(imgBytes) > 0 {
		resp["qr_image_data_url"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(imgBytes)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOAuthQRStatus(w http.ResponseWriter, r *http.Request, provider string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "缺少 ticket"})
		return
	}
	sess, err := s.Store.GetOAuthQRSession(r.Context(), ticket)
	if err != nil || sess.Provider != provider || sess.DirectWebOnly {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": "expired"})
		return
	}
	if sess.Status != store.QRStatusConfirmed {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": sess.Status})
		return
	}

	consumed, err := s.Store.ConsumeConfirmedOAuthQRSession(r.Context(), ticket)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": "expired"})
		return
	}
	user, err := s.Store.GetUserByID(r.Context(), consumed.UserID)
	if err != nil || user.Status != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": "账号不存在或已停用"})
		return
	}
	client, err := s.Store.GetClient(consumed.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}
	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 7*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建会话失败"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    sid,
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 86400,
	})
	scope := nonEmpty(consumed.Scope, "openid profile")
	redir, err := s.issueRedirectWithCode(r.Context(), user.ID, client.ClientID, consumed.RedirectURI, consumed.CodeChallenge, scope, consumed.State, sid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "签发授权码失败"})
		return
	}
	s.Store.RecordAudit(r.Context(), user.ID, client.ClientID, "OAUTH_QR_LOGIN", clientIP(r), "SUCCESS", "provider="+provider)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":        0,
		"status":      store.QRStatusConfirmed,
		"redirect_to": redir,
	})
}

func (s *Server) handleWeChatQRStatus(w http.ResponseWriter, r *http.Request) {
	s.handleOAuthQRStatus(w, r, store.ProviderWeChatMP)
}

func (s *Server) handleAlipayQRStatus(w http.ResponseWriter, r *http.Request) {
	s.handleOAuthQRStatus(w, r, store.ProviderAlipay)
}

func (s *Server) tryOptionalBearerUser(r *http.Request) *store.AuthUser {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") || s.Keys == nil || s.Store == nil {
		return nil
	}
	claims, err := s.Keys.VerifyAccessToken(strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer ")))
	if err != nil {
		return nil
	}
	if sid := strings.TrimSpace(claims.SID); sid != "" {
		uid, active := s.Store.ValidateSSOSession(r.Context(), sid)
		if !active || uid != claims.Subject {
			return nil
		}
	}
	user, err := s.Store.GetUserByID(r.Context(), claims.Subject)
	if err != nil || user.Status != 1 {
		return nil
	}
	return user
}

func (s *Server) handleWeChatQRScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信扫码登录"})
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	sess, err := s.Store.UpdateOAuthQRSession(r.Context(), req.Ticket, func(st *store.OAuthQRSession) error {
		if st.Provider != store.ProviderWeChatMP || st.DirectWebOnly {
			return store.ErrTicketInvalid
		}
		if st.Status == store.QRStatusConfirmed || st.Status == store.QRStatusCanceled {
			return errors.New("该二维码已使用或已取消，请在电脑端刷新")
		}
		st.Status = store.QRStatusScanned
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": err.Error()})
		return
	}

	allowRegister := true
	if client, cErr := s.Store.GetClient(sess.ClientID); cErr == nil {
		allowRegister = client.TemplateConfig.AllowRegister
	}
	loginCtx := map[string]any{
		"app_name":   sess.AppName,
		"client_id":  sess.ClientID,
		"ip_hint":    maskIPHint(sess.ClientIP),
		"created_at": sess.CreatedAt.Format(time.RFC3339),
	}

	// If Mini Program already carries a valid OneID Bearer token, user is already authenticated.
	if bearerUser := s.tryOptionalBearerUser(r); bearerUser != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"code":           0,
			"status":         store.QRStatusScanned,
			"bound":          true,
			"allow_register": allowRegister,
			"login_context":  loginCtx,
			"user": map[string]any{
				"sub":   bearerUser.ID,
				"name":  bearerUser.DisplayName,
				"email": bearerUser.Email,
			},
		})
		return
	}

	// Otherwise inspect WeChat code to see whether this WeChat is already bound 1-to-1 to OneID.
	if strings.TrimSpace(req.Code) != "" {
		wxSess, wxErr := s.WeChat.Code2Session(r.Context(), req.Code)
		if wxErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"code": 502, "error": "wechat_exchange_failed", "message": wxErr.Error()})
			return
		}
		_, user, bErr := s.Store.GetOAuthBindingByOpenID(r.Context(), store.ProviderWeChatMP, wxSess.OpenID)
		if errors.Is(bErr, store.ErrAccountDisabled) {
			writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": store.ErrAccountDisabled.Error()})
			return
		}
		if bErr == nil && user != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"code":           0,
				"status":         store.QRStatusScanned,
				"bound":          true,
				"allow_register": allowRegister,
				"login_context":  loginCtx,
				"user": map[string]any{
					"sub":   user.ID,
					"name":  user.DisplayName,
					"email": user.Email,
				},
			})
			return
		}
		if errors.Is(bErr, store.ErrOAuthNotBound) {
			bindTicket, tErr := authcrypto.RandomURLSafe(24)
			if tErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建绑定票据失败"})
				return
			}
			_ = s.Store.SaveOAuthBindTicket(r.Context(), store.OAuthBindTicket{
				Ticket:    bindTicket,
				Provider:  store.ProviderWeChatMP,
				OpenID:    wxSess.OpenID,
				UnionID:   wxSess.UnionID,
				QRTicket:  sess.Ticket,
				ClientID:  sess.ClientID,
				ExpiresAt: time.Now().Add(oauthBindTicketTTL),
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"code":           0,
				"status":         store.QRStatusScanned,
				"bound":          false,
				"bind_ticket":    bindTicket,
				"allow_register": allowRegister,
				"login_context":  loginCtx,
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":           0,
		"status":         store.QRStatusScanned,
		"bound":          false,
		"allow_register": allowRegister,
		"login_context":  loginCtx,
	})
}

func (s *Server) handleWeChatQRConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "当前服务端尚未配置微信扫码登录"})
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
		Action string `json:"action"` // "confirm" or "cancel"
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "confirm"
	}
	if action == "cancel" {
		if _, err := s.Store.UpdateOAuthQRSession(r.Context(), req.Ticket, func(st *store.OAuthQRSession) error {
			if st.Provider != store.ProviderWeChatMP || st.DirectWebOnly {
				return store.ErrTicketInvalid
			}
			if st.Status == store.QRStatusConfirmed {
				return errors.New("本次登录已确认完成")
			}
			st.Status = store.QRStatusCanceled
			return nil
		}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": store.QRStatusCanceled, "message": "已取消本次扫码登录"})
		return
	}

	var user *store.AuthUser
	if bearerUser := s.tryOptionalBearerUser(r); bearerUser != nil {
		user = bearerUser
	} else if strings.TrimSpace(req.Code) != "" {
		wxSess, err := s.WeChat.Code2Session(r.Context(), req.Code)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"code": 502, "error": "wechat_exchange_failed", "message": err.Error()})
			return
		}
		_, boundUser, bErr := s.Store.GetOAuthBindingByOpenID(r.Context(), store.ProviderWeChatMP, wxSess.OpenID)
		if errors.Is(bErr, store.ErrAccountDisabled) {
			writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": store.ErrAccountDisabled.Error()})
			return
		}
		if bErr != nil || boundUser == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "oauth_not_bound", "message": "当前微信尚未绑定 OneID 通行证，请先完成绑定"})
			return
		}
		user = boundUser
	}
	if user == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "unauthorized", "message": "请先登录或授权微信身份后再确认"})
		return
	}

	if _, err := s.confirmQRSessionForUser(r.Context(), req.Ticket, store.ProviderWeChatMP, user.ID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"status":  store.QRStatusConfirmed,
		"message": "已确认登录，电脑端即将自动进入",
	})
}

// ============================================================================
// 4. Website Alipay QR Login + Direct Alipay OAuth2 Login + 1-to-1 Binding Page
// ============================================================================

type oauthResultPageData struct {
	Title       string
	Subtitle    string
	Detail      string
	IsError     bool
	ProviderCSS template.CSS
}

type oauthBindPageData struct {
	ProviderName  string
	ProviderBadge string
	AppName       string
	Nickname      string
	AllowRegister bool
	IsQRMode      bool
	BrandColor    template.CSS
	BrandGrad     template.CSS
	BindTicketJS  template.JS
	CSRFTokenJS   template.JS
	NicknameJS    template.JS
}

func (s *Server) renderOAuthResult(w http.ResponseWriter, status int, data oauthResultPageData) {
	if data.ProviderCSS == "" {
		data.ProviderCSS = safeCSSColor("#1677FF", "#1677FF")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if s.OAuthResultTpl != nil {
		_ = s.OAuthResultTpl.Execute(w, data)
		return
	}
	_, _ = w.Write([]byte(data.Title))
}

func (s *Server) handleAlipayQRCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	if !s.AlipayEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "alipay_not_configured", "message": "当前服务端尚未配置支付宝扫码登录"})
		return
	}
	var req authSubmitReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	client, status, errCode, errMsg := s.validateSubmitPreconditions(r, &req)
	if status != 0 {
		writeJSON(w, status, map[string]any{"code": status, "error": errCode, "message": errMsg})
		return
	}
	qrTicket, err := authcrypto.RandomURLSafe(18)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "生成支付宝扫码票据失败"})
		return
	}
	webTicket, err := authcrypto.RandomURLSafe(18)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "生成支付宝登录票据失败"})
		return
	}
	now := time.Now()
	appName := nonEmpty(client.TemplateConfig.AppName, client.AppName)
	ip := clientIP(r)
	if err := s.Store.CreateOAuthQRSession(r.Context(), store.OAuthQRSession{
		Ticket:        qrTicket,
		Provider:      store.ProviderAlipay,
		ClientID:      client.ClientID,
		RedirectURI:   req.RedirectURI,
		State:         req.State,
		CodeChallenge: req.CodeChallenge,
		Scope:         req.Scope,
		AppName:       appName,
		ClientIP:      ip,
		Status:        store.QRStatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(oauthQRSessionTTL),
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "保存扫码会话失败"})
		return
	}
	_ = s.Store.CreateOAuthQRSession(r.Context(), store.OAuthQRSession{
		Ticket:        webTicket,
		Provider:      store.ProviderAlipay,
		ClientID:      client.ClientID,
		RedirectURI:   req.RedirectURI,
		State:         req.State,
		CodeChallenge: req.CodeChallenge,
		Scope:         req.Scope,
		AppName:       appName,
		ClientIP:      ip,
		Status:        store.QRStatusPending,
		DirectWebOnly: true,
		CreatedAt:     now,
		ExpiresAt:     now.Add(5 * time.Minute),
	})

	qrGoURL := s.Issuer + "/alipay/qr/go?t=" + url.QueryEscape(qrTicket)
	directURL := s.Alipay.AuthorizeURL(s.Alipay.CallbackURI(), "web_"+webTicket)

	writeJSON(w, http.StatusOK, map[string]any{
		"code":       0,
		"provider":   store.ProviderAlipay,
		"ticket":     qrTicket,
		"expires_in": int(oauthQRSessionTTL.Seconds()),
		"qr_content": qrGoURL,
		"direct_url": directURL,
	})
}

func (s *Server) handleAlipayQRGo(w http.ResponseWriter, r *http.Request) {
	if !s.AlipayEnabled() {
		s.renderOAuthResult(w, http.StatusNotImplemented, oauthResultPageData{
			Title:    "支付宝登录暂未开启",
			Subtitle: "当前认证中心尚未配置支付宝开放平台参数",
			IsError:  true,
		})
		return
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("t"))
	if ticket == "" {
		s.renderOAuthResult(w, http.StatusBadRequest, oauthResultPageData{
			Title:    "二维码参数无效",
			Subtitle: "请返回电脑端刷新二维码后重新使用支付宝扫一扫",
			IsError:  true,
		})
		return
	}
	if _, err := s.Store.UpdateOAuthQRSession(r.Context(), ticket, func(st *store.OAuthQRSession) error {
		if st.Provider != store.ProviderAlipay || st.DirectWebOnly {
			return store.ErrTicketInvalid
		}
		if st.Status == store.QRStatusConfirmed || st.Status == store.QRStatusCanceled {
			return errors.New("二维码已失效")
		}
		st.Status = store.QRStatusScanned
		return nil
	}); err != nil {
		s.renderOAuthResult(w, http.StatusGone, oauthResultPageData{
			Title:    "二维码已过期",
			Subtitle: "请返回电脑端点击刷新二维码，再使用支付宝重新扫码",
			IsError:  true,
		})
		return
	}
	authURL := s.Alipay.AuthorizeURL(s.Alipay.CallbackURI(), "qr_"+ticket)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleAlipayCallback(w http.ResponseWriter, r *http.Request) {
	if !s.AlipayEnabled() {
		s.renderOAuthResult(w, http.StatusNotImplemented, oauthResultPageData{
			Title:    "支付宝登录暂未开启",
			Subtitle: "当前认证中心尚未配置支付宝开放平台参数",
			IsError:  true,
		})
		return
	}
	authCode := strings.TrimSpace(r.URL.Query().Get("auth_code"))
	rawState := strings.TrimSpace(r.URL.Query().Get("state"))
	if authCode == "" || rawState == "" {
		s.renderOAuthResult(w, http.StatusBadRequest, oauthResultPageData{
			Title:    "支付宝授权已取消或参数缺失",
			Subtitle: "如仍需登录，请返回重新扫码或发起授权",
			IsError:  true,
		})
		return
	}

	isQR := strings.HasPrefix(rawState, "qr_")
	isWeb := strings.HasPrefix(rawState, "web_")
	if !isQR && !isWeb {
		s.renderOAuthResult(w, http.StatusBadRequest, oauthResultPageData{
			Title:    "登录状态校验失败",
			Subtitle: "请返回重新发起支付宝登录",
			IsError:  true,
		})
		return
	}
	ticket := strings.TrimPrefix(strings.TrimPrefix(rawState, "qr_"), "web_")

	var sess *store.OAuthQRSession
	var sErr error
	if isQR {
		sess, sErr = s.Store.GetOAuthQRSession(r.Context(), ticket)
		if sErr == nil && (sess.Provider != store.ProviderAlipay || sess.DirectWebOnly || sess.Status == store.QRStatusConfirmed || sess.Status == store.QRStatusCanceled) {
			sErr = store.ErrTicketInvalid
		}
	} else {
		sess, sErr = s.Store.ConsumeDirectWebOAuthSession(r.Context(), ticket)
		if sErr == nil && (sess.Provider != store.ProviderAlipay || !sess.DirectWebOnly) {
			sErr = store.ErrTicketInvalid
		}
	}
	if sErr != nil || sess == nil {
		s.renderOAuthResult(w, http.StatusGone, oauthResultPageData{
			Title:    "登录二维码或会话已过期",
			Subtitle: "请返回登录页刷新后重试",
			IsError:  true,
		})
		return
	}

	ident, err := s.Alipay.ExchangeAuthCode(r.Context(), authCode)
	if err != nil {
		s.renderOAuthResult(w, http.StatusBadGateway, oauthResultPageData{
			Title:    "支付宝身份核验失败",
			Subtitle: err.Error(),
			IsError:  true,
		})
		return
	}

	_, user, bErr := s.Store.GetOAuthBindingByOpenID(r.Context(), store.ProviderAlipay, ident.OpenID)
	if errors.Is(bErr, store.ErrAccountDisabled) {
		s.renderOAuthResult(w, http.StatusForbidden, oauthResultPageData{
			Title:    "账号已被停用",
			Subtitle: store.ErrAccountDisabled.Error(),
			IsError:  true,
		})
		return
	}
	if bErr != nil && !errors.Is(bErr, store.ErrOAuthNotBound) {
		s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{
			Title:    "认证服务暂不可用",
			Subtitle: "请稍后重试",
			IsError:  true,
		})
		return
	}

	// Already bound 1-to-1 -> finish immediately!
	if user != nil {
		if isQR {
			if _, cErr := s.confirmQRSessionForUser(r.Context(), ticket, store.ProviderAlipay, user.ID); cErr != nil {
				s.renderOAuthResult(w, http.StatusGone, oauthResultPageData{
					Title:    "二维码已过期",
					Subtitle: "请返回电脑端刷新二维码后重新扫码",
					IsError:  true,
				})
				return
			}
			s.renderOAuthResult(w, http.StatusOK, oauthResultPageData{
				Title:    "支付宝扫码登录成功",
				Subtitle: "已确认授权登录「" + sess.AppName + "」",
				Detail:   "您现在可以返回电脑端继续使用，当前页面可直接关闭。",
				IsError:  false,
			})
			return
		}

		// Direct web browser redirect flow
		sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 7*24*time.Hour)
		if err != nil {
			s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "创建登录会话失败", Subtitle: "请返回重试", IsError: true})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     ssoCookieName,
			Value:    sid,
			Path:     "/auth",
			HttpOnly: true,
			Secure:   isHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   7 * 86400,
		})
		if sess.DirectPortalToken {
			jti, _ := authcrypto.RandomURLSafe(12)
			var legacyID int64
			if user.LegacyOneID != nil {
				legacyID = *user.LegacyOneID
			}
			accessTok, tErr := s.Keys.SignAccessToken(user.ID, sess.ClientID, sid, jti, user.DisplayName, user.Email, user.Role, 7*24*time.Hour, legacyID)
			if tErr != nil {
				s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "签发通行证失败", Subtitle: "请返回重试", IsError: true})
				return
			}
			s.Store.RecordAudit(r.Context(), user.ID, sess.ClientID, "OAUTH_PORTAL_LOGIN", clientIP(r), "SUCCESS", "provider=alipay_web")
			dest := nonEmpty(sess.RedirectURI, "/")
			sep := "?"
			if strings.Contains(dest, "?") {
				sep = "&"
			}
			http.Redirect(w, r, dest+sep+"sso_token="+url.QueryEscape(accessTok), http.StatusFound)
			return
		}
		scope := nonEmpty(sess.Scope, "openid profile")
		redir, err := s.issueRedirectWithCode(r.Context(), user.ID, sess.ClientID, sess.RedirectURI, sess.CodeChallenge, scope, sess.State, sid)
		if err != nil {
			s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "签发登录授权失败", Subtitle: "请返回重试", IsError: true})
			return
		}
		s.Store.RecordAudit(r.Context(), user.ID, sess.ClientID, "OAUTH_LOGIN", clientIP(r), "SUCCESS", "provider=alipay_web")
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}

	// Unbound Alipay identity -> mint 5-min one-time bind_ticket and render 1-to-1 bind/register page!
	bindTicket, err := authcrypto.RandomURLSafe(24)
	if err != nil {
		s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "系统繁忙", Subtitle: "请稍后重试", IsError: true})
		return
	}
	bt := store.OAuthBindTicket{
		Ticket:        bindTicket,
		Provider:      store.ProviderAlipay,
		OpenID:        ident.OpenID,
		Nickname:      ident.Nickname,
		AvatarURL:     ident.AvatarURL,
		ClientID:      sess.ClientID,
		RedirectURI:   sess.RedirectURI,
		State:         sess.State,
		CodeChallenge: sess.CodeChallenge,
		Scope:         sess.Scope,
		ExpiresAt:     time.Now().Add(oauthBindTicketTTL),
	}
	if isQR {
		bt.QRTicket = ticket
	}
	if err := s.Store.SaveOAuthBindTicket(r.Context(), bt); err != nil {
		s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "保存绑定会话失败", Subtitle: "请返回重试", IsError: true})
		return
	}

	csrfToken, err := authcrypto.RandomURLSafe(24)
	if err != nil {
		s.renderOAuthResult(w, http.StatusInternalServerError, oauthResultPageData{Title: "系统繁忙", Subtitle: "请返回重试", IsError: true})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfToken,
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	allowRegister := true
	if client, cErr := s.Store.GetClient(sess.ClientID); cErr == nil {
		allowRegister = client.TemplateConfig.AllowRegister
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = s.OAuthBindTpl.Execute(w, oauthBindPageData{
		ProviderName:  "支付宝",
		ProviderBadge: "支付宝 × FWPT OneID 一对一关联",
		AppName:       sess.AppName,
		Nickname:      nonEmpty(ident.Nickname, "支付宝用户"),
		AllowRegister: allowRegister,
		IsQRMode:      isQR,
		BrandColor:    safeCSSColor("#1677FF", "#1677FF"),
		BrandGrad:     safeCSSGradient("linear-gradient(135deg,#0958D9 0%,#1677FF 55%,#4096FF 100%)", "linear-gradient(135deg,#0958D9 0%,#1677FF 100%)"),
		BindTicketJS:  mustJS(bindTicket),
		CSRFTokenJS:   mustJS(csrfToken),
		NicknameJS:    mustJS(ident.Nickname),
	})
}

func (s *Server) handleOAuthCompleteBind(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	var req struct {
		BindTicket  string `json:"bind_ticket"`
		Mode        string `json:"mode"` // "bind" or "register"
		Account     string `json:"account"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		CSRFToken   string `json:"csrf_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	ck, err := r.Cookie(csrfCookieName)
	if err != nil || req.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(req.CSRFToken)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "csrf_expired", "message": "页面会话已过期，请重新扫码"})
		return
	}
	ticket, err := s.Store.PeekOAuthBindTicket(r.Context(), req.BindTicket)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "ticket_invalid", "message": store.ErrTicketInvalid.Error()})
		return
	}
	client, err := s.resolveOAuthClient(ticket.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}

	var user *store.AuthUser
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "register":
		if !client.TemplateConfig.AllowRegister {
			writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "register_disabled", "message": "当前应用未开放自主注册"})
			return
		}
		u, _, rErr := s.Store.RegisterUserWithOAuth(r.Context(), ticket.Provider, ticket.OpenID, ticket.UnionID, nonEmpty(req.DisplayName, ticket.Nickname), ticket.AvatarURL, clientIP(r))
		if rErr != nil {
			writeOAuthBindError(w, rErr)
			return
		}
		user = u

	case "bind", "":
		u, aErr := s.Store.AuthenticatePassword(r.Context(), req.Account, req.Password, clientIP(r))
		if aErr != nil {
			code := http.StatusUnauthorized
			errType := "invalid_credentials"
			if errors.Is(aErr, store.ErrRateLimited) {
				code = http.StatusTooManyRequests
				errType = "rate_limited"
			} else if errors.Is(aErr, store.ErrAccountDisabled) {
				code = http.StatusForbidden
				errType = "account_disabled"
			}
			writeJSON(w, code, map[string]any{"code": code, "error": errType, "message": aErr.Error()})
			return
		}
		if _, bErr := s.Store.BindOAuthStrict(r.Context(), u.ID, ticket.Provider, ticket.OpenID, ticket.UnionID, nonEmpty(ticket.Nickname, u.DisplayName), ticket.AvatarURL, clientIP(r)); bErr != nil {
			writeOAuthBindError(w, bErr)
			return
		}
		user = u

	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_mode", "message": "不支持的操作模式"})
		return
	}

	_, _ = s.Store.ConsumeOAuthBindTicket(r.Context(), req.BindTicket)

	if ticket.QRTicket != "" {
		if _, cErr := s.confirmQRSessionForUser(r.Context(), ticket.QRTicket, ticket.Provider, user.ID); cErr != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"code":         0,
				"qr_confirmed": false,
				"message":      "账号已成功一对一绑定，原二维码已超时，请返回电脑端重新扫码即可秒登",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"code":         0,
			"qr_confirmed": true,
			"message":      "绑定成功并已确认登录，请返回电脑端继续使用",
		})
		return
	}

	// Direct web browser flow: finish OAuth2 PKCE redirect directly
	s.finishInteractiveAuth(w, r, user, client, &authSubmitReq{
		ClientID:      ticket.ClientID,
		RedirectURI:   ticket.RedirectURI,
		State:         ticket.State,
		CodeChallenge: ticket.CodeChallenge,
		Scope:         ticket.Scope,
	})
}

// ============================================================================
// 5. Direct Portal QR Login (fwpt.cn Homepage & Product Download Modals)
// ============================================================================

func (s *Server) handleOAuthProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"code":              0,
		"wechat_mp_enabled": s.WeChatEnabled(),
		"alipay_enabled":    s.AlipayEnabled(),
		"alipay_callback":   s.Issuer + "/alipay/callback",
	})
}

func (s *Server) handlePortalQRCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	var req struct {
		Provider    string `json:"provider"`
		ClientID    string `json:"client_id"`
		RedirectURI string `json:"redirect_uri"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "wechat" {
		provider = store.ProviderWeChatMP
	}
	if !store.IsValidOAuthProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_provider", "message": "仅支持 wechat_mp 或 alipay 扫码登录"})
		return
	}
	if provider == store.ProviderWeChatMP && !s.WeChatEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "wechat_not_configured", "message": "微信小程序扫码登录尚未配置，请在后台完成微信小程序参数绑定"})
		return
	}
	if provider == store.ProviderAlipay && !s.AlipayEnabled() {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"code": 501, "error": "alipay_not_configured", "message": "支付宝扫码登录尚未配置，请在后台完成支付宝开放平台参数绑定"})
		return
	}
	cid := strings.TrimSpace(req.ClientID)
	if cid == "" {
		cid = "fwpt-portal"
	}
	client, err := s.Store.GetClient(cid)
	if err != nil {
		client, err = s.resolveOAuthClient(defaultWeChatClientID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
			return
		}
	}

	safeReturn := "/"
	if u := strings.TrimSpace(req.RedirectURI); strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") && !strings.ContainsAny(u, "\\\r\n\x00") {
		if parsed, perr := url.Parse(u); perr == nil && parsed.Scheme == "" && parsed.Host == "" {
			safeReturn = u
		}
	}

	ticket, err := authcrypto.RandomURLSafe(18)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "生成扫码票据失败"})
		return
	}
	now := time.Now()
	appName := nonEmpty(client.TemplateConfig.AppName, client.AppName)
	ip := clientIP(r)
	if err := s.Store.CreateOAuthQRSession(r.Context(), store.OAuthQRSession{
		Ticket:            ticket,
		Provider:          provider,
		ClientID:          client.ClientID,
		RedirectURI:       safeReturn,
		Scope:             "openid profile",
		AppName:           appName,
		ClientIP:          ip,
		Status:            store.QRStatusPending,
		DirectPortalToken: true,
		CreatedAt:         now,
		ExpiresAt:         now.Add(oauthQRSessionTTL),
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "保存扫码会话失败"})
		return
	}

	resp := map[string]any{
		"code":       0,
		"provider":   provider,
		"ticket":     ticket,
		"expires_in": int(oauthQRSessionTTL.Seconds()),
	}
	if provider == store.ProviderWeChatMP {
		resp["qr_content"] = "rockvault://qr-login?t=" + ticket
		if imgBytes, imgErr := s.WeChat.GetWxaCodeUnlimit(r.Context(), "t="+ticket, ""); imgErr == nil && len(imgBytes) > 0 {
			resp["qr_image_data_url"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(imgBytes)
		}
	} else {
		webTicket, _ := authcrypto.RandomURLSafe(18)
		if webTicket != "" {
			_ = s.Store.CreateOAuthQRSession(r.Context(), store.OAuthQRSession{
				Ticket:            webTicket,
				Provider:          store.ProviderAlipay,
				ClientID:          client.ClientID,
				RedirectURI:       safeReturn,
				Scope:             "openid profile",
				AppName:           appName,
				ClientIP:          ip,
				Status:            store.QRStatusPending,
				DirectWebOnly:     true,
				DirectPortalToken: true,
				CreatedAt:         now,
				ExpiresAt:         now.Add(5 * time.Minute),
			})
			resp["direct_url"] = s.Alipay.AuthorizeURL(s.Alipay.CallbackURI(), "web_"+webTicket)
		}
		resp["qr_content"] = s.Issuer + "/alipay/qr/go?t=" + url.QueryEscape(ticket)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePortalQRStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider == "wechat" {
		provider = store.ProviderWeChatMP
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if !store.IsValidOAuthProvider(provider) || ticket == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "缺少有效参数"})
		return
	}
	sess, err := s.Store.GetOAuthQRSession(r.Context(), ticket)
	if err != nil || sess.Provider != provider || sess.DirectWebOnly || !sess.DirectPortalToken {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": "expired"})
		return
	}
	if sess.Status != store.QRStatusConfirmed {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": sess.Status})
		return
	}
	consumed, err := s.Store.ConsumeConfirmedOAuthQRSession(r.Context(), ticket)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"code": 0, "status": "expired"})
		return
	}
	user, err := s.Store.GetUserByID(r.Context(), consumed.UserID)
	if err != nil || user.Status != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "account_disabled", "message": "账号不存在或已停用"})
		return
	}
	client, err := s.Store.GetClient(consumed.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_client", "message": "无效的客户端标识"})
		return
	}
	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 7*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "创建登录会话失败"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    sid,
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 86400,
	})
	jti, _ := authcrypto.RandomURLSafe(12)
	var legacyID int64
	if user.LegacyOneID != nil {
		legacyID = *user.LegacyOneID
	}
	accessTTL := 7 * 24 * time.Hour
	accessTok, err := s.Keys.SignAccessToken(user.ID, client.ClientID, sid, jti, user.DisplayName, user.Email, user.Role, accessTTL, legacyID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "error": "server_error", "message": "签发通行证失败"})
		return
	}
	rt, _ := s.Store.IssueRefreshToken(r.Context(), "", user.ID, client.ClientID, sid, time.Duration(client.RefreshTTLSec)*time.Second)
	s.Store.RecordAudit(r.Context(), user.ID, client.ClientID, "OAUTH_PORTAL_QR_LOGIN", clientIP(r), "SUCCESS", "provider="+provider)

	uname := nonEmpty(user.Email, nonEmpty(user.Phone, nonEmpty(user.DisplayName, user.ID)))
	userObj := map[string]any{
		"id":       user.ID,
		"sub":      user.ID,
		"username": uname,
		"realName": nonEmpty(user.DisplayName, uname),
		"nickname": nonEmpty(user.DisplayName, uname),
		"email":    user.Email,
		"phone":    user.Phone,
		"role":     user.Role,
	}
	if legacyID > 0 {
		userObj["legacy_oneid_id"] = legacyID
	}
	resp := map[string]any{
		"code":         0,
		"status":       store.QRStatusConfirmed,
		"token":        accessTok,
		"access_token": accessTok,
		"expires_in":   int(accessTTL.Seconds()),
		"user":         userObj,
	}
	if rt != "" {
		resp["refresh_token"] = rt
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}
