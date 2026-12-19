package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	authcrypto "fwpt-auth/internal/crypto"
	"fwpt-auth/internal/store"
	"fwpt-auth/internal/web"
)

const (
	ssoCookieName  = "fwpt_sso_sid"
	csrfCookieName = "fwpt_auth_csrf"
)

type Server struct {
	Store               *store.Store
	Keys                *authcrypto.KeyManager
	Issuer              string
	LoginTpl            *template.Template
	OAuthBindTpl        *template.Template
	OAuthResultTpl      *template.Template
	WeChat              WeChatClient
	Alipay              AlipayClient
	LegacyAdminVerifier func(ctx context.Context, token string) (string, bool)

	adminCacheMu sync.Mutex
	adminCache   map[string]cachedAdminAuth
}

type loginPageData struct {
	AppName           string
	Slogan            string
	BrandColor        template.CSS
	BrandGrad         template.CSS
	AllowRegister     bool
	WeChatEnabled     bool
	AlipayEnabled     bool
	FooterLinks       []store.FooterLink
	ClientIDJSON      template.JS
	RedirectURIJSON   template.JS
	StateJSON         template.JS
	CodeChallengeJSON template.JS
	ScopeJSON         template.JS
	CSRFTokenJSON     template.JS
}

func New(st *store.Store, km *authcrypto.KeyManager, issuer string) (*Server, error) {
	tplBytes, err := web.Assets.ReadFile("templates/login.html")
	if err != nil {
		return nil, err
	}
	tpl, err := template.New("login.html").Parse(string(tplBytes))
	if err != nil {
		return nil, err
	}
	bindBytes, err := web.Assets.ReadFile("templates/oauth_bind.html")
	if err != nil {
		return nil, err
	}
	bindTpl, err := template.New("oauth_bind.html").Parse(string(bindBytes))
	if err != nil {
		return nil, err
	}
	resBytes, err := web.Assets.ReadFile("templates/oauth_result.html")
	if err != nil {
		return nil, err
	}
	resTpl, err := template.New("oauth_result.html").Parse(string(resBytes))
	if err != nil {
		return nil, err
	}
	cleanIssuer := strings.TrimRight(issuer, "/")
	return &Server{
		Store:          st,
		Keys:           km,
		Issuer:         cleanIssuer,
		LoginTpl:       tpl,
		OAuthBindTpl:   bindTpl,
		OAuthResultTpl: resTpl,
		WeChat:         NewWeChatClientFromEnv(),
		Alipay:         NewAlipayClientFromEnv(cleanIssuer),
	}, nil
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/health", s.handleHealth)
	mux.HandleFunc("/auth/.well-known/openid-configuration", s.handleOIDCConfig)
	mux.HandleFunc("/auth/.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("/auth/clients", s.handleClients)
	mux.HandleFunc("/auth/authorize", s.handleAuthorize)
	mux.HandleFunc("/auth/login", s.handleLogin)
	mux.HandleFunc("/auth/register", s.handleRegister)
	mux.HandleFunc("/auth/token", s.handleToken)
	mux.HandleFunc("/auth/userinfo", s.handleUserInfo)
	mux.HandleFunc("/auth/profile", s.handleProfile)
	mux.HandleFunc("/auth/change-password", s.handleChangePassword)
	mux.HandleFunc("/auth/delete-account", s.handleDeleteAccount)
	mux.HandleFunc("/auth/logout", s.handleLogout)
	mux.HandleFunc("/auth/sdk/fwpt-auth-sdk.js", s.handleSDK)
	mux.HandleFunc("/auth/sdk/fwpt-qr.js", s.handleQRScript)
	mux.HandleFunc("/auth/locales/", s.handleLocaleJSON)
	mux.HandleFunc("/auth/wechat/login", s.handleWeChatLogin)
	mux.HandleFunc("/auth/wechat/bind", s.handleWeChatBind)
	mux.HandleFunc("/auth/wechat/register", s.handleWeChatRegister)
	mux.HandleFunc("/auth/wechat/binding", s.handleWeChatBinding)
	mux.HandleFunc("/auth/wechat/qr/create", s.handleWeChatQRCreate)
	mux.HandleFunc("/auth/wechat/qr/status", s.handleWeChatQRStatus)
	mux.HandleFunc("/auth/wechat/qr/scan", s.handleWeChatQRScan)
	mux.HandleFunc("/auth/wechat/qr/confirm", s.handleWeChatQRConfirm)
	mux.HandleFunc("/auth/alipay/binding", s.handleAlipayBinding)
	mux.HandleFunc("/auth/alipay/qr/create", s.handleAlipayQRCreate)
	mux.HandleFunc("/auth/alipay/qr/go", s.handleAlipayQRGo)
	mux.HandleFunc("/auth/alipay/qr/status", s.handleAlipayQRStatus)
	mux.HandleFunc("/auth/alipay/callback", s.handleAlipayCallback)
	mux.HandleFunc("/auth/oauth/providers", s.handleOAuthProviders)
	mux.HandleFunc("/auth/portal/qr/create", s.handlePortalQRCreate)
	mux.HandleFunc("/auth/portal/qr/status", s.handlePortalQRStatus)
	mux.HandleFunc("/auth/oauth/bindings", s.handleOAuthBindings)
	mux.HandleFunc("/auth/oauth/binding", s.handleOAuthUnbind)
	mux.HandleFunc("/auth/oauth/complete-bind", s.handleOAuthCompleteBind)
	mux.HandleFunc("/auth/admin/users", s.handleAdminUsers)
	mux.HandleFunc("/auth/admin/users/detail", s.handleAdminUserDetail)
	mux.HandleFunc("/auth/admin/users/batch", s.handleAdminUsersBatch)
	mux.HandleFunc("/auth/admin/users/update", s.handleAdminUserUpdate)
	mux.HandleFunc("/auth/admin/users/reset-password", s.handleAdminUserResetPassword)
	mux.HandleFunc("/auth/admin/users/revoke-sessions", s.handleAdminUserRevokeSessions)
	mux.HandleFunc("/auth/admin/sessions", s.handleAdminSessions)
	mux.HandleFunc("/auth/admin/sessions/revoke", s.handleAdminSessionRevoke)
	mux.HandleFunc("/auth/admin/clients", s.handleAdminClients)
	mux.HandleFunc("/auth/admin/clients/update", s.handleAdminClientUpdate)
	mux.HandleFunc("/auth/admin/security-events", s.handleAdminSecurityEvents)
	return withCORS(mux)
}

func isCORSRoute(path string) bool {
	switch path {
	case "/auth/token", "/auth/userinfo", "/auth/profile", "/auth/change-password", "/auth/delete-account", "/auth/health", "/auth/clients",
		"/auth/wechat/login", "/auth/wechat/bind", "/auth/wechat/register", "/auth/wechat/binding",
		"/auth/alipay/binding", "/auth/oauth/bindings", "/auth/oauth/binding",
		"/auth/oauth/providers", "/auth/portal/qr/create", "/auth/portal/qr/status":
		return true
	}
	return strings.HasPrefix(path, "/auth/.well-known/") || strings.HasPrefix(path, "/auth/admin/")
}

func isAllowedCORSOrigin(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" || strings.ContainsAny(origin, "\r\n\x00\\") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}

	// Default trusted cross-origin allowlist
	switch strings.ToLower(origin) {
	case "https://wmsir.github.io",
		"https://fwpt.cn",
		"tauri://localhost",
		"http://tauri.localhost",
		"https://localhost":
		return true
	}

	// Local loopback development/desktop origins: http://localhost:<port> / http://127.0.0.1:<port>
	if strings.EqualFold(u.Scheme, "http") {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || host == "127.0.0.1" {
			portStr := u.Port()
			if portStr == "" {
				return true
			}
			if port, perr := strconv.Atoi(portStr); perr == nil && port >= 1 && port <= 65535 {
				return true
			}
		}
	}

	// Optional operator-configured extra origins via AUTH_CORS_ORIGINS (comma-separated)
	if extra := strings.TrimSpace(os.Getenv("AUTH_CORS_ORIGINS")); extra != "" {
		for _, part := range strings.Split(extra, ",") {
			cand := strings.TrimRight(strings.TrimSpace(part), "/")
			if cand != "" && strings.EqualFold(origin, cand) {
				return true
			}
		}
	}

	return false
}

func isAllowedAdminCORSOrigin(origin string) bool {
	o := strings.ToLower(strings.TrimSpace(origin))
	return o == "https://fwpt.cn" || o == "https://www.fwpt.cn"
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isCORSRoute(r.URL.Path) {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			allowed := false
			if origin != "" {
				if strings.HasPrefix(r.URL.Path, "/auth/admin/") {
					allowed = isAllowedAdminCORSOrigin(origin)
				} else {
					allowed = isAllowedCORSOrigin(origin)
				}
			}
			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			} else if r.Method == http.MethodOptions {
				w.Header().Add("Vary", "Origin")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "DOWN", "error": "db unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "UP",
		"service":           "fwpt-auth-center",
		"issuer":            s.Issuer,
		"kid":               s.Keys.Kid,
		"redis":             s.Store.HasRedis(ctx),
		"wechat_mp_enabled": s.WeChatEnabled(),
		"alipay_enabled":    s.AlipayEnabled(),
	})
}

func (s *Server) handleOIDCConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.Issuer,
		"authorization_endpoint":                s.Issuer + "/authorize",
		"token_endpoint":                        s.Issuer + "/token",
		"userinfo_endpoint":                     s.Issuer + "/userinfo",
		"end_session_endpoint":                  s.Issuer + "/logout",
		"jwks_uri":                              s.Issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.Keys.JWKSJSON())
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	list := s.Store.ListPublicClients()
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, map[string]any{
			"client_id":       c.ClientID,
			"app_name":        c.AppName,
			"template_config": c.TemplateConfig,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "clients": out})
}

func (s *Server) handleSDK(w http.ResponseWriter, r *http.Request) {
	js, err := web.Assets.ReadFile("static/fwpt-auth-sdk.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(js)
}

func (s *Server) handleQRScript(w http.ResponseWriter, r *http.Request) {
	js, err := web.Assets.ReadFile("static/fwpt-qr.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(js)
}

var allowedAuthLocales = map[string]bool{
	"en": true, "zh-CN": true, "zh-TW": true, "de": true, "ja": true,
	"hi": true, "fr": true, "ru": true, "it": true, "pt": true,
	"ko": true, "es": true, "tr": true, "id": true, "nl": true,
	"ar": true, "vi": true,
}

func (s *Server) handleLocaleJSON(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/auth/locales/")
	name = strings.TrimSuffix(name, ".json")
	if !allowedAuthLocales[name] {
		name = "en"
	}
	raw, err := web.Assets.ReadFile("templates/locales/" + name + ".json")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	method := strings.TrimSpace(q.Get("code_challenge_method"))
	state := strings.TrimSpace(q.Get("state"))
	scope := strings.TrimSpace(q.Get("scope"))
	prompt := strings.TrimSpace(q.Get("prompt"))

	client, err := s.Store.GetClient(clientID)
	if err != nil {
		http.Error(w, "无效或未启用的 client_id", http.StatusBadRequest)
		return
	}
	if !store.IsRedirectAllowed(client, redirectURI) {
		http.Error(w, "redirect_uri 不在允许的回调白名单内", http.StatusBadRequest)
		return
	}
	if codeChallenge == "" || !strings.EqualFold(method, "S256") {
		http.Error(w, "必须使用 PKCE S256 (code_challenge + code_challenge_method=S256)", http.StatusBadRequest)
		return
	}
	validatedScope, scopeOK := validateAndNormalizeScope(client, scope)
	if !scopeOK {
		http.Error(w, "请求的 scope 超出客户端允许范围", http.StatusBadRequest)
		return
	}
	scope = validatedScope

	// Check existing SSO session cookie unless prompt=login
	if prompt != "login" {
		if ck, err := r.Cookie(ssoCookieName); err == nil && ck.Value != "" {
			if uid, ok := s.Store.ValidateSSOSession(r.Context(), ck.Value); ok {
				redir, cErr := s.issueRedirectWithCode(r.Context(), uid, client.ClientID, redirectURI, codeChallenge, scope, state, ck.Value)
				if cErr == nil {
					http.Redirect(w, r, redir, http.StatusFound)
					return
				}
			}
		}
	}

	csrfToken, err := authcrypto.RandomURLSafe(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfToken,
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   1800,
	})

	data := loginPageData{
		AppName:           client.TemplateConfig.AppName,
		Slogan:            client.TemplateConfig.Slogan,
		BrandColor:        safeCSSColor(client.TemplateConfig.BrandColor, "#1D5CE0"),
		BrandGrad:         safeCSSGradient(client.TemplateConfig.BrandGrad, "linear-gradient(135deg,#1747B8 0%,#1D5CE0 55%,#2563EB 100%)"),
		AllowRegister:     client.TemplateConfig.AllowRegister,
		WeChatEnabled:     s.WeChatEnabled(),
		AlipayEnabled:     s.AlipayEnabled(),
		FooterLinks:       client.TemplateConfig.FooterLinks,
		ClientIDJSON:      mustJS(client.ClientID),
		RedirectURIJSON:   mustJS(redirectURI),
		StateJSON:         mustJS(state),
		CodeChallengeJSON: mustJS(codeChallenge),
		ScopeJSON:         mustJS(scope),
		CSRFTokenJSON:     mustJS(csrfToken),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = s.LoginTpl.Execute(w, data)
}

type authSubmitReq struct {
	Account       string `json:"account"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	Phone         string `json:"phone"`
	Email         string `json:"email"`
	ClientID      string `json:"client_id"`
	RedirectURI   string `json:"redirect_uri"`
	State         string `json:"state"`
	CodeChallenge string `json:"code_challenge"`
	Scope         string `json:"scope"`
	CSRFToken     string `json:"csrf_token"`
}

func (s *Server) validateSubmitPreconditions(r *http.Request, req *authSubmitReq) (*store.ClientApp, int, string, string) {
	ck, err := r.Cookie(csrfCookieName)
	if err != nil || req.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(req.CSRFToken)) != 1 {
		return nil, http.StatusForbidden, "csrf_expired", "页面会话已过期，请刷新后重试"
	}
	client, err := s.Store.GetClient(req.ClientID)
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_client", "无效的客户端标识"
	}
	if !store.IsRedirectAllowed(client, req.RedirectURI) {
		return nil, http.StatusBadRequest, "invalid_redirect", "未授权的回调地址"
	}
	if strings.TrimSpace(req.CodeChallenge) == "" {
		return nil, http.StatusBadRequest, "invalid_request", "缺少 PKCE code_challenge"
	}
	validatedScope, scopeOK := validateAndNormalizeScope(client, req.Scope)
	if !scopeOK {
		return nil, http.StatusBadRequest, "invalid_scope", "请求的 scope 超出客户端允许范围"
	}
	req.Scope = validatedScope
	return client, 0, "", ""
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	var req authSubmitReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	client, status, errCode, errMsg := s.validateSubmitPreconditions(r, &req)
	if status != 0 {
		writeJSON(w, status, map[string]any{"code": status, "error": errCode, "message": errMsg})
		return
	}

	user, err := s.Store.AuthenticatePassword(r.Context(), req.Account, req.Password, clientIP(r))
	if err != nil {
		code := http.StatusUnauthorized
		errType := "invalid_credentials"
		if errors.Is(err, store.ErrRateLimited) {
			code = http.StatusTooManyRequests
			errType = "rate_limited"
		} else if errors.Is(err, store.ErrAccountDisabled) {
			code = http.StatusForbidden
			errType = "account_disabled"
		}
		writeJSON(w, code, map[string]any{"code": code, "error": errType, "message": err.Error()})
		return
	}

	s.finishInteractiveAuth(w, r, user, client, &req)
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "error": "method_not_allowed", "message": "method not allowed"})
		return
	}
	var req authSubmitReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "error": "invalid_request", "message": "请求格式错误"})
		return
	}
	client, status, errCode, errMsg := s.validateSubmitPreconditions(r, &req)
	if status != 0 {
		writeJSON(w, status, map[string]any{"code": status, "error": errCode, "message": errMsg})
		return
	}
	if !client.TemplateConfig.AllowRegister {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": 403, "error": "register_disabled", "message": "当前应用未开放自主注册"})
		return
	}

	user, err := s.Store.RegisterUser(r.Context(), req.Username, req.Password, req.Phone, req.Email, req.Username, clientIP(r))
	if err != nil {
		code := http.StatusBadRequest
		errType := "invalid_input"
		if errors.Is(err, store.ErrUserExists) {
			code = http.StatusConflict
			errType = "user_exists"
		} else if errors.Is(err, store.ErrRateLimited) {
			code = http.StatusTooManyRequests
			errType = "rate_limited"
		}
		writeJSON(w, code, map[string]any{"code": code, "error": errType, "message": err.Error()})
		return
	}

	s.finishInteractiveAuth(w, r, user, client, &req)
}

func (s *Server) finishInteractiveAuth(w http.ResponseWriter, r *http.Request, user *store.AuthUser, client *store.ClientApp, req *authSubmitReq) {
	sid, err := s.Store.CreateSSOSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), 7*24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "message": "创建会话失败"})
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
	scope := nonEmpty(req.Scope, "openid profile")
	redir, err := s.issueRedirectWithCode(r.Context(), user.ID, client.ClientID, req.RedirectURI, req.CodeChallenge, scope, req.State, sid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": 500, "message": "签发授权码失败"})
		return
	}
	s.Store.RecordAudit(r.Context(), user.ID, client.ClientID, "CLIENT_AUTHORIZE", clientIP(r), "SUCCESS", "client="+client.ClientID)
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "redirect_to": redir})
}

func (s *Server) issueRedirectWithCode(ctx context.Context, uid, clientID, redirectURI, challenge, scope, state, sid string) (string, error) {
	code, err := authcrypto.RandomURLSafe(24)
	if err != nil {
		return "", err
	}
	err = s.Store.CreateAuthCode(ctx, store.AuthCodeEntry{
		Code:          code,
		UserID:        uid,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: challenge,
		Scope:         scope,
		SID:           sid,
		ExpiresAt:     time.Now().Add(120 * time.Second),
	})
	if err != nil {
		return "", err
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokenReq struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "invalid_request"})
		return
	}
	var req tokenReq
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		req.GrantType = r.FormValue("grant_type")
		req.Code = r.FormValue("code")
		req.ClientID = r.FormValue("client_id")
		req.RedirectURI = r.FormValue("redirect_uri")
		req.CodeVerifier = r.FormValue("code_verifier")
		req.RefreshToken = r.FormValue("refresh_token")
	} else {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
	}

	client, err := s.Store.GetClient(req.ClientID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client", "error_description": "未知或已停用的 client_id"})
		return
	}

	switch req.GrantType {
	case "authorization_code":
		entry, err := s.Store.ConsumeAuthCode(r.Context(), req.Code)
		if err != nil || entry.ClientID != client.ClientID || entry.RedirectURI != req.RedirectURI {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "授权码无效或已过期"})
			return
		}
		if !verifyPKCES256(req.CodeVerifier, entry.CodeChallenge) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "PKCE code_verifier 校验失败"})
			return
		}
		user, err := s.Store.GetUserByID(r.Context(), entry.UserID)
		if err != nil || user.Status != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "access_denied"})
			return
		}
		s.Store.RecordAudit(r.Context(), user.ID, client.ClientID, "TOKEN_ISSUED", clientIP(r), "SUCCESS", "grant=authorization_code")
		s.respondWithTokens(w, r.Context(), client, user, entry.SID, "", entry.Scope, hasScope(entry.Scope, "offline_access"))

	case "refresh_token":
		newRT, uid, sid, err := s.Store.RotateRefreshToken(r.Context(), req.RefreshToken, client.ClientID, time.Duration(client.RefreshTTLSec)*time.Second)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrTokenCompromised) {
				status = http.StatusUnauthorized
			}
			writeJSON(w, status, map[string]any{"error": "invalid_grant", "error_description": err.Error()})
			return
		}
		user, err := s.Store.GetUserByID(r.Context(), uid)
		if err != nil || user.Status != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "access_denied"})
			return
		}
		refreshScope := ""
		for _, sc := range client.AllowedScopes {
			if strings.TrimSpace(sc) == "openid" {
				refreshScope = "openid"
				break
			}
		}
		s.respondWithTokens(w, r.Context(), client, user, sid, newRT, refreshScope, true)

	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
	}
}

func hasScope(scopeStr, target string) bool {
	for _, f := range strings.Fields(scopeStr) {
		if f == target {
			return true
		}
	}
	return false
}

func (s *Server) respondWithTokens(w http.ResponseWriter, ctx context.Context, client *store.ClientApp, user *store.AuthUser, sid, preIssuedRT, scope string, issueRT bool) {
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
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	var idTok string
	if hasScope(scope, "openid") {
		idTok, err = s.Keys.SignIDToken(user.ID, client.ClientID, user.DisplayName, user.Email, legacyID, accessTTL)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
	}
	rt := preIssuedRT
	if rt == "" && issueRT {
		rt, err = s.Store.IssueRefreshToken(ctx, "", user.ID, client.ClientID, sid, time.Duration(client.RefreshTTLSec)*time.Second)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	userPayload := map[string]any{
		"sub":   user.ID,
		"name":  user.DisplayName,
		"email": user.Email,
		"role":  user.Role,
	}
	if legacyID > 0 {
		userPayload["legacy_oneid_id"] = legacyID
	}
	resp := map[string]any{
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
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) requireBearerUser(w http.ResponseWriter, r *http.Request) (*store.AuthUser, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") || s.Keys == nil || s.Store == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "invalid_token", "message": "请先登录通行证账号"})
		return nil, false
	}
	claims, err := s.Keys.VerifyAccessToken(strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer ")))
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "invalid_token", "message": "登录会话已失效，请重新登录"})
		return nil, false
	}
	if sid := strings.TrimSpace(claims.SID); sid != "" {
		uid, active := s.Store.ValidateSSOSession(r.Context(), sid)
		if !active || uid != claims.Subject {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "invalid_token", "message": "登录会话已注销或过期，请重新登录"})
			return nil, false
		}
	}
	user, err := s.Store.GetUserByID(r.Context(), claims.Subject)
	if err != nil || user.Status != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": 401, "error": "invalid_token", "message": "账号不存在或已停用"})
		return nil, false
	}
	return user, true
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	resp := map[string]any{
		"sub":   user.ID,
		"name":  user.DisplayName,
		"email": user.Email,
		"phone": user.Phone,
		"role":  user.Role,
	}
	if user.LegacyOneID != nil {
		resp["legacy_oneid_id"] = *user.LegacyOneID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"code": 0,
			"user": map[string]any{
				"sub":   user.ID,
				"name":  user.DisplayName,
				"email": user.Email,
				"phone": user.Phone,
				"role":  user.Role,
			},
		})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "message": "method not allowed"})
		return
	}
	var body struct {
		DisplayName string `json:"display_name"`
		Name        string `json:"name"`
		Email       string `json:"email"`
		Phone       string `json:"phone"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "message": "请求格式错误"})
		return
	}
	dn := nonEmpty(body.DisplayName, body.Name)
	updated, err := s.Store.UpdateProfile(r.Context(), user.ID, dn, body.Email, body.Phone, clientIP(r))
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrUserExists) {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{"code": code, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    0,
		"message": "个人资料已更新",
		"user": map[string]any{
			"sub":   updated.ID,
			"name":  updated.DisplayName,
			"email": updated.Email,
			"phone": updated.Phone,
			"role":  updated.Role,
		},
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "message": "method not allowed"})
		return
	}
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "message": "请求格式错误"})
		return
	}
	if err := s.Store.ChangePassword(r.Context(), user.ID, body.OldPassword, body.NewPassword, clientIP(r)); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrInvalidCreds) {
			code = http.StatusUnauthorized
		}
		writeJSON(w, code, map[string]any{"code": code, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "密码修改成功，请妥善保管新密码"})
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "message": "method not allowed"})
		return
	}
	user, ok := s.requireBearerUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
		Confirm  string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "message": "请求格式错误"})
		return
	}
	if strings.TrimSpace(body.Password) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "message": "请输入当前登录密码以确认注销"})
		return
	}
	if !strings.EqualFold(strings.TrimSpace(body.Confirm), "DELETE") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": 400, "message": "请输入 DELETE 以确认永久注销账号"})
		return
	}
	if err := s.Store.DeleteAccount(r.Context(), user.ID, body.Password, clientIP(r)); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrInvalidCreds) {
			code = http.StatusUnauthorized
		}
		writeJSON(w, code, map[string]any{"code": code, "message": err.Error()})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    "",
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "账号已完成注销并吊销全端会话"})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.Store != nil {
		if ck, err := r.Cookie(ssoCookieName); err == nil && ck.Value != "" {
			s.Store.RevokeSession(r.Context(), ck.Value)
		}
		if s.Keys != nil {
			hdr := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(hdr, "Bearer ") {
				if claims, err := s.Keys.VerifyAccessToken(strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))); err == nil && strings.TrimSpace(claims.SID) != "" {
					s.Store.RevokeSession(r.Context(), strings.TrimSpace(claims.SID))
				}
			}
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ssoCookieName,
		Value:    "",
		Path:     "/auth",
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	postRedirect := strings.TrimSpace(r.URL.Query().Get("post_logout_redirect_uri"))
	if isSafePostLogoutRedirect(postRedirect) {
		http.Redirect(w, r, postRedirect, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": 0, "message": "已安全退出全部登录会话"})
}

func validateAndNormalizeScope(client *store.ClientApp, rawScope string) (string, bool) {
	allowed := make(map[string]struct{}, len(client.AllowedScopes))
	for _, sc := range client.AllowedScopes {
		trimmed := strings.TrimSpace(sc)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	if strings.TrimSpace(rawScope) == "" {
		var defaults []string
		for _, cand := range []string{"openid", "profile"} {
			if _, ok := allowed[cand]; ok {
				defaults = append(defaults, cand)
			}
		}
		if len(defaults) == 0 && len(client.AllowedScopes) > 0 {
			defaults = append(defaults, client.AllowedScopes[0])
		}
		return strings.Join(defaults, " "), true
	}
	fields := strings.Fields(rawScope)
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, ok := allowed[f]; !ok {
			return "", false
		}
		if _, dup := seen[f]; !dup {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return strings.Join(out, " "), true
}

func isSafePostLogoutRedirect(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00\\") {
		return false
	}
	if strings.HasPrefix(raw, "/") {
		if len(raw) > 1 && raw[1] == '/' {
			return false
		}
		u, err := url.Parse(raw)
		return err == nil && u.Scheme == "" && u.Host == ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.Contains(u.Path, "..") {
		return false
	}
	if strings.EqualFold(u.Host, "fwpt.cn") && strings.HasPrefix(u.Path, "/") {
		return true
	}
	if strings.EqualFold(u.Host, "wmsir.github.io") && strings.HasPrefix(u.Path, "/sanguo-td/") {
		return true
	}
	return false
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(challenge)) == 1
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func isTrustedProxyPeer(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return true // httptest / unit test requests without RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return true
	}
	return host == "101.35.100.169" || host == "39.97.158.22"
}

func clientIP(r *http.Request) string {
	if isTrustedProxyPeer(r.RemoteAddr) {
		if rip := strings.TrimSpace(r.Header.Get("X-Real-IP")); rip != "" {
			return rip
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && h != "" {
		return h
	}
	return r.RemoteAddr
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func mustJS(v string) template.JS {
	b, _ := json.Marshal(v)
	return template.JS(b)
}

var (
	reSafeHexColor = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	reSafeGrad     = regexp.MustCompile(`^(?:linear|radial)-gradient\(\s*[0-9a-zA-Z#(),.%\s+-]+\)$`)
)

func safeCSSColor(raw, fallback string) template.CSS {
	v := strings.TrimSpace(raw)
	if reSafeHexColor.MatchString(v) {
		return template.CSS(v)
	}
	return template.CSS(fallback)
}

func safeCSSGradient(raw, fallback string) template.CSS {
	v := strings.TrimSpace(raw)
	low := strings.ToLower(v)
	if reSafeGrad.MatchString(v) &&
		!strings.Contains(low, "url(") &&
		!strings.Contains(low, "expression(") &&
		!strings.ContainsAny(v, ";{}<>\"'\\") {
		return template.CSS(v)
	}
	return template.CSS(fallback)
}
