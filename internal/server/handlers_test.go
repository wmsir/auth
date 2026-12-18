package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authcrypto "fwpt-auth/internal/crypto"
	"fwpt-auth/internal/store"
	"fwpt-auth/internal/store/testdb"
)

func TestWithCORS_AllowedOriginsAndPreflight(t *testing.T) {
	srv := &Server{Issuer: "https://fwpt.cn/auth"}
	handler := srv.Routes()

	allowedOrigins := []string{
		"https://wmsir.github.io",
		"https://fwpt.cn",
		"http://localhost:5173",
		"http://localhost:4173",
		"http://127.0.0.1:4173",
		"tauri://localhost",
		"http://tauri.localhost",
		"https://localhost",
	}

	corsPaths := []string{
		"/auth/token",
		"/auth/userinfo",
		"/auth/profile",
		"/auth/change-password",
		"/auth/delete-account",
		"/auth/health",
		"/auth/clients",
		"/auth/.well-known/openid-configuration",
	}

	for _, origin := range allowedOrigins {
		for _, p := range corsPaths {
			req := httptest.NewRequest(http.MethodOptions, p, nil)
			req.Header.Set("Origin", origin)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Errorf("OPTIONS %s origin=%s: want 204, got %d", p, origin, rec.Code)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Errorf("OPTIONS %s origin=%s: want ACAO=%q, got %q", p, origin, origin, got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "POST") || !strings.Contains(got, "GET") || !strings.Contains(got, "OPTIONS") {
				t.Errorf("OPTIONS %s origin=%s: unexpected ACAM=%q", p, origin, got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") || !strings.Contains(got, "Content-Type") {
				t.Errorf("OPTIONS %s origin=%s: unexpected ACAH=%q", p, origin, got)
			}
			if got := rec.Header().Get("Vary"); !strings.Contains(got, "Origin") {
				t.Errorf("OPTIONS %s origin=%s: expected Vary: Origin, got %q", p, origin, got)
			}
		}
	}

	// Verify actual GET request returns 200 with CORS headers
	getReq := httptest.NewRequest(http.MethodGet, "/auth/.well-known/openid-configuration", nil)
	getReq.Header.Set("Origin", "https://wmsir.github.io")
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET discovery want 200, got %d", getRec.Code)
	}
	if got := getRec.Header().Get("Access-Control-Allow-Origin"); got != "https://wmsir.github.io" {
		t.Fatalf("GET discovery want ACAO=https://wmsir.github.io, got %q", got)
	}

	// Verify unauthorized /auth/userinfo still returns CORS header for allowed origin
	uiReq := httptest.NewRequest(http.MethodGet, "/auth/userinfo", nil)
	uiReq.Header.Set("Origin", "https://wmsir.github.io")
	uiRec := httptest.NewRecorder()
	handler.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusUnauthorized {
		t.Fatalf("GET userinfo without token want 401, got %d", uiRec.Code)
	}
	if got := uiRec.Header().Get("Access-Control-Allow-Origin"); got != "https://wmsir.github.io" {
		t.Fatalf("GET userinfo want ACAO=https://wmsir.github.io, got %q", got)
	}
}

func TestWithCORS_RejectsDisallowedOriginsAndNonAPIRoutes(t *testing.T) {
	srv := &Server{Issuer: "https://fwpt.cn/auth"}
	handler := srv.Routes()

	malicious := []string{
		"https://evil.example",
		"https://wmsir.github.io.evil.com",
		"http://wmsir.github.io",
		"http://localhost.evil.com:5173",
		"https://fwpt.cn:8443",
		"https://user@wmsir.github.io",
		"https://wmsir.github.io/sanguo-td",
	}

	for _, origin := range malicious {
		optReq := httptest.NewRequest(http.MethodOptions, "/auth/token", nil)
		optReq.Header.Set("Origin", origin)
		optRec := httptest.NewRecorder()
		handler.ServeHTTP(optRec, optReq)
		if got := optRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("OPTIONS malicious origin %q must not receive ACAO, got %q", origin, got)
		}

		getReq := httptest.NewRequest(http.MethodGet, "/auth/.well-known/openid-configuration", nil)
		getReq.Header.Set("Origin", origin)
		getRec := httptest.NewRecorder()
		handler.ServeHTTP(getRec, getReq)
		if got := getRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("GET malicious origin %q must not receive ACAO, got %q", origin, got)
		}
	}

	// Non-CORS route (/auth/login) must never expose CORS headers
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader("{}"))
	loginReq.Header.Set("Origin", "https://wmsir.github.io")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if got := loginRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("/auth/login should not emit ACAO, got %q", got)
	}
}

func TestWithCORS_EnvExtraOrigins(t *testing.T) {
	t.Setenv("AUTH_CORS_ORIGINS", "https://play.example.com, https://demo.fwpt.cn/")
	srv := &Server{Issuer: "https://fwpt.cn/auth"}
	handler := srv.Routes()

	req := httptest.NewRequest(http.MethodOptions, "/auth/token", nil)
	req.Header.Set("Origin", "https://play.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://play.example.com" {
		t.Fatalf("expected env origin allowed, code=%d acao=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	req2 := httptest.NewRequest(http.MethodOptions, "/auth/token", nil)
	req2.Header.Set("Origin", "https://demo.fwpt.cn")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNoContent || rec2.Header().Get("Access-Control-Allow-Origin") != "https://demo.fwpt.cn" {
		t.Fatalf("expected trimmed env origin allowed, code=%d acao=%q", rec2.Code, rec2.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestIsSafePostLogoutRedirect(t *testing.T) {
	allowed := []string{
		"/",
		"/sanguo-td/",
		"/auth/health",
		"https://fwpt.cn/",
		"https://fwpt.cn/sanguo-td/",
		"https://wmsir.github.io/sanguo-td/",
		"https://wmsir.github.io/sanguo-td/index.html",
		"https://wmsir.github.io/sanguo-td/mobile.html",
	}
	for _, raw := range allowed {
		if !isSafePostLogoutRedirect(raw) {
			t.Errorf("expected post-logout redirect to be allowed: %q", raw)
		}
	}

	rejected := []string{
		"",
		"//evil.example/",
		"/\\evil.example",
		"http://fwpt.cn/",
		"http://wmsir.github.io/sanguo-td/",
		"https://wmsir.github.io/",
		"https://wmsir.github.io/other-repo/",
		"https://wmsir.github.io/sanguo-td/../other/",
		"https://user@wmsir.github.io/sanguo-td/",
		"https://wmsir.github.io.evil.com/sanguo-td/",
		"https://evil.example/",
		"https://wmsir.github.io/sanguo-td/\r\nX-Inject: 1",
	}
	for _, raw := range rejected {
		if isSafePostLogoutRedirect(raw) {
			t.Errorf("expected post-logout redirect to be rejected: %q", raw)
		}
	}
}

func TestLoginTemplate_RendersSafeCSSWithoutZgotmplZ(t *testing.T) {
	srv, err := New(nil, nil, "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("New server failed: %v", err)
	}

	var buf bytes.Buffer
	data := loginPageData{
		AppName:           "瞬贴 PinShot",
		Slogan:            "跨平台原生截图、贴图、录屏与多端授权同步",
		BrandColor:        safeCSSColor("#0850E0", "#1D5CE0"),
		BrandGrad:         safeCSSGradient("linear-gradient(135deg,#0850E0 0%,#2563EB 55%,#38BDF8 100%)", "linear-gradient(135deg,#1747B8 0%,#1D5CE0 100%)"),
		AllowRegister:     true,
		ClientIDJSON:      mustJS("pinshot-desktop"),
		RedirectURIJSON:   mustJS("http://127.0.0.1:54321/callback"),
		StateJSON:         mustJS("nonce123"),
		CodeChallengeJSON: mustJS("challenge123"),
		ScopeJSON:         mustJS("openid profile email offline_access"),
		CSRFTokenJSON:     mustJS("csrf123"),
	}
	if err := srv.LoginTpl.Execute(&buf, data); err != nil {
		t.Fatalf("execute login template failed: %v", err)
	}
	html := buf.String()
	if strings.Contains(html, "ZgotmplZ") {
		t.Fatalf("rendered login.html must never contain ZgotmplZ:\n%s", html)
	}
	if !strings.Contains(html, "--grad: linear-gradient(135deg,#0850E0 0%,#2563EB 55%,#38BDF8 100%);") {
		t.Fatalf("expected valid --grad CSS variable in rendered login.html")
	}

	// Untrusted / injected CSS must safely fall back
	if got := string(safeCSSColor("red; background:url(javascript:alert(1))", "#1D5CE0")); got != "#1D5CE0" {
		t.Fatalf("expected malicious BrandColor fallback, got %q", got)
	}
	if got := string(safeCSSGradient("linear-gradient(red, url(https://evil.example/x))", "linear-gradient(135deg,#1747B8 0%,#1D5CE0 100%)")); got != "linear-gradient(135deg,#1747B8 0%,#1D5CE0 100%)" {
		t.Fatalf("expected malicious BrandGrad fallback, got %q", got)
	}
	if strings.Contains(html, "data.message || tr('msgEmptyAccount'") {
		t.Fatalf("login.html must not misuse msgEmptyAccount as login failure fallback")
	}
	if !strings.Contains(html, "resolveAuthErrorMessage") || !strings.Contains(html, "msgLoginFailed") {
		t.Fatalf("expected resolveAuthErrorMessage and msgLoginFailed in login.html")
	}
}

func newTestServer(t *testing.T) (*Server, http.Handler, *testdb.Instance) {
	t.Helper()
	db, inst, err := testdb.Open()
	if err != nil {
		t.Fatalf("testdb.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := store.NewWithDB(db)
	if err != nil {
		t.Fatalf("store.NewWithDB: %v", err)
	}
	km, err := authcrypto.LoadOrCreateKeyManager(t.TempDir(), "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyManager: %v", err)
	}
	srv, err := New(st, km, "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, srv.Routes(), inst
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOAuth2PKCE_LegacyOneID_IDToken_And_RefreshRotationReplay(t *testing.T) {
	srv, handler, inst := newTestServer(t)
	ctx := context.Background()

	user, err := srv.Store.RegisterUser(ctx, "pkce_user", "Secret#2026", "13900001111", "pkce@fwpt.cn", "PKCE Tester", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	inst.SetLegacyOneID(user.ID, 777)

	clientID := "xynote-desktop"
	redirectURI := "http://127.0.0.1:45678/callback"
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := pkceS256(verifier)
	state := "state-xyz-123"

	// 1. GET /auth/authorize sets CSRF cookie and renders login page
	authURL := "/auth/authorize?client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256" +
		"&state=" + url.QueryEscape(state) +
		"&scope=" + url.QueryEscape("openid profile email offline_access")
	req := httptest.NewRequest(http.MethodGet, authURL, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/authorize want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	csrfCookie := findCookie(rec.Result().Cookies(), csrfCookieName)
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatalf("expected CSRF cookie from /auth/authorize")
	}

	// 2. POST /auth/login issues SSO cookie & redirect URL with authorization code
	loginBody, _ := json.Marshal(map[string]any{
		"account":        "pkce_user",
		"password":       "Secret#2026",
		"client_id":      clientID,
		"redirect_uri":   redirectURI,
		"state":          state,
		"code_challenge": challenge,
		"scope":          "openid profile email offline_access",
		"csrf_token":     csrfCookie.Value,
	})
	loginReq := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.AddCookie(csrfCookie)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/login want 200, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	ssoCookie := findCookie(loginRec.Result().Cookies(), ssoCookieName)
	if ssoCookie == nil || ssoCookie.Value == "" {
		t.Fatalf("expected SSO cookie from /auth/login")
	}
	var loginResp struct {
		Code       int    `json:"code"`
		RedirectTo string `json:"redirect_to"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	uRedir, err := url.Parse(loginResp.RedirectTo)
	if err != nil {
		t.Fatalf("parse redirect_to: %v", err)
	}
	code1 := uRedir.Query().Get("code")
	if code1 == "" || uRedir.Query().Get("state") != state {
		t.Fatalf("unexpected redirect_to: %s", loginResp.RedirectTo)
	}

	// 3. Wrong PKCE code_verifier must fail AND consume code1
	badTokBody, _ := json.Marshal(map[string]any{
		"grant_type":    "authorization_code",
		"code":          code1,
		"client_id":     clientID,
		"redirect_uri":  redirectURI,
		"code_verifier": "wrong_verifier_0123456789012345678901234567890123456789",
	})
	badTokReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(badTokBody))
	badTokReq.Header.Set("Content-Type", "application/json")
	badTokRec := httptest.NewRecorder()
	handler.ServeHTTP(badTokRec, badTokReq)
	if badTokRec.Code != http.StatusBadRequest {
		t.Fatalf("wrong PKCE verifier want 400, got %d", badTokRec.Code)
	}

	// Re-using consumed code1 with valid verifier must also fail
	replayCodeBody, _ := json.Marshal(map[string]any{
		"grant_type":    "authorization_code",
		"code":          code1,
		"client_id":     clientID,
		"redirect_uri":  redirectURI,
		"code_verifier": verifier,
	})
	replayCodeReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(replayCodeBody))
	replayCodeReq.Header.Set("Content-Type", "application/json")
	replayCodeRec := httptest.NewRecorder()
	handler.ServeHTTP(replayCodeRec, replayCodeReq)
	if replayCodeRec.Code != http.StatusBadRequest {
		t.Fatalf("replayed auth code want 400, got %d", replayCodeRec.Code)
	}

	// 4. Silent SSO /auth/authorize using SSO cookie yields fresh code2
	ssoAuthReq := httptest.NewRequest(http.MethodGet, authURL, nil)
	ssoAuthReq.AddCookie(ssoCookie)
	ssoAuthRec := httptest.NewRecorder()
	handler.ServeHTTP(ssoAuthRec, ssoAuthReq)
	if ssoAuthRec.Code != http.StatusFound {
		t.Fatalf("silent SSO /auth/authorize want 302, got %d", ssoAuthRec.Code)
	}
	uLoc, _ := url.Parse(ssoAuthRec.Header().Get("Location"))
	code2 := uLoc.Query().Get("code")
	if code2 == "" {
		t.Fatalf("expected code in SSO redirect Location: %s", ssoAuthRec.Header().Get("Location"))
	}

	// 5. Exchange code2 with valid PKCE verifier -> verify access_token (with legacy_oneid_id), id_token, refresh_token
	tokBody, _ := json.Marshal(map[string]any{
		"grant_type":    "authorization_code",
		"code":          code2,
		"client_id":     clientID,
		"redirect_uri":  redirectURI,
		"code_verifier": verifier,
	})
	tokReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(tokBody))
	tokReq.Header.Set("Content-Type", "application/json")
	tokRec := httptest.NewRecorder()
	handler.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("POST /auth/token want 200, got %d: %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		TokenType    string         `json:"token_type"`
		AccessToken  string         `json:"access_token"`
		IDToken      string         `json:"id_token"`
		RefreshToken string         `json:"refresh_token"`
		ExpiresIn    int            `json:"expires_in"`
		User         map[string]any `json:"user"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.IDToken == "" || tokResp.RefreshToken == "" {
		t.Fatalf("expected access_token, id_token, refresh_token; got %+v", tokResp)
	}

	acClaims, err := srv.Keys.VerifyAccessToken(tokResp.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if acClaims.LegacyOneID != 777 || acClaims.Subject != user.ID || acClaims.SID != ssoCookie.Value {
		t.Fatalf("unexpected access_token claims: %+v", acClaims)
	}

	idClaims, err := srv.Keys.VerifyIDToken(tokResp.IDToken, clientID)
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	if idClaims.Issuer != "https://fwpt.cn/auth" || idClaims.Subject != user.ID ||
		idClaims.Name != "PKCE Tester" || idClaims.Email != "pkce@fwpt.cn" || idClaims.LegacyOneID != 777 {
		t.Fatalf("unexpected id_token claims: %+v", idClaims)
	}

	// 6. Verify scope WITHOUT openid does NOT emit id_token
	noOpenIDURL := "/auth/authorize?client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&code_challenge_method=S256" +
		"&scope=profile"
	noOpenIDReq := httptest.NewRequest(http.MethodGet, noOpenIDURL, nil)
	noOpenIDReq.AddCookie(ssoCookie)
	noOpenIDRec := httptest.NewRecorder()
	handler.ServeHTTP(noOpenIDRec, noOpenIDReq)
	if noOpenIDRec.Code != http.StatusFound {
		t.Fatalf("non-openid authorize want 302, got %d", noOpenIDRec.Code)
	}
	uNoOpenID, _ := url.Parse(noOpenIDRec.Header().Get("Location"))
	noOpenIDTokBody, _ := json.Marshal(map[string]any{
		"grant_type":    "authorization_code",
		"code":          uNoOpenID.Query().Get("code"),
		"client_id":     clientID,
		"redirect_uri":  redirectURI,
		"code_verifier": verifier,
	})
	noOpenIDTokReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(noOpenIDTokBody))
	noOpenIDTokReq.Header.Set("Content-Type", "application/json")
	noOpenIDTokRec := httptest.NewRecorder()
	handler.ServeHTTP(noOpenIDTokRec, noOpenIDTokReq)
	if noOpenIDTokRec.Code != http.StatusOK {
		t.Fatalf("non-openid /auth/token want 200, got %d", noOpenIDTokRec.Code)
	}
	var noOpenIDResp map[string]any
	_ = json.Unmarshal(noOpenIDTokRec.Body.Bytes(), &noOpenIDResp)
	if _, hasID := noOpenIDResp["id_token"]; hasID {
		t.Fatalf("expected no id_token when openid scope was not requested")
	}

	// 7. Refresh token rotation: rt1 -> rt2
	rt1 := tokResp.RefreshToken
	rotBody, _ := json.Marshal(map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"refresh_token": rt1,
	})
	rotReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(rotBody))
	rotReq.Header.Set("Content-Type", "application/json")
	rotRec := httptest.NewRecorder()
	handler.ServeHTTP(rotRec, rotReq)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("refresh rotation want 200, got %d: %s", rotRec.Code, rotRec.Body.String())
	}
	var rotResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rotResp)
	if rotResp.RefreshToken == "" || rotResp.RefreshToken == rt1 {
		t.Fatalf("expected rotated refresh_token different from rt1")
	}
	rotClaims, err := srv.Keys.VerifyAccessToken(rotResp.AccessToken)
	if err != nil || rotClaims.LegacyOneID != 777 {
		t.Fatalf("expected rotated access_token to carry legacy_oneid_id=777, got claims=%+v err=%v", rotClaims, err)
	}

	// 8. Replay old rt1 -> MUST return 401 AND revoke family + SSO session!
	replayRTReq := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(rotBody))
	replayRTReq.Header.Set("Content-Type", "application/json")
	replayRTRec := httptest.NewRecorder()
	handler.ServeHTTP(replayRTRec, replayRTReq)
	if replayRTRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh token want 401, got %d: %s", replayRTRec.Code, replayRTRec.Body.String())
	}

	// 9. rt2 from compromised family must now be rejected
	rt2Body, _ := json.Marshal(map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"refresh_token": rotResp.RefreshToken,
	})
	rt2Req := httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(rt2Body))
	rt2Req.Header.Set("Content-Type", "application/json")
	rt2Rec := httptest.NewRecorder()
	handler.ServeHTTP(rt2Rec, rt2Req)
	if rt2Rec.Code != http.StatusBadRequest {
		t.Fatalf("revoked family rt2 want 400, got %d", rt2Rec.Code)
	}

	// 10. Access token bound to the revoked SSO session must now be rejected with 401 on /auth/profile
	profReq := httptest.NewRequest(http.MethodGet, "/auth/profile", nil)
	profReq.Header.Set("Authorization", "Bearer "+rotResp.AccessToken)
	profRec := httptest.NewRecorder()
	handler.ServeHTTP(profRec, profReq)
	if profRec.Code != http.StatusUnauthorized {
		t.Fatalf("access token for replay-revoked sid want 401 on /auth/profile, got %d", profRec.Code)
	}
}

func TestRequireBearerUser_RejectsRevokedSessionAndAllowsLegacyEmptySID(t *testing.T) {
	srv, handler, _ := newTestServer(t)
	ctx := context.Background()

	user, err := srv.Store.RegisterUser(ctx, "sid_tester", "SidPass123", "13900002222", "sid@fwpt.cn", "SID User", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	sid, err := srv.Store.CreateSSOSession(ctx, user.ID, "127.0.0.1", "TestUA", time.Hour)
	if err != nil {
		t.Fatalf("CreateSSOSession: %v", err)
	}
	tok, err := srv.Keys.SignAccessToken(user.ID, "fwpt-portal", sid, "jti_active", user.DisplayName, user.Email, user.Role, 15*time.Minute)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}

	// Active session succeeds on /auth/userinfo and /auth/profile
	for _, ep := range []string{"/auth/userinfo", "/auth/profile"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("active session GET %s want 200, got %d: %s", ep, rec.Code, rec.Body.String())
		}
	}

	// Logout revokes the SSO session
	logoutReq := httptest.NewRequest(http.MethodGet, "/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: ssoCookieName, Value: sid})
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/logout want 200, got %d", logoutRec.Code)
	}

	// Same still-unexpired access token MUST be rejected with 401 on all bearer endpoints!
	protectedCalls := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/auth/userinfo", ""},
		{http.MethodGet, "/auth/profile", ""},
		{http.MethodPost, "/auth/profile", `{"display_name":"Hacked"}`},
		{http.MethodPost, "/auth/change-password", `{"old_password":"SidPass123","new_password":"NewPass123"}`},
		{http.MethodPost, "/auth/delete-account", `{"password":"SidPass123","confirm":"DELETE"}`},
	}
	for _, tc := range protectedCalls {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("revoked sid %s %s want 401, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Legacy/non-session token with empty sid must continue to work gracefully
	legacyTok, err := srv.Keys.SignAccessToken(user.ID, "fwpt-portal", "", "jti_legacy", user.DisplayName, user.Email, user.Role, 15*time.Minute)
	if err != nil {
		t.Fatalf("SignAccessToken empty sid: %v", err)
	}
	legacyReq := httptest.NewRequest(http.MethodGet, "/auth/userinfo", nil)
	legacyReq.Header.Set("Authorization", "Bearer "+legacyTok)
	legacyRec := httptest.NewRecorder()
	handler.ServeHTTP(legacyRec, legacyReq)
	if legacyRec.Code != http.StatusOK {
		t.Fatalf("legacy token with empty sid want 200, got %d: %s", legacyRec.Code, legacyRec.Body.String())
	}
}

func TestHandleDeleteAccount_RequiresExplicitConfirmation(t *testing.T) {
	srv, handler, _ := newTestServer(t)
	ctx := context.Background()

	user, err := srv.Store.RegisterUser(ctx, "del_tester", "DelPass123", "13900003333", "del@fwpt.cn", "Del User", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	sid, err := srv.Store.CreateSSOSession(ctx, user.ID, "127.0.0.1", "TestUA", time.Hour)
	if err != nil {
		t.Fatalf("CreateSSOSession: %v", err)
	}
	tok, err := srv.Keys.SignAccessToken(user.ID, "fwpt-portal", sid, "jti_del", user.DisplayName, user.Email, user.Role, 15*time.Minute)
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}

	// Missing confirm -> 400
	req1 := httptest.NewRequest(http.MethodPost, "/auth/delete-account", strings.NewReader(`{"password":"DelPass123"}`))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("missing confirm want 400, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// Wrong confirm string -> 400
	req2 := httptest.NewRequest(http.MethodPost, "/auth/delete-account", strings.NewReader(`{"password":"DelPass123","confirm":"YES"}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirm want 400, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// Explicit confirm="DELETE" -> 200
	req3 := httptest.NewRequest(http.MethodPost, "/auth/delete-account", strings.NewReader(`{"password":"DelPass123","confirm":"DELETE"}`))
	req3.Header.Set("Authorization", "Bearer "+tok)
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("explicit DELETE confirm want 200, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// Token must now be rejected on subsequent API calls
	afterReq := httptest.NewRequest(http.MethodGet, "/auth/profile", nil)
	afterReq.Header.Set("Authorization", "Bearer "+tok)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted account token want 401, got %d", afterRec.Code)
	}
}

func TestAuthSDK_ServesHardenedScript(t *testing.T) {
	srv := &Server{Issuer: "https://fwpt.cn/auth"}
	handler := srv.Routes()

	req := httptest.NewRequest(http.MethodGet, "/auth/sdk/fwpt-auth-sdk.js", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/sdk/fwpt-auth-sdk.js want 200, got %d", rec.Code)
	}
	js := rec.Body.String()
	for _, needle := range []string{
		"replaceState",
		"configure",
		"authBase",
		"clearPkceStorage",
		"persistRefreshToken",
		"getIdToken",
	} {
		if !strings.Contains(js, needle) {
			t.Errorf("expected hardened fwpt-auth-sdk.js to contain %q", needle)
		}
	}
}
