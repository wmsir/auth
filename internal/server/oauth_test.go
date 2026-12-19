package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"fwpt-auth/internal/store"
)

type mockWeChatClient struct {
	enabled  bool
	sessions map[string]*WeChatSession
	qrPNG    []byte
	qrErr    error
}

func (m *mockWeChatClient) Enabled() bool { return m.enabled }
func (m *mockWeChatClient) Code2Session(_ context.Context, code string) (*WeChatSession, error) {
	if s, ok := m.sessions[code]; ok {
		return s, nil
	}
	return nil, errors.New("invalid wechat code")
}
func (m *mockWeChatClient) GetWxaCodeUnlimit(_ context.Context, scene, page string) ([]byte, error) {
	if m.qrErr != nil {
		return nil, m.qrErr
	}
	if len(m.qrPNG) > 0 {
		return m.qrPNG, nil
	}
	return []byte("PNGMOCKDATA_1234567890"), nil
}

type mockAlipayClient struct {
	enabled    bool
	identities map[string]*AlipayIdentity
}

func (m *mockAlipayClient) Enabled() bool     { return m.enabled }
func (m *mockAlipayClient) AppID() string     { return "2026000001" }
func (m *mockAlipayClient) CallbackURI() string { return "https://fwpt.cn/auth/alipay/callback" }
func (m *mockAlipayClient) AuthorizeURL(redirectURI, state string) string {
	return "https://openauth.alipay.com/oauth2/publicAppAuthorize.htm?app_id=2026000001&scope=auth_user&redirect_uri=" +
		url.QueryEscape(redirectURI) + "&state=" + url.QueryEscape(state)
}
func (m *mockAlipayClient) ExchangeAuthCode(_ context.Context, authCode string) (*AlipayIdentity, error) {
	if id, ok := m.identities[authCode]; ok {
		return id, nil
	}
	return nil, errors.New("invalid alipay auth_code")
}

func TestAlipayRSA2_SignVerifyAndKeyParsing(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// Test both PEM PKCS#8 and raw base64 private key parsing
	pkcs8Der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Der})
	if k, err := ParseRSAPrivateKeyFlexible(string(pemBytes)); err != nil || k.N.Cmp(priv.N) != 0 {
		t.Fatalf("ParseRSAPrivateKeyFlexible PEM failed: %v", err)
	}
	rawB64 := base64.StdEncoding.EncodeToString(pkcs8Der)
	if k, err := ParseRSAPrivateKeyFlexible(rawB64); err != nil || k.N.Cmp(priv.N) != 0 {
		t.Fatalf("ParseRSAPrivateKeyFlexible raw base64 failed: %v", err)
	}

	pubDer, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	if pk, err := ParseRSAPublicKeyFlexible(base64.StdEncoding.EncodeToString(pubDer)); err != nil || pk.N.Cmp(priv.N) != 0 {
		t.Fatalf("ParseRSAPublicKeyFlexible raw base64 failed: %v", err)
	}

	// Test SignAlipayParams canonical sorting + RSA2 verify
	params := map[string]string{
		"app_id":     "2026000001",
		"method":     "alipay.system.oauth.token",
		"charset":    "utf-8",
		"sign_type":  "RSA2",
		"timestamp":  "2026-12-19 18:00:00",
		"version":    "1.0",
		"grant_type": "authorization_code",
		"code":       "ali_code_xyz",
		"empty_val":  "",
	}
	sigB64, err := SignAlipayParams(params, priv)
	if err != nil {
		t.Fatalf("SignAlipayParams: %v", err)
	}
	sigBytes, _ := base64.StdEncoding.DecodeString(sigB64)
	canonical := "app_id=2026000001&charset=utf-8&code=ali_code_xyz&grant_type=authorization_code&method=alipay.system.oauth.token&sign_type=RSA2&timestamp=2026-12-19 18:00:00&version=1.0"
	sum := sha256.Sum256([]byte(canonical))
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, sum[:], sigBytes); err != nil {
		t.Fatalf("RSA2 signature did not match expected canonical payload: %v", err)
	}

	// Test Alipay response segment extraction & RSA2 verification
	nodePayload := `{"code":"10000","open_id":"074a1CcTG1LelxKe4xQC0zgNdId0nxi95b5lsNpazWYoCo5","access_token":"authusrB123"}`
	nodeSum := sha256.Sum256([]byte(nodePayload))
	respSig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, nodeSum[:])
	respSigB64 := base64.StdEncoding.EncodeToString(respSig)
	rawJSON := []byte(`{"alipay_system_oauth_token_response":` + nodePayload + `,"sign":"` + respSigB64 + `"}`)

	if err := VerifyAlipayResponseSignature(rawJSON, "alipay_system_oauth_token_response", respSigB64, &priv.PublicKey); err != nil {
		t.Fatalf("VerifyAlipayResponseSignature valid failed: %v", err)
	}
	tampered := bytes.ReplaceAll(rawJSON, []byte("authusrB123"), []byte("hacked_tok!"))
	if err := VerifyAlipayResponseSignature(tampered, "alipay_system_oauth_token_response", respSigB64, &priv.PublicKey); err == nil {
		t.Fatalf("VerifyAlipayResponseSignature must reject tampered payload")
	}
}

func TestWeChatOneToOneLoginBindRegisterAndUnbind(t *testing.T) {
	srv, handler, inst := newTestServer(t)
	ctx := context.Background()

	alice, err := srv.Store.RegisterUser(ctx, "alice_wx", "AlicePass#1", "13900010001", "alice_wx@fwpt.cn", "Alice", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser alice: %v", err)
	}
	inst.SetLegacyOneID(alice.ID, 888)
	_, err = srv.Store.RegisterUser(ctx, "bob_wx", "BobPass#2", "13900010002", "bob_wx@fwpt.cn", "Bob", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser bob: %v", err)
	}

	srv.WeChat = &mockWeChatClient{
		enabled: true,
		sessions: map[string]*WeChatSession{
			"code_alice": {OpenID: "oid_alice", UnionID: "uid_alice"},
			"code_bob":   {OpenID: "oid_bob", UnionID: "uid_bob"},
			"code_elder": {OpenID: "oid_elder", UnionID: "uid_elder"},
		},
	}

	// 1. Unbound WeChat login -> returns bind_ticket (never leaks openid)
	req1 := httptest.NewRequest(http.MethodPost, "/auth/wechat/login", strings.NewReader(`{"code":"code_alice","client_id":"rockvault-app"}`))
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("unbound wechat login want 200, got %d: %s", rec1.Code, rec1.Body.String())
	}
	if strings.Contains(rec1.Body.String(), "oid_alice") {
		t.Fatalf("wechat login response must never expose raw openid")
	}
	var loginUnbound struct {
		Bound      bool   `json:"bound"`
		BindTicket string `json:"bind_ticket"`
	}
	_ = json.Unmarshal(rec1.Body.Bytes(), &loginUnbound)
	if loginUnbound.Bound || loginUnbound.BindTicket == "" {
		t.Fatalf("expected unbound + bind_ticket, got %+v", loginUnbound)
	}

	// 2. Bind ticket + Alice password -> returns OneID RS256 access_token with legacy_oneid_id=888
	bindBody, _ := json.Marshal(map[string]any{
		"bind_ticket": loginUnbound.BindTicket,
		"account":     "alice_wx",
		"password":    "AlicePass#1",
		"client_id":   "rockvault-app",
	})
	req2 := httptest.NewRequest(http.MethodPost, "/auth/wechat/bind", bytes.NewReader(bindBody))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("wechat bind want 200, got %d: %s", rec2.Code, rec2.Body.String())
	}
	var bindResp struct {
		Bound        bool   `json:"bound"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &bindResp)
	if !bindResp.Bound || bindResp.AccessToken == "" || bindResp.RefreshToken == "" {
		t.Fatalf("expected bound + tokens, got %+v", bindResp)
	}
	claims, err := srv.Keys.VerifyAccessToken(bindResp.AccessToken)
	if err != nil || claims.Subject != alice.ID || claims.LegacyOneID != 888 {
		t.Fatalf("unexpected JWT claims after wechat bind: claims=%+v err=%v", claims, err)
	}

	// 3. Subsequent WeChat login is instant 1-tap OneID sign-in
	req3 := httptest.NewRequest(http.MethodPost, "/auth/wechat/login", strings.NewReader(`{"code":"code_alice","client_id":"rockvault-app"}`))
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), `"bound":true`) {
		t.Fatalf("bound wechat login failed: %d %s", rec3.Code, rec3.Body.String())
	}

	// 4. Another WeChat trying to bind to Alice's OneID -> 409 user_already_bound
	req4a := httptest.NewRequest(http.MethodPost, "/auth/wechat/login", strings.NewReader(`{"code":"code_bob"}`))
	rec4a := httptest.NewRecorder()
	handler.ServeHTTP(rec4a, req4a)
	var bobUnbound struct {
		BindTicket string `json:"bind_ticket"`
	}
	_ = json.Unmarshal(rec4a.Body.Bytes(), &bobUnbound)
	conflictBody, _ := json.Marshal(map[string]any{
		"bind_ticket": bobUnbound.BindTicket,
		"account":     "alice_wx",
		"password":    "AlicePass#1",
	})
	req4b := httptest.NewRequest(http.MethodPost, "/auth/wechat/bind", bytes.NewReader(conflictBody))
	rec4b := httptest.NewRecorder()
	handler.ServeHTTP(rec4b, req4b)
	if rec4b.Code != http.StatusConflict {
		t.Fatalf("second WeChat binding to already-bound OneID want 409, got %d: %s", rec4b.Code, rec4b.Body.String())
	}

	// 5. Inspect unified bindings & unbind Alice's WeChat (allowed because Alice has password)
	req5 := httptest.NewRequest(http.MethodGet, "/auth/oauth/bindings", nil)
	req5.Header.Set("Authorization", "Bearer "+bindResp.AccessToken)
	rec5 := httptest.NewRecorder()
	handler.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK || !strings.Contains(rec5.Body.String(), `"wechat_mp":{"`) {
		t.Fatalf("GET /auth/oauth/bindings failed: %d %s", rec5.Code, rec5.Body.String())
	}

	req6 := httptest.NewRequest(http.MethodDelete, "/auth/wechat/binding", nil)
	req6.Header.Set("Authorization", "Bearer "+bindResp.AccessToken)
	rec6 := httptest.NewRecorder()
	handler.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusOK {
		t.Fatalf("DELETE /auth/wechat/binding want 200, got %d: %s", rec6.Code, rec6.Body.String())
	}

	// 6. Quick register via WeChat (elder user) -> unbind must be blocked with 409
	req7a := httptest.NewRequest(http.MethodPost, "/auth/wechat/login", strings.NewReader(`{"code":"code_elder"}`))
	rec7a := httptest.NewRecorder()
	handler.ServeHTTP(rec7a, req7a)
	var elderUnbound struct {
		BindTicket string `json:"bind_ticket"`
	}
	_ = json.Unmarshal(rec7a.Body.Bytes(), &elderUnbound)

	regBody, _ := json.Marshal(map[string]any{
		"bind_ticket":  elderUnbound.BindTicket,
		"display_name": "妈妈手机",
		"client_id":    "rockvault-app",
	})
	req7b := httptest.NewRequest(http.MethodPost, "/auth/wechat/register", bytes.NewReader(regBody))
	rec7b := httptest.NewRecorder()
	handler.ServeHTTP(rec7b, req7b)
	if rec7b.Code != http.StatusOK {
		t.Fatalf("POST /auth/wechat/register want 200, got %d: %s", rec7b.Code, rec7b.Body.String())
	}
	var elderTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec7b.Body.Bytes(), &elderTok)

	req7c := httptest.NewRequest(http.MethodDelete, "/auth/wechat/binding", nil)
	req7c.Header.Set("Authorization", "Bearer "+elderTok.AccessToken)
	rec7c := httptest.NewRecorder()
	handler.ServeHTTP(rec7c, req7c)
	if rec7c.Code != http.StatusConflict {
		t.Fatalf("sole WeChat user unbind want 409, got %d: %s", rec7c.Code, rec7c.Body.String())
	}
}

func TestWebsiteWeChatAndAlipayQRLoginFlows(t *testing.T) {
	srv, handler, _ := newTestServer(t)
	ctx := context.Background()

	user, err := srv.Store.RegisterUser(ctx, "qr_owner", "QrPass#2026", "13899990000", "qr@fwpt.cn", "QR Owner", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	if _, err := srv.Store.BindOAuthStrict(ctx, user.ID, store.ProviderWeChatMP, "oid_qr_wx", "", "OwnerWX", "", "127.0.0.1"); err != nil {
		t.Fatalf("BindOAuthStrict wechat: %v", err)
	}

	srv.WeChat = &mockWeChatClient{
		enabled: true,
		sessions: map[string]*WeChatSession{
			"wx_code_qr": {OpenID: "oid_qr_wx"},
		},
	}
	srv.Alipay = &mockAlipayClient{
		enabled: true,
		identities: map[string]*AlipayIdentity{
			"ali_auth_code_1": {OpenID: "ali_oid_1", Nickname: "支付宝张先生"},
			"ali_auth_code_2": {OpenID: "ali_oid_1", Nickname: "支付宝张先生"},
		},
	}

	// Verify /auth/health & /auth/sdk/fwpt-qr.js
	hRec := httptest.NewRecorder()
	handler.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/auth/health", nil))
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"wechat_mp_enabled":true`) || !strings.Contains(hRec.Body.String(), `"alipay_enabled":true`) {
		t.Fatalf("unexpected /auth/health: %d %s", hRec.Code, hRec.Body.String())
	}
	qrJSRec := httptest.NewRecorder()
	handler.ServeHTTP(qrJSRec, httptest.NewRequest(http.MethodGet, "/auth/sdk/fwpt-qr.js", nil))
	if qrJSRec.Code != http.StatusOK || !strings.Contains(qrJSRec.Body.String(), "FWPTQr") {
		t.Fatalf("GET /auth/sdk/fwpt-qr.js failed: %d", qrJSRec.Code)
	}

	// 1. GET /auth/authorize renders both WeChat and Alipay QR tabs with zero ZgotmplZ
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := pkceS256(verifier)
	redirectURI := "https://fwpt.cn/auth/callback"
	authURL := "/auth/authorize?client_id=fwpt-portal&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&code_challenge=" + url.QueryEscape(challenge) + "&code_challenge_method=S256&state=st1&scope=openid+profile+offline_access"
	authRec := httptest.NewRecorder()
	handler.ServeHTTP(authRec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if authRec.Code != http.StatusOK {
		t.Fatalf("GET /auth/authorize want 200, got %d", authRec.Code)
	}
	html := authRec.Body.String()
	if strings.Contains(html, "ZgotmplZ") || !strings.Contains(html, "tabWeChat") || !strings.Contains(html, "tabAlipay") {
		t.Fatalf("login page missing QR tabs or contains ZgotmplZ")
	}
	csrfCookie := findCookie(authRec.Result().Cookies(), csrfCookieName)
	if csrfCookie == nil {
		t.Fatalf("missing CSRF cookie")
	}

	// ---- Flow A: Website WeChat Mini Program QR Login ----
	createBody, _ := json.Marshal(map[string]any{
		"client_id":      "fwpt-portal",
		"redirect_uri":   redirectURI,
		"state":          "st1",
		"code_challenge": challenge,
		"scope":          "openid profile offline_access",
		"csrf_token":     csrfCookie.Value,
	})
	wxCreateReq := httptest.NewRequest(http.MethodPost, "/auth/wechat/qr/create", bytes.NewReader(createBody))
	wxCreateReq.AddCookie(csrfCookie)
	wxCreateRec := httptest.NewRecorder()
	handler.ServeHTTP(wxCreateRec, wxCreateReq)
	if wxCreateRec.Code != http.StatusOK {
		t.Fatalf("wechat qr create want 200, got %d: %s", wxCreateRec.Code, wxCreateRec.Body.String())
	}
	var wxQR struct {
		Ticket         string `json:"ticket"`
		QRImageDataURL string `json:"qr_image_data_url"`
		QRContent      string `json:"qr_content"`
	}
	_ = json.Unmarshal(wxCreateRec.Body.Bytes(), &wxQR)
	if wxQR.Ticket == "" || !strings.HasPrefix(wxQR.QRImageDataURL, "data:image/png;base64,") || len("t="+wxQR.Ticket) > 32 {
		t.Fatalf("unexpected wechat qr create resp: %+v", wxQR)
	}

	// Scan from Mini Program -> status becomes scanned
	scanReq := httptest.NewRequest(http.MethodPost, "/auth/wechat/qr/scan", strings.NewReader(`{"ticket":"`+wxQR.Ticket+`","code":"wx_code_qr"}`))
	scanRec := httptest.NewRecorder()
	handler.ServeHTTP(scanRec, scanReq)
	if scanRec.Code != http.StatusOK || !strings.Contains(scanRec.Body.String(), `"bound":true`) {
		t.Fatalf("wechat qr scan failed: %d %s", scanRec.Code, scanRec.Body.String())
	}

	// Confirm from Mini Program
	confReq := httptest.NewRequest(http.MethodPost, "/auth/wechat/qr/confirm", strings.NewReader(`{"ticket":"`+wxQR.Ticket+`","action":"confirm","code":"wx_code_qr"}`))
	confRec := httptest.NewRecorder()
	handler.ServeHTTP(confRec, confReq)
	if confRec.Code != http.StatusOK {
		t.Fatalf("wechat qr confirm failed: %d %s", confRec.Code, confRec.Body.String())
	}

	// Browser poll receives confirmed + redirect_to + SSO cookie (and second poll returns expired!)
	stRec1 := httptest.NewRecorder()
	handler.ServeHTTP(stRec1, httptest.NewRequest(http.MethodGet, "/auth/wechat/qr/status?ticket="+url.QueryEscape(wxQR.Ticket), nil))
	if stRec1.Code != http.StatusOK || !strings.Contains(stRec1.Body.String(), `"redirect_to"`) {
		t.Fatalf("wechat qr status confirmed failed: %d %s", stRec1.Code, stRec1.Body.String())
	}
	if findCookie(stRec1.Result().Cookies(), ssoCookieName) == nil {
		t.Fatalf("expected SSO cookie on confirmed QR status")
	}
	stRec2 := httptest.NewRecorder()
	handler.ServeHTTP(stRec2, httptest.NewRequest(http.MethodGet, "/auth/wechat/qr/status?ticket="+url.QueryEscape(wxQR.Ticket), nil))
	if !strings.Contains(stRec2.Body.String(), `"status":"expired"`) {
		t.Fatalf("second poll must observe consumed/expired ticket, got %s", stRec2.Body.String())
	}

	// ---- Flow B: Website Alipay QR Login (Unbound -> 1-to-1 Bind -> Confirmed, then Bound Repeat) ----
	aliCreateReq := httptest.NewRequest(http.MethodPost, "/auth/alipay/qr/create", bytes.NewReader(createBody))
	aliCreateReq.AddCookie(csrfCookie)
	aliCreateRec := httptest.NewRecorder()
	handler.ServeHTTP(aliCreateRec, aliCreateReq)
	if aliCreateRec.Code != http.StatusOK {
		t.Fatalf("alipay qr create want 200, got %d: %s", aliCreateRec.Code, aliCreateRec.Body.String())
	}
	var aliQR struct {
		Ticket    string `json:"ticket"`
		QRContent string `json:"qr_content"`
		DirectURL string `json:"direct_url"`
	}
	_ = json.Unmarshal(aliCreateRec.Body.Bytes(), &aliQR)
	if aliQR.Ticket == "" || !strings.Contains(aliQR.QRContent, "/alipay/qr/go?t=") || aliQR.DirectURL == "" {
		t.Fatalf("unexpected alipay qr create resp: %+v", aliQR)
	}

	// Phone scans QR -> /auth/alipay/qr/go marks scanned & 302s to Alipay
	goRec := httptest.NewRecorder()
	handler.ServeHTTP(goRec, httptest.NewRequest(http.MethodGet, "/auth/alipay/qr/go?t="+url.QueryEscape(aliQR.Ticket), nil))
	if goRec.Code != http.StatusFound || !strings.Contains(goRec.Header().Get("Location"), "openauth.alipay.com") {
		t.Fatalf("alipay qr go want 302 to alipay, got %d loc=%s", goRec.Code, goRec.Header().Get("Location"))
	}
	aliPollScanned := httptest.NewRecorder()
	handler.ServeHTTP(aliPollScanned, httptest.NewRequest(http.MethodGet, "/auth/alipay/qr/status?ticket="+url.QueryEscape(aliQR.Ticket), nil))
	if !strings.Contains(aliPollScanned.Body.String(), `"status":"scanned"`) {
		t.Fatalf("expected alipay status scanned, got %s", aliPollScanned.Body.String())
	}

	// Alipay callback for UNBOUND Alipay -> renders oauth_bind.html with CSRF cookie
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, httptest.NewRequest(http.MethodGet, "/auth/alipay/callback?auth_code=ali_auth_code_1&state=qr_"+url.QueryEscape(aliQR.Ticket), nil))
	if cbRec.Code != http.StatusOK {
		t.Fatalf("alipay unbound callback want 200 bind page, got %d: %s", cbRec.Code, cbRec.Body.String())
	}
	cbHTML := cbRec.Body.String()
	if strings.Contains(cbHTML, "ZgotmplZ") || !strings.Contains(cbHTML, "绑定已有 OneID") {
		t.Fatalf("unexpected oauth_bind.html output")
	}
	bindCSRF := findCookie(cbRec.Result().Cookies(), csrfCookieName)
	if bindCSRF == nil {
		t.Fatalf("expected CSRF cookie from oauth_bind.html")
	}
	// Extract bindTicket from rendered JS
	marker := "bindTicket: \""
	idx := strings.Index(cbHTML, marker)
	if idx < 0 {
		t.Fatalf("bindTicket not embedded in oauth_bind.html")
	}
	rest := cbHTML[idx+len(marker):]
	bindTicket := rest[:strings.Index(rest, `"`)]

	// Phone submits 1-to-1 bind to qr_owner -> binds Alipay AND confirms QR session!
	compBody, _ := json.Marshal(map[string]any{
		"bind_ticket": bindTicket,
		"mode":        "bind",
		"account":     "qr_owner",
		"password":    "QrPass#2026",
		"csrf_token":  bindCSRF.Value,
	})
	compReq := httptest.NewRequest(http.MethodPost, "/auth/oauth/complete-bind", bytes.NewReader(compBody))
	compReq.AddCookie(bindCSRF)
	compRec := httptest.NewRecorder()
	handler.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusOK || !strings.Contains(compRec.Body.String(), `"qr_confirmed":true`) {
		t.Fatalf("complete-bind failed: %d %s", compRec.Code, compRec.Body.String())
	}

	// Browser poll now receives confirmed + redirect_to!
	aliPollDone := httptest.NewRecorder()
	handler.ServeHTTP(aliPollDone, httptest.NewRequest(http.MethodGet, "/auth/alipay/qr/status?ticket="+url.QueryEscape(aliQR.Ticket), nil))
	if aliPollDone.Code != http.StatusOK || !strings.Contains(aliPollDone.Body.String(), `"redirect_to"`) {
		t.Fatalf("alipay qr confirmed poll failed: %d %s", aliPollDone.Code, aliPollDone.Body.String())
	}

	// Second Alipay QR scan -> ALREADY bound -> callback immediately confirms & renders oauth_result.html!
	aliCreateReq2 := httptest.NewRequest(http.MethodPost, "/auth/alipay/qr/create", bytes.NewReader(createBody))
	aliCreateReq2.AddCookie(csrfCookie)
	aliCreateRec2 := httptest.NewRecorder()
	handler.ServeHTTP(aliCreateRec2, aliCreateReq2)
	var aliQR2 struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(aliCreateRec2.Body.Bytes(), &aliQR2)

	cbRec2 := httptest.NewRecorder()
	handler.ServeHTTP(cbRec2, httptest.NewRequest(http.MethodGet, "/auth/alipay/callback?auth_code=ali_auth_code_2&state=qr_"+url.QueryEscape(aliQR2.Ticket), nil))
	if cbRec2.Code != http.StatusOK || strings.Contains(cbRec2.Body.String(), "ZgotmplZ") || !strings.Contains(cbRec2.Body.String(), "支付宝扫码登录成功") {
		t.Fatalf("bound alipay qr callback failed: %d %s", cbRec2.Code, cbRec2.Body.String())
	}
	aliPollDone2 := httptest.NewRecorder()
	handler.ServeHTTP(aliPollDone2, httptest.NewRequest(http.MethodGet, "/auth/alipay/qr/status?ticket="+url.QueryEscape(aliQR2.Ticket), nil))
	if aliPollDone2.Code != http.StatusOK || !strings.Contains(aliPollDone2.Body.String(), `"redirect_to"`) {
		t.Fatalf("second alipay qr confirmed poll failed: %d %s", aliPollDone2.Code, aliPollDone2.Body.String())
	}

	// 3. Direct Portal QR Login (fwpt.cn homepage / product modal without OIDC authorize_id)
	provRec := httptest.NewRecorder()
	handler.ServeHTTP(provRec, httptest.NewRequest(http.MethodGet, "/auth/oauth/providers", nil))
	if provRec.Code != http.StatusOK || !strings.Contains(provRec.Body.String(), `"wechat_mp_enabled":true`) || !strings.Contains(provRec.Body.String(), `"alipay_enabled":true`) {
		t.Fatalf("providers endpoint failed: %d %s", provRec.Code, provRec.Body.String())
	}

	pAliBody := []byte(`{"provider":"alipay","client_id":"fwpt-portal","redirect_uri":"/"}`)
	pAliRec := httptest.NewRecorder()
	handler.ServeHTTP(pAliRec, httptest.NewRequest(http.MethodPost, "/auth/portal/qr/create", bytes.NewReader(pAliBody)))
	if pAliRec.Code != http.StatusOK {
		t.Fatalf("portal alipay qr create failed: %d %s", pAliRec.Code, pAliRec.Body.String())
	}
	var pAliQR struct {
		Ticket    string `json:"ticket"`
		QRContent string `json:"qr_content"`
		DirectURL string `json:"direct_url"`
	}
	_ = json.Unmarshal(pAliRec.Body.Bytes(), &pAliQR)
	if pAliQR.Ticket == "" || !strings.Contains(pAliQR.QRContent, "/alipay/qr/go?t=") || pAliQR.DirectURL == "" {
		t.Fatalf("invalid portal alipay qr resp: %+v", pAliQR)
	}
	// Phone confirms via Alipay callback -> browser poll returns direct OneID JWT + user!
	pCbRec := httptest.NewRecorder()
	handler.ServeHTTP(pCbRec, httptest.NewRequest(http.MethodGet, "/auth/alipay/callback?auth_code=ali_auth_code_2&state=qr_"+url.QueryEscape(pAliQR.Ticket), nil))
	if pCbRec.Code != http.StatusOK {
		t.Fatalf("portal alipay callback failed: %d %s", pCbRec.Code, pCbRec.Body.String())
	}
	pPollRec := httptest.NewRecorder()
	handler.ServeHTTP(pPollRec, httptest.NewRequest(http.MethodGet, "/auth/portal/qr/status?provider=alipay&ticket="+url.QueryEscape(pAliQR.Ticket), nil))
	if pPollRec.Code != http.StatusOK || !strings.Contains(pPollRec.Body.String(), `"access_token"`) || !strings.Contains(pPollRec.Body.String(), `"status":"confirmed"`) {
		t.Fatalf("portal alipay poll failed: %d %s", pPollRec.Code, pPollRec.Body.String())
	}
	// Re-poll after consume must be expired (one-time)
	pPollAgain := httptest.NewRecorder()
	handler.ServeHTTP(pPollAgain, httptest.NewRequest(http.MethodGet, "/auth/portal/qr/status?provider=alipay&ticket="+url.QueryEscape(pAliQR.Ticket), nil))
	if !strings.Contains(pPollAgain.Body.String(), `"status":"expired"`) {
		t.Fatalf("expected portal alipay ticket expired after consume, got %s", pPollAgain.Body.String())
	}

	// Portal WeChat MP QR create -> scan/confirm -> poll returns direct OneID JWT!
	pWxBody := []byte(`{"provider":"wechat_mp","client_id":"fwpt-portal"}`)
	pWxRec := httptest.NewRecorder()
	handler.ServeHTTP(pWxRec, httptest.NewRequest(http.MethodPost, "/auth/portal/qr/create", bytes.NewReader(pWxBody)))
	if pWxRec.Code != http.StatusOK || !strings.Contains(pWxRec.Body.String(), `"qr_image_data_url"`) {
		t.Fatalf("portal wechat qr create failed: %d %s", pWxRec.Code, pWxRec.Body.String())
	}
	var pWxQR struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(pWxRec.Body.Bytes(), &pWxQR)
	pWxConfBody, _ := json.Marshal(map[string]any{"ticket": pWxQR.Ticket, "action": "confirm"})
	pWxConfReq := httptest.NewRequest(http.MethodPost, "/auth/wechat/qr/confirm", bytes.NewReader(pWxConfBody))
	pWxConfReq.Header.Set("Authorization", "Bearer "+wxTok)
	pWxConfRec := httptest.NewRecorder()
	handler.ServeHTTP(pWxConfRec, pWxConfReq)
	if pWxConfRec.Code != http.StatusOK {
		t.Fatalf("portal wechat qr confirm failed: %d %s", pWxConfRec.Code, pWxConfRec.Body.String())
	}
	pWxPollRec := httptest.NewRecorder()
	handler.ServeHTTP(pWxPollRec, httptest.NewRequest(http.MethodGet, "/auth/portal/qr/status?provider=wechat_mp&ticket="+url.QueryEscape(pWxQR.Ticket), nil))
	if pWxPollRec.Code != http.StatusOK || !strings.Contains(pWxPollRec.Body.String(), `"access_token"`) {
		t.Fatalf("portal wechat poll failed: %d %s", pWxPollRec.Code, pWxPollRec.Body.String())
	}
}
