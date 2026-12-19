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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// WeChatSession holds the identity returned by WeChat Mini Program jscode2session.
type WeChatSession struct {
	OpenID     string
	UnionID    string
	SessionKey string
}

// WeChatClient abstracts WeChat Mini Program backend APIs for production and tests.
type WeChatClient interface {
	Enabled() bool
	Code2Session(ctx context.Context, code string) (*WeChatSession, error)
	GetWxaCodeUnlimit(ctx context.Context, scene, page string) ([]byte, error)
}

// AlipayIdentity holds the verified identity returned by Alipay OAuth2 OpenAPI.
type AlipayIdentity struct {
	OpenID    string // prefers Alipay open_id, falls back to legacy user_id
	UserID    string
	Nickname  string
	AvatarURL string
}

// AlipayClient abstracts Alipay Website/App OAuth2 APIs for production and tests.
type AlipayClient interface {
	Enabled() bool
	AppID() string
	CallbackURI() string
	AuthorizeURL(redirectURI, state string) string
	ExchangeAuthCode(ctx context.Context, authCode string) (*AlipayIdentity, error)
}

// ----------------------------------------------------------------------------
// Production WeChat Mini Program HTTP Client
// ----------------------------------------------------------------------------

type HTTPWeChatClient struct {
	appID      string
	appSecret  string
	envVersion string
	qrPage     string
	apiBase    string
	httpClient *http.Client

	tokMu     sync.Mutex
	tokValue  string
	tokExpiry time.Time
}

func NewWeChatClientFromEnv() *HTTPWeChatClient {
	appID := strings.TrimSpace(nonEmpty(os.Getenv("WX_MP_APPID"), os.Getenv("WX_APPID")))
	appSecret := strings.TrimSpace(nonEmpty(os.Getenv("WX_MP_APPSECRET"), os.Getenv("WX_APPSECRET")))
	envVer := strings.TrimSpace(os.Getenv("WX_MP_ENV_VERSION"))
	if envVer != "develop" && envVer != "trial" && envVer != "release" {
		envVer = "release"
	}
	qrPage := strings.TrimSpace(os.Getenv("WX_MP_QR_PAGE"))
	if qrPage == "" {
		qrPage = "pages/qr-login/index"
	}
	apiBase := strings.TrimRight(strings.TrimSpace(nonEmpty(os.Getenv("WX_MP_API_BASE"), "https://api.weixin.qq.com")), "/")
	return &HTTPWeChatClient{
		appID:      appID,
		appSecret:  appSecret,
		envVersion: envVer,
		qrPage:     qrPage,
		apiBase:    apiBase,
		httpClient: &http.Client{Timeout: 8 * time.Second},
	}
}

func (c *HTTPWeChatClient) Enabled() bool {
	return c != nil && c.appID != "" && c.appSecret != ""
}

func (c *HTTPWeChatClient) Code2Session(ctx context.Context, code string) (*WeChatSession, error) {
	if !c.Enabled() {
		return nil, errors.New("微信登录未配置")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("缺少微信登录凭证 code")
	}
	u := fmt.Sprintf("%s/sns/jscode2session?appid=%s&secret=%s&js_code=%s&grant_type=authorization_code",
		c.apiBase, url.QueryEscape(c.appID), url.QueryEscape(c.appSecret), url.QueryEscape(code))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("微信认证服务暂不可用，请稍后重试")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	var parsed struct {
		OpenID     string `json:"openid"`
		UnionID    string `json:"unionid"`
		SessionKey string `json:"session_key"`
		ErrCode    int    `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, errors.New("微信认证返回解析失败")
	}
	if parsed.ErrCode != 0 || strings.TrimSpace(parsed.OpenID) == "" {
		return nil, fmt.Errorf("微信登录凭证校验失败 (%d)", parsed.ErrCode)
	}
	return &WeChatSession{
		OpenID:     strings.TrimSpace(parsed.OpenID),
		UnionID:    strings.TrimSpace(parsed.UnionID),
		SessionKey: strings.TrimSpace(parsed.SessionKey),
	}, nil
}

func (c *HTTPWeChatClient) getAccessToken(ctx context.Context, forceRefresh bool) (string, error) {
	c.tokMu.Lock()
	if !forceRefresh && c.tokValue != "" && time.Now().Before(c.tokExpiry) {
		val := c.tokValue
		c.tokMu.Unlock()
		return val, nil
	}
	c.tokMu.Unlock()

	u := fmt.Sprintf("%s/cgi-bin/token?grant_type=client_credential&appid=%s&secret=%s",
		c.apiBase, url.QueryEscape(c.appID), url.QueryEscape(c.appSecret))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		ErrCode     int    `json:"errcode"`
		ErrMsg      string `json:"errmsg"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", errors.New("获取微信访问令牌失败")
	}
	if parsed.ErrCode != 0 || parsed.AccessToken == "" {
		return "", fmt.Errorf("获取微信访问令牌失败 (%d)", parsed.ErrCode)
	}
	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl > 5*time.Minute {
		ttl -= 5 * time.Minute
	} else if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	c.tokMu.Lock()
	c.tokValue = parsed.AccessToken
	c.tokExpiry = time.Now().Add(ttl)
	c.tokMu.Unlock()
	return parsed.AccessToken, nil
}

func (c *HTTPWeChatClient) GetWxaCodeUnlimit(ctx context.Context, scene, page string) ([]byte, error) {
	if !c.Enabled() {
		return nil, errors.New("微信登录未配置")
	}
	if strings.TrimSpace(page) == "" {
		page = c.qrPage
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := c.getAccessToken(ctx, attempt > 0)
		if err != nil {
			return nil, err
		}
		payload, _ := json.Marshal(map[string]any{
			"scene":       scene,
			"page":        page,
			"env_version": c.envVersion,
			"check_path":  false,
			"width":       280,
		})
		u := fmt.Sprintf("%s/wxa/getwxacodeunlimit?access_token=%s", c.apiBase, url.QueryEscape(tok))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "json") || (len(body) > 0 && body[0] == '{') {
			var wxErr struct {
				ErrCode int    `json:"errcode"`
				ErrMsg  string `json:"errmsg"`
			}
			_ = json.Unmarshal(body, &wxErr)
			if attempt == 0 && (wxErr.ErrCode == 40001 || wxErr.ErrCode == 42001) {
				continue
			}
			return nil, fmt.Errorf("生成小程序码失败 (%d)", wxErr.ErrCode)
		}
		if len(body) < 128 {
			return nil, errors.New("生成小程序码返回内容异常")
		}
		return body, nil
	}
	return nil, errors.New("生成小程序码失败")
}

// ----------------------------------------------------------------------------
// Production Alipay OAuth2 OpenAPI HTTP Client (RSA2 / SHA256WithRSA, stdlib)
// ----------------------------------------------------------------------------

type HTTPAlipayClient struct {
	appID       string
	privKey     *rsa.PrivateKey
	alipayPub   *rsa.PublicKey
	gateway     string
	authURL     string
	scope       string
	callbackURI string
	httpClient  *http.Client
}

func loadKeyMaterial(rawEnv, fileEnv string) string {
	if v := strings.TrimSpace(os.Getenv(rawEnv)); v != "" {
		return strings.ReplaceAll(v, `\n`, "\n")
	}
	if p := strings.TrimSpace(os.Getenv(fileEnv)); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

func ParseRSAPrivateKeyFlexible(raw string) (*rsa.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty private key")
	}
	var der []byte
	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, errors.New("invalid PEM private key")
		}
		der = block.Bytes
	} else {
		clean := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, raw)
		b, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("decode base64 private key: %w", err)
		}
		der = b
	}
	if pk8, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if rsaKey, ok := pk8.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, errors.New("PKCS8 key is not RSA")
	}
	if pk1, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return pk1, nil
	}
	return nil, errors.New("unsupported RSA private key format")
}

func ParseRSAPublicKeyFlexible(raw string) (*rsa.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty public key")
	}
	var der []byte
	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, errors.New("invalid PEM public key")
		}
		der = block.Bytes
	} else {
		clean := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, raw)
		b, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("decode base64 public key: %w", err)
		}
		der = b
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rsaPub, ok := pub.(*rsa.PublicKey); ok {
			return rsaPub, nil
		}
		return nil, errors.New("PKIX key is not RSA")
	}
	if pk1, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return pk1, nil
	}
	return nil, errors.New("unsupported RSA public key format")
}

func NewAlipayClientFromEnv(issuer string) *HTTPAlipayClient {
	appID := strings.TrimSpace(os.Getenv("ALIPAY_APP_ID"))
	privRaw := loadKeyMaterial("ALIPAY_PRIVATE_KEY", "ALIPAY_PRIVATE_KEY_FILE")
	pubRaw := loadKeyMaterial("ALIPAY_PUBLIC_KEY", "ALIPAY_PUBLIC_KEY_FILE")
	gateway := strings.TrimSpace(nonEmpty(os.Getenv("ALIPAY_GATEWAY"), "https://openapi.alipay.com/gateway.do"))
	authURL := strings.TrimSpace(nonEmpty(os.Getenv("ALIPAY_AUTH_URL"), "https://openauth.alipay.com/oauth2/publicAppAuthorize.htm"))
	scope := strings.TrimSpace(nonEmpty(os.Getenv("ALIPAY_SCOPE"), "auth_user"))
	cbURI := strings.TrimSpace(nonEmpty(os.Getenv("ALIPAY_REDIRECT_URI"), strings.TrimRight(issuer, "/")+"/alipay/callback"))

	var privKey *rsa.PrivateKey
	if privRaw != "" {
		if k, err := ParseRSAPrivateKeyFlexible(privRaw); err == nil {
			privKey = k
		}
	}
	var pubKey *rsa.PublicKey
	if pubRaw != "" {
		if k, err := ParseRSAPublicKeyFlexible(pubRaw); err == nil {
			pubKey = k
		}
	}
	return &HTTPAlipayClient{
		appID:       appID,
		privKey:     privKey,
		alipayPub:   pubKey,
		gateway:     gateway,
		authURL:     authURL,
		scope:       scope,
		callbackURI: cbURI,
		httpClient:  &http.Client{Timeout: 8 * time.Second},
	}
}

func (c *HTTPAlipayClient) Enabled() bool {
	return c != nil && c.appID != "" && c.privKey != nil && c.alipayPub != nil
}

func (c *HTTPAlipayClient) AppID() string {
	if c == nil {
		return ""
	}
	return c.appID
}

func (c *HTTPAlipayClient) CallbackURI() string {
	if c == nil {
		return ""
	}
	return c.callbackURI
}

func (c *HTTPAlipayClient) AuthorizeURL(redirectURI, state string) string {
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = c.callbackURI
	}
	u, err := url.Parse(c.authURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("app_id", c.appID)
	q.Set("scope", c.scope)
	q.Set("redirect_uri", redirectURI)
	if strings.TrimSpace(state) != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// SignAlipayParams computes an Alipay OpenAPI 2.0 RSA2 (SHA256WithRSA) signature.
func SignAlipayParams(params map[string]string, privKey *rsa.PrivateKey) (string, error) {
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if k == "sign" || strings.TrimSpace(v) == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(k)
		sb.WriteByte('=')
		sb.WriteString(params[k])
	}
	sum := sha256.Sum256([]byte(sb.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// ExtractAlipayResponseSegment extracts the exact raw JSON object substring for a response node
// so RSA2 signature verification matches Alipay's exact canonical signed string.
func ExtractAlipayResponseSegment(raw []byte, nodeKey string) (string, error) {
	needle := `"` + nodeKey + `"`
	idx := bytes.Index(raw, []byte(needle))
	if idx < 0 {
		return "", fmt.Errorf("missing node %s", nodeKey)
	}
	pos := idx + len(needle)
	for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\n' || raw[pos] == ':') {
		pos++
	}
	if pos >= len(raw) || raw[pos] != '{' {
		return "", fmt.Errorf("node %s is not a JSON object", nodeKey)
	}
	start := pos
	depth := 0
	inStr := false
	escaped := false
	for i := start; i < len(raw); i++ {
		ch := raw[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return string(raw[start : i+1]), nil
			}
		}
	}
	return "", errors.New("unterminated JSON object")
}

// VerifyAlipayResponseSignature verifies an Alipay OpenAPI RSA2 response signature (fail-closed).
func VerifyAlipayResponseSignature(raw []byte, nodeKey, sigB64 string, pubKey *rsa.PublicKey) error {
	if pubKey == nil {
		return errors.New("missing alipay public key")
	}
	if strings.TrimSpace(sigB64) == "" {
		return errors.New("missing alipay response signature")
	}
	seg, err := ExtractAlipayResponseSegment(raw, nodeKey)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	sum := sha256.Sum256([]byte(seg))
	return rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, sum[:], sig)
}

var cstZone = time.FixedZone("CST", 8*3600)

func (c *HTTPAlipayClient) callOpenAPI(ctx context.Context, method string, extra map[string]string) ([]byte, error) {
	params := map[string]string{
		"app_id":    c.appID,
		"method":    method,
		"format":    "JSON",
		"charset":   "utf-8",
		"sign_type": "RSA2",
		"timestamp": time.Now().In(cstZone).Format("2006-01-02 15:04:05"),
		"version":   "1.0",
	}
	for k, v := range extra {
		if strings.TrimSpace(v) != "" {
			params[k] = v
		}
	}
	sig, err := SignAlipayParams(params, c.privKey)
	if err != nil {
		return nil, fmt.Errorf("支付宝请求签名失败: %w", err)
	}
	params["sign"] = sig

	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.gateway, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, errors.New("支付宝认证服务暂不可用，请稍后重试")
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 128*1024))
}

func (c *HTTPAlipayClient) ExchangeAuthCode(ctx context.Context, authCode string) (*AlipayIdentity, error) {
	if !c.Enabled() {
		return nil, errors.New("支付宝登录未配置")
	}
	authCode = strings.TrimSpace(authCode)
	if authCode == "" {
		return nil, errors.New("缺少支付宝授权码")
	}
	raw, err := c.callOpenAPI(ctx, "alipay.system.oauth.token", map[string]string{
		"grant_type": "authorization_code",
		"code":       authCode,
	})
	if err != nil {
		return nil, err
	}
	var env struct {
		Resp struct {
			Code        string `json:"code"`
			Msg         string `json:"msg"`
			SubCode     string `json:"sub_code"`
			SubMsg      string `json:"sub_msg"`
			UserID      string `json:"user_id"`
			OpenID      string `json:"open_id"`
			AccessToken string `json:"access_token"`
		} `json:"alipay_system_oauth_token_response"`
		ErrResp struct {
			Code    string `json:"code"`
			Msg     string `json:"msg"`
			SubCode string `json:"sub_code"`
			SubMsg  string `json:"sub_msg"`
		} `json:"error_response"`
		Sign string `json:"sign"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, errors.New("支付宝响应解析失败")
	}
	if env.ErrResp.Code != "" {
		return nil, fmt.Errorf("支付宝授权失败: %s", nonEmpty(env.ErrResp.SubMsg, env.ErrResp.Msg))
	}
	if vErr := VerifyAlipayResponseSignature(raw, "alipay_system_oauth_token_response", env.Sign, c.alipayPub); vErr != nil {
		return nil, errors.New("支付宝返回验签失败")
	}
	if env.Resp.Code != "" && env.Resp.Code != "10000" {
		return nil, fmt.Errorf("支付宝授权失败: %s", nonEmpty(env.Resp.SubMsg, env.Resp.Msg))
	}
	identID := strings.TrimSpace(nonEmpty(env.Resp.OpenID, env.Resp.UserID))
	if identID == "" {
		return nil, errors.New("未能获取支付宝用户身份标识")
	}
	ident := &AlipayIdentity{
		OpenID: identID,
		UserID: strings.TrimSpace(env.Resp.UserID),
	}

	// Best-effort profile lookup when auth_user scope granted an access_token.
	if env.Resp.AccessToken != "" && strings.Contains(c.scope, "auth_user") {
		if uRaw, uErr := c.callOpenAPI(ctx, "alipay.user.info.share", map[string]string{
			"auth_token": env.Resp.AccessToken,
		}); uErr == nil {
			var uEnv struct {
				Resp struct {
					Code     string `json:"code"`
					NickName string `json:"nick_name"`
					Avatar   string `json:"avatar"`
				} `json:"alipay_user_info_share_response"`
				Sign string `json:"sign"`
			}
			if json.Unmarshal(uRaw, &uEnv) == nil && (uEnv.Resp.Code == "" || uEnv.Resp.Code == "10000") {
				if VerifyAlipayResponseSignature(uRaw, "alipay_user_info_share_response", uEnv.Sign, c.alipayPub) == nil {
					ident.Nickname = strings.TrimSpace(uEnv.Resp.NickName)
					ident.AvatarURL = strings.TrimSpace(uEnv.Resp.Avatar)
				}
			}
		}
	}
	return ident, nil
}
