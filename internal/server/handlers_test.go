package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
