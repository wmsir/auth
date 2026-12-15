package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminRoutesRequireAuth(t *testing.T) {
	srv := &Server{
		Issuer: "https://fwpt.cn/auth",
		LegacyAdminVerifier: func(ctx context.Context, token string) (string, bool) {
			return "", false
		},
	}
	h := srv.Routes()

	endpoints := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/auth/admin/users"},
		{http.MethodGet, "/auth/admin/users/detail?key=1"},
		{http.MethodPost, "/auth/admin/users/batch"},
		{http.MethodGet, "/auth/admin/sessions"},
		{http.MethodGet, "/auth/admin/clients"},
		{http.MethodGet, "/auth/admin/security-events"},
	}

	for _, ep := range endpoints {
		// No Authorization header -> 401
		req := httptest.NewRequest(ep.method, ep.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without token: want 401, got %d", ep.method, ep.path, rec.Code)
		}

		// Invalid Bearer token -> 403
		req2 := httptest.NewRequest(ep.method, ep.path, nil)
		req2.Header.Set("Authorization", "Bearer invalid_non_admin_token_123456")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Errorf("%s %s invalid token: want 403, got %d", ep.method, ep.path, rec2.Code)
		}
	}
}

func TestIsAdminRole(t *testing.T) {
	for _, okRole := range []string{"ADMIN", "SUPER_ADMIN", "admin", `["ADMIN","DEV"]`} {
		if !isAdminRole(okRole) {
			t.Errorf("expected %q to be admin role", okRole)
		}
	}
	for _, badRole := range []string{"", "USER", "DEV", "DBA", "TECHNICIAN"} {
		if isAdminRole(badRole) {
			t.Errorf("expected %q NOT to be admin role", badRole)
		}
	}
}
