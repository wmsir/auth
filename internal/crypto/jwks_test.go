package crypto

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func decodeJWTPayload(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt payload: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal jwt payload: %v", err)
	}
	return m
}

func TestKeyManagerSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	km, err := LoadOrCreateKeyManager(dir, "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyManager failed: %v", err)
	}
	var jwks JWKSet
	if err := json.Unmarshal(km.JWKSJSON(), &jwks); err != nil {
		t.Fatalf("unmarshal jwks: %v", err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Alg != "RS256" || jwks.Keys[0].Kid != km.Kid {
		t.Fatalf("unexpected jwks payload: %+v", jwks)
	}

	tok, err := km.SignAccessToken("usr_oneid_1", "seahorse-web", "sso_1", "jti_1", "张三", "a@fwpt.cn", "USER", 15*time.Minute)
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}
	claims, err := km.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.Subject != "usr_oneid_1" || claims.ClientID != "seahorse-web" || claims.SID != "sso_1" || claims.LegacyOneID != 0 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	payloadNoLegacy := decodeJWTPayload(t, tok)
	if _, exists := payloadNoLegacy["legacy_oneid_id"]; exists {
		t.Fatalf("expected legacy_oneid_id to be omitted when zero, got %+v", payloadNoLegacy)
	}

	// Reload from same directory keeps same kid and validates previous token
	km2, err := LoadOrCreateKeyManager(dir, "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if km2.Kid != km.Kid {
		t.Fatalf("kid changed across reload: %s != %s", km2.Kid, km.Kid)
	}
	if _, err := km2.VerifyAccessToken(tok); err != nil {
		t.Fatalf("verify after reload failed: %v", err)
	}
}

func TestAccessTokenLegacyOneIDClaim(t *testing.T) {
	km, err := LoadOrCreateKeyManager(t.TempDir(), "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyManager failed: %v", err)
	}

	tok, err := km.SignAccessToken("usr_oneid_42", "pacer-web", "sso_42", "jti_42", "李四", "li@fwpt.cn", "DEV", 15*time.Minute, 42)
	if err != nil {
		t.Fatalf("SignAccessToken with legacyOneID failed: %v", err)
	}
	claims, err := km.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.LegacyOneID != 42 {
		t.Fatalf("want LegacyOneID=42, got %d", claims.LegacyOneID)
	}
	raw := decodeJWTPayload(t, tok)
	if got, ok := raw["legacy_oneid_id"].(float64); !ok || int64(got) != 42 {
		t.Fatalf("expected JSON claim legacy_oneid_id=42, got %#v", raw["legacy_oneid_id"])
	}
}

func TestIDTokenSignAndVerify(t *testing.T) {
	km, err := LoadOrCreateKeyManager(t.TempDir(), "https://fwpt.cn/auth")
	if err != nil {
		t.Fatalf("LoadOrCreateKeyManager failed: %v", err)
	}

	idTok, err := km.SignIDToken("usr_oneid_30", "xynote-desktop", "王五", "wang@fwpt.cn", 30, 15*time.Minute)
	if err != nil {
		t.Fatalf("SignIDToken failed: %v", err)
	}
	claims, err := km.VerifyIDToken(idTok, "xynote-desktop")
	if err != nil {
		t.Fatalf("VerifyIDToken failed: %v", err)
	}
	if claims.Issuer != "https://fwpt.cn/auth" || claims.Subject != "usr_oneid_30" ||
		claims.Name != "王五" || claims.Email != "wang@fwpt.cn" || claims.LegacyOneID != 30 {
		t.Fatalf("unexpected id_token claims: %+v", claims)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != "xynote-desktop" {
		t.Fatalf("unexpected id_token audience: %+v", claims.Audience)
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil {
		t.Fatalf("expected iat and exp claims in id_token")
	}

	if _, err := km.VerifyIDToken(idTok, "other-client"); err == nil {
		t.Fatalf("expected VerifyIDToken to reject mismatched audience")
	}
}
