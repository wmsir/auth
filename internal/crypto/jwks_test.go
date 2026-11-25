package crypto

import (
	"encoding/json"
	"testing"
	"time"
)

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
	if claims.Subject != "usr_oneid_1" || claims.ClientID != "seahorse-web" || claims.SID != "sso_1" {
		t.Fatalf("unexpected claims: %+v", claims)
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
