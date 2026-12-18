package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type JWKSet struct {
	Keys []JWK `json:"keys"`
}

type AccessClaims struct {
	ClientID    string `json:"client_id"`
	SID         string `json:"sid"`
	Name        string `json:"name,omitempty"`
	Email       string `json:"email,omitempty"`
	Role        string `json:"role,omitempty"`
	AuthLvl     string `json:"auth_level,omitempty"`
	LegacyOneID int64  `json:"legacy_oneid_id,omitempty"`
	jwt.RegisteredClaims
}

type IDTokenClaims struct {
	Name        string `json:"name,omitempty"`
	Email       string `json:"email,omitempty"`
	LegacyOneID int64  `json:"legacy_oneid_id,omitempty"`
	jwt.RegisteredClaims
}

type KeyManager struct {
	Issuer     string
	Kid        string
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	jwksJSON   []byte
}

func LoadOrCreateKeyManager(keyDir, issuer string) (*KeyManager, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir keyDir: %w", err)
	}
	privPath := filepath.Join(keyDir, "rsa_current.pem")
	var priv *rsa.PrivateKey
	if raw, err := os.ReadFile(privPath); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("invalid PEM block in rsa_current.pem")
		}
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			kAny, err8 := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err8 != nil {
				return nil, fmt.Errorf("parse private key: %w", err)
			}
			rsaKey, ok := kAny.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("non-RSA private key")
			}
			priv = rsaKey
		} else {
			priv = parsed
		}
	} else if errors.Is(err, os.ErrNotExist) {
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate rsa key: %w", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(priv),
		})
		if err := os.WriteFile(privPath, pemBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write private key: %w", err)
		}
	} else {
		return nil, fmt.Errorf("read private key: %w", err)
	}

	derPub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(derPub)
	kid := "fwpt-" + base64.RawURLEncoding.EncodeToString(sum[:8])

	nBytes := priv.PublicKey.N.Bytes()
	eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
	jwks := JWKSet{
		Keys: []JWK{{
			Kty: "RSA",
			Use: "sig",
			Alg: "RS256",
			Kid: kid,
			N:   base64.RawURLEncoding.EncodeToString(nBytes),
			E:   base64.RawURLEncoding.EncodeToString(eBytes),
		}},
	}
	jwksBytes, err := json.Marshal(jwks)
	if err != nil {
		return nil, err
	}

	return &KeyManager{
		Issuer:     strings.TrimRight(issuer, "/"),
		Kid:        kid,
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
		jwksJSON:   jwksBytes,
	}, nil
}

func (km *KeyManager) JWKSJSON() []byte {
	return km.jwksJSON
}

func (km *KeyManager) SignAccessToken(sub, clientID, sid, jti, name, email, role string, ttl time.Duration, legacyOneID ...int64) (string, error) {
	now := time.Now()
	var lid int64
	if len(legacyOneID) > 0 && legacyOneID[0] > 0 {
		lid = legacyOneID[0]
	}
	claims := AccessClaims{
		ClientID:    clientID,
		SID:         sid,
		Name:        name,
		Email:       email,
		Role:        role,
		AuthLvl:     "pwd",
		LegacyOneID: lid,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    km.Issuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{clientID, "fwpt-all"},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = km.Kid
	return tok.SignedString(km.PrivateKey)
}

func (km *KeyManager) SignIDToken(sub, clientID, name, email string, legacyOneID int64, ttl time.Duration) (string, error) {
	now := time.Now()
	var lid int64
	if legacyOneID > 0 {
		lid = legacyOneID
	}
	claims := IDTokenClaims{
		Name:        name,
		Email:       email,
		LegacyOneID: lid,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    km.Issuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{clientID},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = km.Kid
	return tok.SignedString(km.PrivateKey)
}

func (km *KeyManager) VerifyIDToken(tokenStr, expectedAudience string) (*IDTokenClaims, error) {
	claims := &IDTokenClaims{}
	opts := []jwt.ParserOption{
		jwt.WithIssuer(km.Issuer),
		jwt.WithLeeway(10 * time.Second),
	}
	if strings.TrimSpace(expectedAudience) != "" {
		opts = append(opts, jwt.WithAudience(strings.TrimSpace(expectedAudience)))
	}
	parsed, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("unexpected alg: %v", t.Header["alg"])
		}
		return km.PublicKey, nil
	}, opts...)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("invalid id_token: %w", err)
	}
	return claims, nil
}

func (km *KeyManager) VerifyAccessToken(tokenStr string) (*AccessClaims, error) {
	claims := &AccessClaims{}
	parsed, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("unexpected alg: %v", t.Header["alg"])
		}
		return km.PublicKey, nil
	}, jwt.WithIssuer(km.Issuer), jwt.WithLeeway(10*time.Second))
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("invalid token: %w", err)
	}
	return claims, nil
}
