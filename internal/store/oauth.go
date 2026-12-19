package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	authcrypto "fwpt-auth/internal/crypto"
)

const (
	ProviderWeChatMP = "wechat_mp"
	ProviderAlipay   = "alipay"
)

var (
	ErrOAuthAlreadyBound        = errors.New("该第三方账号已绑定其他 OneID 通行证，无法重复绑定")
	ErrUserAlreadyBoundProvider = errors.New("当前 OneID 通行证已绑定其他同类型账号，请先解绑后再更换")
	ErrOAuthNotBound            = errors.New("尚未绑定该第三方账号")
	ErrCannotUnbindLastLogin    = errors.New("无法解绑唯一的登录方式，请先设置账号密码或绑定其他登录方式")
	ErrTicketInvalid            = errors.New("操作票据无效或已过期，请重新扫码或重试")
)

type OAuthBinding struct {
	ID        int64     `json:"id"`
	UserID    string    `json:"user_id"`
	Provider  string    `json:"provider"`
	OpenID    string    `json:"-"`
	UnionID   string    `json:"-"`
	Nickname  string    `json:"nickname"`
	AvatarURL string    `json:"avatar_url"`
	CreatedAt time.Time `json:"created_at"`
}

type OAuthBindTicket struct {
	Ticket        string    `json:"ticket"`
	Provider      string    `json:"provider"`
	OpenID        string    `json:"openid"`
	UnionID       string    `json:"unionid,omitempty"`
	Nickname      string    `json:"nickname,omitempty"`
	AvatarURL     string    `json:"avatar_url,omitempty"`
	QRTicket      string    `json:"qr_ticket,omitempty"`
	ClientID      string    `json:"client_id,omitempty"`
	RedirectURI   string    `json:"redirect_uri,omitempty"`
	State         string    `json:"state,omitempty"`
	CodeChallenge string    `json:"code_challenge,omitempty"`
	Scope         string    `json:"scope,omitempty"`
	ExpiresAt     time.Time `json:"expires_at"`
}

const (
	QRStatusPending   = "pending"
	QRStatusScanned   = "scanned"
	QRStatusConfirmed = "confirmed"
	QRStatusCanceled  = "canceled"
)

type OAuthQRSession struct {
	Ticket            string    `json:"ticket"`
	Provider          string    `json:"provider"`
	ClientID          string    `json:"client_id"`
	RedirectURI       string    `json:"redirect_uri"`
	State             string    `json:"state"`
	CodeChallenge     string    `json:"code_challenge"`
	Scope             string    `json:"scope"`
	AppName           string    `json:"app_name"`
	ClientIP          string    `json:"client_ip"`
	Status            string    `json:"status"`
	UserID            string    `json:"user_id,omitempty"`
	DirectWebOnly     bool      `json:"direct_web_only,omitempty"`
	DirectPortalToken bool      `json:"direct_portal_token,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func IsValidOAuthProvider(provider string) bool {
	return provider == ProviderWeChatMP || provider == ProviderAlipay
}

func (s *Store) GetOAuthBindingByOpenID(ctx context.Context, provider, openid string) (*OAuthBinding, *AuthUser, error) {
	provider = strings.TrimSpace(provider)
	openid = strings.TrimSpace(openid)
	if !IsValidOAuthProvider(provider) || openid == "" {
		return nil, nil, ErrOAuthNotBound
	}
	var b OAuthBinding
	var unionID sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, provider, openid, unionid, nickname, avatar_url, created_at
		 FROM auth_oauth_binding
		 WHERE provider = ? AND openid = ?`,
		provider, openid,
	).Scan(&b.ID, &b.UserID, &b.Provider, &b.OpenID, &unionID, &b.Nickname, &b.AvatarURL, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrOAuthNotBound
	}
	if err != nil {
		return nil, nil, err
	}
	if unionID.Valid {
		b.UnionID = unionID.String
	}
	u, err := s.GetUserByID(ctx, b.UserID)
	if err != nil {
		return nil, nil, err
	}
	if u.Status != 1 {
		return &b, u, ErrAccountDisabled
	}
	return &b, u, nil
}

func (s *Store) GetOAuthBindingByUser(ctx context.Context, userID, provider string) (*OAuthBinding, error) {
	userID = strings.TrimSpace(userID)
	provider = strings.TrimSpace(provider)
	if userID == "" || !IsValidOAuthProvider(provider) {
		return nil, ErrOAuthNotBound
	}
	var b OAuthBinding
	var unionID sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, provider, openid, unionid, nickname, avatar_url, created_at
		 FROM auth_oauth_binding
		 WHERE user_id = ? AND provider = ?`,
		userID, provider,
	).Scan(&b.ID, &b.UserID, &b.Provider, &b.OpenID, &unionID, &b.Nickname, &b.AvatarURL, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOAuthNotBound
	}
	if err != nil {
		return nil, err
	}
	if unionID.Valid {
		b.UnionID = unionID.String
	}
	return &b, nil
}

func (s *Store) ListOAuthBindingsByUser(ctx context.Context, userID string) ([]OAuthBinding, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, provider, openid, unionid, nickname, avatar_url, created_at
		 FROM auth_oauth_binding
		 WHERE user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OAuthBinding, 0, 2)
	for rows.Next() {
		var b OAuthBinding
		var unionID sql.NullString
		if err := rows.Scan(&b.ID, &b.UserID, &b.Provider, &b.OpenID, &unionID, &b.Nickname, &b.AvatarURL, &b.CreatedAt); err != nil {
			return nil, err
		}
		if unionID.Valid {
			b.UnionID = unionID.String
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// BindOAuthStrict enforces a strict 1-to-1 binding between (provider, openid) and (user_id, provider).
// It never silently overwrites an existing binding to another user or another third-party identity.
func (s *Store) BindOAuthStrict(ctx context.Context, userID, provider, openid, unionid, nickname, avatarURL, ip string) (*OAuthBinding, error) {
	userID = strings.TrimSpace(userID)
	provider = strings.TrimSpace(provider)
	openid = strings.TrimSpace(openid)
	unionid = strings.TrimSpace(unionid)
	nickname = trimRunes(strings.TrimSpace(nickname), 64)
	avatarURL = strings.TrimSpace(avatarURL)
	if len(avatarURL) > 500 {
		avatarURL = avatarURL[:500]
	}
	if userID == "" || !IsValidOAuthProvider(provider) || openid == "" {
		return nil, errors.New("绑定参数不完整")
	}

	u, err := s.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u.Status != 1 {
		return nil, ErrAccountDisabled
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Check whether this third-party openid is already bound
	var existingOwner string
	var existingID int64
	qErr := tx.QueryRowContext(ctx,
		`SELECT id, user_id FROM auth_oauth_binding WHERE provider = ? AND openid = ? LIMIT 1`,
		provider, openid,
	).Scan(&existingID, &existingOwner)
	if qErr == nil {
		if existingOwner != userID {
			return nil, ErrOAuthAlreadyBound
		}
		// Idempotent bind to the exact same OneID user: refresh metadata if provided
		if nickname != "" || unionid != "" || avatarURL != "" {
			_, _ = tx.ExecContext(ctx,
				`UPDATE auth_oauth_binding SET unionid = COALESCE(NULLIF(?, ''), unionid), nickname = COALESCE(NULLIF(?, ''), nickname), avatar_url = COALESCE(NULLIF(?, ''), avatar_url) WHERE id = ?`,
				unionid, nickname, avatarURL, existingID,
			)
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return s.GetOAuthBindingByUser(ctx, userID, provider)
	}
	if !errors.Is(qErr, sql.ErrNoRows) {
		return nil, qErr
	}

	// 2. Check whether this OneID user already has another binding for the same provider
	var existingOpenID string
	uErr := tx.QueryRowContext(ctx,
		`SELECT openid FROM auth_oauth_binding WHERE user_id = ? AND provider = ? LIMIT 1`,
		userID, provider,
	).Scan(&existingOpenID)
	if uErr == nil && existingOpenID != "" {
		return nil, ErrUserAlreadyBoundProvider
	}
	if uErr != nil && !errors.Is(uErr, sql.ErrNoRows) {
		return nil, uErr
	}

	// 3. Insert strict 1-to-1 binding
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_oauth_binding (user_id, provider, openid, unionid, nickname, avatar_url) VALUES (?, ?, ?, ?, ?, ?)`,
		userID, provider, openid, nullIfEmpty(unionid), nickname, avatarURL,
	); err != nil {
		if strings.Contains(err.Error(), "Duplicate") {
			if strings.Contains(err.Error(), "uk_oauth_user_provider") {
				return nil, ErrUserAlreadyBoundProvider
			}
			return nil, ErrOAuthAlreadyBound
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	s.RecordAudit(ctx, userID, "", "OAUTH_BIND", ip, "SUCCESS", "provider="+provider)
	return s.GetOAuthBindingByUser(ctx, userID, provider)
}

// RegisterUserWithOAuth atomically creates a new standard OneID user and a 1-to-1 OAuth binding.
func (s *Store) RegisterUserWithOAuth(ctx context.Context, provider, openid, unionid, displayName, avatarURL, ip string) (*AuthUser, *OAuthBinding, error) {
	provider = strings.TrimSpace(provider)
	openid = strings.TrimSpace(openid)
	unionid = strings.TrimSpace(unionid)
	if !IsValidOAuthProvider(provider) || openid == "" {
		return nil, nil, errors.New("注册参数不完整")
	}
	if strings.TrimSpace(ip) != "" {
		if err := s.checkAndBumpFailure("reg:ip:"+strings.TrimSpace(ip), false); err != nil {
			return nil, nil, err
		}
	}

	dname := trimRunes(strings.TrimSpace(displayName), 64)
	if dname == "" {
		if provider == ProviderAlipay {
			dname = "支付宝用户"
		} else {
			dname = "微信用户"
		}
	}
	avatarURL = strings.TrimSpace(avatarURL)
	if len(avatarURL) > 500 {
		avatarURL = avatarURL[:500]
	}

	uid := "usr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:20]

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingOwner string
	qErr := tx.QueryRowContext(ctx,
		`SELECT user_id FROM auth_oauth_binding WHERE provider = ? AND openid = ? LIMIT 1`,
		provider, openid,
	).Scan(&existingOwner)
	if qErr == nil && existingOwner != "" {
		return nil, nil, ErrOAuthAlreadyBound
	}
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return nil, nil, qErr
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_user (id, display_name, email, phone, role_code, status) VALUES (?, ?, ?, ?, 'USER', 1)`,
		uid, dname, nil, nil,
	); err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_oauth_binding (user_id, provider, openid, unionid, nickname, avatar_url) VALUES (?, ?, ?, ?, ?, ?)`,
		uid, provider, openid, nullIfEmpty(unionid), dname, avatarURL,
	); err != nil {
		if strings.Contains(err.Error(), "Duplicate") {
			return nil, nil, ErrOAuthAlreadyBound
		}
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}

	// Best-effort mirror to OneID 1.0 (huiqitong_erp.sys_user) with an unguessable random secret
	// so legacy_oneid_id is populated for RockVault / Portal / Pacer / XyNote consistency.
	var legacyIDPtr *int64
	if randPass, rErr := authcrypto.RandomURLSafe(24); rErr == nil {
		if bHash, bErr := authcrypto.HashBcrypt(randPass); bErr == nil {
			prefix := "wx_"
			if provider == ProviderAlipay {
				prefix = "ali_"
			}
			mirrorUname := prefix + strings.TrimPrefix(uid, "usr_")
			res, mErr := s.db.ExecContext(ctx, `
				INSERT IGNORE INTO huiqitong_erp.sys_user
					(tenant_id, username, password_hash, password_cipher, real_name, email, phone, role, status, email_verified, phone_verified, created_at)
				VALUES ('1', ?, ?, ?, ?, NULL, NULL, 'USER', 1, 0, 0, NOW())
			`, mirrorUname, bHash, bHash, dname)
			if mErr == nil {
				if lid, lErr := res.LastInsertId(); lErr == nil && lid > 0 {
					_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET legacy_oneid_id = ? WHERE id = ? AND legacy_oneid_id IS NULL`, lid, uid)
					legacyIDPtr = &lid
				}
			}
		}
	}

	s.RecordAudit(ctx, uid, "", "OAUTH_REGISTER", ip, "SUCCESS", "provider="+provider)
	binding, _ := s.GetOAuthBindingByUser(ctx, uid, provider)
	user := &AuthUser{
		ID:          uid,
		LegacyOneID: legacyIDPtr,
		DisplayName: dname,
		Role:        "USER",
		Status:      1,
	}
	return user, binding, nil
}

// UnbindOAuthStrict safely removes a 1-to-1 OAuth binding, refusing if it is the user's sole login method.
func (s *Store) UnbindOAuthStrict(ctx context.Context, userID, provider, ip string) error {
	userID = strings.TrimSpace(userID)
	provider = strings.TrimSpace(provider)
	if userID == "" || !IsValidOAuthProvider(provider) {
		return ErrOAuthNotBound
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var bindingID int64
	qErr := tx.QueryRowContext(ctx,
		`SELECT id FROM auth_oauth_binding WHERE user_id = ? AND provider = ? LIMIT 1`,
		userID, provider,
	).Scan(&bindingID)
	if errors.Is(qErr, sql.ErrNoRows) {
		return ErrOAuthNotBound
	}
	if qErr != nil {
		return qErr
	}

	// Orphan-account guard: user must retain either a password credential or another OAuth binding.
	var pwdCount int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM auth_credential WHERE user_id = ? AND secret_hash <> ''`,
		userID,
	).Scan(&pwdCount); err != nil {
		return err
	}
	var otherOAuthCount int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM auth_oauth_binding WHERE user_id = ? AND provider <> ?`,
		userID, provider,
	).Scan(&otherOAuthCount); err != nil {
		return err
	}
	if pwdCount+otherOAuthCount == 0 {
		return ErrCannotUnbindLastLogin
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_oauth_binding WHERE user_id = ? AND provider = ?`,
		userID, provider,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.RecordAudit(ctx, userID, "", "OAUTH_UNBIND", ip, "SUCCESS", "provider="+provider)
	return nil
}

// ----------------------------------------------------------------------------
// Ephemeral Bind Tickets & QR Login Sessions (Redis with in-memory fallback)
// ----------------------------------------------------------------------------

func (s *Store) SaveOAuthBindTicket(ctx context.Context, entry OAuthBindTicket) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	ttl := time.Until(entry.ExpiresAt)
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if s.rdb != nil {
		if err := s.rdb.Set(ctx, "auth:obind:"+entry.Ticket, string(raw), ttl).Err(); err == nil {
			return nil
		}
	}
	s.mu.Lock()
	if len(s.memBindTickets) > 1000 {
		now := time.Now()
		for k, v := range s.memBindTickets {
			if now.After(v.ExpiresAt) {
				delete(s.memBindTickets, k)
			}
		}
	}
	s.memBindTickets[entry.Ticket] = entry
	s.mu.Unlock()
	return nil
}

func (s *Store) PeekOAuthBindTicket(ctx context.Context, ticket string) (*OAuthBindTicket, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		val, err := s.rdb.Get(ctx, "auth:obind:"+ticket).Result()
		if err == nil && val != "" {
			var e OAuthBindTicket
			if json.Unmarshal([]byte(val), &e) == nil && time.Now().Before(e.ExpiresAt) {
				return &e, nil
			}
			return nil, ErrTicketInvalid
		}
	}
	s.mu.RLock()
	e, ok := s.memBindTickets[ticket]
	s.mu.RUnlock()
	if !ok || time.Now().After(e.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	cp := e
	return &cp, nil
}

func (s *Store) ConsumeOAuthBindTicket(ctx context.Context, ticket string) (*OAuthBindTicket, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		val, err := s.rdb.GetDel(ctx, "auth:obind:"+ticket).Result()
		if err == nil && val != "" {
			var e OAuthBindTicket
			if json.Unmarshal([]byte(val), &e) == nil && time.Now().Before(e.ExpiresAt) {
				return &e, nil
			}
			return nil, ErrTicketInvalid
		}
	}
	s.mu.Lock()
	e, ok := s.memBindTickets[ticket]
	if ok {
		delete(s.memBindTickets, ticket)
	}
	s.mu.Unlock()
	if !ok || time.Now().After(e.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	cp := e
	return &cp, nil
}

func (s *Store) CreateOAuthQRSession(ctx context.Context, sess OAuthQRSession) error {
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	ttl := time.Until(sess.ExpiresAt)
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	if s.rdb != nil {
		if err := s.rdb.Set(ctx, "auth:oqr:"+sess.Ticket, string(raw), ttl).Err(); err == nil {
			return nil
		}
	}
	s.mu.Lock()
	if len(s.memQRSessions) > 2000 {
		now := time.Now()
		for k, v := range s.memQRSessions {
			if now.After(v.ExpiresAt) {
				delete(s.memQRSessions, k)
			}
		}
	}
	s.memQRSessions[sess.Ticket] = sess
	s.mu.Unlock()
	return nil
}

func (s *Store) GetOAuthQRSession(ctx context.Context, ticket string) (*OAuthQRSession, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		val, err := s.rdb.Get(ctx, "auth:oqr:"+ticket).Result()
		if err == nil && val != "" {
			var e OAuthQRSession
			if json.Unmarshal([]byte(val), &e) == nil && time.Now().Before(e.ExpiresAt) {
				return &e, nil
			}
			return nil, ErrTicketInvalid
		}
	}
	s.mu.RLock()
	e, ok := s.memQRSessions[ticket]
	s.mu.RUnlock()
	if !ok || time.Now().After(e.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	cp := e
	return &cp, nil
}

func (s *Store) UpdateOAuthQRSession(ctx context.Context, ticket string, mutate func(*OAuthQRSession) error) (*OAuthQRSession, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		key := "auth:oqr:" + ticket
		val, err := s.rdb.Get(ctx, key).Result()
		if err == nil && val != "" {
			var sess OAuthQRSession
			if json.Unmarshal([]byte(val), &sess) != nil || time.Now().After(sess.ExpiresAt) {
				return nil, ErrTicketInvalid
			}
			if err := mutate(&sess); err != nil {
				return nil, err
			}
			ttl := time.Until(sess.ExpiresAt)
			if ttl < 5*time.Second {
				ttl = 5 * time.Second
			}
			raw, mErr := json.Marshal(sess)
			if mErr != nil {
				return nil, mErr
			}
			if err := s.rdb.Set(ctx, key, string(raw), ttl).Err(); err != nil {
				return nil, err
			}
			return &sess, nil
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.memQRSessions[ticket]
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	if err := mutate(&sess); err != nil {
		return nil, err
	}
	s.memQRSessions[ticket] = sess
	cp := sess
	return &cp, nil
}

// ConsumeConfirmedOAuthQRSession atomically consumes a confirmed QR session once so
// parallel browser polling requests can never double-issue authorization codes.
func (s *Store) ConsumeConfirmedOAuthQRSession(ctx context.Context, ticket string) (*OAuthQRSession, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		key := "auth:oqr:" + ticket
		val, err := s.rdb.Get(ctx, key).Result()
		if err == nil && val != "" {
			var sess OAuthQRSession
			if json.Unmarshal([]byte(val), &sess) != nil || time.Now().After(sess.ExpiresAt) {
				return nil, ErrTicketInvalid
			}
			if sess.Status != QRStatusConfirmed || sess.UserID == "" {
				return nil, fmt.Errorf("qr session not confirmed")
			}
			delVal, delErr := s.rdb.GetDel(ctx, key).Result()
			if delErr != nil || delVal == "" {
				return nil, ErrTicketInvalid
			}
			var finalSess OAuthQRSession
			if json.Unmarshal([]byte(delVal), &finalSess) != nil {
				return nil, ErrTicketInvalid
			}
			return &finalSess, nil
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.memQRSessions[ticket]
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	if sess.Status != QRStatusConfirmed || sess.UserID == "" {
		return nil, fmt.Errorf("qr session not confirmed")
	}
	delete(s.memQRSessions, ticket)
	cp := sess
	return &cp, nil
}

func (s *Store) ConsumeDirectWebOAuthSession(ctx context.Context, ticket string) (*OAuthQRSession, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, ErrTicketInvalid
	}
	if s.rdb != nil {
		val, err := s.rdb.GetDel(ctx, "auth:oqr:"+ticket).Result()
		if err == nil && val != "" {
			var sess OAuthQRSession
			if json.Unmarshal([]byte(val), &sess) == nil && time.Now().Before(sess.ExpiresAt) {
				return &sess, nil
			}
			return nil, ErrTicketInvalid
		}
	}
	s.mu.Lock()
	sess, ok := s.memQRSessions[ticket]
	if ok {
		delete(s.memQRSessions, ticket)
	}
	s.mu.Unlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, ErrTicketInvalid
	}
	cp := sess
	return &cp, nil
}

func trimRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
