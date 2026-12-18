package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"fwpt-auth/internal/store"
)

type cachedAdminAuth struct {
	username string
	expAt    time.Time
}

func isAdminRole(role string) bool {
	r := strings.ToUpper(strings.TrimSpace(role))
	return r == "ADMIN" || r == "SUPER_ADMIN" || strings.Contains(r, `"ADMIN"`) || strings.Contains(r, `"SUPER_ADMIN"`)
}

func extractJWTUsernameAndExp(token string) (string, int64) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "admin", 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "admin", 0
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return "admin", 0
	}
	uname := "admin"
	for _, k := range []string{"username", "name", "sub"} {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			uname = strings.TrimSpace(v)
			break
		}
	}
	var exp int64
	if v, ok := m["exp"].(float64); ok {
		exp = int64(v)
	}
	return uname, exp
}

func (s *Server) verifyLegacyAdminToken(ctx context.Context, token string) (string, bool) {
	if s.LegacyAdminVerifier != nil {
		return s.LegacyAdminVerifier(ctx, token)
	}
	verifyURL := strings.TrimSpace(os.Getenv("AUTH_LEGACY_ADMIN_VERIFY_URL"))
	if verifyURL == "" {
		verifyURL = "http://172.17.0.1:8088/api/v1/admin/overview"
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var body struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&body) != nil {
		return "", false
	}
	if body.Code != "00000" {
		return "", false
	}
	uname, _ := extractJWTUsernameAndExp(token)
	return uname, true
}

func (s *Server) requireSuperAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": "A0301", "message": "缺少超级管理员鉴权令牌"})
		return "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	if len(tok) < 16 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": "A0301", "message": "无效的管理员令牌"})
		return "", false
	}

	// 1. Try OneID 2.0 RS256 token verification first
	if s.Keys != nil && s.Store != nil {
		if claims, err := s.Keys.VerifyAccessToken(tok); err == nil && claims != nil {
			if sid := strings.TrimSpace(claims.SID); sid != "" {
				uid, active := s.Store.ValidateSSOSession(r.Context(), sid)
				if !active || uid != claims.Subject {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"code": "A0301", "message": "管理员登录会话已注销或过期，请重新登录"})
					return "", false
				}
			}
			if user, uErr := s.Store.GetUserByID(r.Context(), claims.Subject); uErr == nil && user != nil {
				if user.Status == 1 && isAdminRole(user.Role) {
					return nonEmpty(user.DisplayName, claims.Subject), true
				}
				writeJSON(w, http.StatusForbidden, map[string]any{"code": "A0301", "message": "权限不足，仅超级管理员可执行该操作"})
				return "", false
			}
		}
	}

	// 2. Check cached legacy OneID 1.0 super-admin verification
	_, expUnix := extractJWTUsernameAndExp(tok)
	if expUnix > 0 && time.Now().Unix() >= expUnix {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"code": "A0301", "message": "管理员登录会话已过期，请重新登录"})
		return "", false
	}

	sum := sha256.Sum256([]byte(tok))
	hashKey := hex.EncodeToString(sum[:])
	now := time.Now()

	s.adminCacheMu.Lock()
	if s.adminCache != nil {
		if ent, ok := s.adminCache[hashKey]; ok && ent.expAt.After(now) {
			s.adminCacheMu.Unlock()
			return ent.username, true
		}
	}
	s.adminCacheMu.Unlock()

	uname, ok := s.verifyLegacyAdminToken(r.Context(), tok)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": "A0301", "message": "权限不足或会话已失效，仅超级管理员可访问"})
		return "", false
	}

	s.adminCacheMu.Lock()
	if s.adminCache == nil {
		s.adminCache = make(map[string]cachedAdminAuth)
	}
	if len(s.adminCache) > 256 {
		for k, v := range s.adminCache {
			if v.expAt.Before(now) {
				delete(s.adminCache, k)
			}
		}
	}
	s.adminCache[hashKey] = cachedAdminAuth{username: uname, expAt: now.Add(60 * time.Second)}
	s.adminCacheMu.Unlock()

	return uname, true
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	if _, ok := s.requireSuperAdmin(w, r); !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	includeSub := q.Get("includeSub") == "1" || strings.EqualFold(q.Get("includeSub"), "true") ||
		strings.EqualFold(q.Get("system"), "party_game") || strings.EqualFold(q.Get("identitySource"), "party_game")

	res, err := s.Store.ListAdminUsers(r.Context(), store.AdminUserListQuery{
		Keyword:        q.Get("keyword"),
		System:         q.Get("system"),
		VerifyType:     q.Get("verifyType"),
		Status:         q.Get("status"),
		Role:           q.Get("role"),
		IdentitySource: q.Get("identitySource"),
		Department:     q.Get("department"),
		Sort:           q.Get("sort"),
		IncludeSubOnly: includeSub,
		Page:           page,
		Size:           size,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": "B0001", "message": "查询用户列表失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "ok", "data": res})
}

func (s *Server) handleAdminUserDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	if _, ok := s.requireSuperAdmin(w, r); !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "缺少用户标识 key"})
		return
	}
	detail, err := s.Store.GetAdminUserDetail(r.Context(), key)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"code": "A0404", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "ok", "data": detail})
}

func (s *Server) handleAdminUsersBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		Action  string   `json:"action"`
		Targets []string `json:"targets"`
		Value   string   `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "请求格式错误"})
		return
	}
	affected, skipped, err := s.Store.AdminBatchAction(r.Context(), operator, clientIP(r), body.Action, body.Targets, body.Value)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":    "00000",
		"message": "批量治理执行完成",
		"data": map[string]any{
			"affected": affected,
			"skipped":  skipped,
		},
	})
}

func (s *Server) handleAdminUserUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		AuthUserID  string `json:"authUserId"`
		DisplayName string `json:"displayName"`
		RealName    string `json:"realName"`
		Role        string `json:"role"`
		Email       string `json:"email"`
		Phone       string `json:"phone"`
		Status      *int   `json:"status"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "请求格式错误"})
		return
	}
	if strings.TrimSpace(body.AuthUserID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "缺少 authUserId"})
		return
	}
	dn := nonEmpty(body.DisplayName, body.RealName)
	if err := s.Store.AdminUpdateAuthUser(r.Context(), operator, clientIP(r), body.AuthUserID, dn, body.Role, body.Email, body.Phone, body.Status); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "用户资料已更新并同步全平台"})
}

func (s *Server) handleAdminUserResetPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		AuthUserID  string `json:"authUserId"`
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "请求格式错误"})
		return
	}
	if err := s.Store.AdminResetAuthUserPassword(r.Context(), operator, clientIP(r), body.AuthUserID, body.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "密码已重置并吊销该用户全部活跃会话"})
}

func (s *Server) handleAdminUserRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		Target     string `json:"target"`
		AuthUserID string `json:"authUserId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "请求格式错误"})
		return
	}
	target := nonEmpty(body.Target, body.AuthUserID)
	uid, err := s.Store.RevokeUserSessionsAdmin(r.Context(), operator, clientIP(r), target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "已强制下线该用户的全端 SSO 会话与刷新令牌", "data": map[string]any{"userId": uid}})
}

func (s *Server) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	if _, ok := s.requireSuperAdmin(w, r); !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	q := r.URL.Query()
	activeOnly := q.Get("activeOnly") == "1" || strings.EqualFold(q.Get("activeOnly"), "true")
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, stats, err := s.Store.ListAdminSessions(r.Context(), activeOnly, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": "B0001", "message": "查询 SSO 会话失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "ok", "data": map[string]any{"items": items, "stats": stats}})
}

func (s *Server) handleAdminSessionRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		SID string `json:"sid"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil || strings.TrimSpace(body.SID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "缺少会话 sid"})
		return
	}
	s.Store.RevokeSession(r.Context(), strings.TrimSpace(body.SID))
	s.Store.RecordAudit(r.Context(), "", "fwpt-portal", "ADMIN_REVOKE_SESSION", clientIP(r), "SUCCESS", "operator="+operator)
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "已强制踢出该 SSO 会话"})
}

func (s *Server) handleAdminClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	if _, ok := s.requireSuperAdmin(w, r); !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	items, err := s.Store.ListAdminClients(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": "B0001", "message": "查询 OIDC 客户端失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "ok", "data": map[string]any{"items": items, "total": len(items)}})
}

func (s *Server) handleAdminClientUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	operator, ok := s.requireSuperAdmin(w, r)
	if !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	var body struct {
		ClientID      string `json:"clientId"`
		Enabled       *bool  `json:"enabled"`
		AllowRegister *bool  `json:"allowRegister"`
		AccessTTLSec  *int   `json:"accessTtlSec"`
		RefreshTTLSec *int   `json:"refreshTtlSec"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": "请求格式错误"})
		return
	}
	if err := s.Store.UpdateAdminClient(r.Context(), operator, clientIP(r), body.ClientID, body.Enabled, body.AllowRegister, body.AccessTTLSec, body.RefreshTTLSec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "A0400", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "OIDC 客户端配置已更新并热加载生效"})
}

func (s *Server) handleAdminSecurityEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "A0405", "message": "method not allowed"})
		return
	}
	if _, ok := s.requireSuperAdmin(w, r); !ok {
		return
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"code": "B0001", "message": "store unavailable"})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, stats, err := s.Store.ListAdminSecurityEvents(r.Context(), q.Get("action"), q.Get("result"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"code": "B0001", "message": "查询安全风控日志失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": "00000", "message": "ok", "data": map[string]any{"items": items, "stats": stats}})
}
