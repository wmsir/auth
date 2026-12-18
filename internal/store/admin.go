package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	authcrypto "fwpt-auth/internal/crypto"
)

// CanonicalSystemMeta defines a company-wide canonical system entry for user filtering & reporting.
type CanonicalSystemMeta struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Order    int    `json:"order"`
}

// CanonicalSystems returns the ordered master catalog of FWPT systems.
func CanonicalSystems() []CanonicalSystemMeta {
	return []CanonicalSystemMeta{
		{Key: "pacer", Name: "稳骥 PacerSQL", Category: "研发数据", Order: 10},
		{Key: "seahorse", Name: "海马智慧门店", Category: "智慧零售", Order: 20},
		{Key: "wm_erp", Name: "斑马 ERP", Category: "供应链", Order: 30},
		{Key: "rockvault", Name: "磐石密码本", Category: "安全凭据", Order: 40},
		{Key: "xynote", Name: "小悦笔记", Category: "效率笔记", Order: 50},
		{Key: "pinshot", Name: "瞬贴 PinShot", Category: "桌面效率", Order: 60},
		{Key: "cleardiff", Name: "明镜比对 ClearDiff", Category: "研发比对", Order: 70},
		{Key: "ultrawall", Name: "极境超壁 UltraWall", Category: "桌面美化", Order: 80},
		{Key: "arcshell", Name: "ArcShell 运维终端", Category: "运维终端", Order: 90},
		{Key: "purezip", Name: "PureZip 纯净压缩", Category: "效率工具", Order: 92},
		{Key: "purepdf", Name: "澄阅 PDF (PurePDF)", Category: "效率工具", Order: 94},
		{Key: "swiftdisk", Name: "迅盘管家 SwiftDisk", Category: "效率工具", Order: 96},
		{Key: "apiforge", Name: "棱镜接口 ApiForge", Category: "研发工具", Order: 98},
		{Key: "companion", Name: "FWPT Companion 浏览器伴侣", Category: "浏览器扩展", Order: 99},
		{Key: "party_game", Name: "聚会桌游吧", Category: "互动娱乐", Order: 100},
		{Key: "arrow_game", Name: "箭头消消乐", Category: "互动娱乐", Order: 110},
		{Key: "ndnf", Name: "深渊契约 NDNF", Category: "互动娱乐", Order: 115},
		{Key: "arrowchime", Name: "箭弦清音 ArrowChime", Category: "互动娱乐", Order: 120},
		{Key: "sanguo_td", Name: "烽火三国：阵防奇谋", Category: "互动娱乐", Order: 130},
		{Key: "tools", Name: "开发者工具箱", Category: "效率工具", Order: 140},
		{Key: "portal", Name: "FWPT 统一门户", Category: "平台门户", Order: 150},
		{Key: "admin_console", Name: "超级管理中心", Category: "平台治理", Order: 160},
	}
}

var canonicalNameByKey = func() map[string]string {
	m := make(map[string]string)
	for _, s := range CanonicalSystems() {
		m[s.Key] = s.Name
	}
	return m
}()

// NormalizeSystemKey maps OIDC client_ids, sys_audit_log resource_types, or aliases into a canonical system key.
func NormalizeSystemKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	switch {
	case low == "pacer" || low == "pacer-web" || low == "pacer-ide" || low == "pacergrip" ||
		strings.Contains(low, "pacersql") || strings.Contains(s, "稳骥"):
		return "pacer"
	case low == "seahorse" || low == "seahorse-web" || low == "seahorse-app" || low == "seahorse-desktop" || strings.Contains(s, "海马"):
		return "seahorse"
	case low == "wm_erp" || low == "wmerp" || low == "wmerp-web" || low == "wm-erp" || low == "zebra" ||
		strings.Contains(s, "斑马") || strings.Contains(low, "erp"):
		return "wm_erp"
	case low == "rockvault" || low == "rockvault-app" || low == "vault" || strings.Contains(s, "磐石"):
		return "rockvault"
	case low == "xynote" || low == "xynote-desktop" || low == "xynote-web" || strings.Contains(s, "小悦"):
		return "xynote"
	case low == "pinshot" || low == "pinshot-desktop" || low == "pinshot-harmonyos" || strings.Contains(s, "瞬贴"):
		return "pinshot"
	case low == "cleardiff" || low == "cleardiff-desktop" || strings.Contains(s, "明镜"):
		return "cleardiff"
	case low == "ultrawall" || low == "ultrawall-desktop" || strings.Contains(s, "超壁") || strings.Contains(s, "极境"):
		return "ultrawall"
	case low == "arcshell" || low == "arcshell-desktop" || strings.Contains(low, "arcshell"):
		return "arcshell"
	case low == "purezip" || low == "purezip-desktop" || strings.Contains(s, "纯净压缩"):
		return "purezip"
	case low == "purepdf" || low == "purepdf-desktop" || strings.Contains(s, "澄阅"):
		return "purepdf"
	case low == "swiftdisk" || low == "swiftdisk-desktop" || strings.Contains(s, "迅盘"):
		return "swiftdisk"
	case low == "apiforge" || low == "apiforge-desktop" || strings.Contains(s, "棱镜接口"):
		return "apiforge"
	case low == "companion" || low == "fwpt-companion" || strings.Contains(low, "companion") || strings.Contains(s, "浏览器伴侣"):
		return "companion"
	case low == "party_game" || low == "party-game" || low == "party" || strings.Contains(s, "桌游") || strings.Contains(s, "聚会"):
		return "party_game"
	case low == "arrow_game" || low == "arrow-game" || low == "arrowturns" || strings.Contains(s, "消消乐"):
		return "arrow_game"
	case low == "ndnf" || low == "ndnf-web" || strings.Contains(s, "深渊契约"):
		return "ndnf"
	case low == "arrowchime" || low == "arrowchime-app" || strings.Contains(s, "箭弦") || strings.Contains(s, "清音"):
		return "arrowchime"
	case low == "sanguo_td" || low == "sanguo-td" || strings.Contains(s, "三国"):
		return "sanguo_td"
	case low == "tools" || low == "devtools" || strings.Contains(s, "工具箱"):
		return "tools"
	case low == "admin_console" || low == "admin" || strings.Contains(s, "超级管理"):
		return "admin_console"
	case low == "portal" || low == "fwpt-portal" || low == "fwpt" || strings.Contains(s, "门户") || strings.Contains(s, "统一平台"):
		return "portal"
	case low == "unassigned" || low == "none":
		return "unassigned"
	default:
		return low
	}
}

// SystemLabel returns the display name for a canonical system key.
func SystemLabel(key string) string {
	if lbl, ok := canonicalNameByKey[key]; ok {
		return lbl
	}
	if key == "unassigned" {
		return "暂无系统足迹"
	}
	return key
}

// NormalizeRole cleans legacy JSON-array role strings like `["DEV","CS_Coder"]` into readable primary/normalized tokens.
func NormalizeRole(raw string) string {
	r := strings.TrimSpace(raw)
	if r == "" {
		return "USER"
	}
	if strings.HasPrefix(r, "[") && strings.HasSuffix(r, "]") {
		var arr []string
		if json.Unmarshal([]byte(r), &arr) == nil && len(arr) > 0 {
			cleaned := make([]string, 0, len(arr))
			for _, it := range arr {
				t := strings.TrimSpace(it)
				if t != "" {
					cleaned = append(cleaned, t)
				}
			}
			if len(cleaned) > 0 {
				return strings.Join(cleaned, ",")
			}
		}
	}
	return r
}

// UnifiedAdminUser represents a merged user identity across OneID 1.0, OneID 2.0, and subsystem stores.
type UnifiedAdminUser struct {
	UnifiedKey         string   `json:"unifiedKey"`
	ID                 int64    `json:"id"`
	AuthUserID         string   `json:"authUserId"`
	Username           string   `json:"username"`
	RealName           string   `json:"realName"`
	RealNameSnake      string   `json:"real_name"`
	Email              string   `json:"email"`
	Phone              string   `json:"phone"`
	Role               string   `json:"role"`
	RawRole            string   `json:"rawRole"`
	Department         string   `json:"department"`
	ResourceGroup      string   `json:"resource_group"`
	Status             int      `json:"status"`
	EmailVerified      bool     `json:"emailVerified"`
	PhoneVerified      bool     `json:"phoneVerified"`
	VerifyType         string   `json:"verify_type"`
	VerifyChannel      string   `json:"verifyChannel"`
	IdentitySource     string   `json:"identitySource"`
	SystemKeys         []string `json:"systemKeys"`
	SystemsUsed        []string `json:"systems_used"`
	TraceCount         int64    `json:"trace_count"`
	ActiveSessionCount int      `json:"activeSessionCount"`
	LastActiveAt       string   `json:"lastActiveAt"`
	CreatedAt          string   `json:"created_at"`
	SeahorseTenantID   string   `json:"seahorseTenantId,omitempty"`
	PartyGameStats     string   `json:"partyGameStats,omitempty"`
}

// AdminUserListQuery holds multi-dimensional filter parameters for listing unified users.
type AdminUserListQuery struct {
	Keyword        string
	System         string
	VerifyType     string
	Status         string // "", "1", "0"
	Role           string
	IdentitySource string // "", "oneid", "oneid1", "oneid2_only", "seahorse", "party_game", "active_sessions"
	Department     string
	Sort           string // "id_desc", "active_desc", "traces_desc", "created_desc"
	IncludeSubOnly bool   // include subsystem-only non-guest records (e.g. party_game players)
	Page           int
	Size           int
}

// AdminUserListResult is the full response payload for GET /auth/admin/users.
type AdminUserListResult struct {
	Total        int                   `json:"total"`
	GlobalTotal  int                   `json:"globalTotal"`
	Page         int                   `json:"page"`
	Size         int                   `json:"size"`
	List         []UnifiedAdminUser    `json:"list"`
	Systems      []CanonicalSystemMeta `json:"systems"`
	SystemCounts map[string]int        `json:"systemCounts"`
	Summary      map[string]any        `json:"summary"`
}

// AdminSessionItem represents an active or recent SSO session in fwpt_auth.
type AdminSessionItem struct {
	SID        string   `json:"sid"`
	SIDMasked  string   `json:"sidMasked"`
	UserID     string   `json:"userId"`
	LegacyID   int64    `json:"legacyId"`
	Username   string   `json:"username"`
	Display    string   `json:"displayName"`
	Email      string   `json:"email"`
	Role       string   `json:"role"`
	IPAddr     string   `json:"ipAddr"`
	UserAgent  string   `json:"userAgent"`
	Clients    []string `json:"clients"`
	Revoked    bool     `json:"revoked"`
	Active     bool     `json:"active"`
	CreatedAt  string   `json:"createdAt"`
	ExpiresAt  string   `json:"expiresAt"`
}

// AdminClientItem represents an OIDC client app enriched with usage counters.
type AdminClientItem struct {
	ClientID          string         `json:"clientId"`
	AppName           string         `json:"appName"`
	SystemKey         string         `json:"systemKey"`
	RedirectURIs      []string       `json:"redirectUris"`
	AllowedScopes     []string       `json:"allowedScopes"`
	AccessTTLSec      int            `json:"accessTtlSec"`
	RefreshTTLSec     int            `json:"refreshTtlSec"`
	AllowRegister     bool           `json:"allowRegister"`
	BrandColor        string         `json:"brandColor"`
	Enabled           bool           `json:"enabled"`
	ActiveTokenUsers  int            `json:"activeTokenUsers"`
	ActiveTokens      int            `json:"activeTokens"`
	AuditEvents30d    int            `json:"auditEvents30d"`
	TemplateConfig    TemplateConfig `json:"templateConfig"`
}

// AdminSecurityEvent represents an identity security audit event.
type AdminSecurityEvent struct {
	ID          int64  `json:"id"`
	UserID      string `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	ClientID    string `json:"clientId"`
	SystemKey   string `json:"systemKey"`
	SystemName  string `json:"systemName"`
	Action      string `json:"action"`
	IPAddr      string `json:"ipAddr"`
	Result      string `json:"result"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	CreatedAt   string `json:"createdAt"`
}

// AdminUserDetail is the 360-degree user profile payload.
type AdminUserDetail struct {
	User           UnifiedAdminUser     `json:"user"`
	Credentials    []map[string]any     `json:"credentials"`
	ActiveSessions []AdminSessionItem   `json:"activeSessions"`
	ClientTokens   []map[string]any     `json:"clientTokens"`
	RecentAudits   []map[string]any     `json:"recentAudits"`
}

type unifiedAcc struct {
	user      UnifiedAdminUser
	sysSet    map[string]struct{}
	createdTS time.Time
	activeTS  time.Time
}

func (a *unifiedAcc) addSys(raw string) {
	k := NormalizeSystemKey(raw)
	if k == "" || k == "unassigned" {
		return
	}
	if a.sysSet == nil {
		a.sysSet = make(map[string]struct{})
	}
	a.sysSet[k] = struct{}{}
}

func (a *unifiedAcc) bumpActive(t time.Time) {
	if !t.IsZero() && t.After(a.activeTS) {
		a.activeTS = t
		a.user.LastActiveAt = t.Format("2006-01-02 15:04:05")
	}
}

func formatTime(t sql.NullTime) (string, time.Time) {
	if !t.Valid || t.Time.IsZero() {
		return "", time.Time{}
	}
	return t.Time.Format("2006-01-02 15:04:05"), t.Time
}

func computeVerifyFields(email, phone string, emailV, phoneV bool) (string, string) {
	if emailV && phoneV {
		return "BOTH", "双重已核验"
	}
	if emailV {
		return "EMAIL", "邮箱已核验"
	}
	if phoneV {
		return "PHONE", "短信已核验"
	}
	_ = email
	_ = phone
	return "UNVERIFIED", "系统内置/免验"
}

func finalizeAcc(a *unifiedAcc) UnifiedAdminUser {
	u := a.user
	if u.RealName == "" {
		u.RealName = u.Username
	}
	u.RealNameSnake = u.RealName
	if u.Department == "" {
		u.Department = "默认业务组"
	}
	u.ResourceGroup = u.Department
	u.RawRole = u.Role
	u.Role = NormalizeRole(u.Role)
	u.VerifyType, u.VerifyChannel = computeVerifyFields(u.Email, u.Phone, u.EmailVerified, u.PhoneVerified)

	orderMap := make(map[string]int)
	for _, m := range CanonicalSystems() {
		orderMap[m.Key] = m.Order
	}
	keys := make([]string, 0, len(a.sysSet))
	for k := range a.sysSet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		oi, oki := orderMap[keys[i]]
		oj, okj := orderMap[keys[j]]
		if !oki {
			oi = 999
		}
		if !okj {
			oj = 999
		}
		if oi != oj {
			return oi < oj
		}
		return keys[i] < keys[j]
	})
	labels := make([]string, 0, len(keys))
	for _, k := range keys {
		labels = append(labels, SystemLabel(k))
	}
	u.SystemKeys = keys
	u.SystemsUsed = labels
	return u
}

func (s *Store) loadAllUnifiedUsers(ctx context.Context, includeSubOnly bool) ([]*unifiedAcc, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("database not initialized")
	}

	accs := make([]*unifiedAcc, 0, 128)
	byLegacyID := make(map[int64]*unifiedAcc)
	byAuthUID := make(map[string]*unifiedAcc)
	byUsername := make(map[string]*unifiedAcc)
	byPhone := make(map[string]*unifiedAcc)
	byEmail := make(map[string]*unifiedAcc)

	indexAcc := func(a *unifiedAcc) {
		if a.user.ID > 0 {
			byLegacyID[a.user.ID] = a
		}
		if a.user.AuthUserID != "" {
			byAuthUID[a.user.AuthUserID] = a
		}
		if un := strings.ToLower(strings.TrimSpace(a.user.Username)); un != "" {
			if _, exists := byUsername[un]; !exists {
				byUsername[un] = a
			}
		}
		if ph := strings.TrimSpace(a.user.Phone); ph != "" {
			if _, exists := byPhone[ph]; !exists {
				byPhone[ph] = a
			}
		}
		if em := strings.ToLower(strings.TrimSpace(a.user.Email)); em != "" {
			if _, exists := byEmail[em]; !exists {
				byEmail[em] = a
			}
		}
	}

	// 1. Load OneID 1.0 users from huiqitong_erp.sys_user (best-effort if table exists)
	if rows, err := s.db.QueryContext(ctx, `
		SELECT id, COALESCE(username,''), COALESCE(real_name,''), COALESCE(email,''), COALESCE(phone,''),
		       COALESCE(role,''), COALESCE(department,''), COALESCE(resource_group,''),
		       COALESCE(status,1), COALESCE(email_verified,0), COALESCE(phone_verified,0), created_at
		FROM huiqitong_erp.sys_user
		ORDER BY id DESC
	`); err == nil {
		for rows.Next() {
			var id int64
			var uname, rname, email, phone, role, dept, rg string
			var st, ev, pv int
			var cat sql.NullTime
			if rows.Scan(&id, &uname, &rname, &email, &phone, &role, &dept, &rg, &st, &ev, &pv, &cat) != nil {
				continue
			}
			cStr, cTS := formatTime(cat)
			effDept := strings.TrimSpace(dept)
			if effDept == "" {
				effDept = strings.TrimSpace(rg)
			}
			a := &unifiedAcc{
				user: UnifiedAdminUser{
					UnifiedKey:     fmt.Sprintf("oneid:%d", id),
					ID:             id,
					Username:       strings.TrimSpace(uname),
					RealName:       strings.TrimSpace(rname),
					Email:          strings.TrimSpace(email),
					Phone:          strings.TrimSpace(phone),
					Role:           strings.TrimSpace(role),
					Department:     effDept,
					Status:         st,
					EmailVerified:  ev == 1,
					PhoneVerified:  pv == 1,
					IdentitySource: "oneid1",
					CreatedAt:      cStr,
				},
				createdTS: cTS,
			}
			accs = append(accs, a)
			indexAcc(a)
		}
		_ = rows.Close()
	}

	// 2. Load OneID 2.0 users from fwpt_auth.auth_user + credentials
	credUsername := make(map[string]string)
	credEmailV := make(map[string]bool)
	credPhoneV := make(map[string]bool)
	credHasSeahorse := make(map[string]bool)
	if rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, cred_type, identifier, verified
		FROM auth_credential
	`); err == nil {
		for rows.Next() {
			var uid, ctype, ident string
			var ver int
			if rows.Scan(&uid, &ctype, &ident, &ver) != nil {
				continue
			}
			switch strings.ToUpper(strings.TrimSpace(ctype)) {
			case "USERNAME":
				if credUsername[uid] == "" {
					credUsername[uid] = strings.TrimSpace(ident)
				}
			case "SH_USERNAME":
				credHasSeahorse[uid] = true
				if credUsername[uid] == "" {
					credUsername[uid] = strings.TrimSpace(ident)
				}
			case "EMAIL":
				if ver == 1 {
					credEmailV[uid] = true
				}
			case "PHONE":
				if ver == 1 {
					credPhoneV[uid] = true
				}
			}
		}
		_ = rows.Close()
	}

	if rows, err := s.db.QueryContext(ctx, `
		SELECT id, legacy_oneid_id, COALESCE(display_name,''), COALESCE(email,''), COALESCE(phone,''),
		       COALESCE(role_code,'USER'), COALESCE(status,1), created_at
		FROM auth_user
		ORDER BY created_at DESC
	`); err == nil {
		for rows.Next() {
			var uid, dname, email, phone, role string
			var legacyID sql.NullInt64
			var st int
			var cat sql.NullTime
			if rows.Scan(&uid, &legacyID, &dname, &email, &phone, &role, &st, &cat) != nil {
				continue
			}
			cStr, cTS := formatTime(cat)
			var target *unifiedAcc
			if legacyID.Valid && legacyID.Int64 > 0 {
				target = byLegacyID[legacyID.Int64]
			}
			if target != nil {
				target.user.AuthUserID = uid
				target.user.IdentitySource = "oneid_dual"
				if target.user.Email == "" && email != "" {
					target.user.Email = strings.TrimSpace(email)
				}
				if target.user.Phone == "" && phone != "" {
					target.user.Phone = strings.TrimSpace(phone)
				}
				if target.user.RealName == "" && dname != "" {
					target.user.RealName = strings.TrimSpace(dname)
				}
				if target.user.CreatedAt == "" && cStr != "" {
					target.user.CreatedAt = cStr
					target.createdTS = cTS
				}
				if credEmailV[uid] {
					target.user.EmailVerified = true
				}
				if credPhoneV[uid] {
					target.user.PhoneVerified = true
				}
				if credHasSeahorse[uid] {
					target.addSys("seahorse")
				}
				indexAcc(target)
				continue
			}

			// Standalone OneID 2.0 user (not in sys_user)
			uname := credUsername[uid]
			if uname == "" {
				uname = strings.TrimSpace(dname)
			}
			if uname == "" {
				uname = uid
			}
			a := &unifiedAcc{
				user: UnifiedAdminUser{
					UnifiedKey:     "auth:" + uid,
					ID:             0,
					AuthUserID:     uid,
					Username:       uname,
					RealName:       strings.TrimSpace(dname),
					Email:          strings.TrimSpace(email),
					Phone:          strings.TrimSpace(phone),
					Role:           strings.TrimSpace(role),
					Department:     "OneID 2.0 认证用户",
					Status:         st,
					EmailVerified:  credEmailV[uid],
					PhoneVerified:  credPhoneV[uid],
					IdentitySource: "oneid2_only",
					CreatedAt:      cStr,
				},
				createdTS: cTS,
			}
			if credHasSeahorse[uid] {
				a.addSys("seahorse")
				a.user.Department = "海马智慧门店"
			}
			accs = append(accs, a)
			indexAcc(a)
		}
		_ = rows.Close()
	}

	// 3. Aggregate cross-system footprints from huiqitong_erp.sys_audit_log
	if rows, err := s.db.QueryContext(ctx, `
		SELECT username, resource_type, COUNT(*) AS cnt, MAX(created_at) AS last_at
		FROM huiqitong_erp.sys_audit_log
		WHERE username IS NOT NULL AND username <> ''
		GROUP BY username, resource_type
	`); err == nil {
		for rows.Next() {
			var uname, rtype string
			var cnt int64
			var lastAt sql.NullTime
			if rows.Scan(&uname, &rtype, &cnt, &lastAt) != nil {
				continue
			}
			if a := byUsername[strings.ToLower(strings.TrimSpace(uname))]; a != nil {
				a.addSys(rtype)
				a.user.TraceCount += cnt
				if lastAt.Valid {
					a.bumpActive(lastAt.Time)
				}
			}
		}
		_ = rows.Close()
	}

	// 4. Aggregate OIDC client footprints from auth_refresh_token & auth_audit_log
	if rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, client_id, COUNT(*) AS cnt, MAX(created_at) AS last_at
		FROM auth_refresh_token
		WHERE client_id IS NOT NULL AND client_id <> ''
		GROUP BY user_id, client_id
	`); err == nil {
		for rows.Next() {
			var uid, cid string
			var cnt int64
			var lastAt sql.NullTime
			if rows.Scan(&uid, &cid, &cnt, &lastAt) != nil {
				continue
			}
			if a := byAuthUID[uid]; a != nil {
				a.addSys(cid)
				if lastAt.Valid {
					a.bumpActive(lastAt.Time)
				}
			}
		}
		_ = rows.Close()
	}

	if rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, COALESCE(client_id, ''), COUNT(*) AS cnt, MAX(created_at) AS last_at
		FROM auth_audit_log
		WHERE user_id IS NOT NULL AND user_id <> ''
		GROUP BY user_id, COALESCE(client_id, '')
	`); err == nil {
		for rows.Next() {
			var uid, cid string
			var cnt int64
			var lastAt sql.NullTime
			if rows.Scan(&uid, &cid, &cnt, &lastAt) != nil {
				continue
			}
			if a := byAuthUID[uid]; a != nil {
				if cid != "" {
					a.addSys(cid)
				}
				a.user.TraceCount += cnt
				if lastAt.Valid {
					a.bumpActive(lastAt.Time)
				}
			}
		}
		_ = rows.Close()
	}

	// 5. Active SSO session count per user
	if rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, COUNT(*) AS cnt, MAX(created_at) AS last_at
		FROM auth_session
		WHERE revoked = 0 AND expires_at > NOW()
		GROUP BY user_id
	`); err == nil {
		for rows.Next() {
			var uid string
			var cnt int
			var lastAt sql.NullTime
			if rows.Scan(&uid, &cnt, &lastAt) != nil {
				continue
			}
			if a := byAuthUID[uid]; a != nil {
				a.user.ActiveSessionCount = cnt
				if lastAt.Valid {
					a.bumpActive(lastAt.Time)
				}
			}
		}
		_ = rows.Close()
	}

	// 6. Enrich Seahorse staff identity bindings (best-effort)
	if rows, err := s.db.QueryContext(ctx, `
		SELECT oneid_sub, tenant_id, COALESCE(role_code,''), updated_at
		FROM seahorse_store.sh_identity_binding
	`); err == nil {
		for rows.Next() {
			var sub, tid, rcode string
			var uat sql.NullTime
			if rows.Scan(&sub, &tid, &rcode, &uat) != nil {
				continue
			}
			if a := byAuthUID[sub]; a != nil {
				a.addSys("seahorse")
				a.user.SeahorseTenantID = tid
				if a.user.Department == "" || a.user.Department == "OneID 2.0 认证用户" {
					a.user.Department = "海马门店 (" + tid + ")"
				}
				if uat.Valid {
					a.bumpActive(uat.Time)
				}
			}
		}
		_ = rows.Close()
	}

	// 7. Enrich PartyGame users (best-effort): link matching users & optionally include non-guest PartyGame-only players
	if rows, err := s.db.QueryContext(ctx, `
		SELECT id, COALESCE(username,''), COALESCE(nickname,''), COALESCE(phone,''),
		       COALESCE(is_guest, 0), COALESCE(total_games, 0), COALESCE(vip_level, 0),
		       COALESCE(total_recharge_rmb, 0), created_at, last_login_at
		FROM party_game_db.users
		ORDER BY created_at DESC
		LIMIT 500
	`); err == nil {
		for rows.Next() {
			var pid, uname, nick, phone string
			var isGuestBytes []byte
			var games, vip, recharge int
			var cat, lat sql.NullTime
			if rows.Scan(&pid, &uname, &nick, &phone, &isGuestBytes, &games, &vip, &recharge, &cat, &lat) != nil {
				continue
			}
			isGuest := len(isGuestBytes) > 0 && isGuestBytes[0] == 1
			unTrim := strings.TrimSpace(uname)
			phTrim := strings.TrimSpace(phone)
			statsStr := fmt.Sprintf("对局 %d · VIP%d", games, vip)
			if recharge > 0 {
				statsStr += fmt.Sprintf(" · 充值 ¥%d", recharge)
			}

			var matched *unifiedAcc
			if unTrim != "" {
				matched = byUsername[strings.ToLower(unTrim)]
			}
			if matched == nil && phTrim != "" {
				matched = byPhone[phTrim]
			}
			if matched != nil {
				matched.addSys("party_game")
				matched.user.PartyGameStats = statsStr
				if lat.Valid {
					matched.bumpActive(lat.Time)
				}
				continue
			}
			if includeSubOnly && !isGuest && (unTrim != "" || phTrim != "") {
				cStr, cTS := formatTime(cat)
				a := &unifiedAcc{
					user: UnifiedAdminUser{
						UnifiedKey:     "party:" + pid,
						ID:             0,
						AuthUserID:     "",
						Username:       nonEmptyStr(unTrim, nick, pid),
						RealName:       nonEmptyStr(nick, unTrim, "桌游玩家"),
						Phone:          phTrim,
						PhoneVerified:  phTrim != "",
						Role:           "PLAYER",
						Department:     "聚会桌游吧玩家",
						Status:         1,
						IdentitySource: "party_game",
						CreatedAt:      cStr,
						PartyGameStats: statsStr,
					},
					createdTS: cTS,
				}
				a.addSys("party_game")
				if lat.Valid {
					a.bumpActive(lat.Time)
				}
				accs = append(accs, a)
			}
		}
		_ = rows.Close()
	}

	return accs, nil
}

func nonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// ListAdminUsers returns the unified, system-filterable user directory with per-system counts & summary metrics.
func (s *Store) ListAdminUsers(ctx context.Context, q AdminUserListQuery) (*AdminUserListResult, error) {
	accs, err := s.loadAllUnifiedUsers(ctx, q.IncludeSubOnly)
	if err != nil {
		return nil, err
	}

	allUsers := make([]UnifiedAdminUser, 0, len(accs))
	sysCounts := make(map[string]int)
	roleCounts := make(map[string]int)
	deptCounts := make(map[string]int)

	var activeUsers, disabledUsers, bothV, emailV, phoneV, unvV, withSessions, oneid1Cnt, oneid2OnlyCnt, subOnlyCnt int
	for _, a := range accs {
		u := finalizeAcc(a)
		allUsers = append(allUsers, u)
		if u.Status == 1 {
			activeUsers++
		} else {
			disabledUsers++
		}
		switch u.VerifyType {
		case "BOTH":
			bothV++
		case "EMAIL":
			emailV++
		case "PHONE":
			phoneV++
		default:
			unvV++
		}
		if u.ActiveSessionCount > 0 {
			withSessions++
		}
		switch u.IdentitySource {
		case "oneid1", "oneid_dual":
			oneid1Cnt++
		case "oneid2_only":
			oneid2OnlyCnt++
		default:
			subOnlyCnt++
		}
		roleCounts[u.Role]++
		deptCounts[u.Department]++
		if len(u.SystemKeys) == 0 {
			sysCounts["unassigned"]++
		} else {
			for _, sk := range u.SystemKeys {
				sysCounts[sk]++
			}
		}
	}

	kw := strings.ToLower(strings.TrimSpace(q.Keyword))
	sysFilter := NormalizeSystemKey(q.System)
	vtFilter := strings.ToUpper(strings.TrimSpace(q.VerifyType))
	roleFilter := strings.ToUpper(strings.TrimSpace(q.Role))
	deptFilter := strings.ToLower(strings.TrimSpace(q.Department))
	srcFilter := strings.ToLower(strings.TrimSpace(q.IdentitySource))
	stFilter := strings.TrimSpace(q.Status)

	filtered := make([]UnifiedAdminUser, 0, len(allUsers))
	for _, u := range allUsers {
		if sysFilter != "" {
			if sysFilter == "unassigned" {
				if len(u.SystemKeys) > 0 {
					continue
				}
			} else {
				matchedSys := false
				for _, sk := range u.SystemKeys {
					if sk == sysFilter {
						matchedSys = true
						break
					}
				}
				if !matchedSys {
					continue
				}
			}
		}
		if stFilter == "1" && u.Status != 1 {
			continue
		}
		if stFilter == "0" && u.Status != 0 {
			continue
		}
		if vtFilter != "" {
			switch vtFilter {
			case "EMAIL":
				if !u.EmailVerified {
					continue
				}
			case "PHONE":
				if !u.PhoneVerified {
					continue
				}
			case "BOTH":
				if !(u.EmailVerified && u.PhoneVerified) {
					continue
				}
			case "UNVERIFIED":
				if u.EmailVerified || u.PhoneVerified {
					continue
				}
			}
		}
		if roleFilter != "" {
			if !strings.Contains(strings.ToUpper(u.Role), roleFilter) {
				continue
			}
		}
		if deptFilter != "" {
			if !strings.Contains(strings.ToLower(u.Department), deptFilter) {
				continue
			}
		}
		if srcFilter != "" && srcFilter != "all" {
			switch srcFilter {
			case "oneid":
				if u.IdentitySource != "oneid1" && u.IdentitySource != "oneid_dual" && u.IdentitySource != "oneid2_only" {
					continue
				}
			case "oneid1":
				if u.IdentitySource != "oneid1" && u.IdentitySource != "oneid_dual" {
					continue
				}
			case "oneid2_only":
				if u.IdentitySource != "oneid2_only" {
					continue
				}
			case "party_game":
				if u.IdentitySource != "party_game" {
					continue
				}
			case "active_sessions":
				if u.ActiveSessionCount <= 0 {
					continue
				}
			}
		}
		if kw != "" {
			haystack := strings.ToLower(strings.Join([]string{
				strconv.FormatInt(u.ID, 10),
				u.AuthUserID,
				u.Username,
				u.RealName,
				u.Email,
				u.Phone,
				u.Department,
				u.Role,
				strings.Join(u.SystemsUsed, " "),
			}, " "))
			if !strings.Contains(haystack, kw) {
				continue
			}
		}
		filtered = append(filtered, u)
	}

	sortMode := strings.ToLower(strings.TrimSpace(q.Sort))
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		switch sortMode {
		case "active_desc":
			if a.LastActiveAt != b.LastActiveAt {
				return a.LastActiveAt > b.LastActiveAt
			}
		case "traces_desc":
			if a.TraceCount != b.TraceCount {
				return a.TraceCount > b.TraceCount
			}
		case "created_desc":
			if a.CreatedAt != b.CreatedAt {
				return a.CreatedAt > b.CreatedAt
			}
		}
		// Default: OneID IDs descending, then created_at descending
		if a.ID != b.ID {
			return a.ID > b.ID
		}
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt > b.CreatedAt
		}
		return a.Username < b.Username
	})

	page := q.Page
	if page < 1 {
		page = 1
	}
	size := q.Size
	if size <= 0 {
		size = 50
	}
	if size > 500 {
		size = 500
	}
	start := (page - 1) * size
	if start > len(filtered) {
		start = len(filtered)
	}
	end := start + size
	if end > len(filtered) {
		end = len(filtered)
	}

	return &AdminUserListResult{
		Total:        len(filtered),
		GlobalTotal:  len(allUsers),
		Page:         page,
		Size:         size,
		List:         filtered[start:end],
		Systems:      CanonicalSystems(),
		SystemCounts: sysCounts,
		Summary: map[string]any{
			"total":          len(allUsers),
			"active":         activeUsers,
			"disabled":       disabledUsers,
			"bothVerified":   bothV,
			"emailVerified":  emailV,
			"phoneVerified":  phoneV,
			"unverified":     unvV,
			"withSessions":   withSessions,
			"oneid1Count":    oneid1Cnt,
			"oneid2Only":     oneid2OnlyCnt,
			"subsystemOnly":  subOnlyCnt,
			"roleCounts":     roleCounts,
			"deptCounts":     deptCounts,
		},
	}, nil
}

// GetAdminUserDetail returns the 360-degree user profile, credentials, active sessions, tokens, and recent audits.
func (s *Store) GetAdminUserDetail(ctx context.Context, unifiedKey string) (*AdminUserDetail, error) {
	accs, err := s.loadAllUnifiedUsers(ctx, true)
	if err != nil {
		return nil, err
	}
	targetKey := strings.TrimSpace(unifiedKey)
	var found *unifiedAcc
	for _, a := range accs {
		if a.user.UnifiedKey == targetKey ||
			(a.user.AuthUserID != "" && a.user.AuthUserID == targetKey) ||
			(a.user.ID > 0 && strconv.FormatInt(a.user.ID, 10) == targetKey) ||
			strings.EqualFold(a.user.Username, targetKey) {
			found = a
			break
		}
	}
	if found == nil {
		return nil, errors.New("未找到指定用户记录")
	}
	u := finalizeAcc(found)

	creds := make([]map[string]any, 0)
	sessions := make([]AdminSessionItem, 0)
	tokens := make([]map[string]any, 0)
	audits := make([]map[string]any, 0)

	if u.AuthUserID != "" {
		if rows, err := s.db.QueryContext(ctx, `
			SELECT cred_type, identifier, legacy_alg, verified, created_at
			FROM auth_credential WHERE user_id = ? ORDER BY id ASC
		`, u.AuthUserID); err == nil {
			for rows.Next() {
				var ct, iden, alg string
				var ver int
				var cat sql.NullTime
				if rows.Scan(&ct, &iden, &alg, &ver, &cat) == nil {
					cStr, _ := formatTime(cat)
					creds = append(creds, map[string]any{
						"credType":   ct,
						"identifier": iden,
						"algorithm":  alg,
						"verified":   ver == 1,
						"createdAt":  cStr,
					})
				}
			}
			_ = rows.Close()
		}

		if rows, err := s.db.QueryContext(ctx, `
			SELECT sid, ip_addr, user_agent, revoked, expires_at, created_at
			FROM auth_session WHERE user_id = ? ORDER BY created_at DESC LIMIT 20
		`, u.AuthUserID); err == nil {
			now := time.Now()
			for rows.Next() {
				var sid, ip, ua string
				var rev int
				var exp, cat sql.NullTime
				if rows.Scan(&sid, &ip, &ua, &rev, &exp, &cat) == nil {
					cStr, _ := formatTime(cat)
					eStr, eTS := formatTime(exp)
					sessions = append(sessions, AdminSessionItem{
						SID:       sid,
						SIDMasked: maskSID(sid),
						UserID:    u.AuthUserID,
						LegacyID:  u.ID,
						Username:  u.Username,
						Display:   u.RealName,
						Email:     u.Email,
						Role:      u.Role,
						IPAddr:    ip,
						UserAgent: ua,
						Revoked:   rev == 1,
						Active:    rev == 0 && eTS.After(now),
						CreatedAt: cStr,
						ExpiresAt: eStr,
					})
				}
			}
			_ = rows.Close()
		}

		if rows, err := s.db.QueryContext(ctx, `
			SELECT client_id, COUNT(*) AS cnt, SUM(CASE WHEN revoked = 0 AND used = 0 AND expires_at > NOW() THEN 1 ELSE 0 END) AS active_cnt, MAX(created_at) AS last_at
			FROM auth_refresh_token WHERE user_id = ? GROUP BY client_id
		`, u.AuthUserID); err == nil {
			for rows.Next() {
				var cid string
				var cnt, act int
				var lat sql.NullTime
				if rows.Scan(&cid, &cnt, &act, &lat) == nil {
					lStr, _ := formatTime(lat)
					sk := NormalizeSystemKey(cid)
					tokens = append(tokens, map[string]any{
						"clientId":    cid,
						"systemKey":   sk,
						"systemName":  SystemLabel(sk),
						"totalTokens": cnt,
						"active":      act,
						"lastIssued":  lStr,
					})
				}
			}
			_ = rows.Close()
		}

		if rows, err := s.db.QueryContext(ctx, `
			SELECT id, COALESCE(client_id,''), action, ip_addr, result, detail, created_at
			FROM auth_audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 30
		`, u.AuthUserID); err == nil {
			for rows.Next() {
				var id int64
				var cid, act, ip, res, det string
				var cat sql.NullTime
				if rows.Scan(&id, &cid, &act, &ip, &res, &det, &cat) == nil {
					cStr, _ := formatTime(cat)
					sysName := "OneID 2.0 认证中心"
					if cid != "" {
						sysName = SystemLabel(NormalizeSystemKey(cid))
					}
					audits = append(audits, map[string]any{
						"source":     "auth_audit",
						"id":         id,
						"systemName": sysName,
						"operation":  act,
						"details":    det,
						"ipAddress":  ip,
						"result":     res,
						"createdAt":  cStr,
					})
				}
			}
			_ = rows.Close()
		}
	}

	if u.Username != "" {
		if rows, err := s.db.QueryContext(ctx, `
			SELECT id, COALESCE(resource_type,'FWPT 统一平台'), COALESCE(operation,''), COALESCE(details,''), COALESCE(ip_address,''), COALESCE(result,'SUCCESS'), created_at
			FROM huiqitong_erp.sys_audit_log WHERE username = ? ORDER BY id DESC LIMIT 40
		`, u.Username); err == nil {
			for rows.Next() {
				var id int64
				var rtype, op, det, ip, res string
				var cat sql.NullTime
				if rows.Scan(&id, &rtype, &op, &det, &ip, &res, &cat) == nil {
					cStr, _ := formatTime(cat)
					audits = append(audits, map[string]any{
						"source":     "sys_audit",
						"id":         id,
						"systemName": rtype,
						"operation":  op,
						"details":    det,
						"ipAddress":  ip,
						"result":     res,
						"createdAt":  cStr,
					})
				}
			}
			_ = rows.Close()
		}
	}

	sort.SliceStable(audits, func(i, j int) bool {
		return fmt.Sprint(audits[i]["createdAt"]) > fmt.Sprint(audits[j]["createdAt"])
	})
	if len(audits) > 50 {
		audits = audits[:50]
	}

	return &AdminUserDetail{
		User:           u,
		Credentials:    creds,
		ActiveSessions: sessions,
		ClientTokens:   tokens,
		RecentAudits:   audits,
	}, nil
}

// AdminBatchAction executes batch governance (freeze, unfreeze, revoke_sessions, set_role, set_department).
func (s *Store) AdminBatchAction(ctx context.Context, operator, ip, action string, targets []string, value string) (int, []string, error) {
	if s == nil || s.db == nil {
		return 0, nil, errors.New("database not initialized")
	}
	if len(targets) == 0 {
		return 0, nil, errors.New("未选择目标用户")
	}
	if len(targets) > 100 {
		return 0, nil, errors.New("单次批量治理最多支持 100 名用户")
	}

	accs, err := s.loadAllUnifiedUsers(ctx, false)
	if err != nil {
		return 0, nil, err
	}
	byKey := make(map[string]*unifiedAcc, len(accs)*2)
	for _, a := range accs {
		byKey[a.user.UnifiedKey] = a
		if a.user.AuthUserID != "" {
			byKey[a.user.AuthUserID] = a
		}
		if a.user.ID > 0 {
			byKey[strconv.FormatInt(a.user.ID, 10)] = a
		}
	}

	affected := 0
	skipped := make([]string, 0)
	act := strings.ToLower(strings.TrimSpace(action))

	for _, tk := range targets {
		a := byKey[strings.TrimSpace(tk)]
		if a == nil {
			skipped = append(skipped, tk+":未找到")
			continue
		}
		isRoot := a.user.ID == 1 || strings.EqualFold(a.user.Username, "admin")
		switch act {
		case "freeze":
			if isRoot {
				skipped = append(skipped, a.user.Username+":ROOT禁止冻结")
				continue
			}
			if a.user.ID > 0 {
				_, _ = s.db.ExecContext(ctx, `UPDATE huiqitong_erp.sys_user SET status = 0 WHERE id = ?`, a.user.ID)
			}
			if a.user.AuthUserID != "" {
				_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET status = 0 WHERE id = ?`, a.user.AuthUserID)
				s.revokeAllUserSessions(ctx, a.user.AuthUserID)
			}
			affected++
		case "unfreeze":
			if a.user.ID > 0 {
				_, _ = s.db.ExecContext(ctx, `UPDATE huiqitong_erp.sys_user SET status = 1 WHERE id = ?`, a.user.ID)
			}
			if a.user.AuthUserID != "" {
				_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET status = 1 WHERE id = ?`, a.user.AuthUserID)
			}
			affected++
		case "revoke_sessions":
			if a.user.AuthUserID != "" {
				s.revokeAllUserSessions(ctx, a.user.AuthUserID)
				affected++
			} else {
				skipped = append(skipped, a.user.Username+":无OneID2会话")
			}
		case "set_role":
			newRole := strings.TrimSpace(value)
			if newRole == "" {
				return affected, skipped, errors.New("目标角色不能为空")
			}
			if isRoot {
				skipped = append(skipped, a.user.Username+":ROOT角色锁定")
				continue
			}
			if a.user.ID > 0 {
				_, _ = s.db.ExecContext(ctx, `UPDATE huiqitong_erp.sys_user SET role = ? WHERE id = ?`, newRole, a.user.ID)
			}
			if a.user.AuthUserID != "" {
				_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET role_code = ? WHERE id = ?`, newRole, a.user.AuthUserID)
			}
			affected++
		case "set_department":
			newDept := strings.TrimSpace(value)
			if newDept == "" {
				return affected, skipped, errors.New("目标部门不能为空")
			}
			if a.user.ID > 0 {
				_, _ = s.db.ExecContext(ctx, `UPDATE huiqitong_erp.sys_user SET department = ?, resource_group = ? WHERE id = ?`, newDept, newDept, a.user.ID)
			}
			affected++
		default:
			return 0, nil, fmt.Errorf("不支持的批量操作: %s", action)
		}
	}

	s.RecordAudit(ctx, "", "fwpt-portal", "ADMIN_BATCH_"+strings.ToUpper(act), ip, "SUCCESS",
		fmt.Sprintf("operator=%s affected=%d value=%s", operator, affected, value))
	return affected, skipped, nil
}

// AdminUpdateAuthUser updates a OneID 2.0 user (and mirrored OneID 1.0 record if linked).
func (s *Store) AdminUpdateAuthUser(ctx context.Context, operator, ip, authUID, displayName, role, email, phone string, status *int) error {
	u, err := s.GetUserByID(ctx, authUID)
	if err != nil {
		return errors.New("目标用户不存在")
	}
	isRoot := (u.LegacyOneID != nil && *u.LegacyOneID == 1) || strings.EqualFold(u.DisplayName, "admin")
	dn := strings.TrimSpace(displayName)
	if dn == "" {
		dn = u.DisplayName
	}
	rl := strings.TrimSpace(role)
	if rl == "" || isRoot {
		rl = u.Role
	}
	em := strings.TrimSpace(email)
	ph := strings.TrimSpace(phone)
	st := u.Status
	if status != nil && !isRoot {
		if *status == 0 {
			st = 0
		} else {
			st = 1
		}
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE auth_user SET display_name = ?, role_code = ?, email = ?, phone = ?, status = ? WHERE id = ?
	`, dn, rl, nullIfEmpty(em), nullIfEmpty(ph), st, authUID); err != nil {
		return err
	}
	if st == 0 {
		s.revokeAllUserSessions(ctx, authUID)
	}
	if u.LegacyOneID != nil && *u.LegacyOneID > 0 {
		_, _ = s.db.ExecContext(ctx, `
			UPDATE huiqitong_erp.sys_user SET real_name = ?, role = ?, email = ?, phone = ?, status = ? WHERE id = ?
		`, dn, rl, nullIfEmpty(em), nullIfEmpty(ph), st, *u.LegacyOneID)
	}
	s.RecordAudit(ctx, authUID, "fwpt-portal", "ADMIN_UPDATE_USER", ip, "SUCCESS", "operator="+operator)
	return nil
}

// AdminResetAuthUserPassword resets password for a OneID 2.0 user (and linked OneID 1.0 record) and revokes sessions.
func (s *Store) AdminResetAuthUserPassword(ctx context.Context, operator, ip, authUID, newPassword string) error {
	if len(newPassword) < 6 {
		return errors.New("新密码长度不能少于 6 位")
	}
	u, err := s.GetUserByID(ctx, authUID)
	if err != nil {
		return errors.New("目标用户不存在")
	}
	argon, err := authcrypto.HashArgon2id(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE auth_credential SET secret_hash = ?, legacy_alg = 'ARGON2ID' WHERE user_id = ?`, argon, authUID); err != nil {
		return err
	}
	s.revokeAllUserSessions(ctx, authUID)
	if u.LegacyOneID != nil && *u.LegacyOneID > 0 {
		if bHash, bErr := authcrypto.HashBcrypt(newPassword); bErr == nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE huiqitong_erp.sys_user SET password_hash = ?, password_cipher = ? WHERE id = ?`, bHash, bHash, *u.LegacyOneID)
		}
	}
	s.RecordAudit(ctx, authUID, "fwpt-portal", "ADMIN_RESET_PASSWORD", ip, "SUCCESS", "operator="+operator)
	return nil
}

// ListAdminSessions lists active or recent SSO sessions across fwpt_auth.
func (s *Store) ListAdminSessions(ctx context.Context, activeOnly bool, limit int) ([]AdminSessionItem, map[string]int, error) {
	if s == nil || s.db == nil {
		return nil, nil, errors.New("database not initialized")
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}

	var activeCount, totalCount, uniqueUsers int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_session`).Scan(&totalCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT user_id) FROM auth_session WHERE revoked = 0 AND expires_at > NOW()`).Scan(&activeCount, &uniqueUsers)

	where := ""
	if activeOnly {
		where = "WHERE s.revoked = 0 AND s.expires_at > NOW()"
	}
	query := fmt.Sprintf(`
		SELECT s.sid, s.user_id, COALESCE(u.legacy_oneid_id, 0),
		       COALESCE((SELECT c.identifier FROM auth_credential c WHERE c.user_id = u.id AND c.cred_type IN ('USERNAME','SH_USERNAME') ORDER BY c.id ASC LIMIT 1), u.display_name),
		       COALESCE(u.display_name,''), COALESCE(u.email,''), COALESCE(u.role_code,'USER'),
		       s.ip_addr, s.user_agent, s.revoked, s.expires_at, s.created_at
		FROM auth_session s
		LEFT JOIN auth_user u ON u.id = s.user_id
		%s
		ORDER BY s.created_at DESC
		LIMIT ?
	`, where)

	rows, err := s.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	clientBySID := make(map[string][]string)
	if cRows, cErr := s.db.QueryContext(ctx, `SELECT DISTINCT sid, client_id FROM auth_refresh_token WHERE sid <> '' AND client_id <> ''`); cErr == nil {
		for cRows.Next() {
			var sid, cid string
			if cRows.Scan(&sid, &cid) == nil {
				clientBySID[sid] = append(clientBySID[sid], cid)
			}
		}
		_ = cRows.Close()
	}

	now := time.Now()
	items := make([]AdminSessionItem, 0)
	for rows.Next() {
		var it AdminSessionItem
		var rev int
		var exp, cat sql.NullTime
		if rows.Scan(&it.SID, &it.UserID, &it.LegacyID, &it.Username, &it.Display, &it.Email, &it.Role,
			&it.IPAddr, &it.UserAgent, &rev, &exp, &cat) != nil {
			continue
		}
		it.SIDMasked = maskSID(it.SID)
		it.Revoked = rev == 1
		cStr, _ := formatTime(cat)
		eStr, eTS := formatTime(exp)
		it.CreatedAt = cStr
		it.ExpiresAt = eStr
		it.Active = !it.Revoked && eTS.After(now)
		it.Clients = clientBySID[it.SID]
		if it.Clients == nil {
			it.Clients = []string{}
		}
		items = append(items, it)
	}
	stats := map[string]int{
		"totalSessions":     totalCount,
		"activeSessions":    activeCount,
		"activeUniqueUsers": uniqueUsers,
	}
	return items, stats, nil
}

// RevokeUserSessionsAdmin revokes all SSO sessions & refresh tokens for a user (accepts auth user id or legacy oneid id).
func (s *Store) RevokeUserSessionsAdmin(ctx context.Context, operator, ip, target string) (string, error) {
	uid := strings.TrimSpace(target)
	if uid == "" {
		return "", errors.New("缺少目标用户标识")
	}
	if strings.HasPrefix(uid, "auth:") {
		uid = strings.TrimPrefix(uid, "auth:")
	} else if strings.HasPrefix(uid, "oneid:") {
		lidStr := strings.TrimPrefix(uid, "oneid:")
		if lid, err := strconv.ParseInt(lidStr, 10, 64); err == nil {
			var resolved string
			if s.db.QueryRowContext(ctx, `SELECT id FROM auth_user WHERE legacy_oneid_id = ? LIMIT 1`, lid).Scan(&resolved) == nil && resolved != "" {
				uid = resolved
			}
		}
	} else if lid, err := strconv.ParseInt(uid, 10, 64); err == nil {
		var resolved string
		if s.db.QueryRowContext(ctx, `SELECT id FROM auth_user WHERE legacy_oneid_id = ? LIMIT 1`, lid).Scan(&resolved) == nil && resolved != "" {
			uid = resolved
		}
	}
	s.revokeAllUserSessions(ctx, uid)
	s.RecordAudit(ctx, uid, "fwpt-portal", "ADMIN_REVOKE_ALL_SESSIONS", ip, "SUCCESS", "operator="+operator)
	return uid, nil
}

// ListAdminClients returns all registered OIDC clients with live usage statistics.
func (s *Store) ListAdminClients(ctx context.Context) ([]AdminClientItem, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("database not initialized")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT client_id, app_name, redirect_uris, allowed_scopes, access_ttl_sec, refresh_ttl_sec, template_config, enabled
		FROM auth_client_app
		ORDER BY client_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokenStats := make(map[string][2]int)
	if tRows, tErr := s.db.QueryContext(ctx, `
		SELECT client_id, COUNT(*), COUNT(DISTINCT user_id)
		FROM auth_refresh_token
		WHERE revoked = 0 AND expires_at > NOW()
		GROUP BY client_id
	`); tErr == nil {
		for tRows.Next() {
			var cid string
			var tc, uc int
			if tRows.Scan(&cid, &tc, &uc) == nil {
				tokenStats[cid] = [2]int{tc, uc}
			}
		}
		_ = tRows.Close()
	}

	auditStats := make(map[string]int)
	if aRows, aErr := s.db.QueryContext(ctx, `
		SELECT client_id, COUNT(*)
		FROM auth_audit_log
		WHERE client_id IS NOT NULL AND client_id <> '' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
		GROUP BY client_id
	`); aErr == nil {
		for aRows.Next() {
			var cid string
			var cnt int
			if aRows.Scan(&cid, &cnt) == nil {
				auditStats[cid] = cnt
			}
		}
		_ = aRows.Close()
	}

	out := make([]AdminClientItem, 0, 20)
	for rows.Next() {
		var it AdminClientItem
		var ruRaw, scRaw, tplRaw string
		var en int
		if rows.Scan(&it.ClientID, &it.AppName, &ruRaw, &scRaw, &it.AccessTTLSec, &it.RefreshTTLSec, &tplRaw, &en) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(ruRaw), &it.RedirectURIs)
		_ = json.Unmarshal([]byte(scRaw), &it.AllowedScopes)
		_ = json.Unmarshal([]byte(tplRaw), &it.TemplateConfig)
		it.Enabled = en == 1
		it.AllowRegister = it.TemplateConfig.AllowRegister
		it.BrandColor = it.TemplateConfig.BrandColor
		it.SystemKey = NormalizeSystemKey(it.ClientID)
		ts := tokenStats[it.ClientID]
		it.ActiveTokens = ts[0]
		it.ActiveTokenUsers = ts[1]
		it.AuditEvents30d = auditStats[it.ClientID]
		out = append(out, it)
	}
	return out, nil
}

// UpdateAdminClient updates enabled, allowRegister, and TTL settings for an OIDC client app and reloads memory cache.
func (s *Store) UpdateAdminClient(ctx context.Context, operator, ip, clientID string, enabled, allowRegister *bool, accessTTL, refreshTTL *int) error {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return errors.New("缺少 client_id")
	}
	var tplRaw string
	var curEn, curAccess, curRefresh int
	if err := s.db.QueryRowContext(ctx, `SELECT template_config, enabled, access_ttl_sec, refresh_ttl_sec FROM auth_client_app WHERE client_id = ?`, cid).
		Scan(&tplRaw, &curEn, &curAccess, &curRefresh); err != nil {
		return errors.New("未找到指定 OIDC 客户端")
	}
	var tpl TemplateConfig
	_ = json.Unmarshal([]byte(tplRaw), &tpl)
	if allowRegister != nil {
		tpl.AllowRegister = *allowRegister
	}
	nextEn := curEn
	if enabled != nil {
		if *enabled {
			nextEn = 1
		} else {
			nextEn = 0
		}
	}
	nextAccess := curAccess
	if accessTTL != nil && *accessTTL >= 60 && *accessTTL <= 86400 {
		nextAccess = *accessTTL
	}
	nextRefresh := curRefresh
	if refreshTTL != nil && *refreshTTL >= 3600 && *refreshTTL <= 365*86400 {
		nextRefresh = *refreshTTL
	}
	nextTplBytes, _ := json.Marshal(tpl)
	if _, err := s.db.ExecContext(ctx, `
		UPDATE auth_client_app SET enabled = ?, access_ttl_sec = ?, refresh_ttl_sec = ?, template_config = ? WHERE client_id = ?
	`, nextEn, nextAccess, nextRefresh, string(nextTplBytes), cid); err != nil {
		return err
	}
	_ = s.ReloadClients()
	s.RecordAudit(ctx, "", cid, "ADMIN_UPDATE_CLIENT", ip, "SUCCESS",
		fmt.Sprintf("operator=%s enabled=%d allowReg=%v accessTTL=%d refreshTTL=%d", operator, nextEn, tpl.AllowRegister, nextAccess, nextRefresh))
	return nil
}

// ListAdminSecurityEvents returns recent identity security events with severity classification & 24h risk stats.
func (s *Store) ListAdminSecurityEvents(ctx context.Context, actionFilter, resultFilter string, limit int) ([]AdminSecurityEvent, map[string]int, error) {
	if s == nil || s.db == nil {
		return nil, nil, errors.New("database not initialized")
	}
	if limit <= 0 || limit > 200 {
		limit = 100
	}

	var fail24h, replay30d, deletions30d, totalEvents int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_audit_log`).Scan(&totalEvents)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_audit_log WHERE (result IN ('FAILED','BLOCKED') OR action = 'LOGIN_FAIL') AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)`).Scan(&fail24h)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_audit_log WHERE action = 'RT_REPLAY_DETECTED' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)`).Scan(&replay30d)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_audit_log WHERE action = 'DELETE_ACCOUNT' AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)`).Scan(&deletions30d)

	conds := []string{"1=1"}
	args := make([]any, 0, 4)
	if af := strings.TrimSpace(actionFilter); af != "" {
		conds = append(conds, "a.action = ?")
		args = append(args, af)
	}
	if rf := strings.TrimSpace(resultFilter); rf != "" {
		conds = append(conds, "a.result = ?")
		args = append(args, rf)
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT a.id, COALESCE(a.user_id,''),
		       COALESCE((SELECT c.identifier FROM auth_credential c WHERE c.user_id = a.user_id AND c.cred_type IN ('USERNAME','SH_USERNAME') ORDER BY c.id ASC LIMIT 1), COALESCE(u.display_name,'')),
		       COALESCE(u.display_name,''), COALESCE(a.client_id,''), a.action, a.ip_addr, a.result, a.detail, a.created_at
		FROM auth_audit_log a
		LEFT JOIN auth_user u ON u.id = a.user_id
		WHERE %s
		ORDER BY a.id DESC
		LIMIT ?
	`, strings.Join(conds, " AND "))

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	events := make([]AdminSecurityEvent, 0)
	for rows.Next() {
		var ev AdminSecurityEvent
		var cat sql.NullTime
		if rows.Scan(&ev.ID, &ev.UserID, &ev.Username, &ev.DisplayName, &ev.ClientID, &ev.Action, &ev.IPAddr, &ev.Result, &ev.Detail, &cat) != nil {
			continue
		}
		ev.CreatedAt, _ = formatTime(cat)
		if ev.ClientID != "" {
			ev.SystemKey = NormalizeSystemKey(ev.ClientID)
			ev.SystemName = SystemLabel(ev.SystemKey)
		} else {
			ev.SystemKey = "portal"
			ev.SystemName = "OneID 认证中心"
		}
		ev.Severity = classifySecuritySeverity(ev.Action, ev.Result)
		events = append(events, ev)
	}

	stats := map[string]int{
		"totalEvents":  totalEvents,
		"fail24h":      fail24h,
		"replay30d":    replay30d,
		"deletions30d": deletions30d,
	}
	return events, stats, nil
}

func classifySecuritySeverity(action, result string) string {
	act := strings.ToUpper(strings.TrimSpace(action))
	res := strings.ToUpper(strings.TrimSpace(result))
	if act == "RT_REPLAY_DETECTED" || res == "BLOCKED" || act == "DELETE_ACCOUNT" {
		return "HIGH"
	}
	if act == "LOGIN_FAIL" || res == "FAILED" || strings.HasPrefix(act, "ADMIN_") || act == "CHANGE_PASSWORD" {
		return "MEDIUM"
	}
	return "INFO"
}

func maskSID(sid string) string {
	if len(sid) <= 10 {
		return sid
	}
	return sid[:6] + "…" + sid[len(sid)-4:]
}
