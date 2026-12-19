package testdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type clientRow struct {
	ClientID       string
	AppName        string
	RedirectURIs   string
	AllowedScopes  string
	AccessTTLSec   int
	RefreshTTLSec  int
	TemplateConfig string
	Enabled        int
}

type userRow struct {
	ID          string
	LegacyOneID *int64
	DisplayName string
	Email       *string
	Phone       *string
	RoleCode    string
	Status      int
}

type credRow struct {
	ID         int64
	UserID     string
	CredType   string
	Identifier string
	SecretHash string
	LegacyAlg  string
	Verified   int
}

type sessionRow struct {
	SID       string
	UserID    string
	IPAddr    string
	UserAgent string
	Revoked   int
	ExpiresAt time.Time
}

type refreshRow struct {
	ID        string
	FamilyID  string
	TokenHash string
	UserID    string
	ClientID  string
	SID       string
	Used      int
	Revoked   int
	ExpiresAt time.Time
}

type auditRow struct {
	UserID   *string
	ClientID *string
	Action   string
	IPAddr   string
	Result   string
	Detail   string
}

type oauthBindingRow struct {
	ID        int64
	UserID    string
	Provider  string
	OpenID    string
	UnionID   *string
	Nickname  string
	AvatarURL string
	CreatedAt time.Time
}

type state struct {
	nextCredID    int64
	nextOAuthID   int64
	clients       map[string]clientRow
	users         map[string]userRow
	creds         map[int64]credRow
	sessions      map[string]sessionRow
	refreshes     map[string]refreshRow
	oauthBindings map[int64]oauthBindingRow
	audits        []auditRow
}

func newState() *state {
	return &state{
		nextCredID:    1,
		nextOAuthID:   1,
		clients:       make(map[string]clientRow),
		users:         make(map[string]userRow),
		creds:         make(map[int64]credRow),
		sessions:      make(map[string]sessionRow),
		refreshes:     make(map[string]refreshRow),
		oauthBindings: make(map[int64]oauthBindingRow),
	}
}

func (st *state) clone() *state {
	cp := &state{
		nextCredID:    st.nextCredID,
		nextOAuthID:   st.nextOAuthID,
		clients:       make(map[string]clientRow, len(st.clients)),
		users:         make(map[string]userRow, len(st.users)),
		creds:         make(map[int64]credRow, len(st.creds)),
		sessions:      make(map[string]sessionRow, len(st.sessions)),
		refreshes:     make(map[string]refreshRow, len(st.refreshes)),
		oauthBindings: make(map[int64]oauthBindingRow, len(st.oauthBindings)),
		audits:        append([]auditRow(nil), st.audits...),
	}
	for k, v := range st.clients {
		cp.clients[k] = v
	}
	for k, v := range st.users {
		u := v
		if v.LegacyOneID != nil {
			x := *v.LegacyOneID
			u.LegacyOneID = &x
		}
		if v.Email != nil {
			x := *v.Email
			u.Email = &x
		}
		if v.Phone != nil {
			x := *v.Phone
			u.Phone = &x
		}
		cp.users[k] = u
	}
	for k, v := range st.creds {
		cp.creds[k] = v
	}
	for k, v := range st.sessions {
		cp.sessions[k] = v
	}
	for k, v := range st.refreshes {
		cp.refreshes[k] = v
	}
	for k, v := range st.oauthBindings {
		b := v
		if v.UnionID != nil {
			x := *v.UnionID
			b.UnionID = &x
		}
		cp.oauthBindings[k] = b
	}
	return cp
}

// Instance holds an isolated in-memory MySQL-like database for tests.
type Instance struct {
	mu    sync.Mutex
	state *state
	dsn   string
}

var (
	regMu      sync.Mutex
	instances  = make(map[string]*Instance)
	driverOnce sync.Once
	seqCounter atomic.Int64
)

// Open creates a fresh, isolated in-memory *sql.DB and its handle for assertions/fixtures.
func Open() (*sql.DB, *Instance, error) {
	driverOnce.Do(func() {
		sql.Register("fwpt_mem_mysql", memDriver{})
	})
	dsn := fmt.Sprintf("memdb-%d", seqCounter.Add(1))
	inst := &Instance{
		state: newState(),
		dsn:   dsn,
	}
	regMu.Lock()
	instances[dsn] = inst
	regMu.Unlock()

	db, err := sql.Open("fwpt_mem_mysql", dsn)
	if err != nil {
		return nil, nil, err
	}
	return db, inst, nil
}

// SetLegacyOneID sets legacy_oneid_id on an existing user for testing JWT claim propagation.
func (inst *Instance) SetLegacyOneID(uid string, legacyID int64) {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if u, ok := inst.state.users[uid]; ok {
		v := legacyID
		u.LegacyOneID = &v
		inst.state.users[uid] = u
	}
}

// SetUserRole sets role_code on an existing user for testing admin/RBAC paths.
func (inst *Instance) SetUserRole(uid, role string) {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if u, ok := inst.state.users[uid]; ok {
		u.RoleCode = role
		inst.state.users[uid] = u
	}
}

// CredIdentifiers returns all (credType -> identifier) pairs for a user.
func (inst *Instance) CredIdentifiers(uid string) map[string][]string {
	inst.mu.Lock()
	defer inst.mu.Unlock()
	out := make(map[string][]string)
	for _, c := range inst.state.creds {
		if c.UserID == uid {
			out[c.CredType] = append(out[c.CredType], c.Identifier)
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

type memDriver struct{}

func (memDriver) Open(name string) (driver.Conn, error) {
	regMu.Lock()
	inst, ok := instances[name]
	regMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown memdb instance: %s", name)
	}
	return &memConn{inst: inst}, nil
}

type memConn struct {
	inst  *Instance
	inTx  bool
	draft *state
}

func (c *memConn) Prepare(query string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *memConn) Close() error { return nil }

func (c *memConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *memConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.inst.mu.Lock()
	c.draft = c.inst.state.clone()
	c.inTx = true
	c.inst.mu.Unlock()
	return &memTx{conn: c}, nil
}

type memTx struct {
	conn *memConn
}

func (t *memTx) Commit() error {
	t.conn.inst.mu.Lock()
	defer t.conn.inst.mu.Unlock()
	if t.conn.inTx && t.conn.draft != nil {
		t.conn.inst.state = t.conn.draft
	}
	t.conn.inTx = false
	t.conn.draft = nil
	return nil
}

func (t *memTx) Rollback() error {
	t.conn.inTx = false
	t.conn.draft = nil
	return nil
}

func (c *memConn) withState(fn func(st *state) error) error {
	if c.inTx {
		return fn(c.draft)
	}
	c.inst.mu.Lock()
	defer c.inst.mu.Unlock()
	return fn(c.inst.state)
}

func normalizeSQL(q string) string {
	return strings.ToLower(strings.Join(strings.Fields(q), " "))
}

func argStr(v driver.Value) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(x)
	}
}

func argOptStr(v driver.Value) *string {
	if v == nil {
		return nil
	}
	s := argStr(v)
	return &s
}

func argInt(v driver.Value) int {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case int64:
		return int(x)
	case int:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func argInt64(v driver.Value) int64 {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	default:
		return 0
	}
}

func argTime(v driver.Value) time.Time {
	if t, ok := v.(time.Time); ok {
		return t
	}
	return time.Time{}
}

func namedToValues(args []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

func (c *memConn) ExecContext(_ context.Context, query string, namedArgs []driver.NamedValue) (driver.Result, error) {
	q := normalizeSQL(query)
	args := namedToValues(namedArgs)

	if strings.Contains(q, "huiqitong_erp.sys_user") {
		return driver.RowsAffected(0), nil
	}

	var affected int64
	err := c.withState(func(st *state) error {
		switch {
		case strings.HasPrefix(q, "insert into auth_client_app"):
			cid := argStr(args[0])
			if _, exists := st.clients[cid]; exists {
				return fmt.Errorf("Duplicate entry %q for key 'PRIMARY'", cid)
			}
			st.clients[cid] = clientRow{
				ClientID:       cid,
				AppName:        argStr(args[1]),
				RedirectURIs:   argStr(args[2]),
				AllowedScopes:  argStr(args[3]),
				AccessTTLSec:   argInt(args[4]),
				RefreshTTLSec:  argInt(args[5]),
				TemplateConfig: argStr(args[6]),
				Enabled:        argInt(args[7]),
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_client_app set app_name = ?, redirect_uris = ?, allowed_scopes = ?, template_config = ? where client_id = ?"):
			cid := argStr(args[4])
			row, ok := st.clients[cid]
			if !ok {
				return nil
			}
			row.AppName = argStr(args[0])
			row.RedirectURIs = argStr(args[1])
			row.AllowedScopes = argStr(args[2])
			row.TemplateConfig = argStr(args[3])
			st.clients[cid] = row
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_client_app set enabled = ?, access_ttl_sec = ?, refresh_ttl_sec = ?, template_config = ? where client_id = ?"):
			cid := argStr(args[4])
			row, ok := st.clients[cid]
			if !ok {
				return nil
			}
			row.Enabled = argInt(args[0])
			row.AccessTTLSec = argInt(args[1])
			row.RefreshTTLSec = argInt(args[2])
			row.TemplateConfig = argStr(args[3])
			st.clients[cid] = row
			affected = 1
			return nil

		case strings.HasPrefix(q, "insert into auth_user (id, display_name, email, phone, role_code, status)"):
			uid := argStr(args[0])
			st.users[uid] = userRow{
				ID:          uid,
				DisplayName: argStr(args[1]),
				Email:       argOptStr(args[2]),
				Phone:       argOptStr(args[3]),
				RoleCode:    "USER",
				Status:      1,
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_user set display_name = ?, email = ?, phone = ? where id = ?"):
			uid := argStr(args[3])
			u, ok := st.users[uid]
			if !ok {
				return nil
			}
			u.DisplayName = argStr(args[0])
			u.Email = argOptStr(args[1])
			u.Phone = argOptStr(args[2])
			st.users[uid] = u
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_user set status = 0"):
			uid := argStr(args[0])
			u, ok := st.users[uid]
			if !ok {
				return nil
			}
			u.Status = 0
			u.DisplayName = "已注销用户"
			u.Email = nil
			u.Phone = nil
			st.users[uid] = u
			affected = 1
			return nil

		case strings.HasPrefix(q, "insert into auth_credential"):
			uid := argStr(args[0])
			var ctype, ident, hash, alg string
			var ver int
			switch {
			case strings.Contains(q, "'username'"):
				ctype, ident, hash, alg, ver = "USERNAME", argStr(args[1]), argStr(args[2]), "ARGON2ID", 1
			case strings.Contains(q, "'phone'"):
				ctype, ident, hash, alg, ver = "PHONE", argStr(args[1]), argStr(args[2]), "ARGON2ID", 0
			case strings.Contains(q, "'email'"):
				ctype, ident, hash, alg, ver = "EMAIL", argStr(args[1]), argStr(args[2]), "ARGON2ID", 0
			default:
				ctype, ident, hash, alg, ver = argStr(args[1]), argStr(args[2]), argStr(args[3]), argStr(args[4]), 0
			}
			for _, existing := range st.creds {
				if existing.CredType == ctype && existing.Identifier == ident {
					return fmt.Errorf("Duplicate entry '%s-%s' for key 'uk_auth_cred_type_id'", ctype, ident)
				}
			}
			id := st.nextCredID
			st.nextCredID++
			st.creds[id] = credRow{
				ID:         id,
				UserID:     uid,
				CredType:   ctype,
				Identifier: ident,
				SecretHash: hash,
				LegacyAlg:  alg,
				Verified:   ver,
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_credential set identifier = ?, verified = 0 where id = ?"):
			newIdent := argStr(args[0])
			id := argInt64(args[1])
			cur, ok := st.creds[id]
			if !ok {
				return nil
			}
			for _, existing := range st.creds {
				if existing.ID != id && existing.CredType == cur.CredType && existing.Identifier == newIdent {
					return fmt.Errorf("Duplicate entry '%s-%s' for key 'uk_auth_cred_type_id'", cur.CredType, newIdent)
				}
			}
			cur.Identifier = newIdent
			cur.Verified = 0
			st.creds[id] = cur
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_credential set secret_hash = ?, legacy_alg = 'argon2id' where user_id = ?"):
			hash := argStr(args[0])
			uid := argStr(args[1])
			for id, cr := range st.creds {
				if cr.UserID == uid {
					cr.SecretHash = hash
					cr.LegacyAlg = "ARGON2ID"
					st.creds[id] = cr
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "update auth_credential set secret_hash = ?, legacy_alg = 'argon2id' where id = ?"):
			hash := argStr(args[0])
			id := argInt64(args[1])
			if cr, ok := st.creds[id]; ok {
				cr.SecretHash = hash
				cr.LegacyAlg = "ARGON2ID"
				st.creds[id] = cr
				affected = 1
			}
			return nil

		case strings.HasPrefix(q, "update auth_credential set identifier = concat"):
			suffix := argStr(args[0])
			uid := argStr(args[1])
			for id, cr := range st.creds {
				if cr.UserID == uid {
					cr.Identifier = cr.Identifier + suffix
					cr.SecretHash = ""
					st.creds[id] = cr
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "delete from auth_credential where user_id = ? and cred_type = ? and id <> ?"):
			uid, ctype, keepID := argStr(args[0]), argStr(args[1]), argInt64(args[2])
			for id, cr := range st.creds {
				if cr.UserID == uid && cr.CredType == ctype && id != keepID {
					delete(st.creds, id)
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "delete from auth_credential where user_id = ? and cred_type = ?"):
			uid, ctype := argStr(args[0]), argStr(args[1])
			for id, cr := range st.creds {
				if cr.UserID == uid && cr.CredType == ctype {
					delete(st.creds, id)
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "insert into auth_session"):
			sid := argStr(args[0])
			st.sessions[sid] = sessionRow{
				SID:       sid,
				UserID:    argStr(args[1]),
				IPAddr:    argStr(args[2]),
				UserAgent: argStr(args[3]),
				Revoked:   0,
				ExpiresAt: argTime(args[4]),
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_session set revoked = 1 where sid = ?"):
			sid := argStr(args[0])
			if s, ok := st.sessions[sid]; ok {
				s.Revoked = 1
				st.sessions[sid] = s
				affected = 1
			}
			return nil

		case strings.HasPrefix(q, "update auth_session set revoked = 1 where user_id = ?"):
			uid := argStr(args[0])
			for sid, s := range st.sessions {
				if s.UserID == uid {
					s.Revoked = 1
					st.sessions[sid] = s
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "insert into auth_refresh_token"):
			rtID := argStr(args[0])
			st.refreshes[rtID] = refreshRow{
				ID:        rtID,
				FamilyID:  argStr(args[1]),
				TokenHash: argStr(args[2]),
				UserID:    argStr(args[3]),
				ClientID:  argStr(args[4]),
				SID:       argStr(args[5]),
				Used:      0,
				Revoked:   0,
				ExpiresAt: argTime(args[6]),
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_refresh_token set used = 1 where id = ? and used = 0"):
			id := argStr(args[0])
			if r, ok := st.refreshes[id]; ok && r.Used == 0 {
				r.Used = 1
				st.refreshes[id] = r
				affected = 1
			}
			return nil

		case strings.HasPrefix(q, "update auth_refresh_token set revoked = 1 where family_id = ?"):
			fam := argStr(args[0])
			for id, r := range st.refreshes {
				if r.FamilyID == fam {
					r.Revoked = 1
					st.refreshes[id] = r
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "update auth_refresh_token set revoked = 1 where sid = ?"):
			sid := argStr(args[0])
			for id, r := range st.refreshes {
				if r.SID == sid {
					r.Revoked = 1
					st.refreshes[id] = r
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "update auth_refresh_token set revoked = 1 where user_id = ?"):
			uid := argStr(args[0])
			for id, r := range st.refreshes {
				if r.UserID == uid {
					r.Revoked = 1
					st.refreshes[id] = r
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "insert into auth_audit_log"):
			st.audits = append(st.audits, auditRow{
				UserID:   argOptStr(args[0]),
				ClientID: argOptStr(args[1]),
				Action:   argStr(args[2]),
				IPAddr:   argStr(args[3]),
				Result:   argStr(args[4]),
				Detail:   argStr(args[5]),
			})
			affected = 1
			return nil

		case strings.HasPrefix(q, "insert into auth_oauth_binding"):
			uid := argStr(args[0])
			prov := argStr(args[1])
			oid := argStr(args[2])
			unid := argOptStr(args[3])
			nick := argStr(args[4])
			av := argStr(args[5])
			for _, existing := range st.oauthBindings {
				if existing.Provider == prov && existing.OpenID == oid {
					return fmt.Errorf("Duplicate entry '%s-%s' for key 'uk_oauth_provider_openid'", prov, oid)
				}
				if existing.UserID == uid && existing.Provider == prov {
					return fmt.Errorf("Duplicate entry '%s-%s' for key 'uk_oauth_user_provider'", uid, prov)
				}
			}
			id := st.nextOAuthID
			st.nextOAuthID++
			st.oauthBindings[id] = oauthBindingRow{
				ID:        id,
				UserID:    uid,
				Provider:  prov,
				OpenID:    oid,
				UnionID:   unid,
				Nickname:  nick,
				AvatarURL: av,
				CreatedAt: time.Now(),
			}
			affected = 1
			return nil

		case strings.HasPrefix(q, "update auth_oauth_binding set"):
			unid := argStr(args[0])
			nick := argStr(args[1])
			av := argStr(args[2])
			id := argInt64(args[3])
			if b, ok := st.oauthBindings[id]; ok {
				if unid != "" {
					u := unid
					b.UnionID = &u
				}
				if nick != "" {
					b.Nickname = nick
				}
				if av != "" {
					b.AvatarURL = av
				}
				st.oauthBindings[id] = b
				affected = 1
			}
			return nil

		case strings.HasPrefix(q, "delete from auth_oauth_binding where user_id = ? and provider = ?"):
			uid, prov := argStr(args[0]), argStr(args[1])
			for id, b := range st.oauthBindings {
				if b.UserID == uid && b.Provider == prov {
					delete(st.oauthBindings, id)
					affected++
				}
			}
			return nil

		case strings.HasPrefix(q, "delete from auth_oauth_binding where user_id = ?"):
			uid := argStr(args[0])
			for id, b := range st.oauthBindings {
				if b.UserID == uid {
					delete(st.oauthBindings, id)
					affected++
				}
			}
			return nil

		default:
			return fmt.Errorf("memdb unsupported exec: %s", q)
		}
	})
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(affected), nil
}

func (c *memConn) QueryContext(_ context.Context, query string, namedArgs []driver.NamedValue) (driver.Rows, error) {
	q := normalizeSQL(query)
	args := namedToValues(namedArgs)

	if strings.Contains(q, "huiqitong_erp.sys_user") {
		return &memRows{cols: []string{"col"}}, nil
	}

	var result *memRows
	err := c.withState(func(st *state) error {
		switch {
		case q == "select template_config from auth_client_app where client_id = ?":
			cid := argStr(args[0])
			rows := [][]driver.Value{}
			if r, ok := st.clients[cid]; ok {
				rows = append(rows, []driver.Value{r.TemplateConfig})
			}
			result = &memRows{cols: []string{"template_config"}, data: rows}
			return nil

		case q == "select template_config, enabled, access_ttl_sec, refresh_ttl_sec from auth_client_app where client_id = ?":
			cid := argStr(args[0])
			rows := [][]driver.Value{}
			if r, ok := st.clients[cid]; ok {
				rows = append(rows, []driver.Value{r.TemplateConfig, int64(r.Enabled), int64(r.AccessTTLSec), int64(r.RefreshTTLSec)})
			}
			result = &memRows{cols: []string{"template_config", "enabled", "access_ttl_sec", "refresh_ttl_sec"}, data: rows}
			return nil

		case strings.HasPrefix(q, "select client_id, app_name, redirect_uris, allowed_scopes, access_ttl_sec, refresh_ttl_sec, template_config, enabled from auth_client_app"):
			keys := make([]string, 0, len(st.clients))
			for k := range st.clients {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			rows := make([][]driver.Value, 0, len(keys))
			for _, k := range keys {
				r := st.clients[k]
				rows = append(rows, []driver.Value{
					r.ClientID, r.AppName, r.RedirectURIs, r.AllowedScopes,
					int64(r.AccessTTLSec), int64(r.RefreshTTLSec), r.TemplateConfig, int64(r.Enabled),
				})
			}
			result = &memRows{
				cols: []string{"client_id", "app_name", "redirect_uris", "allowed_scopes", "access_ttl_sec", "refresh_ttl_sec", "template_config", "enabled"},
				data: rows,
			}
			return nil

		case strings.HasPrefix(q, "select id, legacy_oneid_id, display_name, coalesce(email, ''), coalesce(phone, ''), role_code, status from auth_user where id = ?"):
			uid := argStr(args[0])
			rows := [][]driver.Value{}
			if u, ok := st.users[uid]; ok {
				var lid any
				if u.LegacyOneID != nil {
					lid = *u.LegacyOneID
				}
				em := ""
				if u.Email != nil {
					em = *u.Email
				}
				ph := ""
				if u.Phone != nil {
					ph = *u.Phone
				}
				rows = append(rows, []driver.Value{u.ID, lid, u.DisplayName, em, ph, u.RoleCode, int64(u.Status)})
			}
			result = &memRows{
				cols: []string{"id", "legacy_oneid_id", "display_name", "email", "phone", "role_code", "status"},
				data: rows,
			}
			return nil

		case strings.HasPrefix(q, "select c.id, c.user_id, c.secret_hash, c.legacy_alg, u.legacy_oneid_id, u.display_name"):
			ident := argStr(args[0])
			rows := [][]driver.Value{}
			for _, cr := range sortedCreds(st.creds) {
				if cr.Identifier == ident && cr.SecretHash != "" &&
					(cr.CredType == "USERNAME" || cr.CredType == "PHONE" || cr.CredType == "EMAIL" || cr.CredType == "SH_USERNAME") {
					u, ok := st.users[cr.UserID]
					if !ok {
						continue
					}
					var lid any
					if u.LegacyOneID != nil {
						lid = *u.LegacyOneID
					}
					em, ph := "", ""
					if u.Email != nil {
						em = *u.Email
					}
					if u.Phone != nil {
						ph = *u.Phone
					}
					rows = append(rows, []driver.Value{
						cr.ID, cr.UserID, cr.SecretHash, cr.LegacyAlg,
						lid, u.DisplayName, em, ph, u.RoleCode, int64(u.Status),
					})
				}
			}
			result = &memRows{
				cols: []string{"id", "user_id", "secret_hash", "legacy_alg", "legacy_oneid_id", "display_name", "email", "phone", "role_code", "status"},
				data: rows,
			}
			return nil

		case strings.HasPrefix(q, "select secret_hash, legacy_alg from auth_credential where user_id = ?"):
			uid := argStr(args[0])
			rows := [][]driver.Value{}
			for _, cr := range sortedCreds(st.creds) {
				if cr.UserID == uid && cr.SecretHash != "" {
					rows = append(rows, []driver.Value{cr.SecretHash, cr.LegacyAlg})
				}
			}
			result = &memRows{cols: []string{"secret_hash", "legacy_alg"}, data: rows}
			return nil

		case q == "select user_id from auth_credential where cred_type = ? and identifier = ? limit 1":
			ctype, ident := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, cr := range sortedCreds(st.creds) {
				if cr.CredType == ctype && cr.Identifier == ident {
					rows = append(rows, []driver.Value{cr.UserID})
					break
				}
			}
			result = &memRows{cols: []string{"user_id"}, data: rows}
			return nil

		case q == "select id from auth_credential where user_id = ? and cred_type = ? order by id asc limit 1":
			uid, ctype := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, cr := range sortedCreds(st.creds) {
				if cr.UserID == uid && cr.CredType == ctype {
					rows = append(rows, []driver.Value{cr.ID})
					break
				}
			}
			result = &memRows{cols: []string{"id"}, data: rows}
			return nil

		case q == "select count(*) from auth_credential where user_id = ? and cred_type <> ?":
			uid, ctype := argStr(args[0]), argStr(args[1])
			var cnt int64
			for _, cr := range st.creds {
				if cr.UserID == uid && cr.CredType != ctype {
					cnt++
				}
			}
			result = &memRows{cols: []string{"cnt"}, data: [][]driver.Value{{cnt}}}
			return nil

		case q == "select count(*) from auth_credential where user_id = ? and secret_hash <> ''":
			uid := argStr(args[0])
			var cnt int64
			for _, cr := range st.creds {
				if cr.UserID == uid && cr.SecretHash != "" {
					cnt++
				}
			}
			result = &memRows{cols: []string{"cnt"}, data: [][]driver.Value{{cnt}}}
			return nil

		case q == "select id, user_id, provider, openid, unionid, nickname, avatar_url, created_at from auth_oauth_binding where provider = ? and openid = ?":
			prov, oid := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.Provider == prov && b.OpenID == oid {
					var un any
					if b.UnionID != nil {
						un = *b.UnionID
					}
					rows = append(rows, []driver.Value{b.ID, b.UserID, b.Provider, b.OpenID, un, b.Nickname, b.AvatarURL, b.CreatedAt})
					break
				}
			}
			result = &memRows{cols: []string{"id", "user_id", "provider", "openid", "unionid", "nickname", "avatar_url", "created_at"}, data: rows}
			return nil

		case q == "select id, user_id, provider, openid, unionid, nickname, avatar_url, created_at from auth_oauth_binding where user_id = ? and provider = ?":
			uid, prov := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.UserID == uid && b.Provider == prov {
					var un any
					if b.UnionID != nil {
						un = *b.UnionID
					}
					rows = append(rows, []driver.Value{b.ID, b.UserID, b.Provider, b.OpenID, un, b.Nickname, b.AvatarURL, b.CreatedAt})
					break
				}
			}
			result = &memRows{cols: []string{"id", "user_id", "provider", "openid", "unionid", "nickname", "avatar_url", "created_at"}, data: rows}
			return nil

		case q == "select id, user_id, provider, openid, unionid, nickname, avatar_url, created_at from auth_oauth_binding where user_id = ?":
			uid := argStr(args[0])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.UserID == uid {
					var un any
					if b.UnionID != nil {
						un = *b.UnionID
					}
					rows = append(rows, []driver.Value{b.ID, b.UserID, b.Provider, b.OpenID, un, b.Nickname, b.AvatarURL, b.CreatedAt})
				}
			}
			result = &memRows{cols: []string{"id", "user_id", "provider", "openid", "unionid", "nickname", "avatar_url", "created_at"}, data: rows}
			return nil

		case q == "select id, user_id from auth_oauth_binding where provider = ? and openid = ? limit 1":
			prov, oid := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.Provider == prov && b.OpenID == oid {
					rows = append(rows, []driver.Value{b.ID, b.UserID})
					break
				}
			}
			result = &memRows{cols: []string{"id", "user_id"}, data: rows}
			return nil

		case q == "select user_id from auth_oauth_binding where provider = ? and openid = ? limit 1":
			prov, oid := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.Provider == prov && b.OpenID == oid {
					rows = append(rows, []driver.Value{b.UserID})
					break
				}
			}
			result = &memRows{cols: []string{"user_id"}, data: rows}
			return nil

		case q == "select openid from auth_oauth_binding where user_id = ? and provider = ? limit 1":
			uid, prov := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.UserID == uid && b.Provider == prov {
					rows = append(rows, []driver.Value{b.OpenID})
					break
				}
			}
			result = &memRows{cols: []string{"openid"}, data: rows}
			return nil

		case q == "select id from auth_oauth_binding where user_id = ? and provider = ? limit 1":
			uid, prov := argStr(args[0]), argStr(args[1])
			rows := [][]driver.Value{}
			for _, b := range st.oauthBindings {
				if b.UserID == uid && b.Provider == prov {
					rows = append(rows, []driver.Value{b.ID})
					break
				}
			}
			result = &memRows{cols: []string{"id"}, data: rows}
			return nil

		case q == "select count(*) from auth_oauth_binding where user_id = ? and provider <> ?":
			uid, prov := argStr(args[0]), argStr(args[1])
			var cnt int64
			for _, b := range st.oauthBindings {
				if b.UserID == uid && b.Provider != prov {
					cnt++
				}
			}
			result = &memRows{cols: []string{"cnt"}, data: [][]driver.Value{{cnt}}}
			return nil

		case strings.HasPrefix(q, "select s.user_id, s.revoked, s.expires_at, u.status from auth_session s join auth_user u"):
			sid := argStr(args[0])
			rows := [][]driver.Value{}
			if s, ok := st.sessions[sid]; ok {
				if u, uok := st.users[s.UserID]; uok {
					rows = append(rows, []driver.Value{s.UserID, int64(s.Revoked), s.ExpiresAt, int64(u.Status)})
				}
			}
			result = &memRows{cols: []string{"user_id", "revoked", "expires_at", "status"}, data: rows}
			return nil

		case strings.HasPrefix(q, "select id, family_id, user_id, client_id, sid, used, revoked, expires_at from auth_refresh_token where token_hash = ?"):
			h := argStr(args[0])
			rows := [][]driver.Value{}
			for _, r := range st.refreshes {
				if r.TokenHash == h {
					rows = append(rows, []driver.Value{
						r.ID, r.FamilyID, r.UserID, r.ClientID, r.SID,
						int64(r.Used), int64(r.Revoked), r.ExpiresAt,
					})
					break
				}
			}
			result = &memRows{
				cols: []string{"id", "family_id", "user_id", "client_id", "sid", "used", "revoked", "expires_at"},
				data: rows,
			}
			return nil

		default:
			return fmt.Errorf("memdb unsupported query: %s", q)
		}
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func sortedCreds(m map[int64]credRow) []credRow {
	out := make([]credRow, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type memRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *memRows) Columns() []string { return r.cols }
func (r *memRows) Close() error      { return nil }
func (r *memRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}
