package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	authcrypto "fwpt-auth/internal/crypto"
)

var (
	ErrClientNotFound    = errors.New("未注册的客户端应用")
	ErrInvalidRedirect   = errors.New("未授权的回调地址")
	ErrInvalidCreds      = errors.New("账号或密码不正确")
	ErrAccountDisabled   = errors.New("账号已被冻结禁用")
	ErrRateLimited       = errors.New("尝试次数过多，请5分钟后再试")
	ErrUserExists        = errors.New("该用户名或手机号已被注册")
	ErrCodeInvalid       = errors.New("授权码无效或已过期")
	ErrTokenCompromised  = errors.New("检测到刷新令牌重放异常，已强制全端注销")
	ErrRefreshInvalid    = errors.New("刷新令牌无效或已过期")
)

type conflictError struct {
	msg string
}

func (e conflictError) Error() string { return e.msg }
func (e conflictError) Unwrap() error { return ErrUserExists }

type FooterLink struct {
	Label string `json:"label"`
	Href  string `json:"href"`
}

type TemplateConfig struct {
	AppName       string       `json:"app_name"`
	Slogan        string       `json:"slogan"`
	BrandColor    string       `json:"brand_color"`
	BrandGrad     string       `json:"brand_grad"`
	IconKey       string       `json:"icon_key"`
	AuthMethods   []string     `json:"auth_methods"`
	AllowRegister bool         `json:"allow_register"`
	FooterLinks   []FooterLink `json:"footer_links"`
}

type ClientApp struct {
	ClientID       string         `json:"client_id"`
	AppName        string         `json:"app_name"`
	RedirectURIs   []string       `json:"redirect_uris"`
	AllowedScopes  []string       `json:"allowed_scopes"`
	AccessTTLSec   int            `json:"access_ttl_sec"`
	RefreshTTLSec  int            `json:"refresh_ttl_sec"`
	TemplateConfig TemplateConfig `json:"template_config"`
	Enabled        bool           `json:"enabled"`
}

type AuthUser struct {
	ID          string
	LegacyOneID *int64
	DisplayName string
	Email       string
	Phone       string
	Role        string
	Status      int
}

type AuthCodeEntry struct {
	Code          string
	UserID        string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	SID           string
	ExpiresAt     time.Time
}

type Store struct {
	db  *sql.DB
	rdb *redis.Client

	mu             sync.RWMutex
	memClients     map[string]*ClientApp
	memCodes       map[string]AuthCodeEntry
	memFailCnt     map[string]failEntry
	memBindTickets map[string]OAuthBindTicket
	memQRSessions  map[string]OAuthQRSession
}

type failEntry struct {
	count   int
	untilAt time.Time
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func New(mysqlDSN, redisAddr, redisPass string) (*Store, error) {
	db, err := sql.Open("mysql", mysqlDSN)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(15 * time.Minute)
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("ping mysql: %w", err)
	}

	var rdb *redis.Client
	if strings.TrimSpace(redisAddr) != "" {
		cand := redis.NewClient(&redis.Options{
			Addr:         redisAddr,
			Password:     redisPass,
			DB:           0,
			DialTimeout:  2 * time.Second,
			ReadTimeout:  2 * time.Second,
			WriteTimeout: 2 * time.Second,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := cand.Ping(ctx).Err(); err == nil {
			rdb = cand
		} else {
			_ = cand.Close()
		}
		cancel()
	}

	s := &Store{
		db:             db,
		rdb:            rdb,
		memClients:     make(map[string]*ClientApp),
		memCodes:       make(map[string]AuthCodeEntry),
		memFailCnt:     make(map[string]failEntry),
		memBindTickets: make(map[string]OAuthBindTicket),
		memQRSessions:  make(map[string]OAuthQRSession),
	}
	if err := s.ensureSchema(); err != nil {
		return nil, err
	}
	if err := s.seedPresetClients(); err != nil {
		return nil, err
	}
	if err := s.ReloadClients(); err != nil {
		return nil, err
	}
	return s, nil
}

// NewWithDB initializes a Store backed by an existing *sql.DB (used in tests and custom pool setups).
func NewWithDB(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("db is required")
	}
	s := &Store{
		db:             db,
		memClients:     make(map[string]*ClientApp),
		memCodes:       make(map[string]AuthCodeEntry),
		memFailCnt:     make(map[string]failEntry),
		memBindTickets: make(map[string]OAuthBindTicket),
		memQRSessions:  make(map[string]OAuthQRSession),
	}
	if err := s.seedPresetClients(); err != nil {
		return nil, err
	}
	if err := s.ReloadClients(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) HasRedis(ctx context.Context) bool {
	if s.rdb == nil {
		return false
	}
	return s.rdb.Ping(ctx).Err() == nil
}

func (s *Store) ensureSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS auth_user (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			legacy_oneid_id BIGINT NULL UNIQUE,
			display_name VARCHAR(128) NOT NULL DEFAULT '',
			email VARCHAR(128) NULL,
			phone VARCHAR(32) NULL,
			role_code VARCHAR(64) NOT NULL DEFAULT 'USER',
			avatar_url VARCHAR(512) NULL,
			status TINYINT NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			KEY idx_auth_user_phone (phone),
			KEY idx_auth_user_email (email)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_credential (
			id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			cred_type VARCHAR(24) NOT NULL,
			identifier VARCHAR(128) NOT NULL,
			secret_hash VARCHAR(255) NOT NULL DEFAULT '',
			legacy_alg VARCHAR(24) NOT NULL DEFAULT 'ARGON2ID',
			verified TINYINT NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			UNIQUE KEY uk_auth_cred_type_id (cred_type, identifier),
			KEY idx_auth_cred_user (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_client_app (
			client_id VARCHAR(64) NOT NULL PRIMARY KEY,
			app_name VARCHAR(128) NOT NULL,
			redirect_uris JSON NOT NULL,
			allowed_scopes JSON NOT NULL,
			access_ttl_sec INT NOT NULL DEFAULT 900,
			refresh_ttl_sec INT NOT NULL DEFAULT 2592000,
			template_config JSON NOT NULL,
			enabled TINYINT NOT NULL DEFAULT 1,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_session (
			sid VARCHAR(64) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			ip_addr VARCHAR(64) NOT NULL DEFAULT '',
			user_agent VARCHAR(255) NOT NULL DEFAULT '',
			revoked TINYINT NOT NULL DEFAULT 0,
			expires_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			KEY idx_auth_sess_user (user_id),
			KEY idx_auth_sess_exp (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_refresh_token (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			family_id VARCHAR(64) NOT NULL,
			token_hash VARCHAR(64) NOT NULL,
			user_id VARCHAR(64) NOT NULL,
			client_id VARCHAR(64) NOT NULL,
			sid VARCHAR(64) NOT NULL,
			used TINYINT NOT NULL DEFAULT 0,
			revoked TINYINT NOT NULL DEFAULT 0,
			expires_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY uk_auth_rt_hash (token_hash),
			KEY idx_auth_rt_family (family_id),
			KEY idx_auth_rt_sid (sid)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_audit_log (
			id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
			user_id VARCHAR(64) NULL,
			client_id VARCHAR(64) NULL,
			action VARCHAR(64) NOT NULL,
			ip_addr VARCHAR(64) NOT NULL DEFAULT '',
			result VARCHAR(32) NOT NULL DEFAULT 'SUCCESS',
			detail VARCHAR(500) NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			KEY idx_auth_audit_user_time (user_id, created_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS auth_oauth_binding (
			id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			provider VARCHAR(32) NOT NULL,
			openid VARCHAR(128) NOT NULL,
			unionid VARCHAR(128) NULL,
			nickname VARCHAR(128) NOT NULL DEFAULT '',
			avatar_url VARCHAR(512) NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			UNIQUE KEY uk_oauth_provider_openid (provider, openid),
			UNIQUE KEY uk_oauth_user_provider (user_id, provider),
			KEY idx_oauth_unionid (provider, unionid)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("ensure schema failed: %w", err)
		}
	}
	return nil
}

// PresetClients returns the built-in FWPT client applications seeded on startup.
func PresetClients() []ClientApp {
	return []ClientApp{
		{
			ClientID:      "fwpt-portal",
			AppName:       "FWPT 数字工作台",
			RedirectURIs:  []string{"https://fwpt.cn/auth/callback", "https://fwpt.cn/", "http://localhost:*/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "FWPT 统一通行证", Slogan: "一账号通行全平台十大研发、零售与效率产品",
				BrandColor: "#2563EB", BrandGrad: "linear-gradient(135deg,#1D4ED8 0%,#2563EB 55%,#38BDF8 100%)",
				IconKey: "nexus", AuthMethods: []string{"password", "phone_code", "email_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "返回门户首页", Href: "/"}},
			},
		},
		{
			ClientID:      "xynote-desktop",
			AppName:       "小悦笔记 XyNote",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "xynote://auth/callback", "https://fwpt.cn/xynote/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "小悦笔记 XyNote", Slogan: "本地优先笔记 · 全平台端到端加密同步",
				BrandColor: "#2383E2", BrandGrad: "linear-gradient(135deg,#1B6EC2 0%,#2383E2 100%)",
				IconKey: "note", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "下载桌面版", Href: "/xynote/#download"}, {Label: "进入小悦网页版", Href: "/xynote/"}},
			},
		},
		{
			ClientID:      "xynote-web",
			AppName:       "小悦笔记网页版",
			RedirectURIs:  []string{"https://fwpt.cn/xynote/callback", "https://fwpt.cn/xynote/"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "小悦笔记 Web", Slogan: "随时随地多端云同步 · 知识库与多维表格",
				BrandColor: "#2383E2", BrandGrad: "linear-gradient(135deg,#1B6EC2 0%,#2383E2 100%)",
				IconKey: "note", AuthMethods: []string{"password", "email_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "下载桌面客户端", Href: "/xynote/#download"}},
			},
		},
		{
			ClientID:      "pinshot-desktop",
			AppName:       "瞬贴 PinShot",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "pinshot://auth/callback", "https://fwpt.cn/pinshot.html", "https://fwpt.cn/pinshot/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "瞬贴 PinShot", Slogan: "跨平台原生截图、贴图、录屏与多端授权同步",
				BrandColor: "#0850E0", BrandGrad: "linear-gradient(135deg,#0850E0 0%,#2563EB 55%,#38BDF8 100%)",
				IconKey: "pinshot", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "瞬贴官网与购买", Href: "/pinshot.html"}},
			},
		},
		{
			ClientID:      "seahorse-web",
			AppName:       "海马智慧门店",
			RedirectURIs:  []string{"https://fwpt.cn/seahorse/callback", "https://fwpt.cn/seahorse/", "http://localhost:*/callback"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "海马智慧门店", Slogan: "海马会员，记住每位好客 · 收银与会员双轨储值",
				BrandColor: "#0D9488", BrandGrad: "linear-gradient(135deg,#0284C7 0%,#0D9488 55%,#2DD4BF 100%)",
				IconKey: "store", AuthMethods: []string{"password", "phone_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{
					{Label: "新商户入驻开店", Href: "/seahorse/#/tenant-register"},
					{Label: "员工自助入职", Href: "/seahorse/#/staff-register"},
				},
			},
		},
		{
			ClientID:      "seahorse-app",
			AppName:       "海马门店 App",
			RedirectURIs:  []string{"seahorse://auth/callback", "http://127.0.0.1:*/callback"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "海马门店移动收银端", Slogan: "POS 开单 · 扫码核销 · 实时业绩看板",
				BrandColor: "#0D9488", BrandGrad: "linear-gradient(135deg,#0284C7 0%,#0D9488 55%,#2DD4BF 100%)",
				IconKey: "store", AuthMethods: []string{"password", "phone_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{{Label: "门店引导页", Href: "/seahorse/guide"}},
			},
		},
		{
			ClientID:      "seahorse-desktop",
			AppName:       "海马智慧门店 POS 桌面端",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "seahorse://auth/callback", "https://fwpt.cn/seahorse/callback", "https://fwpt.cn/seahorse/", "tauri://localhost/", "http://tauri.localhost/"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "海马智慧门店 POS", Slogan: "海马桌面收银台 · 扫码开单 · 会员储值与交接班",
				BrandColor: "#0D9488", BrandGrad: "linear-gradient(135deg,#0284C7 0%,#0D9488 55%,#2DD4BF 100%)",
				IconKey: "store", AuthMethods: []string{"password", "phone_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{{Label: "门店引导页", Href: "/seahorse/guide"}},
			},
		},
		{
			ClientID:      "pacer-web",
			AppName:       "稳骥 PacerSQL",
			RedirectURIs:  []string{"https://fwpt.cn/pacer/callback", "https://fwpt.cn/pacer/", "pacer://auth/callback", "http://127.0.0.1:*/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "稳骥 PacerSQL", Slogan: "企业级 SQL 审核 · 审批流 · 变更闪回治理平台",
				BrandColor: "#4F46E5", BrandGrad: "linear-gradient(135deg,#4F46E5 0%,#6366F1 55%,#38BDF8 100%)",
				IconKey: "database", AuthMethods: []string{"password", "email_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{{Label: "产品文档", Href: "/pacer/guide"}},
			},
		},
		{
			ClientID:      "wmerp-web",
			AppName:       "WM-ERP 云仓进销存",
			RedirectURIs:  []string{"https://fwpt.cn/wm-erp/callback", "https://fwpt.cn/wm-erp/"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "WM-ERP 云仓进销存", Slogan: "扫码出入库 · 多仓调拨 · PDA 协同盘点",
				BrandColor: "#EA580C", BrandGrad: "linear-gradient(135deg,#EA580C 0%,#F59E0B 100%)",
				IconKey: "warehouse", AuthMethods: []string{"password", "phone_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{{Label: "PDA 指南", Href: "/wm-erp/guide"}},
			},
		},
		{
			ClientID:      "rockvault-app",
			AppName:       "磐石密码本 RockVault",
			RedirectURIs:  []string{"https://fwpt.cn/rockvault/callback", "http://127.0.0.1:*/callback", "rockvault://auth/callback"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "磐石密码本 RockVault", Slogan: "零知识加密云同步 · 跨端自动填充与 2FA 令牌",
				BrandColor: "#059669", BrandGrad: "linear-gradient(135deg,#047857 0%,#10B981 55%,#34D399 100%)",
				IconKey: "shield", AuthMethods: []string{"password", "email_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "客户端下载", Href: "/rockvault/guide#sec-client-downloads"}},
			},
		},
		{
			ClientID:      "party-game",
			AppName:       "聚会桌游吧",
			RedirectURIs:  []string{"https://fwpt.cn/party-game/callback", "https://fwpt.cn/party-game/", "http://127.0.0.1:*/callback"},
			AllowedScopes: []string{"openid", "profile", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 604800,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "聚会桌游吧", Slogan: "多人实时联机 · 语音开黑房间 · 一键扫码加入",
				BrandColor: "#DB2777", BrandGrad: "linear-gradient(135deg,#DB2777 0%,#EC4899 55%,#A855F7 100%)",
				IconKey: "gamepad", AuthMethods: []string{"password", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "桌游指南", Href: "/party-game/guide"}},
			},
		},
		{
			ClientID:      "ultrawall-desktop",
			AppName:       "极境超壁 UltraWall",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "ultrawall://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/ultrawall.html", "https://fwpt.cn/ultrawall/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "极境超壁 UltraWall", Slogan: "4K/8K 超高清零拷贝动态壁纸工作台 · 全平台统一通行",
				BrandColor: "#2563EB", BrandGrad: "linear-gradient(135deg,#1D4ED8 0%,#2563EB 55%,#06B6D4 100%)",
				IconKey: "spark", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "UltraWall 官网下载", Href: "/ultrawall.html"}},
			},
		},
		{
			ClientID:      "arcshell-desktop",
			AppName:       "ArcShell 智能运维终端",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "arcshell://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/arcshell.html", "https://fwpt.cn/arcshell/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "ArcShell 智能终端", Slogan: "跨平台 SSH / 串口 / SFTP 与 AI MCP 运维工作台",
				BrandColor: "#0284C7", BrandGrad: "linear-gradient(135deg,#0284C7 0%,#0EA5E9 55%,#10B981 100%)",
				IconKey: "terminal", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "ArcShell 官网下载", Href: "/arcshell.html"}},
			},
		},
		{
			ClientID:      "cleardiff-desktop",
			AppName:       "明镜比对 ClearDiff",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "cleardiff://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/cleardiff.html", "https://fwpt.cn/cleardiff/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "明镜比对 ClearDiff", Slogan: "离线专业文件、目录、表格、图片与 Git 比对合并工具",
				BrandColor: "#1E66F5", BrandGrad: "linear-gradient(135deg,#2563EB 0%,#0EA5E9 100%)",
				IconKey: "diff", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "ClearDiff 官网下载", Href: "/cleardiff.html"}},
			},
		},
		{
			ClientID:      "pinshot-harmonyos",
			AppName:       "瞬贴 PinShot 鸿蒙版",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "pinshot://auth/callback", "https://fwpt.cn/pinshot.html", "https://fwpt.cn/pinshot/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "瞬贴 PinShot (HarmonyOS)", Slogan: "鸿蒙原生截图、置顶贴图、离线 OCR 与多端授权同步",
				BrandColor: "#0850E0", BrandGrad: "linear-gradient(135deg,#0850E0 0%,#2563EB 55%,#38BDF8 100%)",
				IconKey: "pinshot", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "瞬贴官网与购买", Href: "/pinshot.html"}},
			},
		},
		{
			ClientID:      "pacer-ide",
			AppName:       "稳骥 PacerGrip IDE",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "pacergrip://auth/callback", "pacer://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/pacer/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "稳骥 PacerGrip IDE", Slogan: "跨平台原生数据库 IDE · 企业级 SQL 审核与变更治理",
				BrandColor: "#4F46E5", BrandGrad: "linear-gradient(135deg,#4F46E5 0%,#6366F1 55%,#38BDF8 100%)",
				IconKey: "database", AuthMethods: []string{"password", "email_code"}, AllowRegister: false,
				FooterLinks: []FooterLink{{Label: "下载原生 IDE", Href: "/pacer/guide#desktop-ide"}},
			},
		},
		{
			ClientID:      "arrow_game",
			AppName:       "箭头消消乐 ArrowTurns",
			RedirectURIs:  []string{"https://fwpt.cn/arrow-game/callback", "https://fwpt.cn/arrow/callback", "https://fwpt.cn/arrow.html", "arrowgame://auth/callback", "http://127.0.0.1:*/callback", "http://localhost:*/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "箭头消消乐 ArrowTurns", Slogan: "空间拓扑逻辑解谜 · 跨端关卡进度云端同步",
				BrandColor: "#0EA5E9", BrandGrad: "linear-gradient(135deg,#0284C7 0%,#0EA5E9 55%,#38BDF8 100%)",
				IconKey: "gamepad", AuthMethods: []string{"password", "phone_code", "email_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "箭头消消乐专页", Href: "/arrow.html"}},
			},
		},
		{
			ClientID:      "purezip-desktop",
			AppName:       "PureZip 纯净压缩",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "purezip://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/purezip.html", "https://fwpt.cn/purezip/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "PureZip 纯净压缩", Slogan: "安全离线跨平台压缩解压工作台 · 全端通行证同步",
				BrandColor: "#2563EB", BrandGrad: "linear-gradient(135deg,#1D4ED8 0%,#2563EB 55%,#0EA5E9 100%)",
				IconKey: "archive", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "PureZip 官网下载", Href: "/purezip.html"}},
			},
		},
		{
			ClientID:      "purepdf-desktop",
			AppName:       "澄阅 PDF (PurePDF)",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "purepdf://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/purepdf.html", "https://fwpt.cn/purepdf/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "澄阅 PDF (PurePDF)", Slogan: "纯离线跨平台 PDF 阅读、批注与编辑工作台",
				BrandColor: "#DC2626", BrandGrad: "linear-gradient(135deg,#B91C1C 0%,#DC2626 55%,#F97316 100%)",
				IconKey: "document", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "PurePDF 官网下载", Href: "/purepdf.html"}},
			},
		},
		{
			ClientID:      "swiftdisk-desktop",
			AppName:       "迅盘管家 SwiftDisk",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "swiftdisk://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/swiftdisk.html", "https://fwpt.cn/swiftdisk/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "迅盘管家 SwiftDisk", Slogan: "极速文件搜索 · 磁盘空间透视与安全清理工作台",
				BrandColor: "#0891B2", BrandGrad: "linear-gradient(135deg,#0E7490 0%,#0891B2 55%,#22D3EE 100%)",
				IconKey: "disk", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "SwiftDisk 官网下载", Href: "/swiftdisk.html"}},
			},
		},
		{
			ClientID:      "apiforge-desktop",
			AppName:       "棱镜接口 ApiForge",
			RedirectURIs:  []string{"http://127.0.0.1:*/callback", "http://localhost:*/callback", "apiforge://auth/callback", "tauri://localhost/", "http://tauri.localhost/", "https://fwpt.cn/apiforge.html", "https://fwpt.cn/apiforge/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "棱镜接口 ApiForge", Slogan: "本地优先多协议 API 调试、抓包代理与压测工作台",
				BrandColor: "#4F46E5", BrandGrad: "linear-gradient(135deg,#4338CA 0%,#4F46E5 55%,#8B5CF6 100%)",
				IconKey: "api", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "ApiForge 官网下载", Href: "/apiforge.html"}},
			},
		},
		{
			ClientID:      "fwpt-companion",
			AppName:       "FWPT Companion 浏览器伴侣",
			RedirectURIs:  []string{"https://fwpt.cn/companion.html", "https://fwpt.cn/companion/callback", "https://*.chromiumapp.org/*", "http://127.0.0.1:*/callback", "http://localhost:*/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "FWPT Companion", Slogan: "8 合 1 跨浏览器效率伴侣 · 规则与剪藏云端同步",
				BrandColor: "#2563EB", BrandGrad: "linear-gradient(135deg,#1D4ED8 0%,#2563EB 55%,#10B981 100%)",
				IconKey: "extension", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "Companion 扩展介绍", Href: "/companion.html"}},
			},
		},
		{
			ClientID:      "arrowchime-app",
			AppName:       "箭弦清音 ArrowChime",
			RedirectURIs:  []string{"https://fwpt.cn/arrowchime.html", "https://fwpt.cn/arrowchime/callback", "https://wmsir.github.io/ArrowChime/", "arrowchime://auth/callback", "http://127.0.0.1:*/callback", "http://localhost:*/callback"},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName: "箭弦清音 ArrowChime", Slogan: "方向拨弦 · 十二名曲 · 千关交错箭头解谜",
				BrandColor: "#7C3AED", BrandGrad: "linear-gradient(135deg,#7C3AED 0%,#0EA5E9 100%)",
				IconKey: "chime", AuthMethods: []string{"password", "email_code", "phone_code"}, AllowRegister: true,
				FooterLinks: []FooterLink{{Label: "箭弦清音专页", Href: "/arrowchime.html"}},
			},
		},
		{
			ClientID: "sanguo-td",
			AppName:  "烽火三国：阵防奇谋",
			RedirectURIs: []string{
				"https://wmsir.github.io/sanguo-td/",
				"https://wmsir.github.io/sanguo-td/index.html",
				"https://wmsir.github.io/sanguo-td/mobile.html",
				"https://fwpt.cn/sanguo-td/",
				"https://fwpt.cn/sanguo-td/index.html",
				"https://fwpt.cn/sanguo-td/mobile.html",
				"https://fwpt.cn/sanguo-td/callback",
				"http://localhost:*/",
				"http://localhost:*/index.html",
				"http://localhost:*/mobile.html",
				"http://127.0.0.1:*/",
				"http://127.0.0.1:*/index.html",
				"http://127.0.0.1:*/mobile.html",
				"tauri://localhost/",
				"http://tauri.localhost/",
				"https://localhost/",
			},
			AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
			AccessTTLSec:  900,
			RefreshTTLSec: 2592000,
			Enabled:       true,
			TemplateConfig: TemplateConfig{
				AppName:       "烽火三国：阵防奇谋",
				Slogan:        "写实2.5D三国塔防 · 全平台账号云端通行",
				BrandColor:    "#B91C1C",
				BrandGrad:     "linear-gradient(135deg,#7F1D1D 0%,#B91C1C 52%,#D97706 100%)",
				IconKey:       "gamepad",
				AuthMethods:   []string{"password", "phone_code", "email_code"},
				AllowRegister: true,
				FooterLinks: []FooterLink{
					{Label: "PC网页版", Href: "https://wmsir.github.io/sanguo-td/"},
					{Label: "手机触屏版", Href: "https://wmsir.github.io/sanguo-td/mobile.html"},
				},
			},
		},
	}
}

func mergePresetTemplateConfig(preset TemplateConfig, existingJSON string) TemplateConfig {
	merged := preset
	if strings.TrimSpace(existingJSON) == "" {
		return merged
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(existingJSON), &raw); err != nil {
		return merged
	}
	if allowRaw, ok := raw["allow_register"]; ok {
		var allow bool
		if err := json.Unmarshal(allowRaw, &allow); err == nil {
			merged.AllowRegister = allow
		}
	}
	return merged
}

func (s *Store) seedPresetClients() error {
	presets := PresetClients()

	for _, c := range presets {
		ruJSON, _ := json.Marshal(c.RedirectURIs)
		scJSON, _ := json.Marshal(c.AllowedScopes)

		var existingTpl string
		qErr := s.db.QueryRow(
			`SELECT template_config FROM auth_client_app WHERE client_id = ?`,
			c.ClientID,
		).Scan(&existingTpl)
		if qErr == nil {
			mergedTpl := mergePresetTemplateConfig(c.TemplateConfig, existingTpl)
			tplJSON, _ := json.Marshal(mergedTpl)
			if _, err := s.db.Exec(
				`UPDATE auth_client_app
				 SET app_name = ?, redirect_uris = ?, allowed_scopes = ?, template_config = ?
				 WHERE client_id = ?`,
				c.AppName, string(ruJSON), string(scJSON), string(tplJSON), c.ClientID,
			); err != nil {
				return fmt.Errorf("update preset client %s: %w", c.ClientID, err)
			}
			continue
		}
		if !errors.Is(qErr, sql.ErrNoRows) {
			return fmt.Errorf("query preset client %s: %w", c.ClientID, qErr)
		}

		tplJSON, _ := json.Marshal(c.TemplateConfig)
		enVal := 1
		if !c.Enabled {
			enVal = 0
		}
		_, err := s.db.Exec(
			`INSERT INTO auth_client_app (client_id, app_name, redirect_uris, allowed_scopes, access_ttl_sec, refresh_ttl_sec, template_config, enabled)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ClientID, c.AppName, string(ruJSON), string(scJSON), c.AccessTTLSec, c.RefreshTTLSec, string(tplJSON), enVal,
		)
		if err != nil {
			// Handle concurrent startup race gracefully by falling back to merge-update.
			if strings.Contains(err.Error(), "Duplicate") {
				if rErr := s.db.QueryRow(`SELECT template_config FROM auth_client_app WHERE client_id = ?`, c.ClientID).Scan(&existingTpl); rErr == nil {
					mergedTpl := mergePresetTemplateConfig(c.TemplateConfig, existingTpl)
					mergedJSON, _ := json.Marshal(mergedTpl)
					if _, uErr := s.db.Exec(
						`UPDATE auth_client_app
						 SET app_name = ?, redirect_uris = ?, allowed_scopes = ?, template_config = ?
						 WHERE client_id = ?`,
						c.AppName, string(ruJSON), string(scJSON), string(mergedJSON), c.ClientID,
					); uErr == nil {
						continue
					}
				}
			}
			return fmt.Errorf("seed client %s: %w", c.ClientID, err)
		}
	}
	return nil
}

func (s *Store) ReloadClients() error {
	rows, err := s.db.Query(`SELECT client_id, app_name, redirect_uris, allowed_scopes, access_ttl_sec, refresh_ttl_sec, template_config, enabled FROM auth_client_app`)
	if err != nil {
		return err
	}
	defer rows.Close()

	next := make(map[string]*ClientApp)
	for rows.Next() {
		var c ClientApp
		var ruRaw, scRaw, tplRaw string
		var en int
		if err := rows.Scan(&c.ClientID, &c.AppName, &ruRaw, &scRaw, &c.AccessTTLSec, &c.RefreshTTLSec, &tplRaw, &en); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(ruRaw), &c.RedirectURIs)
		_ = json.Unmarshal([]byte(scRaw), &c.AllowedScopes)
		_ = json.Unmarshal([]byte(tplRaw), &c.TemplateConfig)
		c.Enabled = en == 1
		next[c.ClientID] = &c
	}
	s.mu.Lock()
	s.memClients = next
	s.mu.Unlock()
	return rows.Err()
}

func (s *Store) GetClient(clientID string) (*ClientApp, error) {
	s.mu.RLock()
	c, ok := s.memClients[strings.TrimSpace(clientID)]
	s.mu.RUnlock()
	if !ok || !c.Enabled {
		return nil, ErrClientNotFound
	}
	return c, nil
}

func (s *Store) ListPublicClients() []*ClientApp {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*ClientApp, 0, len(s.memClients))
	for _, c := range s.memClients {
		if c.Enabled {
			out = append(out, c)
		}
	}
	return out
}

func IsRedirectAllowed(client *ClientApp, rawURI string) bool {
	if client == nil || strings.TrimSpace(rawURI) == "" {
		return false
	}
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" {
		return false
	}
	for _, pat := range client.RedirectURIs {
		if pat == rawURI {
			return true
		}
		// Loopback wildcard port match per RFC 8252 Section 7.3: http://127.0.0.1:*/callback
		if strings.Contains(pat, ":*/") {
			pu, perr := url.Parse(strings.Replace(pat, ":*", "", 1))
			if perr == nil &&
				u.User == nil &&
				u.RawQuery == "" &&
				u.Fragment == "" &&
				strings.EqualFold(u.Scheme, pu.Scheme) &&
				(u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") &&
				u.Hostname() == pu.Hostname() &&
				u.Path == pu.Path {
				return true
			}
		}
		// Browser extension identity redirect pattern: https://*.chromiumapp.org/*
		if pat == "https://*.chromiumapp.org/*" {
			host := strings.ToLower(u.Hostname())
			const suffix = ".chromiumapp.org"
			if strings.EqualFold(u.Scheme, "https") &&
				u.User == nil &&
				u.Port() == "" &&
				u.RawQuery == "" &&
				u.Fragment == "" &&
				!strings.Contains(u.Path, "..") &&
				strings.HasSuffix(host, suffix) {
				label := strings.TrimSuffix(host, suffix)
				if isSingleDNSLabel(label) {
					return true
				}
			}
		}
	}
	return false
}

func isSingleDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		ch := label[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
			return false
		}
	}
	return true
}

func (s *Store) checkAndBumpFailure(key string, clear bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if clear {
		delete(s.memFailCnt, key)
		return nil
	}
	if len(s.memFailCnt) > 1000 {
		for k, v := range s.memFailCnt {
			if !v.untilAt.IsZero() && v.untilAt.Before(now) {
				delete(s.memFailCnt, k)
			}
		}
	}
	cur := s.memFailCnt[key]
	if !cur.untilAt.IsZero() && cur.untilAt.After(now) {
		return ErrRateLimited
	}
	if cur.untilAt.Before(now) && !cur.untilAt.IsZero() {
		cur = failEntry{}
	}
	cur.count++
	if cur.count >= 5 {
		cur.untilAt = now.Add(5 * time.Minute)
	}
	s.memFailCnt[key] = cur
	if cur.count >= 5 {
		return ErrRateLimited
	}
	return nil
}

func (s *Store) isLocked(key string) bool {
	s.mu.RLock()
	cur, ok := s.memFailCnt[key]
	s.mu.RUnlock()
	return ok && !cur.untilAt.IsZero() && cur.untilAt.After(time.Now())
}

func (s *Store) AuthenticatePassword(ctx context.Context, account, rawPassword, ip string) (*AuthUser, error) {
	id := strings.TrimSpace(account)
	if id == "" || rawPassword == "" {
		return nil, ErrInvalidCreds
	}
	lockKey := "acct:" + strings.ToLower(id)
	if s.isLocked(lockKey) {
		return nil, ErrRateLimited
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT c.id, c.user_id, c.secret_hash, c.legacy_alg,
		       u.legacy_oneid_id, u.display_name, COALESCE(u.email, ''), COALESCE(u.phone, ''), u.role_code, u.status
		FROM auth_credential c
		JOIN auth_user u ON u.id = c.user_id
		WHERE c.identifier = ? AND c.cred_type IN ('USERNAME', 'PHONE', 'EMAIL', 'SH_USERNAME')
		  AND c.secret_hash <> ''
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matchedUser *AuthUser
	var matchedCredID int64
	var needsUpgrade bool
	var sawRow bool
	var disabled bool

	for rows.Next() {
		sawRow = true
		var credID int64
		var legacyID sql.NullInt64
		var uid, hash, alg, dname, email, phone, role string
		var status int
		if err := rows.Scan(&credID, &uid, &hash, &alg, &legacyID, &dname, &email, &phone, &role, &status); err != nil {
			continue
		}
		ok, upg := authcrypto.VerifyPassword(rawPassword, hash, alg)
		if ok {
			if status != 1 {
				disabled = true
				break
			}
			var lidPtr *int64
			if legacyID.Valid {
				v := legacyID.Int64
				lidPtr = &v
			}
			matchedUser = &AuthUser{ID: uid, LegacyOneID: lidPtr, DisplayName: dname, Email: email, Phone: phone, Role: role, Status: status}
			matchedCredID = credID
			needsUpgrade = upg
			break
		}
	}
	if disabled {
		return nil, ErrAccountDisabled
	}
	if !sawRow || matchedUser == nil {
		// Bridge OneID 1.0 (huiqitong_erp.sys_user) transparently so accounts registered
		// or updated on fwpt.cn portal / Pacer / XyNote also work immediately in OneID 2.0.
		if bridged, bErr := s.tryBridgeLegacyOneIDLogin(ctx, id, rawPassword); bErr != nil {
			if errors.Is(bErr, ErrAccountDisabled) {
				return nil, ErrAccountDisabled
			}
		} else if bridged != nil {
			_ = s.checkAndBumpFailure(lockKey, true)
			s.RecordAudit(ctx, bridged.ID, "", "LOGIN_SUCCESS", ip, "SUCCESS", "bridged_legacy_oneid")
			return bridged, nil
		}
		_ = s.checkAndBumpFailure(lockKey, false)
		s.RecordAudit(ctx, "", "", "LOGIN_FAIL", ip, "FAILED", "identifier="+id)
		return nil, ErrInvalidCreds
	}
	_ = s.checkAndBumpFailure(lockKey, true)

	if needsUpgrade {
		if newHash, herr := authcrypto.HashArgon2id(rawPassword); herr == nil {
			_, _ = s.db.ExecContext(ctx, `UPDATE auth_credential SET secret_hash = ?, legacy_alg = 'ARGON2ID' WHERE id = ?`, newHash, matchedCredID)
		}
	}
	s.RecordAudit(ctx, matchedUser.ID, "", "LOGIN_SUCCESS", ip, "SUCCESS", "")
	return matchedUser, nil
}

// tryBridgeLegacyOneIDLogin checks huiqitong_erp.sys_user on the shared MySQL instance
// and auto-provisions or syncs the user into fwpt_auth upon successful password verification.
func (s *Store) tryBridgeLegacyOneIDLogin(ctx context.Context, identifier, rawPassword string) (*AuthUser, error) {
	if s.db == nil {
		return nil, nil
	}
	var legacyID int64
	var uname, pwdHash, pwdCipher, realName, email, phone, role string
	var status int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, COALESCE(username, ''), COALESCE(password_hash, ''), COALESCE(password_cipher, ''),
		       COALESCE(NULLIF(real_name, ''), COALESCE(username, '')), COALESCE(email, ''), COALESCE(phone, ''),
		       COALESCE(NULLIF(role, ''), 'USER'), COALESCE(status, 1)
		FROM huiqitong_erp.sys_user
		WHERE username = ? OR email = ? OR phone = ?
		ORDER BY id ASC
		LIMIT 1
	`, identifier, identifier, identifier).Scan(&legacyID, &uname, &pwdHash, &pwdCipher, &realName, &email, &phone, &role, &status)
	if err != nil {
		return nil, nil
	}
	matched := false
	if pwdHash != "" {
		if ok, _ := authcrypto.VerifyPassword(rawPassword, pwdHash, ""); ok {
			matched = true
		}
	}
	if !matched && pwdCipher != "" && pwdCipher != pwdHash {
		if ok, _ := authcrypto.VerifyPassword(rawPassword, pwdCipher, ""); ok {
			matched = true
		}
	}
	if !matched {
		return nil, nil
	}
	if status != 1 {
		return nil, ErrAccountDisabled
	}

	argonHash, hErr := authcrypto.HashArgon2id(rawPassword)
	if hErr != nil {
		return nil, hErr
	}

	// Locate or create linked auth_user row
	var uid string
	var existingStatus int
	qErr := s.db.QueryRowContext(ctx, `SELECT id, status FROM auth_user WHERE legacy_oneid_id = ? LIMIT 1`, legacyID).Scan(&uid, &existingStatus)
	if qErr == nil && uid != "" {
		if existingStatus != 1 {
			return nil, ErrAccountDisabled
		}
		_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET display_name = ?, email = ?, phone = ?, role_code = ? WHERE id = ?`,
			realName, nullIfEmpty(email), nullIfEmpty(phone), role, uid)
	} else {
		uid = "usr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:20]
		_, _ = s.db.ExecContext(ctx,
			`INSERT INTO auth_user (id, legacy_oneid_id, display_name, email, phone, role_code, status) VALUES (?, ?, ?, ?, ?, ?, 1)`,
			uid, legacyID, realName, nullIfEmpty(email), nullIfEmpty(phone), role)
	}

	upsertCred := func(credType, ident string) {
		ident = strings.TrimSpace(ident)
		if ident == "" {
			return
		}
		_, _ = s.db.ExecContext(ctx, `
			INSERT INTO auth_credential (user_id, cred_type, identifier, secret_hash, legacy_alg, verified)
			VALUES (?, ?, ?, ?, 'ARGON2ID', 1)
			ON DUPLICATE KEY UPDATE secret_hash = VALUES(secret_hash), legacy_alg = 'ARGON2ID'
		`, uid, credType, ident, argonHash)
	}
	upsertCred("USERNAME", uname)
	upsertCred("EMAIL", email)
	upsertCred("PHONE", phone)

	lid := legacyID
	return &AuthUser{
		ID:          uid,
		LegacyOneID: &lid,
		DisplayName: realName,
		Email:       email,
		Phone:       phone,
		Role:        role,
		Status:      1,
	}, nil
}

func (s *Store) RegisterUser(ctx context.Context, username, rawPassword, phone, email, displayName, ip string) (*AuthUser, error) {
	uname := strings.TrimSpace(username)
	ph := strings.TrimSpace(phone)
	em := strings.TrimSpace(email)
	dname := strings.TrimSpace(displayName)
	if dname == "" {
		dname = uname
	}
	if len(uname) < 3 || len(rawPassword) < 6 {
		return nil, errors.New("用户名至少3位且密码不少于6位")
	}
	if strings.TrimSpace(ip) != "" {
		if err := s.checkAndBumpFailure("reg:ip:"+strings.TrimSpace(ip), false); err != nil {
			return nil, err
		}
	}
	hash, err := authcrypto.HashArgon2id(rawPassword)
	if err != nil {
		return nil, err
	}
	uid := "usr_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:20]

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_user (id, display_name, email, phone, role_code, status) VALUES (?, ?, ?, ?, 'USER', 1)`,
		uid, dname, nullIfEmpty(em), nullIfEmpty(ph),
	); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_credential (user_id, cred_type, identifier, secret_hash, legacy_alg, verified) VALUES (?, 'USERNAME', ?, ?, 'ARGON2ID', 1)`,
		uid, uname, hash,
	); err != nil {
		if strings.Contains(err.Error(), "Duplicate") {
			return nil, ErrUserExists
		}
		return nil, err
	}
	if ph != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO auth_credential (user_id, cred_type, identifier, secret_hash, legacy_alg, verified) VALUES (?, 'PHONE', ?, ?, 'ARGON2ID', 0)`,
			uid, ph, hash,
		); err != nil {
			if strings.Contains(err.Error(), "Duplicate") {
				return nil, ErrUserExists
			}
			return nil, err
		}
	}
	if em != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO auth_credential (user_id, cred_type, identifier, secret_hash, legacy_alg, verified) VALUES (?, 'EMAIL', ?, ?, 'ARGON2ID', 0)`,
			uid, em, hash,
		); err != nil {
			if strings.Contains(err.Error(), "Duplicate") {
				return nil, ErrUserExists
			}
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	// Best-effort mirror to OneID 1.0 (huiqitong_erp.sys_user) so newly registered users
	// can sign into fwpt.cn portal, Pacer, XyNote, and RockVault immediately.
	var legacyIDPtr *int64
	if bHash, bErr := authcrypto.HashBcrypt(rawPassword); bErr == nil {
		res, mErr := s.db.ExecContext(ctx, `
			INSERT IGNORE INTO huiqitong_erp.sys_user
				(tenant_id, username, password_hash, password_cipher, real_name, email, phone, role, status, email_verified, phone_verified, created_at)
			VALUES ('1', ?, ?, ?, ?, ?, ?, 'USER', 1, 0, 0, NOW())
		`, uname, bHash, bHash, dname, nullIfEmpty(em), nullIfEmpty(ph))
		if mErr == nil {
			if lid, lErr := res.LastInsertId(); lErr == nil && lid > 0 {
				_, _ = s.db.ExecContext(ctx, `UPDATE auth_user SET legacy_oneid_id = ? WHERE id = ? AND legacy_oneid_id IS NULL`, lid, uid)
				legacyIDPtr = &lid
			}
		}
	}

	s.RecordAudit(ctx, uid, "", "REGISTER", ip, "SUCCESS", "username="+uname)
	return &AuthUser{ID: uid, LegacyOneID: legacyIDPtr, DisplayName: dname, Email: em, Phone: ph, Role: "USER", Status: 1}, nil
}

func (s *Store) verifyUserCurrentPassword(ctx context.Context, uid, rawPassword string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT secret_hash, legacy_alg FROM auth_credential
		WHERE user_id = ? AND secret_hash <> ''
	`, uid)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var h, alg string
		if err := rows.Scan(&h, &alg); err != nil {
			continue
		}
		if ok, _ := authcrypto.VerifyPassword(rawPassword, h, alg); ok {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) ChangePassword(ctx context.Context, uid, oldPassword, newPassword, ip string) error {
	if len(newPassword) < 6 {
		return errors.New("新密码长度至少为 6 位")
	}
	ok, err := s.verifyUserCurrentPassword(ctx, uid, oldPassword)
	if err != nil {
		return err
	}
	if !ok {
		s.RecordAudit(ctx, uid, "", "CHANGE_PASSWORD", ip, "FAILED", "invalid_old_password")
		return ErrInvalidCreds
	}
	newArgon, err := authcrypto.HashArgon2id(newPassword)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE auth_credential SET secret_hash = ?, legacy_alg = 'ARGON2ID' WHERE user_id = ?`,
		newArgon, uid,
	); err != nil {
		return err
	}
	// Revoke all active refresh tokens & SSO sessions so stolen tokens cannot persist after password change.
	s.revokeAllUserSessions(ctx, uid)

	// Best-effort sync password to OneID 1.0 (huiqitong_erp.sys_user)
	if u, uErr := s.GetUserByID(ctx, uid); uErr == nil && u.LegacyOneID != nil {
		if bHash, bErr := authcrypto.HashBcrypt(newPassword); bErr == nil {
			_, _ = s.db.ExecContext(ctx,
				`UPDATE huiqitong_erp.sys_user SET password_hash = ?, password_cipher = ? WHERE id = ?`,
				bHash, bHash, *u.LegacyOneID,
			)
		}
	}
	s.RecordAudit(ctx, uid, "", "CHANGE_PASSWORD", ip, "SUCCESS", "")
	return nil
}

func syncContactCredentialTx(ctx context.Context, tx *sql.Tx, uid, credType, oldVal, newVal, secretHash, legacyAlg string) error {
	oldTrim := strings.TrimSpace(oldVal)
	newTrim := strings.TrimSpace(newVal)
	if oldTrim == newTrim {
		return nil
	}
	conflictMsg := "该手机号已被其他账号绑定"
	if credType == "EMAIL" {
		conflictMsg = "该邮箱已被其他账号绑定"
	}

	if newTrim == "" {
		var otherCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM auth_credential WHERE user_id = ? AND cred_type <> ?`,
			uid, credType,
		).Scan(&otherCount); err != nil {
			return err
		}
		if otherCount == 0 {
			return errors.New("无法解绑唯一的登录凭据")
		}
		_, err := tx.ExecContext(ctx,
			`DELETE FROM auth_credential WHERE user_id = ? AND cred_type = ?`,
			uid, credType,
		)
		return err
	}

	var ownerUID string
	qErr := tx.QueryRowContext(ctx,
		`SELECT user_id FROM auth_credential WHERE cred_type = ? AND identifier = ? LIMIT 1`,
		credType, newTrim,
	).Scan(&ownerUID)
	if qErr == nil && ownerUID != uid {
		return conflictError{msg: conflictMsg}
	}
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return qErr
	}

	var existingID int64
	idErr := tx.QueryRowContext(ctx,
		`SELECT id FROM auth_credential WHERE user_id = ? AND cred_type = ? ORDER BY id ASC LIMIT 1`,
		uid, credType,
	).Scan(&existingID)
	if idErr == nil && existingID > 0 {
		if _, err := tx.ExecContext(ctx,
			`UPDATE auth_credential SET identifier = ?, verified = 0 WHERE id = ?`,
			newTrim, existingID,
		); err != nil {
			if strings.Contains(err.Error(), "Duplicate") {
				return conflictError{msg: conflictMsg}
			}
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM auth_credential WHERE user_id = ? AND cred_type = ? AND id <> ?`,
			uid, credType, existingID,
		); err != nil {
			return err
		}
		return nil
	}
	if idErr != nil && !errors.Is(idErr, sql.ErrNoRows) {
		return idErr
	}

	alg := legacyAlg
	if strings.TrimSpace(alg) == "" {
		alg = "ARGON2ID"
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO auth_credential (user_id, cred_type, identifier, secret_hash, legacy_alg, verified) VALUES (?, ?, ?, ?, ?, 0)`,
		uid, credType, newTrim, secretHash, alg,
	); err != nil {
		if strings.Contains(err.Error(), "Duplicate") {
			return conflictError{msg: conflictMsg}
		}
		return err
	}
	return nil
}

func (s *Store) UpdateProfile(ctx context.Context, uid, displayName, email, phone, ip string) (*AuthUser, error) {
	u, err := s.GetUserByID(ctx, uid)
	if err != nil {
		return nil, err
	}
	dname := strings.TrimSpace(displayName)
	if dname == "" {
		dname = u.DisplayName
	}
	if len([]rune(dname)) > 64 {
		return nil, errors.New("显示名称不能超过 64 个字符")
	}
	// 严禁普通用户将显示名称篡改为保留管理员标识，防止跨服务名称冒用
	if !strings.EqualFold(u.Role, "ADMIN") && !strings.EqualFold(u.Role, "SUPER_ADMIN") && !strings.EqualFold(u.Role, "ROOT") {
		switch strings.ToLower(dname) {
		case "admin", "administrator", "root", "system", "superadmin", "super_admin", "superuser", "管理员", "超级管理员", "系统管理员":
			return nil, errors.New("该显示名称为系统保留称谓，请更换其他名称")
		}
	}
	em := strings.TrimSpace(email)
	ph := strings.TrimSpace(phone)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var secretHash, legacyAlg string
	_ = tx.QueryRowContext(ctx, `
		SELECT secret_hash, legacy_alg FROM auth_credential
		WHERE user_id = ? AND secret_hash <> ''
		ORDER BY id ASC
		LIMIT 1
	`, uid).Scan(&secretHash, &legacyAlg)

	if err := syncContactCredentialTx(ctx, tx, uid, "EMAIL", u.Email, em, secretHash, legacyAlg); err != nil {
		return nil, err
	}
	if err := syncContactCredentialTx(ctx, tx, uid, "PHONE", u.Phone, ph, secretHash, legacyAlg); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_user SET display_name = ?, email = ?, phone = ? WHERE id = ?`,
		dname, nullIfEmpty(em), nullIfEmpty(ph), uid,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if u.LegacyOneID != nil {
		_, _ = s.db.ExecContext(ctx,
			`UPDATE huiqitong_erp.sys_user SET real_name = ?, email = ?, phone = ? WHERE id = ?`,
			dname, nullIfEmpty(em), nullIfEmpty(ph), *u.LegacyOneID,
		)
	}
	s.RecordAudit(ctx, uid, "", "UPDATE_PROFILE", ip, "SUCCESS", "")
	return s.GetUserByID(ctx, uid)
}

func (s *Store) DeleteAccount(ctx context.Context, uid, password, ip string) error {
	u, err := s.GetUserByID(ctx, uid)
	if err != nil {
		return err
	}
	if strings.EqualFold(u.Role, "ADMIN") || strings.EqualFold(u.Role, "SUPER_ADMIN") {
		return errors.New("管理员特权账号不允许通过自助接口注销")
	}
	ok, err := s.verifyUserCurrentPassword(ctx, uid, password)
	if err != nil {
		return err
	}
	if !ok {
		s.RecordAudit(ctx, uid, "", "DELETE_ACCOUNT", ip, "FAILED", "invalid_password")
		return ErrInvalidCreds
	}

	suffix := fmt.Sprintf("#del_%d", time.Now().Unix())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_user SET status = 0, display_name = '已注销用户', email = NULL, phone = NULL WHERE id = ?`,
		uid,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_credential SET identifier = CONCAT(LEFT(identifier, 96), ?), secret_hash = '' WHERE user_id = ?`,
		suffix, uid,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_oauth_binding WHERE user_id = ?`,
		uid,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	s.revokeAllUserSessions(ctx, uid)
	if u.LegacyOneID != nil {
		_, _ = s.db.ExecContext(ctx,
			`UPDATE huiqitong_erp.sys_user SET status = 0, email = NULL, phone = NULL, real_name = '已注销用户' WHERE id = ?`,
			*u.LegacyOneID,
		)
	}
	s.RecordAudit(ctx, uid, "", "DELETE_ACCOUNT", ip, "SUCCESS", "self_service_pipl_cancellation")
	return nil
}

func (s *Store) revokeAllUserSessions(ctx context.Context, uid string) {
	if s.rdb != nil {
		if rows, err := s.db.QueryContext(ctx, `SELECT sid FROM auth_session WHERE user_id = ? AND revoked = 0`, uid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var sid string
				if rows.Scan(&sid) == nil && sid != "" {
					_ = s.rdb.Del(ctx, "auth:sso:"+sid).Err()
				}
			}
		}
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE auth_session SET revoked = 1 WHERE user_id = ?`, uid)
	_, _ = s.db.ExecContext(ctx, `UPDATE auth_refresh_token SET revoked = 1 WHERE user_id = ?`, uid)
}

func (s *Store) GetUserByID(ctx context.Context, uid string) (*AuthUser, error) {
	var u AuthUser
	var legacyID sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, legacy_oneid_id, display_name, COALESCE(email, ''), COALESCE(phone, ''), role_code, status FROM auth_user WHERE id = ?`,
		uid,
	).Scan(&u.ID, &legacyID, &u.DisplayName, &u.Email, &u.Phone, &u.Role, &u.Status)
	if err != nil {
		return nil, err
	}
	if legacyID.Valid {
		v := legacyID.Int64
		u.LegacyOneID = &v
	}
	return &u, nil
}

func (s *Store) CreateSSOSession(ctx context.Context, uid, ip, ua string, ttl time.Duration) (string, error) {
	sid, err := authcrypto.RandomURLSafe(24)
	if err != nil {
		return "", err
	}
	exp := time.Now().Add(ttl)
	if len(ua) > 250 {
		ua = ua[:250]
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_session (sid, user_id, ip_addr, user_agent, revoked, expires_at) VALUES (?, ?, ?, ?, 0, ?)`,
		sid, uid, ip, ua, exp,
	); err != nil {
		return "", err
	}
	if s.rdb != nil {
		_ = s.rdb.Set(ctx, "auth:sso:"+sid, uid, ttl).Err()
	}
	return sid, nil
}

func (s *Store) ValidateSSOSession(ctx context.Context, sid string) (string, bool) {
	if s == nil || s.db == nil || strings.TrimSpace(sid) == "" {
		return "", false
	}
	if s.rdb != nil {
		if uid, err := s.rdb.Get(ctx, "auth:sso:"+sid).Result(); err == nil && uid != "" {
			var userStatus int
			uErr := s.db.QueryRowContext(ctx, `SELECT status FROM auth_user WHERE id = ?`, uid).Scan(&userStatus)
			if uErr != nil || userStatus != 1 {
				s.RevokeSession(ctx, sid)
				return "", false
			}
			return uid, true
		}
	}
	var uid string
	var revoked, userStatus int
	var exp time.Time
	err := s.db.QueryRowContext(ctx,
		`SELECT s.user_id, s.revoked, s.expires_at, u.status
		 FROM auth_session s
		 JOIN auth_user u ON u.id = s.user_id
		 WHERE s.sid = ?`, sid,
	).Scan(&uid, &revoked, &exp, &userStatus)
	if err != nil || revoked != 0 || userStatus != 1 || time.Now().After(exp) {
		if err == nil && userStatus != 1 {
			s.RevokeSession(ctx, sid)
		}
		return "", false
	}
	if s.rdb != nil {
		_ = s.rdb.Set(ctx, "auth:sso:"+sid, uid, time.Until(exp)).Err()
	}
	return uid, true
}

// IsSessionActive returns true if sid refers to a non-revoked, unexpired SSO session for an active user.
func (s *Store) IsSessionActive(ctx context.Context, sid string) bool {
	_, ok := s.ValidateSSOSession(ctx, sid)
	return ok
}

func (s *Store) RevokeSession(ctx context.Context, sid string) {
	if sid == "" {
		return
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE auth_session SET revoked = 1 WHERE sid = ?`, sid)
	_, _ = s.db.ExecContext(ctx, `UPDATE auth_refresh_token SET revoked = 1 WHERE sid = ?`, sid)
	if s.rdb != nil {
		_ = s.rdb.Del(ctx, "auth:sso:"+sid).Err()
	}
}

func (s *Store) CreateAuthCode(ctx context.Context, entry AuthCodeEntry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if s.rdb != nil {
		if err := s.rdb.Set(ctx, "auth:code:"+entry.Code, string(raw), time.Until(entry.ExpiresAt)).Err(); err == nil {
			return nil
		}
	}
	s.mu.Lock()
	s.memCodes[entry.Code] = entry
	s.mu.Unlock()
	return nil
}

func (s *Store) ConsumeAuthCode(ctx context.Context, code string) (*AuthCodeEntry, error) {
	if strings.TrimSpace(code) == "" {
		return nil, ErrCodeInvalid
	}
	if s.rdb != nil {
		key := "auth:code:" + code
		val, err := s.rdb.GetDel(ctx, key).Result()
		if err == nil && val != "" {
			var e AuthCodeEntry
			if json.Unmarshal([]byte(val), &e) == nil && time.Now().Before(e.ExpiresAt) {
				return &e, nil
			}
			return nil, ErrCodeInvalid
		}
	}
	s.mu.Lock()
	e, ok := s.memCodes[code]
	if ok {
		delete(s.memCodes, code)
	}
	s.mu.Unlock()
	if !ok || time.Now().After(e.ExpiresAt) {
		return nil, ErrCodeInvalid
	}
	return &e, nil
}

func (s *Store) IssueRefreshToken(ctx context.Context, familyID, uid, clientID, sid string, ttl time.Duration) (string, error) {
	if familyID == "" {
		familyID = "fam_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	raw, err := authcrypto.RandomURLSafe(32)
	if err != nil {
		return "", err
	}
	rtID := "rt_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO auth_refresh_token (id, family_id, token_hash, user_id, client_id, sid, used, revoked, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?)`,
		rtID, familyID, sha256Hex(raw), uid, clientID, sid, time.Now().Add(ttl),
	)
	if err != nil {
		return "", err
	}
	return raw, nil
}

func (s *Store) RotateRefreshToken(ctx context.Context, rawToken, clientID string, ttl time.Duration) (newRT, uid, sid string, err error) {
	h := sha256Hex(rawToken)
	var id, famID, dbUID, dbClientID, dbSID string
	var used, revoked int
	var exp time.Time
	qErr := s.db.QueryRowContext(ctx,
		`SELECT id, family_id, user_id, client_id, sid, used, revoked, expires_at
		 FROM auth_refresh_token WHERE token_hash = ?`, h,
	).Scan(&id, &famID, &dbUID, &dbClientID, &dbSID, &used, &revoked, &exp)
	if qErr != nil {
		return "", "", "", ErrRefreshInvalid
	}
	if dbClientID != clientID || time.Now().After(exp) || revoked != 0 {
		return "", "", "", ErrRefreshInvalid
	}
	if used != 0 {
		// Replay detected! Revoke entire family + SSO session.
		_, _ = s.db.ExecContext(ctx, `UPDATE auth_refresh_token SET revoked = 1 WHERE family_id = ?`, famID)
		s.RevokeSession(ctx, dbSID)
		s.RecordAudit(ctx, dbUID, clientID, "RT_REPLAY_DETECTED", "", "BLOCKED", "family="+famID)
		return "", "", "", ErrTokenCompromised
	}

	res, uErr := s.db.ExecContext(ctx, `UPDATE auth_refresh_token SET used = 1 WHERE id = ? AND used = 0`, id)
	if uErr != nil {
		return "", "", "", uErr
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		_, _ = s.db.ExecContext(ctx, `UPDATE auth_refresh_token SET revoked = 1 WHERE family_id = ?`, famID)
		s.RevokeSession(ctx, dbSID)
		s.RecordAudit(ctx, dbUID, clientID, "RT_REPLAY_DETECTED", "", "BLOCKED", "race family="+famID)
		return "", "", "", ErrTokenCompromised
	}

	nextRT, iErr := s.IssueRefreshToken(ctx, famID, dbUID, clientID, dbSID, ttl)
	if iErr != nil {
		return "", "", "", iErr
	}
	return nextRT, dbUID, dbSID, nil
}

func (s *Store) RecordAudit(ctx context.Context, uid, clientID, action, ip, result, detail string) {
	if len(detail) > 480 {
		detail = detail[:480]
	}
	_, _ = s.db.ExecContext(ctx,
		`INSERT INTO auth_audit_log (user_id, client_id, action, ip_addr, result, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		nullIfEmpty(uid), nullIfEmpty(clientID), action, ip, result, detail,
	)
}

func nullIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}
