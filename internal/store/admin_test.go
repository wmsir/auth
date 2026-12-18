package store

import "testing"

func TestNormalizeSystemKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"稳骥 PacerSQL", "pacer"},
		{"pacer-ide", "pacer"},
		{"海马智慧门店", "seahorse"},
		{"seahorse-app", "seahorse"},
		{"seahorse-desktop", "seahorse"},
		{"斑马 ERP", "wm_erp"},
		{"wmerp-web", "wm_erp"},
		{"RockVault", "rockvault"},
		{"磐石密码本", "rockvault"},
		{"rockvault-app", "rockvault"},
		{"小悦笔记", "xynote"},
		{"xynote-desktop", "xynote"},
		{"瞬贴 PinShot", "pinshot"},
		{"pinshot-harmonyos", "pinshot"},
		{"cleardiff-desktop", "cleardiff"},
		{"ultrawall-desktop", "ultrawall"},
		{"arcshell-desktop", "arcshell"},
		{"purezip-desktop", "purezip"},
		{"PureZip 纯净压缩", "purezip"},
		{"purepdf-desktop", "purepdf"},
		{"澄阅 PDF", "purepdf"},
		{"swiftdisk-desktop", "swiftdisk"},
		{"迅盘管家", "swiftdisk"},
		{"apiforge-desktop", "apiforge"},
		{"棱镜接口", "apiforge"},
		{"fwpt-companion", "companion"},
		{"FWPT Companion 浏览器伴侣", "companion"},
		{"聚会桌游吧", "party_game"},
		{"箭头消消乐", "arrow_game"},
		{"ndnf", "ndnf"},
		{"深渊契约 NDNF", "ndnf"},
		{"arrowchime-app", "arrowchime"},
		{"sanguo-td", "sanguo_td"},
		{"开发者工具箱", "tools"},
		{"FWPT 统一门户", "portal"},
		{"超级管理中心", "admin_console"},
		{"unassigned", "unassigned"},
	}
	for _, tc := range cases {
		if got := NormalizeSystemKey(tc.in); got != tc.want {
			t.Errorf("NormalizeSystemKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalSystemsContainsAllFWPTApps(t *testing.T) {
	have := make(map[string]bool)
	for _, s := range CanonicalSystems() {
		have[s.Key] = true
	}
	required := []string{
		"pacer", "seahorse", "wm_erp", "rockvault", "xynote", "pinshot",
		"cleardiff", "ultrawall", "arcshell", "purezip", "purepdf",
		"swiftdisk", "apiforge", "companion", "party_game", "arrow_game",
		"ndnf", "arrowchime", "sanguo_td", "tools", "portal", "admin_console",
	}
	for _, key := range required {
		if !have[key] {
			t.Errorf("CanonicalSystems() missing required system key %q", key)
		}
	}
}

func TestNormalizeRoleAndSeverity(t *testing.T) {
	if got := NormalizeRole(`["DEV","CS_Coder"]`); got != "DEV,CS_Coder" {
		t.Errorf("NormalizeRole JSON array: got %q, want DEV,CS_Coder", got)
	}
	if got := NormalizeRole(""); got != "USER" {
		t.Errorf("NormalizeRole empty: got %q, want USER", got)
	}
	if got := classifySecuritySeverity("RT_REPLAY_DETECTED", "BLOCKED"); got != "HIGH" {
		t.Errorf("expected HIGH for RT_REPLAY_DETECTED, got %q", got)
	}
	if got := classifySecuritySeverity("LOGIN_FAIL", "FAILED"); got != "MEDIUM" {
		t.Errorf("expected MEDIUM for LOGIN_FAIL, got %q", got)
	}
	if got := classifySecuritySeverity("LOGIN_SUCCESS", "SUCCESS"); got != "INFO" {
		t.Errorf("expected INFO for LOGIN_SUCCESS, got %q", got)
	}
}
