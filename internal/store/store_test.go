package store

import (
	"context"
	"errors"
	"testing"

	"fwpt-auth/internal/store/testdb"
)

func findPresetClient(t *testing.T, clientID string) *ClientApp {
	t.Helper()
	for _, c := range PresetClients() {
		if c.ClientID == clientID {
			cp := c
			return &cp
		}
	}
	t.Fatalf("preset client %q not found", clientID)
	return nil
}

func TestSanguoTDPresetClientMetadata(t *testing.T) {
	c := findPresetClient(t, "sanguo-td")
	if !c.Enabled {
		t.Fatalf("expected sanguo-td to be enabled")
	}
	if c.AppName != "烽火三国：阵防奇谋" {
		t.Fatalf("unexpected AppName: %q", c.AppName)
	}
	if c.AccessTTLSec != 900 || c.RefreshTTLSec != 2592000 {
		t.Fatalf("unexpected TTLs: access=%d refresh=%d", c.AccessTTLSec, c.RefreshTTLSec)
	}
	if !c.TemplateConfig.AllowRegister {
		t.Fatalf("expected AllowRegister=true")
	}
	if c.TemplateConfig.BrandColor != "#B91C1C" || c.TemplateConfig.IconKey != "gamepad" {
		t.Fatalf("unexpected template branding: %+v", c.TemplateConfig)
	}
	if len(c.TemplateConfig.FooterLinks) != 2 {
		t.Fatalf("expected 2 footer links, got %d", len(c.TemplateConfig.FooterLinks))
	}
}

func TestIsRedirectAllowed_SanguoTD(t *testing.T) {
	c := findPresetClient(t, "sanguo-td")

	allowed := []string{
		"https://wmsir.github.io/sanguo-td/",
		"https://wmsir.github.io/sanguo-td/index.html",
		"https://wmsir.github.io/sanguo-td/mobile.html",
		"https://fwpt.cn/sanguo-td/",
		"https://fwpt.cn/sanguo-td/index.html",
		"https://fwpt.cn/sanguo-td/mobile.html",
		"https://fwpt.cn/sanguo-td/callback",
		"http://localhost:5173/",
		"http://localhost:4173/index.html",
		"http://localhost:4173/mobile.html",
		"http://127.0.0.1:4173/",
		"http://127.0.0.1:5173/index.html",
		"http://127.0.0.1:8080/mobile.html",
		"tauri://localhost/",
		"http://tauri.localhost/",
		"https://localhost/",
	}
	for _, uri := range allowed {
		if !IsRedirectAllowed(c, uri) {
			t.Errorf("expected redirect URI to be allowed: %q", uri)
		}
	}

	rejected := []string{
		"",
		"   ",
		"https://evil.example/sanguo-td/",
		"https://wmsir.github.io/other-app/",
		"http://wmsir.github.io/sanguo-td/",
		"https://wmsir.github.io.evil.com/sanguo-td/",
		"http://localhost.evil.com:5173/",
		"http://localhost:5173/evil",
		"http://user@localhost:5173/",
		"http://localhost:5173/?next=https://evil.example",
		"http://localhost:5173/#frag",
		"javascript:alert(1)",
		"https://fwpt.cn/sanguo-td/../other",
	}
	for _, uri := range rejected {
		if IsRedirectAllowed(c, uri) {
			t.Errorf("expected redirect URI to be rejected: %q", uri)
		}
	}

	if IsRedirectAllowed(nil, "https://wmsir.github.io/sanguo-td/") {
		t.Errorf("expected nil client to reject all URIs")
	}
}

func TestPinShotDesktopPresetClientMetadata(t *testing.T) {
	c := findPresetClient(t, "pinshot-desktop")
	if !c.Enabled {
		t.Fatalf("expected pinshot-desktop to be enabled")
	}
	if c.AppName != "瞬贴 PinShot" {
		t.Fatalf("unexpected AppName: %q", c.AppName)
	}
	if c.AccessTTLSec != 900 || c.RefreshTTLSec != 2592000 {
		t.Fatalf("unexpected TTLs: access=%d refresh=%d", c.AccessTTLSec, c.RefreshTTLSec)
	}
	if !c.TemplateConfig.AllowRegister {
		t.Fatalf("expected AllowRegister=true")
	}
	if c.TemplateConfig.BrandColor != "#0850E0" || c.TemplateConfig.IconKey != "pinshot" {
		t.Fatalf("unexpected template branding: %+v", c.TemplateConfig)
	}
	if len(c.TemplateConfig.FooterLinks) != 1 || c.TemplateConfig.FooterLinks[0].Href != "/pinshot.html" {
		t.Fatalf("unexpected footer links: %+v", c.TemplateConfig.FooterLinks)
	}
}

func TestIsRedirectAllowed_PinShotDesktop(t *testing.T) {
	c := findPresetClient(t, "pinshot-desktop")

	allowed := []string{
		"http://127.0.0.1:54321/callback",
		"http://localhost:54321/callback",
		"pinshot://auth/callback",
		"https://fwpt.cn/pinshot.html",
		"https://fwpt.cn/pinshot/callback",
	}
	for _, uri := range allowed {
		if !IsRedirectAllowed(c, uri) {
			t.Errorf("expected redirect URI to be allowed: %q", uri)
		}
	}

	rejected := []string{
		"",
		"   ",
		"https://evil.example/pinshot.html",
		"http://fwpt.cn/pinshot.html",
		"http://127.0.0.1:54321/evil",
		"http://localhost.evil.com:54321/callback",
		"http://user@127.0.0.1:54321/callback",
		"http://127.0.0.1:54321/callback?next=https://evil.example",
		"http://127.0.0.1:54321/callback#frag",
		"javascript:alert(1)",
	}
	for _, uri := range rejected {
		if IsRedirectAllowed(c, uri) {
			t.Errorf("expected redirect URI to be rejected: %q", uri)
		}
	}
}

func TestNewDesktopAndAppPresetClients(t *testing.T) {
	expected := []struct {
		id        string
		sampleURI string
		allowReg  bool
	}{
		{"ultrawall-desktop", "http://127.0.0.1:41234/callback", true},
		{"arcshell-desktop", "arcshell://auth/callback", true},
		{"cleardiff-desktop", "cleardiff://auth/callback", true},
		{"xynote-desktop", "xynote://auth/callback", true},
		{"pinshot-harmonyos", "pinshot://auth/callback", true},
		{"pacer-ide", "pacer://auth/callback", false},
		{"pacer-ide", "pacergrip://auth/callback", false},
		{"pacer-web", "pacer://auth/callback", false},
		{"arrowchime-app", "https://fwpt.cn/arrowchime/callback", true},
		{"seahorse-desktop", "http://127.0.0.1:51234/callback", false},
		{"seahorse-desktop", "seahorse://auth/callback", false},
		{"seahorse-desktop", "https://fwpt.cn/seahorse/callback", false},
		{"arrow_game", "https://fwpt.cn/arrow-game/callback", true},
		{"arrow_game", "https://fwpt.cn/arrow/callback", true},
		{"arrow_game", "arrowgame://auth/callback", true},
		{"purezip-desktop", "purezip://auth/callback", true},
		{"purezip-desktop", "https://fwpt.cn/purezip.html", true},
		{"purepdf-desktop", "purepdf://auth/callback", true},
		{"purepdf-desktop", "https://fwpt.cn/purepdf.html", true},
		{"swiftdisk-desktop", "swiftdisk://auth/callback", true},
		{"swiftdisk-desktop", "https://fwpt.cn/swiftdisk.html", true},
		{"apiforge-desktop", "apiforge://auth/callback", true},
		{"apiforge-desktop", "https://fwpt.cn/apiforge.html", true},
		{"fwpt-companion", "https://fwpt.cn/companion.html", true},
		{"fwpt-companion", "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/callback", true},
		{"fwpt-companion", "http://127.0.0.1:52341/callback", true},
	}
	for _, tc := range expected {
		c := findPresetClient(t, tc.id)
		if !c.Enabled {
			t.Errorf("expected %s enabled", tc.id)
		}
		if c.TemplateConfig.AllowRegister != tc.allowReg {
			t.Errorf("client %s AllowRegister=%v, want %v", tc.id, c.TemplateConfig.AllowRegister, tc.allowReg)
		}
		if !IsRedirectAllowed(c, tc.sampleURI) {
			t.Errorf("client %s should allow %s", tc.id, tc.sampleURI)
		}
		if IsRedirectAllowed(c, "https://evil.example/callback") {
			t.Errorf("client %s must reject evil origin", tc.id)
		}
	}
}

func TestIsRedirectAllowed_ChromiumExtensionWildcard(t *testing.T) {
	c := findPresetClient(t, "fwpt-companion")
	allowed := []string{
		"https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/",
		"https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/callback",
		"https://ext-123.chromiumapp.org/oauth2",
	}
	for _, u := range allowed {
		if !IsRedirectAllowed(c, u) {
			t.Errorf("expected chromiumapp redirect allowed: %q", u)
		}
	}
	rejected := []string{
		"http://abcdefghijklmnop.chromiumapp.org/callback",
		"https://a.b.chromiumapp.org/callback",
		"https://.chromiumapp.org/callback",
		"https://-bad.chromiumapp.org/callback",
		"https://abc.chromiumapp.org.evil.com/callback",
		"https://abc.chromiumapp.org:8443/callback",
		"https://user@abc.chromiumapp.org/callback",
		"https://abc.chromiumapp.org/callback?next=https://evil.example",
		"https://abc.chromiumapp.org/callback#frag",
		"https://abc.chromiumapp.org/../escape",
	}
	for _, u := range rejected {
		if IsRedirectAllowed(c, u) {
			t.Errorf("expected chromiumapp redirect rejected: %q", u)
		}
	}
}

func TestSeedPresetClients_PreservesAdminAllowRegisterAndEnabled(t *testing.T) {
	db, _, err := testdb.Open()
	if err != nil {
		t.Fatalf("testdb.Open: %v", err)
	}
	defer db.Close()

	st, err := NewWithDB(db)
	if err != nil {
		t.Fatalf("NewWithDB: %v", err)
	}

	ctx := context.Background()
	allowTrue := true
	allowFalse := false
	enabledFalse := false

	// Admin enables self-registration on seahorse-web (preset default: false)
	if err := st.UpdateAdminClient(ctx, "admin", "127.0.0.1", "seahorse-web", nil, &allowTrue, nil, nil); err != nil {
		t.Fatalf("UpdateAdminClient seahorse-web: %v", err)
	}
	// Admin disables self-registration on fwpt-portal (preset default: true)
	if err := st.UpdateAdminClient(ctx, "admin", "127.0.0.1", "fwpt-portal", nil, &allowFalse, nil, nil); err != nil {
		t.Fatalf("UpdateAdminClient fwpt-portal: %v", err)
	}
	// Admin disables arrow_game completely
	if err := st.UpdateAdminClient(ctx, "admin", "127.0.0.1", "arrow_game", &enabledFalse, nil, nil, nil); err != nil {
		t.Fatalf("UpdateAdminClient arrow_game: %v", err)
	}

	// Simulate server restart re-seeding presets
	if err := st.seedPresetClients(); err != nil {
		t.Fatalf("re-seedPresetClients: %v", err)
	}
	if err := st.ReloadClients(); err != nil {
		t.Fatalf("ReloadClients: %v", err)
	}

	sh, err := st.GetClient("seahorse-web")
	if err != nil {
		t.Fatalf("GetClient seahorse-web: %v", err)
	}
	if !sh.TemplateConfig.AllowRegister {
		t.Fatalf("expected admin-enabled seahorse-web AllowRegister=true to survive seedPresetClients")
	}

	portal, err := st.GetClient("fwpt-portal")
	if err != nil {
		t.Fatalf("GetClient fwpt-portal: %v", err)
	}
	if portal.TemplateConfig.AllowRegister {
		t.Fatalf("expected admin-disabled fwpt-portal AllowRegister=false to survive seedPresetClients")
	}

	if _, err := st.GetClient("arrow_game"); !errors.Is(err, ErrClientNotFound) {
		t.Fatalf("expected admin-disabled arrow_game to remain disabled after seedPresetClients, got err=%v", err)
	}
}

func TestUpdateProfile_SyncsCredentialsAndEnforcesUniqueness(t *testing.T) {
	db, inst, err := testdb.Open()
	if err != nil {
		t.Fatalf("testdb.Open: %v", err)
	}
	defer db.Close()

	st, err := NewWithDB(db)
	if err != nil {
		t.Fatalf("NewWithDB: %v", err)
	}

	ctx := context.Background()
	alice, err := st.RegisterUser(ctx, "alice_prof", "AlicePass123", "13800000001", "alice@fwpt.cn", "Alice", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser alice: %v", err)
	}
	bob, err := st.RegisterUser(ctx, "bob_prof", "BobPass123", "13800000002", "bob@fwpt.cn", "Bob", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser bob: %v", err)
	}
	_ = bob

	// 1. Alice updates email & phone -> auth_credential must stay in sync
	updated, err := st.UpdateProfile(ctx, alice.ID, "Alice Updated", "alice_new@fwpt.cn", "13800000099", "127.0.0.1")
	if err != nil {
		t.Fatalf("UpdateProfile alice: %v", err)
	}
	if updated.DisplayName != "Alice Updated" || updated.Email != "alice_new@fwpt.cn" || updated.Phone != "13800000099" {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}

	// Authenticate with NEW email & NEW phone must succeed
	if u, err := st.AuthenticatePassword(ctx, "alice_new@fwpt.cn", "AlicePass123", "127.0.0.1"); err != nil || u.ID != alice.ID {
		t.Fatalf("expected login with new email to succeed, got u=%+v err=%v", u, err)
	}
	if u, err := st.AuthenticatePassword(ctx, "13800000099", "AlicePass123", "127.0.0.1"); err != nil || u.ID != alice.ID {
		t.Fatalf("expected login with new phone to succeed, got u=%+v err=%v", u, err)
	}
	// Old email & old phone must no longer work
	if _, err := st.AuthenticatePassword(ctx, "alice@fwpt.cn", "AlicePass123", "127.0.0.1"); err == nil {
		t.Fatalf("expected login with old email to fail after UpdateProfile")
	}
	if _, err := st.AuthenticatePassword(ctx, "13800000001", "AlicePass123", "127.0.0.1"); err == nil {
		t.Fatalf("expected login with old phone to fail after UpdateProfile")
	}

	// 2. Duplicate email owned by Bob must fail and roll back atomically
	_, err = st.UpdateProfile(ctx, alice.ID, "Should Rollback", "bob@fwpt.cn", "13800000088", "127.0.0.1")
	if !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists for duplicate email, got %v", err)
	}
	afterFail, err := st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID after failed update: %v", err)
	}
	if afterFail.DisplayName != "Alice Updated" || afterFail.Email != "alice_new@fwpt.cn" || afterFail.Phone != "13800000099" {
		t.Fatalf("expected rollback on duplicate email, got %+v", afterFail)
	}

	// 3. Duplicate phone owned by Bob must fail and roll back even if email changed earlier in same tx
	_, err = st.UpdateProfile(ctx, alice.ID, "Should Rollback 2", "alice_third@fwpt.cn", "13800000002", "127.0.0.1")
	if !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists for duplicate phone, got %v", err)
	}
	creds := inst.CredIdentifiers(alice.ID)
	if len(creds["EMAIL"]) != 1 || creds["EMAIL"][0] != "alice_new@fwpt.cn" {
		t.Fatalf("expected EMAIL credential rolled back to alice_new@fwpt.cn, got %+v", creds)
	}

	// 4. Clearing email removes EMAIL credential while keeping USERNAME + PHONE
	cleared, err := st.UpdateProfile(ctx, alice.ID, "Alice Updated", "", "13800000099", "127.0.0.1")
	if err != nil {
		t.Fatalf("UpdateProfile clear email: %v", err)
	}
	if cleared.Email != "" {
		t.Fatalf("expected empty email, got %q", cleared.Email)
	}
	credsAfterClear := inst.CredIdentifiers(alice.ID)
	if len(credsAfterClear["EMAIL"]) != 0 {
		t.Fatalf("expected EMAIL credential deleted when cleared, got %+v", credsAfterClear)
	}
	if len(credsAfterClear["USERNAME"]) != 1 || len(credsAfterClear["PHONE"]) != 1 {
		t.Fatalf("expected USERNAME and PHONE credentials preserved, got %+v", credsAfterClear)
	}
}
