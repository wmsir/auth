package store

import "testing"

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
		id         string
		sampleURI  string
		allowReg   bool
	}{
		{"ultrawall-desktop", "http://127.0.0.1:41234/callback", true},
		{"arcshell-desktop", "http://127.0.0.1:41234/callback", true},
		{"cleardiff-desktop", "http://127.0.0.1:41234/callback", true},
		{"pinshot-harmonyos", "pinshot://auth/callback", true},
		{"pacer-ide", "pacergrip://auth/callback", false},
		{"arrowchime-app", "https://fwpt.cn/arrowchime/callback", true},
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
