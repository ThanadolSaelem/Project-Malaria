package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateBrowserURL(t *testing.T) {
	cfg := defaultComputerUseSettings()
	cfg.BlockedDomains = []string{"bank.example.com", "evil.local"}

	if err := validateBrowserURL("https://target.example.org/login", cfg); err != nil {
		t.Fatalf("expected valid https url to pass, got %v", err)
	}
	if err := validateBrowserURL("back", cfg); err != nil {
		t.Fatalf("expected back navigation keyword to pass, got %v", err)
	}
	if err := validateBrowserURL("file:///etc/passwd", cfg); err == nil {
		t.Fatal("expected file:// URL to be blocked")
	}
	if err := validateBrowserURL("javascript:alert(1)", cfg); err == nil {
		t.Fatal("expected javascript: URL to be blocked")
	}
	if err := validateBrowserURL("http://169.254.169.254/latest/meta-data/", cfg); err == nil {
		t.Fatal("expected cloud metadata IP to be blocked")
	}
	if err := validateBrowserURL("https://sub.bank.example.com/transfer", cfg); err == nil {
		t.Fatal("expected blocked subdomain to be rejected")
	}

	cfg.AllowedDomains = []string{"allowed.example.org"}
	if err := validateBrowserURL("https://other.example.org/", cfg); err == nil {
		t.Fatal("expected domain outside allowed_domains to be rejected")
	}
	if err := validateBrowserURL("https://app.allowed.example.org/", cfg); err != nil {
		t.Fatalf("expected subdomain inside allowed_domains to pass, got %v", err)
	}
}

func TestClassifyBrowserRiskPolicies(t *testing.T) {
	s := &Server{}
	cfg := defaultComputerUseSettings()

	// Risky policy (default): navigate/snapshot/scroll allowed without prompt; evaluate requires approval.
	blocked, ask := s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "navigate", URL: "https://example.com"},
		{Action: "scroll", Direction: "down", Amount: 3},
	}, cfg)
	if blocked != "" || ask != "" {
		t.Fatalf("ordinary navigate+scroll under risky policy: blocked=%q ask=%q", blocked, ask)
	}

	blocked, ask = s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "evaluate", Script: "return document.cookie"},
	}, cfg)
	if blocked != "" || !strings.Contains(ask, "JavaScript") {
		t.Fatalf("evaluate under risky policy should ask approval: blocked=%q ask=%q", blocked, ask)
	}

	// Always policy: click asks approval; snapshot does not.
	cfg.ApprovalPolicy = "always"
	_, ask = s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "click", Ref: "r1"},
	}, cfg)
	if ask == "" {
		t.Fatal("click under always policy should require approval")
	}
	_, ask = s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "snapshot"},
	}, cfg)
	if ask != "" {
		t.Fatalf("readonly snapshot under always policy should not require approval, got %q", ask)
	}

	// Auto policy: evaluate skips approval, but file:// URL is still hard-blocked.
	cfg.ApprovalPolicy = "auto"
	blocked, ask = s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "evaluate", Script: "return 1"},
	}, cfg)
	if blocked != "" || ask != "" {
		t.Fatalf("evaluate under auto policy: blocked=%q ask=%q", blocked, ask)
	}
	blocked, _ = s.classifyBrowserRisk(context.Background(), "conv-1", []computerUseAction{
		{Action: "navigate", URL: "file:///etc/hosts"},
	}, cfg)
	if blocked == "" {
		t.Fatal("file:// URL must still be hard-blocked under auto policy")
	}
}

func TestFormatBrowserResultForLLM(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"ok":               true,
		"session":          "conv-9",
		"version":          3,
		"saved_screenshot": "/app/data/sessions/conv-9/screenshots/1.png",
		"steps":            []map[string]any{{"ok": true, "op": "navigate"}},
		"snapshot": map[string]any{
			"url":      "https://example.com/login",
			"title":    "Login",
			"viewport": map[string]int{"width": 1280, "height": 800},
			"scroll":   map[string]int{"y": 0, "height": 900, "viewHeight": 800},
			"elements": []map[string]any{
				{"ref": "r1", "tag": "input", "role": "input", "type": "password", "label": "Password", "sensitive": true, "box": map[string]int{"x": 400, "y": 300}},
			},
			"text": "Sign in to continue",
		},
	})
	out := formatBrowserResultForLLM(payload)
	for _, want := range []string{"[r1] input[password]", "[sensitive]", "<untrusted_page_content>", "Sign in to continue", "Saved screenshot:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted LLM output missing %q:\n%s", want, out)
		}
	}
}
