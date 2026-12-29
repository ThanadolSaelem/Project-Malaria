package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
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
	if err := validateBrowserURL("workspace://report.html", cfg); err != nil {
		t.Fatalf("expected safe workspace:// URL to pass, got %v", err)
	}
	if err := validateBrowserURL("workspace://../../etc/passwd", cfg); err == nil {
		t.Fatal("expected workspace:// path traversal to be blocked")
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

func TestParseComputerUseInputDialectsAndAliases(t *testing.T) {
	// Qwen-VL / Claude / UI-TARS dialects: left_click + start_box + chained actions + hotkey + scroll_down
	raw := json.RawMessage(`{
		"action": "left_click",
		"start_box": [100, 200, 300, 400],
		"actions": [
			{"action": "type_text", "text": "cat", "submit": true},
			{"action": "hotkey", "shortcut": "cmd+l"},
			{"action": "scroll_down", "amount": 5},
			{"action": "open_url", "url": "https://www.youtube.com/"},
			{"action": "launch_app", "app": "Safari"}
		]
	}`)
	_, steps, err := parseComputerUseInput(raw)
	if err != nil {
		t.Fatalf("parseComputerUseInput failed: %v", err)
	}
	if len(steps) != 6 {
		t.Fatalf("expected 6 steps, got %d", len(steps))
	}
	if steps[0].Action != "click" || steps[0].X == nil || steps[0].Y == nil || *steps[0].X != 200 || *steps[0].Y != 300 {
		t.Fatalf("expected midpoint click @(200,300), got %+v", steps[0])
	}
	if steps[1].Action != "type" || steps[1].Text != "cat" || !steps[1].Submit {
		t.Fatalf("expected type_text -> type, got %+v", steps[1])
	}
	if steps[2].Action != "key" || steps[2].Keys != "cmd+l" {
		t.Fatalf("expected hotkey -> key cmd+l, got %+v", steps[2])
	}
	if steps[3].Action != "scroll" || steps[3].Direction != "down" || steps[3].Amount != 5 {
		t.Fatalf("expected scroll_down -> scroll down 5, got %+v", steps[3])
	}
	if steps[4].Action != "navigate" || steps[4].URL != "https://www.youtube.com/" {
		t.Fatalf("expected open_url -> navigate, got %+v", steps[4])
	}
	if steps[5].Action != "open_app" || steps[5].Name != "Safari" {
		t.Fatalf("expected launch_app -> open_app Safari, got %+v", steps[5])
	}
}

func TestDetectCoordMode(t *testing.T) {
	if got := detectCoordMode("auto", "Qwen3-VL-32B-Instruct"); got != "grid" {
		t.Fatalf("expected grid for Qwen3-VL, got %q", got)
	}
	if got := detectCoordMode("auto", "model-auto"); got != "grid" {
		t.Fatalf("expected grid for model-auto router, got %q", got)
	}
	if got := detectCoordMode("auto", "google/gemini-2.5-pro"); got != "grid" {
		t.Fatalf("expected grid for Gemini, got %q", got)
	}
	if got := detectCoordMode("auto", "gemma-4-27b-it"); got != "grid" {
		t.Fatalf("expected grid for Gemma 4, got %q", got)
	}
	if got := detectCoordMode("auto", "claude-sonnet-4-5"); got != "pixels" {
		t.Fatalf("expected pixels for Claude, got %q", got)
	}
	if got := detectCoordMode("auto", "qwen2.5-vl-72b"); got != "pixels" {
		t.Fatalf("expected pixels for legacy Qwen2.5-VL, got %q", got)
	}
	if got := detectCoordMode("pixels", "Qwen3-VL-32B"); got != "pixels" {
		t.Fatalf("expected explicit pixels override, got %q", got)
	}
	if got := detectCoordMode("grid", "claude-sonnet-4-5"); got != "grid" {
		t.Fatalf("expected explicit grid override, got %q", got)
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
	for _, want := range []string{
		"[r1] input[password]",
		"[sensitive]",
		"<untrusted_page_content>",
		"Sign in to continue",
		"Saved screenshot:",
		"[[ARTEX_IMAGE:/app/data/sessions/conv-9/screenshots/1.png]]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("formatted LLM output missing %q:\n%s", want, out)
		}
	}
}

func TestResolveComputerUseTargetIsolation(t *testing.T) {
	// 1. Background mission worker (TaskInfo set, ConvID=0) isolates empty target to sandboxed "browser"
	//    even if the user left global Host mode enabled in chat.
	taskCtx := intercept.WithTaskContext(context.Background(), "42", "worker · #1", nil)
	if got := resolveComputerUseTarget(taskCtx, "", "host"); got != "browser" {
		t.Fatalf("expected background task to default to browser isolation, got %q", got)
	}

	// 2. Interactive chat conversation (ConvID > 0) respects the user's selected Host mode.
	chatCtx := intercept.WithConvID(context.Background(), 123)
	if got := resolveComputerUseTarget(chatCtx, "", "host"); got != "host" {
		t.Fatalf("expected interactive chat to follow user's host mode, got %q", got)
	}
	if got := resolveComputerUseTarget(chatCtx, "", "browser"); got != "browser" {
		t.Fatalf("expected interactive chat to follow user's browser mode, got %q", got)
	}

	// 3. Explicit target always wins.
	if got := resolveComputerUseTarget(chatCtx, "browser", "host"); got != "browser" {
		t.Fatalf("expected explicit browser target to override default, got %q", got)
	}
}

func TestRequestTakeoverParsingAndBlockingResume(t *testing.T) {
	// 1. Parse request_takeover + alias + reason
	raw := json.RawMessage(`{"action": "wait_for_user", "message": "Please complete 2FA login"}`)
	_, steps, err := parseComputerUseInput(raw)
	if err != nil {
		t.Fatalf("parseComputerUseInput failed: %v", err)
	}
	if len(steps) != 1 || steps[0].Action != "request_takeover" || steps[0].Reason != "Please complete 2FA login" {
		t.Fatalf("unexpected takeover step: %+v", steps)
	}

	// 2. Blocking pause -> resume wakes immediately with user note
	m := &computerUseManager{
		paused:         map[string]bool{},
		pauseReason:    map[string]string{},
		waitingForUser: map[string]bool{},
		resumeCh:       map[string]chan struct{}{},
		resumeNote:     map[string]string{},
	}
	m.setPausedWithReason("conv-77", true, "Enter OTP code")
	paused, reason, _ := m.pauseState("conv-77")
	if !paused || reason != "Enter OTP code" {
		t.Fatalf("expected paused with reason, got paused=%v reason=%q", paused, reason)
	}

	done := make(chan struct {
		resumed   bool
		note      string
		cancelled bool
	}, 1)
	go func() {
		r, n, c := m.waitWhilePaused(context.Background(), "conv-77", 5*time.Second)
		done <- struct {
			resumed   bool
			note      string
			cancelled bool
		}{r, n, c}
	}()

	time.Sleep(30 * time.Millisecond)
	if !m.isWaitingForUser("conv-77") {
		t.Fatal("expected waitingForUser to be true while blocked")
	}
	m.setPausedWithReason("conv-77", false, "", "Logged in!")

	select {
	case res := <-done:
		if !res.resumed || res.cancelled || res.note != "Logged in!" {
			t.Fatalf("expected resumed with note, got %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitWhilePaused did not wake up after resume")
	}

	// 3. Stop / context cancel wakes immediately with cancelled=true
	m.setPausedWithReason("conv-88", true, "Solve CAPTCHA")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	resumed, _, cancelled := m.waitWhilePaused(ctx, "conv-88", 5*time.Second)
	if resumed || !cancelled {
		t.Fatalf("expected cancelled=true on ctx cancel, got resumed=%v cancelled=%v", resumed, cancelled)
	}
}
