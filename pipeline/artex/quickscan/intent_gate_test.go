package quickscan

import (
	"strings"
	"testing"
)

func TestCheckHardIntentControls(t *testing.T) {
	// 1) Chat Only mode ALWAYS blocks natural language without calling LLM.
	got, decided := CheckHardIntentControls("เริ่มสแกน https://example.com แบบเจาะลึก", "chat")
	if !decided || got.ShouldCreateTask || got.Category != "chat_only_mode" {
		t.Fatalf("expected Chat Only mode hard block, got decided=%v %+v", decided, got)
	}

	// 2) Explicit slash commands ALWAYS override even Chat Only mode.
	slashCases := []struct {
		msg        string
		engine     string
		wantEngine string
	}{
		{"/scan https://example.com", "chat", ""},
		{"/quickscan https://example.com", "chat", "quick"},
		{"/deepscan https://example.com", "quick", "deep"},
		{"/pentest https://example.com", "chat", "deep"},
		{"/sast /workspace/app", "chat", "quick"},
	}
	for _, tc := range slashCases {
		res, ok := CheckHardIntentControls(tc.msg, tc.engine)
		if !ok || !res.ShouldCreateTask || res.OverrideEngine != tc.wantEngine {
			t.Errorf("CheckHardIntentControls(%q, %q) = (decided=%v, %+v); want decided=true create=true override=%q",
				tc.msg, tc.engine, ok, res, tc.wantEngine)
		}
	}

	// 3) Natural language in Quick/Deep mode MUST defer to the LLM prompt classifier (decided == false).
	nlCases := []string{
		"เช็ค header ของ https://example.com แปปเดียว",
		"ช่วยประเมินความปลอดภัยของ https://example.com ให้ที",
		"ถ้าจะสแกนเว็บ https://example.com ควรเริ่มยังไงดี",
		"https://example.com",
	}
	for _, msg := range nlCases {
		for _, eng := range []string{"quick", "deep"} {
			if _, ok := CheckHardIntentControls(msg, eng); ok {
				t.Errorf("natural-language message %q in %q mode should defer to LLM classifier, not hard regex", msg, eng)
			}
		}
	}
}

func TestParseChatIntentClassificationFailSafe(t *testing.T) {
	// High-confidence start_scan -> creates task
	res, err := ParseChatIntentClassification(`{"intent":"start_scan","confidence":0.95,"reason":"explicit security assessment command"}`, "qwen3.5-9b")
	if err != nil || !res.ShouldCreateTask || res.Category != "start_scan" {
		t.Fatalf("expected start_scan to create task, got err=%v %+v", err, res)
	}

	// Markdown-fenced quick_check -> no task
	res, err = ParseChatIntentClassification("```json\n{\"intent\":\"quick_check\",\"confidence\":0.96,\"reason\":\"user only asked for HTTP headers\"}\n```", "qwen3.5-9b")
	if err != nil || res.ShouldCreateTask || res.Category != "quick_check" {
		t.Fatalf("expected quick_check to keep in chat, got err=%v %+v", err, res)
	}

	// chat_only -> no task
	res, err = ParseChatIntentClassification(`{"intent":"chat_only","confidence":0.91,"reason":"hypothetical question about scanning"}`, "qwen3.5-9b")
	if err != nil || res.ShouldCreateTask || res.Category != "chat_only" {
		t.Fatalf("expected chat_only to keep in chat, got err=%v %+v", err, res)
	}

	// Low-confidence start_scan (< 0.75) -> FAIL-SAFE NO TASK
	res, err = ParseChatIntentClassification(`{"intent":"start_scan","confidence":0.62,"reason":"ambiguous target mention"}`, "qwen3.5-9b")
	if err != nil || res.ShouldCreateTask || res.Category != "low_confidence_hold" {
		t.Fatalf("expected low confidence start_scan to fail safe, got err=%v %+v", err, res)
	}

	// Malformed output -> FAIL-SAFE NO TASK
	res, err = ParseChatIntentClassification("not json at all", "qwen3.5-9b")
	if err == nil || res.ShouldCreateTask || res.Category != "llm_unavailable_failsafe" {
		t.Fatalf("expected malformed output to fail safe, got err=%v %+v", err, res)
	}
}

func TestBuildChatIntentClassifierPrompt(t *testing.T) {
	p := BuildChatIntentClassifierPrompt("เช็ค header ของ https://example.com แปปเดียว", "deep", []string{"https://example.com"}, "", false)
	if !strings.Contains(p, "https://example.com") || !strings.Contains(p, "Active mode: deep") {
		t.Fatalf("unexpected classifier prompt: %s", p)
	}
}
