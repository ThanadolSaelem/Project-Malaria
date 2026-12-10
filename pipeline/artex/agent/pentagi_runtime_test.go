package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestRepairToolInputJSON(t *testing.T) {
	// Valid JSON returns nil (no unnecessary rewrite).
	if got := repairToolInputJSON([]byte(`{"command":"id"}`)); got != nil {
		t.Fatalf("valid JSON should return nil, got %s", string(got))
	}

	// Trailing comma + markdown code fence repaired cleanly.
	broken := []byte("```json\n{\"command\": \"curl -sI https://example.com\", }\n```")
	fixed := repairToolInputJSON(broken)
	if fixed == nil || !json.Valid(fixed) {
		t.Fatalf("expected repaired valid JSON, got %q", string(fixed))
	}

	// Missing single closing brace repaired cleanly.
	unclosed := []byte(`{"query": "CVE-2020-11023 jQuery"`)
	fixed2 := repairToolInputJSON(unclosed)
	if fixed2 == nil || !json.Valid(fixed2) {
		t.Fatalf("expected unclosed JSON repaired, got %q", string(fixed2))
	}
}

func TestPentagiHooksRepeatDetectorAndReflector(t *testing.T) {
	ctx := context.Background()
	committed := false
	h := newWorkerPentagiHooks(nil, func() bool { return committed })

	// 1. Plain-text turn with 0 attempted tool calls triggers Reflector nudge.
	plainTurn := []llm.Message{{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "I will inspect /app.js next."}},
	}}
	prevent, blocking, _ := h.Stop(ctx, plainTurn)
	if prevent || len(blocking) != 1 || !strings.Contains(blocking[0], "Workflow Enforcer") {
		t.Fatalf("expected Workflow Enforcer nudge on plain-text turn, got prevent=%v blocking=%v", prevent, blocking)
	}

	// 2. First tool call succeeds; consecutive identical call is blocked by Repeating Detector.
	in := []byte(`{"command":"curl -s https://target.local/app.js"}`)
	block, _, _ := h.PreToolUse(ctx, "Bash", in)
	if block {
		t.Fatal("first call must not be blocked")
	}
	h.PostToolUse(ctx, "Bash", in, []byte("SEED_ACCOUNTS = [...]"), false)

	block2, reason2, _ := h.PreToolUse(ctx, "Bash", in)
	if !block2 || !strings.Contains(reason2, "Repeating Tool-Call Detector") || !strings.Contains(reason2, "SEED_ACCOUNTS") {
		t.Fatalf("expected second identical call to be blocked with prior output echo, got block=%v reason=%q", block2, reason2)
	}

	// 3. Fresh worker that ran a tool without blocks but forgot graph write-back gets 1 writeback nudge.
	h2 := newWorkerPentagiHooks(nil, func() bool { return committed })
	_, _, _ = h2.PreToolUse(ctx, "Bash", in)
	h2.PostToolUse(ctx, "Bash", in, []byte("HTTP/1.1 200 OK"), false)

	_, wbBlocking, _ := h2.Stop(ctx, plainTurn)
	if len(wbBlocking) != 1 || !strings.Contains(wbBlocking[0], "Barrier Write-Back Enforcer") {
		t.Fatalf("expected Barrier Write-Back Enforcer nudge, got %v", wbBlocking)
	}
	// Second Stop without commit lets worker exit instead of looping forever.
	_, wbBlocking2, _ := h2.Stop(ctx, plainTurn)
	if len(wbBlocking2) != 0 {
		t.Fatalf("expected writeback nudge to fire at most once, got %v", wbBlocking2)
	}
}

func TestLocalEndpointCompactionWindow(t *testing.T) {
	// Default empty config preserves historical 200K window.
	if got := (Config{}).CompactionWindow(); got != 200000 {
		t.Fatalf("empty Config.CompactionWindow() = %d, want 200000", got)
	}
	// Local LiteLLM / Inkling / Cyber-Model defaults to crisp 48K compaction window when unset.
	localCfg := Config{Model: "inkling", BaseURL: "http://litellm:4000/v1"}
	if got := localCfg.CompactionWindow(); got != 48000 {
		t.Fatalf("local Config.CompactionWindow() = %d, want 48000", got)
	}
	// Explicit user override still wins.
	explicitCfg := Config{Model: "inkling", BaseURL: "http://litellm:4000/v1", ContextWindowK: 96}
	if got := explicitCfg.CompactionWindow(); got != 96000 {
		t.Fatalf("explicit Config.CompactionWindow() = %d, want 96000", got)
	}
}
