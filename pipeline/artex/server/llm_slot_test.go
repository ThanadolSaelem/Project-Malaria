package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAgentLLMSlotConfigTriStatePersistence(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping llm_slot API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping llm_slot API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	agent, err := m.pg.GetAgentByKey("planner")
	if err != nil || agent == nil {
		t.Fatalf("load planner agent: agent=%v err=%v", agent, err)
	}
	original := agent.LLMSlot
	t.Cleanup(func() { _ = m.pg.SetAgentLLMSlot(agent.Key, original) })

	do := func(body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/agents/planner/config", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	assertSlot := func(want *int) {
		t.Helper()
		stored, err := m.pg.GetAgentByKey("planner")
		if err != nil || stored == nil {
			t.Fatalf("reload planner agent: agent=%v err=%v", stored, err)
		}
		if want == nil {
			if stored.LLMSlot != nil {
				t.Fatalf("want llm_slot NULL, got %d", *stored.LLMSlot)
			}
			return
		}
		if stored.LLMSlot == nil || *stored.LLMSlot != *want {
			t.Fatalf("want llm_slot=%d, got %v", *want, stored.LLMSlot)
		}
	}

	if code := do(`{"llm_slot":2}`); code != http.StatusOK {
		t.Fatalf("set slot status=%d, want 200", code)
	}
	want := 2
	assertSlot(&want)

	if code := do(`{}`); code != http.StatusOK {
		t.Fatalf("omitted slot status=%d, want 200", code)
	}
	assertSlot(&want)

	if code := do(`{"llm_slot":null}`); code != http.StatusOK {
		t.Fatalf("clear slot status=%d, want 200", code)
	}
	assertSlot(nil)

	if code := do(`{"llm_slot":-1}`); code != http.StatusBadRequest {
		t.Fatalf("negative slot status=%d, want 400", code)
	}
	assertSlot(nil)

	// Ensure the public Agent DTO keeps the nullable field JSON-safe.
	encoded, err := json.Marshal(agentDTO(agent))
	if err != nil {
		t.Fatalf("marshal agent DTO: %v", err)
	}
	if !bytes.Contains(encoded, []byte(`"llm_slot"`)) {
		t.Fatalf("agent DTO omitted llm_slot field: %s", encoded)
	}
}
