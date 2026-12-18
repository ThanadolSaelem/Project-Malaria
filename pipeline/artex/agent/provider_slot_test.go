package agent

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestQuotaTransportInjectsIDSlotOnlyForLocalChatCompletions(t *testing.T) {
	tests := []struct {
		name     string
		local    bool
		path     string
		wantSlot bool
	}{
		{name: "local chat completions", local: true, path: "http://127.0.0.1:8090/v1/chat/completions", wantSlot: true},
		{name: "remote cloud chat completions", local: false, path: "https://api.example.test/v1/chat/completions"},
		{name: "local non-chat endpoint", local: true, path: "http://127.0.0.1:8090/v1/embeddings"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sent string
			base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				sent = string(body)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{}`)),
					Request:    req,
				}, nil
			})
			transport := quotaAwareTransport{base: base, localEndpoint: tt.local}
			req, err := http.NewRequest(http.MethodPost, tt.path, bytes.NewBufferString(`{"model":"test","messages":[],"id_slot":99}`))
			if err != nil {
				t.Fatal(err)
			}
			req = req.WithContext(WithLLMSlot(req.Context(), 2))
			if _, err := transport.RoundTrip(req); err != nil {
				t.Fatal(err)
			}
			if tt.wantSlot {
				if !strings.Contains(sent, `"id_slot":2`) || strings.Contains(sent, `"id_slot":99`) {
					t.Fatalf("expected overwritten id_slot=2, body=%s", sent)
				}
			} else if strings.Contains(sent, `"id_slot"`) {
				t.Fatalf("id_slot leaked to non-local/non-chat request: %s", sent)
			}
		})
	}
}

func TestConfigLocalEndpointClassification(t *testing.T) {
	for _, baseURL := range []string{
		"http://localhost:8090/v1",
		"http://127.0.0.1:19000/v1",
		"http://host.docker.internal:19000/v1",
	} {
		if !(Config{Format: "openai", BaseURL: baseURL}).IsLocalEndpoint() {
			t.Errorf("expected local endpoint %q", baseURL)
		}
	}
	if (Config{Format: "openai", BaseURL: "https://api.example.test/v1"}).IsLocalEndpoint() {
		t.Fatal("cloud endpoint was classified local")
	}
	// Cloud aliases routed via LiteLLM (e.g. NVIDIA NIM, OpenRouter) must NEVER receive id_slot.
	for _, cloudModel := range []string{"nim", "or-glm", "openrouter/anthropic/claude-3.5-sonnet", "gpt-4o", "claude-3-7-sonnet"} {
		if (Config{Format: "openai", BaseURL: "http://litellm:4000/v1", Model: cloudModel}).IsLocalEndpoint() {
			t.Errorf("cloud LiteLLM alias %q was classified local (would leak id_slot)", cloudModel)
		}
	}
	// Local llama-server models routed via LiteLLM remain local so KV slot pinning works.
	for _, localModel := range []string{"qwen3-5-9b-ud-q4-k-xl", "ternary-bonsai-2-5-27b", "dark-frost-35b-ud-iq4-xs-00001-of-00002"} {
		if !(Config{Format: "openai", BaseURL: "http://litellm:4000/v1", Model: localModel}).IsLocalEndpoint() {
			t.Errorf("local LiteLLM model %q was NOT classified local", localModel)
		}
	}
}
