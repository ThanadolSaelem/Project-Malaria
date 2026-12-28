package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// hijackDropSSE writes an HTTP 200 text/event-stream chunked response header,
// flushes the provided SSE lines, and abruptly closes the underlying TCP socket
// without sending the terminating 0-length chunk — reproducing a real Wi-Fi
// micro-drop (io.ErrUnexpectedEOF) mid-stream.
func hijackDropSSE(t *testing.T, w http.ResponseWriter, ssePayload string) {
	t.Helper()
	hj, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("ResponseWriter does not support Hijacker")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		t.Fatalf("hijack: %v", err)
	}
	defer conn.Close()
	chunk := fmt.Sprintf("%x\r\n%s\r\n", len(ssePayload), ssePayload)
	raw := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/event-stream\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: close\r\n\r\n" +
		chunk
	_, _ = buf.WriteString(raw)
	_ = buf.Flush()
}

// withRecordedSleeps replaces streamRetrySleepFunc for a serial test so backoff
// durations are captured deterministically without real wall-clock delays.
func withRecordedSleeps(t *testing.T) *[]time.Duration {
	t.Helper()
	var mu sync.Mutex
	var sleeps []time.Duration
	origSleep := streamRetrySleepFunc
	streamRetrySleepFunc = func(ctx context.Context, d time.Duration) bool {
		if ctx.Err() != nil {
			return false
		}
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
		return true
	}
	t.Cleanup(func() { streamRetrySleepFunc = origSleep })
	return &sleeps
}

func TestQuotaAwareHTTPClientTransportHardening(t *testing.T) {
	client, err := quotaAwareHTTPClient("", "X-Session-Id", "", true, false)
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient: %v", err)
	}
	qt, ok := client.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("expected quotaAwareTransport, got %T", client.Transport)
	}
	base, ok := qt.base.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport base, got %T", qt.base)
	}
	if !base.DisableKeepAlives {
		t.Fatalf("expected DisableKeepAlives=true to prevent stale socket reuse across turns")
	}
	if base.ResponseHeaderTimeout != 0 {
		t.Fatalf("expected ResponseHeaderTimeout=0 for long prefill windows, got %v", base.ResponseHeaderTimeout)
	}
	if base.DialContext == nil {
		t.Fatalf("expected custom DialContext with 15s timeout & keepalive")
	}

	// Verify two sequential requests open fresh TCP sockets (distinct RemoteAddr).
	var addrs []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		addrs = append(addrs, r.RemoteAddr)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	for i := 0; i < 2; i++ {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	if len(addrs) != 2 || addrs[0] == addrs[1] {
		t.Fatalf("expected fresh TCP connections per request, got remote addrs %v", addrs)
	}
}

func TestResilientStream_MidStreamEOFAfterReasoningRetriesAndSucceeds(t *testing.T) {
	sleeps := withRecordedSleeps(t)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			partialSSE := strings.Join([]string{
				`data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"stale-attempt-1-step-1 "},"finish_reason":null}]}`,
				``,
				`data: {"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"stale-attempt-1-step-2"},"finish_reason":null}]}`,
				``,
				``,
			}, "\n")
			hijackDropSSE(t, w, partialSSE)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, strings.Join([]string{
			`data: {"id":"c2","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"clean-attempt-2-thought"},"finish_reason":null}]}`,
			``,
			`data: {"id":"c2","choices":[{"index":0,"delta":{"content":"final clean answer"},"finish_reason":null}]}`,
			``,
			`data: {"id":"c2","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			``,
			`data: [DONE]`,
			``,
			``,
		}, "\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
	cfg.SessionHeaderKey = "X-Session-Id"
	cfg.Retry.ConnectAttempts = -1 // isolate resilientStreamProvider retry behavior

	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx := transcript.WithSessionID(context.Background(), "sess-reasoning-eof")
	acc := llm.NewAccumulator()
	for ev, serr := range prov.Stream(ctx, llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("analyze target")},
	}) {
		if serr != nil {
			t.Fatalf("unexpected stream error after retry: %v", serr)
		}
		acc.Add(ev)
	}

	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts=%d, want 2", got)
	}
	if len(*sleeps) != 1 || (*sleeps)[0] < 2*time.Second {
		t.Fatalf("expected 1 backoff >= 2s before retry, got %v", *sleeps)
	}
	msg := acc.Message()
	var thinking, text strings.Builder
	for _, b := range msg.Content {
		switch b.Type {
		case llm.BlockThinking:
			thinking.WriteString(b.Thinking)
		case llm.BlockText:
			text.WriteString(b.Text)
		}
	}
	if strings.Contains(thinking.String(), "stale-attempt-1") {
		t.Fatalf("partial attempt-1 reasoning leaked into final output: %q", thinking.String())
	}
	if thinking.String() != "clean-attempt-2-thought" {
		t.Fatalf("thinking=%q, want %q", thinking.String(), "clean-attempt-2-thought")
	}
	if text.String() != "final clean answer" {
		t.Fatalf("text=%q, want %q", text.String(), "final clean answer")
	}
	if acc.StopReason != "end_turn" {
		t.Fatalf("stopReason=%q, want end_turn", acc.StopReason)
	}
}

func TestResilientStream_MidJSONToolCallTruncationRetriesWithoutPartialBash(t *testing.T) {
	t.Run("abrupt_eof_mid_tool_json_retries_cleanly", func(t *testing.T) {
		sleeps := withRecordedSleeps(t)
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n == 1 {
				partialToolSSE := strings.Join([]string{
					`data: {"id":"t1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_bad","type":"function","function":{"name":"Bash","arguments":""}}]},"finish_reason":null}]}`,
					``,
					`data: {"id":"t1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":\"curl -sI http://10.0.0.1"}}]},"finish_reason":null}]}`,
					``,
					``,
				}, "\n")
				hijackDropSSE(t, w, partialToolSSE)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, strings.Join([]string{
				`data: {"id":"t2","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_ok","type":"function","function":{"name":"Bash","arguments":""}}]},"finish_reason":null}]}`,
				``,
				`data: {"id":"t2","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":\"curl -sI http://10.0.0.1\"}"}}]},"finish_reason":null}]}`,
				``,
				`data: {"id":"t2","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
				``,
				`data: [DONE]`,
				``,
				``,
			}, "\n"))
		}))
		defer srv.Close()

		cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
		cfg.Retry.ConnectAttempts = -1
		prov, err := cfg.NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}

		acc := llm.NewAccumulator()
		for ev, serr := range prov.Stream(context.Background(), llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("check headers")},
		}) {
			if serr != nil {
				t.Fatalf("unexpected error: %v", serr)
			}
			acc.Add(ev)
		}

		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts=%d, want 2", got)
		}
		if len(*sleeps) != 1 || (*sleeps)[0] != 2*time.Second {
			t.Fatalf("sleeps=%v, want [2s]", *sleeps)
		}
		msg := acc.Message()
		uses := msg.ToolUses()
		if len(uses) != 1 {
			t.Fatalf("expected exactly 1 tool call, got %d: %+v", len(uses), uses)
		}
		if uses[0].ID != "call_ok" || uses[0].Name != "Bash" {
			t.Fatalf("unexpected tool call: %+v", uses[0])
		}
		var args map[string]string
		if err := json.Unmarshal(uses[0].Input, &args); err != nil || args["command"] != "curl -sI http://10.0.0.1" {
			t.Fatalf("unexpected tool args: raw=%s err=%v", string(uses[0].Input), err)
		}
	})

	t.Run("clean_eof_without_finish_reason_or_done_retries_cleanly", func(t *testing.T) {
		sleeps := withRecordedSleeps(t)
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "close")
			if n == 1 {
				// Cleanly closes HTTP body (io.EOF) with truncated tool_calls and NO finish_reason / [DONE].
				_, _ = io.WriteString(w, strings.Join([]string{
					`data: {"id":"t1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_trunc","type":"function","function":{"name":"Bash","arguments":""}}]},"finish_reason":null}]}`,
					``,
					`data: {"id":"t1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":\"whoami"}}]},"finish_reason":null}]}`,
					``,
					``,
				}, "\n"))
				return
			}
			_, _ = io.WriteString(w, strings.Join([]string{
				`data: {"id":"t2","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_good","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"whoami\"}"}}]},"finish_reason":null}]}`,
				``,
				`data: {"id":"t2","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
				``,
				`data: [DONE]`,
				``,
				``,
			}, "\n"))
		}))
		defer srv.Close()

		cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
		cfg.Retry.ConnectAttempts = -1
		prov, err := cfg.NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}

		acc := llm.NewAccumulator()
		for ev, serr := range prov.Stream(context.Background(), llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("run whoami")},
		}) {
			if serr != nil {
				t.Fatalf("unexpected error: %v", serr)
			}
			acc.Add(ev)
		}

		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts=%d, want 2", got)
		}
		if len(*sleeps) != 1 || (*sleeps)[0] != 2*time.Second {
			t.Fatalf("sleeps=%v, want [2s]", *sleeps)
		}
		uses := acc.Message().ToolUses()
		if len(uses) != 1 || uses[0].ID != "call_good" || string(uses[0].Input) != `{"command":"whoami"}` {
			t.Fatalf("unexpected tool calls: %+v", uses)
		}
	})

	t.Run("exhausted_retries_never_dispatch_partial_bash_empty_object", func(t *testing.T) {
		sleeps := withRecordedSleeps(t)
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			partialToolSSE := strings.Join([]string{
				`data: {"id":"tx","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_partial","type":"function","function":{"name":"Bash","arguments":""}}]},"finish_reason":null}]}`,
				``,
				`data: {"id":"tx","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"command\":\"ls"}}]},"finish_reason":null}]}`,
				``,
				``,
			}, "\n")
			hijackDropSSE(t, w, partialToolSSE)
		}))
		defer srv.Close()

		cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
		cfg.Retry.ConnectAttempts = -1
		prov, err := cfg.NewProvider()
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}

		var gotEvents []llm.StreamEvent
		var gotErr error
		for ev, serr := range prov.Stream(context.Background(), llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("run ls")},
		}) {
			if serr != nil {
				gotErr = serr
				break
			}
			gotEvents = append(gotEvents, ev)
		}

		if gotErr == nil || !errors.Is(gotErr, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF after 3 attempts, got %v", gotErr)
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts=%d, want 3 (1 initial + 2 retries)", got)
		}
		if len(*sleeps) != 2 || (*sleeps)[0] != 2*time.Second || (*sleeps)[1] != 4*time.Second {
			t.Fatalf("sleeps=%v, want [2s 4s]", *sleeps)
		}
		if len(gotEvents) != 0 {
			t.Fatalf("must NOT emit any partial events/tool_calls on failed turn, emitted %d: %+v", len(gotEvents), gotEvents)
		}
	})
}

func TestResilientStream_CleanStreamSucceedsOnAttempt1(t *testing.T) {
	sleeps := withRecordedSleeps(t)
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, strings.Join([]string{
			`data: {"id":"ok1","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"quick check"},"finish_reason":null}]}`,
			``,
			`data: {"id":"ok1","choices":[{"index":0,"delta":{"content":"all clear"},"finish_reason":null}]}`,
			``,
			`data: {"id":"ok1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			``,
			`data: [DONE]`,
			``,
			``,
		}, "\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	acc := llm.NewAccumulator()
	for ev, serr := range prov.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	}) {
		if serr != nil {
			t.Fatalf("unexpected error: %v", serr)
		}
		acc.Add(ev)
	}

	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts=%d, want 1 (no extra retry)", got)
	}
	if len(*sleeps) != 0 {
		t.Fatalf("expected 0 sleeps on clean stream, got %v", *sleeps)
	}
	if acc.StopReason != "end_turn" {
		t.Fatalf("stopReason=%q, want end_turn", acc.StopReason)
	}
	var text strings.Builder
	for _, b := range acc.Message().Content {
		if b.Type == llm.BlockText {
			text.WriteString(b.Text)
		}
	}
	if text.String() != "all clear" {
		t.Fatalf("text=%q, want %q", text.String(), "all clear")
	}
}

func TestResilientStream_429UserBusyWithRetryAfterAndSessionID(t *testing.T) {
	sleeps := withRecordedSleeps(t)
	var attempts atomic.Int32
	var seenSessions []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenSessions = append(seenSessions, r.Header.Get("X-Session-Id"))
		mu.Unlock()
		n := attempts.Add(1)
		switch n {
		case 1:
			hijackDropSSE(t, w, `data: {"id":"a1","choices":[{"index":0,"delta":{"reasoning_content":"partial"},"finish_reason":null}]}`+"\n\n")
		case 2:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"user_busy","message":"slot lease still releasing"}}`)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, strings.Join([]string{
				`data: {"id":"a3","choices":[{"index":0,"delta":{"content":"recovered after 429"},"finish_reason":null}]}`,
				``,
				`data: {"id":"a3","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
				``,
				`data: [DONE]`,
				``,
				``,
			}, "\n"))
		}
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
	cfg.SessionHeaderKey = "X-Session-Id"
	cfg.Retry.ConnectAttempts = -1 // surface 429 directly to resilientStreamProvider
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	ctx := transcript.WithSessionID(context.Background(), "conv-429-test")
	acc := llm.NewAccumulator()
	for ev, serr := range prov.Stream(ctx, llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hello")},
	}) {
		if serr != nil {
			t.Fatalf("unexpected error: %v", serr)
		}
		acc.Add(ev)
	}

	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts=%d, want 3", got)
	}
	if len(*sleeps) != 2 {
		t.Fatalf("sleeps=%v, want 2 sleeps", *sleeps)
	}
	if (*sleeps)[0] != 2*time.Second {
		t.Fatalf("first backoff=%v, want 2s (session slot-release floor)", (*sleeps)[0])
	}
	if (*sleeps)[1] != 5*time.Second {
		t.Fatalf("second backoff=%v, want 5s (Retry-After header honored)", (*sleeps)[1])
	}
	for i, sid := range seenSessions {
		if sid != "conv-429-test" {
			t.Fatalf("attempt %d X-Session-Id=%q, want conv-429-test", i+1, sid)
		}
	}
}

func TestResilientStream_DefaultBackoffLadderAndSessionFloor(t *testing.T) {
	t.Parallel()
	if got := defaultStreamRetryBackoff(0); got != 2*time.Second {
		t.Fatalf("attempt 0 backoff=%v, want 2s", got)
	}
	if got := defaultStreamRetryBackoff(1); got != 4*time.Second {
		t.Fatalf("attempt 1 backoff=%v, want 4s", got)
	}
	if got := defaultStreamRetryBackoff(2); got != 8*time.Second {
		t.Fatalf("attempt 2 backoff=%v, want 8s", got)
	}
	if got := defaultStreamRetryBackoff(3); got != 8*time.Second {
		t.Fatalf("attempt 3 backoff=%v, want 8s (capped)", got)
	}

	p := &resilientStreamProvider{
		retry:            RetryConfig{StreamAttempts: 3, StreamInterval: 500 * time.Millisecond},
		sessionHeaderKey: "X-Session-Id",
	}
	maxRetries, backoffOf := p.streamRetryPolicy()
	if maxRetries != 3 {
		t.Fatalf("maxRetries=%d, want 3", maxRetries)
	}
	if got := backoffOf(0, 0, true); got != minSessionSlotReleaseWait {
		t.Fatalf("mid-stream retry with X-Session-Id backoff=%v, want >= %v", got, minSessionSlotReleaseWait)
	}
	if got := backoffOf(0, 6*time.Second, true); got != 6*time.Second {
		t.Fatalf("Retry-After override backoff=%v, want 6s", got)
	}
}

func TestResilientStream_CompactionPreviewIsolatedAndResetBetweenCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Connection", "close")
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "COMPACT_PROMPT") {
			_, _ = io.WriteString(w, strings.Join([]string{
				`data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","content":"<analysis>internal summary</analysis>"},"finish_reason":null}]}`,
				``,
				`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
				``,
				`data: [DONE]`,
				``,
				``,
			}, "\n"))
			return
		}
		_, _ = io.WriteString(w, strings.Join([]string{
			`data: {"id":"r1","choices":[{"index":0,"delta":{"role":"assistant","content":"Real answer"},"finish_reason":null}]}`,
			``,
			`data: {"id":"r1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			``,
			`data: [DONE]`,
			``,
			``,
		}, "\n"))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "dark-frost", srv.URL, "test-key", "")
	cfg.Retry.ConnectAttempts = -1
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	var events []StreamPreviewEvent
	ctx := WithStreamPreview(context.Background(), func(ev StreamPreviewEvent) {
		events = append(events, ev)
	})

	// 1) Internal compaction call (Thinking="disabled", Tools=nil): must NOT leak text into preview.
	for _, serr := range prov.Stream(ctx, llm.CompletionRequest{
		Thinking: "disabled",
		Messages: []llm.Message{llm.UserText("COMPACT_PROMPT")},
	}) {
		if serr != nil {
			t.Fatalf("compaction stream error: %v", serr)
		}
	}
	for _, ev := range events {
		if ev.Kind == "text" {
			t.Fatalf("compaction leaked internal text into live preview: %+v", events)
		}
	}
	if len(events) < 3 || events[0].Kind != "reset" || events[1].Kind != "tool_preparing" || events[1].Delta != "__compacting__" || events[len(events)-1].Kind != "reset" {
		t.Fatalf("unexpected compaction preview sequence: %+v", events)
	}

	// 2) Next normal turn: starts with reset and streams real response text cleanly.
	events = nil
	for _, serr := range prov.Stream(ctx, llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hello")},
	}) {
		if serr != nil {
			t.Fatalf("normal stream error: %v", serr)
		}
	}
	if len(events) < 2 || events[0].Kind != "reset" {
		t.Fatalf("normal turn did not start with reset: %+v", events)
	}
	var gotText strings.Builder
	for _, ev := range events {
		if ev.Kind == "text" {
			gotText.WriteString(ev.Delta)
		}
	}
	if gotText.String() != "Real answer" {
		t.Fatalf("preview text=%q, want %q", gotText.String(), "Real answer")
	}
}
