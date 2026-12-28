package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const (
	// defaultStreamRetryCount is the default number of mid-stream retries
	// (= up to 3 total attempts: initial attempt + 2 retries).
	defaultStreamRetryCount = 2

	// minSessionSlotReleaseWait is the minimum cooldown before retrying a dropped
	// stream on the same X-Session-Id so LAN gateways (Caddy -> rust-gateway ->
	// LiteLLM -> llama-server) finish releasing the aborted -np slot lease and do
	// not immediately bounce the retry with HTTP 429 user_busy.
	minSessionSlotReleaseWait = 2 * time.Second

	// maxRetryAfterWait caps Retry-After waits so a misbehaving header never stalls
	// an agent turn indefinitely.
	maxRetryAfterWait = 30 * time.Second
)

// streamRetryBackoffFunc computes the default exponential backoff ladder
// (2s, 4s, 8s, capped at 8s) for retry attempt 0, 1, 2...
// Variable so unit tests can override timing without real multi-second sleeps.
var streamRetryBackoffFunc = defaultStreamRetryBackoff

// streamRetrySleepFunc waits for d or until ctx is cancelled.
// Variable so unit tests can inspect exact backoff durations cleanly.
var streamRetrySleepFunc = sleepContext

func defaultStreamRetryBackoff(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	d := 2 * time.Second << attempt
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---------------------------------------------------------------------------
// Context-carried coordination between resilientStreamProvider,
// quotaAwareTransport (429 Retry-After), and server/task_llm.go (avoiding
// double-multiplied retries).
// ---------------------------------------------------------------------------

type streamRetryHintKey struct{}

type streamRetryHint struct {
	mu         sync.Mutex
	retryAfter time.Duration
	notBefore  time.Time
}

func withStreamRetryHint(ctx context.Context) (context.Context, *streamRetryHint) {
	if existing, ok := ctx.Value(streamRetryHintKey{}).(*streamRetryHint); ok && existing != nil {
		return ctx, existing
	}
	h := &streamRetryHint{}
	return context.WithValue(ctx, streamRetryHintKey{}, h), h
}

func streamRetryHintFrom(ctx context.Context) *streamRetryHint {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(streamRetryHintKey{}).(*streamRetryHint)
	return h
}

func (h *streamRetryHint) recordRetryAfter(d time.Duration, now time.Time) {
	if h == nil || d <= 0 {
		return
	}
	if d > maxRetryAfterWait {
		d = maxRetryAfterWait
	}
	h.mu.Lock()
	if d > h.retryAfter {
		h.retryAfter = d
	}
	nb := now.Add(d)
	if nb.After(h.notBefore) {
		h.notBefore = nb
	}
	h.mu.Unlock()
}

func (h *streamRetryHint) consumeRetryAfter() time.Duration {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	d := h.retryAfter
	h.retryAfter = 0
	h.mu.Unlock()
	return d
}

func (h *streamRetryHint) clearNotBefore() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.notBefore = time.Time{}
	h.mu.Unlock()
}

func (h *streamRetryHint) pendingWait(now time.Time) time.Duration {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	nb := h.notBefore
	h.mu.Unlock()
	if nb.IsZero() {
		return 0
	}
	if wait := nb.Sub(now); wait > 0 {
		return wait
	}
	return 0
}

type providerRetryTrackerKey struct{}

// StreamPreviewEvent carries a live token delta (or retry reset / clear signal)
// emitted straight from the LLM SSE stream while a turn is still buffering for
// mid-stream EOF retry safety. Tool calls are never dispatched from preview
// events; they still wait for complete JSON + finish_reason validation.
type StreamPreviewEvent struct {
	Kind  string `json:"kind"`            // "thinking" | "text" | "tool_preparing" | "reset" | "persisted" | "clear"
	Delta string `json:"delta,omitempty"` // incremental chunk for thinking/text, tool name for tool_preparing, or activity kind for persisted
}

type streamPreviewKey struct{}

// WithStreamPreview attaches a live token preview callback to ctx so UI SSE
// channels (such as /api/conversations/{id}/stream) can display reasoning and
// answer text token-by-token while resilientStreamProvider keeps full turn
// buffering for safe mid-stream EOF retries.
func WithStreamPreview(ctx context.Context, fn func(StreamPreviewEvent)) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, streamPreviewKey{}, fn)
}

func streamPreviewFrom(ctx context.Context) func(StreamPreviewEvent) {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(streamPreviewKey{}).(func(StreamPreviewEvent))
	return fn
}

// TrackProviderStreamRetry attaches a per-call flag to ctx so outer layers
// (such as server/task_llm.go) can detect that the provider built by
// agent.Config.NewProvider already executed its own buffered StreamAttempts
// retry loop and avoid multiplying retries on the same provider.
func TrackProviderStreamRetry(ctx context.Context) (context.Context, *atomic.Bool) {
	flag := &atomic.Bool{}
	return context.WithValue(ctx, providerRetryTrackerKey{}, flag), flag
}

func markProviderStreamRetryHandled(ctx context.Context) {
	if ctx == nil {
		return
	}
	if flag, ok := ctx.Value(providerRetryTrackerKey{}).(*atomic.Bool); ok && flag != nil {
		flag.Store(true)
	}
}

// parseRetryAfter parses an HTTP Retry-After header (delta-seconds or HTTP-date),
// clamped to [0, maxRetryAfterWait].
func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs * float64(time.Second))
		if d > maxRetryAfterWait {
			return maxRetryAfterWait
		}
		return d
	}
	if ts, err := http.ParseTime(raw); err == nil {
		d := ts.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfterWait {
			return maxRetryAfterWait
		}
		return d
	}
	return 0
}

// ---------------------------------------------------------------------------
// Wire-level SSE truncation detector (wraps HTTP 200 text/event-stream bodies).
// ---------------------------------------------------------------------------

// sseFinishReasonPattern matches non-null, non-empty OpenAI/Anthropic/Responses
// completion markers on the SSE wire:
//   - OpenAI Chat Completions: "finish_reason":"stop" / "tool_calls" / "length" / "content_filter"
//   - Anthropic Messages:      "stop_reason":"end_turn" / "tool_use" / ... or "type":"message_stop"
//   - OpenAI Responses API:    "type":"response.completed" / "response.incomplete" / "response.failed"
var sseFinishReasonPattern = regexp.MustCompile(`"(?:finish_reason|stop_reason)"\s*:\s*"[^"]+"`)

// sseTruncationReadCloser monitors an SSE response body as it streams through
// without altering any bytes. If the underlying body hits clean io.EOF without
// ever delivering a valid finish_reason/stop_reason or stream terminator
// (data: [DONE], event: message_stop, response.completed), it converts that
// silent TCP FIN truncation into io.ErrUnexpectedEOF so upstream retry layers
// discard the partial turn and replay cleanly.
type sseTruncationReadCloser struct {
	rc          io.ReadCloser
	lineBuf     bytes.Buffer
	sawComplete bool
}

func wrapSSETruncationCheck(rc io.ReadCloser) io.ReadCloser {
	if rc == nil {
		return nil
	}
	return &sseTruncationReadCloser{rc: rc}
}

func (s *sseTruncationReadCloser) Read(p []byte) (int, error) {
	n, err := s.rc.Read(p)
	if n > 0 && !s.sawComplete {
		s.inspectChunk(p[:n])
	}
	if err == io.EOF {
		if !s.sawComplete {
			// Check any trailing partial line buffered without a trailing newline.
			if s.lineBuf.Len() > 0 {
				s.inspectLine(s.lineBuf.String())
				s.lineBuf.Reset()
			}
		}
		if !s.sawComplete {
			return n, fmt.Errorf("truncated SSE stream before finish_reason or [DONE]: %w", io.ErrUnexpectedEOF)
		}
	}
	return n, err
}

func (s *sseTruncationReadCloser) Close() error {
	return s.rc.Close()
}

func (s *sseTruncationReadCloser) inspectChunk(b []byte) {
	for len(b) > 0 && !s.sawComplete {
		idx := bytes.IndexByte(b, '\n')
		if idx < 0 {
			// Cap lineBuf growth for huge single lines (keep tail for pattern match).
			if s.lineBuf.Len()+len(b) > 256*1024 {
				s.inspectLine(s.lineBuf.String())
				s.lineBuf.Reset()
			}
			_, _ = s.lineBuf.Write(b)
			return
		}
		_, _ = s.lineBuf.Write(b[:idx])
		s.inspectLine(s.lineBuf.String())
		s.lineBuf.Reset()
		b = b[idx+1:]
	}
}

func (s *sseTruncationReadCloser) inspectLine(raw string) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return
	}
	if strings.HasPrefix(line, "event:") {
		ev := strings.TrimSpace(line[len("event:"):])
		switch ev {
		case "message_stop", "response.completed", "response.incomplete", "response.failed":
			s.sawComplete = true
		}
		return
	}
	if !strings.HasPrefix(line, "data:") {
		return
	}
	payload := strings.TrimSpace(line[len("data:"):])
	if payload == "[DONE]" {
		s.sawComplete = true
		return
	}
	if strings.Contains(payload, `"type":"message_stop"`) ||
		strings.Contains(payload, `"type": "message_stop"`) ||
		strings.Contains(payload, `"type":"response.completed"`) ||
		strings.Contains(payload, `"type": "response.completed"`) ||
		strings.Contains(payload, `"type":"response.incomplete"`) ||
		strings.Contains(payload, `"type": "response.incomplete"`) {
		s.sawComplete = true
		return
	}
	if sseFinishReasonPattern.MatchString(payload) {
		s.sawComplete = true
	}
}

// ---------------------------------------------------------------------------
// Buffered mid-stream retry provider wrapper (agent.Config.NewProvider).
// ---------------------------------------------------------------------------

type resilientStreamProvider struct {
	inner            llm.Provider
	retry            RetryConfig
	sessionHeaderKey string
}

func wrapResilientStreamProvider(inner llm.Provider, cfg Config) llm.Provider {
	if inner == nil {
		return nil
	}
	return &resilientStreamProvider{
		inner:            inner,
		retry:            cfg.Retry,
		sessionHeaderKey: strings.TrimSpace(cfg.SessionHeaderKey),
	}
}

func (p *resilientStreamProvider) streamRetryPolicy() (maxRetries int, backoff func(attempt int, retryAfter time.Duration, midStream bool) time.Duration) {
	maxRetries = defaultStreamRetryCount
	if p.retry.StreamAttempts != 0 {
		if p.retry.StreamAttempts < 0 {
			maxRetries = 0
		} else {
			maxRetries = p.retry.StreamAttempts
		}
	}
	fixedInterval := p.retry.StreamInterval
	enforceSessionFloor := p.sessionHeaderKey != ""
	backoff = func(attempt int, retryAfter time.Duration, midStream bool) time.Duration {
		var d time.Duration
		if fixedInterval > 0 {
			d = fixedInterval
		} else {
			d = streamRetryBackoffFunc(attempt)
		}
		// When reusing a session header (e.g. X-Session-Id) after an aborted
		// mid-stream attempt, wait at least 2s so the gateway finishes releasing
		// the aborted -np slot lease and doesn't return 429 user_busy.
		if enforceSessionFloor && midStream && d < minSessionSlotReleaseWait {
			// Respect test overrides when streamRetryBackoffFunc returns 0 and no
			// fixed interval was requested; otherwise enforce the 2s lease floor.
			if fixedInterval > 0 || streamRetryBackoffFunc(attempt) > 0 {
				d = minSessionSlotReleaseWait
			}
		}
		if retryAfter > d {
			d = retryAfter
		}
		return d
	}
	return maxRetries, backoff
}

type bufferedToolCall struct {
	name string
	id   string
	args strings.Builder
}

// Stream buffers all events for a single LLM turn until the stream completes
// cleanly (valid message_stop, valid finish_reason for tool_calls, and valid
// complete JSON arguments for every tool_calls entry). If the stream suffers a
// retryable mid-stream transport failure (unexpected EOF, ECONNRESET, net.ErrClosed,
// truncated SSE without finish_reason/[DONE], truncated tool_calls JSON, or 429
// user_busy), the entire partial buffer is discarded and the exact request is
// replayed cleanly without ever committing partial text/thinking or dispatching
// a half-streamed tool call like `Bash {}`.
// isInternalCompactionRequest detects norma's internal context-compaction
// summarization calls (which force req.Thinking = "disabled" and pass no tools).
// Those internal `<analysis>/<summary>` tokens are never persisted as chat text,
// so streaming them into the user's live preview would leave stale compaction
// text stuck alongside subsequent turns.
func isInternalCompactionRequest(req llm.CompletionRequest) bool {
	return strings.EqualFold(strings.TrimSpace(req.Thinking), "disabled") && len(req.Tools) == 0
}

func (p *resilientStreamProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		markProviderStreamRetryHandled(ctx)
		ctx, hint := withStreamRetryHint(ctx)
		preview := streamPreviewFrom(ctx)
		compactionCall := isInternalCompactionRequest(req)
		if preview != nil {
			// Always clear any leftover preview buffer from a previous model call
			// before streaming a new response.
			preview(StreamPreviewEvent{Kind: "reset"})
			if compactionCall {
				preview(StreamPreviewEvent{Kind: "tool_preparing", Delta: "__compacting__"})
				defer preview(StreamPreviewEvent{Kind: "reset"})
			}
		}
		maxRetries, backoffOf := p.streamRetryPolicy()

		for attempt := 0; ; attempt++ {
			var (
				pending    []llm.StreamEvent
				sawStop    bool
				stopReason string
				toolCalls  []bufferedToolCall
				streamErr  error
			)

			for ev, err := range p.inner.Stream(ctx, req) {
				if err != nil {
					streamErr = err
					break
				}
				pending = append(pending, ev)
				switch ev.Type {
				case llm.SEThinkingDelta:
					if preview != nil && !compactionCall && ev.Text != "" {
						preview(StreamPreviewEvent{Kind: "thinking", Delta: ev.Text})
					}
				case llm.SETextDelta:
					if preview != nil && !compactionCall && ev.Text != "" {
						preview(StreamPreviewEvent{Kind: "text", Delta: ev.Text})
					}
				case llm.SEToolUseStart:
					toolCalls = append(toolCalls, bufferedToolCall{
						name: ev.ToolName,
						id:   ev.ToolID,
					})
					if preview != nil && !compactionCall && ev.ToolName != "" {
						preview(StreamPreviewEvent{Kind: "tool_preparing", Delta: ev.ToolName})
					}
				case llm.SEToolInputJSON:
					if len(toolCalls) > 0 {
						toolCalls[len(toolCalls)-1].args.WriteString(ev.Text)
					}
				case llm.SEMessageDelta:
					if ev.StopReason != "" {
						stopReason = ev.StopReason
					}
				case llm.SEMessageStop:
					sawStop = true
				}
			}

			if streamErr == nil {
				streamErr = validateCompletedTurn(pending, sawStop, stopReason, toolCalls)
			}

			if streamErr == nil {
				for _, ev := range pending {
					if !yield(ev, nil) {
						return
					}
				}
				return
			}

			retryAfter := hint.consumeRetryAfter()
			midStream := len(pending) > 0
			if ctx.Err() == nil && attempt < maxRetries && shouldRetryStreamError(streamErr, midStream, retryAfter) {
				wait := backoffOf(attempt, retryAfter, midStream)
				log.Printf("[llm-stream] retryable failure on attempt %d/%d (discarded %d buffered events, %d partial tool_calls; backoff %v): %v",
					attempt+1, maxRetries+1, len(pending), len(toolCalls), wait, streamErr)
				if preview != nil && midStream && !compactionCall {
					preview(StreamPreviewEvent{Kind: "reset"})
				}
				// We are explicitly sleeping `wait` (>= retryAfter) here, so clear
				// notBefore to avoid double-sleeping inside quotaAwareTransport.
				hint.clearNotBefore()
				if !streamRetrySleepFunc(ctx, wait) {
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
				continue
			}

			// Retries exhausted or non-retryable error: NEVER flush partial
			// tool_calls or half-streamed output to the caller.
			if preview != nil && midStream && !compactionCall {
				preview(StreamPreviewEvent{Kind: "clear"})
			}
			yield(llm.StreamEvent{}, streamErr)
			return
		}
	}
}

// Complete mirrors Stream's transient transport & 429 retry resilience for
// non-streaming requests.
func (p *resilientStreamProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	markProviderStreamRetryHandled(ctx)
	ctx, hint := withStreamRetryHint(ctx)
	maxRetries, backoffOf := p.streamRetryPolicy()

	for attempt := 0; ; attempt++ {
		msg, stopReason, usage, err := p.inner.Complete(ctx, req)
		if err == nil {
			return msg, stopReason, usage, nil
		}
		retryAfter := hint.consumeRetryAfter()
		if ctx.Err() == nil && attempt < maxRetries && isRetryableMidStreamError(err) {
			wait := backoffOf(attempt, retryAfter, true)
			log.Printf("[llm-complete] retryable failure on attempt %d/%d (backoff %v): %v",
				attempt+1, maxRetries+1, wait, err)
			hint.clearNotBefore()
			if !streamRetrySleepFunc(ctx, wait) {
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
			continue
		}
		return llm.Message{}, "", llm.Usage{}, err
	}
}

// validateCompletedTurn checks that a stream that ended without an explicit
// transport error actually completed cleanly and did not silently truncate
// mid-turn or mid-tool_calls JSON.
func validateCompletedTurn(pending []llm.StreamEvent, sawStop bool, stopReason string, toolCalls []bufferedToolCall) error {
	if len(pending) == 0 {
		return nil
	}
	if !sawStop {
		return fmt.Errorf("truncated stream before message_stop: %w", io.ErrUnexpectedEOF)
	}
	if len(toolCalls) > 0 {
		if strings.TrimSpace(stopReason) == "" {
			return fmt.Errorf("truncated tool_calls stream (%s) without finish_reason: %w", toolCalls[0].name, io.ErrUnexpectedEOF)
		}
		for _, tc := range toolCalls {
			raw := strings.TrimSpace(tc.args.String())
			if raw != "" && !json.Valid([]byte(raw)) {
				return fmt.Errorf("truncated tool_calls JSON for %s: %w", tc.name, io.ErrUnexpectedEOF)
			}
		}
	}
	return nil
}

// shouldRetryStreamError avoids multiplying ConnectAttempts × StreamAttempts
// on pre-stream HTTP 5xx (e.g. a stopped local model returning 500 Connection
// error before any SSE chunk arrives, which norma's doStream already retried
// ConnectAttempts times). Mid-stream failures (pending > 0), transport/EOF
// drops, and 429/user_busy/Retry-After cooldowns always retry cleanly.
func shouldRetryStreamError(err error, midStream bool, retryAfter time.Duration) bool {
	if !isRetryableMidStreamError(err) {
		return false
	}
	if midStream || retryAfter > 0 {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, code := range []string{"status 500", "status 502", "status 503", "status 504"} {
		if strings.Contains(low, code) {
			return false
		}
	}
	return true
}

// isRetryableMidStreamError reports whether a turn error is a transient
// transport/truncation/rate-limit failure safe to retry by replaying the turn.
func isRetryableMidStreamError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if IsQuotaExhaustedMessage(err.Error()) {
		return false
	}
	// Typed transport/socket errors are always retryable.
	if errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}

	low := strings.ToLower(err.Error())
	// Never retry deterministic client/context/auth errors.
	if strings.Contains(low, "too long") ||
		strings.Contains(low, "context length") ||
		strings.Contains(low, "context_length") ||
		strings.Contains(low, "maximum context") ||
		strings.Contains(low, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 402", "status 403", "status 404", "status 422"} {
		if strings.Contains(low, code) {
			return false
		}
	}
	for _, marker := range []string{
		"unexpected eof",
		"truncated sse",
		"truncated stream",
		"truncated tool_calls",
		"connection reset",
		"broken pipe",
		"use of closed network connection",
		"http2: response body closed",
		"stream error:",
		"status 408",
		"status 429",
		"user_busy",
		"rate limit",
		"too many requests",
		"status 500",
		"status 502",
		"status 503",
		"status 504",
		"overloaded",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}
