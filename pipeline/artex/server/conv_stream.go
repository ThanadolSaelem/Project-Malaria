package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// convLiveSnapshot is sent once when a browser opens /api/conversations/{id}/stream
// so a user switching back into an active conversation immediately sees all
// reasoning/text tokens already streamed for the current in-flight turn.
type convLiveSnapshot struct {
	Active        bool   `json:"active"`
	Thinking      string `json:"thinking"`
	Text          string `json:"text"`
	ToolPreparing string `json:"tool_preparing,omitempty"`
}

type convLiveState struct {
	active        bool
	thinking      strings.Builder
	text          strings.Builder
	toolPreparing string
}

// convStreamHub is a lightweight, non-blocking per-conversation pub/sub for
// token-by-token reasoning and text previews. Persistence still happens in
// Postgres per finished block; this hub only streams ephemeral live deltas so
// the Chat UI feels instant (like Qwen Code) without touching DB per token.
type convStreamHub struct {
	mu     sync.Mutex
	states map[int64]*convLiveState
	subs   map[int64]map[chan agent.StreamPreviewEvent]struct{}
}

func newConvStreamHub() *convStreamHub {
	return &convStreamHub{
		states: map[int64]*convLiveState{},
		subs:   map[int64]map[chan agent.StreamPreviewEvent]struct{}{},
	}
}

func (s *Server) convStream() *convStreamHub {
	s.convLiveOnce.Do(func() {
		s.convLive = newConvStreamHub()
	})
	return s.convLive
}

func (h *convStreamHub) Publish(convID int64, ev agent.StreamPreviewEvent) {
	if h == nil || convID <= 0 {
		return
	}
	h.mu.Lock()
	st := h.states[convID]
	if st == nil {
		st = &convLiveState{}
		h.states[convID] = st
	}
	switch ev.Kind {
	case "thinking":
		st.active = true
		st.thinking.WriteString(ev.Delta)
	case "text":
		st.active = true
		st.text.WriteString(ev.Delta)
	case "tool_preparing":
		st.active = true
		st.toolPreparing = ev.Delta
	case "reset":
		st.thinking.Reset()
		st.text.Reset()
		st.toolPreparing = ""
	case "persisted":
		switch ev.Delta {
		case "thinking":
			st.thinking.Reset()
		case "text":
			st.text.Reset()
		case "tool_use":
			st.toolPreparing = ""
		case "result":
			st.active = false
			st.thinking.Reset()
			st.text.Reset()
			st.toolPreparing = ""
		}
	case "clear":
		st.active = false
		st.thinking.Reset()
		st.text.Reset()
		st.toolPreparing = ""
		if len(h.subs[convID]) == 0 {
			delete(h.states, convID)
		}
	}
	subs := h.subs[convID]
	for ch := range subs {
		select {
		case ch <- ev:
		default:
			// Slow browser tab: drop ephemeral delta rather than stalling LLM I/O.
		}
	}
	h.mu.Unlock()
}

func (h *convStreamHub) Snapshot(convID int64) convLiveSnapshot {
	if h == nil || convID <= 0 {
		return convLiveSnapshot{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.states[convID]
	if st == nil {
		return convLiveSnapshot{}
	}
	return convLiveSnapshot{
		Active:        st.active,
		Thinking:      st.thinking.String(),
		Text:          st.text.String(),
		ToolPreparing: st.toolPreparing,
	}
}

func (h *convStreamHub) Subscribe(convID int64) (convLiveSnapshot, <-chan agent.StreamPreviewEvent, func()) {
	ch := make(chan agent.StreamPreviewEvent, 256)
	h.mu.Lock()
	if h.subs[convID] == nil {
		h.subs[convID] = map[chan agent.StreamPreviewEvent]struct{}{}
	}
	h.subs[convID][ch] = struct{}{}
	var snap convLiveSnapshot
	if st := h.states[convID]; st != nil {
		snap = convLiveSnapshot{
			Active:        st.active,
			Thinking:      st.thinking.String(),
			Text:          st.text.String(),
			ToolPreparing: st.toolPreparing,
		}
	}
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		if m := h.subs[convID]; m != nil {
			delete(m, ch)
			if len(m) == 0 {
				delete(h.subs, convID)
				if st := h.states[convID]; st != nil && !st.active {
					delete(h.states, convID)
				}
			}
		}
		h.mu.Unlock()
	}
	return snap, ch, unsub
}

// pgConversationLiveStream serves GET /api/conversations/{id}/stream (SSE).
// It emits an initial `snapshot` of any in-flight reasoning/text followed by
// live `delta` events as tokens arrive from the LLM provider.
func (s *Server) pgConversationLiveStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unavailable")
		return
	}
	convID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || convID <= 0 {
		writeErr(w, 400, "invalid conversation id")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	snap, ch, unsub := s.convStream().Subscribe(convID)
	defer unsub()

	if b, err := json.Marshal(snap); err == nil {
		_, _ = fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", b)
		flusher.Flush()
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case ev := <-ch:
			if b, err := json.Marshal(ev); err == nil {
				_, _ = fmt.Fprintf(w, "event: delta\ndata: %s\n\n", b)
				flusher.Flush()
			}
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}
