package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestConvStreamHub_SnapshotDeltasAndReset(t *testing.T) {
	t.Parallel()
	hub := newConvStreamHub()
	const convID = int64(42)

	// Publish before subscriber joins to verify late-join snapshot catch-up.
	hub.Publish(convID, agent.StreamPreviewEvent{Kind: "thinking", Delta: "step 1 "})
	hub.Publish(convID, agent.StreamPreviewEvent{Kind: "thinking", Delta: "step 2"})
	hub.Publish(convID, agent.StreamPreviewEvent{Kind: "text", Delta: "hello"})

	snap, ch, unsub := hub.Subscribe(convID)
	defer unsub()
	if !snap.Active || snap.Thinking != "step 1 step 2" || snap.Text != "hello" {
		t.Fatalf("unexpected late-join snapshot: %+v", snap)
	}

	// Stream live delta + reset on retry.
	hub.Publish(convID, agent.StreamPreviewEvent{Kind: "text", Delta: " world"})
	hub.Publish(convID, agent.StreamPreviewEvent{Kind: "reset"})

	ev1 := <-ch
	ev2 := <-ch
	if ev1.Kind != "text" || ev1.Delta != " world" {
		t.Fatalf("ev1=%+v, want text ' world'", ev1)
	}
	if ev2.Kind != "reset" {
		t.Fatalf("ev2=%+v, want reset", ev2)
	}

	// After reset, a new subscriber sees empty buffers.
	snap2, _, unsub2 := hub.Subscribe(convID)
	defer unsub2()
	if snap2.Thinking != "" || snap2.Text != "" {
		t.Fatalf("expected cleared buffers after reset, got %+v", snap2)
	}
}

func TestConversationLiveStreamSSEEndpoint(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{ctx: ctx}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/conversations/{id}/stream", srv.pgConversationLiveStream)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	reqCtx, reqCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer reqCancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, ts.URL+"/api/conversations/77/stream", nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type=%q, want text/event-stream", ct)
	}

	br := bufio.NewReader(resp.Body)
	readEvent := func() (string, string) {
		var evName, data string
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				t.Fatalf("read SSE: %v", rerr)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if evName != "" || data != "" {
					return evName, data
				}
				continue
			}
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(line[6:])
			} else if strings.HasPrefix(line, "data:") {
				data = strings.TrimSpace(line[5:])
			}
		}
	}

	ev, data := readEvent()
	if ev != "snapshot" {
		t.Fatalf("first event=%q, want snapshot (data=%s)", ev, data)
	}

	srv.convStream().Publish(77, agent.StreamPreviewEvent{Kind: "thinking", Delta: "analyzing..."})
	srv.convStream().Publish(77, agent.StreamPreviewEvent{Kind: "text", Delta: "สวัสดีครับ"})

	ev1, d1 := readEvent()
	ev2, d2 := readEvent()
	var p1, p2 agent.StreamPreviewEvent
	_ = json.Unmarshal([]byte(d1), &p1)
	_ = json.Unmarshal([]byte(d2), &p2)
	if ev1 != "delta" || p1.Kind != "thinking" || p1.Delta != "analyzing..." {
		t.Fatalf("event 1=%s %+v", ev1, p1)
	}
	if ev2 != "delta" || p2.Kind != "text" || p2.Delta != "สวัสดีครับ" {
		t.Fatalf("event 2=%s %+v", ev2, p2)
	}
}
