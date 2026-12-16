package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
)

var (
	enterpriseBgOnce      sync.Once
	haNodeID              string
	haHostname            string
	haLeaderFlag          atomic.Bool
	siemWorkerLastTickUnix atomic.Int64
)

func initHANodeIdentity() (string, string) {
	if haNodeID != "" {
		return haNodeID, haHostname
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "artex-node"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	haHostname = host
	haNodeID = fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(rnd[:]))
	return haNodeID, haHostname
}

// StartEnterpriseBackgroundWorkers launches the HA Postgres leader-lease heartbeat
// and the durable SIEM background queue worker (executed only on the elected HA leader).
func (s *Server) StartEnterpriseBackgroundWorkers() {
	enterpriseBgOnce.Do(func() {
		nodeID, host := initHANodeIdentity()
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()

			runCycle := func() {
				if s.m == nil || s.m.pg == nil {
					return
				}
				isLeader, _, err := s.m.pg.RenewHALease(nodeID, host, 30, map[string]any{
					"role": "artex-replica",
					"pid":  os.Getpid(),
				})
				if err != nil {
					return
				}
				haLeaderFlag.Store(isLeader)
				if isLeader {
					siemWorkerLastTickUnix.Store(time.Now().UTC().Unix())
					s.drainDurableSIEMQueue()
				}
			}

			// Initial lease acquisition right after boot
			time.Sleep(2 * time.Second)
			runCycle()
			for range ticker.C {
				runCycle()
			}
		}()
	})
}

func (s *Server) drainDurableSIEMQueue() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// Auto-prune delivered queue rows older than 7 days so the table never grows unbounded.
	_, _ = s.m.pg.Exec(`DELETE FROM siem_delivery_queue WHERE status = 'delivered' AND updated_at < now() - interval '7 days'`)

	sinks, err := s.m.pg.ListSIEMSinks(false)
	if err != nil || len(sinks) == 0 {
		return
	}
	sinkByID := map[int64]db.SIEMSink{}
	proof, _ := s.m.pg.VerifyAuditChain()

	// 1) Auto-enqueue new chained audit entries beyond the highest queued/acked sequence (prevents infinite re-enqueue when a sink is dead).
	for _, sk := range sinks {
		sinkByID[sk.ID] = sk
		if !sk.Enabled || strings.TrimSpace(sk.URL) == "" {
			continue
		}
		var pendingCnt int
		var maxQueuedSeq int64
		_ = s.m.pg.QueryRow(`SELECT COUNT(*) FILTER (WHERE status='pending'), COALESCE(MAX(batch_to_seq), 0) FROM siem_delivery_queue WHERE sink_id=$1`, sk.ID).Scan(&pendingCnt, &maxQueuedSeq)
		if pendingCnt > 0 {
			continue
		}
		cursor := sk.LastAckedSeq
		if maxQueuedSeq > cursor {
			cursor = maxQueuedSeq
		}
		entries, lerr := s.m.pg.ListLedgerEntriesAfterSeq(cursor, 100)
		if lerr != nil || len(entries) == 0 {
			continue
		}
		filtered := filterEntriesByCategories(entries, sk.Categories)
		if len(filtered) == 0 {
			_, _ = s.m.pg.Exec(`UPDATE siem_sinks SET last_acked_seq = GREATEST(last_acked_seq, $1), updated_at=now() WHERE id=$2`,
				entries[len(entries)-1].SeqNo, sk.ID)
			continue
		}
		_, _ = s.m.pg.EnqueueSIEMBatch(sk.ID, filtered[0].SeqNo, filtered[len(filtered)-1].SeqNo, proof.HeadHash, filtered)
	}

	// 2) Deliver due batches from persistent queue
	due, err := s.m.pg.FetchDueSIEMQueue(15)
	if err != nil {
		return
	}
	for _, item := range due {
		sk, ok := sinkByID[item.SinkID]
		if !ok || !sk.Enabled || strings.TrimSpace(sk.URL) == "" {
			continue
		}
		var evs []db.LedgerEntry
		_ = json.Unmarshal([]byte(item.PayloadJSON), &evs)
		if len(evs) == 0 {
			s.m.pg.MarkSIEMQueueResult(item.ID, sk.ID, item.BatchToSeq, true, item.Attempts+1, "")
			continue
		}
		code, errMsg := deliverSIEMBatch(context.Background(), sk, evs, proof)
		s.m.pg.MarkSIEMQueueResult(item.ID, sk.ID, item.BatchToSeq, errMsg == "" && code >= 200 && code < 300, item.Attempts+1, errMsg)
	}
}

func filterEntriesByCategories(entries []db.LedgerEntry, cats []string) []db.LedgerEntry {
	if len(cats) == 0 {
		return entries
	}
	allow := map[string]bool{}
	for _, c := range cats {
		if lc := strings.ToLower(strings.TrimSpace(c)); lc != "" {
			allow[lc] = true
		}
	}
	if len(allow) == 0 {
		return entries
	}
	var out []db.LedgerEntry
	for _, e := range entries {
		if allow[strings.ToLower(strings.TrimSpace(e.Category))] {
			out = append(out, e)
		}
	}
	return out
}

func formatSIEMPayload(sk db.SIEMSink, entries []db.LedgerEntry, proof db.LedgerVerifyResult) (contentType string, body []byte) {
	contentType = "application/json"
	switch strings.ToLower(sk.Provider) {
	case "splunk_hec":
		var buf bytes.Buffer
		for _, e := range entries {
			ev, _ := json.Marshal(map[string]any{
				"time":       e.CreatedAt.Unix(),
				"sourcetype": "malaria:audit",
				"index":      sk.IndexName,
				"event":      e,
			})
			buf.Write(ev)
			buf.WriteByte('\n')
		}
		return contentType, buf.Bytes()
	case "elastic":
		var buf bytes.Buffer
		idx := sk.IndexName
		if idx == "" {
			idx = "malaria-audit"
		}
		for _, e := range entries {
			meta, _ := json.Marshal(map[string]any{"index": map[string]any{"_index": idx}})
			doc, _ := json.Marshal(e)
			buf.Write(meta)
			buf.WriteByte('\n')
			buf.Write(doc)
			buf.WriteByte('\n')
		}
		return "application/x-ndjson", buf.Bytes()
	case "datadog":
		ddEvents := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			ddEvents = append(ddEvents, map[string]any{
				"ddsource":   "project-malaria",
				"service":    "artex",
				"ddtags":     fmt.Sprintf("category:%s,result:%s,chain_valid:%t", e.Category, e.Result, proof.Valid),
				"message":    e.Message,
				"seq_no":     e.SeqNo,
				"actor":      e.Actor,
				"action":     e.Action,
				"entry_hash": e.EntryHash,
				"prev_hash":  e.PrevHash,
			})
		}
		b, _ := json.Marshal(ddEvents)
		return contentType, b
	default:
		b, _ := json.Marshal(map[string]any{
			"source":      "project-malaria",
			"provider":    sk.Provider,
			"chain_proof": proof,
			"events":      entries,
		})
		return contentType, b
	}
}

func deliverSIEMBatch(ctx context.Context, sk db.SIEMSink, entries []db.LedgerEntry, proof db.LedgerVerifyResult) (int, string) {
	ct, payload := formatSIEMPayload(sk, entries, proof)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sk.URL, bytes.NewReader(payload))
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Malaria-Chain-Valid", strconv.FormatBool(proof.Valid))
	req.Header.Set("X-Malaria-Chain-Head", proof.HeadHash)
	if tok := strings.TrimSpace(sk.Token); tok != "" {
		switch strings.ToLower(sk.Provider) {
		case "splunk_hec":
			req.Header.Set("Authorization", "Splunk "+tok)
		case "elastic":
			req.Header.Set("Authorization", "ApiKey "+tok)
		case "datadog":
			req.Header.Set("DD-API-KEY", tok)
		default:
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !sk.VerifyTLS},
	}
	client := &http.Client{Timeout: 12 * time.Second, Transport: tr}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		snip, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return resp.StatusCode, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snip)))
	}
	return resp.StatusCode, ""
}

// --- Multi-Sink SIEM & HA Status HTTP Endpoints ---

// GET /api/enterprise/siem/sinks
func (s *Server) enterpriseListSIEMSinks(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	sinks, err := s.m.pg.ListSIEMSinks(true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sinks": sinks, "total": len(sinks)})
}

// POST /api/enterprise/siem/sinks
func (s *Server) enterpriseSaveSIEMSink(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req db.SIEMSink
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = strings.ToUpper(req.Provider) + " Sink"
	}
	saved, err := s.m.pg.SaveSIEMSink(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if strings.TrimSpace(saved.Token) != "" {
		saved.Token = "********"
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "siem.sink.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved durable SIEM sink %q (provider=%s enabled=%v)", saved.Name, saved.Provider, saved.Enabled),
		map[string]any{"sink_id": saved.ID, "provider": saved.Provider})
	writeJSON(w, 200, map[string]any{"ok": true, "sink": saved})
}

// DELETE /api/enterprise/siem/sinks/{id}
func (s *Server) enterpriseDeleteSIEMSink(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid sink id")
		return
	}
	if err := s.m.pg.DeleteSIEMSink(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/enterprise/siem/backfill
func (s *Server) enterpriseBackfillSIEM(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req struct {
		SinkID  int64 `json:"sink_id"`
		FromSeq int64 `json:"from_seq"`
		Limit   int   `json:"limit"`
	}
	_ = decode(r, &req)
	if req.Limit <= 0 || req.Limit > 500 {
		req.Limit = 200
	}
	sinks, err := s.m.pg.ListSIEMSinks(false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	entries, err := s.m.pg.ListLedgerEntriesAfterSeq(req.FromSeq, req.Limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	proof, _ := s.m.pg.VerifyAuditChain()

	enqueuedBatches := 0
	for _, sk := range sinks {
		if req.SinkID > 0 && sk.ID != req.SinkID {
			continue
		}
		if !sk.Enabled {
			continue
		}
		filtered := filterEntriesByCategories(entries, sk.Categories)
		if len(filtered) == 0 {
			continue
		}
		if _, qerr := s.m.pg.EnqueueSIEMBatch(sk.ID, filtered[0].SeqNo, filtered[len(filtered)-1].SeqNo, proof.HeadHash, filtered); qerr == nil {
			enqueuedBatches++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"enqueued_batches": enqueuedBatches,
		"events_scanned":   len(entries),
		"chain_head":       proof.HeadHash,
	})
}

// GET /api/enterprise/siem/health
func (s *Server) enterpriseSIEMHealth(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "audit:read") {
		return
	}
	sinks, _ := s.m.pg.ListSIEMSinks(true)
	proof, _ := s.m.pg.VerifyAuditChain()
	qStats := s.m.pg.SIEMQueueStats()

	type sinkHealth struct {
		ID             int64      `json:"id"`
		Name           string     `json:"name"`
		Provider       string     `json:"provider"`
		Enabled        bool       `json:"enabled"`
		LastStatus     string     `json:"last_status"`
		LastError      string     `json:"last_error"`
		LastAckedSeq   int64      `json:"last_acked_seq"`
		LagEvents      int64      `json:"lag_events"`
		LastDeliveryAt *time.Time `json:"last_delivery_at,omitempty"`
	}
	items := make([]sinkHealth, 0, len(sinks))
	for _, sk := range sinks {
		lag := proof.HeadSeq - sk.LastAckedSeq
		if lag < 0 {
			lag = 0
		}
		items = append(items, sinkHealth{
			ID:             sk.ID,
			Name:           sk.Name,
			Provider:       sk.Provider,
			Enabled:        sk.Enabled,
			LastStatus:     sk.LastStatus,
			LastError:      sk.LastError,
			LastAckedSeq:   sk.LastAckedSeq,
			LagEvents:      lag,
			LastDeliveryAt: sk.LastDeliveryAt,
		})
	}
	lastTick := ""
	if ts := siemWorkerLastTickUnix.Load(); ts > 0 {
		lastTick = time.Unix(ts, 0).UTC().Format(time.RFC3339)
	}
	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"ha_leader":          haLeaderFlag.Load(),
		"worker_last_tick":   lastTick,
		"ledger_head_seq":    proof.HeadSeq,
		"ledger_chain_valid": proof.Valid,
		"queue":              qStats,
		"sinks":              items,
	})
}

// GET /api/enterprise/ha/status
func (s *Server) enterpriseHAStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	nodeID, host := initHANodeIdentity()
	isLeader, nodes, err := s.m.pg.RenewHALease(nodeID, host, 30, map[string]any{
		"role": "artex-replica",
		"pid":  os.Getpid(),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	haLeaderFlag.Store(isLeader)
	leaderNode := ""
	for _, n := range nodes {
		if n.IsLeader {
			leaderNode = n.NodeID
			break
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":                   true,
		"this_node_id":         nodeID,
		"is_leader":            isLeader,
		"leader_node":          leaderNode,
		"replica_count":        len(nodes),
		"coordination_scope":   "siem_background_worker_only",
		"single_instance_note": "Postgres leader lease coordinates background SIEM delivery; active task engine and quick-scan runtime remain single-instance.",
		"nodes":                nodes,
	})
}
