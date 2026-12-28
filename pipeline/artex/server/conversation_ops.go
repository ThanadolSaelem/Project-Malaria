package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// ---------- Qwen-inspired conversation window operations ----------
//
// Every mutation that removes or branches conversation turns (delete turns,
// rewind, fork) MUST keep Postgres (conversation_activities) and the on-disk
// norma JSONL transcript (<dataDir>/transcripts/conv-<id>.jsonl) in lockstep so
// the LLM resumes with the exact visible history.

func (s *Server) convTranscriptStore() *transcript.Store {
	return transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
}

func (s *Server) isConvBusy(convID int64) bool {
	busyKey := s.convBusyKey(convID)
	s.chatMu.Lock()
	busy := s.chatBusy[busyKey]
	s.chatMu.Unlock()
	return busy
}

// extractCanonicalTurns parses a norma JSONL transcript into 0-based human
// turns, stripping compaction boundaries and the immediately re-recorded tail
// copies while preserving every original birth record (including mid-turn tool
// calls after a compaction boundary and repeated identical user prompts).
func extractCanonicalTurns(recs []transcript.Record) [][]transcript.Record {
	seenBeforeBoundary := make(map[string]struct{}, len(recs))
	inReplay := false
	var turns [][]transcript.Record
	var cur []transcript.Record

	for _, r := range recs {
		if r.Type == "boundary" || r.Message == nil {
			inReplay = true
			continue
		}
		m := r.Message
		hasCompactBoundary := false
		hasToolResult := false
		for _, b := range m.Content {
			switch string(b.Type) {
			case string(llm.BlockCompactBoundary):
				hasCompactBoundary = true
			case "tool_result":
				hasToolResult = true
			}
		}
		if hasCompactBoundary {
			inReplay = true
			continue
		}
		if inReplay && m.Role == llm.RoleUser && len(m.Content) == 1 &&
			m.Content[0].Type == llm.BlockText &&
			strings.HasPrefix(m.Content[0].Text, "This session is being continued from a previous conversation") {
			continue
		}
		sigBytes, err := json.Marshal(m)
		sig := string(sigBytes)
		if err == nil && inReplay {
			if _, dup := seenBeforeBoundary[sig]; dup {
				continue
			}
		}
		inReplay = false
		if err == nil {
			seenBeforeBoundary[sig] = struct{}{}
		}
		if m.Role == llm.RoleUser && !hasToolResult {
			if len(cur) > 0 {
				turns = append(turns, cur)
			}
			cur = []transcript.Record{r}
		} else if cur != nil {
			cur = append(cur, r)
		}
	}
	if len(cur) > 0 {
		turns = append(turns, cur)
	}
	return turns
}

func newTranscriptUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

// writeTranscriptAtomically writes records to path via a temp file + rename,
// assigning clean session_id + parent_uuid links (or removing the file if empty).
func writeTranscriptAtomically(path, sessionID string, recs []transcript.Record) error {
	if len(recs) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tx-*.jsonl")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	prevUUID := ""
	for _, r := range recs {
		cp := r
		cp.SessionID = sessionID
		if cp.UUID == "" {
			cp.UUID = newTranscriptUUID()
		}
		cp.ParentUUID = prevUUID
		if cp.Timestamp == "" {
			cp.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
		}
		b, err := json.Marshal(cp)
		if err != nil {
			return err
		}
		if _, err := tmp.Write(b); err != nil {
			return err
		}
		if _, err := tmp.WriteString("\n"); err != nil {
			return err
		}
		prevUUID = cp.UUID
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// synthesizeTranscriptFromActivities builds a clean fallback transcript from
// surviving Postgres activities when an older conversation has no JSONL file or
// its JSONL turn count diverged from Postgres.
func synthesizeTranscriptFromActivities(sessionID string, acts []db.Activity) []transcript.Record {
	var recs []transcript.Record
	var pendingAssistant []string
	flushAssistant := func(ts time.Time) {
		if len(pendingAssistant) == 0 {
			return
		}
		txt := strings.TrimSpace(strings.Join(pendingAssistant, "\n\n"))
		pendingAssistant = nil
		if txt == "" {
			return
		}
		m := llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{{Type: llm.BlockText, Text: txt}},
		}
		recs = append(recs, transcript.Record{
			UUID:      newTranscriptUUID(),
			SessionID: sessionID,
			Timestamp: ts.UTC().Format(time.RFC3339Nano),
			Type:      "message",
			Message:   &m,
		})
	}
	var lastTS time.Time
	for _, a := range acts {
		if !a.CreatedAt.IsZero() {
			lastTS = a.CreatedAt
		}
		switch a.Kind {
		case "user":
			flushAssistant(lastTS)
			body := extractPlainUserText(a.Detail, a.Summary)
			if body == "" {
				continue
			}
			m := llm.Message{
				Role:    llm.RoleUser,
				Content: []llm.ContentBlock{{Type: llm.BlockText, Text: body}},
			}
			recs = append(recs, transcript.Record{
				UUID:      newTranscriptUUID(),
				SessionID: sessionID,
				Timestamp: a.CreatedAt.UTC().Format(time.RFC3339Nano),
				Type:      "message",
				Message:   &m,
			})
		case "result", "text":
			if a.IsError {
				continue
			}
			txt := strings.TrimSpace(a.Detail)
			if txt == "" {
				txt = strings.TrimSpace(a.Summary)
			}
			if txt != "" {
				pendingAssistant = append(pendingAssistant, txt)
			}
		}
	}
	flushAssistant(lastTS)
	return recs
}

func extractPlainUserText(detail, summary string) string {
	raw := strings.TrimSpace(detail)
	if raw == "" {
		raw = strings.TrimSpace(summary)
	}
	if strings.HasPrefix(raw, "{") {
		var obj struct {
			Text        string `json:"text"`
			Attachments []struct {
				Name string `json:"name"`
				Path string `json:"path"`
			} `json:"attachments"`
		}
		if err := json.Unmarshal([]byte(raw), &obj); err == nil && (obj.Text != "" || len(obj.Attachments) > 0) {
			if len(obj.Attachments) == 0 {
				return strings.TrimSpace(obj.Text)
			}
			var b strings.Builder
			b.WriteString(strings.TrimSpace(obj.Text))
			for _, a := range obj.Attachments {
				if a.Name != "" {
					if b.Len() > 0 {
						b.WriteString("\n")
					}
					b.WriteString("[Attached file: " + a.Name + "]")
				}
			}
			return b.String()
		}
	}
	return raw
}

// cloneSessionDirectory copies uploaded files and session workspace artifacts
// from sessions/conv-<src> to sessions/conv-<dst> on fork (best-effort, skips
// symlinks and files >50 MB to keep forks fast and safe).
func cloneSessionDirectory(dataDir, srcSessionID, dstSessionID string) {
	srcDir := filepath.Join(dataDir, "sessions", srcSessionID)
	info, err := os.Stat(srcDir)
	if err != nil || !info.IsDir() {
		return
	}
	dstDir := filepath.Join(dataDir, "sessions", dstSessionID)
	_ = filepath.WalkDir(srcDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return nil
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			_ = os.MkdirAll(target, 0o755)
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > 50<<20 {
			return nil
		}
		_ = os.MkdirAll(filepath.Dir(target), 0o755)
		in, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fi.Mode().Perm())
		if err != nil {
			return nil
		}
		defer out.Close()
		_, _ = io.Copy(out, in)
		return nil
	})
}

// syncTranscriptDeleteTurns removes the given 0-based turn indices from
// conv-<id>.jsonl (or rebuilds from surviving Postgres activities on mismatch).
func (s *Server) syncTranscriptDeleteTurns(convID int64, deletedIdx []int, totalBefore int, surviving []db.Activity) error {
	store := s.convTranscriptStore()
	sessionID := s.convBusyKey(convID)
	path := store.MainPath(sessionID)

	recs, err := store.Load(path)
	if err != nil {
		log.Printf("[conv %d] transcript load failed during delete-turns (%v); rebuilding from DB", convID, err)
		return writeTranscriptAtomically(path, sessionID, synthesizeTranscriptFromActivities(sessionID, surviving))
	}
	if len(recs) == 0 {
		return nil
	}
	turns := extractCanonicalTurns(recs)
	if len(turns) != totalBefore {
		return writeTranscriptAtomically(path, sessionID, synthesizeTranscriptFromActivities(sessionID, surviving))
	}
	drop := make(map[int]struct{}, len(deletedIdx))
	for _, idx := range deletedIdx {
		drop[idx] = struct{}{}
	}
	var kept []transcript.Record
	for i, turnRecs := range turns {
		if _, rm := drop[i]; rm {
			continue
		}
		kept = append(kept, turnRecs...)
	}
	return writeTranscriptAtomically(path, sessionID, kept)
}

// syncTranscriptTruncate keeps only the first keepTurns turns in conv-<id>.jsonl.
func (s *Server) syncTranscriptTruncate(convID int64, keepTurns, totalBefore int, surviving []db.Activity) error {
	store := s.convTranscriptStore()
	sessionID := s.convBusyKey(convID)
	path := store.MainPath(sessionID)

	if keepTurns <= 0 {
		return writeTranscriptAtomically(path, sessionID, nil)
	}
	recs, err := store.Load(path)
	if err != nil || len(recs) == 0 {
		return writeTranscriptAtomically(path, sessionID, synthesizeTranscriptFromActivities(sessionID, surviving))
	}
	turns := extractCanonicalTurns(recs)
	if len(turns) != totalBefore || keepTurns > len(turns) {
		return writeTranscriptAtomically(path, sessionID, synthesizeTranscriptFromActivities(sessionID, surviving))
	}
	var kept []transcript.Record
	for i := 0; i < keepTurns; i++ {
		kept = append(kept, turns[i]...)
	}
	return writeTranscriptAtomically(path, sessionID, kept)
}

// syncTranscriptFork writes conv-<dst>.jsonl from conv-<src>.jsonl. When
// forking the full conversation (keepTurns == totalTurns), preserves compaction
// boundaries verbatim so KV/compaction state is lossless; when branching at an
// earlier turn, slices canonical turns 0..keepTurns-1.
func (s *Server) syncTranscriptFork(srcID, dstID int64, keepTurns, totalTurns int, copiedActs []db.Activity) error {
	store := s.convTranscriptStore()
	srcSession := s.convBusyKey(srcID)
	dstSession := s.convBusyKey(dstID)
	srcPath := store.MainPath(srcSession)
	dstPath := store.MainPath(dstSession)

	recs, err := store.Load(srcPath)
	if err != nil || len(recs) == 0 {
		if len(copiedActs) == 0 {
			return nil
		}
		return writeTranscriptAtomically(dstPath, dstSession, synthesizeTranscriptFromActivities(dstSession, copiedActs))
	}
	if keepTurns >= totalTurns {
		cloned := make([]transcript.Record, len(recs))
		for i, r := range recs {
			r.UUID = newTranscriptUUID()
			cloned[i] = r
		}
		return writeTranscriptAtomically(dstPath, dstSession, cloned)
	}
	turns := extractCanonicalTurns(recs)
	if len(turns) != totalTurns || keepTurns > len(turns) {
		return writeTranscriptAtomically(dstPath, dstSession, synthesizeTranscriptFromActivities(dstSession, copiedActs))
	}
	var kept []transcript.Record
	for i := 0; i < keepTurns; i++ {
		for _, r := range turns[i] {
			r.UUID = newTranscriptUUID()
			kept = append(kept, r)
		}
	}
	return writeTranscriptAtomically(dstPath, dstSession, kept)
}

// ---------- HTTP handlers ----------

// pgForkConversation clones a conversation (either completely or up to the turn
// containing up_to_seq), copies its LLM transcript & session files, and returns
// the newly created conversation.
func (s *Server) pgForkConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		UpToSeq int64  `json:"up_to_seq"`
		Title   string `json:"title"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeConversationRequest(w, r, &req) {
			return
		}
	}
	req.Title = strings.TrimSpace(req.Title)
	if utf8.RuneCountInString(req.Title) > maxConversationTitleRunes {
		writeErr(w, 400, fmt.Sprintf("Title must be at most %d characters", maxConversationTitleRunes))
		return
	}
	if s.isConvBusy(c.ID) {
		writeErr(w, 409, "Cannot fork while the conversation is still running; stop it or wait for the turn to finish")
		return
	}

	forked, keepTurns, totalTurns, copiedActs, err := pg.ForkConversation(c.ID, req.UpToSeq, req.Title)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if forked == nil {
		writeErr(w, 404, "conversation not found")
		return
	}
	if err := s.syncTranscriptFork(c.ID, forked.ID, keepTurns, totalTurns, copiedActs); err != nil {
		log.Printf("[conv %d -> %d] transcript fork sync warning: %v", c.ID, forked.ID, err)
	}
	cloneSessionDirectory(s.m.dir, s.convBusyKey(c.ID), s.convBusyKey(forked.ID))
	writeJSON(w, 200, forked)
}

// pgDeleteConversationTurns deletes one or more selected human turns (each turn
// = its user prompt plus all thinking/tool/answer rows before the next user
// prompt) from both Postgres and the on-disk JSONL transcript.
func (s *Server) pgDeleteConversationTurns(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	if s.isConvBusy(c.ID) {
		writeErr(w, 409, "Cannot delete messages while the conversation is still running")
		return
	}
	var req struct {
		TurnSeqs []int64 `json:"turn_seqs"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if len(req.TurnSeqs) == 0 || len(req.TurnSeqs) > 200 {
		writeErr(w, 400, "turn_seqs must contain 1-200 turn anchors")
		return
	}
	deletedIdx, totalBefore, surviving, err := pg.DeleteConversationTurns(c.ID, req.TurnSeqs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(deletedIdx) > 0 {
		if err := s.syncTranscriptDeleteTurns(c.ID, deletedIdx, totalBefore, surviving); err != nil {
			log.Printf("[conv %d] transcript delete-turns sync warning: %v", c.ID, err)
		}
	}
	writeJSON(w, 200, map[string]any{
		"deleted_turns":   len(deletedIdx),
		"remaining_turns": totalBefore - len(deletedIdx),
	})
}

// pgRewindConversation truncates a conversation from the turn containing
// from_seq onward (inclusive), syncing both Postgres and conv-<id>.jsonl.
// Used for "Edit & Resend", "Regenerate", and "Rewind to here".
func (s *Server) pgRewindConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	if s.isConvBusy(c.ID) {
		writeErr(w, 409, "Cannot rewind while the conversation is still running")
		return
	}
	var req struct {
		FromSeq int64 `json:"from_seq"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.FromSeq <= 0 {
		writeErr(w, 400, "from_seq must be positive")
		return
	}
	keepTurns, totalBefore, removedBody, surviving, err := pg.TruncateConversationFromTurn(c.ID, req.FromSeq)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.syncTranscriptTruncate(c.ID, keepTurns, totalBefore, surviving); err != nil {
		log.Printf("[conv %d] transcript rewind sync warning: %v", c.ID, err)
	}
	writeJSON(w, 200, map[string]any{
		"ok":              true,
		"remaining_turns": keepTurns,
		"removed_turns":   totalBefore - keepTurns,
		"restored_body":   removedBody,
	})
}

// pgSearchConversationMessages searches the entire conversation history in
// Postgres (including older unloaded pages) and returns matching snippets.
func (s *Server) pgSearchConversationMessages(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := atoiDefault(r.URL.Query().Get("limit"), 80)
	hits, err := pg.SearchConversationActivities(c.ID, q, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hits": hits})
}

// pgConversationTurns returns the full turn outline (all kind='user' anchors)
// for the right-edge timeline navigator.
func (s *Server) pgConversationTurns(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	turns, err := pg.ConversationUserTurns(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"turns": turns})
}

// pgExportConversation returns the full conversation metadata and all activity
// rows with their full details for client-side Markdown/JSON export.
func (s *Server) pgExportConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	acts, err := pg.ExportConversationActivities(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type exportRow struct {
		Seq       int64     `json:"seq"`
		Worker    string    `json:"worker"`
		Kind      string    `json:"kind"`
		Tool      string    `json:"tool,omitempty"`
		IsError   bool      `json:"is_error,omitempty"`
		Summary   string    `json:"summary"`
		Detail    string    `json:"detail"`
		CreatedAt time.Time `json:"ts"`
	}
	rows := make([]exportRow, 0, len(acts))
	for _, a := range acts {
		rows = append(rows, exportRow{
			Seq:       a.ID,
			Worker:    a.Worker,
			Kind:      a.Kind,
			Tool:      a.Tool,
			IsError:   a.IsError,
			Summary:   a.Summary,
			Detail:    a.Detail,
			CreatedAt: a.CreatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{
		"conversation": c,
		"items":        rows,
	})
}
