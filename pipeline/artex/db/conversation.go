package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ConvTokenSummary is one conversation's token total (sum of its kind='result'
// rows) with its profile + created_at, used to merge conversation usage into the
// dashboard's per-profile / daily token stats (which otherwise cover only tasks).
type ConvTokenSummary struct {
	LLMProfileID     *int64 `json:"llm_profile_id"`
	CreatedAt        string `json:"created_at"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// ConversationTokenSummaries returns one row per conversation with its summed
// result-row token usage (0 for conversations with no completed run yet).
func (d *DB) ConversationTokenSummaries() ([]ConvTokenSummary, error) {
	rows, err := d.Query(`
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConvTokenSummary{}
	for rows.Next() {
		var s ConvTokenSummary
		var pid sql.NullInt64
		if err := rows.Scan(&pid, &s.CreatedAt, &s.InputTokens, &s.OutputTokens, &s.CacheReadTokens, &s.CacheWriteTokens); err != nil {
			return nil, err
		}
		if pid.Valid {
			v := pid.Int64
			s.LLMProfileID = &v
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Conversation is one ChatGPT-style chat thread bound to an agent key. It lives
// independent of the pentest exploration graph — see schema.sql §I.
type Conversation struct {
	ID           int64      `json:"id"`
	AgentKey     string     `json:"agent_key"`
	Title        string     `json:"title"`
	LLMProfileID *int64     `json:"llm_profile_id,omitempty"`
	Pinned       bool       `json:"pinned"`
	PinnedAt     *time.Time `json:"pinned_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	// TargetGate is the per-conversation opt-in of the approval gate for asset
	// targets (a chat has no task). false (default) = no gate.
	TargetGate bool `json:"target_gate"`
	// ForkedFromConversationID and ForkedAtSeq record branch lineage when this
	// conversation was forked from an earlier thread.
	ForkedFromConversationID *int64 `json:"forked_from_conversation_id,omitempty"`
	ForkedAtSeq              *int64 `json:"forked_at_seq,omitempty"`
}

// ConversationPatch updates only the fields whose pointers are non-nil.
type ConversationPatch struct {
	Title      *string
	Pinned     *bool
	TargetGate *bool
}

const convCols = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at, target_gate, forked_from_conversation_id, forked_at_seq`

func scanConv(row interface{ Scan(...any) error }) (Conversation, error) {
	var c Conversation
	var pinnedAt sql.NullTime
	var forkedFrom, forkedAt sql.NullInt64
	err := row.Scan(&c.ID, &c.AgentKey, &c.Title, &c.LLMProfileID, &pinnedAt, &c.CreatedAt, &c.UpdatedAt, &c.TargetGate, &forkedFrom, &forkedAt)
	if pinnedAt.Valid {
		c.Pinned = true
		c.PinnedAt = &pinnedAt.Time
	}
	if forkedFrom.Valid {
		v := forkedFrom.Int64
		c.ForkedFromConversationID = &v
	}
	if forkedAt.Valid {
		v := forkedAt.Int64
		c.ForkedAtSeq = &v
	}
	return c, err
}

// CreateConversation opens a new chat thread for agentKey with an initial title.
// llmProfileID may be nil to use the globally active profile.
func (d *DB) CreateConversation(agentKey, title string, llmProfileID *int64) (*Conversation, error) {
	return d.CreateConversationGated(agentKey, title, llmProfileID, false)
}

// CreateConversationGated is CreateConversation with the target-gate opt-in set
// at creation.
func (d *DB) CreateConversationGated(agentKey, title string, llmProfileID *int64, targetGate bool) (*Conversation, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Insert the child without a profile first. The new row is exclusively owned
	// by this transaction before it takes a profile lock, matching DeleteProfile's
	// child-row -> profile-row protocol.
	c, err := scanConv(tx.QueryRow(`
INSERT INTO conversations(agent_key, title, llm_profile_id, target_gate) VALUES ($1, $2, NULL, $3)
RETURNING `+convCols, agentKey, title, targetGate))
	if err != nil {
		return nil, err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return nil, err
	}
	if llmProfileID != nil {
		c, err = scanConv(tx.QueryRow(`UPDATE conversations SET llm_profile_id=$2
WHERE id=$1 RETURNING `+convCols, c.ID, llmProfileID))
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversationProfile sets (or clears) the LLM profile override for a conversation.
func (d *DB) UpdateConversationProfile(id int64, llmProfileID *int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil {
		if err == sql.ErrNoRows {
			// Preserve the previous UPDATE semantics: an unknown id is a no-op.
			return tx.Commit()
		}
		return err
	}
	if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, id, llmProfileID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListConversations returns all threads, most-recently-updated first.
func (d *DB) ListConversations() ([]*Conversation, error) {
	rows, err := d.Query(`SELECT ` + convCols + ` FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Conversation{}
	for rows.Next() {
		c, err := scanConv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// GetConversation returns one thread (nil, nil if absent).
func (d *DB) GetConversation(id int64) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`SELECT `+convCols+` FROM conversations WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversation applies a partial title/pin/target-gate mutation and returns the updated
// row. Pinning an already-pinned conversation preserves its original pin order.
func (d *DB) UpdateConversation(id int64, patch ConversationPatch) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	target_gate = CASE WHEN $5::boolean THEN $6 ELSE target_gate END
WHERE id=$1
RETURNING `+convCols, id, patch.Title != nil, patch.Title, patch.Pinned, patch.TargetGate != nil, patch.TargetGate))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// RenameConversation sets a thread's title. Kept for automatic first-message
// titles and compatibility with existing callers.
func (d *DB) RenameConversation(id int64, title string) error {
	_, err := d.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

// TouchConversation bumps updated_at so the thread floats to the top of the list.
func (d *DB) TouchConversation(id int64) error {
	_, err := d.Exec(`UPDATE conversations SET updated_at=now() WHERE id=$1`, id)
	return err
}

// DeleteConversation removes a thread; its activities cascade via FK. Its
// target pins are not rows of the thread: they are revoked in the same
// transaction and stay as history.
func (d *DB) DeleteConversation(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := revokeConversationPins(tx, []int64{id}); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM conversations WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteConversations removes existing threads in one statement and returns the
// ids that were actually present. Child activities and trigger runs cascade. The
// target pins of the removed threads are revoked in the same transaction.
func (d *DB) DeleteConversations(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deleted := make([]int64, 0, len(ids))
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		deleted = append(deleted, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := revokeConversationPins(tx, deleted); err != nil {
		return nil, err
	}
	return deleted, tx.Commit()
}

// AppendConvActivity records one step of a conversation (human message or an agent
// execution step) and returns its id. Mirrors ExplorationStore.AppendActivity but
// keyed by conversation_id. Reuses the Activity struct (NodeID is ignored here).
func (d *DB) AppendConvActivity(convID int64, a Activity) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`, convID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError,
		utf8Clean(a.Summary), utf8Clean(a.Detail), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens).Scan(&id)
	return id, err
}

// ConvActivityList returns a conversation's steps after sinceID (exclusive) with
// the summary-only column set (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityList(convID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`, convID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	return out, cursor, rows.Err()
}

// ConvActivityPage returns one page for reverse (newest-first) pagination: up to
// `limit` steps ending before id `before` (exclusive; before<=0 = the latest
// page), returned in ASCENDING id order. hasMore reports whether still-older steps
// exist before the returned window, so the client can stop loading earlier history
// on scroll-up. Summary-only columns (detail is lazy-loaded via ConvActivityDetail).
func (d *DB) ConvActivityPage(convID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	const cols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
	// fetch one extra row to detect whether older history remains before this window.
	rows, err := d.Query(`SELECT `+cols+`
FROM conversation_activities
WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, convID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	desc := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, false, err
		}
		desc = append(desc, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	// reverse the newest-first window into ascending id order for display.
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ConvActivityDetail lazily returns the full detail blob for one step.
func (d *DB) ConvActivityDetail(convID, id int64) (string, error) {
	var s sql.NullString
	err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`, id, convID).Scan(&s)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return s.String, err
}

// ConversationTurnSummary describes one human-initiated turn in a conversation
// (anchored by the kind='user' row id) for turn-timeline navigation and slicing.
type ConversationTurnSummary struct {
	Ordinal   int       `json:"ordinal"`
	Seq       int64     `json:"seq"`
	Summary   string    `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

// ConversationUserTurns lists all human-initiated turns in ascending order.
func (d *DB) ConversationUserTurns(convID int64) ([]ConversationTurnSummary, error) {
	rows, err := d.Query(`SELECT id, COALESCE(summary,''), created_at
FROM conversation_activities
WHERE conversation_id=$1 AND kind='user'
ORDER BY id ASC`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConversationTurnSummary{}
	idx := 0
	for rows.Next() {
		var t ConversationTurnSummary
		if err := rows.Scan(&t.Seq, &t.Summary, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Ordinal = idx
		idx++
		out = append(out, t)
	}
	return out, rows.Err()
}

// ExportConversationActivities loads every activity row of a conversation with
// its full detail blob in ascending order (for Markdown/JSON export and
// transcript fallback reconstruction).
func (d *DB) ExportConversationActivities(convID int64) ([]Activity, error) {
	rows, err := d.Query(`SELECT id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), COALESCE(detail,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens
FROM conversation_activities
WHERE conversation_id=$1
ORDER BY id ASC`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Detail, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteConversationTurns removes the activity ranges [U_k, U_{k+1}) for each
// specified kind='user' turn anchor seq in a single transaction. Returns the
// 0-based turn indices removed, the total turns before deletion, and the
// surviving activities (with details) so the caller can synchronize the on-disk
// JSONL transcript.
func (d *DB) DeleteConversationTurns(convID int64, turnSeqs []int64) ([]int, int, []Activity, error) {
	if len(turnSeqs) == 0 {
		return nil, 0, nil, nil
	}
	want := make(map[int64]struct{}, len(turnSeqs))
	for _, s := range turnSeqs {
		if s > 0 {
			want[s] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil, 0, nil, nil
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, 0, nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id FROM conversation_activities WHERE conversation_id=$1 AND kind='user' ORDER BY id ASC FOR UPDATE`, convID)
	if err != nil {
		return nil, 0, nil, err
	}
	var userSeqs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, 0, nil, err
		}
		userSeqs = append(userSeqs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, nil, err
	}

	var deletedIdx []int
	for i, startSeq := range userSeqs {
		if _, ok := want[startSeq]; !ok {
			continue
		}
		deletedIdx = append(deletedIdx, i)
		if i+1 < len(userSeqs) {
			if _, err := tx.Exec(`DELETE FROM conversation_activities WHERE conversation_id=$1 AND id >= $2 AND id < $3`, convID, startSeq, userSeqs[i+1]); err != nil {
				return nil, 0, nil, err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM conversation_activities WHERE conversation_id=$1 AND id >= $2`, convID, startSeq); err != nil {
				return nil, 0, nil, err
			}
		}
	}
	if len(deletedIdx) == 0 {
		return nil, len(userSeqs), nil, tx.Commit()
	}
	if _, err := tx.Exec(`UPDATE conversations SET updated_at=now() WHERE id=$1`, convID); err != nil {
		return nil, 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, nil, err
	}
	surviving, err := d.ExportConversationActivities(convID)
	return deletedIdx, len(userSeqs), surviving, err
}

// TruncateConversationFromTurn deletes all activity rows from the turn
// containing fromSeq (inclusive of its kind='user' anchor) through the end of
// the conversation. Returns (keepTurnCount, totalTurnsBefore, removedUserText,
// survivingActivities, err).
func (d *DB) TruncateConversationFromTurn(convID int64, fromSeq int64) (int, int, string, []Activity, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, 0, "", nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id, COALESCE(detail, COALESCE(summary,'')) FROM conversation_activities WHERE conversation_id=$1 AND kind='user' ORDER BY id ASC FOR UPDATE`, convID)
	if err != nil {
		return 0, 0, "", nil, err
	}
	type uTurn struct {
		id   int64
		body string
	}
	var turns []uTurn
	for rows.Next() {
		var u uTurn
		if err := rows.Scan(&u.id, &u.body); err != nil {
			rows.Close()
			return 0, 0, "", nil, err
		}
		turns = append(turns, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, "", nil, err
	}
	if len(turns) == 0 {
		return 0, 0, "", nil, fmt.Errorf("conversation has no user turns")
	}

	// Resolve which turn contains fromSeq (the greatest user turn id <= fromSeq).
	targetIdx := -1
	for i, u := range turns {
		if u.id <= fromSeq {
			targetIdx = i
		} else {
			break
		}
	}
	if targetIdx < 0 {
		return 0, len(turns), "", nil, fmt.Errorf("turn not found for seq %d", fromSeq)
	}

	anchorSeq := turns[targetIdx].id
	if _, err := tx.Exec(`DELETE FROM conversation_activities WHERE conversation_id=$1 AND id >= $2`, convID, anchorSeq); err != nil {
		return 0, len(turns), "", nil, err
	}
	if _, err := tx.Exec(`UPDATE conversations SET updated_at=now() WHERE id=$1`, convID); err != nil {
		return 0, len(turns), "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, len(turns), "", nil, err
	}
	surviving, err := d.ExportConversationActivities(convID)
	return targetIdx, len(turns), turns[targetIdx].body, surviving, err
}

// ForkConversation creates a new conversation branched from srcID, copying
// activities up through the end of the turn containing upToSeq (or the entire
// conversation when upToSeq <= 0). Returns (newConv, keepTurnCount, totalTurns,
// copiedActivities, err).
func (d *DB) ForkConversation(srcID, upToSeq int64, title string) (*Conversation, int, int, []Activity, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, 0, 0, nil, err
	}
	defer tx.Rollback()

	src, err := scanConv(tx.QueryRow(`SELECT `+convCols+` FROM conversations WHERE id=$1`, srcID))
	if err == sql.ErrNoRows {
		return nil, 0, 0, nil, nil
	}
	if err != nil {
		return nil, 0, 0, nil, err
	}

	rows, err := tx.Query(`SELECT id FROM conversation_activities WHERE conversation_id=$1 AND kind='user' ORDER BY id ASC`, srcID)
	if err != nil {
		return nil, 0, 0, nil, err
	}
	var userSeqs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, 0, 0, nil, err
		}
		userSeqs = append(userSeqs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, 0, nil, err
	}

	totalTurns := len(userSeqs)
	keepTurns := totalTurns
	var exclusiveUpperSeq int64 // 0 = copy all rows
	var forkedAtSeq sql.NullInt64

	if upToSeq > 0 && totalTurns > 0 {
		// Find the turn containing upToSeq (greatest user seq <= upToSeq) and include
		// that entire turn (everything strictly before the next user turn).
		turnIdx := -1
		for i, u := range userSeqs {
			if u <= upToSeq {
				turnIdx = i
			} else {
				break
			}
		}
		if turnIdx >= 0 {
			keepTurns = turnIdx + 1
			if turnIdx+1 < totalTurns {
				exclusiveUpperSeq = userSeqs[turnIdx+1]
			}
			forkedAtSeq = sql.NullInt64{Int64: upToSeq, Valid: true}
		}
	}

	forkTitle := strings.TrimSpace(title)
	if forkTitle == "" {
		base := strings.TrimSpace(src.Title)
		if base == "" {
			base = "New conversation"
		}
		if strings.HasSuffix(base, " (Fork)") {
			forkTitle = base
		} else {
			forkTitle = base + " (Fork)"
		}
	}

	// Follow the same child-row -> profile-row locking protocol as CreateConversationGated.
	dst, err := scanConv(tx.QueryRow(`
INSERT INTO conversations(agent_key, title, llm_profile_id, target_gate, forked_from_conversation_id, forked_at_seq)
VALUES ($1, $2, NULL, $3, $4, $5)
RETURNING `+convCols, src.AgentKey, forkTitle, src.TargetGate, src.ID, forkedAtSeq))
	if err != nil {
		return nil, 0, 0, nil, err
	}
	if src.LLMProfileID != nil {
		if err := lockLLMProfileForReference(tx, src.LLMProfileID); err == nil {
			if updated, uerr := scanConv(tx.QueryRow(`UPDATE conversations SET llm_profile_id=$2 WHERE id=$1 RETURNING `+convCols, dst.ID, src.LLMProfileID)); uerr == nil {
				dst = updated
			}
		}
	}

	if exclusiveUpperSeq > 0 {
		_, err = tx.Exec(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
SELECT $1, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
FROM conversation_activities
WHERE conversation_id=$2 AND id < $3
ORDER BY id ASC`, dst.ID, src.ID, exclusiveUpperSeq)
	} else {
		_, err = tx.Exec(`
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
SELECT $1, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
FROM conversation_activities
WHERE conversation_id=$2
ORDER BY id ASC`, dst.ID, src.ID)
	}
	if err != nil {
		return nil, 0, 0, nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, 0, 0, nil, err
	}
	copied, err := d.ExportConversationActivities(dst.ID)
	return &dst, keepTurns, totalTurns, copied, err
}

// ConversationSearchHit is one matched message inside a conversation.
type ConversationSearchHit struct {
	Seq       int64     `json:"seq"`
	Kind      string    `json:"kind"`
	Snippet   string    `json:"snippet"`
	CreatedAt time.Time `json:"created_at"`
}

// SearchConversationActivities searches the entire conversation (including
// unloaded earlier pages) across user prompts and assistant replies.
func (d *DB) SearchConversationActivities(convID int64, query string, limit int) ([]ConversationSearchHit, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return []ConversationSearchHit{}, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	// Escape LIKE wildcards so literal %, _, \ search cleanly.
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
	pattern := "%" + escaped + "%"
	rows, err := d.Query(`SELECT id, COALESCE(kind,''), COALESCE(detail, COALESCE(summary,'')), created_at
FROM conversation_activities
WHERE conversation_id=$1
  AND kind IN ('user', 'result', 'text')
  AND (COALESCE(detail,'') ILIKE $2 ESCAPE '\' OR COALESCE(summary,'') ILIKE $2 ESCAPE '\')
ORDER BY id ASC
LIMIT $3`, convID, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lowerQ := strings.ToLower(q)
	out := []ConversationSearchHit{}
	for rows.Next() {
		var h ConversationSearchHit
		var raw string
		if err := rows.Scan(&h.Seq, &h.Kind, &raw, &h.CreatedAt); err != nil {
			return nil, err
		}
		h.Snippet = buildSearchSnippet(raw, lowerQ)
		out = append(out, h)
	}
	return out, rows.Err()
}

func buildSearchSnippet(raw, lowerNeedle string) string {
	// Strip JSON wrapper from user messages with attachments if present.
	text := strings.TrimSpace(raw)
	text = strings.ReplaceAll(text, "\r\n", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	runes := []rune(text)
	if len(runes) <= 180 {
		return text
	}
	lowerRunes := []rune(strings.ToLower(text))
	needleRunes := []rune(lowerNeedle)
	matchAt := -1
	if len(needleRunes) > 0 && len(needleRunes) <= len(lowerRunes) {
		for i := 0; i <= len(lowerRunes)-len(needleRunes); i++ {
			ok := true
			for j := range needleRunes {
				if lowerRunes[i+j] != needleRunes[j] {
					ok = false
					break
				}
			}
			if ok {
				matchAt = i
				break
			}
		}
	}
	if matchAt < 0 {
		return string(runes[:180]) + "…"
	}
	start := matchAt - 55
	if start < 0 {
		start = 0
	}
	end := matchAt + len(needleRunes) + 105
	if end > len(runes) {
		end = len(runes)
	}
	prefix := ""
	suffix := ""
	if start > 0 {
		prefix = "…"
	}
	if end < len(runes) {
		suffix = "…"
	}
	return prefix + string(runes[start:end]) + suffix
}
