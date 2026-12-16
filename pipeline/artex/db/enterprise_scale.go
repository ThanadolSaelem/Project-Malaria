package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const haLeaderAdvisoryLock = int64(8472910555)

// --- Group 2: Durable Multi-Sink SIEM Queue ---

type SIEMSink struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Provider       string     `json:"provider"` // splunk_hec | elastic | sentinel | datadog | webhook
	URL            string     `json:"url"`
	Token          string     `json:"token,omitempty"`
	IndexName      string     `json:"index_name"`
	Categories     []string   `json:"categories"` // empty = all categories
	VerifyTLS      bool       `json:"verify_tls"`
	Enabled        bool       `json:"enabled"`
	LastAckedSeq   int64      `json:"last_acked_seq"`
	LastStatus     string     `json:"last_status"`
	LastError      string     `json:"last_error"`
	LastDeliveryAt *time.Time `json:"last_delivery_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type SIEMQueueItem struct {
	ID           int64      `json:"id"`
	SinkID       int64      `json:"sink_id"`
	BatchFromSeq int64      `json:"batch_from_seq"`
	BatchToSeq   int64      `json:"batch_to_seq"`
	ChainHead    string     `json:"chain_head"`
	EventCount   int        `json:"event_count"`
	PayloadJSON  string     `json:"payload_json"`
	Status       string     `json:"status"` // pending | delivered | dead_letter
	Attempts     int        `json:"attempts"`
	NextRetryAt  time.Time  `json:"next_retry_at"`
	LastError    string     `json:"last_error"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// --- Group 3: Central Signed Policy, Committed Suppressions, Git PR Sentinels, Ticket Sync ---

type CentralPolicy struct {
	ID             int64          `json:"id"`
	PolicyID       string         `json:"policy_id"`
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	FailOnSeverity string         `json:"fail_on_severity"` // critical | high | medium | none
	BlockedCWEs    []string       `json:"blocked_cwes"`
	RequiredGates  []string       `json:"required_gates"`
	MaxSuppressed  int            `json:"max_suppressed"`
	EnforceSigned  bool           `json:"enforce_signed"`
	DSSEEnvelope   map[string]any `json:"dsse_envelope,omitempty"`
	SignedBy       string         `json:"signed_by"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

type CommittedSuppression struct {
	ID          int64      `json:"id"`
	TaskID      int64      `json:"task_id"`
	RepoPath    string     `json:"repo_path"`
	Fingerprint string     `json:"fingerprint"`
	RuleID      string     `json:"rule_id"`
	CWE         string     `json:"cwe"`
	Reason      string     `json:"reason"`
	ApprovedBy  string     `json:"approved_by"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Status      string     `json:"status"` // active | expired | revoked
	CreatedAt   time.Time  `json:"created_at"`
}

type SentinelRepo struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Provider      string    `json:"provider"` // github | gitlab | bitbucket
	RepoURL       string    `json:"repo_url"`
	LocalPath     string    `json:"local_path"`
	Branch        string    `json:"branch"`
	WebhookSecret string    `json:"webhook_secret,omitempty"`
	AutoFixPR     bool      `json:"auto_fix_pr"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
}

type SentinelEvent struct {
	ID            int64     `json:"id"`
	SentinelID    int64     `json:"sentinel_id"`
	EventType     string    `json:"event_type"` // pull_request | push | scheduled
	PRNumber      string    `json:"pr_number"`
	CommitSHA     string    `json:"commit_sha"`
	ChangedFiles  []string  `json:"changed_files"`
	FindingsCount int       `json:"findings_count"`
	Verdict       string    `json:"verdict"` // pass | warn | block
	Summary       string    `json:"summary"`
	CreatedAt     time.Time `json:"created_at"`
}

type TicketSyncRecord struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	FindingID   int64     `json:"finding_id"`
	Provider    string    `json:"provider"` // jira | github | bitbucket
	ExternalKey string    `json:"external_key"`
	ExternalURL string    `json:"external_url"`
	Status      string    `json:"status"` // synced | dry_run | error
	Detail      string    `json:"detail"`
	CreatedAt   time.Time `json:"created_at"`
}

// --- Group 4: SCIM 2.0 Groups & HA Multi-Replica Leases ---

type SCIMGroup struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"displayName"`
	RoleID      string    `json:"role_id"`
	Members     []string  `json:"members"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type HANodeLease struct {
	NodeID        string         `json:"node_id"`
	Hostname      string         `json:"hostname"`
	IsLeader      bool           `json:"is_leader"`
	LeaseUntil    time.Time      `json:"lease_until"`
	LastHeartbeat time.Time      `json:"last_heartbeat"`
	Meta          map[string]any `json:"meta,omitempty"`
}

func (d *DB) EnsureEnterpriseScaleTables() error {
	_, err := d.Exec(`
CREATE TABLE IF NOT EXISTS siem_sinks (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL,
    provider         TEXT NOT NULL DEFAULT 'webhook',
    url              TEXT NOT NULL DEFAULT '',
    token            TEXT NOT NULL DEFAULT '',
    index_name       TEXT NOT NULL DEFAULT 'malaria-audit',
    categories       JSONB NOT NULL DEFAULT '[]'::jsonb,
    verify_tls       BOOLEAN NOT NULL DEFAULT true,
    enabled          BOOLEAN NOT NULL DEFAULT true,
    last_acked_seq   BIGINT NOT NULL DEFAULT 0,
    last_status      TEXT NOT NULL DEFAULT 'idle',
    last_error       TEXT NOT NULL DEFAULT '',
    last_delivery_at TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS siem_delivery_queue (
    id             BIGSERIAL PRIMARY KEY,
    sink_id        BIGINT NOT NULL REFERENCES siem_sinks(id) ON DELETE CASCADE,
    batch_from_seq BIGINT NOT NULL DEFAULT 0,
    batch_to_seq   BIGINT NOT NULL DEFAULT 0,
    chain_head     TEXT NOT NULL DEFAULT '',
    event_count    INTEGER NOT NULL DEFAULT 0,
    payload_json   TEXT NOT NULL DEFAULT '[]',
    status         TEXT NOT NULL DEFAULT 'pending',
    attempts       INTEGER NOT NULL DEFAULT 0,
    next_retry_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_siem_queue_status_retry ON siem_delivery_queue (status, next_retry_at);

CREATE TABLE IF NOT EXISTS central_policies (
    id               BIGSERIAL PRIMARY KEY,
    policy_id        TEXT NOT NULL UNIQUE,
    name             TEXT NOT NULL,
    version          TEXT NOT NULL DEFAULT '1.0',
    fail_on_severity TEXT NOT NULL DEFAULT 'high',
    blocked_cwes     JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_gates   JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_suppressed   INTEGER NOT NULL DEFAULT 25,
    enforce_signed   BOOLEAN NOT NULL DEFAULT true,
    dsse_envelope    JSONB NOT NULL DEFAULT '{}'::jsonb,
    signed_by        TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS committed_suppressions (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    repo_path   TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    rule_id     TEXT NOT NULL DEFAULT '',
    cwe         TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_committed_supp_task ON committed_suppressions (task_id, status);

CREATE TABLE IF NOT EXISTS sentinel_repos (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL,
    provider       TEXT NOT NULL DEFAULT 'github',
    repo_url       TEXT NOT NULL DEFAULT '',
    local_path     TEXT NOT NULL DEFAULT '',
    branch         TEXT NOT NULL DEFAULT 'main',
    webhook_secret TEXT NOT NULL DEFAULT '',
    auto_fix_pr    BOOLEAN NOT NULL DEFAULT false,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sentinel_events (
    id             BIGSERIAL PRIMARY KEY,
    sentinel_id    BIGINT NOT NULL REFERENCES sentinel_repos(id) ON DELETE CASCADE,
    event_type     TEXT NOT NULL DEFAULT 'pull_request',
    pr_number      TEXT NOT NULL DEFAULT '',
    commit_sha     TEXT NOT NULL DEFAULT '',
    changed_files  JSONB NOT NULL DEFAULT '[]'::jsonb,
    findings_count INTEGER NOT NULL DEFAULT 0,
    verdict        TEXT NOT NULL DEFAULT 'pass',
    summary        TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sentinel_events_sid ON sentinel_events (sentinel_id, id DESC);

CREATE TABLE IF NOT EXISTS ticket_sync_records (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL DEFAULT 0,
    finding_id   BIGINT NOT NULL DEFAULT 0,
    provider     TEXT NOT NULL DEFAULT 'jira',
    external_key TEXT NOT NULL DEFAULT '',
    external_url TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'synced',
    detail       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ticket_sync_task ON ticket_sync_records (task_id, id DESC);

CREATE TABLE IF NOT EXISTS scim_groups (
    id           TEXT PRIMARY KEY,
    display_name TEXT NOT NULL UNIQUE,
    role_id      TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scim_group_members (
    group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES rbac_users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS ha_node_leases (
    node_id        TEXT PRIMARY KEY,
    hostname       TEXT NOT NULL DEFAULT '',
    is_leader      BOOLEAN NOT NULL DEFAULT false,
    lease_until    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT now(),
    meta           JSONB NOT NULL DEFAULT '{}'::jsonb
);
`)
	return err
}

// --- SIEM Sink & Queue Helpers ---

func (d *DB) SaveSIEMSink(s SIEMSink) (SIEMSink, error) {
	catJSON, _ := json.Marshal(s.Categories)
	if len(catJSON) == 0 || string(catJSON) == "null" {
		catJSON = []byte("[]")
	}
	if s.Provider == "" {
		s.Provider = "webhook"
	}
	if s.IndexName == "" {
		s.IndexName = "malaria-audit"
	}
	if s.ID > 0 {
		// Preserve existing token if masked
		if s.Token == "********" {
			_ = d.QueryRow(`SELECT token FROM siem_sinks WHERE id=$1`, s.ID).Scan(&s.Token)
		}
		err := d.QueryRow(`
UPDATE siem_sinks SET name=$1, provider=$2, url=$3, token=$4, index_name=$5, categories=$6::jsonb, verify_tls=$7, enabled=$8, updated_at=now()
WHERE id=$9
RETURNING created_at, updated_at`,
			s.Name, s.Provider, s.URL, s.Token, s.IndexName, string(catJSON), s.VerifyTLS, s.Enabled, s.ID,
		).Scan(&s.CreatedAt, &s.UpdatedAt)
		return s, err
	}
	err := d.QueryRow(`
INSERT INTO siem_sinks (name, provider, url, token, index_name, categories, verify_tls, enabled)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
RETURNING id, created_at, updated_at`,
		s.Name, s.Provider, s.URL, s.Token, s.IndexName, string(catJSON), s.VerifyTLS, s.Enabled,
	).Scan(&s.ID, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

func (d *DB) ListSIEMSinks(maskTokens bool) ([]SIEMSink, error) {
	rows, err := d.Query(`
SELECT id, name, provider, url, token, index_name, categories::text, verify_tls, enabled,
       last_acked_seq, last_status, last_error, last_delivery_at, created_at, updated_at
FROM siem_sinks ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SIEMSink{}
	for rows.Next() {
		var s SIEMSink
		var cj string
		var lastDel sql.NullTime
		if err := rows.Scan(&s.ID, &s.Name, &s.Provider, &s.URL, &s.Token, &s.IndexName, &cj, &s.VerifyTLS, &s.Enabled,
			&s.LastAckedSeq, &s.LastStatus, &s.LastError, &lastDel, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cj), &s.Categories)
		if lastDel.Valid {
			t := lastDel.Time
			s.LastDeliveryAt = &t
		}
		if maskTokens && strings.TrimSpace(s.Token) != "" {
			s.Token = "********"
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) DeleteSIEMSink(id int64) error {
	_, err := d.Exec(`DELETE FROM siem_sinks WHERE id=$1`, id)
	return err
}

func (d *DB) EnqueueSIEMBatch(sinkID, fromSeq, toSeq int64, chainHead string, events []LedgerEntry) (int64, error) {
	raw, _ := json.Marshal(events)
	var id int64
	err := d.QueryRow(`
INSERT INTO siem_delivery_queue (sink_id, batch_from_seq, batch_to_seq, chain_head, event_count, payload_json, status)
VALUES ($1, $2, $3, $4, $5, $6, 'pending')
RETURNING id`, sinkID, fromSeq, toSeq, chainHead, len(events), string(raw)).Scan(&id)
	return id, err
}

func (d *DB) FetchDueSIEMQueue(limit int) ([]SIEMQueueItem, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT id, sink_id, batch_from_seq, batch_to_seq, chain_head, event_count, payload_json, status, attempts, next_retry_at, last_error, created_at, updated_at
FROM siem_delivery_queue
WHERE status = 'pending' AND next_retry_at <= now()
ORDER BY id ASC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SIEMQueueItem{}
	for rows.Next() {
		var q SIEMQueueItem
		if err := rows.Scan(&q.ID, &q.SinkID, &q.BatchFromSeq, &q.BatchToSeq, &q.ChainHead, &q.EventCount, &q.PayloadJSON, &q.Status, &q.Attempts, &q.NextRetryAt, &q.LastError, &q.CreatedAt, &q.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (d *DB) MarkSIEMQueueResult(queueID, sinkID, toSeq int64, ok bool, attempts int, errMsg string) {
	if ok {
		_, _ = d.Exec(`UPDATE siem_delivery_queue SET status='delivered', attempts=$1, last_error='', updated_at=now() WHERE id=$2`, attempts, queueID)
		_, _ = d.Exec(`UPDATE siem_sinks SET last_acked_seq=GREATEST(last_acked_seq, $1), last_status='healthy', last_error='', last_delivery_at=now(), updated_at=now() WHERE id=$2`, toSeq, sinkID)
		return
	}
	nextStatus := "pending"
	backoffSec := 15 * (1 << minInt(attempts, 5))
	if attempts >= 6 {
		nextStatus = "dead_letter"
	}
	_, _ = d.Exec(`
UPDATE siem_delivery_queue
SET status=$1, attempts=$2, last_error=$3, next_retry_at=now() + ($4 || ' seconds')::interval, updated_at=now()
WHERE id=$5`, nextStatus, attempts, errMsg, fmt.Sprintf("%d", backoffSec), queueID)
	_, _ = d.Exec(`UPDATE siem_sinks SET last_status='degraded', last_error=$1, updated_at=now() WHERE id=$2`, errMsg, sinkID)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (d *DB) SIEMQueueStats() map[string]int64 {
	stats := map[string]int64{"pending": 0, "delivered": 0, "dead_letter": 0}
	rows, err := d.Query(`SELECT status, COUNT(*) FROM siem_delivery_queue GROUP BY status`)
	if err != nil {
		return stats
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var cnt int64
		if rows.Scan(&st, &cnt) == nil {
			stats[st] = cnt
		}
	}
	return stats
}

func (d *DB) ListLedgerEntriesAfterSeq(afterSeq int64, limit int) ([]LedgerEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, seq_no, created_at, actor, actor_type, category, action, result, ip, message, detail::text, payload_sha256, prev_hash, entry_hash, schema_version
FROM audit_logs
WHERE seq_no > $1
ORDER BY seq_no ASC
LIMIT $2`, afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LedgerEntry{}
	for rows.Next() {
		var e LedgerEntry
		var dj string
		if err := rows.Scan(&e.ID, &e.SeqNo, &e.CreatedAt, &e.Actor, &e.ActorType, &e.Category, &e.Action, &e.Result, &e.IP, &e.Message, &dj, &e.PayloadSHA256, &e.PrevHash, &e.EntryHash, &e.SchemaVersion); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(dj), &e.Detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Central Policy, Suppressions, Sentinels, Tickets Helpers ---

func (d *DB) UpsertCentralPolicy(p CentralPolicy) (CentralPolicy, error) {
	cwesJSON, _ := json.Marshal(p.BlockedCWEs)
	gatesJSON, _ := json.Marshal(p.RequiredGates)
	dsseJSON, _ := json.Marshal(p.DSSEEnvelope)
	if len(cwesJSON) == 0 || string(cwesJSON) == "null" {
		cwesJSON = []byte("[]")
	}
	if len(gatesJSON) == 0 || string(gatesJSON) == "null" {
		gatesJSON = []byte("[]")
	}
	if len(dsseJSON) == 0 || string(dsseJSON) == "null" {
		dsseJSON = []byte("{}")
	}
	err := d.QueryRow(`
INSERT INTO central_policies (policy_id, name, version, fail_on_severity, blocked_cwes, required_gates, max_suppressed, enforce_signed, dsse_envelope, signed_by, updated_at)
VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, $8, $9::jsonb, $10, now())
ON CONFLICT (policy_id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    fail_on_severity = EXCLUDED.fail_on_severity,
    blocked_cwes = EXCLUDED.blocked_cwes,
    required_gates = EXCLUDED.required_gates,
    max_suppressed = EXCLUDED.max_suppressed,
    enforce_signed = EXCLUDED.enforce_signed,
    dsse_envelope = EXCLUDED.dsse_envelope,
    signed_by = EXCLUDED.signed_by,
    updated_at = now()
RETURNING id, updated_at`,
		p.PolicyID, p.Name, p.Version, p.FailOnSeverity, string(cwesJSON), string(gatesJSON), p.MaxSuppressed, p.EnforceSigned, string(dsseJSON), p.SignedBy,
	).Scan(&p.ID, &p.UpdatedAt)
	return p, err
}

func (d *DB) GetActiveCentralPolicy() (*CentralPolicy, error) {
	var p CentralPolicy
	var cj, gj, dj string
	err := d.QueryRow(`
SELECT id, policy_id, name, version, fail_on_severity, blocked_cwes::text, required_gates::text, max_suppressed, enforce_signed, dsse_envelope::text, signed_by, updated_at
FROM central_policies ORDER BY updated_at DESC LIMIT 1`).Scan(
		&p.ID, &p.PolicyID, &p.Name, &p.Version, &p.FailOnSeverity, &cj, &gj, &p.MaxSuppressed, &p.EnforceSigned, &dj, &p.SignedBy, &p.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(cj), &p.BlockedCWEs)
	_ = json.Unmarshal([]byte(gj), &p.RequiredGates)
	_ = json.Unmarshal([]byte(dj), &p.DSSEEnvelope)
	return &p, nil
}

func (d *DB) ReplaceTaskSuppressions(taskID int64, items []CommittedSuppression) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec(`DELETE FROM committed_suppressions WHERE task_id=$1`, taskID)
	for _, it := range items {
		_, err := tx.Exec(`
INSERT INTO committed_suppressions (task_id, repo_path, fingerprint, rule_id, cwe, reason, approved_by, expires_at, status)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			taskID, it.RepoPath, it.Fingerprint, it.RuleID, it.CWE, it.Reason, it.ApprovedBy, it.ExpiresAt, it.Status)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) ListTaskSuppressions(taskID int64) ([]CommittedSuppression, error) {
	rows, err := d.Query(`
SELECT id, task_id, repo_path, fingerprint, rule_id, cwe, reason, approved_by, expires_at, status, created_at
FROM committed_suppressions WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CommittedSuppression{}
	for rows.Next() {
		var s CommittedSuppression
		var exp sql.NullTime
		if err := rows.Scan(&s.ID, &s.TaskID, &s.RepoPath, &s.Fingerprint, &s.RuleID, &s.CWE, &s.Reason, &s.ApprovedBy, &exp, &s.Status, &s.CreatedAt); err != nil {
			return nil, err
		}
		if exp.Valid {
			t := exp.Time
			s.ExpiresAt = &t
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) SaveSentinelRepo(s SentinelRepo) (SentinelRepo, error) {
	if s.Provider == "" {
		s.Provider = "github"
	}
	if s.Branch == "" {
		s.Branch = "main"
	}
	if s.ID > 0 {
		if s.WebhookSecret == "********" {
			_ = d.QueryRow(`SELECT webhook_secret FROM sentinel_repos WHERE id=$1`, s.ID).Scan(&s.WebhookSecret)
		}
		_, err := d.Exec(`
UPDATE sentinel_repos SET name=$1, provider=$2, repo_url=$3, local_path=$4, branch=$5, webhook_secret=$6, auto_fix_pr=$7, enabled=$8
WHERE id=$9`, s.Name, s.Provider, s.RepoURL, s.LocalPath, s.Branch, s.WebhookSecret, s.AutoFixPR, s.Enabled, s.ID)
		return s, err
	}
	err := d.QueryRow(`
INSERT INTO sentinel_repos (name, provider, repo_url, local_path, branch, webhook_secret, auto_fix_pr, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id, created_at`,
		s.Name, s.Provider, s.RepoURL, s.LocalPath, s.Branch, s.WebhookSecret, s.AutoFixPR, s.Enabled,
	).Scan(&s.ID, &s.CreatedAt)
	return s, err
}

func (d *DB) ListSentinelRepos(maskSecrets bool) ([]SentinelRepo, error) {
	rows, err := d.Query(`
SELECT id, name, provider, repo_url, local_path, branch, webhook_secret, auto_fix_pr, enabled, created_at
FROM sentinel_repos ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SentinelRepo{}
	for rows.Next() {
		var s SentinelRepo
		if err := rows.Scan(&s.ID, &s.Name, &s.Provider, &s.RepoURL, &s.LocalPath, &s.Branch, &s.WebhookSecret, &s.AutoFixPR, &s.Enabled, &s.CreatedAt); err != nil {
			return nil, err
		}
		if maskSecrets && strings.TrimSpace(s.WebhookSecret) != "" {
			s.WebhookSecret = "********"
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) DeleteSentinelRepo(id int64) error {
	_, err := d.Exec(`DELETE FROM sentinel_repos WHERE id=$1`, id)
	return err
}

func (d *DB) InsertSentinelEvent(ev SentinelEvent) (SentinelEvent, error) {
	cfJSON, _ := json.Marshal(ev.ChangedFiles)
	if len(cfJSON) == 0 || string(cfJSON) == "null" {
		cfJSON = []byte("[]")
	}
	err := d.QueryRow(`
INSERT INTO sentinel_events (sentinel_id, event_type, pr_number, commit_sha, changed_files, findings_count, verdict, summary)
VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8)
RETURNING id, created_at`,
		ev.SentinelID, ev.EventType, ev.PRNumber, ev.CommitSHA, string(cfJSON), ev.FindingsCount, ev.Verdict, ev.Summary,
	).Scan(&ev.ID, &ev.CreatedAt)
	return ev, err
}

func (d *DB) ListSentinelEvents(limit int) ([]SentinelEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT id, sentinel_id, event_type, pr_number, commit_sha, changed_files::text, findings_count, verdict, summary, created_at
FROM sentinel_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SentinelEvent{}
	for rows.Next() {
		var ev SentinelEvent
		var cfj string
		if err := rows.Scan(&ev.ID, &ev.SentinelID, &ev.EventType, &ev.PRNumber, &ev.CommitSHA, &cfj, &ev.FindingsCount, &ev.Verdict, &ev.Summary, &ev.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cfj), &ev.ChangedFiles)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (d *DB) InsertTicketSyncRecord(rec TicketSyncRecord) (TicketSyncRecord, error) {
	err := d.QueryRow(`
INSERT INTO ticket_sync_records (task_id, finding_id, provider, external_key, external_url, status, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, created_at`,
		rec.TaskID, rec.FindingID, rec.Provider, rec.ExternalKey, rec.ExternalURL, rec.Status, rec.Detail,
	).Scan(&rec.ID, &rec.CreatedAt)
	return rec, err
}

func (d *DB) ListTicketSyncRecords(taskID int64) ([]TicketSyncRecord, error) {
	rows, err := d.Query(`
SELECT id, task_id, finding_id, provider, external_key, external_url, status, detail, created_at
FROM ticket_sync_records WHERE task_id=$1 ORDER BY id DESC LIMIT 100`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TicketSyncRecord{}
	for rows.Next() {
		var r TicketSyncRecord
		if err := rows.Scan(&r.ID, &r.TaskID, &r.FindingID, &r.Provider, &r.ExternalKey, &r.ExternalURL, &r.Status, &r.Detail, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- SCIM 2.0 Groups & HA Leader Lease Helpers ---

func (d *DB) ListSCIMGroups() ([]SCIMGroup, error) {
	rows, err := d.Query(`SELECT id, display_name, role_id, created_at, updated_at FROM scim_groups ORDER BY display_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SCIMGroup{}
	for rows.Next() {
		var g SCIMGroup
		if err := rows.Scan(&g.ID, &g.DisplayName, &g.RoleID, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		mrows, merr := d.Query(`SELECT user_id FROM scim_group_members WHERE group_id=$1`, g.ID)
		if merr == nil {
			for mrows.Next() {
				var uid string
				if mrows.Scan(&uid) == nil {
					g.Members = append(g.Members, uid)
				}
			}
			mrows.Close()
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (d *DB) UpsertSCIMGroup(g SCIMGroup) (SCIMGroup, error) {
	tx, err := d.Begin()
	if err != nil {
		return g, err
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRow(`
INSERT INTO scim_groups (id, display_name, role_id, updated_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (id) DO UPDATE SET display_name=EXCLUDED.display_name, role_id=EXCLUDED.role_id, updated_at=now()
RETURNING created_at, updated_at`, g.ID, g.DisplayName, g.RoleID).Scan(&g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return g, err
	}
	if g.Members != nil {
		_, _ = tx.Exec(`DELETE FROM scim_group_members WHERE group_id=$1`, g.ID)
		for _, uid := range g.Members {
			_, _ = tx.Exec(`INSERT INTO scim_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, g.ID, uid)
		}
	}
	return g, tx.Commit()
}

func (d *DB) DeleteSCIMGroup(id string) error {
	_, err := d.Exec(`DELETE FROM scim_groups WHERE id=$1`, id)
	return err
}

// RenewHALease atomically renews this replica's lease and elects exactly one active leader across all Postgres-backed replicas.
func (d *DB) RenewHALease(nodeID, hostname string, ttlSec int, meta map[string]any) (bool, []HANodeLease, error) {
	if ttlSec <= 0 {
		ttlSec = 30
	}
	mj, _ := json.Marshal(meta)
	if len(mj) == 0 || string(mj) == "null" {
		mj = []byte("{}")
	}

	tx, err := d.Begin()
	if err != nil {
		return false, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, haLeaderAdvisoryLock); err != nil {
		return false, nil, err
	}

	// Expire stale leader flags
	_, _ = tx.Exec(`UPDATE ha_node_leases SET is_leader = false WHERE lease_until < now()`)

	// Check if another active leader currently holds the lease
	var curLeader string
	_ = tx.QueryRow(`SELECT node_id FROM ha_node_leases WHERE is_leader = true AND lease_until >= now() LIMIT 1`).Scan(&curLeader)

	becomeLeader := curLeader == "" || curLeader == nodeID
	_, err = tx.Exec(`
INSERT INTO ha_node_leases (node_id, hostname, is_leader, lease_until, last_heartbeat, meta)
VALUES ($1, $2, $3, now() + ($4 || ' seconds')::interval, now(), $5::jsonb)
ON CONFLICT (node_id) DO UPDATE SET
    hostname = EXCLUDED.hostname,
    is_leader = EXCLUDED.is_leader,
    lease_until = EXCLUDED.lease_until,
    last_heartbeat = now(),
    meta = EXCLUDED.meta`,
		nodeID, hostname, becomeLeader, fmt.Sprintf("%d", ttlSec), string(mj))
	if err != nil {
		return false, nil, err
	}

	if err := tx.Commit(); err != nil {
		return false, nil, err
	}
	nodes, lerr := d.ListHANodeLeases()
	return becomeLeader, nodes, lerr
}

func (d *DB) ListHANodeLeases() ([]HANodeLease, error) {
	rows, err := d.Query(`
SELECT node_id, hostname, is_leader, lease_until, last_heartbeat, meta::text
FROM ha_node_leases
WHERE last_heartbeat > now() - interval '10 minutes'
ORDER BY is_leader DESC, last_heartbeat DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HANodeLease{}
	for rows.Next() {
		var n HANodeLease
		var mj string
		if err := rows.Scan(&n.NodeID, &n.Hostname, &n.IsLeader, &n.LeaseUntil, &n.LastHeartbeat, &mj); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(mj), &n.Meta)
		out = append(out, n)
	}
	return out, rows.Err()
}
