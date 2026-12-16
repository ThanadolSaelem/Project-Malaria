package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	LedgerSchemaVersion = "malaria.audit.chain.v1"
	ledgerAdvisoryLock  = int64(8472910421)
)

// LedgerEntry represents a hash-chained, tamper-evident entry in audit_logs.
type LedgerEntry struct {
	ID            int64          `json:"id"`
	SeqNo         int64          `json:"seq_no"`
	CreatedAt     time.Time      `json:"created_at"`
	Actor         string         `json:"actor"`
	ActorType     string         `json:"actor_type"` // user | agent | system | quickscan
	Category      string         `json:"category"`
	Action        string         `json:"action"`
	Result        string         `json:"result"`
	IP            string         `json:"ip"`
	Message       string         `json:"message"`
	Detail        map[string]any `json:"detail,omitempty"`
	PayloadSHA256 string         `json:"payload_sha256"`
	PrevHash      string         `json:"prev_hash"`
	EntryHash     string         `json:"entry_hash"`
	SchemaVersion string         `json:"schema_version"`
}

// LedgerVerifyResult summarizes cryptographic chain verification across audit_logs.
type LedgerVerifyResult struct {
	Valid                bool   `json:"valid"`
	SchemaVersion        string `json:"schema_version"`
	TotalChained         int    `json:"total_chained"`
	LegacyUnchainedCount int    `json:"legacy_unchained_count"`
	HeadSeq              int64  `json:"head_seq"`
	HeadHash             string `json:"head_hash"`
	BrokenSeq            int64  `json:"broken_seq,omitempty"`
	BrokenID             int64  `json:"broken_id,omitempty"`
	BrokenReason         string `json:"broken_reason,omitempty"`
	VerifiedAt           string `json:"verified_at"`
}

// AuditAnchorReceipt records an RFC 3161 TSA or local Ed25519 timestamp anchor over the ledger head.
type AuditAnchorReceipt struct {
	ID         int64     `json:"id"`
	HeadSeq    int64     `json:"head_seq"`
	HeadHash   string    `json:"head_hash"`
	ImprintHex string    `json:"imprint_hex"`
	AnchorMode string    `json:"anchor_mode"` // rfc3161_tsa | local_ed25519
	TSAURL     string    `json:"tsa_url,omitempty"`
	TSQBase64  string    `json:"tsq_base64"`
	TSRBase64  string    `json:"tsr_base64,omitempty"`
	Signature  string    `json:"signature"`
	PubKeyHex  string    `json:"pubkey_hex"`
	CreatedAt  time.Time `json:"created_at"`
}

// FrameworkControl maps a compliance control ID to CWE/OWASP tags and requirement text.
type FrameworkControl struct {
	ControlID   string   `json:"control_id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	CWEs        []string `json:"cwes,omitempty"`
	SeverityMin string   `json:"severity_min,omitempty"`
}

// CustomFrameworkPack is a signed compliance framework pack (Thai NCSA, ISO 27001, NIST, custom org).
type CustomFrameworkPack struct {
	ID           int64              `json:"id"`
	PackID       string             `json:"pack_id"`
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Jurisdiction string             `json:"jurisdiction"`
	Description  string             `json:"description"`
	Controls     []FrameworkControl `json:"controls"`
	DSSEEnvelope map[string]any     `json:"dsse_envelope,omitempty"`
	SignedBy     string             `json:"signed_by"`
	BuiltIn      bool               `json:"built_in"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// RetentionReport describes what a retention policy run would remove or actually removed.
type RetentionReport struct {
	DryRun                      bool   `json:"dry_run"`
	AuditRetentionDays          int    `json:"audit_retention_days"`
	ServerLogRetentionDays      int    `json:"server_log_retention_days"`
	NoiseFindingRetentionDays   int    `json:"noise_finding_retention_days"`
	ExpiredLegacyAuditCount     int64  `json:"expired_legacy_audit_count"`
	ExpiredServerLogsCount      int64  `json:"expired_server_logs_count"`
	ExpiredNotificationCount    int64  `json:"expired_notification_count"`
	ExpiredNoiseFindingsCount   int64  `json:"expired_noise_findings_count"`
	ChainedAuditProtectedCount  int64  `json:"chained_audit_protected_count"`
	ExecutedAt                  string `json:"executed_at"`
}

// EnsureLedgerSchema idempotently upgrades audit_logs into a tamper-evident hash-chained ledger
// and creates anchor receipt and custom compliance framework pack tables.
func (d *DB) EnsureLedgerSchema() error {
	_, err := d.Exec(`
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS seq_no BIGINT NOT NULL DEFAULT 0;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS actor_type TEXT NOT NULL DEFAULT 'system';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS payload_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS schema_version TEXT NOT NULL DEFAULT 'malaria.audit.chain.v1';

CREATE INDEX IF NOT EXISTS idx_audit_logs_seq_no ON audit_logs (seq_no DESC) WHERE seq_no > 0;

CREATE TABLE IF NOT EXISTS audit_anchor_receipts (
    id          BIGSERIAL PRIMARY KEY,
    head_seq    BIGINT NOT NULL DEFAULT 0,
    head_hash   TEXT NOT NULL DEFAULT '',
    imprint_hex TEXT NOT NULL DEFAULT '',
    anchor_mode TEXT NOT NULL DEFAULT 'local_ed25519',
    tsa_url     TEXT NOT NULL DEFAULT '',
    tsq_base64  TEXT NOT NULL DEFAULT '',
    tsr_base64  TEXT NOT NULL DEFAULT '',
    signature   TEXT NOT NULL DEFAULT '',
    pubkey_hex  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_anchors_created ON audit_anchor_receipts (id DESC);

CREATE TABLE IF NOT EXISTS custom_framework_packs (
    id            BIGSERIAL PRIMARY KEY,
    pack_id       TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    version       TEXT NOT NULL DEFAULT '1.0',
    jurisdiction  TEXT NOT NULL DEFAULT 'TH-GOV',
    description   TEXT NOT NULL DEFAULT '',
    controls      JSONB NOT NULL DEFAULT '[]'::jsonb,
    dsse_envelope JSONB NOT NULL DEFAULT '{}'::jsonb,
    signed_by     TEXT NOT NULL DEFAULT '',
    built_in      BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
`)
	return err
}

// RedactSensitiveDetail recursively scrubs credential-like keys before persisting to the audit ledger.
func RedactSensitiveDetail(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "token") || strings.Contains(lk, "api_key") ||
			strings.Contains(lk, "apikey") || strings.Contains(lk, "authorization") ||
			strings.Contains(lk, "private_key") || strings.Contains(lk, "cookie") {
			out[k] = "[REDACTED]"
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			out[k] = RedactSensitiveDetail(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

// ComputeLedgerEntryHash calculates the canonical domain-separated SHA-256 link hash.
func ComputeLedgerEntryHash(seqNo int64, prevHash, actor, actorType, category, action, result, ip, message, payloadSHA string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\nseq=%d\nprev=%s\nactor=%s\nactor_type=%s\ncategory=%s\naction=%s\nresult=%s\nip=%s\nmessage=%s\npayload_sha256=%s\n",
		LedgerSchemaVersion, seqNo, prevHash, actor, actorType, category, action, result, ip, message, payloadSHA)
	return hex.EncodeToString(h.Sum(nil))
}

// AppendLedgerEntry atomically appends a hash-chained entry to audit_logs under a transaction advisory lock.
func (d *DB) AppendLedgerEntry(actor, actorType, category, action, result, ip, message string, detail map[string]any) (LedgerEntry, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if strings.TrimSpace(actorType) == "" {
		actorType = "system"
	}
	if strings.TrimSpace(category) == "" {
		category = "system"
	}
	if strings.TrimSpace(result) == "" {
		result = "success"
	}
	sanitized := RedactSensitiveDetail(detail)
	rawDetail, err := json.Marshal(sanitized)
	if err != nil {
		rawDetail = []byte("{}")
	}
	pSum := sha256.Sum256(rawDetail)
	payloadSHA := hex.EncodeToString(pSum[:])

	tx, err := d.Begin()
	if err != nil {
		return LedgerEntry{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, ledgerAdvisoryLock); err != nil {
		return LedgerEntry{}, err
	}

	var prevSeq int64
	var prevHash string
	err = tx.QueryRow(`SELECT seq_no, entry_hash FROM audit_logs WHERE seq_no > 0 ORDER BY seq_no DESC LIMIT 1`).Scan(&prevSeq, &prevHash)
	if err == sql.ErrNoRows {
		prevSeq = 0
		prevHash = "GENESIS"
	} else if err != nil {
		return LedgerEntry{}, err
	}

	nextSeq := prevSeq + 1
	entryHash := ComputeLedgerEntryHash(nextSeq, prevHash, actor, actorType, category, action, result, ip, message, payloadSHA)

	var ent LedgerEntry
	err = tx.QueryRow(`
INSERT INTO audit_logs (
    actor, actor_type, category, action, result, ip, message, detail,
    seq_no, prev_hash, entry_hash, payload_sha256, schema_version
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12, $13)
RETURNING id, created_at`,
		actor, actorType, category, action, result, ip, message, string(rawDetail),
		nextSeq, prevHash, entryHash, payloadSHA, LedgerSchemaVersion,
	).Scan(&ent.ID, &ent.CreatedAt)
	if err != nil {
		return LedgerEntry{}, err
	}
	if err := tx.Commit(); err != nil {
		return LedgerEntry{}, err
	}

	ent.SeqNo = nextSeq
	ent.Actor = actor
	ent.ActorType = actorType
	ent.Category = category
	ent.Action = action
	ent.Result = result
	ent.IP = ip
	ent.Message = message
	ent.Detail = sanitized
	ent.PayloadSHA256 = payloadSHA
	ent.PrevHash = prevHash
	ent.EntryHash = entryHash
	ent.SchemaVersion = LedgerSchemaVersion
	return ent, nil
}

// VerifyAuditChain walks every hash-chained entry in sequence order and verifies linkage and digests.
func (d *DB) VerifyAuditChain() (LedgerVerifyResult, error) {
	res := LedgerVerifyResult{
		Valid:         true,
		SchemaVersion: LedgerSchemaVersion,
		VerifiedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	_ = d.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE seq_no = 0`).Scan(&res.LegacyUnchainedCount)

	rows, err := d.Query(`
SELECT id, seq_no, actor, actor_type, category, action, result, ip, message, detail::text, payload_sha256, prev_hash, entry_hash
FROM audit_logs
WHERE seq_no > 0
ORDER BY seq_no ASC`)
	if err != nil {
		return res, err
	}
	defer rows.Close()

	expectedPrev := "GENESIS"
	var expectedSeq int64 = 1

	for rows.Next() {
		var (
			id, seqNo                                                   int64
			actor, actorType, category, action, result, ip, message     string
			detailText, payloadSHA, prevHash, entryHash                 string
		)
		if err := rows.Scan(&id, &seqNo, &actor, &actorType, &category, &action, &result, &ip, &message, &detailText, &payloadSHA, &prevHash, &entryHash); err != nil {
			return res, err
		}
		res.TotalChained++
		if seqNo != expectedSeq {
			res.Valid = false
			res.BrokenSeq = seqNo
			res.BrokenID = id
			res.BrokenReason = fmt.Sprintf("sequence gap: expected seq %d, got %d", expectedSeq, seqNo)
			return res, nil
		}
		if prevHash != expectedPrev {
			res.Valid = false
			res.BrokenSeq = seqNo
			res.BrokenID = id
			res.BrokenReason = fmt.Sprintf("broken prev_hash link at seq %d", seqNo)
			return res, nil
		}
		// Recompute canonical SHA-256 of the stored detail JSON so tampering with detail is always detected!
		var detailObj map[string]any
		if uerr := json.Unmarshal([]byte(detailText), &detailObj); uerr == nil {
			if detailObj == nil {
				detailObj = map[string]any{}
			}
			canonDetail, _ := json.Marshal(detailObj)
			dSum := sha256.Sum256(canonDetail)
			if hex.EncodeToString(dSum[:]) != payloadSHA {
				res.Valid = false
				res.BrokenSeq = seqNo
				res.BrokenID = id
				res.BrokenReason = fmt.Sprintf("detail payload_sha256 mismatch at seq %d (tampered detail JSON detected)", seqNo)
				return res, nil
			}
		}
		recomputed := ComputeLedgerEntryHash(seqNo, prevHash, actor, actorType, category, action, result, ip, message, payloadSHA)
		if recomputed != entryHash {
			res.Valid = false
			res.BrokenSeq = seqNo
			res.BrokenID = id
			res.BrokenReason = fmt.Sprintf("entry_hash mismatch at seq %d (tampered row detected)", seqNo)
			return res, nil
		}
		expectedPrev = entryHash
		expectedSeq = seqNo + 1
		res.HeadSeq = seqNo
		res.HeadHash = entryHash
	}
	return res, rows.Err()
}

// ListChainedLedger returns the most recent chained audit ledger entries.
func (d *DB) ListChainedLedger(limit int) ([]LedgerEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.Query(`
SELECT id, seq_no, created_at, actor, actor_type, category, action, result, ip, message, detail::text, payload_sha256, prev_hash, entry_hash, schema_version
FROM audit_logs
WHERE seq_no > 0
ORDER BY seq_no DESC
LIMIT $1`, limit)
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

// FormatLedgerExport formats ledger entries as ndjson, cef (ArcSight), or syslog (RFC 5424).
func FormatLedgerExport(entries []LedgerEntry, format string, chainProof LedgerVerifyResult) (contentType, body string) {
	var b strings.Builder
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "cef":
		contentType = "text/plain; charset=utf-8"
		for _, e := range entries {
			sev := 3
			if strings.EqualFold(e.Result, "error") || strings.EqualFold(e.Result, "denied") {
				sev = 7
			}
			msg := strings.ReplaceAll(strings.ReplaceAll(e.Message, "|", "\\|"), "\n", " ")
			fmt.Fprintf(&b, "CEF:0|ProjectMalaria|ARTEX|2.0|%s:%s|%s|%d|rt=%s suser=%s src=%s outcome=%s cs1Label=entryHash cs1=%s cs2Label=prevHash cs2=%s cn1Label=seqNo cn1=%d msg=%s\n",
				sanitizeCEF(e.Category), sanitizeCEF(e.Action), sanitizeCEF(e.Action), sev,
				e.CreatedAt.UTC().Format(time.RFC3339), sanitizeCEF(e.Actor), sanitizeCEF(e.IP), sanitizeCEF(e.Result),
				e.EntryHash, e.PrevHash, e.SeqNo, msg)
		}
	case "syslog":
		contentType = "text/plain; charset=utf-8"
		for _, e := range entries {
			msg := strings.ReplaceAll(e.Message, "\n", " ")
			fmt.Fprintf(&b, "<134>1 %s malaria-artex audit - %s.%s [malaria@49152 seq=\"%d\" actor=\"%s\" result=\"%s\" hash=\"%s\" prev=\"%s\" chainValid=\"%t\"] %s\n",
				e.CreatedAt.UTC().Format(time.RFC3339), e.Category, e.Action,
				e.SeqNo, strings.ReplaceAll(e.Actor, "\"", "'"), e.Result, e.EntryHash, e.PrevHash, chainProof.Valid, msg)
		}
	default:
		contentType = "application/x-ndjson; charset=utf-8"
		header, _ := json.Marshal(map[string]any{
			"_type":       "malaria_ledger_proof",
			"chain_proof": chainProof,
		})
		b.Write(header)
		b.WriteByte('\n')
		for _, e := range entries {
			line, _ := json.Marshal(e)
			b.Write(line)
			b.WriteByte('\n')
		}
	}
	return contentType, b.String()
}

func sanitizeCEF(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func (d *DB) InsertAnchorReceipt(rec AuditAnchorReceipt) (AuditAnchorReceipt, error) {
	err := d.QueryRow(`
INSERT INTO audit_anchor_receipts (head_seq, head_hash, imprint_hex, anchor_mode, tsa_url, tsq_base64, tsr_base64, signature, pubkey_hex)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id, created_at`,
		rec.HeadSeq, rec.HeadHash, rec.ImprintHex, rec.AnchorMode, rec.TSAURL, rec.TSQBase64, rec.TSRBase64, rec.Signature, rec.PubKeyHex,
	).Scan(&rec.ID, &rec.CreatedAt)
	return rec, err
}

func (d *DB) ListAnchorReceipts(limit int) ([]AuditAnchorReceipt, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT id, head_seq, head_hash, imprint_hex, anchor_mode, tsa_url, tsq_base64, tsr_base64, signature, pubkey_hex, created_at
FROM audit_anchor_receipts
ORDER BY id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditAnchorReceipt{}
	for rows.Next() {
		var r AuditAnchorReceipt
		if err := rows.Scan(&r.ID, &r.HeadSeq, &r.HeadHash, &r.ImprintHex, &r.AnchorMode, &r.TSAURL, &r.TSQBase64, &r.TSRBase64, &r.Signature, &r.PubKeyHex, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) UpsertFrameworkPack(p CustomFrameworkPack) (CustomFrameworkPack, error) {
	ctrlJSON, _ := json.Marshal(p.Controls)
	dsseJSON, _ := json.Marshal(p.DSSEEnvelope)
	if len(ctrlJSON) == 0 || string(ctrlJSON) == "null" {
		ctrlJSON = []byte("[]")
	}
	if len(dsseJSON) == 0 || string(dsseJSON) == "null" {
		dsseJSON = []byte("{}")
	}
	err := d.QueryRow(`
INSERT INTO custom_framework_packs (pack_id, name, version, jurisdiction, description, controls, dsse_envelope, signed_by, built_in, updated_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, now())
ON CONFLICT (pack_id) DO UPDATE SET
    name = EXCLUDED.name,
    version = EXCLUDED.version,
    jurisdiction = EXCLUDED.jurisdiction,
    description = EXCLUDED.description,
    controls = EXCLUDED.controls,
    dsse_envelope = EXCLUDED.dsse_envelope,
    signed_by = EXCLUDED.signed_by,
    updated_at = now()
RETURNING id, created_at, updated_at`,
		p.PackID, p.Name, p.Version, p.Jurisdiction, p.Description, string(ctrlJSON), string(dsseJSON), p.SignedBy, p.BuiltIn,
	).Scan(&p.ID, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func (d *DB) ListFrameworkPacks() ([]CustomFrameworkPack, error) {
	rows, err := d.Query(`
SELECT id, pack_id, name, version, jurisdiction, description, controls::text, dsse_envelope::text, signed_by, built_in, created_at, updated_at
FROM custom_framework_packs
ORDER BY built_in DESC, updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomFrameworkPack{}
	for rows.Next() {
		var p CustomFrameworkPack
		var cj, dj string
		if err := rows.Scan(&p.ID, &p.PackID, &p.Name, &p.Version, &p.Jurisdiction, &p.Description, &cj, &dj, &p.SignedBy, &p.BuiltIn, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cj), &p.Controls)
		_ = json.Unmarshal([]byte(dj), &p.DSSEEnvelope)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ApplyRetentionPolicy previews or purges expired operational telemetry while preserving the hash-chained audit ledger integrity.
func (d *DB) ApplyRetentionPolicy(auditDays, serverLogDays, noiseFindingDays int, dryRun bool) (RetentionReport, error) {
	if auditDays <= 0 {
		auditDays = 90
	}
	if serverLogDays <= 0 {
		serverLogDays = 30
	}
	if noiseFindingDays <= 0 {
		noiseFindingDays = 60
	}
	rep := RetentionReport{
		DryRun:                    dryRun,
		AuditRetentionDays:        auditDays,
		ServerLogRetentionDays:    serverLogDays,
		NoiseFindingRetentionDays: noiseFindingDays,
		ExecutedAt:                time.Now().UTC().Format(time.RFC3339),
	}

	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE seq_no > 0`).Scan(&rep.ChainedAuditProtectedCount); err != nil {
		return rep, fmt.Errorf("count chained audit: %w", err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE seq_no = 0 AND created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", auditDays)).Scan(&rep.ExpiredLegacyAuditCount); err != nil {
		return rep, fmt.Errorf("count legacy audit: %w", err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM server_logs WHERE created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", serverLogDays)).Scan(&rep.ExpiredServerLogsCount); err != nil {
		return rep, fmt.Errorf("count server logs: %w", err)
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", serverLogDays)).Scan(&rep.ExpiredNotificationCount); err != nil {
		return rep, fmt.Errorf("count notifications: %w", err)
	}
	// triage_status lives on `findings` (not finding_enrichments!).
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings WHERE triage_status = 'noise' AND created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", noiseFindingDays)).Scan(&rep.ExpiredNoiseFindingsCount); err != nil {
		return rep, fmt.Errorf("count noise findings: %w", err)
	}

	if dryRun {
		return rep, nil
	}

	// Only prune legacy unchained audit rows, operational telemetry, and expired noise findings; chained ledger rows stay intact.
	if _, err := d.Exec(`DELETE FROM audit_logs WHERE seq_no = 0 AND created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", auditDays)); err != nil {
		return rep, err
	}
	if _, err := d.Exec(`DELETE FROM server_logs WHERE created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", serverLogDays)); err != nil {
		return rep, err
	}
	if _, err := d.Exec(`DELETE FROM notification_deliveries WHERE created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", serverLogDays)); err != nil {
		return rep, err
	}
	if _, err := d.Exec(`DELETE FROM findings WHERE triage_status = 'noise' AND created_at < now() - ($1 || ' days')::interval`, fmt.Sprintf("%d", noiseFindingDays)); err != nil {
		return rep, err
	}

	_, _ = d.AppendLedgerEntry("retention-policy", "system", "governance", "retention.apply", "success", "127.0.0.1",
		fmt.Sprintf("Retention applied (audit=%dd server_logs=%dd noise=%dd)", auditDays, serverLogDays, noiseFindingDays),
		map[string]any{
			"legacy_audit_pruned":     rep.ExpiredLegacyAuditCount,
			"server_logs_pruned":      rep.ExpiredServerLogsCount,
			"notifications_pruned":    rep.ExpiredNotificationCount,
			"chained_audit_protected": rep.ChainedAuditProtectedCount,
		})
	return rep, nil
}
