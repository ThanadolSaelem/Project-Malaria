package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// =============================================================================
// AntiFox-Merged Enterprise Capabilities for Project-Malaria (PostgreSQL + pgvector)
//   1. Multi-User RBAC + Visual Permission Matrix + Security Audit Log
//   2. Project Docs Upload (PDF/DOCX/MD/TXT/CSV/JSON/YAML) + 2-Tier Knowledge RAG
//   3. Kill-Chain Step-by-Step Findings + Auto-Linked Traffic Packets + Auto-Enrich
//   4. Per-Task Egress Proxy Override (Global Proxy vs Direct)
// =============================================================================

type RBACPermissionDef struct {
	Key         string `json:"key"`
	Group       string `json:"group"`
	Description string `json:"description"`
}

var RBACPermissionCatalog = []RBACPermissionDef{
	{Key: "task:read", Group: "Tasks", Description: "View pentest missions and graphs"},
	{Key: "task:write", Group: "Tasks", Description: "Create, pause, resume, and configure tasks"},
	{Key: "task:delete", Group: "Tasks", Description: "Delete or archive tasks"},
	{Key: "finding:read", Group: "Findings", Description: "View findings, traffic packets, and kill chains"},
	{Key: "finding:write", Group: "Findings", Description: "Triage, confirm, mark false positive, and enrich findings"},
	{Key: "report:read", Group: "Reports", Description: "View and download generated reports"},
	{Key: "report:write", Group: "Reports", Description: "Generate reports and manage templates"},
	{Key: "knowledge:read", Group: "Knowledge", Description: "View and search Global/Task Knowledge Base RAG"},
	{Key: "knowledge:write", Group: "Knowledge", Description: "Upload or delete Project Docs and Knowledge Base items"},
	{Key: "sandbox:exec", Group: "Operations", Description: "Spawn and execute commands in isolated Kali Sandbox"},
	{Key: "intercept:read", Group: "Governance", Description: "View intercept rules and approval queue"},
	{Key: "intercept:write", Group: "Governance", Description: "Approve/deny actions and edit intercept rules"},
	{Key: "proxy:write", Group: "Network", Description: "Configure and test Global/Per-Task Egress Proxy"},
	{Key: "config:read", Group: "System", Description: "View system settings, LLM models, and MCP servers"},
	{Key: "config:write", Group: "System", Description: "Modify system settings, LLM models, and MCP servers"},
	{Key: "rbac:read", Group: "Access", Description: "View users, roles, and permission matrix"},
	{Key: "rbac:write", Group: "Access", Description: "Create/edit users, roles, and permissions"},
	{Key: "audit:read", Group: "Access", Description: "View security audit trail logs"},
}

type RBACRole struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Scope       string    `json:"scope"` // all | assigned | own
	Permissions []string  `json:"permissions"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RBACUser struct {
	ID                 string    `json:"id"`
	Username           string    `json:"username"`
	DisplayName        string    `json:"display_name"`
	PasswordHash       string    `json:"-"`
	Enabled            bool      `json:"enabled"`
	IsBuiltin          bool      `json:"is_builtin"`
	MustChangePassword bool      `json:"must_change_password"`
	RoleIDs            []string  `json:"role_ids"`
	RoleNames          []string  `json:"role_names"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type RBACAccess struct {
	Username    string          `json:"username"`
	DisplayName string          `json:"display_name"`
	IsAdmin     bool            `json:"is_admin"`
	Roles       []string        `json:"roles"`
	Permissions map[string]bool `json:"permissions"`
	Scope       string          `json:"scope"`
}

type AuditLog struct {
	ID        int64          `json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	Actor     string         `json:"actor"`
	Category  string         `json:"category"`
	Action    string         `json:"action"`
	Result    string         `json:"result"`
	IP        string         `json:"ip"`
	Message   string         `json:"message"`
	Detail    map[string]any `json:"detail"`
}

type ProjectDoc struct {
	ID                 int64     `json:"id"`
	TaskID             *int64    `json:"task_id,omitempty"`
	Scope              string    `json:"scope"` // global | task
	Title              string    `json:"title"`
	Filename           string    `json:"filename"`
	DocKind            string    `json:"doc_kind"` // scope | roe | credentials | architecture | reference
	Content            string    `json:"content"`
	ContentPreview     string    `json:"content_preview"`
	InjectSystemPrompt bool      `json:"inject_system_prompt"`
	ChunkCount         int       `json:"chunk_count"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type KnowledgeSearchHit struct {
	ChunkID    int64   `json:"chunk_id"`
	DocID      int64   `json:"doc_id"`
	TaskID     *int64  `json:"task_id,omitempty"`
	Scope      string  `json:"scope"`
	Title      string  `json:"title"`
	DocKind    string  `json:"doc_kind"`
	ChunkIndex int     `json:"chunk_index"`
	Content    string  `json:"content"`
	Similarity float64 `json:"similarity"`
}

type FindingKillStep struct {
	ID                int64   `json:"id"`
	FindingID         int64   `json:"finding_id"`
	StepIndex         int     `json:"step_index"`
	Phase             string  `json:"phase"` // entry | recon | exploit | verify | impact
	Title             string  `json:"title"`
	ActionDesc        string  `json:"action_desc"`
	ExpectedOutcome   string  `json:"expected_outcome"`
	ObservedOutcome   string  `json:"observed_outcome"`
	TrafficSnapshotID string  `json:"traffic_snapshot_id,omitempty"`
	ScreenshotCaption string  `json:"screenshot_caption,omitempty"`
	// Populated via LEFT JOIN with traffic_evidence_snapshots:
	HTTPMethod  string `json:"http_method,omitempty"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	HTTPRespLen int    `json:"http_resp_len,omitempty"`
	HTTPURL     string `json:"http_url,omitempty"`
	HTTPReqHead string `json:"http_req_head,omitempty"`
	HTTPRespHead string `json:"http_resp_head,omitempty"`
}

type FindingEnrichment struct {
	FindingID        int64     `json:"finding_id"`
	CVSSVector       string    `json:"cvss_vector"`
	CVSSScore        float64   `json:"cvss_score"`
	CWE              string    `json:"cwe"`
	OWASP            string    `json:"owasp"`
	ImpactSummary    string    `json:"impact_summary"`
	RemediationPlan  string    `json:"remediation_plan"`
	KillChainSummary string    `json:"kill_chain_summary"`
	EnrichedBy       string    `json:"enriched_by"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type TaskEgressPolicy struct {
	TaskID         int64     `json:"task_id"`
	EgressMode     string    `json:"egress_mode"` // global_proxy | direct
	CustomProxyURL string    `json:"custom_proxy_url"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func newMergeID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// EnsureAntiFoxMergeTables idempotently creates RBAC, Audit, Project Docs RAG,
// Kill-Chain Evidence, and Per-Task Egress Proxy tables in PostgreSQL.
func (d *DB) EnsureAntiFoxMergeTables() error {
	_, err := d.Exec(`
CREATE TABLE IF NOT EXISTS rbac_roles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    scope       TEXT NOT NULL DEFAULT 'all',
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_system   BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rbac_users (
    id                   TEXT PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE,
    display_name         TEXT NOT NULL DEFAULT '',
    password_hash        TEXT NOT NULL,
    enabled              BOOLEAN NOT NULL DEFAULT true,
    is_builtin           BOOLEAN NOT NULL DEFAULT false,
    must_change_password BOOLEAN NOT NULL DEFAULT false,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rbac_user_roles (
    user_id TEXT NOT NULL REFERENCES rbac_users(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES rbac_roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor      TEXT NOT NULL DEFAULT 'system',
    category   TEXT NOT NULL DEFAULT 'system',
    action     TEXT NOT NULL DEFAULT '',
    result     TEXT NOT NULL DEFAULT 'success',
    ip         TEXT NOT NULL DEFAULT '',
    message    TEXT NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_cat_actor ON audit_logs (category, actor);

CREATE TABLE IF NOT EXISTS project_docs (
    id                   BIGSERIAL PRIMARY KEY,
    task_id              BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    title                TEXT NOT NULL,
    filename             TEXT NOT NULL DEFAULT '',
    doc_kind             TEXT NOT NULL DEFAULT 'reference',
    content              TEXT NOT NULL DEFAULT '',
    inject_system_prompt BOOLEAN NOT NULL DEFAULT true,
    chunk_count          INTEGER NOT NULL DEFAULT 0,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_project_docs_task ON project_docs (task_id);

CREATE TABLE IF NOT EXISTS finding_kill_steps (
    id                  BIGSERIAL PRIMARY KEY,
    finding_id          BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    step_index          INTEGER NOT NULL DEFAULT 1,
    phase               TEXT NOT NULL DEFAULT 'exploit',
    title               TEXT NOT NULL DEFAULT '',
    action_desc         TEXT NOT NULL DEFAULT '',
    expected_outcome    TEXT NOT NULL DEFAULT '',
    observed_outcome    TEXT NOT NULL DEFAULT '',
    traffic_snapshot_id TEXT NOT NULL DEFAULT '',
    screenshot_caption  TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_kill_steps_fid ON finding_kill_steps (finding_id, step_index);

CREATE TABLE IF NOT EXISTS finding_enrichments (
    finding_id         BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    cvss_vector        TEXT NOT NULL DEFAULT '',
    cvss_score         DOUBLE PRECISION NOT NULL DEFAULT 0,
    cwe                TEXT NOT NULL DEFAULT '',
    owasp              TEXT NOT NULL DEFAULT '',
    impact_summary     TEXT NOT NULL DEFAULT '',
    remediation_plan   TEXT NOT NULL DEFAULT '',
    kill_chain_summary TEXT NOT NULL DEFAULT '',
    enriched_by        TEXT NOT NULL DEFAULT '',
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS task_egress_policies (
    task_id          BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    egress_mode      TEXT NOT NULL DEFAULT 'global_proxy',
    custom_proxy_url TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
`)
	if err != nil {
		return err
	}

	// pgvector table for 2-Tier Knowledge Base chunks (best-effort if vector extension exists)
	_, _ = d.Exec(`
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS project_doc_chunks (
    id          BIGSERIAL PRIMARY KEY,
    doc_id      BIGINT NOT NULL REFERENCES project_docs(id) ON DELETE CASCADE,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    content     TEXT NOT NULL,
    embedding   vector(256) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_project_doc_chunks_doc ON project_doc_chunks (doc_id);
CREATE INDEX IF NOT EXISTS idx_project_doc_chunks_hnsw
    ON project_doc_chunks USING hnsw (embedding vector_cosine_ops);
`)
	if cfg := GetNeuralEmbeddingConfig(); cfg.Enabled {
		_ = d.ensureNeuralVectorColumn("project_doc_chunks", "idx_project_doc_chunks_neural_hnsw", cfg.Dim)
	}

	d.seedSystemRBACRoles()
	return nil
}

func (d *DB) seedSystemRBACRoles() {
	allPerms := make([]string, 0, len(RBACPermissionCatalog))
	for _, p := range RBACPermissionCatalog {
		allPerms = append(allPerms, p.Key)
	}
	seeds := []RBACRole{
		{
			ID: "role_admin", Name: "admin", Description: "Full platform administrator (all permissions)",
			Scope: "all", Permissions: allPerms, IsSystem: true,
		},
		{
			ID: "role_operator", Name: "operator", Description: "Pentest operator: run tasks, sandbox, triage findings, generate reports",
			Scope: "all",
			Permissions: []string{
				"task:read", "task:write", "finding:read", "finding:write",
				"report:read", "report:write", "knowledge:read", "knowledge:write",
				"sandbox:exec", "intercept:read", "intercept:write", "config:read",
			},
			IsSystem: true,
		},
		{
			ID: "role_analyst", Name: "analyst", Description: "Security analyst: review findings, verify false positives, produce reports",
			Scope: "all",
			Permissions: []string{
				"task:read", "finding:read", "finding:write",
				"report:read", "report:write", "knowledge:read", "knowledge:write",
				"intercept:read", "audit:read",
			},
			IsSystem: true,
		},
		{
			ID: "role_viewer", Name: "viewer", Description: "Read-only auditor / executive stakeholder",
			Scope:       "all",
			Permissions: []string{"task:read", "finding:read", "report:read", "knowledge:read", "audit:read"},
			IsSystem:    true,
		},
	}
	for _, r := range seeds {
		pj, _ := json.Marshal(r.Permissions)
		_, _ = d.Exec(`
INSERT INTO rbac_roles (id, name, description, scope, permissions, is_system)
VALUES ($1, $2, $3, $4, $5::jsonb, true)
ON CONFLICT (id) DO NOTHING`, r.ID, r.Name, r.Description, r.Scope, string(pj))
	}
}

// --- 1. RBAC & Audit Log ---

func (d *DB) ListRBACRoles() ([]RBACRole, error) {
	rows, err := d.Query(`
SELECT id, name, description, scope, permissions::text, is_system, created_at, updated_at
FROM rbac_roles ORDER BY is_system DESC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RBACRole{}
	for rows.Next() {
		var r RBACRole
		var pj string
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Scope, &pj, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(pj), &r.Permissions)
		if r.Permissions == nil {
			r.Permissions = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) SaveRBACRole(r RBACRole) (*RBACRole, error) {
	name := strings.TrimSpace(r.Name)
	if name == "" {
		return nil, fmt.Errorf("role name is required")
	}
	id := strings.TrimSpace(r.ID)
	if id == "" {
		id = "role_" + newMergeID()
	}
	scope := strings.TrimSpace(r.Scope)
	if scope != "all" && scope != "assigned" && scope != "own" {
		scope = "all"
	}
	if r.Permissions == nil {
		r.Permissions = []string{}
	}
	pj, _ := json.Marshal(r.Permissions)
	var saved RBACRole
	var outPJ string
	err := d.QueryRow(`
INSERT INTO rbac_roles (id, name, description, scope, permissions, is_system, updated_at)
VALUES ($1, $2, $3, $4, $5::jsonb, false, now())
ON CONFLICT (id) DO UPDATE SET
    name = CASE WHEN rbac_roles.is_system THEN rbac_roles.name ELSE EXCLUDED.name END,
    description = EXCLUDED.description,
    scope = EXCLUDED.scope,
    permissions = EXCLUDED.permissions,
    updated_at = now()
RETURNING id, name, description, scope, permissions::text, is_system, created_at, updated_at`,
		id, name, strings.TrimSpace(r.Description), scope, string(pj)).
		Scan(&saved.ID, &saved.Name, &saved.Description, &saved.Scope, &outPJ, &saved.IsSystem, &saved.CreatedAt, &saved.UpdatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(outPJ), &saved.Permissions)
	return &saved, nil
}

func (d *DB) DeleteRBACRole(id string) error {
	var isSys bool
	if err := d.QueryRow(`SELECT is_system FROM rbac_roles WHERE id=$1`, id).Scan(&isSys); err != nil {
		return fmt.Errorf("role not found")
	}
	if isSys {
		return fmt.Errorf("cannot delete built-in system role")
	}
	_, err := d.Exec(`DELETE FROM rbac_roles WHERE id=$1`, id)
	return err
}

func (d *DB) ListRBACUsers() ([]RBACUser, error) {
	rows, err := d.Query(`
SELECT u.id, u.username, u.display_name, u.enabled, u.is_builtin, u.must_change_password, u.created_at, u.updated_at,
       COALESCE(json_agg(DISTINCT r.id) FILTER (WHERE r.id IS NOT NULL), '[]'::json)::text,
       COALESCE(json_agg(DISTINCT r.name) FILTER (WHERE r.name IS NOT NULL), '[]'::json)::text
FROM rbac_users u
LEFT JOIN rbac_user_roles ur ON ur.user_id = u.id
LEFT JOIN rbac_roles r ON r.id = ur.role_id
GROUP BY u.id
ORDER BY u.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RBACUser{}
	for rows.Next() {
		var u RBACUser
		var rids, rnames string
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Enabled, &u.IsBuiltin, &u.MustChangePassword, &u.CreatedAt, &u.UpdatedAt, &rids, &rnames); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rids), &u.RoleIDs)
		_ = json.Unmarshal([]byte(rnames), &u.RoleNames)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) CreateRBACUser(username, displayName, password string, roleIDs []string) (*RBACUser, error) {
	uname := strings.TrimSpace(username)
	if uname == "" || strings.EqualFold(uname, "ARTEX") {
		return nil, fmt.Errorf("invalid or reserved username")
	}
	if len(password) < 8 || len(password) > 72 {
		return nil, fmt.Errorf("password must be between 8 and 72 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	uid := "usr_" + newMergeID()
	if strings.TrimSpace(displayName) == "" {
		displayName = uname
	}
	_, err = d.Exec(`
INSERT INTO rbac_users (id, username, display_name, password_hash, enabled)
VALUES ($1, $2, $3, $4, true)`, uid, uname, strings.TrimSpace(displayName), string(hash))
	if err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 {
		roleIDs = []string{"role_analyst"}
	}
	for _, rid := range roleIDs {
		_, _ = d.Exec(`INSERT INTO rbac_user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, uid, rid)
	}
	users, err := d.ListRBACUsers()
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.ID == uid {
			return &u, nil
		}
	}
	return nil, fmt.Errorf("created user not found")
}

func (d *DB) UpdateRBACUser(uid string, displayName *string, enabled *bool, newPassword *string, roleIDs []string) error {
	if displayName != nil {
		if _, err := d.Exec(`UPDATE rbac_users SET display_name=$1, updated_at=now() WHERE id=$2`, strings.TrimSpace(*displayName), uid); err != nil {
			return err
		}
	}
	if enabled != nil {
		if _, err := d.Exec(`UPDATE rbac_users SET enabled=$1, updated_at=now() WHERE id=$2`, *enabled, uid); err != nil {
			return err
		}
	}
	if newPassword != nil && *newPassword != "" {
		if len(*newPassword) < 8 || len(*newPassword) > 72 {
			return fmt.Errorf("password must be between 8 and 72 characters")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*newPassword), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if _, err := d.Exec(`UPDATE rbac_users SET password_hash=$1, must_change_password=false, updated_at=now() WHERE id=$2`, string(hash), uid); err != nil {
			return err
		}
	}
	if roleIDs != nil {
		_, _ = d.Exec(`DELETE FROM rbac_user_roles WHERE user_id=$1`, uid)
		for _, rid := range roleIDs {
			_, _ = d.Exec(`INSERT INTO rbac_user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, uid, rid)
		}
	}
	return nil
}

func (d *DB) DeleteRBACUser(uid string) error {
	_, err := d.Exec(`DELETE FROM rbac_users WHERE id=$1 AND is_builtin=false`, uid)
	return err
}

func (d *DB) AuthenticateRBACUser(username, password string) (*RBACUser, error) {
	var u RBACUser
	err := d.QueryRow(`
SELECT id, username, display_name, password_hash, enabled, is_builtin, must_change_password, created_at, updated_at
FROM rbac_users WHERE username=$1`, strings.TrimSpace(username)).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Enabled, &u.IsBuiltin, &u.MustChangePassword, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if !u.Enabled {
		return nil, fmt.Errorf("account is disabled")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid password")
	}
	return &u, nil
}

func (d *DB) ResolveRBACAccess(subject string) RBACAccess {
	allPerms := map[string]bool{}
	for _, p := range RBACPermissionCatalog {
		allPerms[p.Key] = true
	}
	// Legacy built-in ARTEX superadmin keeps full access
	if subject == "" || subject == "ARTEX" {
		return RBACAccess{
			Username:    "ARTEX",
			DisplayName: "Platform Admin",
			IsAdmin:     true,
			Roles:       []string{"admin"},
			Permissions: allPerms,
			Scope:       "all",
		}
	}
	var uid, display string
	err := d.QueryRow(`SELECT id, display_name FROM rbac_users WHERE username=$1 AND enabled=true`, subject).Scan(&uid, &display)
	if err != nil {
		return RBACAccess{Username: subject, DisplayName: subject, Permissions: map[string]bool{}, Scope: "own"}
	}
	rows, err := d.Query(`
SELECT r.name, r.scope, r.permissions::text
FROM rbac_roles r
JOIN rbac_user_roles ur ON ur.role_id = r.id
WHERE ur.user_id = $1`, uid)
	if err != nil {
		return RBACAccess{Username: subject, DisplayName: display, Permissions: map[string]bool{}, Scope: "own"}
	}
	defer rows.Close()
	acc := RBACAccess{
		Username:    subject,
		DisplayName: display,
		Roles:       []string{},
		Permissions: map[string]bool{},
		Scope:       "own",
	}
	for rows.Next() {
		var rname, rscope, pj string
		if rows.Scan(&rname, &rscope, &pj) == nil {
			acc.Roles = append(acc.Roles, rname)
			if rname == "admin" {
				acc.IsAdmin = true
			}
			if rscope == "all" || (rscope == "assigned" && acc.Scope == "own") {
				acc.Scope = rscope
			}
			var ps []string
			if json.Unmarshal([]byte(pj), &ps) == nil {
				for _, p := range ps {
					acc.Permissions[p] = true
				}
			}
		}
	}
	if acc.IsAdmin {
		acc.Permissions = allPerms
		acc.Scope = "all"
	}
	return acc
}

func (d *DB) RecordAudit(actor, category, action, result, ip, message string, detail map[string]any) {
	if _, err := d.AppendLedgerEntry(actor, "system", category, action, result, ip, message, detail); err == nil {
		return
	}
	// Fallback if ledger columns are not migrated yet in an early boot test.
	if actor == "" {
		actor = "system"
	}
	if result == "" {
		result = "success"
	}
	dj := "{}"
	if detail != nil {
		if raw, err := json.Marshal(RedactSensitiveDetail(detail)); err == nil {
			dj = string(raw)
		}
	}
	_, _ = d.Exec(`
INSERT INTO audit_logs (actor, category, action, result, ip, message, detail)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`, actor, category, action, result, ip, message, dj)
}

func (d *DB) ListAuditLogs(category, actor string, limit int) ([]AuditLog, int, error) {
	if limit <= 0 || limit > 300 {
		limit = 80
	}
	where := "WHERE 1=1"
	args := []any{}
	if strings.TrimSpace(category) != "" {
		args = append(args, strings.TrimSpace(category))
		where += fmt.Sprintf(" AND category=$%d", len(args))
	}
	if strings.TrimSpace(actor) != "" {
		args = append(args, strings.TrimSpace(actor))
		where += fmt.Sprintf(" AND actor=$%d", len(args))
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_logs `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit)
	rows, err := d.Query(fmt.Sprintf(`
SELECT id, created_at, actor, category, action, result, ip, message, detail::text
FROM audit_logs %s ORDER BY id DESC LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var a AuditLog
		var dj string
		if err := rows.Scan(&a.ID, &a.CreatedAt, &a.Actor, &a.Category, &a.Action, &a.Result, &a.IP, &a.Message, &dj); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(dj), &a.Detail)
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// --- 2. Project Docs & 2-Tier Knowledge Base RAG (pgvector) ---

func chunkDocumentText(text string, chunkSize, overlap int) []string {
	s := strings.TrimSpace(text)
	if s == "" {
		return nil
	}
	runes := []rune(s)
	if len(runes) <= chunkSize {
		return []string{s}
	}
	var chunks []string
	step := chunkSize - overlap
	if step <= 0 {
		step = chunkSize
	}
	for start := 0; start < len(runes) && len(chunks) < 80; start += step {
		end := start + chunkSize
		if end > len(runes) {
			end = len(runes)
		}
		part := strings.TrimSpace(string(runes[start:end]))
		if part != "" {
			chunks = append(chunks, part)
		}
		if end == len(runes) {
			break
		}
	}
	return chunks
}

func (d *DB) SaveProjectDoc(taskID *int64, title, filename, docKind, content string, injectPrompt bool) (*ProjectDoc, error) {
	t := strings.TrimSpace(title)
	if t == "" {
		t = strings.TrimSpace(filename)
	}
	if t == "" {
		return nil, fmt.Errorf("document title or filename is required")
	}
	body := strings.TrimSpace(content)
	if len(body) > 120000 {
		body = body[:120000]
	}
	kind := strings.TrimSpace(docKind)
	if kind == "" {
		kind = "reference"
	}
	chunks := chunkDocumentText(body, 900, 150)

	var doc ProjectDoc
	var tidNull sql.NullInt64
	if taskID != nil && *taskID > 0 {
		tidNull = sql.NullInt64{Int64: *taskID, Valid: true}
	}
	err := d.QueryRow(`
INSERT INTO project_docs (task_id, title, filename, doc_kind, content, inject_system_prompt, chunk_count)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, task_id, title, filename, doc_kind, content, inject_system_prompt, chunk_count, created_at, updated_at`,
		tidNull, t, strings.TrimSpace(filename), kind, body, injectPrompt, len(chunks)).
		Scan(&doc.ID, &tidNull, &doc.Title, &doc.Filename, &doc.DocKind, &doc.Content, &doc.InjectSystemPrompt, &doc.ChunkCount, &doc.CreatedAt, &doc.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if tidNull.Valid {
		v := tidNull.Int64
		doc.TaskID = &v
		doc.Scope = "task"
	} else {
		doc.Scope = "global"
	}
	doc.ContentPreview = doc.Content
	if len(doc.ContentPreview) > 260 {
		doc.ContentPreview = doc.ContentPreview[:260] + "…"
	}

	// Dual-column pgvector embed: always store 256-dim hash + batch neural 1024-dim when online
	chunkTexts := make([]string, len(chunks))
	for i, ch := range chunks {
		chunkTexts[i] = doc.Title + " " + doc.DocKind + "\n" + ch
	}
	neuralVecs, neuralModel, nErr := ComputeNeuralDocumentsBatch(chunkTexts)
	for i, ch := range chunks {
		vec := ComputePlaybookEmbedding256(chunkTexts[i])
		var nArg any
		nMod := ""
		if nErr == nil && i < len(neuralVecs) && neuralVecs[i] != "" {
			nArg = neuralVecs[i]
			nMod = neuralModel
		}
		_, _ = d.Exec(`
INSERT INTO project_doc_chunks (doc_id, task_id, chunk_index, content, embedding, neural_embedding, neural_model)
VALUES ($1, $2, $3, $4, $5::vector, $6::vector, $7)`, doc.ID, tidNull, i, ch, vec, nArg, nMod)
	}
	return &doc, nil
}

func (d *DB) ListProjectDocs(taskID int64, includeGlobal bool) ([]ProjectDoc, error) {
	var rows *sql.Rows
	var err error
	if taskID > 0 && includeGlobal {
		rows, err = d.Query(`
SELECT id, task_id, title, filename, doc_kind, LEFT(content, 260), inject_system_prompt, chunk_count, created_at, updated_at
FROM project_docs WHERE task_id = $1 OR task_id IS NULL ORDER BY (task_id IS NULL) ASC, id DESC LIMIT 100`, taskID)
	} else if taskID > 0 {
		rows, err = d.Query(`
SELECT id, task_id, title, filename, doc_kind, LEFT(content, 260), inject_system_prompt, chunk_count, created_at, updated_at
FROM project_docs WHERE task_id = $1 ORDER BY id DESC LIMIT 100`, taskID)
	} else {
		rows, err = d.Query(`
SELECT id, task_id, title, filename, doc_kind, LEFT(content, 260), inject_system_prompt, chunk_count, created_at, updated_at
FROM project_docs WHERE task_id IS NULL ORDER BY id DESC LIMIT 100`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectDoc{}
	for rows.Next() {
		var doc ProjectDoc
		var tidNull sql.NullInt64
		if err := rows.Scan(&doc.ID, &tidNull, &doc.Title, &doc.Filename, &doc.DocKind, &doc.ContentPreview, &doc.InjectSystemPrompt, &doc.ChunkCount, &doc.CreatedAt, &doc.UpdatedAt); err != nil {
			return nil, err
		}
		if tidNull.Valid {
			v := tidNull.Int64
			doc.TaskID = &v
			doc.Scope = "task"
		} else {
			doc.Scope = "global"
		}
		out = append(out, doc)
	}
	return out, rows.Err()
}

func (d *DB) DeleteProjectDoc(id int64) error {
	_, err := d.Exec(`DELETE FROM project_docs WHERE id=$1`, id)
	return err
}

func (d *DB) SearchProjectKnowledge(query string, taskID int64, limit int) ([]KnowledgeSearchHit, error) {
	if limit <= 0 || limit > 20 {
		limit = 6
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return []KnowledgeSearchHit{}, nil
	}
	vec := ComputePlaybookEmbedding256(q)
	nVec, _, hasNeural := ComputeNeuralQueryEmbedding(q)
	var rows *sql.Rows
	var err error
	if hasNeural {
		if taskID > 0 {
			rows, err = d.Query(`
SELECT c.id, c.doc_id, c.task_id, d.title, d.doc_kind, c.chunk_index, c.content,
       CASE
           WHEN c.neural_embedding IS NOT NULL THEN GREATEST(0, 1.0 - (c.neural_embedding <=> $4::vector))
           ELSE GREATEST(0, 1.0 - (c.embedding <=> $1::vector))
       END AS sim
FROM project_doc_chunks c
JOIN project_docs d ON d.id = c.doc_id
WHERE c.task_id = $2 OR c.task_id IS NULL
ORDER BY (c.task_id = $2) DESC, sim DESC
LIMIT $3`, vec, taskID, limit, nVec)
		} else {
			rows, err = d.Query(`
SELECT c.id, c.doc_id, c.task_id, d.title, d.doc_kind, c.chunk_index, c.content,
       CASE
           WHEN c.neural_embedding IS NOT NULL THEN GREATEST(0, 1.0 - (c.neural_embedding <=> $3::vector))
           ELSE GREATEST(0, 1.0 - (c.embedding <=> $1::vector))
       END AS sim
FROM project_doc_chunks c
JOIN project_docs d ON d.id = c.doc_id
ORDER BY sim DESC
LIMIT $2`, vec, limit, nVec)
		}
	}
	if !hasNeural || err != nil {
		if taskID > 0 {
			rows, err = d.Query(`
SELECT c.id, c.doc_id, c.task_id, d.title, d.doc_kind, c.chunk_index, c.content,
       GREATEST(0, 1.0 - (c.embedding <=> $1::vector)) AS sim
FROM project_doc_chunks c
JOIN project_docs d ON d.id = c.doc_id
WHERE c.task_id = $2 OR c.task_id IS NULL
ORDER BY (c.task_id = $2) DESC, c.embedding <=> $1::vector ASC
LIMIT $3`, vec, taskID, limit)
		} else {
			rows, err = d.Query(`
SELECT c.id, c.doc_id, c.task_id, d.title, d.doc_kind, c.chunk_index, c.content,
       GREATEST(0, 1.0 - (c.embedding <=> $1::vector)) AS sim
FROM project_doc_chunks c
JOIN project_docs d ON d.id = c.doc_id
ORDER BY c.embedding <=> $1::vector ASC
LIMIT $2`, vec, limit)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeSearchHit{}
	for rows.Next() {
		var h KnowledgeSearchHit
		var tidNull sql.NullInt64
		if err := rows.Scan(&h.ChunkID, &h.DocID, &tidNull, &h.Title, &h.DocKind, &h.ChunkIndex, &h.Content, &h.Similarity); err != nil {
			return nil, err
		}
		if tidNull.Valid {
			v := tidNull.Int64
			h.TaskID = &v
			h.Scope = "task"
		} else {
			h.Scope = "global"
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// GetTaskPromptDocs returns documents marked inject_system_prompt=true for deterministic context injection.
func (d *DB) GetTaskPromptDocs(taskID int64) []ProjectDoc {
	var rows *sql.Rows
	var err error
	if taskID > 0 {
		rows, err = d.Query(`
SELECT id, task_id, title, doc_kind, LEFT(content, 2400)
FROM project_docs
WHERE inject_system_prompt = true AND (task_id = $1 OR task_id IS NULL)
ORDER BY (task_id IS NULL) ASC, id DESC LIMIT 6`, taskID)
	} else {
		rows, err = d.Query(`
SELECT id, task_id, title, doc_kind, LEFT(content, 2400)
FROM project_docs
WHERE inject_system_prompt = true AND task_id IS NULL
ORDER BY id DESC LIMIT 4`)
	}
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ProjectDoc
	for rows.Next() {
		var doc ProjectDoc
		var tidNull sql.NullInt64
		if rows.Scan(&doc.ID, &tidNull, &doc.Title, &doc.DocKind, &doc.Content) == nil {
			if tidNull.Valid {
				v := tidNull.Int64
				doc.TaskID = &v
				doc.Scope = "task"
			} else {
				doc.Scope = "global"
			}
			out = append(out, doc)
		}
	}
	return out
}

// --- 3. Kill-Chain Step-by-Step Findings + Auto-Enrichment ---

func (d *DB) GetFindingKillSteps(findingID int64) ([]FindingKillStep, error) {
	rows, err := d.Query(`
SELECT k.id, k.finding_id, k.step_index, k.phase, k.title, k.action_desc,
       k.expected_outcome, k.observed_outcome, k.traffic_snapshot_id, k.screenshot_caption,
       COALESCE(s.method, ''), COALESCE(s.status, 0), COALESCE(s.resp_len, 0),
       COALESCE(s.url, ''), LEFT(COALESCE(s.req_head, ''), 800), LEFT(COALESCE(s.resp_head, ''), 800)
FROM finding_kill_steps k
LEFT JOIN traffic_evidence_snapshots s ON s.id = k.traffic_snapshot_id
WHERE k.finding_id = $1
ORDER BY k.step_index ASC, k.id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingKillStep{}
	for rows.Next() {
		var st FindingKillStep
		if err := rows.Scan(
			&st.ID, &st.FindingID, &st.StepIndex, &st.Phase, &st.Title, &st.ActionDesc,
			&st.ExpectedOutcome, &st.ObservedOutcome, &st.TrafficSnapshotID, &st.ScreenshotCaption,
			&st.HTTPMethod, &st.HTTPStatus, &st.HTTPRespLen, &st.HTTPURL, &st.HTTPReqHead, &st.HTTPRespHead,
		); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// BuildAutoKillStepsFromTraffic synthesizes initial step-by-step Kill Chain from real captured traffic bindings.
func (d *DB) BuildAutoKillStepsFromTraffic(findingID int64) []FindingKillStep {
	rows, err := d.Query(`
SELECT b.snapshot_id, b.role, COALESCE(b.note, ''), s.method, s.status, s.resp_len, s.url,
       LEFT(COALESCE(s.req_head, ''), 800), LEFT(COALESCE(s.resp_head, ''), 800)
FROM finding_traffic_bindings b
JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
WHERE b.finding_id = $1
ORDER BY b.position ASC, b.created_at ASC LIMIT 12`, findingID)
	if err != nil {
		return []FindingKillStep{}
	}
	defer rows.Close()
	steps := []FindingKillStep{}
	idx := 1
	for rows.Next() {
		var sid, role, note, method, url, reqH, respH string
		var status, rlen int
		if rows.Scan(&sid, &role, &note, &method, &status, &rlen, &url, &reqH, &respH) != nil {
			continue
		}
		phase := "exploit"
		title := fmt.Sprintf("Step %d: %s Request (%d)", idx, method, status)
		if role == "baseline" {
			phase = "entry"
			title = fmt.Sprintf("Step %d: Baseline / Entry Point (%s %d)", idx, method, status)
		} else if role == "verification" {
			phase = "verify"
			title = fmt.Sprintf("Step %d: Verification Request (%s %d)", idx, method, status)
		}
		actionDesc := fmt.Sprintf("%s %s", method, url)
		if note != "" {
			actionDesc = note + " — " + actionDesc
		}
		steps = append(steps, FindingKillStep{
			FindingID:         findingID,
			StepIndex:         idx,
			Phase:             phase,
			Title:             title,
			ActionDesc:        actionDesc,
			ExpectedOutcome:   "Capture verifiable HTTP response demonstrating behavior",
			ObservedOutcome:   fmt.Sprintf("HTTP %d (%d bytes)", status, rlen),
			TrafficSnapshotID: sid,
			ScreenshotCaption: fmt.Sprintf("Figure %d: %s → HTTP %d (%d B)", idx, url, status, rlen),
			HTTPMethod:        method,
			HTTPStatus:        status,
			HTTPRespLen:       rlen,
			HTTPURL:           url,
			HTTPReqHead:       reqH,
			HTTPRespHead:      respH,
		})
		idx++
	}
	return steps
}

func (d *DB) ReplaceFindingKillSteps(findingID int64, steps []FindingKillStep) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM finding_kill_steps WHERE finding_id=$1`, findingID); err != nil {
		return err
	}
	for i, st := range steps {
		idx := st.StepIndex
		if idx <= 0 {
			idx = i + 1
		}
		phase := strings.TrimSpace(st.Phase)
		if phase == "" {
			phase = "exploit"
		}
		if _, err := tx.Exec(`
INSERT INTO finding_kill_steps (finding_id, step_index, phase, title, action_desc, expected_outcome, observed_outcome, traffic_snapshot_id, screenshot_caption)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			findingID, idx, phase, strings.TrimSpace(st.Title), strings.TrimSpace(st.ActionDesc),
			strings.TrimSpace(st.ExpectedOutcome), strings.TrimSpace(st.ObservedOutcome),
			strings.TrimSpace(st.TrafficSnapshotID), strings.TrimSpace(st.ScreenshotCaption)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) GetFindingEnrichment(findingID int64) (*FindingEnrichment, error) {
	var e FindingEnrichment
	err := d.QueryRow(`
SELECT finding_id, cvss_vector, cvss_score, cwe, owasp, impact_summary, remediation_plan, kill_chain_summary, enriched_by, updated_at
FROM finding_enrichments WHERE finding_id=$1`, findingID).
		Scan(&e.FindingID, &e.CVSSVector, &e.CVSSScore, &e.CWE, &e.OWASP, &e.ImpactSummary, &e.RemediationPlan, &e.KillChainSummary, &e.EnrichedBy, &e.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (d *DB) SaveFindingEnrichment(e FindingEnrichment) (*FindingEnrichment, error) {
	var saved FindingEnrichment
	err := d.QueryRow(`
INSERT INTO finding_enrichments (finding_id, cvss_vector, cvss_score, cwe, owasp, impact_summary, remediation_plan, kill_chain_summary, enriched_by, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
ON CONFLICT (finding_id) DO UPDATE SET
    cvss_vector = EXCLUDED.cvss_vector,
    cvss_score = EXCLUDED.cvss_score,
    cwe = EXCLUDED.cwe,
    owasp = EXCLUDED.owasp,
    impact_summary = EXCLUDED.impact_summary,
    remediation_plan = EXCLUDED.remediation_plan,
    kill_chain_summary = EXCLUDED.kill_chain_summary,
    enriched_by = EXCLUDED.enriched_by,
    updated_at = now()
RETURNING finding_id, cvss_vector, cvss_score, cwe, owasp, impact_summary, remediation_plan, kill_chain_summary, enriched_by, updated_at`,
		e.FindingID, strings.TrimSpace(e.CVSSVector), e.CVSSScore, strings.TrimSpace(e.CWE),
		strings.TrimSpace(e.OWASP), strings.TrimSpace(e.ImpactSummary), strings.TrimSpace(e.RemediationPlan),
		strings.TrimSpace(e.KillChainSummary), strings.TrimSpace(e.EnrichedBy)).
		Scan(&saved.FindingID, &saved.CVSSVector, &saved.CVSSScore, &saved.CWE, &saved.OWASP, &saved.ImpactSummary, &saved.RemediationPlan, &saved.KillChainSummary, &saved.EnrichedBy, &saved.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// --- 4. Per-Task Egress Proxy Override ---

func (d *DB) GetTaskEgressPolicy(taskID int64) TaskEgressPolicy {
	var p TaskEgressPolicy
	err := d.QueryRow(`SELECT task_id, egress_mode, custom_proxy_url, updated_at FROM task_egress_policies WHERE task_id=$1`, taskID).
		Scan(&p.TaskID, &p.EgressMode, &p.CustomProxyURL, &p.UpdatedAt)
	if err != nil {
		return TaskEgressPolicy{TaskID: taskID, EgressMode: "global_proxy"}
	}
	return p
}

func (d *DB) SetTaskEgressPolicy(taskID int64, mode, customProxyURL string) (TaskEgressPolicy, error) {
	m := strings.TrimSpace(strings.ToLower(mode))
	if m != "direct" && m != "global_proxy" {
		m = "global_proxy"
	}
	var p TaskEgressPolicy
	err := d.QueryRow(`
INSERT INTO task_egress_policies (task_id, egress_mode, custom_proxy_url, updated_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (task_id) DO UPDATE SET
    egress_mode = EXCLUDED.egress_mode,
    custom_proxy_url = EXCLUDED.custom_proxy_url,
    updated_at = now()
RETURNING task_id, egress_mode, custom_proxy_url, updated_at`,
		taskID, m, strings.TrimSpace(customProxyURL)).
		Scan(&p.TaskID, &p.EgressMode, &p.CustomProxyURL, &p.UpdatedAt)
	return p, err
}
