package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
)

// --- Central Signed Policy Distribution ---

// GET /api/enterprise/central-policy
func (s *Server) enterpriseGetCentralPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	p, err := s.m.pg.GetActiveCentralPolicy()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		def := db.CentralPolicy{
			PolicyID:       "malaria-default-org-policy",
			Name:           "Malaria Enterprise Default Security Policy",
			Version:        "1.0",
			FailOnSeverity: "high",
			BlockedCWEs:    []string{"CWE-89", "CWE-78", "CWE-502", "CWE-798", "CWE-1336"},
			RequiredGates:  []string{"G1", "G2", "G4", "G6"},
			MaxSuppressed:  25,
			EnforceSigned:  true,
		}
		if signed, serr := s.signAndSaveCentralPolicy(def); serr == nil {
			p = &signed
		} else {
			p = &def
		}
	}

	sigValid := false
	if len(p.DSSEEnvelope) > 0 {
		rawEnv, _ := json.Marshal(p.DSSEEnvelope)
		var env DSSEEnvelope
		if json.Unmarshal(rawEnv, &env) == nil {
			sigValid, _, _ = VerifyDSSE(env, "")
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":              true,
		"policy":          p,
		"signature_valid": sigValid,
	})
}

func (s *Server) signAndSaveCentralPolicy(p db.CentralPolicy) (db.CentralPolicy, error) {
	p.DSSEEnvelope = nil
	raw, _ := json.Marshal(p)
	env, _, err := SignDSSE("application/vnd.malaria.central-policy+json", raw)
	if err != nil {
		return p, err
	}
	eb, _ := json.Marshal(env)
	var envMap map[string]any
	_ = json.Unmarshal(eb, &envMap)
	p.DSSEEnvelope = envMap
	if len(env.Signatures) > 0 {
		p.SignedBy = env.Signatures[0].KeyID
	}
	return s.m.pg.UpsertCentralPolicy(p)
}

// POST /api/enterprise/central-policy
func (s *Server) enterpriseSaveCentralPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req db.CentralPolicy
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.PolicyID) == "" {
		req.PolicyID = "malaria-default-org-policy"
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "Malaria Enterprise Policy"
	}
	if strings.TrimSpace(req.Version) == "" {
		req.Version = "1.0"
	}
	if strings.TrimSpace(req.FailOnSeverity) == "" {
		req.FailOnSeverity = "high"
	}
	saved, err := s.signAndSaveCentralPolicy(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "policy", "central_policy.save", "success", r.RemoteAddr,
		fmt.Sprintf("Published DSSE-signed central policy %s v%s (fail_on=%s)", saved.PolicyID, saved.Version, saved.FailOnSeverity),
		map[string]any{"policy_id": saved.PolicyID, "signed_by": saved.SignedBy})
	writeJSON(w, 200, map[string]any{"ok": true, "policy": saved, "signature_valid": true})
}

// --- Committed Suppressions (.malaria-suppressions.json) ---

// GET /api/enterprise/tasks/{id}/suppressions
func (s *Server) enterpriseListTaskSuppressions(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:read") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	items, err := s.m.pg.ListTaskSuppressions(tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"suppressions": items, "total": len(items)})
}

// POST /api/enterprise/tasks/{id}/suppressions/sync
func (s *Server) enterpriseSyncTaskSuppressions(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	type suppressionInput struct {
		Fingerprint string `json:"fingerprint"`
		RuleID      string `json:"rule_id"`
		CWE         string `json:"cwe"`
		Reason      string `json:"reason"`
		ApprovedBy  string `json:"approved_by"`
		ExpiresAt   string `json:"expires_at"`
	}
	var req struct {
		RepoPath string             `json:"repo_path"`
		Entries  []suppressionInput `json:"entries"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	entries := req.Entries
	sourceLabel := "inline"
	if len(entries) == 0 && strings.TrimSpace(req.RepoPath) != "" {
		confinedRepo, cerr := confineEnterprisePath(req.RepoPath)
		if cerr != nil {
			writeErr(w, 403, cerr.Error())
			return
		}
		candidates := []string{
			filepath.Join(confinedRepo, ".malaria-suppressions.json"),
			filepath.Join(confinedRepo, ".0security-suppressions.json"),
			confinedRepo,
		}
		var raw []byte
		for _, p := range candidates {
			fi, err := os.Stat(p)
			if err == nil && !fi.IsDir() {
				if data, rerr := os.ReadFile(p); rerr == nil {
					raw = data
					sourceLabel = p
					break
				}
			}
		}
		if len(raw) == 0 {
			writeErr(w, 404, "no .malaria-suppressions.json file found at repo_path")
			return
		}
		var doc struct {
			Suppressions []suppressionInput `json:"suppressions"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Suppressions) == 0 {
			// Also accept top-level JSON array
			if err2 := json.Unmarshal(raw, &entries); err2 != nil {
				writeErr(w, 400, "invalid suppression JSON format")
				return
			}
		} else {
			entries = doc.Suppressions
		}
	}

	now := time.Now().UTC()
	var parsed []db.CommittedSuppression
	activeCnt, expiredCnt, rejectedCnt := 0, 0, 0
	for _, e := range entries {
		// Governance rule: committed suppressions MUST state both reason and approver.
		if strings.TrimSpace(e.Reason) == "" || strings.TrimSpace(e.ApprovedBy) == "" {
			rejectedCnt++
			continue
		}
		status := "active"
		var expPtr *time.Time
		if strings.TrimSpace(e.ExpiresAt) != "" {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(e.ExpiresAt)); err == nil {
				expPtr = &t
				if t.Before(now) {
					status = "expired"
				}
			} else if t2, err2 := time.Parse("2006-01-02", strings.TrimSpace(e.ExpiresAt)); err2 == nil {
				expPtr = &t2
				if t2.Before(now) {
					status = "expired"
				}
			}
		}
		if status == "active" {
			activeCnt++
		} else {
			expiredCnt++
		}
		parsed = append(parsed, db.CommittedSuppression{
			TaskID:      tid,
			RepoPath:    sourceLabel,
			Fingerprint: strings.TrimSpace(e.Fingerprint),
			RuleID:      strings.TrimSpace(e.RuleID),
			CWE:         strings.ToUpper(strings.TrimSpace(e.CWE)),
			Reason:      strings.TrimSpace(e.Reason),
			ApprovedBy:  strings.TrimSpace(e.ApprovedBy),
			ExpiresAt:   expPtr,
			Status:      status,
		})
	}

	if err := s.m.pg.ReplaceTaskSuppressions(tid, parsed); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "suppressions.sync", "success", r.RemoteAddr,
		fmt.Sprintf("Synced committed suppressions for task #%d (active=%d expired=%d rejected=%d)", tid, activeCnt, expiredCnt, rejectedCnt),
		map[string]any{"task_id": tid, "source": sourceLabel, "active": activeCnt, "expired": expiredCnt})

	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"source":       sourceLabel,
		"active":       activeCnt,
		"expired":      expiredCnt,
		"rejected":     rejectedCnt,
		"suppressions": parsed,
	})
}

// --- Continuous Git PR / Webhook Sentinels (GitHub / GitLab / Bitbucket) ---

// GET /api/enterprise/sentinels
func (s *Server) enterpriseListSentinels(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	repos, err := s.m.pg.ListSentinelRepos(true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	events, _ := s.m.pg.ListSentinelEvents(30)
	writeJSON(w, 200, map[string]any{"sentinels": repos, "events": events})
}

// POST /api/enterprise/sentinels
func (s *Server) enterpriseSaveSentinel(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req db.SentinelRepo
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "sentinel name is required")
		return
	}
	if strings.TrimSpace(req.LocalPath) != "" {
		confined, cerr := confineEnterprisePath(req.LocalPath)
		if cerr != nil {
			writeErr(w, 403, cerr.Error())
			return
		}
		req.LocalPath = confined
	}
	// Auto-fix PR opening is not implemented; force false so stored config stays honest.
	req.AutoFixPR = false
	saved, err := s.m.pg.SaveSentinelRepo(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if saved.WebhookSecret != "" {
		saved.WebhookSecret = "********"
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "sentinel", "sentinel.save", "success", r.RemoteAddr,
		fmt.Sprintf("Configured Git PR Sentinel %q (%s, auto_fix_pr=%v)", saved.Name, saved.Provider, saved.AutoFixPR),
		map[string]any{"sentinel_id": saved.ID, "provider": saved.Provider})
	writeJSON(w, 200, map[string]any{"ok": true, "sentinel": saved})
}

// DELETE /api/enterprise/sentinels/{id}
func (s *Server) enterpriseDeleteSentinel(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid sentinel id")
		return
	}
	if err := s.m.pg.DeleteSentinelRepo(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// verifyWebhookHMAC validates GitHub/Bitbucket HMAC-SHA256 or GitLab shared token in constant time.
func verifyWebhookSignature(provider, secret string, body []byte, r *http.Request) bool {
	if strings.TrimSpace(secret) == "" {
		return false // Fail closed: unsigned webhooks are never accepted
	}
	if strings.EqualFold(provider, "gitlab") {
		got := r.Header.Get("X-Gitlab-Token")
		return hmac.Equal([]byte(got), []byte(secret))
	}
	sigHeader := r.Header.Get("X-Hub-Signature-256")
	if sigHeader == "" {
		sigHeader = r.Header.Get("X-Hub-Signature")
	}
	sigHex := strings.TrimPrefix(strings.TrimSpace(sigHeader), "sha256=")
	if sigHex == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(strings.ToLower(sigHex)), []byte(expected))
}

// POST /api/enterprise/sentinels/webhook?sentinel_id=<id>
// Public webhook receiver authenticated strictly via per-sentinel HMAC-SHA256 / GitLab token.
func (s *Server) enterpriseSentinelWebhook(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	sid, _ := strconv.ParseInt(r.URL.Query().Get("sentinel_id"), 10, 64)
	if sid <= 0 {
		writeErr(w, 400, "sentinel_id query parameter is required")
		return
	}
	repos, err := s.m.pg.ListSentinelRepos(false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var target *db.SentinelRepo
	for i := range repos {
		if repos[i].ID == sid {
			target = &repos[i]
			break
		}
	}
	if target == nil || !target.Enabled {
		writeErr(w, 404, "sentinel not found or disabled")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !verifyWebhookSignature(target.Provider, target.WebhookSecret, body, r) {
		_, _ = s.m.pg.AppendLedgerEntry("webhook", "system", "sentinel", "webhook.auth_fail", "denied", r.RemoteAddr,
			fmt.Sprintf("Rejected unsigned/invalid HMAC webhook for sentinel #%d", target.ID), nil)
		writeErr(w, 401, "invalid webhook signature")
		return
	}

	var payload struct {
		Action      string   `json:"action"`
		Number      any      `json:"number"`
		After       string   `json:"after"`
		Changed     []string `json:"changed_files"`
		Commits     []struct {
			Added    []string `json:"added"`
			Modified []string `json:"modified"`
		} `json:"commits"`
		PullRequest struct {
			Number int `json:"number"`
			Head   struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	_ = json.Unmarshal(body, &payload)

	changed := append([]string(nil), payload.Changed...)
	seenCh := map[string]bool{}
	for _, f := range changed {
		seenCh[f] = true
	}
	for _, cm := range payload.Commits {
		for _, f := range append(cm.Added, cm.Modified...) {
			if f != "" && !seenCh[f] {
				seenCh[f] = true
				changed = append(changed, f)
			}
		}
	}

	prNum := ""
	if payload.PullRequest.Number > 0 {
		prNum = strconv.Itoa(payload.PullRequest.Number)
	} else if payload.Number != nil {
		prNum = fmt.Sprintf("%v", payload.Number)
	}
	sha := payload.PullRequest.Head.SHA
	if sha == "" {
		sha = payload.After
	}

	ev, err := s.executeSentinelReview(*target, "pull_request", prNum, sha, changed, r.RemoteAddr)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "event": ev})
}

// POST /api/enterprise/sentinels/{id}/trigger (JWT-authenticated manual trigger from UI)
func (s *Server) enterpriseTriggerSentinel(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "task:write") {
		return
	}
	sid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if sid <= 0 {
		writeErr(w, 400, "invalid sentinel id")
		return
	}
	var req struct {
		PRNumber     string   `json:"pr_number"`
		CommitSHA    string   `json:"commit_sha"`
		ChangedFiles []string `json:"changed_files"`
	}
	_ = decode(r, &req)

	repos, err := s.m.pg.ListSentinelRepos(false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var target *db.SentinelRepo
	for i := range repos {
		if repos[i].ID == sid {
			target = &repos[i]
			break
		}
	}
	if target == nil {
		writeErr(w, 404, "sentinel not found")
		return
	}
	ev, err := s.executeSentinelReview(*target, "manual_pr_review", req.PRNumber, req.CommitSHA, req.ChangedFiles, r.RemoteAddr)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "event": ev})
}

func (s *Server) executeSentinelReview(repo db.SentinelRepo, evType, prNum, sha string, changedFiles []string, remoteIP string) (db.SentinelEvent, error) {
	findingsCnt := 0
	maxSev := 0
	var notes []string

	if strings.TrimSpace(repo.LocalPath) != "" {
		if confined, cerr := confineEnterprisePath(repo.LocalPath); cerr == nil {
			if fi, err := os.Stat(confined); err == nil && fi.IsDir() {
				// Always index the FULL repository so cross-file call-graph traces remain intact,
				// then scope reporting to changedFiles when provided by the webhook payload.
				changedSet := map[string]bool{}
				for _, cf := range changedFiles {
					changedSet[filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(cf), "./"))] = true
				}
				idx := quickscan.BuildCodeIndex(confined, nil)
				if idx != nil {
					scopedTraces := 0
					for _, tr := range idx.Traces {
						if tr.Sanitized {
							continue
						}
						if len(changedSet) > 0 && !changedSet[filepath.ToSlash(tr.SinkFile)] {
							continue
						}
						scopedTraces++
						findingsCnt++
						if maxSev < 3 {
							maxSev = 3
						}
					}
					notes = append(notes, fmt.Sprintf("code-index: %d files, %d traces (%d matching scope)", idx.FilesIndexed, len(idx.Traces), scopedTraces))
				}
				ms := quickscan.ScanAIModelAndAgentSupplyChain(confined)
				findingsCnt += len(ms.Findings)
				for _, f := range ms.Findings {
					if r := severityRank(f.Severity); r > maxSev {
						maxSev = r
					}
				}
				if ms.ModelFiles+ms.AgentConfigs > 0 {
					notes = append(notes, fmt.Sprintf("modelscan: %d findings", len(ms.Findings)))
				}
			}
		}
	}

	// Evaluate against active Central Policy
	verdict := "pass"
	threshold := 3 // default high
	if pol, _ := s.m.pg.GetActiveCentralPolicy(); pol != nil {
		if r := severityRank(pol.FailOnSeverity); r > 0 {
			threshold = r
		}
	}
	if findingsCnt > 0 {
		if maxSev >= threshold {
			verdict = "block"
		} else {
			verdict = "warn"
		}
	}
	if len(notes) == 0 {
		notes = append(notes, "recorded webhook review event (configure local_path for diff-scoped static analysis)")
	}

	ev, err := s.m.pg.InsertSentinelEvent(db.SentinelEvent{
		SentinelID:    repo.ID,
		EventType:     evType,
		PRNumber:      prNum,
		CommitSHA:     sha,
		ChangedFiles:  changedFiles,
		FindingsCount: findingsCnt,
		Verdict:       verdict,
		Summary:       strings.Join(notes, " | "),
	})
	if err != nil {
		return ev, err
	}
	_, _ = s.m.pg.AppendLedgerEntry("sentinel", "agent", "sentinel", "pr.review", verdict, remoteIP,
		fmt.Sprintf("Sentinel %q PR #%s review verdict=%s (findings=%d)", repo.Name, prNum, verdict, findingsCnt),
		map[string]any{"sentinel_id": repo.ID, "pr": prNum, "verdict": verdict, "findings": findingsCnt})
	return ev, nil
}

// --- Ticket & Security Alerts Sync (Jira / GitHub / Bitbucket) ---

type TicketSyncConfig struct {
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider"` // jira | github | bitbucket
	BaseURL     string `json:"base_url"` // e.g. https://org.atlassian.net or https://api.github.com
	ProjectKey  string `json:"project_key"` // Jira project key OR GitHub owner/repo OR Bitbucket workspace/repo
	Email       string `json:"email,omitempty"`
	Token       string `json:"token,omitempty"`
	MinSeverity string `json:"min_severity"` // critical | high | medium
}

const ticketSettingKey = "enterprise_ticket_sync_config_v1"

// GET /api/enterprise/tickets/config
func (s *Server) enterpriseGetTicketConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:read") {
		return
	}
	var cfg TicketSyncConfig
	if raw, ok, _ := s.m.pg.GetSetting(ticketSettingKey); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Provider == "" {
		cfg.Provider = "jira"
	}
	if cfg.MinSeverity == "" {
		cfg.MinSeverity = "high"
	}
	masked := cfg
	if strings.TrimSpace(masked.Token) != "" {
		masked.Token = "********"
	}
	writeJSON(w, 200, map[string]any{"config": masked})
}

// POST /api/enterprise/tickets/config
func (s *Server) enterpriseSaveTicketConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "config:write") {
		return
	}
	var req TicketSyncConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Token == "********" {
		if raw, ok, _ := s.m.pg.GetSetting(ticketSettingKey); ok && raw != "" {
			var prev TicketSyncConfig
			if json.Unmarshal([]byte(raw), &prev) == nil {
				req.Token = prev.Token
			}
		}
	}
	if req.Provider == "" {
		req.Provider = "jira"
	}
	if req.MinSeverity == "" {
		req.MinSeverity = "high"
	}
	raw, _ := json.Marshal(req)
	if err := s.m.pg.SetSetting(ticketSettingKey, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "governance", "tickets.config.save", "success", r.RemoteAddr,
		fmt.Sprintf("Saved ticket sync config (provider=%s project=%s enabled=%v)", req.Provider, req.ProjectKey, req.Enabled), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/enterprise/tasks/{id}/tickets/sync
func (s *Server) enterpriseSyncTaskTickets(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		DryRun bool `json:"dry_run"`
	}
	_ = decode(r, &req)

	var cfg TicketSyncConfig
	if raw, ok, _ := s.m.pg.GetSetting(ticketSettingKey); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.Provider == "" {
		cfg.Provider = "jira"
	}
	minRank := severityRank(cfg.MinSeverity)
	if minRank == 0 {
		minRank = 3 // high
	}

	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, 1, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	existing, _ := s.m.pg.ListTicketSyncRecords(tid)
	alreadySynced := map[int64]bool{}
	for _, ex := range existing {
		if ex.Status == "synced" {
			alreadySynced[ex.FindingID] = true
		}
	}

	dryRun := req.DryRun || !cfg.Enabled || strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.ProjectKey) == ""
	var created []db.TicketSyncRecord

	for _, f := range findings {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingFixed {
			continue
		}
		if severityRank(f.Severity) < minRank || alreadySynced[f.ID] {
			continue
		}
		title := fmt.Sprintf("[Malaria][%s] %s", strings.ToUpper(f.Severity), f.Name)
		desc := fmt.Sprintf("Task #%d · Finding #%d\nSeverity: %s\nClass: %s\n\nSummary:\n%s\n\nEvidence:\n%s",
			tid, f.ID, f.Severity, f.VulnClass, f.Summary, f.Evidence)

		if dryRun {
			rec := db.TicketSyncRecord{
				TaskID:      tid,
				FindingID:   f.ID,
				Provider:    cfg.Provider,
				ExternalKey: fmt.Sprintf("DRYRUN-%d", f.ID),
				Status:      "dry_run",
				Detail:      title,
			}
			created = append(created, rec)
			continue
		}

		extKey, extURL, serr := pushSingleTicket(r.Context(), cfg, title, desc)
		st := "synced"
		det := "created"
		if serr != nil {
			st = "error"
			det = serr.Error()
		}
		saved, _ := s.m.pg.InsertTicketSyncRecord(db.TicketSyncRecord{
			TaskID:      tid,
			FindingID:   f.ID,
			Provider:    cfg.Provider,
			ExternalKey: extKey,
			ExternalURL: extURL,
			Status:      st,
			Detail:      det,
		})
		created = append(created, saved)
		if len(created) >= 25 {
			break
		}
	}

	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"dry_run":  dryRun,
		"provider": cfg.Provider,
		"synced":   len(created),
		"records":  created,
	})
}

func pushSingleTicket(ctx context.Context, cfg TicketSyncConfig, title, desc string) (key, url string, err error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	client := &http.Client{Timeout: 12 * time.Second}

	switch strings.ToLower(cfg.Provider) {
	case "github":
		endpoint := fmt.Sprintf("%s/repos/%s/issues", base, strings.Trim(cfg.ProjectKey, "/"))
		body, _ := json.Marshal(map[string]any{
			"title":  title,
			"body":   desc,
			"labels": []string{"security", "project-malaria"},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		resp, derr := client.Do(req)
		if derr != nil {
			return "", "", derr
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		if resp.StatusCode >= 300 {
			return "", "", fmt.Errorf("GitHub HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var out struct {
			Number  int    `json:"number"`
			HTMLURL string `json:"html_url"`
		}
		_ = json.Unmarshal(raw, &out)
		return fmt.Sprintf("#%d", out.Number), out.HTMLURL, nil

	case "bitbucket":
		// Bitbucket Cloud REST API 2.0 Issues endpoint (project_key = workspace/repo_slug)
		endpoint := fmt.Sprintf("%s/2.0/repositories/%s/issues", base, strings.Trim(cfg.ProjectKey, "/"))
		body, _ := json.Marshal(map[string]any{
			"title":    title,
			"kind":     "bug",
			"priority": "major",
			"content":  map[string]string{"raw": desc},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cfg.Email != "" {
			basic := base64.StdEncoding.EncodeToString([]byte(cfg.Email + ":" + cfg.Token))
			req.Header.Set("Authorization", "Basic "+basic)
		} else if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return "", "", derr
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		if resp.StatusCode >= 300 {
			return "", "", fmt.Errorf("Bitbucket HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var out struct {
			ID    int `json:"id"`
			Links struct {
				HTML struct {
					Href string `json:"href"`
				} `json:"html"`
			} `json:"links"`
		}
		_ = json.Unmarshal(raw, &out)
		return fmt.Sprintf("BB-%d", out.ID), out.Links.HTML.Href, nil

	default: // Jira REST API v3
		endpoint := fmt.Sprintf("%s/rest/api/3/issue", base)
		body, _ := json.Marshal(map[string]any{
			"fields": map[string]any{
				"project":   map[string]string{"key": cfg.ProjectKey},
				"summary":   title,
				"issuetype": map[string]string{"name": "Bug"},
				"description": map[string]any{
					"type":    "doc",
					"version": 1,
					"content": []map[string]any{{
						"type":    "paragraph",
						"content": []map[string]any{{"type": "text", "text": desc}},
					}},
				},
			},
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cfg.Email != "" {
			basic := base64.StdEncoding.EncodeToString([]byte(cfg.Email + ":" + cfg.Token))
			req.Header.Set("Authorization", "Basic "+basic)
		} else if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return "", "", derr
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		if resp.StatusCode >= 300 {
			return "", "", fmt.Errorf("Jira HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var out struct {
			Key string `json:"key"`
		}
		_ = json.Unmarshal(raw, &out)
		return out.Key, fmt.Sprintf("%s/browse/%s", base, out.Key), nil
	}
}
