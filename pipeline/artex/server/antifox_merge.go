package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// =============================================================================
// AntiFox-Merged Server Handlers & Core/MCP Tools
//   1. Multi-User RBAC + Permission Matrix + Audit Trail
//   2. Project Docs Upload (PDF/DOCX/MD/YAML) + 2-Tier Knowledge RAG (pgvector)
//   3. Kill-Chain Step-by-Step Findings + Auto-Enrich on Confirm
//   4. Global Egress Proxy Connectivity Test + Per-Task Egress Policy
// =============================================================================

func (s *Server) requestActor(r *http.Request) string {
	sub := strings.TrimSpace(s.approver(r))
	if sub == "" {
		return "ARTEX"
	}
	return sub
}

func (s *Server) audit(r *http.Request, category, action, result, message string, detail map[string]any) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	actor := "system"
	ip := ""
	if r != nil {
		actor = s.requestActor(r)
		ip = clientIP(r, s.trustedProxies)
	}
	s.m.pg.RecordAudit(actor, category, action, result, ip, message, detail)
}

func (s *Server) requirePerm(w http.ResponseWriter, r *http.Request, perm string) bool {
	if s.pg(w) == nil {
		return false
	}
	acc := s.m.pg.ResolveRBACAccess(s.requestActor(r))
	if acc.IsAdmin || acc.Permissions[perm] {
		return true
	}
	s.audit(r, "rbac", "permission_denied", "denied", fmt.Sprintf("Missing permission %s on %s %s", perm, r.Method, r.URL.Path), nil)
	writeErr(w, 403, "Forbidden: missing permission "+perm)
	return false
}

// --- 1. RBAC & Audit Log Handlers ---

func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tok := extractToken(r)
	id, ok := s.identityForToken(tok)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	acc := s.m.pg.ResolveRBACAccess(id.Username)
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"username": id.Username,
		"role":     id.Role,
		"builtin":  id.isBuiltinAdmin(),
		"access":   acc,
	})
}

func (s *Server) rbacPermissions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "permissions": db.RBACPermissionCatalog})
}

func (s *Server) rbacListRoles(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:read") {
		return
	}
	roles, err := s.m.pg.ListRBACRoles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "roles": roles, "permissions": db.RBACPermissionCatalog})
}

func (s *Server) rbacSaveRole(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	var req db.RBACRole
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := s.m.pg.SaveRBACRole(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "rbac", "save_role", "success", fmt.Sprintf("Saved role %q (%d perms)", saved.Name, len(saved.Permissions)), map[string]any{"role_id": saved.ID})
	writeJSON(w, 200, map[string]any{"ok": true, "role": saved})
}

func (s *Server) rbacDeleteRole(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.m.pg.DeleteRBACRole(id); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "rbac", "delete_role", "success", "Deleted role "+id, map[string]any{"role_id": id})
	writeJSON(w, 200, map[string]any{"ok": true, "deleted_id": id})
}

func (s *Server) rbacListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:read") {
		return
	}
	users, err := s.m.pg.ListRBACUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "users": users})
}

func (s *Server) rbacCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	var req struct {
		Username    string   `json:"username"`
		DisplayName string   `json:"display_name"`
		Password    string   `json:"password"`
		RoleIDs     []string `json:"role_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	u, err := s.m.pg.CreateRBACUser(req.Username, req.DisplayName, req.Password, req.RoleIDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "rbac", "create_user", "success", fmt.Sprintf("Created user %q", u.Username), map[string]any{"user_id": u.ID, "roles": u.RoleNames})
	writeJSON(w, 201, map[string]any{"ok": true, "user": u})
}

func (s *Server) rbacUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		DisplayName *string  `json:"display_name"`
		Enabled     *bool    `json:"enabled"`
		Password    *string  `json:"password"`
		RoleIDs     []string `json:"role_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.m.pg.UpdateRBACUser(uid, req.DisplayName, req.Enabled, req.Password, req.RoleIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "rbac", "update_user", "success", "Updated user "+uid, map[string]any{"user_id": uid})
	writeJSON(w, 200, map[string]any{"ok": true, "user_id": uid})
}

func (s *Server) rbacDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "rbac:write") {
		return
	}
	uid := strings.TrimSpace(r.PathValue("id"))
	if err := s.m.pg.DeleteRBACUser(uid); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "rbac", "delete_user", "success", "Deleted user "+uid, map[string]any{"user_id": uid})
	writeJSON(w, 200, map[string]any{"ok": true, "deleted_id": uid})
}

func (s *Server) enterpriseListAuditLogs(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "audit:read") {
		return
	}
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	actor := strings.TrimSpace(r.URL.Query().Get("actor"))
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	logs, total, err := s.m.pg.ListAuditLogs(cat, actor, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "total": total, "logs": logs})
}

// --- 2. Project Docs & 2-Tier Knowledge Base RAG Handlers + MCP Tool ---

func (s *Server) enterpriseListKnowledgeDocs(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tid := int64(atoiDefault(r.URL.Query().Get("task_id"), 0))
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))
	includeGlobal := scope != "task"
	if scope == "global" {
		tid = 0
	}
	docs, err := s.m.pg.ListProjectDocs(tid, includeGlobal)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "docs": docs, "count": len(docs)})
}

func (s *Server) extractDocViaControlPlane(filename, contentB64 string) (string, error) {
	body, _ := json.Marshal(map[string]any{"filename": filename, "content_b64": contentB64})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webIntelBaseURL()+"/extract-doc", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var env struct {
		OK    bool   `json:"ok"`
		Text  string `json:"text"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return "", err
	}
	if !env.OK {
		return "", fmt.Errorf("%s", env.Error)
	}
	return env.Text, nil
}

func (s *Server) enterpriseUploadKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "knowledge:write") {
		return
	}
	var req struct {
		TaskID             int64  `json:"task_id"`
		Title              string `json:"title"`
		Filename           string `json:"filename"`
		DocKind            string `json:"doc_kind"`
		Content            string `json:"content"`
		ContentB64         string `json:"content_b64"`
		InjectSystemPrompt *bool  `json:"inject_system_prompt"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	text := strings.TrimSpace(req.Content)
	if text == "" && strings.TrimSpace(req.ContentB64) != "" {
		extracted, err := s.extractDocViaControlPlane(req.Filename, req.ContentB64)
		if err != nil {
			writeErr(w, 400, "Failed to extract text from uploaded file: "+err.Error())
			return
		}
		text = extracted
	}
	if text == "" {
		writeErr(w, 400, "Document text content is empty")
		return
	}
	var tidPtr *int64
	if req.TaskID > 0 {
		v := req.TaskID
		tidPtr = &v
	}
	inject := true
	if req.InjectSystemPrompt != nil {
		inject = *req.InjectSystemPrompt
	}
	doc, err := s.m.pg.SaveProjectDoc(tidPtr, req.Title, req.Filename, req.DocKind, text, inject)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.audit(r, "knowledge", "upload_doc", "success", fmt.Sprintf("Uploaded %s doc %q (%d chunks)", doc.Scope, doc.Title, doc.ChunkCount), map[string]any{"doc_id": doc.ID, "task_id": req.TaskID})
	writeJSON(w, 201, map[string]any{"ok": true, "doc": doc})
}

func (s *Server) enterpriseDeleteKnowledgeDoc(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "knowledge:write") {
		return
	}
	id := parsePathTaskID(r)
	if id <= 0 {
		writeErr(w, 400, "invalid doc id")
		return
	}
	if err := s.m.pg.DeleteProjectDoc(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.audit(r, "knowledge", "delete_doc", "success", fmt.Sprintf("Deleted knowledge doc #%d", id), map[string]any{"doc_id": id})
	writeJSON(w, 200, map[string]any{"ok": true, "deleted_id": id})
}

func (s *Server) enterpriseSearchKnowledge(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	tid := int64(atoiDefault(r.URL.Query().Get("task_id"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 6)
	hits, err := s.m.pg.SearchProjectKnowledge(q, tid, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "query": q, "hits": hits, "count": len(hits)})
}

func (s *Server) toolSearchProjectKnowledge() actool.CoreTool {
	return roTool(
		"search_project_knowledge",
		"Semantically search Project-Malaria's 2-Tier Knowledge Base RAG (Global + Per-Task uploaded Project Docs such as Scope/RoE PDFs, authorization letters, architecture docs, credentials, and scoring rules).",
		objSchema(map[string]any{
			"query":   strParam("question, scope constraint, domain, credential hint, or rule to search"),
			"task_id": strParam("optional ARTEX task id (defaults to active task; searches both task docs and global KB)"),
			"limit":   map[string]any{"type": "integer", "description": "max chunks returned (default 6)"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("PostgreSQL unavailable"), nil
			}
			var a struct {
				Query  string          `json:"query"`
				TaskID json.RawMessage `json:"task_id"`
				Limit  int             `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			hits, err := s.m.pg.SearchProjectKnowledge(a.Query, tid, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "task_id": tid, "count": len(hits), "hits": hits})
		},
	)
}

func (s *Server) buildProjectDocsBriefingForTask(taskID int64) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	docs := s.m.pg.GetTaskPromptDocs(taskID)
	if len(docs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("[PROJECT DOCS & ENGAGEMENT KNOWLEDGE — MANDATORY CONTEXT (SCOPE / ROE / RULES)]\n")
	for _, d := range docs {
		excerpt := strings.TrimSpace(d.Content)
		if len(excerpt) > 1200 {
			excerpt = excerpt[:1200] + "…"
		}
		fmt.Fprintf(&sb, "- [%s · %s] %s:\n  %s\n", strings.ToUpper(d.Scope), d.DocKind, d.Title, strings.ReplaceAll(excerpt, "\n", "\n  "))
	}
	sb.WriteString("(Use MCP tool `search_project_knowledge` to retrieve full chunks from large uploaded documents.)")
	return strings.TrimSpace(sb.String())
}

// --- 3. Kill-Chain Step-by-Step Findings + Confirm-to-Enrich ---

func (s *Server) enterpriseGetFindingKillChain(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	fid := parsePathTaskID(r)
	if fid <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	steps, err := s.m.pg.GetFindingKillSteps(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	autoSynthesized := false
	if len(steps) == 0 {
		steps = s.m.pg.BuildAutoKillStepsFromTraffic(fid)
		autoSynthesized = len(steps) > 0
	}
	enr, _ := s.m.pg.GetFindingEnrichment(fid)
	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"finding_id":       fid,
		"auto_synthesized": autoSynthesized,
		"steps":            steps,
		"enrichment":       enr,
	})
}

func (s *Server) enterpriseSaveFindingKillChain(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	fid := parsePathTaskID(r)
	if fid <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	var req struct {
		Steps      []db.FindingKillStep  `json:"steps"`
		Enrichment *db.FindingEnrichment `json:"enrichment"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Steps != nil {
		if err := s.m.pg.ReplaceFindingKillSteps(fid, req.Steps); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Enrichment != nil {
		req.Enrichment.FindingID = fid
		if _, err := s.m.pg.SaveFindingEnrichment(*req.Enrichment); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	steps, _ := s.m.pg.GetFindingKillSteps(fid)
	enr, _ := s.m.pg.GetFindingEnrichment(fid)
	s.audit(r, "finding", "save_kill_chain", "success", fmt.Sprintf("Updated kill-chain (%d steps) for finding #%d", len(steps), fid), map[string]any{"finding_id": fid})
	writeJSON(w, 200, map[string]any{"ok": true, "finding_id": fid, "steps": steps, "enrichment": enr})
}

func (s *Server) runEnrichFinding(findingID int64, actor string) ([]db.FindingKillStep, *db.FindingEnrichment, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, nil, fmt.Errorf("db unavailable")
	}
	body, _ := json.Marshal(map[string]any{"finding_id": findingID})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webIntelBaseURL()+"/enrich-finding", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	var env struct {
		OK         bool                 `json:"ok"`
		Error      string               `json:"error"`
		Steps      []db.FindingKillStep `json:"steps"`
		Enrichment db.FindingEnrichment `json:"enrichment"`
	}
	raw, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, nil, fmt.Errorf("bad enrich response: %w", err)
	}
	if !env.OK {
		return nil, nil, fmt.Errorf("%s", env.Error)
	}
	if len(env.Steps) > 0 {
		_ = s.m.pg.ReplaceFindingKillSteps(findingID, env.Steps)
	}
	env.Enrichment.FindingID = findingID
	if env.Enrichment.EnrichedBy == "" {
		env.Enrichment.EnrichedBy = actor
	}
	savedEnr, err := s.m.pg.SaveFindingEnrichment(env.Enrichment)
	if err != nil {
		return nil, nil, err
	}
	steps, _ := s.m.pg.GetFindingKillSteps(findingID)
	return steps, savedEnr, nil
}

func (s *Server) enterpriseEnrichFinding(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	fid := parsePathTaskID(r)
	if fid <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	steps, enr, err := s.runEnrichFinding(fid, s.requestActor(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.audit(r, "finding", "enrich_kill_chain", "success", fmt.Sprintf("Auto-enriched finding #%d (%d steps, CVSS %.1f)", fid, len(steps), enr.CVSSScore), map[string]any{"finding_id": fid})
	writeJSON(w, 200, map[string]any{"ok": true, "finding_id": fid, "steps": steps, "enrichment": enr})
}

func (s *Server) triggerAutoEnrichFindingAsync(findingID int64, actor string) {
	if findingID <= 0 {
		return
	}
	go func() {
		if _, _, err := s.runEnrichFinding(findingID, actor); err != nil {
			log.Printf("[antifox-merge] auto-enrich finding #%d: %v", findingID, err)
		}
	}()
}

// --- 4. Global Egress Proxy Test & Per-Task Egress Policy ---

func (s *Server) enterpriseTestEgressProxy(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "proxy:write") {
		return
	}
	var req struct {
		ProxyURL string `json:"proxy_url"`
	}
	_ = decode(r, &req)
	proxyURL := strings.TrimSpace(req.ProxyURL)
	if proxyURL == "" && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("global_proxy"); ok {
			proxyURL = strings.TrimSpace(v)
		}
	}
	body, _ := json.Marshal(map[string]any{"proxy_url": proxyURL})
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, webIntelBaseURL()+"/egress-test", bytes.NewReader(body))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(httpReq)
	if err != nil {
		writeErr(w, 502, "egress test service unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	s.audit(r, "network", "test_egress_proxy", "success", "Tested egress proxy connectivity", map[string]any{"proxy_configured": proxyURL != ""})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}

func (s *Server) enterpriseGetTaskEgressPolicy(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	pol := s.m.pg.GetTaskEgressPolicy(tid)
	globalProxy, _, _ := s.m.pg.GetSetting("global_proxy")
	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"policy":       pol,
		"global_proxy": strings.TrimSpace(globalProxy),
	})
}

func (s *Server) enterpriseSetTaskEgressPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "task:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req struct {
		EgressMode     string `json:"egress_mode"`
		CustomProxyURL string `json:"custom_proxy_url"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pol, err := s.m.pg.SetTaskEgressPolicy(tid, req.EgressMode, req.CustomProxyURL)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.audit(r, "network", "set_task_egress", "success", fmt.Sprintf("Task #%d egress mode -> %s", tid, pol.EgressMode), map[string]any{"task_id": tid, "mode": pol.EgressMode})
	writeJSON(w, 200, map[string]any{"ok": true, "policy": pol})
}

func (s *Server) buildEgressProxyBriefingForTask(taskID int64) string {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return ""
	}
	pol := s.m.pg.GetTaskEgressPolicy(taskID)
	globalProxy, _, _ := s.m.pg.GetSetting("global_proxy")
	globalProxy = strings.TrimSpace(globalProxy)
	if pol.EgressMode == "direct" {
		return fmt.Sprintf("[EGRESS ROUTING — TASK #%d] Mode: DIRECT (bypass global egress proxy for outbound target probes).", taskID)
	}
	activeProxy := strings.TrimSpace(pol.CustomProxyURL)
	if activeProxy == "" {
		activeProxy = globalProxy
	}
	if activeProxy == "" {
		return ""
	}
	return fmt.Sprintf("[EGRESS ROUTING — TASK #%d] Mode: GLOBAL_PROXY (%s) — route outbound HTTP/tool traffic through configured egress proxy.", taskID, activeProxy)
}

// Helper for numeric ID parsing without duplicating imports
func parseInt64Safe(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}
