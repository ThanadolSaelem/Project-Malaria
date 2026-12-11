package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

func sandboxManagerBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("SANDBOX_MANAGER_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/sandboxes"
}

func webIntelBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("WEB_INTEL_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/web-intel"
}

func screenshotsBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("SCREENSHOTS_API_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/screenshots"
}

func observabilityBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("OBSERVABILITY_API_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/observability"
}

func complianceBaseURL() string {
	if u := strings.TrimSpace(os.Getenv("COMPLIANCE_API_URL")); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://host.docker.internal:8010/api/model-studio/compliance"
}

func logVectorStoreEventAsync(taskID int64, action, query, result, docType string, tags []string, initiator string) {
	if taskID <= 0 || strings.TrimSpace(query) == "" {
		return
	}
	go func() {
		payload, _ := json.Marshal(map[string]any{
			"task_id":   taskID,
			"action":    action,
			"query":     query,
			"result":    result,
			"doc_type":  docType,
			"tech_tags": tags,
			"initiator": initiator,
			"executor":  "pgvector",
		})
		reqCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, observabilityBaseURL()+"/vector-store/log", bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

func (s *Server) resolveToolTaskID(ctx context.Context, rawTaskID json.RawMessage) int64 {
	tid := parseProfileID(rawTaskID)
	if tid <= 0 {
		// Priority 1: task ID bound directly to this worker/planner/mainagent context.
		// Never let an in-flight task worker drift onto another task's global sharedContext.
		tid = intercept.TaskIDFromContext(ctx)
	}
	if tid <= 0 {
		if cid := intercept.ConvIDFromContext(ctx); cid > 0 && s.m != nil && s.m.pg != nil {
			if links, err := s.m.pg.ListConversationLinks(cid); err == nil {
				for _, l := range links {
					if l.TaskID != nil && *l.TaskID > 0 {
						tid = *l.TaskID
						break
					}
				}
			}
		}
	}
	if tid <= 0 {
		tid = s.loadSharedContext().TaskID
	}
	return tid
}

// --- 1. pgvector Semantic Playbook Memory Core Tools ---

func (s *Server) toolSearchPlaybookMemory() actool.CoreTool {
	return roTool(
		"search_playbook_memory",
		"Query Project-Malaria's pgvector Semantic Playbook Memory for previously verified exploitation techniques, WAF/CMS bypasses, and architectural patterns matching a target's tech stack (e.g. 'Laravel', 'WordPress', 'custom PHP PHPSESSID', 'JWT HMAC', 'IDOR') before testing from scratch.",
		objSchema(map[string]any{
			"query":     strParam("technology stack, CMS signature, endpoint behavior, or vulnerability class to search"),
			"tech_tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional canonical tech tags (e.g. ['laravel', 'php', 'wordpress', 'jwt'])"},
			"limit":     map[string]any{"type": "integer", "description": "max results (1-20, default 6)"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("PostgreSQL playbook store unavailable"), nil
			}
			var a struct {
				Query    string   `json:"query"`
				TechTags []string `json:"tech_tags"`
				Limit    int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items, err := s.m.pg.SearchSemanticPlaybooks(a.Query, a.TechTags, a.Limit)
			if err != nil {
				return actool.Errorf("playbook search failed: " + err.Error()), nil
			}
			if tid := s.resolveToolTaskID(ctx, nil); tid > 0 {
				var summary strings.Builder
				fmt.Fprintf(&summary, "Retrieved %d semantic playbook(s) from pgvector:\n", len(items))
				for i, it := range items {
					fmt.Fprintf(&summary, "%d. **%s** (`%s`, hits=%d)\n", i+1, it.Title, it.VulnClass, it.HitCount)
				}
				logVectorStoreEventAsync(tid, "retrieve", a.Query, summary.String(), "playbook", a.TechTags, "agent")
			}
			return jsonResult(map[string]any{
				"ok":          true,
				"total_store": s.m.pg.CountSemanticPlaybooks(),
				"count":       len(items),
				"playbooks":   items,
			})
		},
	)
}

func (s *Server) toolSavePlaybookMemory() actool.CoreTool {
	return wrTool(
		"save_playbook_memory",
		"Persist a verified exploitation technique, CMS/framework quirk, WAF bypass, or high-value tactical lesson into pgvector Semantic Playbook Memory so future missions on similar tech stacks retrieve it automatically.",
		objSchema(map[string]any{
			"title":         strParam("concise playbook title (e.g. 'Laravel XSRF + Custom Admin Route Enumeration')"),
			"playbook_text": strParam("actionable steps, verified behavior, safe payload pattern, or defensive quirk"),
			"vuln_class":    strParam("optional vulnerability class or CWE"),
			"tactic":        strParam("optional tactic category (e.g. 'Reconnaissance', 'Auth Bypass', 'WAF Evasion')"),
			"tech_tags":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional tech tags"},
			"task_id":       strParam("optional source task id"),
			"source_kind":   strParam("optional source kind (manual | crystallized_technique | rsi_lesson)"),
			"fingerprint":   strParam("optional stable deduplication fingerprint (e.g. tech_php-upload-waf-bypass)"),
			"skill_slug":    strParam("optional promoted learned-* skill slug to auto-enable across pentest agents"),
		}, "title", "playbook_text"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if s.m == nil || s.m.pg == nil {
				return actool.Errorf("PostgreSQL playbook store unavailable"), nil
			}
			var a struct {
				Title        string          `json:"title"`
				PlaybookText string          `json:"playbook_text"`
				VulnClass    string          `json:"vuln_class"`
				Tactic       string          `json:"tactic"`
				TechTags     []string        `json:"tech_tags"`
				TaskID       json.RawMessage `json:"task_id"`
				SourceKind   string          `json:"source_kind"`
				Fingerprint  string          `json:"fingerprint"`
				SkillSlug    string          `json:"skill_slug"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			var tidPtr *int64
			if tid > 0 {
				tidPtr = &tid
			}
			srcKind := strings.TrimSpace(a.SourceKind)
			if srcKind == "" {
				srcKind = "manual"
			}
			skillSlug := strings.TrimSpace(a.SkillSlug)
			saved, err := s.m.pg.UpsertSemanticPlaybook(db.SemanticPlaybook{
				Fingerprint:  strings.TrimSpace(a.Fingerprint),
				Title:        a.Title,
				PlaybookText: a.PlaybookText,
				VulnClass:    a.VulnClass,
				Tactic:       a.Tactic,
				TechTags:     a.TechTags,
				SourceKind:   srcKind,
				SourceTaskID: tidPtr,
				SkillSlug:    skillSlug,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			skillEnabled := false
			if strings.HasPrefix(skillSlug, "learned-") {
				if err := s.m.pg.EnableSkillForPentestAgents(skillSlug); err == nil {
					skillEnabled = true
				}
			}
			if tid > 0 {
				logVectorStoreEventAsync(tid, "store", a.Title, a.PlaybookText, srcKind, a.TechTags, "agent")
			}
			return jsonResult(map[string]any{"ok": true, "playbook": saved, "skill_enabled": skillEnabled})
		},
	)
}

// --- 2. Per-Task Isolated Ephemeral Kali Sandbox Core Tools ---

func (s *Server) toolSandboxExec() actool.CoreTool {
	return wrTool(
		"sandbox_exec",
		"Execute a shell command, custom exploit compilation (gcc/python3), temporary package install, or Kali tool (nmap, sqlmap, nuclei, ffuf, gobuster, nikto, hydra) inside an isolated, resource-capped per-task Kali Linux container (malaria-kali-task-<id>). Scratch files live in /sandbox without polluting the main platform container; shared /workspace is mounted read-only at /workspace.",
		objSchema(map[string]any{
			"command":     strParam("shell command to execute inside the isolated Kali task container"),
			"task_id":     strParam("optional ARTEX task id (defaults to current linked/active task)"),
			"timeout_sec": map[string]any{"type": "integer", "description": "command timeout in seconds (5-600, default 120)"},
			"workdir":     strParam("working directory inside container (default: /sandbox)"),
		}, "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Command    string          `json:"command"`
				TaskID     json.RawMessage `json:"task_id"`
				TimeoutSec int             `json:"timeout_sec"`
				Workdir    string          `json:"workdir"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			if tid <= 0 {
				tid = 1
			}
			if a.TimeoutSec <= 0 {
				a.TimeoutSec = 120
			}
			payload, _ := json.Marshal(map[string]any{
				"task_id":     tid,
				"command":     a.Command,
				"timeout_sec": a.TimeoutSec,
				"workdir":     a.Workdir,
			})
			httpTimeout := time.Duration(a.TimeoutSec+20) * time.Second
			reqCtx, cancel := context.WithTimeout(ctx, httpTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, sandboxManagerBaseURL()+"/exec", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			cl := &http.Client{Timeout: httpTimeout}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("sandbox manager unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) toolSandboxManage() actool.CoreTool {
	return wrTool(
		"sandbox_manage",
		"Check status, pre-spawn, or destroy a task's isolated ephemeral Kali Linux sandbox container (malaria-kali-task-<id>).",
		objSchema(map[string]any{
			"action":      strParam("status | spawn | destroy"),
			"task_id":     strParam("optional ARTEX task id (defaults to current linked/active task)"),
			"wipe_files":  map[string]any{"type": "boolean", "description": "for destroy: also delete /sandbox scratch files (default false)"},
			"ttl_minutes": map[string]any{"type": "integer", "description": "for spawn: idle auto-cleanup TTL in minutes (default 90)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action     string          `json:"action"`
				TaskID     json.RawMessage `json:"task_id"`
				WipeFiles  bool            `json:"wipe_files"`
				TTLMinutes int             `json:"ttl_minutes"`
			}
			_ = json.Unmarshal(in, &a)
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			if tid <= 0 {
				tid = 1
			}
			act := strings.ToLower(strings.TrimSpace(a.Action))
			reqCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cl := &http.Client{Timeout: 30 * time.Second}

			var req *http.Request
			var err error
			switch act {
			case "spawn":
				body, _ := json.Marshal(map[string]any{"task_id": tid, "ttl_minutes": a.TTLMinutes})
				req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, sandboxManagerBaseURL()+"/spawn", bytes.NewReader(body))
				if req != nil {
					req.Header.Set("Content-Type", "application/json")
				}
			case "destroy":
				body, _ := json.Marshal(map[string]any{"task_id": tid, "wipe_files": a.WipeFiles})
				req, err = http.NewRequestWithContext(reqCtx, http.MethodPost, sandboxManagerBaseURL()+"/destroy", bytes.NewReader(body))
				if req != nil {
					req.Header.Set("Content-Type", "application/json")
				}
			default:
				req, err = http.NewRequestWithContext(reqCtx, http.MethodGet, fmt.Sprintf("%s?task_id=%d", sandboxManagerBaseURL(), tid), nil)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("sandbox manager unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return actool.Text(string(raw)), nil
		},
	)
}

// buildPlaybookBriefingForTask retrieves top matching semantic playbooks for a task's
// discovered tech stack, target, and facts so agents immediately leverage past wins.
func (s *Server) buildPlaybookBriefingForTask(taskID int64, targetHint string) ([]db.SemanticPlaybook, string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, ""
	}
	var parts []string
	if targetHint != "" {
		parts = append(parts, targetHint)
	}
	if taskID > 0 {
		if t, ok := s.m.Task(fmt.Sprintf("%d", taskID)); ok && t != nil {
			parts = append(parts, t.Name, t.Description, t.Goal)
			if t.Store != nil {
				if facts, err := t.Store.ListByKind(db.KindFact, 6); err == nil {
					for _, f := range facts {
						parts = append(parts, string(f.Payload))
					}
				}
			}
		}
	}
	q := strings.TrimSpace(strings.Join(parts, " "))
	if q == "" {
		return nil, ""
	}
	items, err := s.m.pg.SearchSemanticPlaybooks(q, nil, 6)
	if err != nil || len(items) == 0 {
		return nil, ""
	}
	var filtered []db.SemanticPlaybook
	for _, it := range items {
		isReusable := it.SourceKind == "crystallized_technique" || it.SourceKind == "manual" || it.SourceKind == "rsi_lesson"
		if it.Similarity >= 0.16 && (it.SourceTaskID == nil || *it.SourceTaskID != taskID || isReusable) {
			filtered = append(filtered, it)
		}
	}
	if len(filtered) == 0 {
		filtered = items[:minInt(3, len(items))]
	}
	var sb strings.Builder
	sb.WriteString("[LEARNED TECHNIQUES & PGVECTOR SEMANTIC PLAYBOOK MEMORY — PROVEN TACTICS FROM PAST ENGAGEMENTS]\n")
	var hitIDs []int64
	var skillHints []string
	skillSeen := map[string]bool{}
	for i, p := range filtered {
		if i >= 4 {
			break
		}
		hitIDs = append(hitIDs, p.ID)
		txt := p.PlaybookText
		if len(txt) > 360 {
			txt = txt[:360] + "…"
		}
		skillNote := ""
		if p.SkillSlug != "" {
			skillNote = fmt.Sprintf(" | Skill: `%s`", p.SkillSlug)
			if !skillSeen[p.SkillSlug] {
				skillSeen[p.SkillSlug] = true
				skillHints = append(skillHints, p.SkillSlug)
			}
		}
		fmt.Fprintf(&sb, "- Playbook #%d (%d%% match | wins=%d | tags: %s%s): %s\n  %s\n",
			p.ID, int(p.Similarity*100), p.SuccessCount, strings.Join(p.TechTags, ","), skillNote, p.Title, strings.ReplaceAll(txt, "\n", " "))
	}
	if len(skillHints) > 0 {
		fmt.Fprintf(&sb, "- Action Rule: Call `Skill(name=\"%s\")` (or `search_playbook_memory`) to load the full step-by-step reusable verification & bypass pipeline before improvising from scratch.\n", skillHints[0])
	}
	if len(hitIDs) > 0 {
		go s.m.pg.RecordPlaybookHits(hitIDs)
	}
	return filtered, strings.TrimSpace(sb.String())
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- Enterprise REST Handlers for Playbook Memory ---

func (s *Server) enterpriseListPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	rawTid := strings.TrimSpace(r.URL.Query().Get("task_id"))
	tid := int64(0)
	if rawTid != "" {
		fmt.Sscanf(rawTid, "%d", &tid)
	}
	limit := 100
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		if parsed, err := strconv.Atoi(rawLim); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	if limit > 200 {
		limit = 200
	}
	if q == "" && tid > 0 {
		items, _ := s.buildPlaybookBriefingForTask(tid, "")
		if len(items) > 0 {
			writeJSON(w, 200, map[string]any{
				"ok":               true,
				"total_store":      s.m.pg.CountSemanticPlaybooks(),
				"playbooks":        items,
				"embedding_status": s.m.pg.GetNeuralEmbeddingStatus(),
			})
			return
		}
	}
	items, err := s.m.pg.SearchSemanticPlaybooks(q, nil, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"total_store":      s.m.pg.CountSemanticPlaybooks(),
		"playbooks":        items,
		"embedding_status": s.m.pg.GetNeuralEmbeddingStatus(),
	})
}

func (s *Server) enterpriseSavePlaybook(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req struct {
		Fingerprint  string   `json:"fingerprint"`
		Title        string   `json:"title"`
		PlaybookText string   `json:"playbook_text"`
		VulnClass    string   `json:"vuln_class"`
		Tactic       string   `json:"tactic"`
		TechTags     []string `json:"tech_tags"`
		SourceKind   string   `json:"source_kind"`
		TaskID       int64    `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var tidPtr *int64
	if req.TaskID > 0 {
		tidPtr = &req.TaskID
	}
	srcKind := strings.TrimSpace(req.SourceKind)
	if srcKind != "crystallized_technique" && srcKind != "manual" && srcKind != "rsi_lesson" {
		srcKind = "manual"
	}
	saved, err := s.m.pg.UpsertSemanticPlaybook(db.SemanticPlaybook{
		Fingerprint:  strings.TrimSpace(req.Fingerprint),
		Title:        req.Title,
		PlaybookText: req.PlaybookText,
		VulnClass:    req.VulnClass,
		Tactic:       req.Tactic,
		TechTags:     req.TechTags,
		SourceKind:   srcKind,
		SourceTaskID: tidPtr,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"playbook":    saved,
		"total_store": s.m.pg.CountSemanticPlaybooks(),
	})
}

func (s *Server) enterpriseSyncPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req struct {
		TaskID int64 `json:"task_id"`
	}
	_ = decode(r, &req)
	synced, err := s.m.pg.SyncPlaybooksFromHistory(req.TaskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"synced":           synced,
		"total_store":      s.m.pg.CountSemanticPlaybooks(),
		"embedding_status": s.m.pg.GetNeuralEmbeddingStatus(),
	})
}

func (s *Server) enterpriseReembedPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	_ = decode(r, &req)
	res, err := s.m.pg.ReembedAllNeural(req.Force)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                true,
		"playbooks_updated": res.PlaybooksUpdated,
		"doc_chunks_updated": res.DocChunksUpdated,
		"elapsed_ms":        res.ElapsedMs,
		"embedding_status":  res.Status,
	})
}

func (s *Server) enterpriseDeletePlaybook(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id := parsePathTaskID(r)
	if id <= 0 {
		writeErr(w, 400, "invalid playbook id")
		return
	}
	if err := s.m.pg.DeleteSemanticPlaybook(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted_id": id, "total_store": s.m.pg.CountSemanticPlaybooks()})
}

func (s *Server) enterpriseExportPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	items, err := s.m.pg.ListAllSemanticPlaybooks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"version":     "1.0",
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"count":       len(items),
		"playbooks":   items,
	})
}

func (s *Server) enterpriseImportPlaybooks(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeErr(w, 400, "failed to read import body: "+err.Error())
		return
	}
	type importItem struct {
		Fingerprint  string   `json:"fingerprint"`
		Title        string   `json:"title"`
		PlaybookText string   `json:"playbook_text"`
		VulnClass    string   `json:"vuln_class"`
		Tactic       string   `json:"tactic"`
		TechTags     []string `json:"tech_tags"`
		SourceKind   string   `json:"source_kind"`
		SkillSlug    string   `json:"skill_slug"`
	}
	var items []importItem
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeErr(w, 400, "empty import payload")
		return
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &items); err != nil {
			writeErr(w, 400, "invalid JSON array: "+err.Error())
			return
		}
	} else {
		var wrap struct {
			Playbooks []importItem `json:"playbooks"`
		}
		if err := json.Unmarshal(trimmed, &wrap); err != nil {
			writeErr(w, 400, "invalid JSON bundle: "+err.Error())
			return
		}
		items = wrap.Playbooks
	}
	if len(items) == 0 {
		writeErr(w, 400, "no playbooks found in JSON file")
		return
	}
	imported := 0
	skipped := 0
	for _, it := range items {
		title := strings.TrimSpace(it.Title)
		body := strings.TrimSpace(it.PlaybookText)
		if title == "" || body == "" {
			skipped++
			continue
		}
		kind := strings.TrimSpace(it.SourceKind)
		switch kind {
		case "crystallized_technique", "manual", "rsi_lesson", "recon_pattern", "finding":
		default:
			kind = "manual"
		}
		_, err := s.m.pg.UpsertSemanticPlaybook(db.SemanticPlaybook{
			Fingerprint:  strings.TrimSpace(it.Fingerprint),
			Title:        title,
			PlaybookText: body,
			VulnClass:    strings.TrimSpace(it.VulnClass),
			Tactic:       strings.TrimSpace(it.Tactic),
			TechTags:     it.TechTags,
			SourceKind:   kind,
			SkillSlug:    strings.TrimSpace(it.SkillSlug),
		})
		if err != nil {
			skipped++
			continue
		}
		imported++
	}
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"imported":    imported,
		"skipped":     skipped,
		"total_store": s.m.pg.CountSemanticPlaybooks(),
	})
}

// --- 3. BugTraceAI-Inspired Local-First Web DAST & Auth Tools ---

func (s *Server) toolWebDedupAndMineJS() actool.CoreTool {
	return roTool(
		"web_dedup_and_mine_js",
		"Deduplicate crawled/candidate URLs into canonical route patterns (e.g. /products/1, /products/2 -> /products/{int}) to eliminate redundant scan work, and mine static API/route endpoints from HTML <script> tags and JavaScript bundles on authorized targets.",
		objSchema(map[string]any{
			"target_url":        strParam("optional primary web URL to fetch HTML & same-origin JS bundles from (e.g. https://target.example.com)"),
			"urls":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional list of crawled URLs to deduplicate and/or inspect"},
			"mine_js":           map[string]any{"type": "boolean", "description": "whether to fetch HTML/JS bundles and extract hidden API/route endpoints (default true)"},
			"use_spa_hydration": map[string]any{"type": "boolean", "description": "render SPA via headless Chromium (/hydrate) to capture dynamic scripts and XHR/Fetch API routes (default false)"},
			"use_wayback":       map[string]any{"type": "boolean", "description": "passively query Wayback Machine CDX archive for historical endpoints (default false)"},
			"max_per_pattern":   map[string]any{"type": "integer", "description": "max representative URLs kept per route pattern (default 1)"},
			"task_id":           strParam("optional ARTEX task id (auto-applies saved Target Auth headers if configured)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetURL       string          `json:"target_url"`
				URLs            []string        `json:"urls"`
				MineJS          *bool           `json:"mine_js"`
				UseSPAHydration bool            `json:"use_spa_hydration"`
				UseWayback      bool            `json:"use_wayback"`
				MaxPerPattern   int             `json:"max_per_pattern"`
				TaskID          json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			mineJS := true
			if a.MineJS != nil {
				mineJS = *a.MineJS
			}
			payload, _ := json.Marshal(map[string]any{
				"target_url":        a.TargetURL,
				"urls":              a.URLs,
				"mine_js":           mineJS,
				"use_spa_hydration": a.UseSPAHydration,
				"use_wayback":       a.UseWayback,
				"max_per_pattern":   a.MaxPerPattern,
				"task_id":           tid,
			})
			reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webIntelBaseURL()+"/dedup-mine", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			cl := &http.Client{Timeout: 45 * time.Second}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("web-intel service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) toolSkepticalJudgeFinding() actool.CoreTool {
	return roTool(
		"skeptical_judge_finding",
		"Run Project-Malaria's Local-First Skeptical Judge + Vision Screenshot Validator on a candidate vulnerability finding to filter out false positives (mere reflection, WAF block pages, theoretical banners) before confirming it.",
		objSchema(map[string]any{
			"title":           strParam("finding title (e.g. 'Reflected XSS on /search?q=')"),
			"vuln_class":      strParam("vulnerability class: XSS | SQLi | RCE | SSRF | LFI | XXE | IDOR | JWT | AUTH"),
			"severity":        strParam("critical | high | medium | low | info"),
			"summary":         strParam("concise summary of claimed vulnerability and impact"),
			"evidence":        strParam("captured HTTP request/response trace or tool output"),
			"screenshot_path": strParam("optional path to screenshot PNG under /evidence for Local Vision verification"),
			"capture_url":     strParam("optional live URL to screenshot via headless Chromium and verify with Local Vision"),
			"finding_id":      strParam("optional finding id to persist verdict against"),
			"task_id":         strParam("optional ARTEX task id"),
		}, "title", "evidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a map[string]any
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var rawTid json.RawMessage
			if v, ok := a["task_id"]; ok {
				rawTid, _ = json.Marshal(v)
			}
			tid := s.resolveToolTaskID(ctx, rawTid)
			if tid > 0 {
				a["task_id"] = tid
			}
			payload, _ := json.Marshal(a)
			reqCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webIntelBaseURL()+"/skeptical-judge", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			cl := &http.Client{Timeout: 150 * time.Second}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("skeptical judge service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) toolGetTaskAuthContext() actool.CoreTool {
	return roTool(
		"get_task_auth_context",
		"Retrieve the task's configured Target Auth YAML (Bearer token, custom HTTP headers, login form URL/fields/credentials) and generate a live RFC 6238 6-digit TOTP 2FA code if totp_secret is configured.",
		objSchema(map[string]any{
			"task_id": strParam("optional ARTEX task id (defaults to active/linked task)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID json.RawMessage `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			if tid <= 0 {
				return actool.Errorf("no active task_id resolved"), nil
			}
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			u := fmt.Sprintf("%s/auth?task_id=%d&reveal=true", webIntelBaseURL(), tid)
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cl := &http.Client{Timeout: 10 * time.Second}
			resp, err := cl.Do(req)
			if err != nil {
				return actool.Errorf("auth config service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) buildTaskAuthYamlBriefing(taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	u := fmt.Sprintf("%s/auth?task_id=%d&reveal=false", webIntelBaseURL(), taskID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	cl := &http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var env struct {
		Configured bool           `json:"configured"`
		Parsed     map[string]any `json:"parsed"`
	}
	if json.NewDecoder(resp.Body).Decode(&env) != nil || !env.Configured || env.Parsed == nil {
		return ""
	}
	mode, _ := env.Parsed["mode"].(string)
	domain, _ := env.Parsed["domain"].(string)
	hasTotp, _ := env.Parsed["has_totp"].(bool)
	totpTag := ""
	if hasTotp {
		totpTag = " + live TOTP 2FA"
	}
	return fmt.Sprintf("[TARGET AUTH YAML CONFIGURED] Task #%d has %s%s auth configured for %q — call `get_task_auth_context` to obtain ready-to-use headers / login fields / live 6-digit TOTP code.",
		taskID, strings.ToUpper(mode), totpTag, domain)
}

// notifyAutoSkepticalJudge triggers asynchronous Anti-FP Skeptical Judge evaluation
// when a new finding is recorded or a task completes.
func (s *Server) notifyAutoSkepticalJudge(taskID, findingID int64) {
	if taskID <= 0 && findingID <= 0 {
		return
	}
	go func() {
		body, _ := json.Marshal(map[string]any{
			"task_id":    taskID,
			"finding_id": findingID,
			"use_llm":    true,
			"force":      false,
		})
		reqCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webIntelBaseURL()+"/auto-judge-task", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 90 * time.Second}).Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

// notifyFPFeedback feeds operator triage/status updates (false_positive, noise, confirmed, fixed)
// into Project-Malaria's Q-Learning FP Mistake Memory automatically.
func (s *Server) notifyFPFeedback(findingID int64, label, note string) {
	st := strings.ToLower(strings.TrimSpace(label))
	if findingID <= 0 {
		return
	}
	switch st {
	case "false_positive", "noise", "ignored", "confirmed", "fixed", "resolved":
	default:
		return
	}
	go func() {
		body, _ := json.Marshal(map[string]any{
			"finding_id": fmt.Sprintf("%d", findingID),
			"label":      st,
			"note":       note,
		})
		reqCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webIntelBaseURL()+"/fp-feedback", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

// --- 5. PentAGI-style Per-Task Visual Evidence Screenshots ---

func (s *Server) toolCaptureEvidenceScreenshot() actool.CoreTool {
	return wrTool(
		"capture_evidence_screenshot",
		"MANDATORY visual proof tool: capture a verified headless Chromium PNG screenshot IMMEDIATELY at the moment you discover any accessible web page, console, exposed endpoint, API/JS source, or vulnerability — BEFORE moving on (so you never lose session state or get WAF-blocked). Supports passing active session `cookies`, `authorization`, `headers`, `expected_text` (auto-rejects silent login redirects or WAF block screens!), `verify_vision` (AI visual verification), or `local_image_path` (register a PNG already taken from your live authenticated browser session). Findings without verified visual proof are treated as UNRELIABLE.",
		objSchema(map[string]any{
			"url":              strParam("full http:// or https:// URL to screenshot (optional only when local_image_path is provided)"),
			"caption":          strParam("short factual evidence caption describing what this screenshot proves"),
			"finding_id":       map[string]any{"type": "integer", "description": "optional finding ID to associate this screenshot with"},
			"task_id":          strParam("optional task id (auto-resolved from active task/conversation if omitted)"),
			"cookies":          strParam("active Cookie header string (e.g. 'session=abc; csrftoken=xyz') — REQUIRED when capturing authenticated pages so the browser does not get redirected to /login"),
			"authorization":    strParam("active Authorization header (e.g. 'Bearer eyJ...' or 'Basic ...') — REQUIRED for token/basic-auth protected views"),
			"headers":          map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "optional extra HTTP headers (e.g. X-API-Key, Host, X-Forwarded-For, custom auth headers)"},
			"expected_text":    strParam("distinctive text/heading/key you observed on the REAL target page — if missing from the rendered page (e.g. login redirect or error), the capture is automatically rejected so wrong screenshots are never saved"),
			"allow_login_page": map[string]any{"type": "boolean", "description": "set true ONLY when intentionally capturing a login screen or WAF/403 block page itself as evidence (default false — rejects silent login redirects!)"},
			"verify_vision":    map[string]any{"type": "boolean", "description": "run local vFlat + Vision verification on the captured PNG and return a factual visual description of what is actually visible (recommended for critical findings)"},
			"local_image_path": strParam("optional path to an existing PNG already captured from your live authenticated browser/Playwright session (registers it directly into the Task gallery with zero re-fetch or login redirect)"),
			"full_page":        map[string]any{"type": "boolean", "description": "capture full scrollable page height (default false for crisp viewport evidence)"},
			"wait_selector":    strParam("optional CSS selector to wait for before taking screenshot"),
		}, "caption"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL            string            `json:"url"`
				Caption        string            `json:"caption"`
				FindingID      json.RawMessage   `json:"finding_id"`
				TaskID         json.RawMessage   `json:"task_id"`
				Cookies        string            `json:"cookies"`
				Authorization  string            `json:"authorization"`
				Headers        map[string]string `json:"headers"`
				ExpectedText   string            `json:"expected_text"`
				AllowLoginPage bool              `json:"allow_login_page"`
				VerifyVision   bool              `json:"verify_vision"`
				LocalImagePath string            `json:"local_image_path"`
				FullPage       bool              `json:"full_page"`
				WaitSelector   string            `json:"wait_selector"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			u := strings.TrimSpace(a.URL)
			localP := strings.TrimSpace(a.LocalImagePath)
			if u == "" && localP == "" {
				return actool.Errorf("either url or local_image_path is required"), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			fid := parseProfileID(a.FindingID)
			// Cross-task guard: if finding_id belongs to a specific task in PostgreSQL
			// and the caller did not pass an explicit task_id, bind to the finding's own task.
			if fid > 0 && parseProfileID(a.TaskID) <= 0 && s.m != nil && s.m.pg != nil {
				if fRec, err := s.m.pg.GetFinding(fid); err == nil && fRec != nil && fRec.TaskID != nil && *fRec.TaskID > 0 {
					tid = *fRec.TaskID
				}
			}
			payloadMap := map[string]any{
				"task_id":          tid,
				"url":              u,
				"caption":          strings.TrimSpace(a.Caption),
				"finding_id":       fid,
				"source":           "agent",
				"full_page":        a.FullPage,
				"wait_selector":    strings.TrimSpace(a.WaitSelector),
				"cookies":          strings.TrimSpace(a.Cookies),
				"authorization":    strings.TrimSpace(a.Authorization),
				"expected_text":    strings.TrimSpace(a.ExpectedText),
				"allow_login_page": a.AllowLoginPage,
				"verify_vision":    a.VerifyVision,
				"local_image_path": localP,
				"dedupe":           false,
			}
			if len(a.Headers) > 0 {
				payloadMap["headers"] = a.Headers
			}
			payload, _ := json.Marshal(payloadMap)
			timeout := 45 * time.Second
			if a.VerifyVision {
				timeout = 120 * time.Second
			}
			reqCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, screenshotsBaseURL()+"/capture", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: timeout}).Do(req)
			if err != nil {
				return actool.Errorf("screenshot service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf("screenshot capture rejected/failed: " + string(raw)), nil
			}
			return actool.Text(string(raw)), nil
		},
	)
}

// notifyAutoCaptureFinding asynchronously captures visual PNG evidence for URLs
// referenced inside a newly reported finding (non-blocking, fail-open).
func (s *Server) notifyAutoCaptureFinding(taskID, findingID int64, title, summary, evidence string) {
	if taskID <= 0 || (strings.TrimSpace(summary) == "" && strings.TrimSpace(evidence) == "") {
		return
	}
	go func() {
		payload, _ := json.Marshal(map[string]any{
			"task_id":    taskID,
			"finding_id": findingID,
			"title":      title,
			"summary":    summary,
			"evidence":   evidence,
			"max_shots":  2,
		})
		reqCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, screenshotsBaseURL()+"/capture-finding", bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

// triggerAutoTaskScreenshots asynchronously harvests & captures key visual
// evidence screenshots (target homepage, finding URLs, exposed JS/CSS) when a task finishes.
func (s *Server) triggerAutoTaskScreenshots(taskID int64) {
	if taskID <= 0 {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"task_id":   taskID,
		"max_shots": 8,
		"force":     false,
	})
	reqCtx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, screenshotsBaseURL()+"/auto-capture", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err == nil && resp != nil {
		resp.Body.Close()
	}
}

// --- 6. PentAGI-style Sploitus Exploit & DuckDuckGo Searcher ---

func (s *Server) toolSearchExploitsAndWeb() actool.CoreTool {
	return roTool(
		"search_exploits_and_web",
		"Search live Exploit-DB / GitHub PoCs / Metasploit modules via Sploitus AND/OR technical web security docs via DuckDuckGo (keyless). Every query and result is automatically logged to the Task's Searches tab. Use this whenever you discover a software version, framework, WAF, CVE, or need a verified PoC/bypass technique.",
		objSchema(map[string]any{
			"query":        strParam("search query (e.g. 'CVE-2020-11023 jQuery 3.4.1', 'Apache 2.4.49 path traversal exploit', 'Railway HTTP response headers CSP')"),
			"engine":       strParam("search engine: 'auto' (default: Sploitus for CVE/exploit/version + DuckDuckGo), 'sploitus' (Exploit-DB/PoCs/tools), or 'duckduckgo' (general web)"),
			"exploit_type": strParam("for sploitus: 'exploits' (default) or 'tools'"),
			"sort":         strParam("for sploitus: 'default', 'date', or 'score'"),
			"max_results":  map[string]any{"type": "integer", "description": "max results per engine (1-15, default 8)"},
			"task_id":      strParam("optional task id (auto-resolved if omitted)"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query       string          `json:"query"`
				Engine      string          `json:"engine"`
				ExploitType string          `json:"exploit_type"`
				Sort        string          `json:"sort"`
				MaxResults  int             `json:"max_results"`
				TaskID      json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.TrimSpace(a.Query)
			if q == "" {
				return actool.Errorf("query is required"), nil
			}
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			if a.MaxResults <= 0 {
				a.MaxResults = 8
			}
			payload, _ := json.Marshal(map[string]any{
				"task_id":      tid,
				"query":        q,
				"engine":       strings.TrimSpace(a.Engine),
				"exploit_type": strings.TrimSpace(a.ExploitType),
				"sort":         strings.TrimSpace(a.Sort),
				"max_results":  a.MaxResults,
				"initiator":    "agent",
				"executor":     "searcher",
			})
			reqCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, observabilityBaseURL()+"/search", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: 35 * time.Second}).Do(req)
			if err != nil {
				return actool.Errorf("exploit/web search service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf("search failed: " + string(raw)), nil
			}
			var parsed struct {
				Markdown string `json:"markdown"`
			}
			if json.Unmarshal(raw, &parsed) == nil && strings.TrimSpace(parsed.Markdown) != "" {
				return actool.Text(parsed.Markdown), nil
			}
			return actool.Text(string(raw)), nil
		},
	)
}

// --- 7. AppScan 360-Style Assessment Policy & Compliance Checklist Tools ---

func (s *Server) syncComplianceTemplateToControlPlane(taskID int64, templateID string, categories []string) {
	if taskID <= 0 || strings.TrimSpace(templateID) == "" {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"task_id":           taskID,
		"template_id":       strings.TrimSpace(templateID),
		"categories":        categories,
		"preserve_existing": true,
	})
	reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, complianceBaseURL()+"/task/apply", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err == nil && resp != nil {
		resp.Body.Close()
	}
}

func (s *Server) buildComplianceBriefingForTask(taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	u := fmt.Sprintf("%s/briefing?task_id=%d", complianceBaseURL(), taskID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return ""
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var env struct {
		OK       bool   `json:"ok"`
		Active   bool   `json:"active"`
		Briefing string `json:"briefing"`
	}
	if json.NewDecoder(resp.Body).Decode(&env) != nil || !env.OK || !env.Active {
		return ""
	}
	return strings.TrimSpace(env.Briefing)
}

func (s *Server) toolGetComplianceChecklist() actool.CoreTool {
	return roTool(
		"get_compliance_checklist",
		"Read the Task's active Compliance Assessment Checklist (e.g. OWASP WSTG v4.2 97 checks, OWASP Top 10:2021, OWASP API Top 10:2023) filtered by status/category/query.",
		objSchema(map[string]any{
			"task_id":  strParam("optional task id (auto-resolved if omitted)"),
			"status":   strParam("optional status filter: 'Not Started', 'Pass', 'Issues', 'N/A', or 'all'"),
			"category": strParam("optional category filter (e.g. 'Authentication Testing', 'Data Validation Testing')"),
			"q":        strParam("optional keyword search"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID   json.RawMessage `json:"task_id"`
				Status   string          `json:"status"`
				Category string          `json:"category"`
				Q        string          `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			tid := s.resolveToolTaskID(ctx, a.TaskID)
			u := fmt.Sprintf("%s/task?task_id=%d&status=%s&category=%s&q=%s",
				complianceBaseURL(),
				tid,
				url.QueryEscape(strings.TrimSpace(a.Status)),
				url.QueryEscape(strings.TrimSpace(a.Category)),
				url.QueryEscape(strings.TrimSpace(a.Q)),
			)
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				return actool.Errorf("compliance service unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf(string(raw)), nil
			}
			return actool.Text(string(raw)), nil
		},
	)
}

func (s *Server) toolUpdateComplianceChecklist() actool.CoreTool {
	return wrTool(
		"update_checklist_item",
		"Mark one or more active Compliance Checklist items (e.g. WSTG-INFO-05, WSTG-INPV-05, A01:2021) as Pass, Issues, or N/A with factual Notes, Affected Target, and OWASP Likelihood/Impact risk calculation.",
		objSchema(map[string]any{
			"task_id":         strParam("optional task id (auto-resolved if omitted)"),
			"test_id":         strParam("checklist Test ID such as 'WSTG-INPV-05' or 'A01:2021'"),
			"status":          strParam("verification status: 'Pass' | 'Issues' | 'N/A' | 'Not Started'"),
			"notes":           strParam("concise factual test observation or reason why N/A"),
			"affected_target": strParam("affected host/URL/endpoint path when relevant"),
			"finding_id":      map[string]any{"type": "integer", "description": "optional report_finding ID linked to an Issues item"},
			"likelihood":      strParam("OWASP Likelihood: 'Low', 'Moderate', 'High', or 0-9 score"),
			"impact":          strParam("OWASP Impact: 'Low', 'Moderate', 'High', or 0-9 score"),
			"evidence_ref":    strParam("optional screenshot filename or PoC reference"),
			"items":           map[string]any{"type": "array", "description": "optional batch list of {test_id, status, notes, ...} objects", "items": map[string]any{"type": "object"}},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var bodyMap map[string]any
			if err := json.Unmarshal(in, &bodyMap); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var rawTID json.RawMessage
			if v, ok := bodyMap["task_id"]; ok {
				rawTID, _ = json.Marshal(v)
			}
			tid := s.resolveToolTaskID(ctx, rawTID)
			bodyMap["task_id"] = tid
			bodyMap["updated_by"] = "agent"
			payload, _ := json.Marshal(bodyMap)
			reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, complianceBaseURL()+"/task/update", bytes.NewReader(payload))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				return actool.Errorf("compliance update unreachable: " + err.Error()), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode >= 400 {
				return actool.Errorf(string(raw)), nil
			}
			return actool.Text(string(raw)), nil
		},
	)
}
