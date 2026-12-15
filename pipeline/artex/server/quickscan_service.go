package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
	"github.com/Autumn-27/norma/llm"
)

var reQuickTargetURL = regexp.MustCompile(`https?://[^\s"'<>)\]}]+`)

// ScanOperationOptions carries 2-tier execution options (Quick Scan DAST/SAST vs Deep Scan),
// single-model override, template switching, source_path for SAST, and gate subset selection.
type ScanOperationOptions struct {
	Operation           string   `json:"operation"`   // full | explore_only | test_only | retest | retry_failed | report_only | sast
	ScanEngine          string   `json:"scan_engine"` // deep | quick
	BaselineTaskID      int64    `json:"baseline_task_id"`
	BundleID            int64    `json:"bundle_id"`
	TemplateID          string   `json:"template_id"`
	QuickModelProfileID int64    `json:"quick_model_profile_id"`
	QuickGates          []string `json:"quick_gates"`
	SourcePath          string   `json:"source_path"`
}

func (s *Server) isQuickScanRunning(taskID int64) bool {
	s.quickMu.Lock()
	defer s.quickMu.Unlock()
	if s.quickCancels == nil {
		return false
	}
	_, ok := s.quickCancels[taskID]
	return ok
}

func (s *Server) stopQuickScan(taskID int64) {
	s.quickMu.Lock()
	cancel, ok := s.quickCancels[taskID]
	if ok {
		delete(s.quickCancels, taskID)
	}
	s.quickMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

func (s *Server) resolveQuickScanProvider(overrideProfileID int64) (llm.Provider, agent.Config, *int, string, error) {
	pid := overrideProfileID
	globalPID, globalSlot := s.quickScanLLMSettings()
	if pid <= 0 {
		pid = globalPID
	}
	var cfg agent.Config
	var ok bool
	var slot *int
	if pid > 0 {
		cfg, ok = s.loadProfileConfig(pid)
		if ok && pid == globalPID {
			slot = globalSlot
		}
	}
	if !ok {
		s.cfgMu.Lock()
		cfg = s.llmCfg
		s.cfgMu.Unlock()
		if cfg.Model == "" {
			return nil, cfg, nil, "", fmt.Errorf("no LLM profile configured for Quick Scan")
		}
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		return nil, cfg, slot, cfg.Model, err
	}
	return prov, cfg, slot, cfg.Model, nil
}

func (s *Server) resolveTaskTargetURL(taskID int64, t *Task) string {
	// 1) Shared context target if bound to this task
	sc := s.loadSharedContext()
	if sc.TaskID == taskID && strings.TrimSpace(sc.Target) != "" {
		return strings.TrimSpace(sc.Target)
	}
	// 2) Extract URL from task description/name/goal
	if t != nil {
		for _, text := range []string{t.Description, t.Name, t.Goal} {
			if m := reQuickTargetURL.FindString(text); m != "" {
				return strings.TrimRight(m, ".,;)")
			}
		}
	}
	// 3) Fall back to first known HTTP service/endpoint asset linked to this task
	if s.m != nil && s.m.pg != nil {
		var u string
		_ = s.m.pg.QueryRow(`
			SELECT COALESCE(NULLIF(a.url, ''), NULLIF(a.domain, ''), NULLIF(a.ip, ''))
			FROM task_asset_links l
			JOIN assets a ON a.id = l.asset_id
			WHERE l.task_id = $1
			ORDER BY CASE a.type WHEN 'http_service' THEN 0 WHEN 'endpoint' THEN 1 WHEN 'subdomain' THEN 2 ELSE 3 END, a.id ASC
			LIMIT 1`, taskID).Scan(&u)
		if strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u)
		}
	}
	return ""
}

func (s *Server) loadBundleAuthHeaders(bundleID int64) map[string]string {
	out := map[string]string{}
	if bundleID <= 0 || s.m == nil || s.m.pg == nil {
		return out
	}
	b, err := s.m.pg.GetScanBundle(bundleID)
	if err != nil || b == nil {
		return out
	}
	switch strings.ToLower(strings.TrimSpace(b.AuthType)) {
	case "bearer_token":
		if tok, _ := b.AuthConfig["token"].(string); strings.TrimSpace(tok) != "" {
			out["Authorization"] = "Bearer " + strings.TrimSpace(tok)
		}
	case "api_key":
		hdr, _ := b.AuthConfig["header"].(string)
		val, _ := b.AuthConfig["value"].(string)
		if hdr == "" {
			hdr = "X-API-Key"
		}
		if strings.TrimSpace(val) != "" {
			out[hdr] = strings.TrimSpace(val)
		}
	case "cookie_session":
		if ck, _ := b.AuthConfig["cookie"].(string); strings.TrimSpace(ck) != "" {
			out["Cookie"] = strings.TrimSpace(ck)
		}
	}
	return out
}

func (s *Server) loadScanBundle(bundleID int64) *db.ScanContextBundle {
	if bundleID <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	b, err := s.m.pg.GetScanBundle(bundleID)
	if err != nil {
		return nil
	}
	return b
}

func (s *Server) startQuickScan(
	taskID int64,
	t *Task,
	prof *db.TaskScanProfile,
	opts ScanOperationOptions,
) (map[string]any, error) {
	if t == nil || t.Store == nil {
		return nil, fmt.Errorf("task #%d store not ready", taskID)
	}
	isSAST := opts.Operation == "sast" || opts.Operation == "sast_full"
	targetURL := s.resolveTaskTargetURL(taskID, t)
	sourcePath := strings.TrimSpace(opts.SourcePath)
	if sourcePath == "" && prof != nil {
		sourcePath = strings.TrimSpace(prof.SourcePath)
	}
	if isSAST && sourcePath == "" {
		// Fall back to task's workspace directory if source files were uploaded/cloned there.
		candDir := filepath.Join(sharedWorkspaceRoot, fmt.Sprintf("task-%d", taskID))
		if fi, err := os.Stat(candDir); err == nil && fi.IsDir() {
			sourcePath = candDir
		} else if targetURL != "" && (strings.HasSuffix(strings.ToLower(targetURL), ".git") || strings.Contains(strings.ToLower(targetURL), "github.com/") || strings.Contains(strings.ToLower(targetURL), "gitlab.com/")) {
			sourcePath = targetURL
		}
	}
	if isSAST && sourcePath == "" {
		return nil, fmt.Errorf("task #%d requires source_path (local directory or git URL) for SAST Quick Scan", taskID)
	}
	if !isSAST && targetURL == "" {
		return nil, fmt.Errorf("task #%d has no target URL to scan", taskID)
	}

	// Pause free-form Deep Scan Planner/Workers while Quick Scan gates run sequentially.
	s.engine.Pause(t.ID, nil)
	// Cancel any prior Quick Scan goroutine on this task.
	s.stopQuickScan(taskID)

	sc := s.loadSharedContext()
	tplID := strings.TrimSpace(opts.TemplateID)
	if tplID == "" {
		tplID = sc.ComplianceTemplate
	}
	if tplID == "" {
		tplID = "adaptive_hunter"
	}

	// Check existing baseline assets & open findings for test_only / retest.
	var knownURLs []string
	if s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.Query(`
			SELECT DISTINCT a.url FROM task_asset_links l
			JOIN assets a ON a.id = l.asset_id
			WHERE l.task_id = $1 AND COALESCE(a.url, '') <> ''
			LIMIT 80`, taskID)
		if err == nil {
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil && strings.TrimSpace(u) != "" {
					knownURLs = append(knownURLs, strings.TrimSpace(u))
				}
			}
			rows.Close()
		}
	}

	var openFindings []string
	if opts.Operation == "retest" && s.m != nil && s.m.pg != nil {
		srcTID := prof.BaselineTaskID
		if srcTID <= 0 {
			srcTID = taskID
		}
		if flist, err := s.m.pg.ListEnterpriseFindings(srcTID, false); err == nil {
			for _, f := range flist {
				if f.TriageStatus != "fixed" && f.TriageStatus != "noise" {
					openFindings = append(openFindings, fmt.Sprintf("#%d [%s] %s", f.ID, f.Severity, firstLine(f.Name+" "+f.VulnClass, 70)))
				}
			}
		}
	}

	explicitGates := opts.QuickGates
	if len(explicitGates) == 0 && len(prof.QuickGates) > 0 {
		explicitGates = prof.QuickGates
	}

	plan := quickscan.ResolveGatePlan(quickscan.PlanRequest{
		Operation:        opts.Operation,
		TemplateID:       tplID,
		Categories:       sc.ComplianceCategories,
		ExplicitGates:    explicitGates,
		PreviousResults:  prof.GateResults,
		HasBaselineAsset: len(knownURLs) > 0,
	})

	_, cfg, _, modelName, _ := s.resolveQuickScanProvider(prof.QuickModelProfileID)
	if modelName == "" {
		modelName = cfg.Model
	}

	runCtx, cancel := context.WithCancel(s.ctx)
	s.quickMu.Lock()
	if s.quickCancels == nil {
		s.quickCancels = map[int64]context.CancelFunc{}
	}
	s.quickCancels[taskID] = cancel
	s.quickMu.Unlock()

	bundleObj := s.loadScanBundle(prof.BundleID)
	bundleInputs := quickscan.LoadBundleInputs(bundleObj, targetURL)
	authHeaders := map[string]string{}
	for k, v := range bundleInputs.Headers {
		authHeaders[k] = v
	}
	for k, v := range s.loadBundleAuthHeaders(prof.BundleID) {
		if _, exists := authHeaders[k]; !exists {
			authHeaders[k] = v
		}
	}

	scanKind := "dast"
	if isSAST {
		scanKind = "sast"
	}
	runState := &quickscan.RunState{
		TaskID:       taskID,
		ScanKind:     scanKind,
		TargetURL:    targetURL,
		SourcePath:   sourcePath,
		TemplateID:   tplID,
		AuthHeaders:  authHeaders,
		Bundle:       bundleInputs,
		ExcludePaths: bundleInputs.ExcludePaths,
		RateLimitRPS: bundleInputs.RateLimitRPS,
		KnownURLs:    knownURLs,
		OpenFindings: openFindings,
		HTTPClient:   quickscan.NewDefaultHTTPClient(12 * time.Second),
	}

	profileCopy := *prof
	if sourcePath != "" {
		profileCopy.SourcePath = sourcePath
	}
	go func() {
		defer func() {
			s.quickMu.Lock()
			if cur, ok := s.quickCancels[taskID]; ok {
				_ = cur
				delete(s.quickCancels, taskID)
			}
			s.quickMu.Unlock()
			cancel()
		}()

		log.Printf("[quickscan] task #%d starting %s (%d gate(s), template=%s, model=%s, target=%s)",
			taskID, opts.Operation, len(plan), tplID, modelName, targetURL)

		cb := quickscan.Callbacks{
			PerGateTimeout: 45 * time.Second,
			CreateGateIntent: func(_ context.Context, spec quickscan.GateSpec) (int64, error) {
				payload := map[string]any{
					"direction":      fmt.Sprintf("[QuickScan %s] %s — %s", spec.ID, spec.Name, spec.Description),
					"execution_tier": "quick",
					"gate_id":        spec.ID,
					"gate_name":      spec.Name,
					"gate_phase":     spec.Phase,
					"gate_outcome":   quickscan.OutcomeRunning,
					"gate_stage":     "logic",
					"template_id":    tplID,
				}
				return t.Store.AddNode(db.KindIntent, payload, 7, "running", "quickscan", nil)
			},
			FinishGateIntent: func(_ context.Context, intentID int64, state string, meta map[string]any) error {
				if raw, err := json.Marshal(meta); err == nil && s.m != nil && s.m.pg != nil {
					_, _ = s.m.pg.Exec(`UPDATE exploration_nodes SET payload = payload || $2::jsonb WHERE id = $1`, intentID, string(raw))
				}
				return t.Store.SetIntentState(intentID, state)
			},
			RecordFact: func(_ context.Context, intentID int64, summary, detail string) error {
				fid, err := t.Store.AddNode(db.KindFact, map[string]any{
					"summary":        summary,
					"detail":         detail,
					"confidence":     "observed",
					"execution_tier": "quick",
				}, 0, "confirmed", "quickscan", nil)
				if err != nil {
					return err
				}
				if intentID > 0 {
					_ = t.Store.Link(intentID, db.RelYields, fid)
				}
				return nil
			},
			RecordAssets: func(_ context.Context, _ int64, urls []string) int {
				added := 0
				if s.m == nil || s.m.assets == nil {
					return 0
				}
				for _, u := range urls {
					if _, err := s.m.assets.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    u,
						Method: "GET",
						TaskID: taskID,
					}); err == nil {
						added++
					}
				}
				return added
			},
			RecordFinding: func(_ context.Context, intentID int64, cf quickscan.CandidateFinding) error {
				if s.m == nil || s.m.pg == nil {
					return nil
				}
				nodeID, _ := t.Store.AddNode(db.KindFinding, map[string]any{
					"vulnclass":       cf.VulnClass,
					"name":            cf.Name,
					"severity":        cf.Severity,
					"summary":         cf.Summary,
					"evidence":        cf.Evidence,
					"cwe":             cf.CWE,
					"owasp":           cf.OWASP,
					"iso27001":        cf.ISO27001,
					"nist":            cf.NIST,
					"ncsa_control":    cf.NCSAControl,
					"poe_level":       cf.POELevel,
					"confidence":      cf.Confidence,
					"evidence_sha256": cf.EvidenceSHA256,
					"source_tool":     cf.SourceTool,
					"file_path":       cf.FilePath,
					"line":            cf.Line,
					"execution_tier":  "quick",
				}, 0, "confirmed", "quickscan", nil)
				if intentID > 0 && nodeID > 0 {
					_ = t.Store.Link(intentID, db.RelYields, nodeID)
				}
				fid, err := s.m.pg.AddFinding(taskID, nodeID, cf.VulnClass, cf.Name, cf.Severity, cf.Summary, cf.Evidence, "quickscan", nil)
				if err == nil && fid > 0 {
					s.notifyAutoCaptureFinding(taskID, fid, cf.Name, cf.Summary, cf.Evidence)
				}
				return err
			},
			SaveScorecard: func(results []db.QuickGateResult, running bool) error {
				if s.m == nil || s.m.pg == nil {
					return nil
				}
				// Merge retry_failed results into existing scorecard if applicable.
				merged := mergeGateScorecards(profileCopy.GateResults, results, opts.Operation == "retry_failed")
				profileCopy.GateResults = merged
				profileCopy.ScanEngine = "quick"
				if opts.Operation == "explore_only" && !running {
					profileCopy.IsReferenceBaseline = true
				}
				return s.m.pg.UpsertTaskScanProfile(profileCopy)
			},
			SaveTelemetry: func(tel db.ScanTelemetry) error {
				if s.m == nil || s.m.pg == nil {
					return nil
				}
				tCopy := tel
				profileCopy.Telemetry = &tCopy
				return s.m.pg.UpsertTaskScanProfile(profileCopy)
			},
			UpdateQualityGate: func(gateStatus, exitCode, exitReason string, checks []db.GateCheckItem) error {
				if s.m == nil || s.m.pg == nil {
					return nil
				}
				_, _ = s.m.pg.CorrelateTaskFindings(taskID)
				return s.m.pg.UpsertTaskQualityGate(db.TaskQualityGate{
					TaskID:      taskID,
					GateStatus:  gateStatus,
					ExitCode:    exitCode,
					ExitReason:  exitReason,
					Checks:      checks,
					EvaluatedBy: "quickscan_control_plane",
				})
			},
			RunAI: func(aiCtx context.Context, spec quickscan.GateSpec, stage string, logicOut quickscan.LogicOutput, intentID int64) (string, int, string, bool, error) {
				return s.invokeQuickScanSingleModel(aiCtx, taskID, t, prof.QuickModelProfileID, spec, stage, logicOut, intentID)
			},
		}

		rep := quickscan.ExecutePipeline(runCtx, plan, runState, cb)
		log.Printf("[quickscan] task #%d finished: status=%s exit=%s passed=%d failed=%d ai_used=%d",
			taskID, rep.GateStatus, rep.ExitCode, rep.PassedCount, rep.FailedCount, rep.AIUsedCount)
	}()

	gateIDs := make([]string, 0, len(plan))
	for _, g := range plan {
		gateIDs = append(gateIDs, g.ID)
	}
	return map[string]any{
		"ok":                 true,
		"operation":          opts.Operation,
		"scan_engine":        "quick",
		"task_id":            taskID,
		"template_id":        tplID,
		"planned_gates":      gateIDs,
		"quick_model":        modelName,
		"quick_running":      true,
		"message":            fmt.Sprintf("เริ่ม Quick Scan (%s · %d Gates: %s) ด้วยโมเดล %s แล้ว", opts.Operation, len(gateIDs), strings.Join(gateIDs, " → "), modelName),
	}, nil
}

func mergeGateScorecards(existing, incoming []db.QuickGateResult, isPartialRetry bool) []db.QuickGateResult {
	if !isPartialRetry || len(existing) == 0 {
		return incoming
	}
	byID := make(map[string]db.QuickGateResult, len(incoming))
	for _, r := range incoming {
		byID[r.GateID] = r
	}
	out := make([]db.QuickGateResult, 0, len(existing))
	seen := map[string]bool{}
	for _, prev := range existing {
		if upd, ok := byID[prev.GateID]; ok {
			out = append(out, upd)
		} else {
			out = append(out, prev)
		}
		seen[prev.GateID] = true
	}
	for _, r := range incoming {
		if !seen[r.GateID] {
			out = append(out, r)
		}
	}
	return out
}

// invokeQuickScanSingleModel calls ONLY the single configured Quick Scan model
// (no multi-role Planner/Main/Worker swarm) to validate logic candidates or
// evaluate a gate failure concisely.
func (s *Server) invokeQuickScanSingleModel(
	ctx context.Context,
	taskID int64,
	t *Task,
	overrideProfileID int64,
	spec quickscan.GateSpec,
	stage string,
	logicOut quickscan.LogicOutput,
	intentID int64,
) (string, int, string, bool, error) {
	prov, cfg, slot, modelName, err := s.resolveQuickScanProvider(overrideProfileID)
	if err != nil {
		return "", 0, modelName, false, err
	}
	if slot != nil && cfg.IsLocalEndpoint() {
		ctx = agent.WithLLMSlot(ctx, *slot)
	}

	candJSON, _ := json.Marshal(logicOut.Findings)
	prompt := fmt.Sprintf(
		"You are the single-model Quick Scan Gate Orchestrator for Gate %s (%s) in stage=%s.\n"+
			"Deterministic logic summary: %s\n"+
			"Logic detail: %s\n"+
			"Failure code/detail: %s / %s\n"+
			"Candidate observations: %s\n"+
			"Guidance: %s\n\n"+
			"Respond ONLY with a compact JSON object (no markdown fences):\n"+
			`{"resolved": true|false, "summary": "concise factual assessment", "confirmed_findings": [{"vulnclass":"...","name":"...","severity":"low|medium|high","summary":"...","evidence":"..."}]}`+"\n"+
			"Rules: If the gate was blocked by WAF/403/429 or missing authentication and cannot be resolved with available evidence, set resolved=false and keep confirmed_findings empty. Never fabricate vulnerabilities.",
		spec.ID, spec.Name, stage, logicOut.Summary, logicOut.Detail,
		logicOut.FailureCode, logicOut.FailureDetail, string(candJSON), logicOut.SuggestedPrompt,
	)

	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{"You are a concise, factual security gate validator. Output strict JSON only."},
		Messages:  []llm.Message{llm.UserText(prompt)},
		MaxTokens: 900,
		Thinking:  "disabled",
	})
	if err != nil {
		return "", 0, modelName, false, err
	}
	raw := strings.TrimSpace(msg.Text())
	// Strip optional ```json ... ``` wrapper if model emitted one.
	if idx := strings.Index(raw, "{"); idx >= 0 {
		if end := strings.LastIndex(raw, "}"); end > idx {
			raw = raw[idx : end+1]
		}
	}

	var parsed struct {
		Resolved          bool                         `json:"resolved"`
		Summary           string                       `json:"summary"`
		ConfirmedFindings []quickscan.CandidateFinding `json:"confirmed_findings"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		// Plain-text fallback: treat non-empty refine summary as resolved for ai_refine only.
		if stage == "ai_refine" && len(strings.TrimSpace(msg.Text())) > 0 {
			return firstLine(msg.Text(), 220), 0, modelName, true, nil
		}
		return "", 0, modelName, false, fmt.Errorf("quick AI returned non-JSON: %w", err)
	}

	added := 0
	for _, rawCF := range parsed.ConfirmedFindings {
		cf, verr := quickscan.ValidateAndNormalizeFinding(rawCF)
		if verr != nil {
			continue
		}
		if s.m != nil && s.m.pg != nil && t != nil && t.Store != nil {
			nodeID, _ := t.Store.AddNode(db.KindFinding, map[string]any{
				"vulnclass":       cf.VulnClass,
				"name":            cf.Name,
				"severity":        cf.Severity,
				"summary":         cf.Summary,
				"evidence":        cf.Evidence,
				"cwe":             cf.CWE,
				"owasp":           cf.OWASP,
				"iso27001":        cf.ISO27001,
				"nist":            cf.NIST,
				"ncsa_control":    cf.NCSAControl,
				"poe_level":       cf.POELevel,
				"confidence":      cf.Confidence,
				"evidence_sha256": cf.EvidenceSHA256,
				"file_path":       cf.FilePath,
				"line":            cf.Line,
				"execution_tier":  "quick",
				"ai_verified":     true,
			}, 0, "confirmed", "quickscan", nil)
			if intentID > 0 && nodeID > 0 {
				_ = t.Store.Link(intentID, db.RelYields, nodeID)
			}
			if fid, aerr := s.m.pg.AddFinding(taskID, nodeID, cf.VulnClass, cf.Name, cf.Severity, cf.Summary, cf.Evidence, "quickscan-ai", nil); aerr == nil {
				added++
				if fid > 0 && cf.FilePath == "" {
					s.notifyAutoCaptureFinding(taskID, fid, cf.Name, cf.Summary, cf.Evidence)
				}
			}
		}
	}
	if !parsed.Resolved {
		return strings.TrimSpace(parsed.Summary), added, modelName, false, nil
	}
	return strings.TrimSpace(parsed.Summary), added, modelName, true, nil
}
