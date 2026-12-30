package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/llm"
)

var reQuickTargetURL = regexp.MustCompile(`https?://[^\s"'<>)\]}]+`)

// ScanOperationOptions carries 2-tier execution options (Quick Scan DAST/SAST vs Deep Scan),
// single-model override, template switching, source_path for SAST, inline operator constraints,
// and gate subset selection.
type ScanOperationOptions struct {
	Operation           string            `json:"operation"`   // full | explore_only | test_only | retest | retry_failed | report_only | sast
	ScanEngine          string            `json:"scan_engine"` // deep | quick
	TargetURL           string            `json:"target_url,omitempty"`
	ExtraURLs           []string          `json:"extra_urls,omitempty"`
	BaselineTaskID      int64             `json:"baseline_task_id"`
	BundleID            int64             `json:"bundle_id"`
	TemplateID          string            `json:"template_id"`
	QuickModelProfileID int64             `json:"quick_model_profile_id"`
	QuickGates          []string          `json:"quick_gates"`
	SourcePath          string            `json:"source_path"`
	UserInstruction     string            `json:"user_instruction,omitempty"`
	ExcludePaths        []string          `json:"exclude_paths,omitempty"`
	AuthHeaders         map[string]string `json:"auth_headers,omitempty"`
	ProxyURL            string            `json:"proxy_url,omitempty"`
	RateLimitRPS        int               `json:"rate_limit_rps,omitempty"`
}

type quickCancelEntry struct {
	runID  uint64
	cancel context.CancelFunc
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
	entry, ok := s.quickCancels[taskID]
	if ok {
		delete(s.quickCancels, taskID)
	}
	s.quickMu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
}

type quickScanProviderCandidate struct {
	ProfileID int64
	Prov      llm.Provider
	Cfg       agent.Config
	Slot      *int
	ModelName string
}

func isFastLocalClassifierModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	// Prefer fast, capable local models (9B–27B) for semantic intent classification;
	// avoid tiny 3B summarizers which frequently misclassify Thai security phrasing.
	return strings.Contains(m, "bonsai") ||
		strings.Contains(m, "qwen3-5-9b") ||
		strings.Contains(m, "qwen3.5-9b")
}

// resolveQuickScanCandidates returns an ordered, health-aware list of LLM candidates
// for Quick Scan & Chat Intent Routing. Healthy configured/fast local models come first;
// circuit-broken profiles in cooldown are deferred so intent routing never stalls on a
// stopped heavy model when a fast local model or failover provider is healthy.
func (s *Server) resolveQuickScanCandidates(overrideProfileID int64) []quickScanProviderCandidate {
	var healthy, cooling []quickScanProviderCandidate
	seen := map[int64]bool{}
	seenModel := map[string]bool{}

	isCooling := func(pid int64) bool {
		return pid > 0 && s != nil && s.llmHealth != nil && s.llmHealth.IsOpen(pid)
	}
	addProfile := func(pid int64, slot *int, forceFirst bool) {
		if pid <= 0 || seen[pid] {
			return
		}
		cfg, ok := s.loadProfileConfig(pid)
		if !ok || strings.TrimSpace(cfg.Model) == "" {
			return
		}
		prov, err := cfg.NewProvider()
		if err != nil || prov == nil {
			return
		}
		seen[pid] = true
		seenModel[strings.ToLower(strings.TrimSpace(cfg.Model))] = true
		cand := quickScanProviderCandidate{
			ProfileID: pid,
			Prov:      prov,
			Cfg:       cfg,
			Slot:      slot,
			ModelName: cfg.Model,
		}
		if !forceFirst && isCooling(pid) {
			cooling = append(cooling, cand)
		} else {
			healthy = append(healthy, cand)
		}
	}

	globalPID, globalSlot := s.quickScanLLMSettings()
	if overrideProfileID > 0 {
		var slot *int
		if overrideProfileID == globalPID {
			slot = globalSlot
		}
		// Explicit operator override (e.g. chosen in /chat) MUST always be tried first.
		addProfile(overrideProfileID, slot, true)
	}
	if globalPID > 0 {
		addProfile(globalPID, globalSlot, false)
	}

	// Next prefer any healthy fast local model (Bonsai 2.5, Qwen3.5-9B)
	// before falling back to the heavy active model or general failover pool.
	if s != nil && s.m != nil && s.m.pg != nil {
		if profs, err := s.m.pg.ListProfiles(); err == nil {
			for _, p := range profs {
				if isFastLocalClassifierModel(p.Model) {
					addProfile(p.ID, nil, false)
				}
			}
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active != nil {
			addProfile(active.ID, nil, false)
		}
		if poolProfs, err := s.m.pg.PoolProfiles(); err == nil {
			for _, p := range poolProfs {
				addProfile(p.ID, nil, false)
			}
		}
	}

	// Final fallback to in-memory s.llmCfg if not already listed.
	if s != nil {
		s.cfgMu.Lock()
		cfg := s.llmCfg
		s.cfgMu.Unlock()
		if m := strings.TrimSpace(cfg.Model); m != "" && !seenModel[strings.ToLower(m)] {
			if prov, err := cfg.NewProvider(); err == nil && prov != nil {
				healthy = append(healthy, quickScanProviderCandidate{
					ProfileID: 0,
					Prov:      prov,
					Cfg:       cfg,
					Slot:      nil,
					ModelName: m,
				})
			}
		}
	}

	return append(healthy, cooling...)
}

func (s *Server) resolveQuickScanProvider(overrideProfileID int64) (llm.Provider, agent.Config, *int, string, error) {
	cands := s.resolveQuickScanCandidates(overrideProfileID)
	if len(cands) == 0 {
		return nil, agent.Config{}, nil, "", fmt.Errorf("no LLM profile configured for Quick Scan")
	}
	top := cands[0]
	return top.Prov, top.Cfg, top.Slot, top.ModelName, nil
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
	targetURL := strings.TrimSpace(opts.TargetURL)
	if targetURL == "" {
		targetURL = s.resolveTaskTargetURL(taskID, t)
	}
	sourcePath := strings.TrimSpace(opts.SourcePath)
	if sourcePath == "" && prof != nil {
		sourcePath = strings.TrimSpace(prof.SourcePath)
	}
	// Auto-provision isolated per-task + per-asset folder so every Quick Scan task has a clean workspace.
	if taskID > 0 {
		assetLabel := targetURL
		if assetLabel == "" {
			assetLabel = filepath.Base(sourcePath)
		}
		_, _ = ensureTaskAssetWorkspace(taskID, assetLabel)
	}
	if isSAST && isLegacyUnscopedSharedPath(sourcePath) {
		return nil, fmt.Errorf("refused SAST on legacy global shared folder %q — upload source code inside this task's isolated folder instead", sourcePath)
	}
	if isSAST && sourcePath == "" {
		// Fall back strictly to THIS task's isolated workspace directory if source files were uploaded/cloned there.
		if isoDir := s.resolveExistingTaskWorkspace(taskID); isoDir != "" && hasAnalyzableSourceFiles(isoDir) {
			sourcePath = isoDir
		} else {
			candDir := filepath.Join(sharedWorkspaceRoot, fmt.Sprintf("task-%d", taskID))
			if fi, err := os.Stat(candDir); err == nil && fi.IsDir() && hasAnalyzableSourceFiles(candDir) {
				sourcePath = candDir
			} else if targetURL != "" && (strings.HasSuffix(strings.ToLower(targetURL), ".git") || strings.Contains(strings.ToLower(targetURL), "github.com/") || strings.Contains(strings.ToLower(targetURL), "gitlab.com/")) {
				sourcePath = targetURL
			}
		}
	}
	if isSAST && sourcePath == "" {
		return nil, fmt.Errorf("task #%d requires source_path (local directory with source files or git URL) for SAST Quick Scan", taskID)
	}
	if isSAST && !strings.Contains(sourcePath, "://") && !hasAnalyzableSourceFiles(sourcePath) {
		return nil, fmt.Errorf("task #%d source_path %q contains no analyzable source code files (images/documents only)", taskID, sourcePath)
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

	// Check existing baseline assets & open findings for test_only / retest — strictly filtered to same-origin host
	// so assets from unrelated targets (e.g. shared PaaS domains) NEVER contaminate another task!
	targetHost := ""
	if pu, perr := url.Parse(targetURL); perr == nil {
		targetHost = strings.ToLower(pu.Host)
	}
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
					u = strings.TrimSpace(u)
					if targetHost != "" {
						if pu, perr := url.Parse(u); perr != nil || !strings.EqualFold(pu.Host, targetHost) {
							continue
						}
					}
					knownURLs = append(knownURLs, u)
				}
			}
			rows.Close()
		}
	}

	for _, u := range opts.ExtraURLs {
		if u = strings.TrimSpace(u); u != "" {
			knownURLs = append(knownURLs, u)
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
		s.quickCancels = map[int64]quickCancelEntry{}
	}
	s.quickSeq++
	myRunID := s.quickSeq
	s.quickCancels[taskID] = quickCancelEntry{runID: myRunID, cancel: cancel}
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
	for k, v := range opts.AuthHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			authHeaders[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}

	excludePaths := append([]string(nil), bundleInputs.ExcludePaths...)
	for _, ex := range opts.ExcludePaths {
		if ex = strings.TrimSpace(ex); ex != "" {
			excludePaths = append(excludePaths, ex)
		}
	}
	rateLimit := bundleInputs.RateLimitRPS
	if opts.RateLimitRPS > 0 {
		rateLimit = opts.RateLimitRPS
	}

	// Honor explicit operator proxy, per-task Egress Proxy, or global_proxy when configured.
	activeProxy := strings.TrimSpace(opts.ProxyURL)
	if activeProxy == "" && s.m != nil && s.m.pg != nil {
		pol := s.m.pg.GetTaskEgressPolicy(taskID)
		if pol.EgressMode != "direct" {
			activeProxy = strings.TrimSpace(pol.CustomProxyURL)
			if activeProxy == "" {
				if gp, _, _ := s.m.pg.GetSetting("global_proxy"); strings.TrimSpace(gp) != "" {
					activeProxy = strings.TrimSpace(gp)
				}
			}
		}
	}

	scanKind := "dast"
	if isSAST {
		scanKind = "sast"
	}
	userInstr := strings.TrimSpace(opts.UserInstruction)
	if userInstr == "" && t != nil {
		userInstr = strings.TrimSpace(t.Goal)
	}
	instrProf := quickscan.ParseUserInstruction(userInstr)
	runState := &quickscan.RunState{
		TaskID:          taskID,
		ScanKind:        scanKind,
		TargetURL:       targetURL,
		SourcePath:      sourcePath,
		TemplateID:      tplID,
		UserInstruction: userInstr,
		Instruction:     instrProf,
		AuthHeaders:     authHeaders,
		ProxyURL:        activeProxy,
		Bundle:          bundleInputs,
		ExcludePaths:    excludePaths,
		RateLimitRPS:    rateLimit,
		KnownURLs:       knownURLs,
		OpenFindings:    openFindings,
		HTTPClient:      quickscan.NewHTTPClientWithProxy(12*time.Second, activeProxy),
	}

	profileCopy := *prof
	if sourcePath != "" {
		profileCopy.SourcePath = sourcePath
	}
	go func() {
		defer func() {
			s.quickMu.Lock()
			if cur, ok := s.quickCancels[taskID]; ok && cur.runID == myRunID {
				delete(s.quickCancels, taskID)
			}
			s.quickMu.Unlock()
			cancel()
		}()

		log.Printf("[quickscan] task #%d starting %s (%d gate(s), template=%s, intensity=%s, model=%s, target=%s, timeout=unlimited+ai-watchdog)",
			taskID, opts.Operation, len(plan), tplID, instrProf.SummaryTag(), modelName, targetURL)

		// Anchor Gate 1 to the Task Start (OriginFact) node and chain sequential gates
		// cleanly via RelSpawns so the Exploration Graph never shows disconnected floating nodes.
		parentNodeID, _ := t.Store.OriginFactID()
		var profileMu sync.Mutex

		cb := quickscan.Callbacks{
			PerGateTimeout:   0, // Unlimited gate duration; supervised by AI Watchdog every 30s
			WatchdogInterval: 30 * time.Second,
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
				id, err := t.Store.AddNode(db.KindIntent, payload, 7, "running", "quickscan", nil)
				if err == nil && id > 0 {
					if parentNodeID > 0 {
						_ = t.Store.Link(parentNodeID, db.RelSpawns, id)
					}
					parentNodeID = id
				}
				return id, err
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
				if s.taskHasSimilarFinding(taskID, cf.VulnClass, cf.Name) {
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
				profileMu.Lock()
				defer profileMu.Unlock()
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
				profileMu.Lock()
				defer profileMu.Unlock()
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
				return s.invokeQuickScanSingleModel(aiCtx, taskID, t, prof.QuickModelProfileID, runState, spec, stage, logicOut, intentID)
			},
			CheckWatchdog: func(wCtx context.Context, snap quickscan.WatchdogSnapshot) (quickscan.WatchdogDecision, error) {
				return s.invokeQuickScanWatchdog(wCtx, prof.QuickModelProfileID, snap)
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
		"intensity":          instrProf.Intensity,
		"focus_areas":        instrProf.FocusAreas,
		"message":            fmt.Sprintf("เริ่ม Quick Scan (%s · intensity=%s · %d Gates: %s) ด้วยโมเดล %s แล้ว", opts.Operation, instrProf.SummaryTag(), len(gateIDs), strings.Join(gateIDs, " → "), modelName),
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
// evaluate a gate failure concisely. For DAST gates, grants up to 3 bounded,
// read-only, same-origin HTTP GET inspections so the model verifies real responses.
func (s *Server) invokeQuickScanSingleModel(
	ctx context.Context,
	taskID int64,
	t *Task,
	overrideProfileID int64,
	runState *quickscan.RunState,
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

	canProbe := runState != nil && runState.NormalizedBase != "" && !strings.HasPrefix(spec.ID, "S")
	instr := runState.EffectiveInstruction()
	probeBudget := instr.AIProbeBudget
	if probeBudget <= 0 {
		probeBudget = 3
	}
	candJSON, _ := json.Marshal(logicOut.Findings)
	probeInstr := ""
	if canProbe {
		probeInstr = fmt.Sprintf("\nYou may perform up to %d bounded, read-only, same-origin HTTP GET inspections before your final verdict by outputting:\n", probeBudget) +
			`{"action":"http_get","path":"/example/path"}` + "\n" +
			"Only request paths starting with '/' on the authorized target. Once you have enough evidence, output your final verdict JSON.\n"
	}
	instrBlock := instr.PromptBlock()
	if instrBlock != "" {
		instrBlock = "\n" + instrBlock
	}
	prompt := fmt.Sprintf(
		"You are the single-model Quick Scan Gate Orchestrator for Gate %s (%s) in stage=%s.\n"+
			"%s"+
			"Deterministic logic summary: %s\n"+
			"Logic detail: %s\n"+
			"Failure code/detail: %s / %s\n"+
			"Candidate observations: %s\n"+
			"Guidance: %s\n%s\n"+
			"Final verdict format — respond ONLY with one compact JSON object (no markdown fences):\n"+
			`{"resolved": true|false, "summary": "concise factual assessment", "confirmed_findings": [{"vulnclass":"...","name":"...","severity":"low|medium|high","summary":"...","evidence":"...","url":"..."}]}`+"\n"+
			"Rules: Confirm ONLY vulnerabilities backed by concrete observed HTTP responses or deterministic evidence. Keep summary <= 180 chars, each finding evidence <= 200 chars, and at most 4 highest-signal confirmed_findings so the JSON never truncates. Set resolved=false when blocked by WAF/403/429 or missing credentials and keep confirmed_findings empty. Never fabricate vulnerabilities.",
		spec.ID, spec.Name, stage, instrBlock, logicOut.Summary, logicOut.Detail,
		logicOut.FailureCode, logicOut.FailureDetail, string(candJSON), logicOut.SuggestedPrompt, probeInstr,
	)

	messages := []llm.Message{llm.UserText(prompt)}
	maxSteps := 1
	if canProbe {
		maxSteps = probeBudget + 1 // up to probeBudget read-only GET probes + 1 final verdict
	}
	var lastRaw string
	var lastText string

	var parsed struct {
		Action            string                       `json:"action"`
		Path              string                       `json:"path"`
		Resolved          bool                         `json:"resolved"`
		Summary           string                       `json:"summary"`
		ConfirmedFindings []quickscan.CandidateFinding `json:"confirmed_findings"`
	}

	parsedFinal := false
	for step := 0; step < maxSteps; step++ {
		msg, cerr := completeQuickScanJSON(ctx, prov, cfg, slot,
			"You are a concise, factual defensive security gate validator. Output strict JSON only.",
			messages, 1800)
		if cerr != nil {
			return "", 0, modelName, false, cerr
		}
		lastText = strings.TrimSpace(msg.Text())
		raw := lastText
		if idx := strings.Index(raw, "{"); idx >= 0 {
			if end := strings.LastIndex(raw, "}"); end > idx {
				raw = raw[idx : end+1]
			}
		}
		lastRaw = raw
		parsed = struct {
			Action            string                       `json:"action"`
			Path              string                       `json:"path"`
			Resolved          bool                         `json:"resolved"`
			Summary           string                       `json:"summary"`
			ConfirmedFindings []quickscan.CandidateFinding `json:"confirmed_findings"`
		}{}
		if uerr := json.Unmarshal([]byte(raw), &parsed); uerr != nil {
			break
		}
		if canProbe && strings.EqualFold(strings.TrimSpace(parsed.Action), "http_get") && step < maxSteps-1 {
			probePath := strings.TrimSpace(parsed.Path)
			if !strings.HasPrefix(probePath, "/") || strings.HasPrefix(probePath, "//") {
				messages = append(messages, msg, llm.UserText("Invalid path (must start with single '/'). Output your final verdict JSON now."))
				continue
			}
			probeURL := strings.TrimRight(runState.NormalizedBase, "/") + probePath
			if quickscan.MatchesExcludedPath(probeURL, runState.ExcludePaths) {
				messages = append(messages, msg, llm.UserText(fmt.Sprintf("Path %s is excluded by scope policy. Output your final verdict JSON or probe another allowed path.", probePath)))
				continue
			}
			obs := runState.InspectReadOnlyGET(ctx, probeURL)
			messages = append(messages, msg, llm.UserText(fmt.Sprintf("Read-only GET observation for %s:\n%s\n%s", probeURL, obs, func() string {
				if step == maxSteps-2 {
					return "Probe budget reached — output your final verdict JSON now."
				}
				return "Output another {\"action\":\"http_get\",\"path\":\"...\"} or your final verdict JSON."
			}())))
			continue
		}
		parsedFinal = true
		break
	}

	if !parsedFinal {
		// Cleanly extract "summary" if the model emitted truncated JSON instead of dumping raw JSON syntax to UI.
		cleanFallback := extractPartialSummary(lastText)
		if stage == "ai_refine" && len(cleanFallback) > 0 {
			return cleanFallback, 0, modelName, true, nil
		}
		return "", 0, modelName, false, fmt.Errorf("quick AI returned non-JSON: %s", firstLine(lastRaw, 120))
	}

	added := 0
	for _, rawCF := range parsed.ConfirmedFindings {
		cf, verr := quickscan.ValidateAndNormalizeFinding(rawCF)
		if verr != nil {
			continue
		}
		if s.m != nil && s.m.pg != nil && t != nil && t.Store != nil {
			if s.taskHasSimilarFinding(taskID, cf.VulnClass, cf.Name) {
				continue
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

// invokeQuickScanWatchdog asks the single Quick Scan model (e.g. Qwen3.5-9B) to inspect
// live progress telemetry of an actively running gate and decide whether it is making healthy
// progress ("continue") or stuck in a loop/stall and should move to the next gate ("advance").
func (s *Server) invokeQuickScanWatchdog(
	ctx context.Context,
	overrideProfileID int64,
	snap quickscan.WatchdogSnapshot,
) (quickscan.WatchdogDecision, error) {
	prov, cfg, slot, modelName, err := s.resolveQuickScanProvider(overrideProfileID)
	if err != nil || prov == nil {
		return quickscan.WatchdogDecision{Decision: "continue", Reason: "watchdog provider unavailable", ModelUsed: modelName}, err
	}
	if slot != nil && cfg.IsLocalEndpoint() {
		ctx = agent.WithLLMSlot(ctx, *slot)
	}
	snapJSON, _ := json.Marshal(snap)
	prompt := fmt.Sprintf(
		"You are the AI Watchdog Supervisor for an unlimited-duration Quick Scan gate.\n"+
			"Live gate telemetry JSON:\n%s\n\n"+
			"Decide whether this gate should CONTINUE running or ADVANCE to the next gate (preserving all work done so far).\n"+
			"Rules:\n"+
			"- Choose \"continue\" if the gate is actively discovering distinct new URLs/findings or running a normal batch tool (nuclei/opengrep/trivy/playwright) with stall_checks <= 1.\n"+
			"- Choose \"advance\" ONLY if: (a) recent_samples clearly shows an infinite loop (e.g. endless pagination / duplicate URLs / identical errors repeating), OR (b) stall_checks >= 2 (zero new progress for >= 55s indicating a hung process/target), OR (c) elapsed_sec >= 240 with diminishing returns.\n"+
			"Respond ONLY with one compact JSON object: {\"decision\":\"continue\"|\"advance\",\"reason\":\"<= 100 chars factual reason\"}",
		string(snapJSON),
	)
	msg, cerr := completeQuickScanJSON(ctx, prov, cfg, slot,
		"You are a strict Quick Scan Watchdog supervisor. Output compact JSON only.",
		[]llm.Message{llm.UserText(prompt)}, 160)
	if cerr != nil {
		return quickscan.WatchdogDecision{Decision: "continue", ModelUsed: modelName}, cerr
	}
	raw := strings.TrimSpace(msg.Text())
	if idx := strings.Index(raw, "{"); idx >= 0 {
		if end := strings.LastIndex(raw, "}"); end > idx {
			raw = raw[idx : end+1]
		}
	}
	var dec quickscan.WatchdogDecision
	if uerr := json.Unmarshal([]byte(raw), &dec); uerr != nil {
		return quickscan.WatchdogDecision{Decision: "continue", Reason: "watchdog parse fallback", ModelUsed: modelName}, nil
	}
	if !strings.EqualFold(strings.TrimSpace(dec.Decision), "advance") {
		dec.Decision = "continue"
	} else {
		dec.Decision = "advance"
	}
	dec.ModelUsed = modelName
	log.Printf("[quickscan-watchdog] gate=%s elapsed=%ds idle=%ds delta_prog=%d stall=%d => %s (%s)",
		snap.GateID, snap.ElapsedSec, snap.IdleSec, snap.DeltaProgress, snap.StallChecks, dec.Decision, dec.Reason)
	return dec, nil
}

// completeQuickScanJSON sends a compact JSON completion request, explicitly passing
// `chat_template_kwargs: {"enable_thinking": false}` to local llama-server endpoints
// (Qwen3/3.5 Jinja templates ignore OpenAI's `thinking` field and otherwise waste
// their token budget inside `reasoning_content` and return empty `content`).
func completeQuickScanJSON(
	ctx context.Context,
	prov llm.Provider,
	cfg agent.Config,
	slot *int,
	systemPrompt string,
	messages []llm.Message,
	maxTokens int,
) (llm.Message, error) {
	if cfg.IsLocalEndpoint() && strings.TrimSpace(cfg.BaseURL) != "" {
		oaiMsgs := make([]map[string]string, 0, len(messages)+1)
		if strings.TrimSpace(systemPrompt) != "" {
			oaiMsgs = append(oaiMsgs, map[string]string{"role": "system", "content": systemPrompt})
		}
		for _, m := range messages {
			role := string(m.Role)
			if role == "" {
				role = "user"
			}
			oaiMsgs = append(oaiMsgs, map[string]string{"role": role, "content": m.Text()})
		}
		payload := map[string]any{
			"model":       cfg.Model,
			"messages":    oaiMsgs,
			"max_tokens":  maxTokens,
			"temperature": 0,
			"chat_template_kwargs": map[string]any{
				"enable_thinking":  false,
				"reasoning_effort": "off",
			},
		}
		if slot != nil {
			payload["id_slot"] = *slot
		}
		rawBody, _ := json.Marshal(payload)
		endpoint := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/") + "/chat/completions"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if strings.TrimSpace(cfg.APIKey) != "" {
				req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
			}
			client := &http.Client{Timeout: 60 * time.Second}
			resp, derr := client.Do(req)
			if derr == nil {
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					var parsed struct {
						Choices []struct {
							Message struct {
								Content string `json:"content"`
							} `json:"message"`
						} `json:"choices"`
					}
					if json.Unmarshal(body, &parsed) == nil && len(parsed.Choices) > 0 {
						return llm.Message{
							Role:    llm.RoleAssistant,
							Content: []llm.ContentBlock{{Type: llm.BlockText, Text: parsed.Choices[0].Message.Content}},
						}, nil
					}
				}
			}
		}
	}
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{systemPrompt},
		Messages:  messages,
		MaxTokens: maxTokens,
		Thinking:  "disabled",
	})
	return msg, err
}

// taskHasSimilarFinding prevents duplicate finding rows when Quick Scan is re-run on the same task.
func (s *Server) taskHasSimilarFinding(taskID int64, vulnClass, name string) bool {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return false
	}
	var exists bool
	_ = s.m.pg.QueryRow(`
		SELECT EXISTS(
			SELECT 1 FROM findings
			WHERE task_id = $1
			  AND lower(trim(name)) = lower(trim($2))
			  AND lower(trim(vulnclass)) = lower(trim($3))
		)`, taskID, name, vulnClass).Scan(&exists)
	return exists
}

// extractPartialSummary pulls a human-readable summary out of truncated JSON if a model hit max_tokens.
func extractPartialSummary(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, `"summary"`); idx >= 0 {
		rest := s[idx+len(`"summary"`):]
		if colon := strings.IndexByte(rest, ':'); colon >= 0 {
			rest = strings.TrimSpace(rest[colon+1:])
			if strings.HasPrefix(rest, `"`) {
				rest = rest[1:]
				if end := strings.IndexByte(rest, '"'); end > 0 {
					return firstLine(rest[:end], 220)
				}
				return firstLine(rest, 220)
			}
		}
	}
	if strings.HasPrefix(s, "{") {
		return ""
	}
	return firstLine(s, 220)
}

// classifyChatScanIntentWithLLM runs the fast LLM-first semantic intent router
// (using the configured Quick Scan Single Model such as Qwen3.5-9B with thinking disabled)
// to decide whether a natural-language chat message is conversational/quick-check OR an
// explicit command to launch a scan Mission Task. Only Chat-Only mode and explicit slash
// commands (/scan, /quickscan, /deepscan, /pentest, /sast) are decided deterministically.
func (s *Server) classifyChatScanIntentWithLLM(
	ctx context.Context,
	userMsg, scanEngine string,
	detectedTargets []string,
	workspacePath string,
	hasAttachments bool,
	overrideProfileID int64,
) quickscan.ChatScanIntent {
	if hard, decided := quickscan.CheckHardIntentControls(userMsg, scanEngine); decided {
		return hard
	}

	cands := s.resolveQuickScanCandidates(overrideProfileID)
	if len(cands) == 0 {
		log.Printf("[intent-gate] no classifier LLM available -> fail-safe chat mode")
		return quickscan.ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "llm_unavailable_failsafe",
			Confidence:       0,
			Reason:           "intent classifier LLM unavailable (fail-safe to chat; use /scan <target> to launch explicitly)",
		}
	}

	prompt := quickscan.BuildChatIntentClassifierPrompt(userMsg, scanEngine, detectedTargets, workspacePath, hasAttachments)
	maxAttempts := len(cands)
	if overrideProfileID > 0 {
		// When the operator explicitly picked a model in /chat, honor that override directly
		// instead of silently routing through default/other models.
		maxAttempts = 1
	} else if maxAttempts > 3 {
		maxAttempts = 3
	}
	var lastErr error
	var lastModel string
	for i := 0; i < maxAttempts; i++ {
		cand := cands[i]
		lastModel = cand.ModelName
		clsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if cand.Slot != nil && cand.Cfg.IsLocalEndpoint() {
			clsCtx = agent.WithLLMSlot(clsCtx, *cand.Slot)
		}
		started := time.Now()
		msg, cerr := completeQuickScanJSON(
			clsCtx,
			cand.Prov,
			cand.Cfg,
			cand.Slot,
			quickscan.ChatIntentClassifierSystemPrompt,
			[]llm.Message{llm.UserText(prompt)},
			160,
		)
		cancel()
		if cerr != nil {
			lastErr = cerr
			log.Printf("[intent-gate] LLM classify attempt %d/%d failed (%s, %dms): %v",
				i+1, maxAttempts, cand.ModelName, time.Since(started).Milliseconds(), cerr)
			if cand.ProfileID > 0 && s.llmHealth != nil {
				s.llmHealth.Trip(cand.ProfileID, cerr.Error(), false)
			}
			continue
		}
		if cand.ProfileID > 0 && s.llmHealth != nil {
			s.llmHealth.Pass(cand.ProfileID)
		}
		intent, perr := quickscan.ParseChatIntentClassification(msg.Text(), cand.ModelName)
		log.Printf("[intent-gate] model=%s elapsed=%dms category=%s conf=%.2f create_task=%v reason=%s",
			cand.ModelName, time.Since(started).Milliseconds(), intent.Category, intent.Confidence, intent.ShouldCreateTask, intent.Reason)
		if perr != nil {
			log.Printf("[intent-gate] JSON parse fallback (%s): %v", cand.ModelName, perr)
		}
		return intent
	}

	return quickscan.ChatScanIntent{
		ShouldCreateTask: false,
		Category:         "llm_unavailable_failsafe",
		Confidence:       0,
		Reason:           fmt.Sprintf("intent classifier failed after %d candidate(s) (%v) — fail-safe to chat", maxAttempts, lastErr),
		ModelUsed:        lastModel,
	}
}

// parseQuickScanDirectiveWithLLM uses the fast single Quick Scan model (e.g. Qwen3.5-9B)
// to translate a natural-language Thai/English chat request into a strictly grounded
// Quick Scan pipeline assignment (DAST or SAST, targets, excludes, inline auth, gates, proxy).
func (s *Server) parseQuickScanDirectiveWithLLM(
	ctx context.Context,
	userMsg, workspacePath string,
	fallbackTargets []string,
	defaultTemplate, defaultOp string,
	overrideProfileID int64,
) quickscan.DirectiveAssignment {
	fallback := quickscan.DefaultDirectiveAssignment(userMsg, workspacePath, fallbackTargets, defaultTemplate, defaultOp)
	prov, cfg, slot, modelName, err := s.resolveQuickScanProvider(overrideProfileID)
	if err != nil || prov == nil {
		return fallback
	}
	parseCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	if slot != nil && cfg.IsLocalEndpoint() {
		parseCtx = agent.WithLLMSlot(parseCtx, *slot)
	}
	prompt := quickscan.BuildDirectiveParserPrompt(userMsg, workspacePath, fallbackTargets, defaultTemplate, defaultOp)
	msg, err := completeQuickScanJSON(
		parseCtx,
		prov,
		cfg,
		slot,
		"You are a strict Quick Scan pipeline dispatcher. Output one compact valid JSON object only. Never invent targets or credentials.",
		[]llm.Message{llm.UserText(prompt)},
		450,
	)
	if err != nil {
		log.Printf("[quickscan] directive LLM parse fallback (%s): %v", modelName, err)
		return fallback
	}
	assigned, perr := quickscan.ParseAndGroundDirective(msg.Text(), userMsg, workspacePath, fallbackTargets, defaultTemplate, defaultOp)
	if perr != nil {
		log.Printf("[quickscan] directive JSON parse fallback (%s): %v", modelName, perr)
		return fallback
	}
	assigned.ModelUsed = modelName
	return assigned
}

// assessMissionBriefWithLLM runs a fast, unbiased Case Assessment evaluation BEFORE
// launching Quick Scan or Deep Scan so the platform understands WHAT the operator
// actually needs (core question, expected outputs, tailored investigation approach,
// out-of-scope VA noise to avoid, and best engine/gates) instead of assuming every
// IP/URL means generic OWASP Web VA.
func (s *Server) assessMissionBriefWithLLM(
	ctx context.Context,
	userMsg, activeEngine string,
	detectedTargets []string,
	workspacePath string,
	atts []chatAttachment,
	overrideProfileID int64,
) quickscan.MissionBrief {
	fallback := quickscan.DefaultMissionBrief(userMsg, activeEngine, detectedTargets, workspacePath)
	prov, cfg, slot, modelName, err := s.resolveQuickScanProvider(overrideProfileID)
	if err != nil || prov == nil {
		return fallback
	}
	var attLabels []string
	for _, a := range atts {
		label := strings.TrimSpace(a.Name)
		if label == "" {
			label = filepath.Base(strings.TrimSpace(a.Path))
		}
		if label != "" {
			attLabels = append(attLabels, label)
		}
	}
	evalCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	if slot != nil && cfg.IsLocalEndpoint() {
		evalCtx = agent.WithLLMSlot(evalCtx, *slot)
	}
	prompt := quickscan.BuildMissionBriefPrompt(userMsg, activeEngine, detectedTargets, workspacePath, attLabels)
	msg, cerr := completeQuickScanJSON(
		evalCtx,
		prov,
		cfg,
		slot,
		quickscan.MissionBriefSystemPrompt,
		[]llm.Message{llm.UserText(prompt)},
		520,
	)
	if cerr != nil {
		log.Printf("[mission-brief] LLM evaluation fallback (%s): %v", modelName, cerr)
		return fallback
	}
	brief, perr := quickscan.ParseAndGroundMissionBrief(msg.Text(), userMsg, activeEngine, detectedTargets, workspacePath)
	if perr != nil {
		log.Printf("[mission-brief] JSON parse fallback (%s): %v", modelName, perr)
		return fallback
	}
	brief.ModelUsed = modelName
	log.Printf("[mission-brief] model=%s nature=%s engine=%s framing=%s gates=%v question=%q",
		modelName, brief.MissionNature, brief.RecommendedEngine, brief.ReportFraming, brief.QuickGates, firstLine(brief.CoreQuestion, 90))
	return brief
}

// toolAssignQuickScanPipeline lets the Chat LLM explicitly assign and launch a
// Quick Scan DAST or 5-Stage SAST+SCA pipeline with structured parameters on any task.
func (s *Server) toolAssignQuickScanPipeline() actool.CoreTool {
	return wrTool(
		"assign_quick_scan_pipeline",
		"Assign and launch Malaria's deterministic + single-model Quick Scan pipeline (DAST Gates G1-G6 with httpx/katana/nuclei/Soft-404 Canary, OR 5-Stage SAST+SCA Gates S1-S5 with Opengrep/Trivy/AI IFA) for an authorized target URL/IP or source directory/git repo. Use this whenever the operator asks to run or re-run Quick Scan with specific targets, gates, excluded paths, inline auth headers, proxy, or SAST folder.",
		objSchema(map[string]any{
			"task_id":        strParam("Optional existing ARTEX task ID; if omitted, uses active task or creates one automatically."),
			"target_url":     strParam("Primary DAST web URL, domain, or IP:port (for DAST Quick Scan)."),
			"extra_urls":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional additional seed URLs on the target."},
			"source_path":    strParam("Local source folder path or git repository URL (for 5-Stage SAST+SCA Quick Scan)."),
			"operation":      strParam("Scan operation: full | explore_only | test_only | retest | retry_failed | sast (default: full for DAST, sast if source_path provided)."),
			"template_id":    strParam("Assessment template: adaptive_hunter | owasp_top10_2021 | owasp_api_2023 | owasp_wstg_v42."),
			"quick_gates":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional gate subset e.g. [\"G1\",\"G4\"] or [\"S1\",\"S2\",\"S3\",\"S4\",\"S5\"]."},
			"exclude_paths":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional path prefixes/patterns to exclude from scanning (e.g. [\"/logout\",\"/admin/delete\"])."},
			"auth_headers":   map[string]any{"type": "object", "description": "Optional inline auth headers map (e.g. {\"Authorization\":\"Bearer ...\",\"Cookie\":\"...\"})."},
			"proxy_url":      strParam("Optional explicit HTTP/HTTPS proxy URL for outbound scan requests."),
			"rate_limit_rps": map[string]any{"type": "integer", "description": "Optional max requests per second (1..50)."},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID       json.RawMessage   `json:"task_id"`
				TargetURL    string            `json:"target_url"`
				ExtraURLs    []string          `json:"extra_urls"`
				SourcePath   string            `json:"source_path"`
				Operation    string            `json:"operation"`
				TemplateID   string            `json:"template_id"`
				QuickGates   []string          `json:"quick_gates"`
				ExcludePaths []string          `json:"exclude_paths"`
				AuthHeaders  map[string]string `json:"auth_headers"`
				ProxyURL     string            `json:"proxy_url"`
				RateLimitRPS int               `json:"rate_limit_rps"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			sc := s.loadSharedContext()
			op := strings.ToLower(strings.TrimSpace(args.Operation))
			if op == "" {
				if strings.TrimSpace(args.SourcePath) != "" && strings.TrimSpace(args.TargetURL) == "" {
					op = "sast"
				} else if sc.ScanMode != "" {
					op = sc.ScanMode
				} else {
					op = "full"
				}
			}
			tid := s.resolveToolTaskID(ctx, args.TaskID)
			if tid <= 0 {
				label := strings.TrimSpace(args.TargetURL)
				if label == "" {
					label = strings.TrimSpace(args.SourcePath)
				}
				if label == "" {
					return actool.Errorf("target_url or source_path is required to assign Quick Scan pipeline"), nil
				}
				desc := fmt.Sprintf("Quick Scan: %s", label)
				goal := fmt.Sprintf("Execute Quick Scan (%s) on %s", op, label)
				tNew, terr := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{Name: desc})
				if terr != nil {
					return actool.Errorf(fmt.Sprintf("create task failed: %v", terr)), nil
				}
				tid, _ = strconv.ParseInt(tNew.ID, 10, 64)
				if tid > 0 {
					_, _ = ensureTaskAssetWorkspace(tid, label)
				}
				s.seed(tNew, desc+" "+goal)
				s.engine.Pause(tNew.ID, agent.AbortPausedByUser)
				_ = s.m.ApplyTaskPause(tNew.ID)
			}
			res, err := s.executeScanOperationWithOptions(ctx, tid, ScanOperationOptions{
				Operation:    op,
				ScanEngine:   "quick",
				TargetURL:    strings.TrimSpace(args.TargetURL),
				ExtraURLs:    args.ExtraURLs,
				SourcePath:   strings.TrimSpace(args.SourcePath),
				TemplateID:   strings.TrimSpace(args.TemplateID),
				QuickGates:   args.QuickGates,
				ExcludePaths: args.ExcludePaths,
				AuthHeaders:  args.AuthHeaders,
				ProxyURL:     strings.TrimSpace(args.ProxyURL),
				RateLimitRPS: args.RateLimitRPS,
				BundleID:     sc.BundleID,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("assign_quick_scan_pipeline failed: %v", err)), nil
			}
			res["governance_url"] = fmt.Sprintf("/function/tasks/detail?id=%d", tid)
			return jsonResult(res)
		},
	)
}
