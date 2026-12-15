package quickscan

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// AIHelperFunc invokes the single configured Quick Scan AI model for either
// "ai_refine" (validating/enriching logic candidates) or "ai_fallback" (handling
// a gate where deterministic logic failed). Returning ok=false leaves the gate
// in its typed failure state so the orchestrator can degrade gracefully and let
// the operator decide the next step.
type AIHelperFunc func(ctx context.Context, spec GateSpec, stage string, logicOut LogicOutput, intentID int64) (summary string, findingsAdded int, modelUsed string, ok bool, err error)

// WatchdogSnapshot carries live gate progress telemetry to the AI Watchdog supervisor
// so the single Quick Scan model can detect infinite loops, stalls, or diminishing returns.
type WatchdogSnapshot struct {
	GateID         string   `json:"gate_id"`
	GateName       string   `json:"gate_name"`
	Phase          string   `json:"phase"`
	ElapsedSec     int      `json:"elapsed_sec"`
	IdleSec        int      `json:"idle_sec"`
	ProgressEvents int      `json:"progress_events"`
	DeltaProgress  int      `json:"delta_progress"`
	RequestsSent   int      `json:"requests_sent"`
	DeltaRequests  int      `json:"delta_requests"`
	VisitedPages   int      `json:"visited_pages"`
	StallChecks    int      `json:"stall_checks"`
	LastActivity   string   `json:"last_activity"`
	RecentSamples  []string `json:"recent_samples"`
}

// WatchdogDecision is the AI supervisor's verdict on whether a running gate should
// continue executing or advance cleanly to the next gate (preserving partial work).
type WatchdogDecision struct {
	Decision  string `json:"decision"` // "continue" | "advance"
	Reason    string `json:"reason"`
	ModelUsed string `json:"model_used,omitempty"`
}

// WatchdogFunc asks the single Quick Scan AI model whether an actively running gate
// is making healthy progress or is stuck in a loop/stall and should move to the next gate.
type WatchdogFunc func(ctx context.Context, snap WatchdogSnapshot) (WatchdogDecision, error)

// Callbacks bridges the Quick Scan orchestrator with ARTEX's Exploration Graph,
// findings store, scorecard persistence, and Quality Gate without circular imports.
type Callbacks struct {
	CreateGateIntent  func(ctx context.Context, spec GateSpec) (int64, error)
	FinishGateIntent  func(ctx context.Context, intentID int64, state string, meta map[string]any) error
	RecordFact        func(ctx context.Context, intentID int64, summary, detail string) error
	RecordFinding     func(ctx context.Context, intentID int64, f CandidateFinding) error
	RecordAssets      func(ctx context.Context, intentID int64, urls []string) int
	SaveScorecard     func(results []db.QuickGateResult, running bool) error
	SaveTelemetry     func(tel db.ScanTelemetry) error
	UpdateQualityGate func(gateStatus, exitCode, exitReason string, checks []db.GateCheckItem) error
	RunAI             AIHelperFunc
	CheckWatchdog     WatchdogFunc
	WatchdogInterval  time.Duration // default 30s when CheckWatchdog != nil
	PerGateTimeout    time.Duration // <= 0 means UNLIMITED gate duration (supervised by CheckWatchdog)
}

// RunReport summarizes a completed (or partially degraded) Quick Scan run.
type RunReport struct {
	Results       []db.QuickGateResult `json:"results"`
	Telemetry     db.ScanTelemetry     `json:"telemetry"`
	PassedCount   int                  `json:"passed_count"`
	FailedCount   int                  `json:"failed_count"`
	SkippedCount  int                  `json:"skipped_count"`
	AIUsedCount   int                  `json:"ai_used_count"`
	GateStatus    string               `json:"gate_status"` // ready | ready_incomplete | failed
	ExitCode      string               `json:"exit_code"`   // Success | WAFBlocked | FailureToLogin | UntestedAssetsRemaining
	ExitReason    string               `json:"exit_reason"`
	ShortCircuit  bool                 `json:"short_circuit"`
}

func computeTrustScore(st *RunState, results []db.QuickGateResult, kind string) (int, string) {
	if len(results) == 0 {
		return 0, "Low (Review Required)"
	}
	passed := 0
	failed := 0
	aiUsed := 0
	for _, r := range results {
		if r.AIUsed {
			aiUsed++
		}
		switch r.Outcome {
		case OutcomePassed, OutcomePassedAIRefined, OutcomePassedAIFallback:
			passed++
		case OutcomeFailedWAF, OutcomeFailedAuth, OutcomeFailedUnreach, OutcomeFailedTool:
			failed++
		}
	}
	// 1) Gate completion coverage (0..35 pts)
	score := (passed * 35) / len(results)

	// 2) Anti-false-positive assurance (0..15 pts)
	if kind == "sast" {
		if len(st.SASTScanFiles) > 0 {
			score += 15
		}
	} else if st.Soft404 != nil && st.Soft404.Calibrated {
		score += 15
	}

	// 3) Real verification depth (0..20 pts) — prevents shallow scans from showing fake 100/100!
	if kind == "sast" {
		if len(st.SASTScanFiles) > 0 {
			score += 10
		}
		if st.DependenciesCount > 0 || aiUsed > 0 {
			score += 10
		}
	} else {
		if len(st.DiscoveredAPIs) > 0 || len(st.SPAForms) > 0 || (!st.IsSPA && len(st.KnownURLs) >= 5) {
			score += 10
		}
		if st.ActiveInputProbes > 0 || aiUsed > 0 {
			score += 10
		}
	}

	// 4) Evidence schema & SHA-256 grounding invariant (15 pts when at least 1 gate passed)
	if passed > 0 {
		score += 15
	}

	// 5) Multi-signal depth (0..15 pts based on distinct active deterministic engines)
	toolBonus := len(st.ActiveTools) * 3
	if toolBonus > 15 {
		toolBonus = 15
	}
	score += toolBonus

	// Deduct penalty for unresolved gate failures
	score -= failed * 8

	// Honest SPA coverage cap: if target is an SPA with zero discovered APIs and zero AI review,
	// never claim High (Audit-Ready).
	if kind != "sast" && st.IsSPA && len(st.DiscoveredAPIs) == 0 && aiUsed == 0 && score > 65 {
		score = 65
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	level := "Low (Review Required)"
	switch {
	case score >= 85 && failed == 0:
		level = "High (Audit-Ready)"
	case score >= 60:
		level = "Moderate (Partial Coverage)"
	}
	return score, level
}

func buildLiveTelemetry(st *RunState, results []db.QuickGateResult, currentPhase, currentGate, exitCode string) db.ScanTelemetry {
	kind := st.ScanKind
	if kind == "" {
		if len(results) > 0 && strings.HasPrefix(results[0].GateID, "S") {
			kind = "sast"
		} else {
			kind = "dast"
		}
	}
	findingsTotal := 0
	for _, r := range results {
		findingsTotal += r.FindingsCount
	}
	trustScore, assurance := computeTrustScore(st, results, kind)
	softCal := st.Soft404 != nil && st.Soft404.Calibrated
	prog := st.SnapshotProgress()
	st.progressMu.Lock()
	toolsCopy := append([]string(nil), st.ActiveTools...)
	st.progressMu.Unlock()
	return db.ScanTelemetry{
		ScanKind:          kind,
		VisitedPages:      prog.VisitedPages,
		RequestsSent:      prog.RequestsSent,
		FilesScanned:      len(st.SASTScanFiles),
		FilesSkipped:      st.SASTSkipped,
		DependenciesCount: st.DependenciesCount,
		Languages:         append([]string(nil), st.SASTLanguages...),
		CurrentPhase:      currentPhase,
		CurrentGate:       currentGate,
		ActiveTools:       toolsCopy,
		FindingsTotal:     findingsTotal,
		Soft404Calibrated: softCal,
		Soft404Suppressed: st.Soft404Suppressed,
		TrustScore:        trustScore,
		AssuranceLevel:    assurance,
		ExitCode:          exitCode,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
	}
}

// ExecutePipeline runs the resolved Quick Scan Gate Plan sequentially using the
// 3-Stage Gate State Machine (Logic -> AI Refine -> AI Fallback) with graceful
// non-blocking error degradation, strict finding schema validation, and live telemetry.
func ExecutePipeline(ctx context.Context, plan []GateSpec, st *RunState, cb Callbacks) RunReport {
	defer func() {
		if st != nil && st.SASTCleanupDir != "" {
			_ = os.RemoveAll(st.SASTCleanupDir)
		}
	}()

	perGate := cb.PerGateTimeout
	aiTurnTimeout := 5 * time.Minute
	if perGate > 0 {
		aiTurnTimeout = perGate * 2
	}
	watchInterval := cb.WatchdogInterval
	if watchInterval <= 0 {
		watchInterval = 30 * time.Second
	}
	if st.RecordedFingerprints == nil {
		st.RecordedFingerprints = map[string]bool{}
	}

	results := make([]db.QuickGateResult, 0, len(plan))
	// Pre-populate queued placeholders so UI Scorecard renders live progress.
	for _, spec := range plan {
		results = append(results, db.QuickGateResult{
			GateID:   spec.ID,
			GateName: spec.Name,
			Phase:    spec.Phase,
			Outcome:  OutcomeSkipped,
			Stage:    "pending",
			Summary:  "Queued",
		})
	}
	if cb.SaveScorecard != nil {
		_ = cb.SaveScorecard(results, true)
	}
	if cb.SaveTelemetry != nil {
		_ = cb.SaveTelemetry(buildLiveTelemetry(st, results, "starting", "", "Running"))
	}

	shortCircuited := false
	for idx, spec := range plan {
		if ctx.Err() != nil {
			results[idx].Outcome = OutcomeSkipped
			results[idx].Stage = "cancelled"
			results[idx].Summary = "Cancelled by operator"
			continue
		}
		if shortCircuited {
			results[idx].Outcome = OutcomeSkipped
			results[idx].Stage = "skipped"
			results[idx].Summary = "Skipped because initial discovery gate halted"
			continue
		}

		started := time.Now()
		results[idx].Outcome = OutcomeRunning
		results[idx].Stage = "logic"
		results[idx].Summary = "Running deterministic logic checks..."

		var intentID int64
		if cb.CreateGateIntent != nil {
			if id, err := cb.CreateGateIntent(ctx, spec); err == nil {
				intentID = id
				results[idx].IntentID = id
			}
		}
		if cb.SaveScorecard != nil {
			_ = cb.SaveScorecard(results, true)
		}
		if cb.SaveTelemetry != nil {
			_ = cb.SaveTelemetry(buildLiveTelemetry(st, results, spec.Phase, spec.ID, "Running"))
		}

		st.ResetGateProgress(fmt.Sprintf("%s %s started", spec.ID, spec.Name))
		var gateCtx context.Context
		var cancel context.CancelFunc
		if perGate > 0 {
			gateCtx, cancel = context.WithTimeout(ctx, perGate)
		} else {
			// Unlimited gate duration: runs until natural completion, operator stop, or AI Watchdog advance.
			gateCtx, cancel = context.WithCancel(ctx)
		}

		// Launch AI Watchdog supervisor goroutine if configured.
		var watchdogMu struct {
			advanced bool
			reason   string
			model    string
			used     bool
		}
		watchStop := make(chan struct{})
		watchDone := make(chan struct{})
		if cb.CheckWatchdog != nil {
			go func() {
				defer close(watchDone)
				ticker := time.NewTicker(watchInterval)
				defer ticker.Stop()
				prevProg := 0
				prevReq := 0
				stallStreak := 0
				for {
					select {
					case <-watchStop:
						return
					case <-ctx.Done():
						return
					case <-ticker.C:
					}
					pSnap := st.SnapshotProgress()
					elapsedSec := int(time.Since(started).Seconds())
					idleSec := 0
					if !pSnap.LastProgressAt.IsZero() {
						idleSec = int(time.Since(pSnap.LastProgressAt).Seconds())
					}
					deltaProg := pSnap.ProgressEvents - prevProg
					deltaReq := pSnap.RequestsSent - prevReq
					prevProg = pSnap.ProgressEvents
					prevReq = pSnap.RequestsSent
					if deltaProg <= 0 {
						stallStreak++
					} else {
						stallStreak = 0
					}
					ws := WatchdogSnapshot{
						GateID:         spec.ID,
						GateName:       spec.Name,
						Phase:          spec.Phase,
						ElapsedSec:     elapsedSec,
						IdleSec:        idleSec,
						ProgressEvents: pSnap.ProgressEvents,
						DeltaProgress:  deltaProg,
						RequestsSent:   pSnap.RequestsSent,
						DeltaRequests:  deltaReq,
						VisitedPages:   pSnap.VisitedPages,
						StallChecks:    stallStreak,
						LastActivity:   pSnap.LastActivity,
						RecentSamples:  pSnap.RecentSamples,
					}
					wCtx, wCancel := context.WithTimeout(ctx, 20*time.Second)
					dec, wErr := cb.CheckWatchdog(wCtx, ws)
					wCancel()
					if wErr != nil {
						// Safety net if AI Watchdog LLM itself is unreachable during a prolonged stall
						if stallStreak >= 4 {
							watchdogMu.advanced = true
							watchdogMu.reason = fmt.Sprintf("stalled for %ds with zero new progress (AI watchdog unreachable)", idleSec)
							cancel()
							return
						}
						continue
					}
					watchdogMu.used = true
					watchdogMu.model = dec.ModelUsed
					if strings.EqualFold(strings.TrimSpace(dec.Decision), "advance") {
						watchdogMu.advanced = true
						watchdogMu.reason = strings.TrimSpace(dec.Reason)
						if watchdogMu.reason == "" {
							watchdogMu.reason = "AI Watchdog detected stall/loop and advanced to next gate"
						}
						cancel()
						return
					}
					// AI Watchdog decided to continue — surface live supervisor note on Scorecard
					reasonShort := firstLineClip(strings.TrimSpace(dec.Reason), 100)
					if reasonShort == "" {
						reasonShort = "healthy progress"
					}
					resultsCopy := make([]db.QuickGateResult, len(results))
					copy(resultsCopy, results)
					resultsCopy[idx].Summary = fmt.Sprintf("Running (%ds · AI Watchdog: continue — %s)", elapsedSec, reasonShort)
					resultsCopy[idx].AIUsed = true
					resultsCopy[idx].ModelUsed = dec.ModelUsed
					if cb.SaveScorecard != nil {
						_ = cb.SaveScorecard(resultsCopy, true)
					}
					if cb.SaveTelemetry != nil {
						st.progressMu.Lock()
						toolsCopy := append([]string(nil), st.ActiveTools...)
						st.progressMu.Unlock()
						kind := st.ScanKind
						if kind == "" {
							kind = "dast"
						}
						_ = cb.SaveTelemetry(db.ScanTelemetry{
							ScanKind:     kind,
							VisitedPages: pSnap.VisitedPages,
							RequestsSent: pSnap.RequestsSent,
							CurrentPhase: spec.Phase,
							CurrentGate:  spec.ID,
							ActiveTools:  toolsCopy,
							ExitCode:     "Running",
							UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
						})
					}
				}
			}()
		} else {
			close(watchDone)
		}

		logicOut := RunLogicGate(gateCtx, spec.ID, st)
		close(watchStop)
		<-watchDone
		cancel()

		if watchdogMu.advanced {
			note := fmt.Sprintf("AI Watchdog advanced after %ds: %s", int(time.Since(started).Seconds()), watchdogMu.reason)
			if logicOut.Status == LogicFailUnreach || logicOut.Status == LogicFailError {
				// Preserve collected work cleanly instead of aborting the whole pipeline as unreachable
				logicOut.Status = LogicPass
				logicOut.FailureCode = ""
				logicOut.FailureDetail = ""
			}
			if logicOut.Summary == "" {
				logicOut.Summary = note
			} else {
				logicOut.Summary = fmt.Sprintf("%s (%s)", logicOut.Summary, note)
			}
		}

		assetsAdded := 0
		if len(logicOut.DiscoveredURLs) > 0 && cb.RecordAssets != nil {
			assetsAdded = cb.RecordAssets(ctx, intentID, logicOut.DiscoveredURLs)
		}

		findingsAdded := 0
		for _, cf := range logicOut.Findings {
			if !cf.Confirmed || cb.RecordFinding == nil {
				continue
			}
			norm, verr := ValidateAndNormalizeFinding(cf)
			if verr != nil {
				continue
			}
			fp := FindingFingerprint(norm)
			if st.RecordedFingerprints[fp] {
				continue
			}
			if err := cb.RecordFinding(ctx, intentID, norm); err == nil {
				st.RecordedFingerprints[fp] = true
				findingsAdded++
			}
		}

		res := db.QuickGateResult{
			GateID:        spec.ID,
			GateName:      spec.Name,
			Phase:         spec.Phase,
			IntentID:      intentID,
			Stage:         "logic",
			Summary:       logicOut.Summary,
			FailureCode:   logicOut.FailureCode,
			FailureDetail: logicOut.FailureDetail,
			AssetsCount:   assetsAdded,
			FindingsCount: findingsAdded,
			VisitedPages:  logicOut.VisitedPages,
			RequestsSent:  logicOut.RequestsSent,
			ToolsUsed:     append([]string(nil), logicOut.ToolsUsed...),
			AIUsed:        watchdogMu.used,
			ModelUsed:     watchdogMu.model,
		}

		switch logicOut.Status {
		case LogicPass:
			res.Outcome = OutcomePassed
			if cb.RecordFact != nil {
				_ = cb.RecordFact(ctx, intentID, fmt.Sprintf("[QuickScan %s] %s", spec.ID, logicOut.Summary), logicOut.Detail)
			}

		case LogicNeedsAI:
			// Stage 2: Invoke single Quick Scan AI model to validate/refine candidates.
			if cb.RunAI != nil {
				res.Stage = "ai_refine"
				res.AIUsed = true
				aiCtx, aiCancel := context.WithTimeout(ctx, aiTurnTimeout)
				aiSum, aiFindings, modelUsed, ok, aiErr := cb.RunAI(aiCtx, spec, "ai_refine", logicOut, intentID)
				aiCancel()
				res.ModelUsed = modelUsed
				res.FindingsCount += aiFindings
				if ok && aiErr == nil {
					res.Outcome = OutcomePassedAIRefined
					if aiSum != "" {
						res.Summary = aiSum
					}
				} else {
					// Keep deterministic findings/facts, mark cleanly without crashing pipeline.
					res.Outcome = OutcomePassed
					if aiErr != nil {
						res.Summary = fmt.Sprintf("%s (Quick AI refine unavailable: %v)", logicOut.Summary, aiErr)
					}
				}
			} else {
				res.Outcome = OutcomePassed
				if cb.RecordFact != nil {
					_ = cb.RecordFact(ctx, intentID, fmt.Sprintf("[QuickScan %s] %s", spec.ID, logicOut.Summary), logicOut.Detail)
				}
			}

		case LogicFailWAF, LogicFailAuth, LogicFailUnreach, LogicFailError:
			// Stage 3: Attempt bounded single-model AI fallback on ALL failed gates (including G1 Unreachable
			// so the Quick Scan model produces a clear root-cause diagnostic on VPN/proxy/port issues);
			// if AI also cannot resolve it, degrade gracefully to typed failure outcome.
			fallbackSolved := false
			if cb.RunAI != nil {
				res.Stage = "ai_fallback"
				res.AIUsed = true
				aiCtx, aiCancel := context.WithTimeout(ctx, aiTurnTimeout)
				aiSum, aiFindings, modelUsed, ok, aiErr := cb.RunAI(aiCtx, spec, "ai_fallback", logicOut, intentID)
				aiCancel()
				res.ModelUsed = modelUsed
				res.FindingsCount += aiFindings
				if ok && aiErr == nil {
					fallbackSolved = true
					res.Outcome = OutcomePassedAIFallback
					res.FailureCode = ""
					res.FailureDetail = ""
					if aiSum != "" {
						res.Summary = aiSum
					}
				} else {
					if aiSum != "" {
						res.Summary = aiSum
					}
					if aiErr != nil && res.FailureDetail == "" {
						res.FailureDetail = aiErr.Error()
					}
				}
			}
			if !fallbackSolved {
				switch logicOut.Status {
				case LogicFailWAF:
					res.Outcome = OutcomeFailedWAF
					if res.FailureCode == "" {
						res.FailureCode = "WAFBlocked"
					}
				case LogicFailAuth:
					res.Outcome = OutcomeFailedAuth
					if res.FailureCode == "" {
						res.FailureCode = "FailureToLogin"
					}
				case LogicFailUnreach:
					res.Outcome = OutcomeFailedUnreach
					if res.FailureCode == "" {
						res.FailureCode = "Unreachable"
					}
					if spec.ID == GateReachability || spec.ID == GateSASTDiscovery {
						shortCircuited = true
					}
				default:
					res.Outcome = OutcomeFailedTool
					if res.FailureCode == "" {
						res.FailureCode = "ToolError"
					}
				}
				if cb.RecordFact != nil {
					_ = cb.RecordFact(ctx, intentID,
						fmt.Sprintf("[QuickScan %s · %s] %s", spec.ID, res.Outcome, res.Summary),
						fmt.Sprintf("failure_code=%s detail=%s ai_attempted=%v", res.FailureCode, res.FailureDetail, res.AIUsed))
				}
			}
		}

		res.DurationMs = time.Since(started).Milliseconds()
		res.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		results[idx] = res

		if cb.FinishGateIntent != nil && intentID > 0 {
			intentState := "done"
			if IsFailedOutcome(res.Outcome) {
				intentState = "blocked"
			}
			_ = cb.FinishGateIntent(ctx, intentID, intentState, map[string]any{
				"execution_tier": "quick",
				"gate_id":        res.GateID,
				"gate_name":      res.GateName,
				"gate_outcome":   res.Outcome,
				"gate_stage":     res.Stage,
				"failure_code":   res.FailureCode,
				"failure_detail": res.FailureDetail,
				"ai_used":        res.AIUsed,
				"model_used":     res.ModelUsed,
				"result_summary": res.Summary,
			})
		}
		if cb.SaveScorecard != nil {
			_ = cb.SaveScorecard(results, true)
		}
		if cb.SaveTelemetry != nil {
			_ = cb.SaveTelemetry(buildLiveTelemetry(st, results, spec.Phase, spec.ID, "Running"))
		}
	}

	report := buildRunReport(results, shortCircuited)
	report.Telemetry = buildLiveTelemetry(st, results, "complete", "", report.ExitCode)
	if cb.SaveTelemetry != nil {
		_ = cb.SaveTelemetry(report.Telemetry)
	}
	if cb.SaveScorecard != nil {
		_ = cb.SaveScorecard(results, false)
	}
	if cb.UpdateQualityGate != nil {
		checks := make([]db.GateCheckItem, 0, len(results))
		for _, r := range results {
			checks = append(checks, db.GateCheckItem{
				Name:   fmt.Sprintf("QuickScan %s · %s", r.GateID, r.GateName),
				Passed: !IsFailedOutcome(r.Outcome) && r.Outcome != OutcomeSkipped,
				Detail: fmt.Sprintf("[%s / %s] %s", r.Outcome, r.Stage, r.Summary),
			})
		}
		_ = cb.UpdateQualityGate(report.GateStatus, report.ExitCode, report.ExitReason, checks)
	}
	return report
}

func buildRunReport(results []db.QuickGateResult, shortCircuit bool) RunReport {
	rep := RunReport{
		Results:      results,
		ShortCircuit: shortCircuit,
		GateStatus:   "ready",
		ExitCode:     "Success",
		ExitReason:   "All Quick Scan gates completed cleanly.",
	}
	var wafFails, authFails, unreachFails, otherFails, cancelledCount int
	for _, r := range results {
		if r.AIUsed {
			rep.AIUsedCount++
		}
		if r.Stage == "cancelled" {
			cancelledCount++
		}
		switch r.Outcome {
		case OutcomePassed, OutcomePassedAIRefined, OutcomePassedAIFallback:
			rep.PassedCount++
		case OutcomeSkipped:
			rep.SkippedCount++
		case OutcomeFailedWAF:
			rep.FailedCount++
			wafFails++
		case OutcomeFailedAuth:
			rep.FailedCount++
			authFails++
		case OutcomeFailedUnreach:
			rep.FailedCount++
			unreachFails++
		default:
			rep.FailedCount++
			otherFails++
		}
	}
	if cancelledCount > 0 && rep.FailedCount == 0 {
		rep.GateStatus = "ready_incomplete"
		rep.ExitCode = "Cancelled"
		rep.ExitReason = fmt.Sprintf("Quick Scan was cancelled by operator after %d completed gate(s) (%d gate(s) cancelled).", rep.PassedCount, cancelledCount)
		return rep
	}
	if rep.FailedCount > 0 {
		rep.GateStatus = "ready_incomplete"
		switch {
		case shortCircuit && unreachFails > 0:
			rep.GateStatus = "failed"
			rep.ExitCode = "UntestedAssetsRemaining"
			if len(results) > 0 && results[0].GateID == GateSASTDiscovery {
				rep.ExitReason = "SAST Quick Scan halted at Gate S1 because source directory or git repository was unreachable."
			} else {
				rep.ExitReason = "Quick Scan halted at Gate G1 because target host was unreachable."
			}
		case wafFails > 0:
			rep.ExitCode = "WAFBlocked"
			rep.ExitReason = fmt.Sprintf("Quick Scan completed %d gate(s), but %d gate(s) were blocked by WAF/rate-limit; choose Quick Retry or Deep Scan in Governance & Safety.", rep.PassedCount, wafFails)
		case authFails > 0:
			rep.ExitCode = "FailureToLogin"
			rep.ExitReason = fmt.Sprintf("Quick Scan completed %d gate(s), but %d gate(s) require authentication/session bundle.", rep.PassedCount, authFails)
		default:
			rep.ExitCode = "UntestedAssetsRemaining"
			rep.ExitReason = fmt.Sprintf("Quick Scan completed %d gate(s) with %d gate failure(s); review Gate Scorecard to retry or escalate to Deep Scan.", rep.PassedCount, otherFails+unreachFails)
		}
	}
	return rep
}
