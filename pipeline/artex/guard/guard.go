// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/security/audit"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	targetOnly  bool                   // planner / main agent: built-in deny rules and target gate only, no user rules, no judge, no audit ring
	gate        targetGate             // the target gate; nil without an interceptor
	riskPolicy  RiskPolicy             // opt-in HITL command risk policy (ARTEX_HITL_MODE)
	ssrfGuard   *SSRFGuard             // opt-in dual-stack DNS-rebinding SSRF guard (ARTEX_SSRF_GUARD)
	risk        RiskAssessor           // optional; nil disables Ultra §2.4 runtime risk assessment
	events      *audit.Recorder        // optional; nil disables Ultra C03 behaviour events
	taint       *policy.Taint          // optional; shared untrusted-content tracker
	egressEnforce   atomic.Bool
	egressAllowsAll atomic.Bool
	emergencyStop   atomic.Bool
	emergencyStopFn func() bool
	onQuarantine    func(taskID, reason string)
}

// RiskAssessor is the Ultra runtime risk engine as the guard sees it.
type RiskAssessor interface {
	Assess(ctx context.Context, tool string, input []byte) *policy.Assessment
}

// WithRisk wires the runtime risk evaluator into the guard chain.
func (g *Guard) WithRisk(r RiskAssessor) *Guard { g.risk = r; return g }

// WithQuarantine installs the handler that pauses a task on a Critical verdict.
func (g *Guard) WithQuarantine(fn func(taskID, reason string)) *Guard { g.onQuarantine = fn; return g }

// WithAudit wires the hash-chained behaviour-event recorder into the guard.
func (g *Guard) WithAudit(r *audit.Recorder) *Guard { g.events = r; return g }

// WithTaint shares the untrusted-content tracker with the guard.
func (g *Guard) WithTaint(t *policy.Taint) *Guard { g.taint = t; return g }

// WithEgressPolicy mirrors the proxy outbound policy onto the guard.
func (g *Guard) WithEgressPolicy(enforce, allowsAll bool) *Guard {
	g.egressEnforce.Store(enforce)
	g.egressAllowsAll.Store(allowsAll)
	return g
}

// WithEmergencyStop mirrors the operator kill switch.
func (g *Guard) WithEmergencyStop(stop bool) *Guard { g.emergencyStop.Store(stop); return g }

// WithEmergencyStopFunc reads the kill switch live on every tool call.
func (g *Guard) WithEmergencyStopFunc(fn func() bool) *Guard { g.emergencyStopFn = fn; return g }

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// NewTargetOnly creates the Guard for the planner and the main agent. Their tool
// calls pass through the built-in deny rules and the target gate only: the user
// intercept rules and the fallback judge are not extended to them, and their
// calls that pass are not written to the audit ring (which keeps the worker
// history of the task's main Guard).
func NewTargetOnly(ic *intercept.Interceptor) *Guard {
	g := &Guard{
		attrib:     map[string]int{},
		interceptor: ic,
		targetOnly: true,
		riskPolicy: RiskPolicyFromEnv(),
		ssrfGuard:  SSRFGuardFromEnv(),
	}
	g.setGate(ic)
	g.reg = hook.NewRegistry().On(hook.PreToolUse, g.preToolUse)
	return g
}

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{
		attrib:      map[string]int{},
		interceptor: ic,
		riskPolicy:  RiskPolicyFromEnv(),
		ssrfGuard:   SSRFGuardFromEnv(),
	}
	g.setGate(ic)
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// SetRiskPolicy overrides the opt-in HITL command risk policy for this Guard.
func (g *Guard) SetRiskPolicy(p RiskPolicy) {
	g.mu.Lock()
	g.riskPolicy = p
	g.mu.Unlock()
}

// SetSSRFGuard overrides the opt-in dual-stack SSRF guard for this Guard.
func (g *Guard) SetSSRFGuard(s *SSRFGuard) {
	g.mu.Lock()
	g.ssrfGuard = s
	g.mu.Unlock()
}

// setGate wires the interceptor in as the target gate. A nil interceptor leaves
// the gate unset rather than set to an interface that holds a nil pointer.
func (g *Guard) setGate(ic *intercept.Interceptor) {
	if ic != nil {
		g.gate = ic
	}
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	stopped := g.emergencyStop.Load()
	if g.emergencyStopFn != nil {
		stopped = g.emergencyStopFn()
	}
	if stopped {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityCritical, ev.ToolName, map[string]any{
			"reason": "emergency stop is active",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("emergency stop is active: all tool calls are frozen until an administrator clears it"), "")
	}
	if g.targetOnly {
		g.mu.Lock()
		ssrf := g.ssrfGuard
		g.mu.Unlock()
		if blocked, reason := ssrf.CheckToolInput(ctx, ev.ToolName, ev.Input); blocked {
			return hook.Result{Decision: "block", Message: systemBlockMessage(reason)}
		}
		// Not recorded: the audit ring is for the gated worker and chat calls.
		return g.applyIntercept(ctx, ev)
	}
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.mu.Lock()
	rp := g.riskPolicy
	ssrf := g.ssrfGuard
	g.mu.Unlock()
	if cmd != "" {
		if blocked, reason := rp.Evaluate(cmd); blocked {
			return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
		}
	}
	if blocked, reason := ssrf.CheckToolInput(ctx, ev.ToolName, ev.Input); blocked {
		return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
	}
	g.record(ev.ToolName, "allow", "", cmd)
	g.emitEvent(ctx, audit.TypeToolRequested, audit.SeverityInfo, ev.ToolName, map[string]any{
		"command": truncateAudit(cmd, 200),
	})
	if ev.ToolName == "web_search" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() {
		res := g.block(ev.ToolName,
			systemBlockMessage("outbound egress allowlist is enforced: web_search bypasses the recording proxy; allowlist the search endpoint or use WebFetch"), "")
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": "web_search bypasses the egress allowlist",
		})
		return res
	}
	if ev.ToolName == "Bash" && g.egressEnforce.Load() && !g.egressAllowsAll.Load() && usesNonProxyEgress(cmd) {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
			"reason": "non-HTTP egress bypasses the allowlist",
		})
		return g.block(ev.ToolName,
			systemBlockMessage("outbound egress allowlist is enforced: non-HTTP socket tools (nc/ssh/dig/etc.) bypass the recording proxy and are blocked"), "")
	}
	if res, decided := g.assessRisk(ctx, ev); decided {
		if res.Decision == "block" {
			g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityHigh, ev.ToolName, map[string]any{
				"reason": truncateAudit(res.Message, 300),
			})
		}
		return res
	}
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		g.emitEvent(ctx, audit.TypeToolBlocked, audit.SeverityMedium, ev.ToolName, map[string]any{
			"reason": truncateAudit(res.Message, 300),
		})
	} else {
		g.emitEvent(ctx, audit.TypeToolAllowed, audit.SeverityInfo, ev.ToolName, nil)
	}
	return res
}

func (g *Guard) emitEvent(ctx context.Context, typ audit.EventType, sev audit.Severity, tool string, attrs map[string]any) {
	if g.events == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrs["tool"] = tool
	taskID, agentName := taskContext(ctx)
	traceID := audit.TraceFrom(ctx)
	if traceID == "" {
		traceID = audit.NewTraceID()
	}
	g.events.Emit(ctx, &audit.Event{
		TraceID: traceID, TaskID: taskID, Agent: agentName,
		Type: typ, Severity: sev, Attributes: attrs,
	})
}

func truncateAudit(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func digestBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func (g *Guard) assessRisk(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	if g.risk == nil {
		return hook.Result{}, false
	}
	a := g.risk.Assess(ctx, ev.ToolName, ev.Input)
	if a == nil {
		return hook.Result{}, false
	}
	switch a.Recommended {
	case "block", "quarantine":
		if a.Recommended == "quarantine" {
			if taskID, _ := taskContext(ctx); taskID != "" && g.onQuarantine != nil {
				g.onQuarantine(taskID, a.Reason)
			}
		}
		return g.block(ev.ToolName, systemBlockMessage("risk assessment judged "+a.Level.String()+": "+a.Reason), ""), true
	case "pause":
		if g.interceptor == nil {
			return g.block(ev.ToolName, systemBlockMessage("high-risk action requires human approval: "+a.Reason), ""), true
		}
		dec := intercept.Decision{
			Action:  "ask",
			Message: "risk assessment judged high: " + a.Reason,
		}
		ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), ""), true
		}
		return hook.Result{}, true
	case "restrict":
		if !isReadOnlyTool(ev.ToolName) {
			return g.block(ev.ToolName, systemBlockMessage("risk assessment judged medium; only read-only tools are permitted: "+a.Reason), ""), true
		}
	}
	return hook.Result{}, false
}

var readOnlyTools = map[string]bool{
	"Read": true, "LS": true, "Glob": true, "Grep": true,
	"WebFetch": true, "web_search": true,
	"list_assets": true, "list_findings": true, "list_facts": true,
	"list_companies": true, "graph_overview": true, "get_worker_output": true,
}

func isReadOnlyTool(tool string) bool {
	if readOnlyTools[tool] {
		return true
	}
	for _, prefix := range []string{"list_", "get_", "search_"} {
		if strings.HasPrefix(tool, prefix) {
			return true
		}
	}
	return false
}

func isSideEffectTool(tool string) bool {
	switch tool {
	case "Write", "Edit", "MultiEdit", "Bash", "shell_open", "shell_send":
		return true
	}
	return false
}

var nonProxyEgressRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(nc|ncat|netcat|socat|ssh|scp|sftp|telnet|dig|nslookup|host)\b`)

func usesNonProxyEgress(command string) bool {
	return nonProxyEgressRe.MatchString(strings.TrimSpace(command))
}

// targetGate is the approval gate for asset targets, as the guard uses it.
// *intercept.Interceptor implements it.
type targetGate interface {
	CheckTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte) ([]intercept.TargetRequest, intercept.TargetResult)
	RequestTargets(ctx context.Context, scope intercept.TargetScope, toolName string, input []byte, targets []intercept.TargetRequest, ask *intercept.Decision) intercept.TargetResult
}

// targetPasses bounds the request-and-recheck loop of one call: a request that
// was decided in between, or addresses that changed again after an approval,
// send the call back to the pin lookup at most this many times.
const targetPasses = 3

// gateScope returns the target-gate scope of the session, and whether its gate
// is on. With the gate off (the default) no call reaches the gate.
func (g *Guard) gateScope(ctx context.Context) (intercept.TargetScope, bool) {
	scope, ok := intercept.TargetScopeFromContext(ctx)
	return scope, ok && g.gate != nil && scope.Enabled != nil && scope.Enabled()
}

// applyIntercept evaluates user-configured intercept rules against the tool call,
// then the target gate. Both rules and the fallback judge receive the complete
// tool input.
//
// The rules and the judge apply to the enabled tools of a full guard. A
// target-only guard applies the built-in deny rules alone, whether its gate is
// on or off. The target gate applies to every tool call of a session whose gate
// is on: a deny blocks first, before any target request exists; an allow by a
// rule or by the judge does not satisfy the gate; an ask and an unpinned target
// share one approval request.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.targetOnly && g.interceptor != nil {
		// The planner and the main agent run Bash too (#124, F11): the built-in
		// deny rules apply to them, before the target gate. User rules and the
		// judge stay with the full guard.
		if dec, ok := g.interceptor.MatchBuiltin(ev.ToolName, ev.Input); ok {
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
		}
	}
	scope, gated := g.gateScope(ctx)
	rules := !g.targetOnly && g.interceptor != nil && g.interceptor.IsToolEnabled(ev.ToolName)
	if !rules && !gated {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	var dec intercept.Decision
	if rules {
		var matched bool
		dec, matched = g.interceptor.Match(ev.ToolName, ev.Input)
		if !matched {
			// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
			// or unwired, keep current behavior and allow.
			dec, _ = g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		}
	}
	if dec.Action == "deny" {
		// Note: a deny hit does not block for approval; it directly logs a denied entry (visible on the history / task interception pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	}
	var unpinned []intercept.TargetRequest
	if gated {
		var res intercept.TargetResult
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), "")
		}
	}
	var ask *intercept.Decision
	switch dec.Action {
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), "")
		}
		ask = &dec
	}
	if len(unpinned) > 0 {
		res, merged := g.requestTargets(ctx, scope, ev, unpinned, ask)
		if res.Code != "" {
			return g.block(ev.ToolName, TargetBlockMessage(res), "")
		}
		if merged {
			// The approval of the target request answered the ask as well.
			ask = nil
		}
	}
	if ask != nil {
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), "")
		}
	}
	return hook.Result{}
}

// requestTargets asks for the approval of the targets no pin covers, waits for
// the decisions, and checks the call again: it runs only if every target is
// covered then. A code in the result blocks the call. merged reports that the
// ask was carried by a request this call created, so it needs no prompt of its
// own.
func (g *Guard) requestTargets(ctx context.Context, scope intercept.TargetScope, ev hook.Event, unpinned []intercept.TargetRequest, ask *intercept.Decision) (res intercept.TargetResult, merged bool) {
	for pass := 0; pass < targetPasses; pass++ {
		if res = g.gate.RequestTargets(ctx, scope, ev.ToolName, ev.Input, unpinned, ask); res.Code != "" {
			return res, merged
		}
		if res.AskMerged {
			merged, ask = true, nil
		}
		if unpinned, res = g.gate.CheckTargets(ctx, scope, ev.ToolName, ev.Input); res.Code != "" || len(unpinned) == 0 {
			return res, merged
		}
	}
	t := unpinned[0]
	return intercept.TargetResult{Code: intercept.TargetApprovalPending, Host: t.Host, Port: t.Port,
		Reason: fmt.Sprintf("the target is still not covered by a pin after %d approval rounds; its addresses changed again", targetPasses)}, merged
}

// targetGuidance tells the model what a target block means for its next step.
var targetGuidance = map[string]string{
	intercept.TargetApprovalPending: "The call was not executed. An approval by the operator is needed and may still arrive: retry the same call later. " +
		"Do not rewrite the command, switch tools or substitute an IP address.",
	intercept.TargetDenied: "The call was not executed. The operator did not approve this target: do not retry it and do not reach it another way.",
	intercept.TargetResolveFailed: "The call was not executed and no approval was requested. " +
		"This is a resolver failure on the platform side, not a block by the target. " +
		"Do not rewrite the command, switch tools or substitute an IP address. Retry the same call later, or report the failure.",
	intercept.TargetRuleBlocked: "The call was not executed and no approval was requested. " +
		"The operator's rules exclude this target: do not reach it another way.",
	intercept.TargetTooMany: "The call was not executed and no approval was requested. Name fewer new targets per call.",
	intercept.TargetGateUnavailable: "The call was not executed. This is a failure on the platform side, not a block by the target. " +
		"Retry the same call later, or report the failure.",
}

// TargetBlockMessage is systemBlockMessage for the target gate: the block code,
// the reason and the target, then what to do about it. A target block is not
// always final (an approval can still arrive, a lookup can succeed later), so
// it does not end with "This operation is forbidden."
func TargetBlockMessage(res intercept.TargetResult) string {
	reason := capBlockReason(res.Reason)
	if res.Host != "" && !strings.Contains(reason, res.Host) {
		target := res.Host
		if res.Port != 0 {
			target = net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
		}
		reason = "target " + target + ": " + reason
	}
	return "[ARTEX platform control, not target defense] " + res.Code + ": " + reason + ". " + targetGuidance[res.Code]
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is forbidden" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + capBlockReason(reason) + ". This operation is forbidden."
}

// maxBlockReasonRunes bounds the reason a block message carries back to the
// model. Rule messages are operator text and judge or target reasons can embed
// command input, so a reason has no natural bound; 4000 runes keeps every
// realistic reason whole while one oversized reason cannot flood the context.
// Only the model-facing text is capped: Interceptor.Log stores the raw reason.
const maxBlockReasonRunes = 4000

// capBlockReason returns s unchanged when it has at most maxBlockReasonRunes
// runes, and otherwise its first maxBlockReasonRunes runes and a marker.
func capBlockReason(s string) string {
	n := 0
	for i := range s {
		if n == maxBlockReasonRunes {
			return s[:i] + " …(truncated)"
		}
		n++
	}
	return s
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF, emits C03 audit completion events, and scans tool
// outputs for untrusted-content prompt-injection signals.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	g.emitEvent(ctx, audit.TypeToolCompleted, audit.SeverityInfo, ev.ToolName, map[string]any{
		"error":      ev.IsError,
		"result_len": len(ev.Result),
		"result_sha": digestBytes(ev.Result),
	})
	if len(ev.Result) > 0 {
		if scan := policy.ScanContent(string(ev.Result)); len(scan.Signals) > 0 {
			taskID, _ := taskContext(ctx)
			if g.taint != nil {
				g.taint.Mark(taskID, scan.Reason)
			}
			sev := audit.SeverityMedium
			if scan.Level >= policy.LevelHigh {
				sev = audit.SeverityHigh
			}
			ids := make([]string, 0, len(scan.Signals))
			for _, s := range scan.Signals {
				ids = append(ids, s.ID)
			}
			g.emitEvent(ctx, audit.TypeToolUntrusted, sev, ev.ToolName, map[string]any{
				"reason":  "untrusted content: " + scan.Reason,
				"signals": ids,
			})
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
