package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// pentagiPlannerProtocol ports PentAGI's Generator -> Specialist -> Refiner
// granular subtask architecture (`subtasks_generator.tmpl`, `subtasks_refiner.tmpl`,
// `primary_agent.tmpl`) into ARTEX's event-driven Planner so a single high-level
// user prompt is decomposed into crisp, atomic worker intents on any model
// (including compact/looped-MoE models like Inkling-2-Mini as well as Cyber-Tiel).
const pentagiPlannerProtocol = `

**PentAGI Granular Subtask Generator & Refiner Protocol (applies to every model & task)**:
1. **Never emit monolithic intents**: NEVER dispatch a broad catch-all intent like "perform full pentest on target" or "find all vulnerabilities". Split any broad prompt into **atomic, single-objective subtasks** so each worker session runs fast in a clean context window.
2. **Round-1 Generator Checklist (via TodoWrite)**: when planning todos are empty on a broad target assessment, initialize TodoWrite with 5-7 concrete sequential/parallel phases tailored to the target:
   - Phase 1: Entrypoint, HTTP headers, & client bundle mining (fetch /, robots.txt, /app.js, /styles.css, API docs; extract routes, versions, and hardcoded secrets/accounts).
   - Phase 2: Stack & exploit intelligence (` + "`search_playbook_memory`" + ` + ` + "`search_exploits_and_web`" + ` on discovered frameworks/versions/WAFs).
   - Phase 3: Auth, session, CSRF & rate-limit verification (login flows, cookie flags, lockout/brute-force, role tokens).
   - Phase 4: Access-control matrix (BOLA / IDOR / BFLA across discovered roles and object IDs on read & state-changing endpoints).
   - Phase 5: Injection & server-side execution per endpoint group (SQLi, Command Injection/RCE with shell metacharacter/WAF bypasses, SSTI, LFI/SSRF).
   - Phase 6: File upload / Stored XSS / business-logic abuse + visual PoC capture (` + "`capture_evidence_screenshot`" + `).
3. **Subtask Refiner on Every Wake**: read finished worker facts, mark completed TodoWrite items as completed, prune dead paths, and synthesize newly discovered clues (e.g. leaked accounts in JS or new /api/* routes) into dedicated atomic follow-up intents.
4. **Structured Delegation Format**: every ` + "`add_intent`" + ` summary must state: (a) exact target URL/endpoint(s), (b) single concrete hypothesis/technique to test, and (c) expected fact/finding output.
5. **Two-Channel Concise Reasoning**: keep internal thinking brief (<250 words) and keep all technical tool calls, search queries, and intent summaries in precise English.`

// pentagiWorkerProtocol ports PentAGI's `pentester.tmpl` execution hygiene:
// 2-channel technical precision, anti-overthinking, and mandatory barrier write-back.
const pentagiWorkerProtocol = `

**PentAGI Specialist Execution Hygiene**:
- **Focused Chain-of-Thought**: keep internal reasoning concise (<250 words per turn) — pick the highest-signal command or tool call and execute immediately instead of writing long speculative essays.
- **Technical English Channel**: write all shell commands, exploit/web search queries (` + "`search_exploits_and_web`" + `, ` + "`search_playbook_memory`" + `), and technical identifiers in English for maximum search/vector recall.
- **Mandatory Graph Barrier**: plain assistant text is ephemeral. Before finishing this intent, you MUST persist what you observed via ` + "`record_fact`" + ` (and ` + "`insert_assets`" + ` / ` + "`report_finding`" + ` + ` + "`capture_evidence_screenshot`" + ` when applicable), then output a single-sentence summary.`

var (
	trailingCommaObjRe = regexp.MustCompile(`,\s*}`)
	trailingCommaArrRe = regexp.MustCompile(`,\s*]`)
)

// repairToolInputJSON implements PentAGI's lightweight input_toolcall_fixer:
// cleans markdown code fences, leading/trailing chatter around a JSON object,
// trailing commas before `}` or `]`, and a single missing closing `}` when
// unambiguous. Returns nil if input is already valid JSON or cannot be safely fixed.
func repairToolInputJSON(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || json.Valid(trimmed) {
		return nil
	}
	s := string(trimmed)

	// Strip ```json ... ``` fences if present.
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}

	// Extract outermost {...} span if surrounded by stray tokens.
	firstBrace := strings.IndexByte(s, '{')
	lastBrace := strings.LastIndexByte(s, '}')
	if firstBrace >= 0 && lastBrace > firstBrace {
		s = s[firstBrace : lastBrace+1]
	} else if firstBrace >= 0 && lastBrace < firstBrace {
		// Unclosed single top-level JSON object
		s = s[firstBrace:] + "}"
	}

	// Remove trailing commas like `{"a": 1, }` or `["x", ]`.
	s = trailingCommaObjRe.ReplaceAllString(s, "}")
	s = trailingCommaArrRe.ReplaceAllString(s, "]")

	cand := []byte(strings.TrimSpace(s))
	if len(cand) > 0 && json.Valid(cand) {
		return cand
	}
	return nil
}

func canonicalToolCallSig(name string, input []byte) string {
	var v any
	if err := json.Unmarshal(input, &v); err == nil {
		if norm, err := json.Marshal(v); err == nil {
			return name + ":" + string(norm)
		}
	}
	return name + ":" + strings.TrimSpace(string(input))
}

// pentagiHooks wraps a session's inner HookRunner (Guard / steerHooks) with:
//  1. PreToolUse JSON auto-repair (`repairToolInputJSON`)
//  2. PreToolUse Repeating Tool-Call Detector (`performer.go` repeatingDetector)
//  3. Stop Barrier-Aware Reflector (`reflector.tmpl` workflow enforcer)
type pentagiHooks struct {
	inner harness.HookRunner
	role  string // "worker" | "planner"

	// Callbacks reading live session progress so Reflector only fires when genuinely needed.
	hasCommittedWork func() bool // worker: Writes().Total() > 0; planner: GoalMet || DispatchedIntents > 0
	mustAct          func() bool // planner: true only when open goals remain AND 0 open/running intents

	mu               sync.Mutex
	lastSig          string
	consecutiveSame  int
	sigCounts        map[string]int
	sigLastOutput    map[string]string
	attemptedCalls   int
	executedCalls    int
	blockedCalls     int
	operatorHandoff  bool
	reflectorNudges  int
	writebackNudged  bool
	maxReflectNudges int
}

func newWorkerPentagiHooks(inner harness.HookRunner, hasWrites func() bool) *pentagiHooks {
	return &pentagiHooks{
		inner:            inner,
		role:             "worker",
		hasCommittedWork: hasWrites,
		sigCounts:        map[string]int{},
		sigLastOutput:    map[string]string{},
		maxReflectNudges: 2,
	}
}

func newPlannerPentagiHooks(inner harness.HookRunner, hasCommitted func() bool, mustAct func() bool) *pentagiHooks {
	return &pentagiHooks{
		inner:            inner,
		role:             "planner",
		hasCommittedWork: hasCommitted,
		mustAct:          mustAct,
		sigCounts:        map[string]int{},
		sigLastOutput:    map[string]string{},
		maxReflectNudges: 2,
	}
}

func (h *pentagiHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var repaired []byte
	effectiveInput := input
	if fixed := repairToolInputJSON(input); fixed != nil {
		repaired = fixed
		effectiveInput = fixed
	}

	h.mu.Lock()
	h.attemptedCalls++
	sig := canonicalToolCallSig(name, effectiveInput)
	if sig == h.lastSig {
		h.consecutiveSame++
	} else {
		h.lastSig = sig
		h.consecutiveSame = 1
	}
	h.sigCounts[sig]++
	consec := h.consecutiveSame
	totalSame := h.sigCounts[sig]
	prevOut := h.sigLastOutput[sig]
	h.mu.Unlock()

	// Ported from PentAGI's repeatingDetector: block identical consecutive repeats
	// (or >=3 identical calls in the same run) and echo bounded prior output.
	if consec >= 2 || totalSame >= 3 {
		h.mu.Lock()
		h.blockedCalls++
		h.mu.Unlock()
		echo := strings.TrimSpace(prevOut)
		if len(echo) > 1200 {
			echo = echo[:1200] + " …(truncated)"
		}
		msg := fmt.Sprintf(
			"[Repeating Tool-Call Detector] You already called %q with identical arguments (%d times). Do NOT repeat the exact same call. Change parameters/tactics, move to the next step, or persist your conclusion now via record_fact / add_intent.",
			name, totalSame,
		)
		if echo != "" {
			msg += "\nPrevious output was:\n" + echo
		}
		return true, msg, nil
	}

	if h.inner != nil {
		block, reason, innerUpdated := h.inner.PreToolUse(ctx, name, effectiveInput)
		if block {
			h.mu.Lock()
			h.blockedCalls++
			h.mu.Unlock()
			return true, reason, innerUpdated
		}
		if innerUpdated != nil {
			return false, reason, innerUpdated
		}
	}
	return false, "", repaired
}

func (h *pentagiHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	sig := canonicalToolCallSig(name, input)
	h.mu.Lock()
	h.executedCalls++
	if name == "ask_operator" && !isErr {
		h.operatorHandoff = true
	}
	if len(result) > 0 {
		out := string(result)
		if len(out) > 1600 {
			out = out[:1600]
		}
		h.sigLastOutput[sig] = out
	}
	h.mu.Unlock()

	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func isPlainTextNoToolTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return len(m.ToolUses()) == 0 && strings.TrimSpace(m.Text()) != ""
	}
	return false
}

func (h *pentagiHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		prevent, blocking, msg := h.inner.Stop(ctx, messages)
		if prevent || len(blocking) > 0 {
			return prevent, blocking, msg
		}
	}

	// Only intervene on plain-text assistant turns that omitted structured tool calls
	// (thinking-only empty turns are already handled by steerHooks.Stop).
	if !isPlainTextNoToolTurn(messages) {
		return false, nil, ""
	}

	committed := h.hasCommittedWork != nil && h.hasCommittedWork()
	if committed {
		return false, nil, ""
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// Never override a session where an inner Guard/Interceptor intentionally blocked a tool
	// or where the worker already handed off to the human operator via ask_operator.
	if h.blockedCalls > 0 || h.operatorHandoff {
		return false, nil, ""
	}

	if h.role == "worker" {
		// Case 1: Model answered in plain text on turn 1 without calling ANY tool at all.
		if h.attemptedCalls == 0 && h.reflectorNudges < h.maxReflectNudges {
			h.reflectorNudges++
			return false, []string{
				"[Workflow Enforcer] Do not answer in plain text without executing tools. Use structured tool calls now (e.g. Bash, search_exploits_and_web, search_playbook_memory, Read, traffic_search) to test your assigned intent, then persist results via record_fact / insert_assets / report_finding.",
			}, ""
		}
		// Case 2: Model ran investigation tools, obtained output, then tried to exit in plain
		// text while forgetting to write back to the exploration graph.
		if h.executedCalls > 0 && !h.writebackNudged {
			h.writebackNudged = true
			return false, []string{
				"[Barrier Write-Back Enforcer] You ran investigation tools but have not persisted any graph output yet (plain text is lost when this worker exits). Call record_fact (passing intent_id, source, confidence, and summary/detail) — plus insert_assets or report_finding if applicable — then finish with one summary sentence.",
			}, ""
		}
		return false, nil, ""
	}

	if h.role == "planner" {
		needAction := h.mustAct != nil && h.mustAct()
		if needAction && h.reflectorNudges < h.maxReflectNudges {
			h.reflectorNudges++
			return false, []string{
				"[Workflow Enforcer] Open goals remain unmet and there are zero open or running intents, yet you replied in plain text without calling add_intent or prove_goal. Call add_intent now with concrete atomic subtasks (or prove_goal with observed evidence).",
			}, ""
		}
	}
	return false, nil, ""
}
