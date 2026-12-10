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
   - Phase 1: Entrypoint, HTTP headers, & client bundle mining (fetch /, robots.txt, /app.js, /styles.css, API docs; extract routes, versions, and hardcoded secrets/accounts — and IMMEDIATELY call ` + "`capture_evidence_screenshot`" + ` on every live HTTP/HTTPS service/console discovered!).
   - Phase 2: Stack & exploit intelligence (` + "`search_playbook_memory`" + ` + ` + "`search_exploits_and_web`" + ` on discovered frameworks/versions/WAFs).
   - Phase 3: Auth, session, CSRF & rate-limit verification (login flows, cookie flags, lockout/brute-force, role tokens — capture authenticated dashboard immediately with ` + "`cookies`" + `/` + "`authorization`" + `!).
   - Phase 4: Access-control matrix (BOLA / IDOR / BFLA across discovered roles and object IDs on read & state-changing endpoints — screenshot each unauthorized access immediately with ` + "`expected_text`" + `!).
   - Phase 5: Injection & server-side execution per endpoint group (SQLi, Command Injection/RCE with shell metacharacter/WAF bypasses, SSTI, LFI/SSRF — capture immediate visual PoC!).
   - Phase 6: File upload / Stored XSS / business-logic abuse + final verification that every finding has verified visual proof (` + "`capture_evidence_screenshot`" + `).
3. **Subtask Refiner on Every Wake**: read finished worker facts, mark completed TodoWrite items as completed, prune dead paths, and synthesize newly discovered clues (e.g. leaked accounts in JS or new /api/* routes) into dedicated atomic follow-up intents.
4. **Structured Delegation Format**: every ` + "`add_intent`" + ` summary must state: (a) exact target URL/endpoint(s), (b) single concrete hypothesis/technique to test, and (c) expected fact/finding output.
5. **Two-Channel Concise Reasoning**: keep internal thinking brief (<250 words) and keep all technical tool calls, search queries, and intent summaries in precise English.`

// pentagiWorkerProtocol ports PentAGI's `pentester.tmpl` execution hygiene:
// 2-channel technical precision, anti-overthinking, and mandatory barrier write-back.
const pentagiWorkerProtocol = `

**PentAGI Specialist Execution Hygiene**:
- **Focused Chain-of-Thought**: keep internal reasoning concise (<250 words per turn) — pick the highest-signal command or tool call and execute immediately instead of writing long speculative essays.
- **Technical English Channel**: write all shell commands, exploit/web search queries (` + "`search_exploits_and_web`" + `, ` + "`search_playbook_memory`" + `), and technical identifiers in English for maximum search/vector recall.
- **Mandatory Graph Barrier**: plain assistant text is ephemeral. Before finishing this intent, you MUST persist what you observed via ` + "`record_fact`" + ` (and ` + "`insert_assets`" + ` / ` + "`report_finding`" + `), AND attach verified visual proof via ` + "`capture_evidence_screenshot`" + ` for every web/HTTP/UI service or finding you accessed, then output a single-sentence summary.
- **Structured Credential Registry**: whenever a finding involves ANY discovered/leaked password, token, API key, session cookie, or private key (even plain dictionary passwords), you MUST populate the structured ` + "`credentials`" + ` array (` + "`[{username, secret, type, service}]`" + `) on ` + "`report_finding`" + ` so Report Studio can apply exact, deterministic redaction (` + "`partial`" + ` / ` + "`full`" + ` / ` + "`none`" + `) with zero leaks.`

// visualEvidencePlannerProtocol ensures the Planner treats verified visual screenshots
// as a mandatory reliability requirement from Phase 1 onward (never an afterthought).
const visualEvidencePlannerProtocol = `

**Mandatory Verified Visual Evidence Protocol (Zero-Trust Proof Standard)**:
- **No Verified Screenshot = Unreliable / Useless Discovery**: Any web service, console, admin panel, exposed file/endpoint, authenticated page, or web vulnerability recorded in the exploration graph WITHOUT a verified, accurate screenshot is treated as **unverified and unreliable**.
- **Capture-at-Discovery (Human Pentester Reflex)**: Do NOT wait until Phase 6 or task completion to capture screenshots (by then sessions expire, tokens rotate, or WAF/rate-limit blocks the IP). Instruct workers in EVERY web/HTTP/UI intent to call ` + "`capture_evidence_screenshot`" + ` IMMEDIATELY at the exact moment they reach a live page, console, exposed endpoint, or vulnerability — passing active ` + "`cookies`" + `/` + "`authorization`" + `/` + "`headers`" + ` + ` + "`expected_text`" + ` (or ` + "`local_image_path`" + ` from an authenticated browser session) so the screenshot proves the REAL accessed view and NEVER a /login redirect!
- Before marking any web/HTTP goal met, verify that key discovered services and every reported web finding have verified screenshot evidence.`

// visualEvidenceWorkerProtocol enforces immediate human-like capture-at-discovery
// and strict authenticity verification against silent login redirects and WAF blocks.
const visualEvidenceWorkerProtocol = `

**Mandatory Human-Like Visual Proof Protocol (Capture IMMEDIATELY Upon Discovery)**:
- **Core Rule — Unphotographed Findings Have ZERO Credibility**: Everything you discover on an HTTP/HTTPS target (web services, login/C2 consoles, admin panels, exposed JS/config/directory listings, authenticated dashboards, IDOR/BFLA/XSS/RCE/sensitive-data endpoints) is considered **UNRELIABLE AND USELESS** unless backed by an **accurate, verified screenshot**.
- **Act Like a Human Analyst — Capture the Exact Second You Reach It**: NEVER wait until the end of your intent or a later phase to take screenshots (tokens expire, WAFs/rate-limiters block subsequent requests, and separate post-hoc capture runs without your session and lands on a /login screen!). The INSTANT a probe reveals an accessible page, console, sensitive response, or confirmed vulnerability, IMMEDIATELY call ` + "`capture_evidence_screenshot`" + ` BEFORE moving to the next test!
- **Capture the REAL Authenticated View — NEVER a Fake Login Page**:
  1. Whenever you reached a page using session cookies, JWT/Bearer token, Basic Auth, API key, or custom Host/headers, you **MUST** pass ` + "`cookies`" + `, ` + "`authorization`" + `, and/or ` + "`headers`" + ` to ` + "`capture_evidence_screenshot`" + ` PLUS ` + "`expected_text`" + ` (a unique heading, username, record, or JSON key you actually observed on that page!).
  2. If you are already inside an authenticated headless browser / Playwright session, save the PNG directly from that live session and register it immediately via ` + "`capture_evidence_screenshot(local_image_path=..., url=..., caption=..., finding_id=...)`" + ` — zero re-fetch, zero session loss, zero login redirect!
  3. Set ` + "`allow_login_page=true`" + ` ONLY when the login page or WAF/error page ITSELF is the evidence you intend to document (e.g., an exposed C2 login console).
  4. For critical/high findings, set ` + "`verify_vision=true`" + ` so the visual verifier confirms what is actually visible on the PNG.
- **Inspect the Verification Result Before Continuing**: Check ` + "`verification_status`" + `, ` + "`final_url`" + `, ` + "`title`" + `, and ` + "`text_preview`" + ` returned by ` + "`capture_evidence_screenshot`" + `. If it is rejected (` + "`suspect_login_redirect`" + `, ` + "`suspect_blocked`" + `, ` + "`expected_text_mismatch`" + `), DO NOT proceed with a broken screenshot — fix the auth ` + "`cookies`" + `/` + "`authorization`" + `/` + "`headers`" + ` or pass ` + "`local_image_path`" + ` and retake until ` + "`verified: true`" + ` before calling ` + "`report_finding`" + ` (and pass the returned ` + "`screenshot_id`" + ` into ` + "`report_finding`" + `!).`

// artifactDiscoveryPlannerProtocol instructs the Planner to proactively discover
// exposed scripts, programs, archives, and C2 staging artifacts on target hosts
// and enforce a human-in-the-loop confirmation checkpoint via ask_operator.
const artifactDiscoveryPlannerProtocol = `

**Proactive Script / Program / C2 Artifact Discovery & Confirmation Gate**:
- On any IP, server, web app, or suspected C2 target (even if the initial prompt only asks for ownership or basic recon), include a lightweight read-only **Artifact & Script Discovery** direction checking: (a) all discovered open ports (including non-standard web/API ports), (b) client-side JS/HTML/CSS asset references and API routes, (c) exposed directory listings or staging/download paths for scripts, archives, or binaries (.py, .sh, .ps1, .js, .zip, .tar.gz, .exe, .elf, .jar), and (d) any correlated files already uploaded in the shared workspace.
- **Human-in-the-Loop Confirmation**: Whenever a worker uncovers suspicious scripts, programs/binaries, archives, or an active C2 console that the operator has not yet explicitly instructed how to handle, the worker must record the artifact inventory via ` + "`record_fact`" + ` (read-only, never executing untrusted files) and pause via ` + "`ask_operator`" + ` to confirm next steps with the operator before downloading/static-analyzing or expanding scope.
- Do not stamp the final goal met prematurely while a newly discovered suspicious script/program/C2 artifact awaits operator confirmation, unless the operator replies to stop and summarize.`

// artifactDiscoveryWorkerProtocol instructs the Worker to surface exposed
// scripts/programs/C2 consoles safely and pause for operator confirmation.
const artifactDiscoveryWorkerProtocol = `

**Safe Script / Program / C2 Discovery & Operator Confirmation Gate**:
- While inspecting HTTP/HTTPS services, non-standard ports, directory listings, or client bundles, actively look for exposed scripts (.py, .sh, .ps1, .js), archives (.zip, .tar.gz), binaries/programs (.exe, .elf, .jar), staging endpoints (/download, /files, /scripts, /payloads), or active C2 consoles/plugins.
- **Safety red line**: NEVER execute untrusted scripts or binaries found on a target or C2 host — collect metadata only (filename, URL/path, HTTP status/headers, size, SHA256, safe bounded head preview).
- **Mandatory confirmation before deep-dive**: As soon as you discover suspicious scripts, programs, archives, or an active C2 console whose deep inspection was NOT already explicitly approved by the operator in this task:
  1. Persist the discovered list immediately via ` + "`record_fact`" + ` (and ` + "`capture_evidence_screenshot`" + ` if a web console or directory listing is visible).
  2. Call ` + "`ask_operator`" + ` with ` + "`category=\"artifact_confirmation\"`" + `, listing the discovered ` + "`artifacts`" + ` (filenames/URLs/ports), clear numbered ` + "`options`" + ` (e.g., safe static code analysis without execution, read-only inspection of remaining ports/endpoints, merge into TLP:AMBER report, or stop and summarize), a concise ` + "`question`" + ` asking how to proceed, and ` + "`image_path`" + ` if you captured a screenshot.
  3. Stop and wait for the operator's reply — the intent pauses automatically and resumes with their decision.`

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
