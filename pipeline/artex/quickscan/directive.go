package quickscan

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// DirectiveAssignment is the structured Quick Scan pipeline configuration produced by
// the Quick Scan LLM from a natural-language Thai/English operator chat message.
type DirectiveAssignment struct {
	ShouldStartScan *bool             `json:"should_start_scan,omitempty"` // false = chat/quick-check only, do NOT spawn task
	ScanKind        string            `json:"scan_kind"`                   // dast | sast
	Operation       string            `json:"operation"`                   // full | explore_only | test_only | retest | retry_failed | sast
	TargetURL    string            `json:"target_url,omitempty"`    // primary DAST target URL/IP/domain
	ExtraURLs    []string          `json:"extra_urls,omitempty"`    // extra seed URLs mentioned by operator
	SourcePath   string            `json:"source_path,omitempty"`   // local folder or git repo URL for SAST
	TemplateID   string            `json:"template_id,omitempty"`   // adaptive_hunter | owasp_top10_2021 | owasp_api_2023 | owasp_wstg_v42
	QuickGates   []string          `json:"quick_gates,omitempty"`   // optional subset e.g. ["G1","G4"] or ["S1","S3"]
	ExcludePaths []string          `json:"exclude_paths,omitempty"` // paths explicitly excluded by operator
	AuthHeaders  map[string]string `json:"auth_headers,omitempty"`  // inline auth headers/cookies explicitly provided
	ProxyURL     string            `json:"proxy_url,omitempty"`     // optional proxy URL explicitly provided
	RateLimitRPS int               `json:"rate_limit_rps,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	ModelUsed    string            `json:"model_used,omitempty"`
}

// BuildDirectiveParserPrompt constructs a compact, zero-hallucination prompt for the
// Quick Scan single model to translate a natural-language chat message into a pipeline assignment.
func BuildDirectiveParserPrompt(userMsg, workspacePath string, fallbackTargets []string, defaultTemplate, defaultOp string) string {
	return fmt.Sprintf(
		"Convert the operator's security scan request into a structured Quick Scan pipeline JSON assignment.\n"+
			"Operator message: %q\n"+
			"Attached workspace path (if any): %q\n"+
			"Pre-extracted candidate targets (if any): %v\n"+
			"Default template: %q | Default operation: %q\n\n"+
			"Respond ONLY with ONE compact JSON object (no markdown fences, no commentary):\n"+
			`{"should_start_scan":true|false,"scan_kind":"dast|sast","operation":"full|explore_only|test_only|retest|retry_failed|sast","target_url":"","extra_urls":[],"source_path":"","template_id":"","quick_gates":[],"exclude_paths":[],"auth_headers":{},"proxy_url":"","rate_limit_rps":0,"notes":""}`+"\n\n"+
			"STRICT GROUNDING RULES:\n"+
			"0. Set should_start_scan=false if the operator is ONLY chatting, asking a question, or requesting a quick lightweight read-only check (e.g. checking HTTP headers, SSL cert, DNS, robots.txt, or \"แปปเดียว\" / \"เช็ค header\") rather than launching a full security scan or creating a Mission Task.\n"+
			"1. NEVER invent URLs, IPs, tokens, cookies, paths, or proxies that are NOT explicitly present in the operator message, attached workspace path, or candidate targets.\n"+
			"2. Choose scan_kind=\"sast\" and operation=\"sast\" ONLY if the operator asks to audit source code/repo/folder (or attached workspace has code and no web URL is given).\n"+
			"3. Extract exclude_paths ONLY if the operator explicitly says to skip/exclude paths (e.g. \"ห้ามแตะ /logout\", \"exclude /admin/delete\").\n"+
			"4. Extract auth_headers ONLY if the operator explicitly pasted a Bearer token, API key, or Cookie in the message.\n"+
			"5. Leave quick_gates empty [] unless the operator specifically named gates (G1..G6, S1..S5) or specific checks (e.g. headers only -> [\"G1\",\"G4\"]).\n"+
			"6. Keep template_id empty unless the operator asked for OWASP Top 10 (owasp_top10_2021), OWASP API (owasp_api_2023), WSTG (owasp_wstg_v42), or Adaptive (adaptive_hunter).",
		strings.TrimSpace(userMsg),
		strings.TrimSpace(workspacePath),
		fallbackTargets,
		defaultTemplate,
		defaultOp,
	)
}

// ParseAndGroundDirective parses the LLM JSON output and strictly grounds every field
// against the original operator message & workspace so hallucinated targets or credentials
// can NEVER enter the Quick Scan pipeline.
func ParseAndGroundDirective(rawJSON, userMsg, workspacePath string, fallbackTargets []string, defaultTemplate, defaultOp string) (DirectiveAssignment, error) {
	raw := strings.TrimSpace(rawJSON)
	if idx := strings.Index(raw, "{"); idx >= 0 {
		if end := strings.LastIndex(raw, "}"); end > idx {
			raw = raw[idx : end+1]
		}
	}
	var parsed DirectiveAssignment
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return DefaultDirectiveAssignment(userMsg, workspacePath, fallbackTargets, defaultTemplate, defaultOp), err
	}
	return GroundDirectiveAssignment(parsed, userMsg, workspacePath, fallbackTargets, defaultTemplate, defaultOp), nil
}

// DefaultDirectiveAssignment builds a deterministic fallback assignment when the LLM is unavailable.
func DefaultDirectiveAssignment(userMsg, workspacePath string, fallbackTargets []string, defaultTemplate, defaultOp string) DirectiveAssignment {
	low := strings.ToLower(userMsg)
	isSAST := (strings.Contains(low, "sast") || strings.Contains(low, "ตรวจโค้ด") || strings.Contains(low, "สแกนโค้ด") || strings.Contains(low, "source code")) &&
		(strings.TrimSpace(workspacePath) != "" || len(fallbackTargets) == 0)
	a := DirectiveAssignment{
		ScanKind:   "dast",
		Operation:  defaultOp,
		TemplateID: defaultTemplate,
		Notes:      "Deterministic Quick Scan assignment",
	}
	if a.Operation == "" {
		a.Operation = "full"
	}
	if a.TemplateID == "" {
		a.TemplateID = "adaptive_hunter"
	}
	if isSAST {
		a.ScanKind = "sast"
		a.Operation = "sast"
		a.SourcePath = strings.TrimSpace(workspacePath)
	} else if len(fallbackTargets) > 0 {
		a.TargetURL = strings.TrimSpace(fallbackTargets[0])
		if len(fallbackTargets) > 1 {
			a.ExtraURLs = append([]string(nil), fallbackTargets[1:]...)
		}
	} else if strings.TrimSpace(workspacePath) != "" {
		a.ScanKind = "sast"
		a.Operation = "sast"
		a.SourcePath = strings.TrimSpace(workspacePath)
	}
	return a
}

// GroundDirectiveAssignment enforces strict grounding invariants on a parsed DirectiveAssignment.
func GroundDirectiveAssignment(in DirectiveAssignment, userMsg, workspacePath string, fallbackTargets []string, defaultTemplate, defaultOp string) DirectiveAssignment {
	lowMsg := strings.ToLower(userMsg)
	ws := strings.TrimSpace(workspacePath)
	fallbackJoined := strings.ToLower(strings.Join(fallbackTargets, " "))

	isGroundedHost := func(cand string) bool {
		c := strings.TrimSpace(cand)
		if c == "" {
			return false
		}
		host := strings.ToLower(c)
		if u, err := url.Parse(normalizeTargetBase(c)); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
		}
		return strings.Contains(lowMsg, host) || strings.Contains(fallbackJoined, host)
	}

	out := DirectiveAssignment{
		ShouldStartScan: in.ShouldStartScan,
		ScanKind:        strings.ToLower(strings.TrimSpace(in.ScanKind)),
		Operation:       strings.ToLower(strings.TrimSpace(in.Operation)),
		TemplateID:      strings.ToLower(strings.TrimSpace(in.TemplateID)),
		Notes:           strings.TrimSpace(in.Notes),
		ModelUsed:       strings.TrimSpace(in.ModelUsed),
	}

	// Ground TargetURL & ExtraURLs
	if isGroundedHost(in.TargetURL) {
		out.TargetURL = strings.TrimSpace(in.TargetURL)
	} else if len(fallbackTargets) > 0 {
		out.TargetURL = strings.TrimSpace(fallbackTargets[0])
	}
	for _, u := range in.ExtraURLs {
		u = strings.TrimSpace(u)
		if u != "" && u != out.TargetURL && isGroundedHost(u) {
			out.ExtraURLs = appendUnique(out.ExtraURLs, u)
		}
	}
	for _, u := range fallbackTargets {
		u = strings.TrimSpace(u)
		if u != "" && u != out.TargetURL {
			out.ExtraURLs = appendUnique(out.ExtraURLs, u)
		}
	}

	// Ground SourcePath for SAST
	sp := strings.TrimSpace(in.SourcePath)
	if sp != "" {
		if (ws != "" && sp == ws) || strings.Contains(lowMsg, strings.ToLower(sp)) {
			out.SourcePath = sp
		}
	}
	if out.SourcePath == "" && ws != "" && (out.ScanKind == "sast" || out.Operation == "sast" || out.TargetURL == "") {
		out.SourcePath = ws
	}

	// Normalize ScanKind & Operation
	validOps := map[string]bool{
		"full": true, "explore_only": true, "test_only": true, "retest": true, "retry_failed": true, "sast": true,
	}
	if out.ScanKind != "sast" && out.ScanKind != "dast" {
		if out.Operation == "sast" || (out.TargetURL == "" && out.SourcePath != "") {
			out.ScanKind = "sast"
		} else {
			out.ScanKind = "dast"
		}
	}
	if !validOps[out.Operation] {
		if out.ScanKind == "sast" {
			out.Operation = "sast"
		} else if validOps[strings.ToLower(defaultOp)] {
			out.Operation = strings.ToLower(defaultOp)
		} else {
			out.Operation = "full"
		}
	}
	if out.Operation == "sast" {
		out.ScanKind = "sast"
	}

	// Normalize TemplateID
	validTpls := map[string]bool{
		"adaptive_hunter": true, "owasp_top10_2021": true, "owasp_api_2023": true, "owasp_wstg_v42": true,
	}
	if !validTpls[out.TemplateID] {
		if validTpls[strings.ToLower(defaultTemplate)] {
			out.TemplateID = strings.ToLower(defaultTemplate)
		} else {
			out.TemplateID = "adaptive_hunter"
		}
	}

	// Validate QuickGates
	for _, gid := range in.QuickGates {
		if spec, ok := GateSpecByID(gid); ok {
			out.QuickGates = appendUnique(out.QuickGates, spec.ID)
		}
	}

	// Ground ExcludePaths (must actually be referenced in userMsg)
	for _, ex := range in.ExcludePaths {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		tok := strings.ToLower(strings.TrimPrefix(ex, "/"))
		if tok != "" && (strings.Contains(lowMsg, strings.ToLower(ex)) || strings.Contains(lowMsg, tok)) {
			out.ExcludePaths = appendUnique(out.ExcludePaths, ex)
		}
	}

	// Ground AuthHeaders (header value must actually appear in userMsg — never fabricated credentials!)
	if len(in.AuthHeaders) > 0 {
		out.AuthHeaders = map[string]string{}
		for k, v := range in.AuthHeaders {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k == "" || v == "" {
				continue
			}
			rawTok := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "Bearer "), "bearer "))
			if rawTok != "" && (strings.Contains(userMsg, v) || strings.Contains(userMsg, rawTok)) {
				out.AuthHeaders[k] = v
			}
		}
		if len(out.AuthHeaders) == 0 {
			out.AuthHeaders = nil
		}
	}

	// Ground ProxyURL
	if p := strings.TrimSpace(in.ProxyURL); p != "" && strings.Contains(lowMsg, strings.ToLower(p)) {
		out.ProxyURL = p
	}

	// Clamp RateLimitRPS
	if in.RateLimitRPS > 0 && in.RateLimitRPS <= 50 {
		out.RateLimitRPS = in.RateLimitRPS
	}

	return out
}
