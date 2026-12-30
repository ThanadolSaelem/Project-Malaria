package quickscan

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// MissionBrief is a general-purpose, zero-bias Case Assessment & Execution Brief
// derived from the operator's real context (text, attachments, targets) BEFORE
// choosing or executing any Quick Scan or Deep Scan workflow.
//
// Instead of assuming every IP/URL means an OWASP Web VA, MissionBrief explicitly
// evaluates: what the case is actually about, what concrete outputs/answers are
// needed, how to investigate it, what checks would be irrelevant noise, and which
// execution engine (Quick DAST / Quick SAST / Deep Autonomous / Vision-First) fits best.
type MissionBrief struct {
	MissionNature       string   `json:"mission_nature"`                  // incident_compromise_triage | vulnerability_assessment | penetration_test | malware_artifact_forensics | osint_threat_intel | attack_surface_recon | code_audit | verification_retest | custom_investigation
	CoreQuestion        string   `json:"core_question"`                   // The primary question/objective the operator needs answered
	ExpectedOutputs     []string `json:"expected_outputs"`                // Concrete deliverables/verdicts required for this specific case
	RecommendedApproach []string `json:"recommended_approach"`            // Ordered case-specific investigative actions
	FocusTargets        []string `json:"focus_targets,omitempty"`         // Grounded targets/ports/paths/files explicitly relevant to this case
	OutOfScopeOrNoise   []string `json:"out_of_scope_or_noise,omitempty"` // Standard checks that would distract from this case (e.g. generic HTTP headers during compromise triage)
	RecommendedEngine   string   `json:"recommended_engine"`              // quick_dast | quick_sast | deep_autonomous | vision_first_chat
	QuickGates          []string `json:"quick_gates,omitempty"`           // Relevant Quick Scan gate subset ONLY when Quick Scan truly fits
	ReportFraming       string   `json:"report_framing"`                  // incident_triage | attacker_infra | webapp | forensics | osint | own_asset
	Rationale           string   `json:"rationale"`                       // Short explanation linking context -> chosen approach
	ModelUsed           string   `json:"model_used,omitempty"`
}

const MissionBriefSystemPrompt = `You are a senior, unbiased Cybersecurity Operations Triage & Mission Architect.
Your job is to read the operator's real situation/context and determine WHAT the case actually needs — NEVER defaulting blindly to Web Vulnerability Assessment (VA) just because an IP address or URL appears.
Output ONE compact valid JSON object only (no markdown fences, no commentary).`

// BuildMissionBriefPrompt constructs a neutral, first-principles prompt asking the
// LLM to evaluate the operator's situation and produce an actionable MissionBrief.
func BuildMissionBriefPrompt(userMsg, activeEngine string, detectedTargets []string, workspacePath string, attachmentLabels []string) string {
	return fmt.Sprintf(
		"Analyze the operator's request and context below to determine the true objective, expected outputs, and best investigation plan.\n"+
			"Operator message: %q\n"+
			"UI selected mode: %q (quick | deep)\n"+
			"Detected targets in text: %v\n"+
			"Attached source workspace (if any): %q\n"+
			"Attached files/images (if any): %v\n\n"+
			"Respond ONLY with ONE compact valid JSON object:\n"+
			`{"mission_nature":"incident_compromise_triage|vulnerability_assessment|penetration_test|malware_artifact_forensics|osint_threat_intel|attack_surface_recon|code_audit|verification_retest|custom_investigation","core_question":"","expected_outputs":[],"recommended_approach":[],"focus_targets":[],"out_of_scope_or_noise":[],"recommended_engine":"quick_dast|quick_sast|deep_autonomous","quick_gates":[],"report_framing":"incident_triage|attacker_infra|webapp|forensics|osint|own_asset","rationale":""}`+"\n\n"+
			"UNBIASED EVALUATION PRINCIPLES (CRITICAL):\n"+
			"1. NO VA BIAS: Do NOT assume an IP/domain/URL means OWASP Web VA! First identify what the operator ACTUALLY wants to know or accomplish:\n"+
			"   - Checking if a server/IP is compromised, checking an alert email about exposed intrusion artifacts/open directory/webshell/C2, checking if a site is spoofed/defaced -> mission_nature=\"incident_compromise_triage\", recommended_engine=\"deep_autonomous\", report_framing=\"incident_triage\". Put generic Web VA checks (like missing HTTP security headers / weak TLS ciphers / form fuzzing) into out_of_scope_or_noise unless directly tied to the intrusion!\n"+
			"   - Investigating attacker infrastructure / C2 / threat actor / attribution / passive OSINT -> mission_nature=\"osint_threat_intel\", recommended_engine=\"deep_autonomous\", report_framing=\"attacker_infra\" (or \"osint\").\n"+
			"   - Analyzing dumped scripts, malware, suspicious files, or incident artifacts -> mission_nature=\"malware_artifact_forensics\", recommended_engine=\"deep_autonomous\" (or \"quick_sast\" only if pure source code review is requested), report_framing=\"forensics\".\n"+
			"   - Explicit vulnerability scan, OWASP check, security posture audit, web VA, or Quick Scan DAST gates (G1..G6) -> mission_nature=\"vulnerability_assessment\", recommended_engine=\"quick_dast\" (if quick mode) or \"deep_autonomous\" (if deep mode), report_framing=\"webapp\" (or \"own_asset\").\n"+
			"   - Explicit penetration testing / active exploitation / finding exploitable chains -> mission_nature=\"penetration_test\", recommended_engine=\"deep_autonomous\", report_framing=\"webapp\".\n"+
			"   - Source code security audit / SAST / dependency review -> mission_nature=\"code_audit\", recommended_engine=\"quick_sast\" (if quick mode and code path exists) or \"deep_autonomous\".\n"+
			"   - Re-checking / retesting specific previously reported issues -> mission_nature=\"verification_retest\".\n"+
			"2. CONCRETE OUTPUTS FIRST: In expected_outputs, list 2-4 specific verdicts/deliverables that directly answer the operator's real need (e.g. \"Clear verdict on whether 103.29.189.74 shows active or historical compromise\", \"Status of exposed intrusion files/open directories\", \"Ownership & website authenticity check\").\n"+
			"3. TAILORED EXECUTION PLAN: In recommended_approach, list 3-5 concrete, ordered steps matched to THIS case (not a generic checklist).\n"+
			"4. STRICT GROUNDING: In focus_targets, include ONLY URLs/IPs/hosts/paths/files explicitly present in the operator message, detected targets, or attachments. NEVER invent URLs, ports, or filenames.\n"+
			"5. QUICK SCAN FIT: Choose recommended_engine=\"quick_dast\" ONLY when deterministic web VA/hygiene/route gates (G1..G6) directly answer the operator's goal. When quick_dast fits a narrow goal (e.g. just fingerprinting/recon), set quick_gates to only the relevant subset (e.g. [\"G1\",\"G2\"]). If deterministic web VA gates would miss the main point (such as compromise triage, intrusion artifact dumping/verification, spoof checking, OSINT/C2 investigation), ALWAYS set recommended_engine=\"deep_autonomous\".",
		strings.TrimSpace(userMsg),
		strings.TrimSpace(activeEngine),
		detectedTargets,
		strings.TrimSpace(workspacePath),
		attachmentLabels,
	)
}

var validMissionNatures = map[string]bool{
	"incident_compromise_triage": true,
	"vulnerability_assessment":   true,
	"penetration_test":           true,
	"malware_artifact_forensics": true,
	"osint_threat_intel":         true,
	"attack_surface_recon":       true,
	"code_audit":                 true,
	"verification_retest":        true,
	"custom_investigation":       true,
}

var validBriefEngines = map[string]bool{
	"quick_dast":        true,
	"quick_sast":        true,
	"deep_autonomous":   true,
	"vision_first_chat": true,
}

var validReportFramings = map[string]bool{
	"incident_triage": true,
	"attacker_infra":  true,
	"webapp":          true,
	"forensics":       true,
	"osint":           true,
	"own_asset":       true,
}

// ParseAndGroundMissionBrief parses LLM JSON output and enforces strict grounding
// invariants so no hallucinated targets or malformed enums enter execution.
func ParseAndGroundMissionBrief(rawJSON, userMsg, activeEngine string, detectedTargets []string, workspacePath string) (MissionBrief, error) {
	raw := strings.TrimSpace(rawJSON)
	if idx := strings.Index(raw, "{"); idx >= 0 {
		if end := strings.LastIndex(raw, "}"); end > idx {
			raw = raw[idx : end+1]
		}
	}
	var parsed MissionBrief
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return DefaultMissionBrief(userMsg, activeEngine, detectedTargets, workspacePath), err
	}
	return GroundMissionBrief(parsed, userMsg, activeEngine, detectedTargets, workspacePath), nil
}

// DefaultMissionBrief builds a clean, unbiased deterministic fallback brief when
// the evaluator LLM is unavailable or returns invalid JSON.
func DefaultMissionBrief(userMsg, activeEngine string, detectedTargets []string, workspacePath string) MissionBrief {
	low := strings.ToLower(strings.TrimSpace(userMsg))
	eng := strings.ToLower(strings.TrimSpace(activeEngine))
	ws := strings.TrimSpace(workspacePath)

	brief := MissionBrief{
		MissionNature:     "custom_investigation",
		CoreQuestion:      firstBriefSentence(userMsg, 220),
		FocusTargets:      append([]string(nil), detectedTargets...),
		RecommendedEngine: "deep_autonomous",
		ReportFraming:     "own_asset",
		Rationale:         "Context-driven deterministic fallback assessment",
	}
	if brief.CoreQuestion == "" {
		brief.CoreQuestion = "Investigate the provided target/artifacts and deliver verified conclusions with evidence."
	}

	// Explicit Quick Scan DAST gates or explicit VA/OWASP scan request
	explicitDASTGates := extractExplicitGateIDs(userMsg)
	hasG := false
	hasS := false
	for _, g := range explicitDASTGates {
		if strings.HasPrefix(g, "G") {
			hasG = true
		} else if strings.HasPrefix(g, "S") {
			hasS = true
		}
	}

	isCompromise := containsAnySubstr(low,
		"compromis", "บุกรุก", "ถูกเจาะ", "intrusion", "webshell", "web shell", "backdoor",
		"เปิดเผยไฟล์ที่เกี่ยวข้องกับการโจมตี", "dump ไฟล์", "dump file", "open directory",
		"ioc", "defaced", "ปลอมแปลง", "thaicert", "แจ้งเหตุ", "incident",
	)
	isOSINT := containsAnySubstr(low,
		"c2", "command and control", "osint", "attribution", "threat intel", "ผู้โจมตี", "attacker infra", "whois", "reputation",
	)
	isForensics := containsAnySubstr(low,
		"malware", "มัลแวร์", "forensic", "reverse engineer", "แกะไฟล์", "สคริปต์ผู้โจมตี", "attacker toolkit", "payload analysis",
	)
	isCodeAudit := hasS || containsAnySubstr(low, "sast", "ตรวจโค้ด", "สแกนโค้ด", "source code", "code audit")
	isExplicitVA := hasG || containsAnySubstr(low,
		"va ", " va", "vulnerability assessment", "owasp", "wstg", "security header", "dast", "quick scan", "quickscan", "หาช่องโหว่", "ตรวจช่องโหว่",
	)
	isExplicitPentest := containsAnySubstr(low, "pentest", "penetration test", "เจาะระบบ", "exploit")

	switch {
	case isCompromise && !hasG && !isExplicitVA:
		brief.MissionNature = "incident_compromise_triage"
		brief.RecommendedEngine = "deep_autonomous"
		brief.ReportFraming = "incident_triage"
		brief.ExpectedOutputs = []string{
			"Clear compromise verdict (Confirmed Compromised / Residual Exposure / Remediated / Inconclusive) backed by direct evidence",
			"Verification of reported ports, exposed directories, intrusion artifacts, webshells, or anomalous services",
			"Host ownership, website authenticity (legitimate vs spoofed/defaced), and passive threat-intel/reputation correlation",
			"Actionable incident containment and remediation guidance",
		}
		brief.RecommendedApproach = []string{
			"Verify all explicitly reported ports/URLs/paths (including non-standard ports) for exposed intrusion artifacts or open directories",
			"Inspect active services, banners, TLS certificates, and web content to check authenticity vs compromise/defacement",
			"Correlate target IP/domain against passive threat intelligence, reputation feeds, and historical scan indicators",
			"Record verified observations via record_fact and confirmed compromise/exposure findings via report_finding",
		}
		brief.OutOfScopeOrNoise = []string{
			"Generic Web VA boilerplate (missing HTTP security headers, minor TLS cipher notices, or form/CSRF fuzzing) unless directly linked to the compromise",
		}
		brief.Rationale = "Operator asked to investigate potential compromise/intrusion artifacts rather than run generic Web VA"

	case isForensics:
		brief.MissionNature = "malware_artifact_forensics"
		brief.RecommendedEngine = "deep_autonomous"
		brief.ReportFraming = "forensics"
		brief.ExpectedOutputs = []string{
			"Technical behavior breakdown of suspicious scripts/binaries/artifacts",
			"Extracted IOCs (IPs, domains, URLs, credentials, file hashes) and MITRE ATT&CK mapping",
			"Containment and detection recommendations",
		}
		brief.RecommendedApproach = []string{
			"Inventory and hash all provided artifacts/files inside the isolated task workspace",
			"Perform static/code/binary analysis to trace execution flow, C2 endpoints, and persistence mechanisms",
			"Record verified IOCs and findings into the task graph",
		}
		brief.OutOfScopeOrNoise = []string{
			"Unrelated external web VA scanning when the focus is artifact forensics",
		}

	case isOSINT && !isExplicitVA:
		brief.MissionNature = "osint_threat_intel"
		brief.RecommendedEngine = "deep_autonomous"
		brief.ReportFraming = "attacker_infra"
		brief.ExpectedOutputs = []string{
			"Infrastructure profile (ASN, WHOIS, passive DNS, SSL/TLS certs, exposed services, linked domains/IPs)",
			"Threat reputation, historical indicators, and attribution assessment",
		}
		brief.RecommendedApproach = []string{
			"Gather passive OSINT, WHOIS/RDAP, DNS/TLS, and threat intelligence records",
			"Map linked infrastructure and assess malicious vs benign indicators",
		}
		brief.OutOfScopeOrNoise = []string{
			"Intrusive active exploitation or generic OWASP web form fuzzing",
		}

	case isCodeAudit && (ws != "" || len(detectedTargets) == 0):
		brief.MissionNature = "code_audit"
		if eng == "quick" && ws != "" {
			brief.RecommendedEngine = "quick_sast"
		} else {
			brief.RecommendedEngine = "deep_autonomous"
		}
		brief.ReportFraming = "own_asset"
		brief.QuickGates = explicitDASTGates
		brief.ExpectedOutputs = []string{
			"Verified source code vulnerabilities, secret leaks, and insecure dependency findings with file/line proof",
			"Prioritized remediation patches",
		}
		brief.RecommendedApproach = []string{
			"Discover languages, frameworks, and manifests in the isolated workspace",
			"Run static security rules + dependency audit and verify true positives vs sanitizers",
		}

	case isExplicitPentest:
		brief.MissionNature = "penetration_test"
		brief.RecommendedEngine = "deep_autonomous"
		brief.ReportFraming = "webapp"
		brief.ExpectedOutputs = []string{
			"Mapped attack surface and verified exploitable vulnerability chains with reproducible PoCs",
			"Measured impact and prioritized remediation guidance",
		}
		brief.RecommendedApproach = []string{
			"Enumerate exposed services, endpoints, authentication boundaries, and technology stack",
			"Systematically test high-value attack surfaces and verify reproducible PoCs",
		}

	case isExplicitVA || eng == "quick":
		brief.MissionNature = "vulnerability_assessment"
		if eng == "quick" {
			brief.RecommendedEngine = "quick_dast"
		} else {
			brief.RecommendedEngine = "deep_autonomous"
		}
		brief.ReportFraming = "webapp"
		brief.QuickGates = explicitDASTGates
		brief.ExpectedOutputs = []string{
			"Verified configuration weaknesses, exposed services, and web/API vulnerabilities with evidence",
			"Prioritized hardening and patch recommendations",
		}
		brief.RecommendedApproach = []string{
			"Verify reachability, TLS/stack fingerprint, and exposed routes/services",
			"Audit security configuration, auth/access controls, and input/exposure surfaces",
		}
	}

	return brief
}

// GroundMissionBrief sanitizes and strictly grounds an LLM-produced MissionBrief
// against the original operator text, detected targets, and workspace path.
func GroundMissionBrief(in MissionBrief, userMsg, activeEngine string, detectedTargets []string, workspacePath string) MissionBrief {
	fallback := DefaultMissionBrief(userMsg, activeEngine, detectedTargets, workspacePath)
	lowMsg := strings.ToLower(userMsg)
	targetsJoined := strings.ToLower(strings.Join(detectedTargets, " "))
	ws := strings.TrimSpace(workspacePath)

	out := MissionBrief{
		MissionNature:     strings.ToLower(strings.TrimSpace(in.MissionNature)),
		CoreQuestion:      strings.TrimSpace(in.CoreQuestion),
		RecommendedEngine: strings.ToLower(strings.TrimSpace(in.RecommendedEngine)),
		ReportFraming:     strings.ToLower(strings.TrimSpace(in.ReportFraming)),
		Rationale:         strings.TrimSpace(in.Rationale),
		ModelUsed:         strings.TrimSpace(in.ModelUsed),
	}

	if !validMissionNatures[out.MissionNature] {
		out.MissionNature = fallback.MissionNature
	}
	if out.CoreQuestion == "" {
		out.CoreQuestion = fallback.CoreQuestion
	}
	if !validBriefEngines[out.RecommendedEngine] {
		out.RecommendedEngine = fallback.RecommendedEngine
	}
	if !validReportFramings[out.ReportFraming] {
		out.ReportFraming = fallback.ReportFraming
	}
	if out.Rationale == "" {
		out.Rationale = fallback.Rationale
	}

	out.ExpectedOutputs = cleanBriefStringList(in.ExpectedOutputs, 6)
	if len(out.ExpectedOutputs) == 0 {
		out.ExpectedOutputs = fallback.ExpectedOutputs
	}
	out.RecommendedApproach = cleanBriefStringList(in.RecommendedApproach, 6)
	if len(out.RecommendedApproach) == 0 {
		out.RecommendedApproach = fallback.RecommendedApproach
	}
	out.OutOfScopeOrNoise = cleanBriefStringList(in.OutOfScopeOrNoise, 5)
	if len(out.OutOfScopeOrNoise) == 0 {
		out.OutOfScopeOrNoise = fallback.OutOfScopeOrNoise
	}

	// Ground FocusTargets strictly against userMsg / detectedTargets / workspacePath
	isGroundedTarget := func(cand string) bool {
		c := strings.TrimSpace(cand)
		if c == "" {
			return false
		}
		lc := strings.ToLower(c)
		if strings.Contains(lowMsg, lc) || strings.Contains(targetsJoined, lc) || (ws != "" && lc == strings.ToLower(ws)) {
			return true
		}
		if u, err := url.Parse(normalizeTargetBase(c)); err == nil && u.Hostname() != "" {
			h := strings.ToLower(u.Hostname())
			return strings.Contains(lowMsg, h) || strings.Contains(targetsJoined, h)
		}
		return false
	}
	for _, ft := range in.FocusTargets {
		if isGroundedTarget(ft) {
			out.FocusTargets = appendUnique(out.FocusTargets, strings.TrimSpace(ft))
		}
	}
	for _, dt := range detectedTargets {
		if strings.TrimSpace(dt) != "" {
			out.FocusTargets = appendUnique(out.FocusTargets, strings.TrimSpace(dt))
		}
	}

	// Validate QuickGates
	for _, gid := range in.QuickGates {
		if spec, ok := GateSpecByID(gid); ok {
			out.QuickGates = appendUnique(out.QuickGates, spec.ID)
		}
	}
	if len(out.QuickGates) == 0 {
		out.QuickGates = extractExplicitGateIDs(userMsg)
	}

	// Safety invariants:
	// 1. If operator explicitly typed DAST gates (G1..G6) or /quickscan, allow quick_dast.
	// 2. Never pick quick_sast if no analyzable workspace path was provided.
	if out.RecommendedEngine == "quick_sast" && ws == "" {
		out.RecommendedEngine = "deep_autonomous"
	}
	// 3. For non-VA mission natures (incident compromise triage, OSINT/threat intel,
	//    malware/artifact forensics), do NOT let generic quick_dast run unless the
	//    operator explicitly requested DAST gates (G1..G6).
	hasExplicitG := false
	for _, g := range extractExplicitGateIDs(userMsg) {
		if strings.HasPrefix(g, "G") {
			hasExplicitG = true
			break
		}
	}
	if !hasExplicitG && out.RecommendedEngine == "quick_dast" &&
		(out.MissionNature == "incident_compromise_triage" ||
			out.MissionNature == "osint_threat_intel" ||
			out.MissionNature == "malware_artifact_forensics") {
		out.RecommendedEngine = "deep_autonomous"
	}

	return out
}

// FitsQuickScan returns true when this MissionBrief is directly satisfied by
// deterministic Quick Scan DAST or SAST gates rather than full autonomous investigation.
func (b MissionBrief) FitsQuickScan() bool {
	return b.RecommendedEngine == "quick_dast" || b.RecommendedEngine == "quick_sast"
}

// FormatForTaskGoal renders the MissionBrief as a crisp, structured header that
// feeds directly into Goal Decomposition, Planner, Workers, Quick Scan, and Report Studio.
func (b MissionBrief) FormatForTaskGoal(originalRequest string) string {
	var sb strings.Builder
	sb.WriteString("[CASE ASSESSMENT BRIEF]\n")
	fmt.Fprintf(&sb, "- Mission Nature: %s\n", b.MissionNature)
	fmt.Fprintf(&sb, "- Core Question / Objective: %s\n", b.CoreQuestion)
	if len(b.FocusTargets) > 0 {
		fmt.Fprintf(&sb, "- Grounded Target(s): %s\n", strings.Join(b.FocusTargets, ", "))
	}
	if len(b.ExpectedOutputs) > 0 {
		sb.WriteString("- Expected Outputs / Deliverables:\n")
		for _, item := range b.ExpectedOutputs {
			fmt.Fprintf(&sb, "  • %s\n", item)
		}
	}
	if len(b.RecommendedApproach) > 0 {
		sb.WriteString("- Recommended Investigation Approach:\n")
		for i, step := range b.RecommendedApproach {
			fmt.Fprintf(&sb, "  %d. %s\n", i+1, step)
		}
	}
	if len(b.OutOfScopeOrNoise) > 0 {
		sb.WriteString("- Avoid / Out-of-Scope Noise (DO NOT derail mission onto these):\n")
		for _, item := range b.OutOfScopeOrNoise {
			fmt.Fprintf(&sb, "  • %s\n", item)
		}
	}
	if b.ReportFraming != "" {
		fmt.Fprintf(&sb, "- Report Framing: %s\n", b.ReportFraming)
	}
	if orig := strings.TrimSpace(originalRequest); orig != "" {
		if len(orig) > 600 {
			orig = orig[:600] + "..."
		}
		fmt.Fprintf(&sb, "\n[Original Operator Request]\n%s", orig)
	}
	return sb.String()
}

func cleanBriefStringList(in []string, maxItems int) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = appendUnique(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func containsAnySubstr(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func firstBriefSentence(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '\n'); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen-3]) + "..."
	}
	return s
}
