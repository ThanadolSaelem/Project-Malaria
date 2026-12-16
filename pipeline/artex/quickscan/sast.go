package quickscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxSASTWalkFiles = 4000
	maxSASTFileBytes = 512 * 1024
)

func runSASTLogicGate(ctx context.Context, gateID string, st *RunState) LogicOutput {
	st.ScanKind = "sast"
	switch gateID {
	case GateSASTDiscovery:
		return runSASTGate1Discovery(ctx, st)
	case GateSASTExclusions:
		return runSASTGate2Exclusions(ctx, st)
	case GateSASTStaticScan:
		return runSASTGate3StaticScan(ctx, st)
	case GateSASTIFAVerify:
		return runSASTGate4IFA(ctx, st)
	case GateSASTConsolidate:
		return runSASTGate5Consolidate(ctx, st)
	default:
		return LogicOutput{
			Status:        LogicFailError,
			Summary:       fmt.Sprintf("Unknown SAST gate %q", gateID),
			FailureCode:   "ToolError",
			FailureDetail: "unrecognized SAST gate identifier",
		}
	}
}

// Gate S1: Source & Build Discovery (local path or shallow git clone).
func runSASTGate1Discovery(ctx context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"sast-discovery"}
	st.recordTool("sast-discovery")

	src := strings.TrimSpace(st.SourcePath)
	if src == "" {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "No source_path or git repository URL provided for SAST Quick Scan",
			FailureCode:   "Unreachable",
			FailureDetail: "set source_path to a local directory inside the container or an authorized git URL",
		}
	}

	rootDir := src
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") || strings.HasSuffix(src, ".git") {
		gitBin, err := exec.LookPath("git")
		if err != nil {
			return LogicOutput{
				Status:        LogicFailError,
				Summary:       "git binary unavailable to clone SAST target repository",
				FailureCode:   "ToolError",
				FailureDetail: err.Error(),
			}
		}
		tmpDir, err := os.MkdirTemp("", "malaria-sast-*")
		if err != nil {
			return LogicOutput{
				Status:        LogicFailError,
				Summary:       "Failed to create temporary workspace for SAST git clone",
				FailureCode:   "ToolError",
				FailureDetail: err.Error(),
			}
		}
		st.TouchProgress("git clone " + src)
		cmd := exec.CommandContext(ctx, gitBin, "clone", "--depth", "1", "--single-branch", src, tmpDir)
		env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if p := strings.TrimSpace(st.ProxyURL); p != "" {
			env = append(env, "HTTP_PROXY="+p, "HTTPS_PROXY="+p, "http_proxy="+p, "https_proxy="+p)
		}
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmpDir)
			return LogicOutput{
				Status:        LogicFailUnreach,
				Summary:       fmt.Sprintf("Failed to shallow-clone repository %s", src),
				FailureCode:   "Unreachable",
				FailureDetail: strings.TrimSpace(string(out)),
			}
		}
		rootDir = tmpDir
		st.SASTCleanupDir = tmpDir
		toolsUsed = appendUnique(toolsUsed, "git-clone")
		st.recordTool("git-clone")
	}

	info, err := os.Stat(rootDir)
	if err != nil || !info.IsDir() {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       fmt.Sprintf("SAST source path %q does not exist or is not a directory", rootDir),
			FailureCode:   "Unreachable",
			FailureDetail: fmt.Sprintf("stat error: %v", err),
		}
	}

	st.ResolvedRoot = rootDir
	st.SASTAllFiles = nil
	st.SASTBuildFiles = nil
	langCounts := map[string]int{}
	walked := 0

	_ = filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() {
			if p != rootDir && IsExcludedSASTDir(d.Name()) {
				st.SASTSkipped++
				return filepath.SkipDir
			}
			return nil
		}
		walked++
		if walked > maxSASTWalkFiles {
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(rootDir, p)
		if err != nil {
			rel = p
		}
		st.SASTAllFiles = append(st.SASTAllFiles, rel)
		if IsBuildManifest(rel) {
			st.SASTBuildFiles = append(st.SASTBuildFiles, rel)
		}
		if lang := DetectFileLanguage(rel); lang != "" {
			langCounts[lang]++
		}
		return nil
	})

	var langs []string
	for l := range langCounts {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	st.SASTLanguages = langs

	if len(st.SASTAllFiles) == 0 {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       fmt.Sprintf("No source files discovered under %s", src),
			FailureCode:   "Unreachable",
			FailureDetail: "directory is empty or all entries were excluded",
			ToolsUsed:     toolsUsed,
		}
	}
	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Discovered %d file(s), %d language(s) [%s], and %d build manifest(s)", len(st.SASTAllFiles), len(langs), strings.Join(langs, ", "), len(st.SASTBuildFiles)),
		Detail:    fmt.Sprintf("root=%s manifests=%v", src, st.SASTBuildFiles),
		ToolsUsed: toolsUsed,
	}
}

// Gate S2: Per-Language Exclusions & Scope Filter.
func runSASTGate2Exclusions(_ context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"sast-exclusions"}
	st.recordTool("sast-exclusions")
	st.SASTScanFiles = nil
	skipped := 0

	for _, rel := range st.SASTAllFiles {
		if IsExcludedSASTFile(rel, st.ExcludePaths) {
			skipped++
			continue
		}
		if DetectFileLanguage(rel) == "" {
			skipped++
			continue
		}
		full := filepath.Join(st.ResolvedRoot, rel)
		if fi, err := os.Stat(full); err != nil || fi.Size() == 0 || fi.Size() > maxSASTFileBytes {
			skipped++
			continue
		}
		st.SASTScanFiles = append(st.SASTScanFiles, rel)
	}
	st.SASTSkipped += skipped

	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Filtered scope to %d analyzable source file(s) (%d excluded/vendor/binary skipped)", len(st.SASTScanFiles), skipped),
		Detail:    fmt.Sprintf("languages=%v custom_exclusions=%d", st.SASTLanguages, len(st.ExcludePaths)),
		ToolsUsed: toolsUsed,
	}
}

// Gate S3: Static Rule, Secret & Taint Sink Scanner (RE2 Go engine + optional semgrep/opengrep/bandit/gosec).
func runSASTGate3StaticScan(ctx context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"sast-re2-engine"}
	st.recordTool("sast-re2-engine")

	var allCandidates []CandidateFinding
	seen := map[string]bool{}
	addCand := func(cf CandidateFinding) {
		norm, err := ValidateAndNormalizeFinding(cf)
		if err != nil {
			return
		}
		fp := FindingFingerprint(norm)
		if seen[fp] {
			return
		}
		seen[fp] = true
		allCandidates = append(allCandidates, norm)
	}

	// 1) Built-in zero-dependency RE2 static engine with ±6-line sanitizer context inspection.
	for _, rel := range st.SASTScanFiles {
		if ctx.Err() != nil {
			break
		}
		lang := DetectFileLanguage(rel)
		full := filepath.Join(st.ResolvedRoot, rel)
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) == 0 {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		isTestFile := IsTestSourceFile(rel)

		for _, rule := range builtinSASTRules {
			if !ruleAppliesToLang(rule, lang) {
				continue
			}
			for i, line := range lines {
				if len(line) > 4000 {
					continue
				}
				if !rule.Pattern.MatchString(line) {
					continue
				}
				// Inspect ±6-line window for sanitizer/test/placeholder hints.
				lo := i - 6
				if lo < 0 {
					lo = 0
				}
				hi := i + 7
				if hi > len(lines) {
					hi = len(lines)
				}
				ctxWindow := strings.ToLower(strings.Join(lines[lo:hi], "\n"))
				hasSanitizerCue := false
				for _, hint := range rule.SanitizerHints {
					if strings.Contains(ctxWindow, strings.ToLower(hint)) {
						hasSanitizerCue = true
						break
					}
				}
				// Compact ±2 line snippet for AI IFA review & evidence.
				sLo := i - 2
				if sLo < 0 {
					sLo = 0
				}
				sHi := i + 3
				if sHi > len(lines) {
					sHi = len(lines)
				}
				snippet := strings.TrimSpace(strings.Join(lines[sLo:sHi], "\n"))
				if len(snippet) > 420 {
					snippet = snippet[:420] + "..."
				}

				confirmed := rule.HighConfidence && !isTestFile && !hasSanitizerCue
				poe := "L1"
				conf := 72
				if confirmed {
					poe = "L2"
					conf = 94
				} else if isTestFile || hasSanitizerCue {
					poe = "L0"
					conf = 45
				}
				addCand(CandidateFinding{
					VulnClass:  rule.VulnClass,
					Name:       fmt.Sprintf("%s (%s:%d)", rule.Name, filepath.Base(rel), i+1),
					Severity:   rule.Severity,
					Summary:    fmt.Sprintf("%s Detected at %s:%d.", rule.Summary, rel, i+1),
					Evidence:   fmt.Sprintf("file=%s line=%d rule=%s | %s", rel, i+1, rule.ID, strings.TrimSpace(line)),
					CWE:        rule.CWE,
					POELevel:   poe,
					Confidence: conf,
					FilePath:   rel,
					Line:       i + 1,
					RuleID:     rule.ID,
					SourceTool: "sast-re2-engine",
					Snippet:    snippet,
					Confirmed:  confirmed,
				})
				// Cap per-rule per-file noise at 2 matches.
				break
			}
		}
	}

	// 1b) Offline-safe SCA dependency & container base-image audit across build manifests + Trivy 100K+ CVE DB.
	if len(st.SASTBuildFiles) > 0 {
		deps, scaFindings := AuditProjectDependencies(st.ResolvedRoot, st.SASTBuildFiles)
		st.DependenciesCount = len(deps)
		if len(deps) > 0 || len(scaFindings) > 0 {
			toolsUsed = appendUnique(toolsUsed, "sca-auditor")
			st.recordTool("sca-auditor")
			for _, sf := range scaFindings {
				addCand(sf)
			}
		}
	}
	if !st.DisableExternalTools && st.ResolvedRoot != "" {
		if trivyFindings, _, ran := RunTrivyFS(ctx, st.ResolvedRoot); ran {
			toolsUsed = appendUnique(toolsUsed, "trivy")
			st.recordTool("trivy")
			for _, tf := range trivyFindings {
				addCand(tf)
			}
		}
	}

	// 2) External AST + Inter-procedural Taint SAST engine (opengrep / semgrep) using offline rules when installed.
	if !st.DisableExternalTools && st.ResolvedRoot != "" {
		if extFindings, toolName := runExternalSemgrepOrOpengrep(ctx, st.ResolvedRoot, st.SASTLanguages); toolName != "" {
			toolsUsed = appendUnique(toolsUsed, toolName)
			st.recordTool(toolName)
			for _, f := range extFindings {
				addCand(f)
			}
		}
	}

	// 3) Cross-file Code-Index, Call-Graph Taint Tracer & Variant Hunter (Pillar 1 — 0security parity).
	if st.ResolvedRoot != "" && len(st.SASTScanFiles) > 0 && ctx.Err() == nil {
		st.TouchProgress("code-index taint & variant graph")
		codeIdx := BuildCodeIndex(st.ResolvedRoot, st.SASTScanFiles)
		if codeIdx != nil && (len(codeIdx.Symbols) > 0 || len(codeIdx.Routes) > 0) {
			toolsUsed = appendUnique(toolsUsed, "code-index-taint")
			st.recordTool("code-index-taint")
			for _, cf := range codeIdx.ToCandidateFindings() {
				addCand(cf)
			}
		}
	}

	// 4) AI Model & Agent/MCP Supply-Chain Scanner (Pillar 2 — .gguf, .pkl/.pt, .keras, .onnx, mcp.json/AGENTS.md).
	if st.ResolvedRoot != "" && ctx.Err() == nil {
		st.TouchProgress("ai-model & mcp supply-chain audit")
		msRep := ScanAIModelAndAgentSupplyChain(st.ResolvedRoot)
		if msRep.ModelFiles+msRep.AgentConfigs > 0 {
			toolsUsed = appendUnique(toolsUsed, "ai-modelscan")
			st.recordTool("ai-modelscan")
			for _, mf := range msRep.Findings {
				addCand(mf)
			}
		}
	}

	// 5) Defensive Binary & Firmware Hardening Analyzer (Pillar 3 — ELF/PE/Mach-O + firmware archives).
	if st.ResolvedRoot != "" && ctx.Err() == nil {
		st.TouchProgress("binary & firmware hardening audit")
		binRep := AuditBinaryOrFirmware(st.ResolvedRoot)
		if len(binRep.Binaries) > 0 || len(binRep.Findings) > 0 {
			toolsUsed = appendUnique(toolsUsed, "binary-hardening-audit")
			st.recordTool("binary-hardening-audit")
			for _, bf := range binRep.Findings {
				addCand(bf)
			}
		}
	}

	st.SASTCandidates = allCandidates
	confirmedCnt := 0
	ambiguousCnt := 0
	for _, c := range allCandidates {
		if c.Confirmed {
			confirmedCnt++
		} else {
			ambiguousCnt++
		}
	}

	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Scanned %d source file(s): %d high-confidence finding(s), %d candidate(s) queued for AI IFA", len(st.SASTScanFiles), confirmedCnt, ambiguousCnt),
		Findings:  allCandidates, // ExecutePipeline automatically records Confirmed=true findings only
		ToolsUsed: toolsUsed,
	}
}

// Gate S4: AI IFA (Intelligent Finding Analytics & False-Positive / Sanitizer Verifier).
func runSASTGate4IFA(_ context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"sast-ifa"}
	st.recordTool("sast-ifa")

	var ambiguous []CandidateFinding
	for _, c := range st.SASTCandidates {
		if !c.Confirmed {
			ambiguous = append(ambiguous, c)
		}
	}
	if len(ambiguous) == 0 {
		return LogicOutput{
			Status:    LogicPass,
			Summary:   "No ambiguous SAST candidates requiring AI IFA false-positive triage",
			ToolsUsed: toolsUsed,
		}
	}
	totalAmbiguous := len(ambiguous)
	truncated := 0
	if len(ambiguous) > 40 {
		truncated = len(ambiguous) - 40
		ambiguous = ambiguous[:40]
	}

	var promptBuf strings.Builder
	fmt.Fprintf(&promptBuf, "SAST IFA Triage on %d of %d candidate(s) across %s. For EACH candidate, inspect the file path and snippet: "+
		"reject test fixtures, mock credentials, parameterized SQL, or properly sanitized sinks. "+
		"Include ONLY genuinely vulnerable findings in confirmed_findings with exact file:line evidence.",
		len(ambiguous), totalAmbiguous, strings.Join(st.SASTLanguages, ", "))

	var detailBuf strings.Builder
	for idx, c := range ambiguous {
		fmt.Fprintf(&detailBuf, "[%d] %s:%d (%s / %s / %s)\nSnippet:\n%s\n---\n",
			idx+1, c.FilePath, c.Line, c.RuleID, c.CWE, c.Severity, c.Snippet)
	}

	summary := fmt.Sprintf("Queued %d ambiguous SAST candidate(s) for Single-Model AI IFA false-positive & sanitizer verification", len(ambiguous))
	if truncated > 0 {
		summary += fmt.Sprintf(" (%d lower-priority candidate(s) deferred beyond 40-item cap)", truncated)
	}
	return LogicOutput{
		Status:          LogicNeedsAI,
		Summary:         summary,
		Detail:          detailBuf.String(),
		Findings:        ambiguous,
		SuggestedPrompt: promptBuf.String(),
		ToolsUsed:       toolsUsed,
	}
}

// Gate S5: SAST Findings Consolidation & Quality Gate Prep.
func runSASTGate5Consolidate(_ context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"sast-consolidator"}
	st.recordTool("sast-consolidator")

	confirmed := 0
	for _, c := range st.SASTCandidates {
		if c.Confirmed {
			confirmed++
		}
	}
	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Consolidated SAST audit (%d file(s) scanned, %d skipped, %d language(s), %d deterministic confirmed + AI IFA findings ready for FixGroups & Report Studio)", len(st.SASTScanFiles), st.SASTSkipped, len(st.SASTLanguages), confirmed),
		Detail:    fmt.Sprintf("languages=%v tools=%v", st.SASTLanguages, st.ActiveTools),
		ToolsUsed: toolsUsed,
	}
}

// ParseSemgrepJSON parses standard `semgrep --json` / `opengrep --json` output into CandidateFindings.
func ParseSemgrepJSON(raw []byte, rootDir, toolName string) []CandidateFinding {
	var payload struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Lines    string `json:"lines"`
				Metadata struct {
					CWE []string `json:"cwe"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return nil
	}
	var out []CandidateFinding
	for _, r := range payload.Results {
		rel := r.Path
		if rootDir != "" {
			if rp, err := filepath.Rel(rootDir, r.Path); err == nil {
				rel = rp
			}
		}
		sev := "medium"
		switch strings.ToUpper(strings.TrimSpace(r.Extra.Severity)) {
		case "ERROR", "CRITICAL":
			sev = "high"
		case "WARNING":
			sev = "medium"
		case "INFO":
			sev = "low"
		}
		cwe := ""
		if len(r.Extra.Metadata.CWE) > 0 {
			cwe = r.Extra.Metadata.CWE[0]
		}
		out = append(out, CandidateFinding{
			VulnClass:  r.CheckID,
			Name:       fmt.Sprintf("%s (%s:%d)", r.CheckID, filepath.Base(rel), r.Start.Line),
			Severity:   sev,
			Summary:    strings.TrimSpace(r.Extra.Message),
			Evidence:   fmt.Sprintf("file=%s line=%d rule=%s | %s", rel, r.Start.Line, r.CheckID, strings.TrimSpace(r.Extra.Lines)),
			CWE:        cwe,
			FilePath:   rel,
			Line:       r.Start.Line,
			RuleID:     r.CheckID,
			SourceTool: toolName,
			Snippet:    strings.TrimSpace(r.Extra.Lines),
			Confirmed:  sev == "high" && !IsTestSourceFile(rel),
		})
	}
	return out
}

func findLocalOpengrepRules() string {
	for _, dir := range []string{os.Getenv("OPENGREP_RULES_DIR"), "/opt/opengrep-rules"} {
		if dir == "" {
			continue
		}
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return ""
}

func runExternalSemgrepOrOpengrep(ctx context.Context, rootDir string, detectedLangs []string) ([]CandidateFinding, string) {
	var bin, toolName string
	for _, cand := range []string{"opengrep", "semgrep"} {
		if p, err := exec.LookPath(cand); err == nil {
			bin = p
			toolName = cand
			break
		}
	}
	if bin == "" {
		return nil, ""
	}
	args := []string{"scan", "--json", "--quiet"}
	if toolName == "semgrep" {
		args = append(args, "--metrics=off")
	}
	if rulesRoot := findLocalOpengrepRules(); rulesRoot != "" {
		// Load only security rule subdirectories matching discovered languages for fast, 100% offline AST+Taint analysis.
		langDirs := map[string]string{
			"python":     "python",
			"go":         "go",
			"javascript": "javascript",
			"typescript": "typescript",
			"java":       "java",
			"php":        "php",
			"csharp":     "csharp",
			"ruby":       "ruby",
			"rust":       "rust",
			"kotlin":     "kotlin",
			"docker":     "dockerfile",
			"terraform":  "terraform",
			"yaml":       "yaml",
		}
		addedCfg := 0
		for _, l := range detectedLangs {
			sub := langDirs[l]
			if sub == "" {
				continue
			}
			secDir := filepath.Join(rulesRoot, sub, "lang", "security")
			if fi, err := os.Stat(secDir); err == nil && fi.IsDir() {
				args = append(args, "--config", secDir)
				addedCfg++
				continue
			}
			langDir := filepath.Join(rulesRoot, sub)
			if fi, err := os.Stat(langDir); err == nil && fi.IsDir() {
				args = append(args, "--config", langDir)
				addedCfg++
			}
		}
		if addedCfg == 0 {
			genSec := filepath.Join(rulesRoot, "generic", "secrets")
			if fi, err := os.Stat(genSec); err == nil && fi.IsDir() {
				args = append(args, "--config", genSec)
			} else {
				args = append(args, "--config", rulesRoot)
			}
		}
	} else {
		args = append(args, "--config", "auto")
	}
	args = append(args, rootDir)

	cmd := exec.CommandContext(ctx, bin, args...)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	_ = cmd.Run()
	if outBuf.Len() == 0 {
		return nil, toolName
	}
	rawBytes := bytes.TrimSpace(outBuf.Bytes())
	if len(rawBytes) > 0 && rawBytes[0] == '{' {
		if parsed := ParseSemgrepJSON(rawBytes, rootDir, toolName); len(parsed) > 0 {
			return parsed, toolName
		}
	}
	// Fallback if tool emitted non-JSON preamble before the JSON payload
	if idx := bytes.IndexByte(rawBytes, '{'); idx > 0 {
		return ParseSemgrepJSON(rawBytes[idx:], rootDir, toolName), toolName
	}
	return nil, toolName
}
