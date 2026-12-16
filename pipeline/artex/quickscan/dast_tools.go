package quickscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// HTTPXResult holds parsed output from a single httpx JSONL probe.
type HTTPXResult struct {
	URL        string   `json:"url"`
	FinalURL   string   `json:"final_url"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	WebServer  string   `json:"webserver"`
	Tech       []string `json:"tech"`
	ContentLen int      `json:"content_length"`
	Host       string   `json:"host"`
}

// ParseHTTPXJSON parses one or more JSONL lines produced by `httpx -json`.
func ParseHTTPXJSON(raw []byte) []HTTPXResult {
	var out []HTTPXResult
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r HTTPXResult
		if json.Unmarshal([]byte(line), &r) == nil && (r.URL != "" || r.StatusCode > 0) {
			out = append(out, r)
		}
	}
	return out
}

// runHTTPX invokes the installed `httpx` CLI (if available) for tech fingerprinting and TLS/redirect inspection.
// Duration is governed by parent gateCtx (supervised by AI Watchdog) rather than an arbitrary short cap.
func runHTTPX(ctx context.Context, st *RunState, targetURL string, authHeaders map[string]string, proxyURL string) (*HTTPXResult, bool) {
	bin, err := exec.LookPath("httpx")
	if err != nil {
		return nil, false
	}
	st.TouchProgress("httpx fingerprinting " + targetURL)
	args := []string{
		"-u", targetURL,
		"-json", "-silent", "-no-color", "-duc",
		"-tech-detect", "-status-code", "-title", "-follow-redirects",
		"-timeout", "10", "-retries", "1",
	}
	if p := strings.TrimSpace(proxyURL); p != "" {
		args = append(args, "-http-proxy", p)
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil, true
	}
	parsed := ParseHTTPXJSON(out)
	if len(parsed) == 0 {
		return nil, true
	}
	st.TouchProgress(fmt.Sprintf("httpx completed (%d tech hints)", len(parsed[0].Tech)))
	return &parsed[0], true
}

// ParseKatanaJSONL extracts unique same-origin URLs from `katana -jsonl` or plain line output (default cap 250).
func ParseKatanaJSONL(raw []byte, baseHost string, excludePaths []string) []string {
	return ParseKatanaJSONLLimit(raw, baseHost, excludePaths, 250)
}

// ParseKatanaJSONLLimit extracts unique same-origin URLs up to maxURLs.
func ParseKatanaJSONLLimit(raw []byte, baseHost string, excludePaths []string, maxURLs int) []string {
	if maxURLs <= 0 {
		maxURLs = 250
	}
	var urls []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var u string
		if strings.HasPrefix(line, "{") {
			var obj struct {
				Request struct {
					Endpoint string `json:"endpoint"`
				} `json:"request"`
				Endpoint string `json:"endpoint"`
			}
			if json.Unmarshal([]byte(line), &obj) == nil {
				u = strings.TrimSpace(obj.Request.Endpoint)
				if u == "" {
					u = strings.TrimSpace(obj.Endpoint)
				}
			}
		} else if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			u = line
		}
		if u == "" || seen[u] || MatchesExcludedPath(u, excludePaths) {
			continue
		}
		if baseHost != "" {
			if pu, err := url.Parse(u); err != nil || !strings.EqualFold(pu.Host, baseHost) {
				continue
			}
		}
		seen[u] = true
		urls = append(urls, u)
		if len(urls) >= maxURLs {
			break
		}
	}
	return urls
}

// runKatana runs a JS-aware same-origin crawl (depth 3) via `katana` if installed.
// Streams stdout line-by-line so live progress feeds the AI Watchdog and all discovered URLs
// are preserved cleanly if the Watchdog decides to advance to the next gate.
func runKatana(ctx context.Context, st *RunState, targetURL string, authHeaders map[string]string, excludePaths []string, rps int, proxyURL string) ([]string, bool) {
	bin, err := exec.LookPath("katana")
	if err != nil {
		return nil, false
	}
	instr := st.EffectiveInstruction()
	depth := instr.KatanaDepth
	if depth <= 0 {
		depth = 3
	}
	maxURLs := instr.KatanaMaxURLs
	if maxURLs <= 0 {
		maxURLs = 250
	}
	st.TouchProgress(fmt.Sprintf("katana starting depth-%d JS crawl (intensity=%s) on %s", depth, instr.SummaryTag(), targetURL))

	if rps <= 0 || rps > 25 {
		rps = 12
	}
	args := []string{
		"-u", targetURL,
		"-d", fmt.Sprintf("%d", depth),
		"-jc",
		"-silent", "-no-color", "-duc", "-jsonl",
		"-c", "6",
		"-rl", fmt.Sprintf("%d", rps),
		"-timeout", "10",
	}
	if p := strings.TrimSpace(proxyURL); p != "" {
		args = append(args, "-proxy", p)
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	attachProcessGroupKill(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, true
	}
	if err := cmd.Start(); err != nil {
		return nil, true
	}
	var collected bytes.Buffer
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	lineCount := 0
	for sc.Scan() {
		line := sc.Bytes()
		collected.Write(line)
		collected.WriteByte('\n')
		lineCount++
		if lineCount <= maxURLs {
			var obj struct {
				Request struct {
					Endpoint string `json:"endpoint"`
				} `json:"request"`
				Endpoint string `json:"endpoint"`
			}
			ep := ""
			if json.Unmarshal(line, &obj) == nil {
				ep = strings.TrimSpace(obj.Request.Endpoint)
				if ep == "" {
					ep = strings.TrimSpace(obj.Endpoint)
				}
			}
			if ep == "" {
				ep = firstLineClip(string(line), 80)
			}
			st.TouchProgress(fmt.Sprintf("katana URL #%d: %s", lineCount, ep))
		}
	}
	_ = cmd.Wait()
	baseHost := ""
	if pu, err := url.Parse(targetURL); err == nil {
		baseHost = pu.Host
	}
	return ParseKatanaJSONLLimit(collected.Bytes(), baseHost, excludePaths, maxURLs), true
}

// NucleiPolicyTags maps Malaria Assessment Policy TemplateID to safe, high-coverage nuclei tags.
func NucleiPolicyTags(templateID, testPolicy string) string {
	low := strings.ToLower(strings.TrimSpace(templateID + " " + testPolicy))
	switch {
	case strings.Contains(low, "api"):
		return "misconfig,exposure,cors,headers,swagger,openapi,graphql,token,cve"
	case strings.Contains(low, "fast_passive") || strings.Contains(low, "passive"):
		return "headers,ssl,tech,cors"
	case strings.Contains(low, "wstg"):
		return "misconfig,exposure,headers,cors,ssl,panel,config,token,default-login,cve"
	default:
		return "misconfig,exposure,headers,cors,ssl,config,panel,cve"
	}
}

// findLocalNucleiTemplates locates preinstalled nuclei templates on disk so offline scans never hang.
func findLocalNucleiTemplates() string {
	candidates := []string{
		os.Getenv("NUCLEI_TEMPLATES_DIR"),
		"/root/nuclei-templates",
		"/root/.local/nuclei-templates",
		"/opt/nuclei-templates",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "nuclei-templates"))
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return ""
}

// ParseNucleiJSONL converts `nuclei -jsonl` output lines into validated CandidateFindings.
func ParseNucleiJSONL(raw []byte) []CandidateFinding {
	var out []CandidateFinding
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
			Host       string `json:"host"`
			Matcher    string `json:"matcher-name"`
			Info       struct {
				Name           string   `json:"name"`
				Severity       string   `json:"severity"`
				Description    string   `json:"description"`
				Tags           []string `json:"tags"`
				Classification struct {
					CWEID []string `json:"cwe-id"`
					CVEID []string `json:"cve-id"`
				} `json:"classification"`
			} `json:"info"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Info.Name == "" {
			continue
		}
		sev := NormalizeSeverity(rec.Info.Severity)
		// Skip pure tech-info fingerprints from turning into vulnerability findings.
		if sev == "info" && strings.Contains(strings.ToLower(strings.Join(rec.Info.Tags, ",")), "tech") {
			continue
		}
		loc := strings.TrimSpace(rec.MatchedAt)
		if loc == "" {
			loc = strings.TrimSpace(rec.Host)
		}
		cwe := ""
		if len(rec.Info.Classification.CWEID) > 0 {
			cwe = strings.ToUpper(strings.TrimSpace(rec.Info.Classification.CWEID[0]))
		}
		desc := strings.TrimSpace(rec.Info.Description)
		if desc == "" {
			desc = fmt.Sprintf("Nuclei template %s matched on %s.", rec.TemplateID, loc)
		}
		ev := fmt.Sprintf("nuclei template=%s matched_at=%s", rec.TemplateID, loc)
		if rec.Matcher != "" {
			ev += " matcher=" + rec.Matcher
		}
		if len(rec.Info.Classification.CVEID) > 0 {
			ev += " cve=" + strings.Join(rec.Info.Classification.CVEID, ",")
		}
		cf := CandidateFinding{
			VulnClass:  rec.TemplateID,
			Name:       rec.Info.Name,
			Severity:   sev,
			Summary:    desc,
			Evidence:   ev,
			URL:        loc,
			CWE:        cwe,
			RuleID:     rec.TemplateID,
			SourceTool: "nuclei",
			Confirmed:  sev == "low" || sev == "medium" || sev == "high" || sev == "critical",
		}
		if norm, err := ValidateAndNormalizeFinding(cf); err == nil {
			fp := FindingFingerprint(norm)
			if !seen[fp] {
				seen[fp] = true
				out = append(out, norm)
			}
		}
	}
	return out
}

// detectTechCVETags extracts safe, known product tags from httpx/header StackHints so
// Quick Scan nuclei runs targeted product CVEs instead of timing out across 5,000+ blind CVEs.
func detectTechCVETags(stackHints []string) []string {
	blob := strings.ToLower(strings.Join(stackHints, " "))
	if blob == "" {
		return nil
	}
	known := []string{
		"nginx", "apache", "tomcat", "spring", "wordpress", "drupal", "joomla",
		"jenkins", "gitlab", "grafana", "php", "iis", "nextjs", "struts",
		"weblogic", "laravel", "django", "flask", "express", "kibana", "minio",
	}
	var matched []string
	for _, k := range known {
		if strings.Contains(blob, k) {
			matched = append(matched, k)
		}
	}
	return matched
}

// streamNucleiCmd runs a nuclei subprocess streaming stdout lines into RunState progress so
// the AI Watchdog tracks real activity and preserves every finding emitted if advancing early.
func streamNucleiCmd(ctx context.Context, st *RunState, label, bin string, args []string) []CandidateFinding {
	st.TouchProgress(label + " started")
	cmd := exec.CommandContext(ctx, bin, args...)
	attachProcessGroupKill(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	if err := cmd.Start(); err != nil {
		return nil
	}
	var outBuf bytes.Buffer
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	matches := 0
	for sc.Scan() {
		line := sc.Bytes()
		outBuf.Write(line)
		outBuf.WriteByte('\n')
		matches++
		st.TouchProgress(fmt.Sprintf("%s match #%d", label, matches))
	}
	_ = cmd.Wait()
	st.TouchProgress(fmt.Sprintf("%s finished (%d raw matches)", label, matches))
	return ParseNucleiJSONL(outBuf.Bytes())
}

// runNucleiDefensive executes policy-mapped defensive nuclei checks when both binary and local templates exist.
// Runs without an arbitrary hard wall-clock cutoff (governed by gateCtx + AI Watchdog) and streams findings live.
func runNucleiDefensive(ctx context.Context, st *RunState, targetURL, templateID, testPolicy string, authHeaders map[string]string, rps int, proxyURL string, stackHints []string) ([]CandidateFinding, bool) {
	bin, err := exec.LookPath("nuclei")
	if err != nil {
		return nil, false
	}
	tplDir := findLocalNucleiTemplates()
	if tplDir == "" {
		return nil, false
	}

	if rps <= 0 {
		rps = 40
	} else if rps > 60 {
		rps = 60
	}

	// Build targeted high-signal template paths so nuclei stays fast and high-precision.
	// Expand template coverage when the operator requests thorough mode or specific focus areas.
	instr := st.EffectiveInstruction()
	low := strings.ToLower(strings.TrimSpace(templateID + " " + testPolicy))
	candidateSubpaths := []string{
		filepath.Join(tplDir, "http", "exposures", "configs"),
		filepath.Join(tplDir, "http", "exposures", "files"),
		filepath.Join(tplDir, "http", "misconfiguration", "http-missing-security-headers.yaml"),
		filepath.Join(tplDir, "ssl"),
	}
	if strings.Contains(low, "api") || instr.HasFocus("api") || instr.Thorough {
		candidateSubpaths = append(candidateSubpaths,
			filepath.Join(tplDir, "http", "exposures", "apis"),
			filepath.Join(tplDir, "http", "exposures", "tokens"),
		)
	}
	if instr.Thorough || instr.HasFocus("config") || instr.HasFocus("upload") {
		candidateSubpaths = append(candidateSubpaths,
			filepath.Join(tplDir, "http", "exposures", "logs"),
			filepath.Join(tplDir, "http", "exposures", "backups"),
		)
	}
	if instr.Thorough || instr.HasFocus("auth") || instr.HasFocus("idor") {
		candidateSubpaths = append(candidateSubpaths,
			filepath.Join(tplDir, "http", "exposed-panels"),
			filepath.Join(tplDir, "http", "default-logins"),
		)
	}
	if strings.Contains(low, "passive") && !instr.Thorough {
		candidateSubpaths = []string{
			filepath.Join(tplDir, "http", "misconfiguration", "http-missing-security-headers.yaml"),
			filepath.Join(tplDir, "ssl"),
		}
	}

	args := []string{"-u", targetURL}
	addedSub := 0
	for _, p := range candidateSubpaths {
		if _, serr := os.Stat(p); serr == nil {
			args = append(args, "-t", p)
			addedSub++
		}
	}
	if addedSub == 0 {
		// Fallback for custom/minimal template packs
		tags := NucleiPolicyTags(templateID, testPolicy)
		args = append(args, "-t", tplDir, "-tags", tags)
	}
	args = append(args,
		"-severity", "low,medium,high,critical",
		"-jsonl", "-silent", "-nc",
		"-no-interactsh", "-disable-update-check",
		"-c", "25",
		"-rl", fmt.Sprintf("%d", rps),
		"-timeout", "6",
		"-retries", "1",
		"-max-host-error", "10",
	)
	if p := strings.TrimSpace(proxyURL); p != "" {
		args = append(args, "-proxy", p)
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	findings := streamNucleiCmd(ctx, st, "nuclei-exposures", bin, args)

	// Second pass: if httpx/headers identified specific products (e.g. nginx, spring, wordpress),
	// run targeted CVE templates matching ONLY those detected products!
	if ctx.Err() == nil {
		if techTags := detectTechCVETags(stackHints); len(techTags) > 0 && !strings.Contains(low, "passive") {
			cveDir := filepath.Join(tplDir, "http", "cves")
			if fi, serr := os.Stat(cveDir); serr == nil && fi.IsDir() {
				cveArgs := []string{
					"-u", targetURL,
					"-t", cveDir,
					"-tags", strings.Join(techTags, ","),
					"-severity", "medium,high,critical",
					"-jsonl", "-silent", "-nc",
					"-no-interactsh", "-disable-update-check",
					"-c", "25",
					"-rl", fmt.Sprintf("%d", rps),
					"-timeout", "6",
					"-retries", "1",
					"-max-host-error", "10",
				}
				if p := strings.TrimSpace(proxyURL); p != "" {
					cveArgs = append(cveArgs, "-proxy", p)
				}
				for k, v := range authHeaders {
					if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
						cveArgs = append(cveArgs, "-H", fmt.Sprintf("%s: %s", k, v))
					}
				}
				findings = append(findings, streamNucleiCmd(ctx, st, "nuclei-tech-cves("+strings.Join(techTags, ",")+")", bin, cveArgs)...)
			}
		}
	}
	return findings, true
}

// SPADiscoverForm represents a rendered HTML/SPA form observed in headless Chromium.
type SPADiscoverForm struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

// SPADiscoverResult holds rendered SPA routes, intercepted XHR/Fetch API URLs, and DOM forms.
type SPADiscoverResult struct {
	OK               bool              `json:"ok"`
	Framework        string            `json:"framework"`
	APIURLs          []string          `json:"api_urls"`
	PageURLs         []string          `json:"page_urls"`
	HashRoutes       []string          `json:"hash_routes"`
	Forms            []SPADiscoverForm `json:"forms"`
	HasPasswordInput bool              `json:"has_password_input"`
	StandaloneInputs []string          `json:"standalone_inputs"`
	Error            string            `json:"error,omitempty"`
}

func findSPADiscoverScript() string {
	candidates := []string{
		os.Getenv("MALARIA_SPA_DISCOVER_SCRIPT"),
		"/app/scripts/spa_discover.mjs",
		filepath.Join("scripts", "spa_discover.mjs"),
		filepath.Join("..", "scripts", "spa_discover.mjs"),
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// runSPADiscover invokes Playwright headless Chromium to capture live SPA XHR/Fetch API calls,
// rendered forms, password fields, and hash routes that static HTML parsing cannot see.
func runSPADiscover(ctx context.Context, st *RunState, baseURL string, authHeaders map[string]string, proxyURL string) (*SPADiscoverResult, bool) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return nil, false
	}
	scriptPath := findSPADiscoverScript()
	if scriptPath == "" {
		return nil, false
	}
	st.TouchProgress("playwright-spa rendering " + baseURL)
	payload := map[string]any{
		"base_url":   normalizeTargetBase(baseURL),
		"timeout_ms": 25000,
		"headers":    authHeaders,
	}
	if p := strings.TrimSpace(proxyURL); p != "" {
		payload["proxy_url"] = p
	}
	stdinBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, false
	}
	cmd := exec.CommandContext(ctx, nodeBin, scriptPath)
	attachProcessGroupKill(cmd)
	cmd.Stdin = bytes.NewReader(stdinBytes)
	out, _ := cmd.Output()
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, true
	}
	var res SPADiscoverResult
	if json.Unmarshal(bytes.TrimSpace(out), &res) != nil || !res.OK {
		return nil, true
	}
	st.TouchProgress(fmt.Sprintf("playwright-spa done (%s, %d APIs, %d forms)", res.Framework, len(res.APIURLs), len(res.Forms)))
	return &res, true
}
