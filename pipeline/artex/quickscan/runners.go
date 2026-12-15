package quickscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LogicStatus classifies the deterministic output of a Gate's Logic Runner.
type LogicStatus string

const (
	LogicPass       LogicStatus = "pass"        // clean pass, no AI needed
	LogicNeedsAI    LogicStatus = "needs_ai"    // ran, but ambiguous/anomalous/candidates need Quick AI validation
	LogicFailWAF    LogicStatus = "waf_blocked" // WAF/403/429/CAPTCHA detected
	LogicFailAuth   LogicStatus = "auth_needed" // protected resource returned 401 or login redirect
	LogicFailUnreach LogicStatus = "unreachable" // DNS/TCP/TLS failure
	LogicFailError  LogicStatus = "error"       // unexpected runtime/parsing error
)

// CandidateFinding is a structured configuration/hygiene, DAST, SAST, or SCA observation.
type CandidateFinding struct {
	VulnClass      string   `json:"vulnclass"`
	Name           string   `json:"name"`
	Severity       string   `json:"severity"` // info | low | medium | high | critical
	Summary        string   `json:"summary"`
	Evidence       string   `json:"evidence"`
	URL            string   `json:"url,omitempty"`
	CWE            string   `json:"cwe,omitempty"`
	OWASP          string   `json:"owasp,omitempty"`
	ISO27001       string   `json:"iso27001,omitempty"`
	NIST           string   `json:"nist,omitempty"`
	NCSAControl    string   `json:"ncsa_control,omitempty"`
	POELevel       string   `json:"poe_level,omitempty"`       // L0 | L1 | L2 | L3
	Confidence     int      `json:"confidence,omitempty"`      // 0..100
	EvidenceSHA256 string   `json:"evidence_sha256,omitempty"` // immutable digest of concrete proof
	FilePath       string   `json:"file_path,omitempty"`
	Line           int      `json:"line,omitempty"`
	RuleID         string   `json:"rule_id,omitempty"`
	SourceTool     string   `json:"source_tool,omitempty"`
	Snippet        string   `json:"snippet,omitempty"`
	ComplianceRefs []string `json:"compliance_refs,omitempty"`
	Confirmed      bool     `json:"confirmed"` // true for high-confidence deterministic findings; false for AI IFA verification
}

// LogicOutput is the structured result returned by executing one deterministic Gate.
type LogicOutput struct {
	Status          LogicStatus        `json:"status"`
	Summary         string             `json:"summary"`
	Detail          string             `json:"detail"`
	FailureCode     string             `json:"failure_code,omitempty"`
	FailureDetail   string             `json:"failure_detail,omitempty"`
	DiscoveredURLs  []string           `json:"discovered_urls,omitempty"`
	StackHints      []string           `json:"stack_hints,omitempty"`
	Findings        []CandidateFinding `json:"findings,omitempty"`
	SuggestedPrompt string             `json:"suggested_prompt,omitempty"`
	VisitedPages    int                `json:"visited_pages,omitempty"`
	RequestsSent    int                `json:"requests_sent,omitempty"`
	ToolsUsed       []string           `json:"tools_used,omitempty"`
}

// RunState carries shared discovered context across sequential Gates within one Quick Scan run
// (for both DAST Gates G1..G6/GR and SAST Gates S1..S5).
type RunState struct {
	TaskID               int64
	ScanKind             string // dast | sast
	TargetURL            string
	NormalizedBase       string
	TemplateID           string
	AuthHeaders          map[string]string
	ProxyURL             string
	Bundle               BundleInputs
	ExcludePaths         []string
	RateLimitRPS         int
	DisableExternalTools bool
	KnownURLs            []string
	ProtectedURLs        []string
	StackHints           []string
	OpenFindings         []string
	HTTPClient           *http.Client

	// SAST pipeline shared state (populated sequentially across S1..S5)
	SourcePath     string
	ResolvedRoot   string
	SASTCleanupDir string
	SASTAllFiles   []string
	SASTScanFiles  []string
	SASTSkipped    int
	SASTLanguages  []string
	SASTBuildFiles []string
	SASTCandidates []CandidateFinding
	SASTVerified   []CandidateFinding

	// Live telemetry & anti-false-positive assurance state
	Soft404              *Soft404Baseline
	Soft404Suppressed    int
	VisitedURLSet        map[string]bool
	RequestsSent         int
	ActiveTools          []string
	RecordedFingerprints map[string]bool
	DependenciesCount    int
}

var (
	reWAFSignature = regexp.MustCompile(`(?i)(cloudflare|attention required|cf-ray|akamai|incapsula|imperva|sucuri|mod_security|request blocked|access denied|too many requests|verify you are human|captcha)`)
	reHTMLHref     = regexp.MustCompile(`(?i)(?:href|action|src)\s*=\s*["']([^"'#]+)["']`)
	reHTMLForm     = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	reInputName    = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	reCSRFHint     = regexp.MustCompile(`(?i)(csrf|xsrf|_token|authenticity_token)`)
	reTitleTag     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

// NewHTTPClientWithProxy constructs a bounded, TLS-tolerant HTTP client that honors
// either an explicit task egress proxy URL or standard HTTP_PROXY/HTTPS_PROXY env vars.
func NewHTTPClientWithProxy(timeout time.Duration, proxyURL string) *http.Client {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 15 * time.Second,
	}
	proxyFn := http.ProxyFromEnvironment
	if p := strings.TrimSpace(proxyURL); p != "" {
		if pu, err := url.Parse(p); err == nil && pu.Scheme != "" && pu.Host != "" {
			proxyFn = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               proxyFn,
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 6 * time.Second,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		},
	}
}

// NewDefaultHTTPClient constructs a bounded, TLS-tolerant HTTP client honoring env proxies.
func NewDefaultHTTPClient(timeout time.Duration) *http.Client {
	return NewHTTPClientWithProxy(timeout, "")
}

func normalizeTargetBase(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return strings.TrimRight(u.String(), "/")
}

func (st *RunState) client() *http.Client {
	if st.HTTPClient != nil {
		return st.HTTPClient
	}
	return NewDefaultHTTPClient(12 * time.Second)
}

func (st *RunState) recordTool(name string) {
	if strings.TrimSpace(name) == "" {
		return
	}
	st.ActiveTools = appendUnique(st.ActiveTools, name)
}

func (st *RunState) trackRequest(targetURL string) {
	st.RequestsSent++
	if st.VisitedURLSet == nil {
		st.VisitedURLSet = map[string]bool{}
	}
	if u := strings.TrimSpace(targetURL); u != "" {
		st.VisitedURLSet[u] = true
	}
}

func (st *RunState) doGet(ctx context.Context, targetURL string, includeAuth bool) (*http.Response, string, error) {
	if MatchesExcludedPath(targetURL, st.ExcludePaths) {
		return nil, "", fmt.Errorf("excluded path: %s", targetURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "Malaria-QuickScan/1.0 (Authorized Security Assessment)")
	if includeAuth {
		for k, v := range st.AuthHeaders {
			if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
				req.Header.Set(k, v)
			}
		}
	}
	st.trackRequest(targetURL)
	resp, err := st.client().Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	return resp, string(raw), nil
}

func detectWAFBlock(status int, hdr http.Header, body string) (bool, string) {
	if status == http.StatusTooManyRequests {
		return true, fmt.Sprintf("HTTP 429 Too Many Requests (rate limit / WAF throttling)")
	}
	if status == http.StatusForbidden {
		if m := reWAFSignature.FindString(body); m != "" {
			return true, fmt.Sprintf("HTTP 403 Forbidden with WAF/protection signature (%s)", m)
		}
		if hdr.Get("CF-RAY") != "" || strings.Contains(strings.ToLower(hdr.Get("Server")), "cloudflare") {
			return true, "HTTP 403 Forbidden behind Cloudflare WAF"
		}
		return true, "HTTP 403 Forbidden returned by target or perimeter WAF"
	}
	if status == http.StatusServiceUnavailable && reWAFSignature.MatchString(body) {
		return true, "HTTP 503 challenge/WAF interstitial detected"
	}
	return false, ""
}

// RunLogicGate dispatches the deterministic Logic Runner for gateID (DAST G1..G6/GR or SAST S1..S5).
func RunLogicGate(ctx context.Context, gateID string, st *RunState) LogicOutput {
	id := strings.ToUpper(strings.TrimSpace(gateID))
	if strings.HasPrefix(id, "S") {
		return runSASTLogicGate(ctx, id, st)
	}

	if st.NormalizedBase == "" {
		st.NormalizedBase = normalizeTargetBase(st.TargetURL)
	}
	if st.NormalizedBase == "" {
		return LogicOutput{
			Status:        LogicFailError,
			Summary:       "No valid HTTP/HTTPS target URL configured for Quick Scan",
			FailureCode:   "ToolError",
			FailureDetail: fmt.Sprintf("target %q could not be parsed as an HTTP/HTTPS URL", st.TargetURL),
		}
	}

	reqBefore := st.RequestsSent
	pagesBefore := len(st.VisitedURLSet)

	var out LogicOutput
	switch id {
	case GateReachability:
		out = runGate1Reachability(ctx, st)
	case GateDiscovery:
		out = runGate2Discovery(ctx, st)
	case GateAuthBaseline:
		out = runGate3AuthBaseline(ctx, st)
	case GateConfigHygiene:
		out = runGate4ConfigHygiene(ctx, st)
	case GateInputSurface:
		out = runGate5InputSurface(ctx, st)
	case GateAccessControl:
		out = runGate6AccessControl(ctx, st)
	case GateRetest:
		out = runGateRetest(ctx, st)
	default:
		return LogicOutput{
			Status:        LogicFailError,
			Summary:       fmt.Sprintf("Unknown gate %q", gateID),
			FailureCode:   "ToolError",
			FailureDetail: "unrecognized gate identifier",
		}
	}

	if out.RequestsSent == 0 && st.RequestsSent > reqBefore {
		out.RequestsSent = st.RequestsSent - reqBefore
	}
	if out.VisitedPages == 0 && len(st.VisitedURLSet) > pagesBefore {
		out.VisitedPages = len(st.VisitedURLSet) - pagesBefore
	}
	return out
}

func runGate1Reachability(ctx context.Context, st *RunState) LogicOutput {
	resp, body, err := st.doGet(ctx, st.NormalizedBase+"/", true)
	if err != nil {
		// Retry plain HTTP fallback if HTTPS failed on local/dev host
		if strings.HasPrefix(st.NormalizedBase, "https://") {
			alt := "http://" + strings.TrimPrefix(st.NormalizedBase, "https://")
			if resp2, body2, err2 := st.doGet(ctx, alt+"/", true); err2 == nil {
				st.NormalizedBase = alt
				resp, body, err = resp2, body2, nil
			}
		}
	}
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       fmt.Sprintf("Target %s is unreachable", st.NormalizedBase),
			Detail:        err.Error(),
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
			SuggestedPrompt: fmt.Sprintf("Gate G1 (Reachability) failed to connect to %s: %v. Verify DNS/port/TLS connectivity and determine whether the service is listening on an alternate port or protocol.", st.NormalizedBase, err),
		}
	}

	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       fmt.Sprintf("Gate G1 encountered WAF/perimeter block on %s (%s)", st.NormalizedBase, reason),
			Detail:        reason,
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
			SuggestedPrompt: fmt.Sprintf("Gate G1 hit %s on %s. Verify passively whether alternate allowed paths or headers are reachable without aggressive evasion; if still blocked, record WAFBlocked.", reason, st.NormalizedBase),
		}
	}

	var hints []string
	toolsUsed := []string{"http-probe"}
	st.recordTool("http-probe")
	for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "Via"} {
		if v := strings.TrimSpace(resp.Header.Get(h)); v != "" {
			hints = append(hints, fmt.Sprintf("%s: %s", h, v))
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		hints = append(hints, fmt.Sprintf("TLS CN=%s expires=%s", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02")))
	}
	title := ""
	if m := reTitleTag.FindStringSubmatch(body); len(m) >= 2 {
		title = strings.TrimSpace(strings.Join(strings.Fields(m[1]), " "))
	}

	// Enrich stack fingerprint with installed `httpx` binary when available.
	if !st.DisableExternalTools {
		if hres, ran := runHTTPX(ctx, st.NormalizedBase+"/", st.AuthHeaders, st.ProxyURL); ran {
			toolsUsed = appendUnique(toolsUsed, "httpx")
			st.recordTool("httpx")
			st.RequestsSent++
			if hres != nil {
				if title == "" && hres.Title != "" {
					title = hres.Title
				}
				if hres.WebServer != "" {
					hints = appendUnique(hints, "WebServer: "+hres.WebServer)
				}
				for _, tech := range hres.Tech {
					if strings.TrimSpace(tech) != "" {
						hints = appendUnique(hints, "Tech: "+strings.TrimSpace(tech))
					}
				}
			}
		}
	}

	// Deep TLS / Cryptographic handshake & certificate expiry audit (deterministic).
	tlsFindings, tlsHints := AuditTLSCrypto(st.NormalizedBase+"/", resp)
	if len(tlsHints) > 0 {
		toolsUsed = appendUnique(toolsUsed, "tls-auditor")
		st.recordTool("tls-auditor")
		for _, th := range tlsHints {
			hints = appendUnique(hints, th)
		}
	}
	// Calibrate Soft-404 Canary baseline for zero-false-positive SPA/custom-404 filtering.
	_ = CalibrateSoft404Canary(ctx, st)

	st.StackHints = append(st.StackHints, hints...)
	finalURL := st.NormalizedBase + "/"
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return LogicOutput{
		Status:         LogicPass,
		Summary:        fmt.Sprintf("Target reachable (HTTP %d, final=%s, title=%q, stack=%d hints, tls_findings=%d)", resp.StatusCode, finalURL, title, len(hints), len(tlsFindings)),
		Detail:         strings.Join(hints, "; "),
		DiscoveredURLs: []string{finalURL},
		StackHints:     hints,
		Findings:       tlsFindings,
		ToolsUsed:      toolsUsed,
	}
}

func runGate2Discovery(ctx context.Context, st *RunState) LogicOutput {
	seen := map[string]bool{}
	var urls []string
	toolsUsed := []string{"surface-crawler"}
	st.recordTool("surface-crawler")
	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] || MatchesExcludedPath(u, st.ExcludePaths) {
			return
		}
		seen[u] = true
		urls = append(urls, u)
		if st.VisitedURLSet == nil {
			st.VisitedURLSet = map[string]bool{}
		}
		st.VisitedURLSet[u] = true
	}
	for _, u := range st.KnownURLs {
		addURL(u)
	}
	// Ingest seed URLs from attached ScanContextBundle (OpenAPI / Postman / Manual Explore HAR).
	for _, u := range st.Bundle.SeedURLs {
		addURL(u)
	}
	for _, u := range st.Bundle.ProtectedURLs {
		if !MatchesExcludedPath(u, st.ExcludePaths) {
			st.ProtectedURLs = appendUnique(st.ProtectedURLs, u)
		}
	}
	if len(st.Bundle.SourcesLoaded) > 0 {
		toolsUsed = appendUnique(toolsUsed, "bundle-specs")
		st.recordTool("bundle-specs")
	}

	baseU, _ := url.Parse(st.NormalizedBase + "/")
	resp, body, err := st.doGet(ctx, st.NormalizedBase+"/", true)
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "Discovery failed to fetch root page",
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
		}
	}
	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       "Discovery blocked by WAF on root page",
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
			SuggestedPrompt: fmt.Sprintf("Gate G2 (Discovery) hit %s on %s. Check if robots.txt, sitemap.xml, or passive metadata can still be enumerated.", reason, st.NormalizedBase),
		}
	}

	// Extract same-origin routes from HTML links, forms, and scripts.
	for _, m := range reHTMLHref.FindAllStringSubmatch(body, 200) {
		if len(m) < 2 {
			continue
		}
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil || baseU == nil {
			continue
		}
		resolved := baseU.ResolveReference(ref)
		if resolved.Host == baseU.Host && (resolved.Scheme == "http" || resolved.Scheme == "https") {
			resolved.Fragment = ""
			addURL(resolved.String())
		}
	}

	// Check standard well-known metadata endpoints.
	for _, metaPath := range []string{"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/openapi.json", "/swagger.json"} {
		r, b, rerr := st.doGet(ctx, st.NormalizedBase+metaPath, true)
		if rerr == nil && r.StatusCode >= 200 && r.StatusCode < 300 && len(strings.TrimSpace(b)) > 0 {
			addURL(st.NormalizedBase + metaPath)
			if metaPath == "/robots.txt" {
				for _, line := range strings.Split(b, "\n") {
					low := strings.ToLower(strings.TrimSpace(line))
					if strings.HasPrefix(low, "disallow:") || strings.HasPrefix(low, "allow:") {
						parts := strings.SplitN(line, ":", 2)
						if len(parts) == 2 {
							p := strings.TrimSpace(parts[1])
							if strings.HasPrefix(p, "/") && len(p) > 1 {
								addURL(st.NormalizedBase + p)
							}
						}
					}
				}
			}
		}
	}

	// Mine same-origin JS bundles for hidden SPA API routes & client-side secret leaks.
	jsRoutes, jsSecretFindings := MineSameOriginJSBundles(ctx, st, body)
	if len(jsRoutes) > 0 || len(jsSecretFindings) > 0 {
		toolsUsed = appendUnique(toolsUsed, "js-miner")
		for _, u := range jsRoutes {
			addURL(u)
		}
	}

	// Run bounded JS-aware same-origin crawl via `katana` when installed.
	if !st.DisableExternalTools {
		if kurls, ran := runKatana(ctx, st.NormalizedBase+"/", st.AuthHeaders, st.ExcludePaths, st.RateLimitRPS, st.ProxyURL); ran {
			toolsUsed = appendUnique(toolsUsed, "katana")
			st.recordTool("katana")
			st.RequestsSent += len(kurls)
			for _, u := range kurls {
				addURL(u)
			}
		}
	}

	sort.Strings(urls)
	st.KnownURLs = urls

	// Identify candidate protected paths for Gate 6.
	for _, u := range urls {
		if looksProtectedRoute(u) || strings.Contains(strings.ToLower(u), "/api/") {
			st.ProtectedURLs = appendUnique(st.ProtectedURLs, u)
		}
	}

	detail := ""
	if len(st.Bundle.SourcesLoaded) > 0 {
		detail = "bundle=" + strings.Join(st.Bundle.SourcesLoaded, ", ")
	}
	// If SPA shell returned zero links/routes, ask Quick AI to inspect JS bundle/SPA routes.
	if len(urls) <= 1 && (strings.Contains(strings.ToLower(body), "<div id=\"root\"") || strings.Contains(strings.ToLower(body), "<div id=\"app\"")) {
		return LogicOutput{
			Status:         LogicNeedsAI,
			Summary:        fmt.Sprintf("SPA shell detected with only %d static route(s); needs Quick AI JS/route inspection", len(urls)),
			Detail:         detail,
			DiscoveredURLs: urls,
			ToolsUsed:      toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G2 detected an SPA shell on %s with only %d statically parsed routes. Inspect the main JavaScript bundle(s) to extract API routes and record them as assets/facts.", st.NormalizedBase, len(urls)),
		}
	}
	return LogicOutput{
		Status:         LogicPass,
		Summary:        fmt.Sprintf("Discovered %d same-origin route(s), %d protected candidate(s), %d JS secret finding(s)", len(urls), len(st.ProtectedURLs), len(jsSecretFindings)),
		Detail:         detail,
		DiscoveredURLs: urls,
		Findings:       jsSecretFindings,
		ToolsUsed:      toolsUsed,
	}
}

func runGate3AuthBaseline(ctx context.Context, st *RunState) LogicOutput {
	toolsUsed := []string{"auth-audit"}
	st.recordTool("auth-audit")
	var loginDetail string

	// Replay attached LoginSequence bundle if configured and no session headers captured yet.
	if st.Bundle.AuthType == "login_sequence" && len(st.AuthHeaders) == 0 && len(st.Bundle.AuthConfig) > 0 {
		toolsUsed = appendUnique(toolsUsed, "login-sequence")
		st.recordTool("login-sequence")
		authCfg := make(map[string]any, len(st.Bundle.AuthConfig)+1)
		for k, v := range st.Bundle.AuthConfig {
			authCfg[k] = v
		}
		if st.ProxyURL != "" {
			if _, hasP := authCfg["proxy_url"]; !hasP {
				authCfg["proxy_url"] = st.ProxyURL
			}
		}
		hdrs, reqs, detail, lerr := ExecuteLoginSequence(ctx, st.client(), st.NormalizedBase, authCfg)
		st.RequestsSent += reqs
		loginDetail = detail
		if lerr != nil {
			return LogicOutput{
				Status:        LogicFailAuth,
				Summary:       fmt.Sprintf("LoginSequence replay failed (%s)", lerr.Error()),
				Detail:        detail,
				FailureCode:   "FailureToLogin",
				FailureDetail: lerr.Error(),
				ToolsUsed:     toolsUsed,
				SuggestedPrompt: fmt.Sprintf("Gate G3 LoginSequence failed on %s (%v). Verify login endpoint fields/status and determine whether credentials or MFA block automated login.", st.NormalizedBase, lerr),
			}
		}
		if st.AuthHeaders == nil {
			st.AuthHeaders = map[string]string{}
		}
		for k, v := range hdrs {
			st.AuthHeaders[k] = v
		}
	}

	resp, body, err := st.doGet(ctx, st.NormalizedBase+"/", true)
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "Auth baseline check failed: target unreachable",
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
		}
	}
	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       "Auth baseline blocked by WAF",
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
		}
	}

	var findings []CandidateFinding
	cookies := resp.Cookies()
	for _, ck := range cookies {
		var missing []string
		if !ck.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if strings.HasPrefix(st.NormalizedBase, "https://") && !ck.Secure {
			missing = append(missing, "Secure")
		}
		if ck.SameSite == http.SameSiteDefaultMode || ck.SameSite == http.SameSiteNoneMode {
			missing = append(missing, "SameSite=Lax/Strict")
		}
		if len(missing) > 0 {
			findings = append(findings, CandidateFinding{
				VulnClass: "Insecure Cookie Attributes",
				Name:      fmt.Sprintf("Cookie %q missing %s", ck.Name, strings.Join(missing, ", ")),
				Severity:  "low",
				Summary:   fmt.Sprintf("Response from %s sets cookie %q without defensive flags: %s.", st.NormalizedBase, ck.Name, strings.Join(missing, ", ")),
				Evidence:  fmt.Sprintf("Set-Cookie: %s (HttpOnly=%v Secure=%v SameSite=%v)", ck.Name, ck.HttpOnly, ck.Secure, ck.SameSite),
				URL:       st.NormalizedBase + "/",
				Confirmed: true,
			})
		}
	}

	hasLoginHint := strings.Contains(strings.ToLower(body), `type="password"`) || strings.Contains(strings.ToLower(body), `type='password'`)
	if hasLoginHint && len(st.AuthHeaders) == 0 {
		return LogicOutput{
			Status:    LogicNeedsAI,
			Summary:   fmt.Sprintf("Login form detected on %s with no active session headers (%d cookie issue(s) noted)", st.NormalizedBase, len(findings)),
			Detail:    loginDetail,
			Findings:  findings,
			ToolsUsed: toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G3 detected a password login form on %s without attached session credentials. Inspect authentication endpoints and session handling safely; if valid test credentials are unavailable, note AuthRequired cleanly.", st.NormalizedBase),
		}
	}
	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Audited %d cookie(s); identified %d session hygiene finding(s)", len(cookies), len(findings)),
		Detail:    loginDetail,
		Findings:  findings,
		ToolsUsed: toolsUsed,
	}
}

func runGate4ConfigHygiene(ctx context.Context, st *RunState) LogicOutput {
	resp, body, err := st.doGet(ctx, st.NormalizedBase+"/", true)
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "Config hygiene audit failed: target unreachable",
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
		}
	}
	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       "Config hygiene audit blocked by WAF",
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
		}
	}

	var findings []CandidateFinding
	var missingHdrs []string
	required := []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"}
	if strings.HasPrefix(st.NormalizedBase, "https://") {
		required = append(required, "Strict-Transport-Security")
	}
	for _, h := range required {
		if strings.TrimSpace(resp.Header.Get(h)) == "" {
			missingHdrs = append(missingHdrs, h)
		}
	}
	if len(missingHdrs) >= 2 {
		findings = append(findings, CandidateFinding{
			VulnClass: "Security Misconfiguration",
			Name:      "Missing Defensive HTTP Security Headers",
			Severity:  "low",
			Summary:   fmt.Sprintf("Target %s omits %d recommended HTTP security headers: %s.", st.NormalizedBase, len(missingHdrs), strings.Join(missingHdrs, ", ")),
			Evidence:  fmt.Sprintf("GET %s/ -> HTTP %d; absent headers: %s", st.NormalizedBase, resp.StatusCode, strings.Join(missingHdrs, ", ")),
			URL:       st.NormalizedBase + "/",
			Confirmed: true,
		})
	}

	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.ToLower(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")))
	if acao == "*" && acac == "true" {
		findings = append(findings, CandidateFinding{
			VulnClass: "Permissive CORS Policy",
			Name:      "Wildcard Access-Control-Allow-Origin with Credentials Enabled",
			Severity:  "medium",
			Summary:   "Target returns Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
			Evidence:  fmt.Sprintf("Access-Control-Allow-Origin: %s | Access-Control-Allow-Credentials: %s", acao, acac),
			URL:       st.NormalizedBase + "/",
			Confirmed: true,
		})
	}

	toolsUsed := []string{"config-hygiene"}
	st.recordTool("config-hygiene")

	// Active non-destructive CORS reflection, OPTIONS/TRACE, and Cache-Control checks.
	corsMethodFindings := AuditCORSAndMethods(ctx, st, resp)
	if len(corsMethodFindings) > 0 {
		toolsUsed = appendUnique(toolsUsed, "cors-probe")
		st.recordTool("cors-probe")
		findings = append(findings, corsMethodFindings...)
	}

	// Content-signed high-impact exposure checks gated by Soft-404 Canary diff.
	expFindings := AuditSignedExposures(ctx, st)
	toolsUsed = appendUnique(toolsUsed, "signed-exposure-audit")
	st.recordTool("signed-exposure-audit")
	findings = append(findings, expFindings...)

	// Also run policy-mapped defensive nuclei templates when binary & local templates exist.
	if !st.DisableExternalTools {
		if nFindings, ran := runNucleiDefensive(ctx, st.NormalizedBase+"/", st.TemplateID, st.Bundle.TestPolicy, st.AuthHeaders, st.RateLimitRPS, st.ProxyURL, st.StackHints); ran {
			toolsUsed = appendUnique(toolsUsed, "nuclei")
			st.recordTool("nuclei")
			findings = append(findings, nFindings...)
		}
	}

	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Security configuration & signed exposure audit completed (%d finding(s), %d missing header(s), %d soft-404 suppressed, tools=%s)", len(findings), len(missingHdrs), st.Soft404Suppressed, strings.Join(toolsUsed, "+")),
		Findings:  findings,
		ToolsUsed: toolsUsed,
	}
}

func runGate5InputSurface(ctx context.Context, st *RunState) LogicOutput {
	target := st.NormalizedBase + "/"
	resp, body, err := st.doGet(ctx, target, true)
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "Input surface audit failed: target unreachable",
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
		}
	}
	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       "Input surface audit blocked by WAF",
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
			SuggestedPrompt: fmt.Sprintf("Gate G5 encountered %s on %s. Record WAF protection details and inspect any non-blocked public endpoints passively.", reason, target),
		}
	}

	forms := reHTMLForm.FindAllString(body, 25)
	var inputNames []string
	formsMissingCSRF := 0
	for _, f := range forms {
		if strings.Contains(strings.ToLower(f), `method="post"`) || strings.Contains(strings.ToLower(f), `method='post'`) {
			if !reCSRFHint.MatchString(f) {
				formsMissingCSRF++
			}
		}
		for _, m := range reInputName.FindAllStringSubmatch(f, 30) {
			if len(m) >= 2 {
				inputNames = append(inputNames, m[1])
			}
		}
	}

	var findings []CandidateFinding
	if formsMissingCSRF > 0 {
		findings = append(findings, CandidateFinding{
			VulnClass: "Missing Anti-CSRF Token",
			Name:      "POST Form Without Visible Anti-CSRF Token Field",
			Severity:  "low",
			Summary:   fmt.Sprintf("Detected %d POST form(s) on %s without a standard hidden CSRF token field.", formsMissingCSRF, target),
			Evidence:  fmt.Sprintf("POST forms scanned: %d; missing CSRF field hints: %d", len(forms), formsMissingCSRF),
			URL:       target,
			Confirmed: false, // candidate: Quick AI can check SameSite / custom header CSRF protection
		})
	}

	if len(forms) > 0 || len(findings) > 0 {
		return LogicOutput{
			Status:   LogicNeedsAI,
			Summary:  fmt.Sprintf("Mapped %d form(s) and %d input field(s); %d CSRF candidate(s) queued for Quick AI verification", len(forms), len(inputNames), len(findings)),
			Detail:   fmt.Sprintf("inputs=%v", inputNames),
			Findings: findings,
			SuggestedPrompt: fmt.Sprintf("Gate G5 mapped %d HTML form(s) (%d fields: %v) on %s. Review server-side input validation, anti-CSRF defenses (SameSite/custom headers), and error handling without destructive actions.", len(forms), len(inputNames), inputNames, target),
		}
	}
	return LogicOutput{
		Status:  LogicPass,
		Summary: fmt.Sprintf("Input surface inventory clean (0 unverified form anomalies across %d discovered routes)", len(st.KnownURLs)),
	}
}

func runGate6AccessControl(ctx context.Context, st *RunState) LogicOutput {
	candidates := st.ProtectedURLs
	if len(candidates) == 0 {
		candidates = []string{st.NormalizedBase + "/admin", st.NormalizedBase + "/api/me", st.NormalizedBase + "/api/admin"}
	}
	if len(candidates) > 6 {
		candidates = candidates[:6]
	}

	var findings []CandidateFinding
	wafCount := 0
	authEnforced := 0
	var lastWAF string
	canary := CalibrateSoft404Canary(ctx, st)
	for _, u := range candidates {
		resp, body, err := st.doGet(ctx, u, false) // intentionally unauthenticated baseline check
		if err != nil {
			continue
		}
		if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
			wafCount++
			lastWAF = reason
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			authEnforced++
			continue
		}
		if resp.StatusCode == http.StatusOK && !strings.Contains(strings.ToLower(body), `type="password"`) {
			if canary.IsSoft404(resp.StatusCode, resp.Header.Get("Content-Type"), body) {
				st.Soft404Suppressed++
				continue
			}
			findings = append(findings, CandidateFinding{
				VulnClass:  "broken-access-control",
				Name:       fmt.Sprintf("Unauthenticated HTTP 200 on Protected-Looking Path (%s)", u),
				Severity:   "medium",
				Summary:    fmt.Sprintf("Unauthenticated GET to %s returned distinct HTTP 200 content (passed Soft-404 canary diff) without a login form.", u),
				Evidence:   fmt.Sprintf("GET %s (no auth) -> HTTP 200 (%d bytes, soft404_diff=pass)", u, len(body)),
				URL:        u,
				POELevel:   "L1",
				Confidence: 82,
				SourceTool: "access-control-audit",
				Confirmed:  false, // candidate: Quick AI verifies whether this is genuinely sensitive or public page
			})
		}
	}

	if wafCount == len(candidates) && wafCount > 0 {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       fmt.Sprintf("All %d access-control probe(s) blocked by WAF", wafCount),
			FailureCode:   "WAFBlocked",
			FailureDetail: lastWAF,
			SuggestedPrompt: fmt.Sprintf("Gate G6 access-control checks were blocked by WAF (%s). Confirm passively or report WAFBlocked.", lastWAF),
		}
	}
	if len(findings) > 0 {
		return LogicOutput{
			Status:   LogicNeedsAI,
			Summary:  fmt.Sprintf("Access-control audit found %d unauthenticated HTTP 200 candidate(s); needs Quick AI verification", len(findings)),
			Findings: findings,
			SuggestedPrompt: fmt.Sprintf("Gate G6 observed %d unauthenticated HTTP 200 response(s) on protected-looking paths. Verify whether real sensitive data is exposed or if it is an SPA fallback shell; report only verified findings.", len(findings)),
		}
	}
	return LogicOutput{
		Status:  LogicPass,
		Summary: fmt.Sprintf("Access-control baseline passed (%d checked, %d properly returned 401/auth required)", len(candidates), authEnforced),
	}
}

func runGateRetest(ctx context.Context, st *RunState) LogicOutput {
	if len(st.OpenFindings) == 0 {
		return LogicOutput{
			Status:  LogicPass,
			Summary: "No open findings remaining to re-verify",
		}
	}
	// Verify base reachability first, then hand open finding list to Quick AI for targeted verification.
	resp, body, err := st.doGet(ctx, st.NormalizedBase+"/", true)
	if err != nil {
		return LogicOutput{
			Status:        LogicFailUnreach,
			Summary:       "Re-Test aborted: target unreachable",
			FailureCode:   "Unreachable",
			FailureDetail: err.Error(),
		}
	}
	if blocked, reason := detectWAFBlock(resp.StatusCode, resp.Header, body); blocked {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       "Re-Test blocked by WAF",
			FailureCode:   "WAFBlocked",
			FailureDetail: reason,
		}
	}
	return LogicOutput{
		Status: LogicNeedsAI,
		Summary: fmt.Sprintf("Target reachable (HTTP %d); delegating %d open finding(s) to Quick AI for targeted re-verification",
			resp.StatusCode, len(st.OpenFindings)),
		SuggestedPrompt: fmt.Sprintf("Gate GR (Re-Test): Re-verify these %d open finding(s) on %s and record whether each is fixed or still reproducible: %s",
			len(st.OpenFindings), st.NormalizedBase, strings.Join(st.OpenFindings, "; ")),
	}
}
