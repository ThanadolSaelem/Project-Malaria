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
	"sync"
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
	UserInstruction      string
	Instruction          InstructionProfile
	AuthHeaders          map[string]string
	ProxyURL             string
	Bundle               BundleInputs
	ExcludePaths         []string
	RateLimitRPS         int
	DisableExternalTools bool
	KnownURLs            []string
	ProtectedURLs        []string
	DiscoveredAPIs       []string
	DiscoveredHashRoutes []string
	IsSPA                bool
	SPAFramework         string
	SPAHasPasswordForm   bool
	SPAForms             []SPADiscoverForm
	SPASearchInputs      []string
	ActiveInputProbes    int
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

	// Thread-safe live progress tracker read by the AI Watchdog supervisor
	progressMu     sync.Mutex
	progressEvents int
	lastProgressAt time.Time
	lastActivity   string
	recentSamples  []string
}

// ProgressSnapshot is a race-free summary of live gate progress for the AI Watchdog.
type ProgressSnapshot struct {
	ProgressEvents int
	RequestsSent   int
	VisitedPages   int
	LastProgressAt time.Time
	LastActivity   string
	RecentSamples  []string
}

// ResetGateProgress initializes live progress counters at the start of a gate.
func (st *RunState) ResetGateProgress(activity string) {
	if st == nil {
		return
	}
	st.progressMu.Lock()
	st.progressEvents = 0
	st.lastProgressAt = time.Now()
	st.lastActivity = strings.TrimSpace(activity)
	st.recentSamples = nil
	st.progressMu.Unlock()
}

// TouchProgress records one live unit of progress (URL crawled, HTTP probe, finding, file scanned)
// so the AI Watchdog can distinguish active progress from stalls or repetitive loops.
func (st *RunState) TouchProgress(activity string) {
	if st == nil {
		return
	}
	act := strings.TrimSpace(activity)
	st.progressMu.Lock()
	st.progressEvents++
	st.lastProgressAt = time.Now()
	if act != "" {
		st.lastActivity = act
		st.recentSamples = append(st.recentSamples, firstLineClip(act, 110))
		if len(st.recentSamples) > 10 {
			st.recentSamples = st.recentSamples[len(st.recentSamples)-10:]
		}
	}
	st.progressMu.Unlock()
}

// SnapshotProgress returns a consistent copy of current gate progress counters.
func (st *RunState) SnapshotProgress() ProgressSnapshot {
	if st == nil {
		return ProgressSnapshot{}
	}
	st.progressMu.Lock()
	defer st.progressMu.Unlock()
	samples := make([]string, len(st.recentSamples))
	copy(samples, st.recentSamples)
	return ProgressSnapshot{
		ProgressEvents: st.progressEvents,
		RequestsSent:   st.RequestsSent,
		VisitedPages:   len(st.VisitedURLSet),
		LastProgressAt: st.lastProgressAt,
		LastActivity:   st.lastActivity,
		RecentSamples:  samples,
	}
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
	st.progressMu.Lock()
	st.ActiveTools = appendUnique(st.ActiveTools, name)
	st.progressMu.Unlock()
}

func (st *RunState) addRequests(n int) {
	if st == nil || n <= 0 {
		return
	}
	st.progressMu.Lock()
	st.RequestsSent += n
	st.progressMu.Unlock()
}

func (st *RunState) markVisited(u string) {
	if st == nil {
		return
	}
	u = strings.TrimSpace(u)
	if u == "" {
		return
	}
	st.progressMu.Lock()
	if st.VisitedURLSet == nil {
		st.VisitedURLSet = map[string]bool{}
	}
	st.VisitedURLSet[u] = true
	st.progressMu.Unlock()
}

func (st *RunState) trackRequest(targetURL string) {
	st.progressMu.Lock()
	st.RequestsSent++
	if st.VisitedURLSet == nil {
		st.VisitedURLSet = map[string]bool{}
	}
	if u := strings.TrimSpace(targetURL); u != "" {
		st.VisitedURLSet[u] = true
		st.progressEvents++
		st.lastProgressAt = time.Now()
		act := "HTTP " + firstLineClip(u, 96)
		st.lastActivity = act
		st.recentSamples = append(st.recentSamples, act)
		if len(st.recentSamples) > 10 {
			st.recentSamples = st.recentSamples[len(st.recentSamples)-10:]
		}
	}
	st.progressMu.Unlock()
}

// InspectReadOnlyGET performs a bounded, read-only HTTP GET for Quick Scan AI verification,
// returning status, key security headers, Soft-404 status, and a clipped body preview.
func (st *RunState) InspectReadOnlyGET(ctx context.Context, targetURL string) string {
	resp, body, err := st.doGetWithLimit(ctx, targetURL, true, 16*1024)
	if err != nil {
		return fmt.Sprintf("error: %v", err)
	}
	canary := CalibrateSoft404Canary(ctx, st)
	soft404 := canary.IsSoft404(resp.StatusCode, resp.Header.Get("Content-Type"), body)
	var hdrs []string
	for _, h := range []string{"Content-Type", "Server", "Access-Control-Allow-Origin", "WWW-Authenticate", "Set-Cookie", "Location"} {
		if v := strings.TrimSpace(resp.Header.Get(h)); v != "" {
			hdrs = append(hdrs, fmt.Sprintf("%s: %s", h, firstLineClip(v, 90)))
		}
	}
	preview := strings.TrimSpace(body)
	if len(preview) > 550 {
		preview = preview[:550] + "...[truncated]"
	}
	return fmt.Sprintf("HTTP %d (bytes=%d, soft404_match=%v)\nHeaders: %s\nBodyPreview:\n%s",
		resp.StatusCode, len(body), soft404, strings.Join(hdrs, " | "), preview)
}

func (st *RunState) doGet(ctx context.Context, targetURL string, includeAuth bool) (*http.Response, string, error) {
	return st.doGetWithLimit(ctx, targetURL, includeAuth, 128*1024)
}

func (st *RunState) doGetWithLimit(ctx context.Context, targetURL string, includeAuth bool, maxBytes int64) (*http.Response, string, error) {
	if MatchesExcludedPath(targetURL, st.ExcludePaths) {
		return nil, "", fmt.Errorf("excluded path: %s", targetURL)
	}
	if maxBytes <= 0 {
		maxBytes = 128 * 1024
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
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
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

	snapBefore := st.SnapshotProgress()
	reqBefore := snapBefore.RequestsSent
	pagesBefore := snapBefore.VisitedPages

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

	snapAfter := st.SnapshotProgress()
	if out.RequestsSent == 0 && snapAfter.RequestsSent > reqBefore {
		out.RequestsSent = snapAfter.RequestsSent - reqBefore
	}
	if out.VisitedPages == 0 && snapAfter.VisitedPages > pagesBefore {
		out.VisitedPages = snapAfter.VisitedPages - pagesBefore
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
		if hres, ran := runHTTPX(ctx, st, st.NormalizedBase+"/", st.AuthHeaders, st.ProxyURL); ran {
			toolsUsed = appendUnique(toolsUsed, "httpx")
			st.recordTool("httpx")
			st.addRequests(1)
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
		st.markVisited(u)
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

	// Mine same-origin JS bundles (up to 4MB each) for hidden SPA API routes & client-side secret leaks.
	jsRoutes, jsSecretFindings := MineSameOriginJSBundles(ctx, st, body)
	if len(jsRoutes) > 0 || len(jsSecretFindings) > 0 {
		toolsUsed = appendUnique(toolsUsed, "js-miner")
		for _, u := range jsRoutes {
			addURL(u)
		}
	}

	// Detect modern SPA shell (Angular/React/Vue/Next.js) and run headless Chromium Playwright discovery
	// to capture live XHR/Fetch API calls, rendered forms, password fields, and hash routes.
	lowBody := strings.ToLower(body)
	if strings.Contains(lowBody, "<app-root") || strings.Contains(lowBody, "ng-version") ||
		strings.Contains(lowBody, `<div id="root"`) || strings.Contains(lowBody, `<div id="app"`) ||
		strings.Contains(lowBody, "__next") || strings.Contains(lowBody, "main.js") || strings.Contains(lowBody, "chunk-") {
		st.IsSPA = true
	}
	if st.IsSPA && !st.DisableExternalTools {
		if spaRes, ran := runSPADiscover(ctx, st, st.NormalizedBase+"/", st.AuthHeaders, st.ProxyURL); ran {
			toolsUsed = appendUnique(toolsUsed, "playwright-spa")
			st.recordTool("playwright-spa")
			st.addRequests(2)
			if spaRes != nil {
				if spaRes.Framework != "" {
					st.SPAFramework = spaRes.Framework
					st.StackHints = appendUnique(st.StackHints, "SPA: "+spaRes.Framework)
				}
				if spaRes.HasPasswordInput {
					st.SPAHasPasswordForm = true
				}
				st.SPAForms = append(st.SPAForms, spaRes.Forms...)
				st.SPASearchInputs = append(st.SPASearchInputs, spaRes.StandaloneInputs...)
				for _, u := range spaRes.APIURLs {
					addURL(u)
					if !isStaticAssetURL(u) {
						st.DiscoveredAPIs = appendUnique(st.DiscoveredAPIs, u)
					}
				}
				for _, u := range spaRes.PageURLs {
					addURL(u)
				}
				for _, h := range spaRes.HashRoutes {
					st.DiscoveredHashRoutes = appendUnique(st.DiscoveredHashRoutes, h)
				}
			}
		}
	}

	// Probe any explicit same-origin paths mentioned in the operator's prompt BEFORE adding to KnownURLs
	// so nonexistent paths never pollute assets (they still remain candidates for G6 access-control checks).
	instr := st.EffectiveInstruction()
	canaryG2 := CalibrateSoft404Canary(ctx, st)
	for _, fp := range instr.FocusPaths {
		probeU := st.NormalizedBase + fp
		if r, b, rerr := st.doGet(ctx, probeU, true); rerr == nil && r != nil && r.StatusCode != http.StatusNotFound && !canaryG2.IsSoft404(r.StatusCode, r.Header.Get("Content-Type"), b) {
			addURL(probeU)
		}
	}

	// Run JS-aware same-origin crawl via `katana` when installed (streams live progress for AI Watchdog).
	if !st.DisableExternalTools {
		if kurls, ran := runKatana(ctx, st, st.NormalizedBase+"/", st.AuthHeaders, st.ExcludePaths, st.RateLimitRPS, st.ProxyURL); ran {
			toolsUsed = appendUnique(toolsUsed, "katana")
			st.recordTool("katana")
			st.addRequests(len(kurls))
			for _, u := range kurls {
				addURL(u)
			}
		}
	}

	sort.Strings(urls)
	st.KnownURLs = urls

	// Classify discovered API endpoints and candidate protected paths for Gates G4-G6.
	for _, u := range urls {
		if isStaticAssetURL(u) {
			continue
		}
		low := strings.ToLower(u)
		if strings.Contains(low, "/api/") || strings.Contains(low, "/rest/") || strings.Contains(low, "/graphql") || strings.Contains(low, "/v1/") || strings.Contains(low, "/v2/") {
			st.DiscoveredAPIs = appendUnique(st.DiscoveredAPIs, u)
		}
		if looksProtectedRoute(u) || strings.Contains(low, "/api/") || strings.Contains(low, "/rest/") || strings.Contains(low, "/ftp") || strings.Contains(low, "/metrics") {
			st.ProtectedURLs = appendUnique(st.ProtectedURLs, u)
		}
	}

	detail := ""
	if len(st.Bundle.SourcesLoaded) > 0 {
		detail = "bundle=" + strings.Join(st.Bundle.SourcesLoaded, ", ")
	}
	if st.SPAFramework != "" {
		if detail != "" {
			detail += "; "
		}
		detail += fmt.Sprintf("spa=%s, api_routes=%d, hash_routes=%d, forms=%d", st.SPAFramework, len(st.DiscoveredAPIs), len(st.DiscoveredHashRoutes), len(st.SPAForms))
	}
	// If SPA shell still yielded zero API routes, escalate to Quick AI to inspect JS/API surface.
	if st.IsSPA && len(st.DiscoveredAPIs) == 0 {
		return LogicOutput{
			Status:         LogicNeedsAI,
			Summary:        fmt.Sprintf("SPA detected (%s) with %d static URL(s) but 0 API endpoints mapped; escalating to Quick AI inspection", st.SPAFramework, len(urls)),
			Detail:         detail,
			DiscoveredURLs: urls,
			Findings:       jsSecretFindings,
			ToolsUsed:      toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G2 detected an SPA (%s) on %s with %d routes (%v) but no mapped API endpoints yet. Use bounded read-only HTTP inspection on common API/metadata routes (/rest/admin/application-configuration, /api/Products, /api-docs, /metrics, /ftp) and record verified findings.", st.SPAFramework, st.NormalizedBase, len(urls), urls[:minInt(len(urls), 12)]),
		}
	}
	return LogicOutput{
		Status:         LogicPass,
		Summary:        fmt.Sprintf("Discovered %d same-origin route(s), %d API route(s), %d protected candidate(s), %d JS secret finding(s)", len(urls), len(st.DiscoveredAPIs), len(st.ProtectedURLs), len(jsSecretFindings)),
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
		st.addRequests(reqs)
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

	hasLoginRoute := false
	var authRoutes []string
	for _, u := range append(append([]string(nil), st.KnownURLs...), st.DiscoveredHashRoutes...) {
		low := strings.ToLower(u)
		if strings.Contains(low, "login") || strings.Contains(low, "signin") || strings.Contains(low, "/auth") || strings.Contains(low, "/oauth") {
			hasLoginRoute = true
			authRoutes = appendUnique(authRoutes, u)
		}
	}
	hasLoginHint := st.SPAHasPasswordForm || hasLoginRoute || strings.Contains(strings.ToLower(body), `type="password"`) || strings.Contains(strings.ToLower(body), `type='password'`)
	if (hasLoginHint || st.IsSPA) && len(st.AuthHeaders) == 0 {
		return LogicOutput{
			Status:    LogicNeedsAI,
			Summary:   fmt.Sprintf("Authentication surface detected (SPA=%v, password_form=%v, auth_routes=%d) with no active session bundle (%d cookie issue(s) noted)", st.IsSPA, st.SPAHasPasswordForm, len(authRoutes), len(findings)),
			Detail:    strings.TrimSpace(loginDetail + " auth_routes=" + strings.Join(authRoutes, ", ")),
			Findings:  findings,
			ToolsUsed: toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G3 detected an authentication surface on %s (SPA=%v, auth_routes=%v, cookies=%d) without an attached session bundle. Inspect authentication/session posture passively using read-only GET checks and report only verified configuration/session findings or note that test credentials are required for authenticated coverage.", st.NormalizedBase, st.IsSPA, authRoutes, len(cookies)),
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
	apiCorsFindings := AuditAPICorsPosture(ctx, st)
	if len(corsMethodFindings) > 0 || len(apiCorsFindings) > 0 {
		toolsUsed = appendUnique(toolsUsed, "cors-probe")
		st.recordTool("cors-probe")
		findings = append(findings, corsMethodFindings...)
		findings = append(findings, apiCorsFindings...)
	}

	// Content-signed high-impact exposure & directory listing checks gated by Soft-404 Canary diff.
	expFindings := AuditSignedExposures(ctx, st)
	dirFindings := AuditDirectoryListings(ctx, st)
	toolsUsed = appendUnique(toolsUsed, "signed-exposure-audit")
	st.recordTool("signed-exposure-audit")
	findings = append(findings, expFindings...)
	if len(dirFindings) > 0 {
		toolsUsed = appendUnique(toolsUsed, "directory-listing-audit")
		st.recordTool("directory-listing-audit")
		findings = append(findings, dirFindings...)
	}

	// Also run policy-mapped defensive nuclei templates when binary & local templates exist (streams live progress).
	if !st.DisableExternalTools {
		if nFindings, ran := runNucleiDefensive(ctx, st, st.NormalizedBase+"/", st.TemplateID, st.Bundle.TestPolicy, st.AuthHeaders, st.RateLimitRPS, st.ProxyURL, st.StackHints); ran {
			toolsUsed = appendUnique(toolsUsed, "nuclei")
			st.recordTool("nuclei")
			findings = append(findings, nFindings...)
		}
	}

	instr := st.EffectiveInstruction()
	if instr.Thorough && (len(findings) > 0 || len(instr.FocusAreas) > 0 || len(instr.FocusPaths) > 0) {
		return LogicOutput{
			Status:    LogicNeedsAI,
			Summary:   fmt.Sprintf("Security configuration & signed exposure audit completed (%d finding(s), %d missing header(s), %d soft-404 suppressed, intensity=%s, tools=%s); queued for thorough Quick AI verification", len(findings), len(missingHdrs), st.Soft404Suppressed, instr.SummaryTag(), strings.Join(toolsUsed, "+")),
			Detail:    fmt.Sprintf("missing_headers=%v focus=%v", missingHdrs, instr.FocusAreas),
			Findings:  findings,
			ToolsUsed: toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Thorough mode active for Gate G4 on %s. Inspect exposed configuration/API/upload/backup endpoints aligned with the operator's directive using bounded read-only HTTP GET checks and confirm only concrete verified vulnerabilities.", st.NormalizedBase),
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

	for _, sf := range st.SPAForms {
		for _, inp := range sf.Inputs {
			inputNames = appendUnique(inputNames, inp)
		}
	}
	for _, si := range st.SPASearchInputs {
		inputNames = appendUnique(inputNames, si)
	}

	var findings []CandidateFinding
	toolsUsed := []string{"input-surface-audit"}
	st.recordTool("input-surface-audit")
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

	// Non-destructive API response & error-handling hygiene check (6 standard -> 18 thorough, focus-prioritized).
	instr := st.EffectiveInstruction()
	apiCap := instr.G5APICap
	if apiCap <= 0 {
		apiCap = 6
	}
	prioritizedAPIs := PrioritizeURLsForFocus(st.DiscoveredAPIs, instr)
	apiChecked := 0
	apiResponded200 := 0
	for _, u := range prioritizedAPIs {
		if apiChecked >= apiCap {
			break
		}
		if MatchesExcludedPath(u, st.ExcludePaths) {
			continue
		}
		apiResp, apiBody, apiErr := st.doGet(ctx, u, true)
		if apiErr != nil || apiResp == nil {
			continue
		}
		apiChecked++
		st.ActiveInputProbes++
		if apiResp.StatusCode == http.StatusOK {
			apiResponded200++
		}
		lowBody := strings.ToLower(apiBody)
		if apiResp.StatusCode >= 500 || strings.Contains(lowBody, "stack trace") || strings.Contains(lowBody, "sequelize") || strings.Contains(lowBody, "sqlite_error") || strings.Contains(lowBody, "syntaxerror:") {
			findings = append(findings, CandidateFinding{
				VulnClass:  "verbose-error-disclosure",
				Name:       fmt.Sprintf("Verbose Server Error / Stack Trace Disclosure (%s)", u),
				Severity:   "medium",
				Summary:    fmt.Sprintf("Endpoint %s returned HTTP %d with internal error/framework diagnostics.", u, apiResp.StatusCode),
				Evidence:   fmt.Sprintf("GET %s -> HTTP %d | excerpt: %s", u, apiResp.StatusCode, firstLineClip(apiBody, 180)),
				URL:        u,
				POELevel:   "L2",
				Confidence: 90,
				SourceTool: "input-surface-audit",
				Confirmed:  true,
			})
		}
	}

	totalForms := len(forms) + len(st.SPAForms)
	if totalForms > 0 || len(findings) > 0 || apiResponded200 > 0 || st.IsSPA {
		return LogicOutput{
			Status:    LogicNeedsAI,
			Summary:   fmt.Sprintf("Mapped %d form(s), %d input(s), %d API route(s) (%d checked); %d finding/candidate(s) queued for Quick AI review", totalForms, len(inputNames), len(st.DiscoveredAPIs), apiChecked, len(findings)),
			Detail:    fmt.Sprintf("inputs=%v apis=%v", inputNames[:minInt(len(inputNames), 15)], st.DiscoveredAPIs[:minInt(len(st.DiscoveredAPIs), 12)]),
			Findings:  findings,
			ToolsUsed: toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G5 mapped %d form(s), %d input field(s) (%v), and %d API endpoints (%v) on %s. Review server-side input validation, error handling, anti-CSRF defenses, and API response hygiene using read-only HTTP inspection; report only verified findings with concrete evidence.", totalForms, len(inputNames), inputNames[:minInt(len(inputNames), 12)], len(st.DiscoveredAPIs), st.DiscoveredAPIs[:minInt(len(st.DiscoveredAPIs), 10)], target),
		}
	}
	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Input surface inventory clean (0 forms/APIs detected across %d discovered routes)", len(st.KnownURLs)),
		ToolsUsed: toolsUsed,
	}
}

func runGate6AccessControl(ctx context.Context, st *RunState) LogicOutput {
	instr := st.EffectiveInstruction()
	var candidates []string
	for _, fp := range instr.FocusPaths {
		candidates = appendUnique(candidates, st.NormalizedBase+fp)
	}
	for _, u := range st.ProtectedURLs {
		candidates = appendUnique(candidates, u)
	}
	for _, u := range st.DiscoveredAPIs {
		candidates = appendUnique(candidates, u)
	}
	if len(candidates) == 0 {
		candidates = []string{st.NormalizedBase + "/admin", st.NormalizedBase + "/api/me", st.NormalizedBase + "/api/admin"}
	}
	candidates = PrioritizeURLsForFocus(candidates, instr)
	routeCap := instr.G6RouteCap
	if routeCap <= 0 {
		routeCap = 12
	}
	if len(candidates) > routeCap {
		candidates = candidates[:routeCap]
	}

	toolsUsed := []string{"access-control-audit"}
	st.recordTool("access-control-audit")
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
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			lowU := strings.ToLower(u)
			isSensitivePath := strings.Contains(lowU, "/admin") || strings.Contains(lowU, "/users") ||
				strings.Contains(lowU, "/config") || strings.Contains(lowU, "/internal") ||
				strings.Contains(lowU, "/private") || strings.Contains(lowU, "/billing") ||
				strings.Contains(lowU, "/orders") || strings.Contains(lowU, "/account") ||
				strings.Contains(lowU, "/security-questions") || strings.Contains(lowU, "/feedbacks")
			if isSensitivePath || strings.Contains(ct, "json") {
				findings = append(findings, CandidateFinding{
					VulnClass:  "broken-access-control",
					Name:       fmt.Sprintf("Unauthenticated HTTP 200 on API/Protected Endpoint (%s)", u),
					Severity:   "medium",
					Summary:    fmt.Sprintf("Unauthenticated GET to %s returned distinct HTTP 200 content (%s, %d bytes, passed Soft-404 canary diff).", u, resp.Header.Get("Content-Type"), len(body)),
					Evidence:   fmt.Sprintf("GET %s (no auth) -> HTTP 200 (%d bytes, ct=%s, soft404_diff=pass) | preview: %s", u, len(body), resp.Header.Get("Content-Type"), firstLineClip(body, 160)),
					URL:        u,
					POELevel:   "L1",
					Confidence: 82,
					SourceTool: "access-control-audit",
					Confirmed:  false, // candidate: Quick AI verifies whether sensitive data is exposed vs intentional public catalog
				})
			}
		}
	}

	if wafCount == len(candidates) && wafCount > 0 {
		return LogicOutput{
			Status:        LogicFailWAF,
			Summary:       fmt.Sprintf("All %d access-control probe(s) blocked by WAF", wafCount),
			FailureCode:   "WAFBlocked",
			FailureDetail: lastWAF,
			ToolsUsed:     toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G6 access-control checks were blocked by WAF (%s). Confirm passively or report WAFBlocked.", lastWAF),
		}
	}
	if len(findings) > 0 || (authEnforced == 0 && (st.IsSPA || len(st.DiscoveredAPIs) > 0)) {
		return LogicOutput{
			Status:    LogicNeedsAI,
			Summary:   fmt.Sprintf("Access-control audit checked %d route(s) (%d returned 401, %d unauthenticated HTTP 200 candidate(s)); queued for Quick AI verification", len(candidates), authEnforced, len(findings)),
			Findings:  findings,
			ToolsUsed: toolsUsed,
			SuggestedPrompt: fmt.Sprintf("Gate G6 checked %d routes (%d enforced 401, %d unauthenticated 200 candidates) on %s. Inspect the unauthenticated endpoints using bounded read-only GET checks to distinguish genuinely exposed sensitive/admin/PII/config data from intentional public catalogs (like product lists); confirm ONLY genuine access-control or data-exposure issues.", len(candidates), authEnforced, len(findings), st.NormalizedBase),
		}
	}
	return LogicOutput{
		Status:    LogicPass,
		Summary:   fmt.Sprintf("Access-control baseline passed (%d checked, %d properly returned 401/auth required)", len(candidates), authEnforced),
		ToolsUsed: toolsUsed,
	}
}

func isStaticAssetURL(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	if q := strings.IndexByte(low, '?'); q >= 0 {
		low = low[:q]
	}
	for _, seg := range []string{"/assets/", "/i18n/", "/locales/", "/static/", "/fonts/", "/images/", "/img/"} {
		if strings.Contains(low, seg) {
			return true
		}
	}
	for _, ext := range []string{".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", "manifest.json"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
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
