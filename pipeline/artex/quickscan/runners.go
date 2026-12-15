package quickscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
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

// CandidateFinding is a structured configuration/hygiene observation emitted by a Logic Runner.
type CandidateFinding struct {
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name"`
	Severity  string `json:"severity"` // low | medium | high | info
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	URL       string `json:"url"`
	Confirmed bool   `json:"confirmed"` // true only for deterministic config facts (e.g. missing HSTS/permissive CORS)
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
}

// RunState carries shared discovered context across sequential Gates within one Quick Scan run.
type RunState struct {
	TaskID         int64
	TargetURL      string
	NormalizedBase string
	TemplateID     string
	AuthHeaders    map[string]string
	KnownURLs      []string
	ProtectedURLs  []string
	StackHints     []string
	OpenFindings   []string
	HTTPClient     *http.Client
}

var (
	reWAFSignature = regexp.MustCompile(`(?i)(cloudflare|attention required|cf-ray|akamai|incapsula|imperva|sucuri|mod_security|request blocked|access denied|too many requests|verify you are human|captcha)`)
	reHTMLHref     = regexp.MustCompile(`(?i)(?:href|action|src)\s*=\s*["']([^"'#]+)["']`)
	reHTMLForm     = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	reInputName    = regexp.MustCompile(`(?i)<input\b[^>]*\bname\s*=\s*["']([^"']+)["']`)
	reCSRFHint     = regexp.MustCompile(`(?i)(csrf|xsrf|_token|authenticity_token)`)
	reTitleTag     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

// NewDefaultHTTPClient constructs a bounded, TLS-tolerant HTTP client for defensive web hygiene audits.
func NewDefaultHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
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

func (st *RunState) doGet(ctx context.Context, targetURL string, includeAuth bool) (*http.Response, string, error) {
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

// RunLogicGate dispatches the deterministic Logic Runner for gateID.
func RunLogicGate(ctx context.Context, gateID string, st *RunState) LogicOutput {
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

	switch strings.ToUpper(strings.TrimSpace(gateID)) {
	case GateReachability:
		return runGate1Reachability(ctx, st)
	case GateDiscovery:
		return runGate2Discovery(ctx, st)
	case GateAuthBaseline:
		return runGate3AuthBaseline(ctx, st)
	case GateConfigHygiene:
		return runGate4ConfigHygiene(ctx, st)
	case GateInputSurface:
		return runGate5InputSurface(ctx, st)
	case GateAccessControl:
		return runGate6AccessControl(ctx, st)
	case GateRetest:
		return runGateRetest(ctx, st)
	default:
		return LogicOutput{
			Status:        LogicFailError,
			Summary:       fmt.Sprintf("Unknown gate %q", gateID),
			FailureCode:   "ToolError",
			FailureDetail: "unrecognized gate identifier",
		}
	}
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
	st.StackHints = append(st.StackHints, hints...)
	finalURL := st.NormalizedBase + "/"
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return LogicOutput{
		Status:         LogicPass,
		Summary:        fmt.Sprintf("Target reachable (HTTP %d, final=%s, title=%q, stack=%d hints)", resp.StatusCode, finalURL, title, len(hints)),
		Detail:         strings.Join(hints, "; "),
		DiscoveredURLs: []string{finalURL},
		StackHints:     hints,
	}
}

func runGate2Discovery(ctx context.Context, st *RunState) LogicOutput {
	seen := map[string]bool{}
	var urls []string
	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		urls = append(urls, u)
	}
	for _, u := range st.KnownURLs {
		addURL(u)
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

	sort.Strings(urls)
	st.KnownURLs = urls

	// Identify candidate protected paths for Gate 6.
	for _, u := range urls {
		low := strings.ToLower(u)
		if strings.Contains(low, "/admin") || strings.Contains(low, "/dashboard") ||
			strings.Contains(low, "/api/") || strings.Contains(low, "/account") ||
			strings.Contains(low, "/settings") || strings.Contains(low, "/profile") {
			st.ProtectedURLs = append(st.ProtectedURLs, u)
		}
	}

	// If SPA shell returned zero links/routes, ask Quick AI to inspect JS bundle/SPA routes.
	if len(urls) <= 1 && (strings.Contains(strings.ToLower(body), "<div id=\"root\"") || strings.Contains(strings.ToLower(body), "<div id=\"app\"")) {
		return LogicOutput{
			Status:         LogicNeedsAI,
			Summary:        fmt.Sprintf("SPA shell detected with only %d static route(s); needs Quick AI JS/route inspection", len(urls)),
			DiscoveredURLs: urls,
			SuggestedPrompt: fmt.Sprintf("Gate G2 detected an SPA shell on %s with only %d statically parsed routes. Inspect the main JavaScript bundle(s) to extract API routes and record them as assets/facts.", st.NormalizedBase, len(urls)),
		}
	}
	return LogicOutput{
		Status:         LogicPass,
		Summary:        fmt.Sprintf("Discovered %d same-origin route(s) and %d protected candidate path(s)", len(urls), len(st.ProtectedURLs)),
		DiscoveredURLs: urls,
	}
}

func runGate3AuthBaseline(ctx context.Context, st *RunState) LogicOutput {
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
			Status:   LogicNeedsAI,
			Summary:  fmt.Sprintf("Login form detected on %s with no active session headers (%d cookie issue(s) noted)", st.NormalizedBase, len(findings)),
			Findings: findings,
			SuggestedPrompt: fmt.Sprintf("Gate G3 detected a password login form on %s without attached session credentials. Inspect authentication endpoints and session handling safely; if valid test credentials are unavailable, note AuthRequired cleanly.", st.NormalizedBase),
		}
	}
	return LogicOutput{
		Status:   LogicPass,
		Summary:  fmt.Sprintf("Audited %d cookie(s); identified %d session hygiene finding(s)", len(cookies), len(findings)),
		Findings: findings,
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

	return LogicOutput{
		Status:   LogicPass,
		Summary:  fmt.Sprintf("Security configuration hygiene audit completed (%d finding(s), %d missing header(s))", len(findings), len(missingHdrs)),
		Findings: findings,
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
			findings = append(findings, CandidateFinding{
				VulnClass: "Broken Access Control",
				Name:      fmt.Sprintf("Unauthenticated HTTP 200 on Protected-Looking Path (%s)", u),
				Severity:  "medium",
				Summary:   fmt.Sprintf("Unauthenticated GET to %s returned HTTP 200 without an obvious login form.", u),
				Evidence:  fmt.Sprintf("GET %s (no auth) -> HTTP 200 (%d bytes)", u, len(body)),
				URL:       u,
				Confirmed: false, // candidate: Quick AI verifies whether this is genuinely sensitive or an SPA shell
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
