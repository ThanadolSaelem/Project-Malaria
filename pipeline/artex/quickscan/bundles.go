package quickscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func appendUnique(slice []string, item string) []string {
	item = strings.TrimSpace(item)
	if item == "" {
		return slice
	}
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

// BundleInputs holds parsed deterministic inputs loaded from an attached ScanContextBundle
// (OpenAPI spec, Postman collection, Manual Explore HAR/URL seed, LoginSequence config, exclusions).
type BundleInputs struct {
	SeedURLs      []string
	ProtectedURLs []string
	Headers       map[string]string
	ExcludePaths  []string
	RateLimitRPS  int
	AuthType      string
	AuthConfig    map[string]any
	TestPolicy    string
	SourcesLoaded []string
}

var (
	reYAMLPathKey = regexp.MustCompile(`^\s{1,4}["']?(/[^\s"':]+)["']?\s*:\s*$`)
	rePathParam   = regexp.MustCompile(`\{[^}]+\}`)
)

// LoadBundleInputs reads all configured files and auth settings from a ScanContextBundle.
func LoadBundleInputs(b *db.ScanContextBundle, baseURL string) BundleInputs {
	out := BundleInputs{
		Headers:      map[string]string{},
		RateLimitRPS: 5,
	}
	if b == nil {
		return out
	}
	out.AuthType = strings.ToLower(strings.TrimSpace(b.AuthType))
	out.AuthConfig = b.AuthConfig
	out.TestPolicy = strings.ToLower(strings.TrimSpace(b.TestPolicy))
	out.ExcludePaths = append([]string(nil), b.ExcludePaths...)
	if b.RateLimitRPS > 0 {
		out.RateLimitRPS = b.RateLimitRPS
	}

	// Static auth headers
	switch out.AuthType {
	case "bearer_token":
		tok, _ := b.AuthConfig["token"].(string)
		if strings.TrimSpace(tok) == "" {
			tok, _ = b.AuthConfig["authorization"].(string)
		}
		tok = strings.TrimSpace(tok)
		if tok != "" {
			if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				out.Headers["Authorization"] = tok
			} else {
				out.Headers["Authorization"] = "Bearer " + tok
			}
		}
	case "api_key":
		hdr, _ := b.AuthConfig["header"].(string)
		val, _ := b.AuthConfig["value"].(string)
		if strings.TrimSpace(val) == "" {
			val, _ = b.AuthConfig["api_key"].(string)
		}
		if strings.TrimSpace(hdr) == "" {
			hdr = "X-API-Key"
		}
		if strings.TrimSpace(val) != "" {
			out.Headers[strings.TrimSpace(hdr)] = strings.TrimSpace(val)
		}
	case "cookie_session":
		if ck, _ := b.AuthConfig["cookie"].(string); strings.TrimSpace(ck) != "" {
			out.Headers["Cookie"] = strings.TrimSpace(ck)
		}
	}

	seen := map[string]bool{}
	addURL := func(u string, protected bool) {
		u = strings.TrimSpace(u)
		if u == "" || MatchesExcludedPath(u, out.ExcludePaths) {
			return
		}
		if !seen[u] {
			seen[u] = true
			out.SeedURLs = append(out.SeedURLs, u)
		}
		if protected {
			out.ProtectedURLs = appendUnique(out.ProtectedURLs, u)
		}
	}

	if p := strings.TrimSpace(b.OpenAPIPath); p != "" {
		if urls, prot, err := ParseOpenAPIFile(p, baseURL); err == nil && len(urls) > 0 {
			for _, u := range urls {
				addURL(u, false)
			}
			for _, u := range prot {
				addURL(u, true)
			}
			out.SourcesLoaded = append(out.SourcesLoaded, fmt.Sprintf("openapi(%d)", len(urls)))
		}
	}
	if p := strings.TrimSpace(b.PostmanPath); p != "" {
		if urls, prot, hdrs, err := ParsePostmanFile(p, baseURL); err == nil && len(urls) > 0 {
			for _, u := range urls {
				addURL(u, false)
			}
			for _, u := range prot {
				addURL(u, true)
			}
			for k, v := range hdrs {
				if _, exists := out.Headers[k]; !exists {
					out.Headers[k] = v
				}
			}
			out.SourcesLoaded = append(out.SourcesLoaded, fmt.Sprintf("postman(%d)", len(urls)))
		}
	}
	if p := strings.TrimSpace(b.ManualExplorePath); p != "" {
		if urls, err := ParseManualExploreFile(p, baseURL); err == nil && len(urls) > 0 {
			for _, u := range urls {
				addURL(u, false)
			}
			out.SourcesLoaded = append(out.SourcesLoaded, fmt.Sprintf("manual_explore(%d)", len(urls)))
		}
	}
	return out
}

// MatchesExcludedPath checks whether rawURL matches any path prefix, glob, or substring in patterns.
func MatchesExcludedPath(rawURL string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	uPath := rawURL
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		uPath = u.Path
	}
	lowPath := strings.ToLower(uPath)
	lowFull := strings.ToLower(rawURL)
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.HasPrefix(lowPath, p) || strings.Contains(lowFull, p) {
			return true
		}
		if ok, _ := path.Match(p, lowPath); ok {
			return true
		}
	}
	return false
}

// ParseOpenAPIFile extracts endpoint URLs from an OpenAPI/Swagger JSON or YAML file.
func ParseOpenAPIFile(filePath, baseURL string) (urls []string, protected []string, err error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, err
	}
	base := strings.TrimRight(normalizeTargetBase(baseURL), "/")

	var doc map[string]any
	if json.Unmarshal(raw, &doc) == nil && doc != nil {
		// Use server URL if baseURL is empty.
		if base == "" {
			if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
				if s0, ok := servers[0].(map[string]any); ok {
					if su, _ := s0["url"].(string); strings.HasPrefix(su, "http") {
						base = strings.TrimRight(su, "/")
					}
				}
			}
		}
		if pathsMap, ok := doc["paths"].(map[string]any); ok {
			for p, methods := range pathsMap {
				if !strings.HasPrefix(p, "/") {
					continue
				}
				concrete := rePathParam.ReplaceAllString(p, "1")
				full := concrete
				if base != "" {
					full = base + concrete
				}
				urls = appendUnique(urls, full)
				// Detect endpoints that declare security or admin/user/profile routes.
				isProt := looksProtectedRoute(p)
				if mMap, ok := methods.(map[string]any); ok && !isProt {
					for _, mv := range mMap {
						if opMap, ok := mv.(map[string]any); ok {
							if sec, has := opMap["security"]; has && sec != nil {
								isProt = true
								break
							}
						}
					}
				}
				if isProt {
					protected = appendUnique(protected, full)
				}
			}
		}
		return urls, protected, nil
	}

	// Lightweight YAML fallback for OpenAPI YAML specs (no external YAML dep).
	inPaths := false
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inPaths = strings.HasPrefix(trim, "paths:")
			continue
		}
		if inPaths {
			if m := reYAMLPathKey.FindStringSubmatch(line); len(m) >= 2 {
				p := m[1]
				concrete := rePathParam.ReplaceAllString(p, "1")
				full := concrete
				if base != "" {
					full = base + concrete
				}
				urls = appendUnique(urls, full)
				if looksProtectedRoute(p) {
					protected = appendUnique(protected, full)
				}
			}
		}
	}
	return urls, protected, nil
}

// ParsePostmanFile extracts request URLs and optional collection headers from a Postman v2.x JSON file.
func ParsePostmanFile(filePath, baseURL string) (urls []string, protected []string, headers map[string]string, err error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, nil, err
	}
	base := strings.TrimRight(normalizeTargetBase(baseURL), "/")
	headers = map[string]string{}

	var walk func(items []any)
	walk = func(items []any) {
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			if sub, ok := m["item"].([]any); ok {
				walk(sub)
			}
			req, ok := m["request"].(map[string]any)
			if !ok {
				continue
			}
			rawURL := extractPostmanURL(req["url"], base)
			if rawURL != "" {
				urls = appendUnique(urls, rawURL)
				if looksProtectedRoute(rawURL) {
					protected = appendUnique(protected, rawURL)
				}
			}
			if hdrs, ok := req["header"].([]any); ok {
				for _, h := range hdrs {
					hm, ok := h.(map[string]any)
					if !ok {
						continue
					}
					k, _ := hm["key"].(string)
					v, _ := hm["value"].(string)
					lk := strings.ToLower(strings.TrimSpace(k))
					if (lk == "authorization" || lk == "x-api-key" || lk == "cookie") && strings.TrimSpace(v) != "" && !strings.Contains(v, "{{") {
						headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
					}
				}
			}
		}
	}
	if items, ok := doc["item"].([]any); ok {
		walk(items)
	}
	return urls, protected, headers, nil
}

func extractPostmanURL(u any, base string) string {
	var raw string
	switch tv := u.(type) {
	case string:
		raw = tv
	case map[string]any:
		if r, _ := tv["raw"].(string); r != "" {
			raw = r
		} else if parts, ok := tv["path"].([]any); ok {
			var segs []string
			for _, p := range parts {
				if s, ok := p.(string); ok && s != "" {
					segs = append(segs, s)
				}
			}
			if len(segs) > 0 {
				raw = "/" + strings.Join(segs, "/")
			}
		}
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Replace Postman {{baseUrl}} or {{host}} variables with target base.
	if strings.Contains(raw, "{{") && base != "" {
		reVar := regexp.MustCompile(`\{\{[^}]+\}\}`)
		if strings.HasPrefix(raw, "{{") {
			raw = reVar.ReplaceAllStringFunc(raw, func(tok string) string {
				if strings.HasPrefix(raw, tok) {
					return base
				}
				return "1"
			})
		} else {
			raw = reVar.ReplaceAllString(raw, "1")
		}
	}
	if strings.HasPrefix(raw, "/") && base != "" {
		return base + raw
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return ""
}

// ParseManualExploreFile parses either a browser HAR (.har/.json) capture or a newline-delimited URL list.
func ParseManualExploreFile(filePath, baseURL string) ([]string, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(normalizeTargetBase(baseURL), "/")
	var urls []string

	// Try HAR JSON format first.
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if json.Unmarshal(raw, &har) == nil && len(har.Log.Entries) > 0 {
		for _, e := range har.Log.Entries {
			u := strings.TrimSpace(e.Request.URL)
			if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				urls = appendUnique(urls, u)
			}
		}
		return urls, nil
	}

	// Fall back to newline-separated URL/path list.
	for _, line := range strings.Split(string(raw), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "/") && base != "" {
			urls = appendUnique(urls, base+s)
		} else if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
			urls = appendUnique(urls, s)
		}
	}
	return urls, nil
}

// ExecuteLoginSequence replays either a headless Chromium Playwright multi-step SSO/SPA login
// (when mode=="browser" or steps[] is present) or a deterministic HTTP/JSON API login sequence.
func ExecuteLoginSequence(ctx context.Context, client *http.Client, baseURL string, authConfig map[string]any) (headers map[string]string, requestsSent int, detail string, err error) {
	headers = map[string]string{}
	if len(authConfig) == 0 {
		return headers, 0, "", fmt.Errorf("login_sequence auth_config is empty")
	}
	mode, _ := authConfig["mode"].(string)
	_, hasSteps := authConfig["steps"]
	if strings.EqualFold(strings.TrimSpace(mode), "browser") || hasSteps {
		return ExecuteBrowserLoginSequence(ctx, baseURL, authConfig)
	}
	loginURL, _ := authConfig["login_url"].(string)
	if strings.TrimSpace(loginURL) == "" {
		loginURL, _ = authConfig["url"].(string)
	}
	loginURL = strings.TrimSpace(loginURL)
	if loginURL == "" {
		return headers, 0, "", fmt.Errorf("login_sequence missing login_url")
	}
	if strings.HasPrefix(loginURL, "/") {
		loginURL = strings.TrimRight(normalizeTargetBase(baseURL), "/") + loginURL
	}
	method, _ := authConfig["method"].(string)
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodPost
	}
	contentType, _ := authConfig["content_type"].(string)
	var bodyBytes []byte
	if rawBody, ok := authConfig["body"]; ok && rawBody != nil {
		switch tv := rawBody.(type) {
		case string:
			bodyBytes = []byte(tv)
		default:
			bodyBytes, _ = json.Marshal(tv)
			if contentType == "" {
				contentType = "application/json"
			}
		}
	} else {
		payload := map[string]any{}
		for _, k := range []string{"username", "email", "user", "password", "pass"} {
			if v, ok := authConfig[k]; ok && v != nil {
				payload[k] = v
			}
		}
		if len(payload) > 0 {
			bodyBytes, _ = json.Marshal(payload)
			if contentType == "" {
				contentType = "application/json"
			}
		}
	}
	if contentType == "" {
		contentType = "application/json"
	}
	if client == nil {
		client = NewDefaultHTTPClient(12 * time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, method, loginURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return headers, 0, "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "Malaria-QuickScan/1.0 (Authorized Security Assessment)")
	resp, err := client.Do(req)
	requestsSent = 1
	if err != nil {
		return headers, requestsSent, "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))

	if resp.StatusCode >= 400 {
		return headers, requestsSent, fmt.Sprintf("HTTP %d from %s", resp.StatusCode, loginURL),
			fmt.Errorf("login_sequence returned HTTP %d", resp.StatusCode)
	}

	// Capture Set-Cookie headers.
	var cookiePairs []string
	for _, c := range resp.Cookies() {
		if c.Name != "" && c.Value != "" {
			cookiePairs = append(cookiePairs, fmt.Sprintf("%s=%s", c.Name, c.Value))
		}
	}
	if len(cookiePairs) > 0 {
		headers["Cookie"] = strings.Join(cookiePairs, "; ")
	}

	// Capture JSON token field if present (supports dot-paths like "data.access_token").
	tokenPath, _ := authConfig["token_json_path"].(string)
	tokenHeader, _ := authConfig["token_header"].(string)
	tokenPrefix, _ := authConfig["token_prefix"].(string)
	if tokenHeader == "" {
		tokenHeader = "Authorization"
	}
	if tokenPrefix == "" && strings.EqualFold(tokenHeader, "Authorization") {
		tokenPrefix = "Bearer "
	}
	var parsed map[string]any
	if json.Unmarshal(respBody, &parsed) == nil && parsed != nil {
		candidates := []string{tokenPath, "access_token", "token", "jwt", "data.access_token", "data.token", "authentication.token"}
		for _, pathExpr := range candidates {
			if strings.TrimSpace(pathExpr) == "" {
				continue
			}
			if tok := lookupJSONString(parsed, pathExpr); tok != "" {
				headers[tokenHeader] = tokenPrefix + tok
				break
			}
		}
	}

	if len(headers) == 0 {
		return headers, requestsSent, fmt.Sprintf("HTTP %d from %s (no cookie or token extracted)", resp.StatusCode, loginURL),
			fmt.Errorf("login_sequence succeeded (HTTP %d) but yielded no session cookie or token", resp.StatusCode)
	}
	return headers, requestsSent, fmt.Sprintf("Login sequence succeeded at %s (HTTP %d, captured %d auth header(s))", loginURL, resp.StatusCode, len(headers)), nil
}

// ParseBrowserLoginOutput parses the JSON result emitted by scripts/browser_login.mjs.
func ParseBrowserLoginOutput(raw []byte) (headers map[string]string, detail string, err error) {
	var res struct {
		OK          bool              `json:"ok"`
		FinalURL    string            `json:"final_url"`
		CookieCount int               `json:"cookie_count"`
		TokenSource string            `json:"token_source"`
		Headers     map[string]string `json:"headers"`
		Error       string            `json:"error"`
	}
	if uerr := json.Unmarshal(bytes.TrimSpace(raw), &res); uerr != nil {
		return nil, "", fmt.Errorf("browser login output invalid JSON: %w", uerr)
	}
	if !res.OK || len(res.Headers) == 0 {
		msg := strings.TrimSpace(res.Error)
		if msg == "" {
			msg = "browser login completed without capturing session cookies or storage JWT"
		}
		return nil, fmt.Sprintf("final_url=%s", res.FinalURL), fmt.Errorf("%s", msg)
	}
	detail = fmt.Sprintf("Playwright browser login succeeded (final=%s, cookies=%d, token=%s)", res.FinalURL, res.CookieCount, res.TokenSource)
	return res.Headers, detail, nil
}

func findBrowserLoginScript() string {
	candidates := []string{
		os.Getenv("MALARIA_BROWSER_LOGIN_SCRIPT"),
		"/app/scripts/browser_login.mjs",
		filepath.Join("scripts", "browser_login.mjs"),
		filepath.Join("..", "scripts", "browser_login.mjs"),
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

// ExecuteBrowserLoginSequence drives headless Chromium via Playwright to complete multi-step SPA/SSO logins.
// Credentials are passed strictly via stdin (never in process argv).
func ExecuteBrowserLoginSequence(ctx context.Context, baseURL string, authConfig map[string]any) (headers map[string]string, requestsSent int, detail string, err error) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return nil, 0, "", fmt.Errorf("node binary unavailable for Playwright browser login: %w", err)
	}
	scriptPath := findBrowserLoginScript()
	if scriptPath == "" {
		return nil, 0, "", fmt.Errorf("browser_login.mjs helper script not found")
	}

	payload := map[string]any{"base_url": normalizeTargetBase(baseURL)}
	for k, v := range authConfig {
		payload[k] = v
	}
	stdinBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, "", err
	}

	cctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, nodeBin, scriptPath)
	attachProcessGroupKill(cmd)
	cmd.Stdin = bytes.NewReader(stdinBytes)
	out, runErr := cmd.Output()
	if len(out) == 0 && runErr != nil {
		return nil, 1, "", fmt.Errorf("playwright browser login failed: %w", runErr)
	}
	hdrs, det, perr := ParseBrowserLoginOutput(out)
	return hdrs, 1, det, perr
}

func lookupJSONString(obj map[string]any, dotPath string) string {
	var cur any = obj
	for _, part := range strings.Split(strings.TrimSpace(dotPath), ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[part]
	}
	s, _ := cur.(string)
	return strings.TrimSpace(s)
}

func looksProtectedRoute(raw string) bool {
	low := strings.ToLower(raw)
	for _, hint := range []string{"/admin", "/me", "/profile", "/account", "/users", "/settings", "/dashboard", "/orders", "/billing", "/internal", "/private"} {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}
