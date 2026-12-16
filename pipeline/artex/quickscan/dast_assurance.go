package quickscan

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Soft404Baseline stores calibrated responses from guaranteed non-existent canary paths
// so SPA fallbacks and custom HTTP-200 error pages are never misreported as exposures.
type Soft404Baseline struct {
	Calibrated  bool
	Status      int
	ContentType string
	BodyLen     int
	BodyHash    string
	Title       string
}

var (
	reScriptSrc       = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	reJSAPIRoute      = regexp.MustCompile(`["']((?:/?)(?:api|rest|v[1-9]|graphql|admin|internal|auth|oauth|users|account|settings|billing|metrics|api-docs|swagger|ftp)[/a-zA-Z0-9_.:-]{1,90})["']`)
	reEnvLine         = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,40}=[^\r\n]{1,200}$`)
	reClientSecretKey = regexp.MustCompile(`(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)`)
	reHSTSMaxAge      = regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`)
)

func bodySignatureHash(body string) string {
	norm := strings.ToLower(strings.Join(strings.Fields(body), " "))
	if len(norm) > 8192 {
		norm = norm[:8192]
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:8])
}

func extractHTMLTitle(body string) string {
	if m := reTitleTag.FindStringSubmatch(body); len(m) >= 2 {
		return strings.ToLower(strings.TrimSpace(strings.Join(strings.Fields(m[1]), " ")))
	}
	return ""
}

// CalibrateSoft404Canary probes a guaranteed non-existent route to fingerprint SPA/custom-404 catch-all behavior.
func CalibrateSoft404Canary(ctx context.Context, st *RunState) Soft404Baseline {
	if st.Soft404 != nil && st.Soft404.Calibrated {
		return *st.Soft404
	}
	if st.NormalizedBase == "" {
		st.NormalizedBase = normalizeTargetBase(st.TargetURL)
	}
	if st.NormalizedBase == "" {
		return Soft404Baseline{}
	}
	canaryURL := st.NormalizedBase + "/__malaria_soft404_canary_9f2a7c1b"
	resp, body, err := st.doGet(ctx, canaryURL, false)
	if err != nil || resp == nil {
		return Soft404Baseline{}
	}
	b := Soft404Baseline{
		Calibrated:  true,
		Status:      resp.StatusCode,
		ContentType: strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])),
		BodyLen:     len(body),
		BodyHash:    bodySignatureHash(body),
		Title:       extractHTMLTitle(body),
	}
	st.Soft404 = &b
	st.recordTool("soft404-canary")
	return b
}

// IsSoft404 reports whether a candidate HTTP response matches the calibrated Soft-404 canary.
func (b Soft404Baseline) IsSoft404(status int, contentType, body string) bool {
	if status == http.StatusNotFound || status == http.StatusGone {
		return true
	}
	if !b.Calibrated {
		return false
	}
	if b.Status == http.StatusOK && status == http.StatusOK {
		if bodySignatureHash(body) == b.BodyHash {
			return true
		}
		ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
		if ct == b.ContentType && b.BodyLen > 0 {
			diff := len(body) - b.BodyLen
			if diff < 0 {
				diff = -diff
			}
			// Within 10% length AND same HTML title (typical SPA index.html or custom error template).
			if diff*10 <= b.BodyLen && (b.Title == "" || extractHTMLTitle(body) == b.Title) {
				return true
			}
		}
	}
	return false
}

// AuditTLSCrypto inspects real Go TLS handshake state and HSTS configuration on HTTPS targets.
func AuditTLSCrypto(targetURL string, resp *http.Response) ([]CandidateFinding, []string) {
	if resp == nil {
		return nil, nil
	}
	var findings []CandidateFinding
	var hints []string

	if resp.TLS != nil {
		verName := tlsVersionName(resp.TLS.Version)
		cipherName := tls.CipherSuiteName(resp.TLS.CipherSuite)
		hints = append(hints, fmt.Sprintf("TLS %s (%s)", verName, cipherName))

		if resp.TLS.Version < tls.VersionTLS12 {
			findings = append(findings, CandidateFinding{
				VulnClass:  "weak-tls",
				Name:       fmt.Sprintf("Deprecated TLS Protocol Negotiated (%s)", verName),
				Severity:   "high",
				Summary:    fmt.Sprintf("Target %s negotiated deprecated %s instead of TLS 1.2/1.3.", targetURL, verName),
				Evidence:   fmt.Sprintf("TLS handshake %s negotiated version=%s cipher=%s", targetURL, verName, cipherName),
				URL:        targetURL,
				POELevel:   "L2",
				Confidence: 97,
				SourceTool: "tls-auditor",
				Confirmed:  true,
			})
		}

		upCipher := strings.ToUpper(cipherName)
		if strings.Contains(upCipher, "RC4") || strings.Contains(upCipher, "3DES") || strings.Contains(upCipher, "NULL") || strings.Contains(upCipher, "EXPORT") {
			findings = append(findings, CandidateFinding{
				VulnClass:  "weak-tls",
				Name:       fmt.Sprintf("Weak TLS Cipher Suite Negotiated (%s)", cipherName),
				Severity:   "medium",
				Summary:    fmt.Sprintf("Target %s negotiated a legacy/weak cipher suite (%s).", targetURL, cipherName),
				Evidence:   fmt.Sprintf("TLS handshake %s negotiated cipher=%s (version=%s)", targetURL, cipherName, verName),
				URL:        targetURL,
				POELevel:   "L2",
				Confidence: 95,
				SourceTool: "tls-auditor",
				Confirmed:  true,
			})
		}

		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			now := time.Now()
			if now.After(cert.NotAfter) {
				findings = append(findings, CandidateFinding{
					VulnClass:  "weak-tls",
					Name:       "Expired TLS Certificate",
					Severity:   "high",
					Summary:    fmt.Sprintf("TLS certificate for %s (CN=%s) expired on %s.", targetURL, cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02")),
					Evidence:   fmt.Sprintf("X.509 CN=%s Issuer=%s NotAfter=%s (expired)", cert.Subject.CommonName, cert.Issuer.CommonName, cert.NotAfter.Format(time.RFC3339)),
					URL:        targetURL,
					POELevel:   "L2",
					Confidence: 98,
					SourceTool: "tls-auditor",
					Confirmed:  true,
				})
			} else if cert.NotAfter.Before(now.Add(30 * 24 * time.Hour)) {
				findings = append(findings, CandidateFinding{
					VulnClass:  "weak-tls",
					Name:       "TLS Certificate Expiring Within 30 Days",
					Severity:   "low",
					Summary:    fmt.Sprintf("TLS certificate for %s (CN=%s) expires soon on %s.", targetURL, cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02")),
					Evidence:   fmt.Sprintf("X.509 CN=%s NotAfter=%s (<30d remaining)", cert.Subject.CommonName, cert.NotAfter.Format(time.RFC3339)),
					URL:        targetURL,
					POELevel:   "L2",
					Confidence: 96,
					SourceTool: "tls-auditor",
					Confirmed:  true,
				})
			}
		}

		// Inspect HSTS strength when present on HTTPS.
		if hsts := strings.TrimSpace(resp.Header.Get("Strict-Transport-Security")); hsts != "" {
			if m := reHSTSMaxAge.FindStringSubmatch(hsts); len(m) >= 2 {
				if age, err := strconv.Atoi(m[1]); err == nil && age < 15552000 { // < 180 days
					findings = append(findings, CandidateFinding{
						VulnClass:  "missing-security-headers",
						Name:       "Weak HSTS max-age Duration",
						Severity:   "low",
						Summary:    fmt.Sprintf("Strict-Transport-Security max-age (%d s) is below the recommended 1-year (31536000 s) baseline.", age),
						Evidence:   fmt.Sprintf("GET %s -> Strict-Transport-Security: %s", targetURL, hsts),
						URL:        targetURL,
						POELevel:   "L1",
						Confidence: 90,
						SourceTool: "tls-auditor",
						Confirmed:  true,
					})
				}
			}
		}
	}
	return findings, hints
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// AuditCORSAndMethods performs a safe, non-destructive Origin reflection test, TRACE check, and Cache-Control check.
func AuditCORSAndMethods(ctx context.Context, st *RunState, baseResp *http.Response) []CandidateFinding {
	var findings []CandidateFinding
	target := st.NormalizedBase + "/"

	// 1) Active CORS reflection probe with untrusted synthetic origin.
	probeOrigin := "https://malaria-cors-probe.invalid"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err == nil {
		req.Header.Set("Origin", probeOrigin)
		req.Header.Set("User-Agent", "Malaria-QuickScan/1.0 (Authorized Security Assessment)")
		for k, v := range st.AuthHeaders {
			req.Header.Set(k, v)
		}
		st.trackRequest(target)
		if resp, derr := st.client().Do(req); derr == nil && resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
			acac := strings.ToLower(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")))
			if strings.EqualFold(acao, probeOrigin) && acac == "true" {
				findings = append(findings, CandidateFinding{
					VulnClass:  "cors-misconfiguration",
					Name:       "Arbitrary Origin Reflection with Credentials Enabled",
					Severity:   "high",
					Summary:    fmt.Sprintf("Target %s reflects arbitrary untrusted Origin (%s) alongside Access-Control-Allow-Credentials: true.", target, probeOrigin),
					Evidence:   fmt.Sprintf("GET %s (Origin: %s) -> HTTP %d | ACAO: %s | ACAC: %s", target, probeOrigin, resp.StatusCode, acao, acac),
					URL:        target,
					POELevel:   "L2",
					Confidence: 97,
					SourceTool: "cors-probe",
					Confirmed:  true,
				})
			} else if strings.EqualFold(acao, probeOrigin) {
				findings = append(findings, CandidateFinding{
					VulnClass:  "cors-misconfiguration",
					Name:       "Unrestricted CORS Origin Reflection",
					Severity:   "low",
					Summary:    fmt.Sprintf("Target %s dynamically reflects arbitrary Origin header (%s) in Access-Control-Allow-Origin.", target, probeOrigin),
					Evidence:   fmt.Sprintf("GET %s (Origin: %s) -> HTTP %d | ACAO: %s", target, probeOrigin, resp.StatusCode, acao),
					URL:        target,
					POELevel:   "L2",
					Confidence: 92,
					SourceTool: "cors-probe",
					Confirmed:  true,
				})
			}
		}
	}

	// 2) Safe OPTIONS check for TRACE/TRACK disclosure.
	optReq, err := http.NewRequestWithContext(ctx, http.MethodOptions, target, nil)
	if err == nil {
		optReq.Header.Set("User-Agent", "Malaria-QuickScan/1.0 (Authorized Security Assessment)")
		st.trackRequest(target)
		if oresp, oerr := st.client().Do(optReq); oerr == nil && oresp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(oresp.Body, 4096))
			oresp.Body.Close()
			allow := strings.ToUpper(strings.TrimSpace(oresp.Header.Get("Allow")))
			if strings.Contains(allow, "TRACE") || strings.Contains(allow, "TRACK") {
				findings = append(findings, CandidateFinding{
					VulnClass:  "insecure-http-methods",
					Name:       "Insecure HTTP TRACE/TRACK Method Advertised",
					Severity:   "low",
					Summary:    fmt.Sprintf("OPTIONS response on %s advertises TRACE/TRACK method (%s).", target, allow),
					Evidence:   fmt.Sprintf("OPTIONS %s -> HTTP %d | Allow: %s", target, oresp.StatusCode, allow),
					URL:        target,
					POELevel:   "L2",
					Confidence: 95,
					SourceTool: "method-probe",
					Confirmed:  true,
				})
			}
		}
	}

	// 3) Cache-Control hygiene when session cookies or auth headers are active.
	if baseResp != nil && (len(st.AuthHeaders) > 0 || len(baseResp.Cookies()) > 0) {
		cc := strings.ToLower(strings.TrimSpace(baseResp.Header.Get("Cache-Control")))
		if !strings.Contains(cc, "no-store") && !strings.Contains(cc, "private") {
			findings = append(findings, CandidateFinding{
				VulnClass:  "cacheable-sensitive-response",
				Name:       "Authenticated/Session Response Missing Cache-Control: no-store",
				Severity:   "low",
				Summary:    fmt.Sprintf("Response from %s with active session/auth context omits Cache-Control: no-store or private.", target),
				Evidence:   fmt.Sprintf("GET %s -> HTTP %d | Cache-Control: %q", target, baseResp.StatusCode, baseResp.Header.Get("Cache-Control")),
				URL:        target,
				POELevel:   "L1",
				Confidence: 88,
				SourceTool: "cache-audit",
				Confirmed:  true,
			})
		}
	}

	return findings
}

type signedExposureSpec struct {
	Path      string
	Name      string
	VulnClass string
	Severity  string
	Verify    func(contentType, body string) (bool, string)
}

var signedExposureChecks = []signedExposureSpec{
	{
		Path:      "/.git/HEAD",
		Name:      "Publicly Exposed Git Repository Metadata (/.git/HEAD)",
		VulnClass: "sensitive-file-exposure",
		Severity:  "high",
		Verify: func(_, body string) (bool, string) {
			trim := strings.TrimSpace(body)
			if strings.HasPrefix(trim, "ref: refs/") && !strings.Contains(strings.ToLower(trim), "<html") {
				return true, firstLineClip(trim, 80)
			}
			return false, ""
		},
	},
	{
		Path:      "/.env",
		Name:      "Publicly Exposed Environment Configuration File (/.env)",
		VulnClass: "sensitive-file-exposure",
		Severity:  "high",
		Verify: func(ct, body string) (bool, string) {
			if strings.Contains(strings.ToLower(ct), "text/html") || strings.Contains(strings.ToLower(body), "<html") {
				return false, ""
			}
			matches := reEnvLine.FindAllString(body, 5)
			if len(matches) >= 2 {
				// Redact secret values in evidence while proving key names exist.
				var keys []string
				for _, m := range matches {
					if eq := strings.IndexByte(m, '='); eq > 0 {
						keys = append(keys, m[:eq]+"=<redacted>")
					}
				}
				return true, strings.Join(keys, ", ")
			}
			return false, ""
		},
	},
	{
		Path:      "/actuator/env",
		Name:      "Unauthenticated Spring Boot Actuator Environment Exposure",
		VulnClass: "sensitive-file-exposure",
		Severity:  "high",
		Verify: func(_, body string) (bool, string) {
			var doc map[string]any
			if json.Unmarshal([]byte(body), &doc) == nil {
				if _, hasPS := doc["propertySources"]; hasPS {
					return true, "JSON propertySources exposed"
				}
				if _, hasAP := doc["activeProfiles"]; hasAP {
					return true, "JSON activeProfiles exposed"
				}
			}
			return false, ""
		},
	},
	{
		Path:      "/phpinfo.php",
		Name:      "Publicly Exposed PHP Diagnostics Page (/phpinfo.php)",
		VulnClass: "information-disclosure",
		Severity:  "medium",
		Verify: func(_, body string) (bool, string) {
			if strings.Contains(body, "PHP Version") && strings.Contains(strings.ToLower(body), "phpinfo()") {
				return true, "PHP Version / phpinfo() signature verified"
			}
			return false, ""
		},
	},
	{
		Path:      "/server-status",
		Name:      "Publicly Exposed Apache Server Status (/server-status)",
		VulnClass: "information-disclosure",
		Severity:  "low",
		Verify: func(_, body string) (bool, string) {
			if strings.Contains(body, "Apache Server Status") && strings.Contains(body, "Server uptime:") {
				return true, "Apache Server Status diagnostics verified"
			}
			return false, ""
		},
	},
	{
		Path:      "/metrics",
		Name:      "Publicly Exposed Prometheus Metrics Endpoint (/metrics)",
		VulnClass: "information-disclosure",
		Severity:  "medium",
		Verify: func(ct, body string) (bool, string) {
			if strings.Contains(strings.ToLower(ct), "text/html") || strings.Contains(strings.ToLower(body), "<html") {
				return false, ""
			}
			if strings.Contains(body, "# HELP ") && strings.Contains(body, "# TYPE ") {
				return true, "Prometheus # HELP / # TYPE telemetry verified"
			}
			return false, ""
		},
	},
	{
		Path:      "/api-docs",
		Name:      "Publicly Exposed API Documentation Portal (/api-docs)",
		VulnClass: "information-disclosure",
		Severity:  "low",
		Verify: func(_, body string) (bool, string) {
			low := strings.ToLower(body)
			if strings.Contains(low, "swagger-ui") || (strings.Contains(low, `"openapi"`) && strings.Contains(low, `"paths"`)) {
				return true, "Swagger UI / OpenAPI schema signature verified"
			}
			return false, ""
		},
	},
	{
		Path:      "/rest/admin/application-configuration",
		Name:      "Unauthenticated Application Configuration Exposure (/rest/admin/application-configuration)",
		VulnClass: "information-disclosure",
		Severity:  "medium",
		Verify: func(ct, body string) (bool, string) {
			if !strings.Contains(strings.ToLower(ct), "json") && !strings.HasPrefix(strings.TrimSpace(body), "{") {
				return false, ""
			}
			var doc map[string]any
			if json.Unmarshal([]byte(body), &doc) == nil {
				if _, ok := doc["config"]; ok {
					return true, "JSON application config object returned without authentication"
				}
			}
			return false, ""
		},
	},
	{
		Path:      "/swagger.json",
		Name:      "Publicly Exposed Swagger/OpenAPI Specification (/swagger.json)",
		VulnClass: "information-disclosure",
		Severity:  "low",
		Verify: func(_, body string) (bool, string) {
			var doc map[string]any
			if json.Unmarshal([]byte(body), &doc) == nil {
				if _, hasPaths := doc["paths"]; hasPaths {
					return true, "OpenAPI/Swagger JSON paths object exposed"
				}
			}
			return false, ""
		},
	},
}

// AuditDirectoryListings checks discovered directory-like routes (e.g. /ftp, /uploads, /files, /backup)
// for genuine HTTP directory index listings, strictly filtered by Soft-404 Canary.
func AuditDirectoryListings(ctx context.Context, st *RunState) []CandidateFinding {
	canary := CalibrateSoft404Canary(ctx, st)
	var findings []CandidateFinding
	seen := map[string]bool{}
	var candidates []string
	baseHost := ""
	if bu, berr := url.Parse(st.NormalizedBase); berr == nil {
		baseHost = strings.ToLower(bu.Host)
	}
	addCand := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u == "" || seen[u] || MatchesExcludedPath(u, st.ExcludePaths) {
			return
		}
		if baseHost != "" {
			if pu, perr := url.Parse(u); perr != nil || !strings.EqualFold(pu.Host, baseHost) {
				return
			}
		}
		seen[u] = true
		candidates = append(candidates, u)
	}
	for _, u := range st.KnownURLs {
		low := strings.ToLower(u)
		if strings.HasSuffix(low, "/ftp") || strings.HasSuffix(low, "/files") || strings.HasSuffix(low, "/uploads") ||
			strings.HasSuffix(low, "/backup") || strings.HasSuffix(low, "/backups") || strings.HasSuffix(low, "/logs") ||
			strings.HasSuffix(low, "/public") || strings.HasSuffix(low, "/assets") {
			addCand(u)
		}
	}
	for _, p := range []string{"/ftp", "/uploads", "/backup"} {
		addCand(st.NormalizedBase + p)
	}
	if len(candidates) > 10 {
		candidates = candidates[:10]
	}

	for _, target := range candidates {
		resp, body, err := st.doGet(ctx, target, false)
		if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if canary.IsSoft404(resp.StatusCode, ct, body) {
			st.Soft404Suppressed++
			continue
		}
		low := strings.ToLower(body)
		isDirListing := strings.Contains(low, "index of /") ||
			strings.Contains(low, "listing directory ") ||
			strings.Contains(low, `<ul id="files"`) ||
			(strings.Contains(low, "parent directory") && strings.Contains(low, "<a href="))
		if isDirListing {
			findings = append(findings, CandidateFinding{
				VulnClass:  "directory-listing",
				Name:       fmt.Sprintf("Publicly Accessible Directory Listing (%s)", target),
				Severity:   "medium",
				Summary:    fmt.Sprintf("Directory listing is enabled on %s, allowing unauthenticated enumeration of hosted files.", target),
				Evidence:   fmt.Sprintf("GET %s -> HTTP 200 (%d bytes, canary_diff=pass) | directory index markup verified (title=%q)", target, len(body), extractHTMLTitle(body)),
				URL:        target,
				POELevel:   "L2",
				Confidence: 96,
				SourceTool: "directory-listing-audit",
				Confirmed:  true,
			})
		}
	}
	return findings
}

// AuditAPICorsPosture checks a sample of discovered JSON API endpoints for permissive wildcard CORS headers.
func AuditAPICorsPosture(ctx context.Context, st *RunState) []CandidateFinding {
	var findings []CandidateFinding
	checked := 0
	for _, u := range st.DiscoveredAPIs {
		if checked >= 4 {
			break
		}
		if isStaticAssetURL(u) || MatchesExcludedPath(u, st.ExcludePaths) {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Origin", "https://malaria-cors-probe.invalid")
		req.Header.Set("User-Agent", "Malaria-QuickScan/1.0 (Authorized Security Assessment)")
		st.trackRequest(u)
		resp, derr := st.client().Do(req)
		if derr != nil || resp == nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		checked++
		acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if acao == "*" && strings.Contains(ct, "json") {
			findings = append(findings, CandidateFinding{
				VulnClass:  "cors-misconfiguration",
				Name:       fmt.Sprintf("Permissive Wildcard CORS (ACAO: *) on JSON API (%s)", u),
				Severity:   "low",
				Summary:    fmt.Sprintf("JSON API endpoint %s returns Access-Control-Allow-Origin: *, allowing any third-party origin to read responses.", u),
				Evidence:   fmt.Sprintf("GET %s (Origin: https://malaria-cors-probe.invalid) -> HTTP %d | Content-Type: %s | ACAO: %s", u, resp.StatusCode, resp.Header.Get("Content-Type"), acao),
				URL:        u,
				POELevel:   "L2",
				Confidence: 92,
				SourceTool: "cors-probe",
				Confirmed:  true,
			})
			break
		}
	}
	return findings
}

// AuditSignedExposures checks high-impact exposure endpoints using BOTH Soft-404 Canary
// filtering AND strict byte/format signature verification for near-zero false positives.
func AuditSignedExposures(ctx context.Context, st *RunState) []CandidateFinding {
	canary := CalibrateSoft404Canary(ctx, st)
	var findings []CandidateFinding

	for _, spec := range signedExposureChecks {
		target := st.NormalizedBase + spec.Path
		if MatchesExcludedPath(target, st.ExcludePaths) {
			continue
		}
		resp, body, err := st.doGet(ctx, target, false)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if canary.IsSoft404(resp.StatusCode, ct, body) {
			st.Soft404Suppressed++
			continue
		}
		if ok, proof := spec.Verify(ct, body); ok {
			findings = append(findings, CandidateFinding{
				VulnClass:  spec.VulnClass,
				Name:       spec.Name,
				Severity:   spec.Severity,
				Summary:    fmt.Sprintf("Verified %s at %s (passed Soft-404 canary differential & content signature verification).", spec.Name, target),
				Evidence:   fmt.Sprintf("GET %s -> HTTP 200 (%d bytes, canary_diff=pass) | signature: %s", target, len(body), proof),
				URL:        target,
				POELevel:   "L2",
				Confidence: 96,
				SourceTool: "signed-exposure-audit",
				Confirmed:  true,
			})
		}
	}
	return findings
}

// MineSameOriginJSBundles fetches up to 6 same-origin JS bundles from rootHTML,
// discovers hidden SPA API endpoints, and detects client-side leaked secrets with placeholder filtering.
func MineSameOriginJSBundles(ctx context.Context, st *RunState, rootHTML string) (discoveredRoutes []string, secretFindings []CandidateFinding) {
	baseU, err := url.Parse(st.NormalizedBase + "/")
	if err != nil || baseU == nil {
		return nil, nil
	}
	matches := reScriptSrc.FindAllStringSubmatch(rootHTML, 20)
	seenJS := map[string]bool{}
	fetched := 0

	for _, m := range matches {
		if len(m) < 2 || fetched >= 6 {
			break
		}
		ref, perr := url.Parse(strings.TrimSpace(m[1]))
		if perr != nil {
			continue
		}
		resolved := baseU.ResolveReference(ref)
		if !strings.EqualFold(resolved.Host, baseU.Host) {
			continue
		}
		jsURL := resolved.String()
		if seenJS[jsURL] || MatchesExcludedPath(jsURL, st.ExcludePaths) {
			continue
		}
		seenJS[jsURL] = true
		fetched++

		resp, body, rerr := st.doGetWithLimit(ctx, jsURL, true, 4*1024*1024)
		if rerr != nil || resp == nil || resp.StatusCode != http.StatusOK || len(body) == 0 {
			continue
		}
		st.recordTool("js-miner")

		// Extract hidden API/REST/admin routes from full JS bundle (up to 4MB).
		for _, rm := range reJSAPIRoute.FindAllStringSubmatch(body, 150) {
			if len(rm) >= 2 {
				pathPart := strings.TrimSpace(rm[1])
				if pathPart == "" || strings.Contains(pathPart, " ") || strings.HasSuffix(pathPart, ".js") || strings.HasSuffix(pathPart, ".css") || strings.HasSuffix(pathPart, ".svg") {
					continue
				}
				if !strings.HasPrefix(pathPart, "/") {
					pathPart = "/" + pathPart
				}
				full := st.NormalizedBase + pathPart
				if !MatchesExcludedPath(full, st.ExcludePaths) {
					discoveredRoutes = appendUnique(discoveredRoutes, full)
				}
			}
		}

		// Detect high-entropy leaked cloud/VCS/Stripe/private key tokens in public JS.
		if sm := reClientSecretKey.FindStringIndex(body); sm != nil {
			token := body[sm[0]:sm[1]]
			lo := sm[0] - 40
			if lo < 0 {
				lo = 0
			}
			hi := sm[1] + 40
			if hi > len(body) {
				hi = len(body)
			}
			lowCtx := strings.ToLower(body[lo:hi])
			if strings.Contains(lowCtx, "example") || strings.Contains(lowCtx, "placeholder") || strings.Contains(lowCtx, "dummy") || strings.Contains(lowCtx, "xxxx") {
				continue
			}
			masked := token
			if len(masked) > 10 {
				masked = masked[:6] + "..." + masked[len(masked)-4:]
			}
			secretFindings = append(secretFindings, CandidateFinding{
				VulnClass:  "client-side-secret-exposure",
				Name:       fmt.Sprintf("Client-Side Secret/Key Exposed in Public JS Bundle (%s)", resolved.Path),
				Severity:   "high",
				Summary:    fmt.Sprintf("Public JavaScript bundle %s contains a high-entropy credential/private-key pattern.", jsURL),
				Evidence:   fmt.Sprintf("GET %s -> matched secret token prefix/suffix=%s", jsURL, masked),
				URL:        jsURL,
				POELevel:   "L2",
				Confidence: 95,
				SourceTool: "js-miner",
				Confirmed:  true,
			})
		}
	}
	return discoveredRoutes, secretFindings
}

func firstLineClip(s string, max int) string {
	if nl := strings.IndexAny(s, "\r\n"); nl >= 0 {
		s = s[:nl]
	}
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
