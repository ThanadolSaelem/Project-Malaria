package quickscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// TaxonomyEntry maps a canonical vulnerability class to authoritative CWE,
// OWASP, ISO/IEC 27001:2022, NIST SP 800-53, and Thai NCSA (สกมช.) controls,
// eliminating classification hallucinations in audit and government reports.
type TaxonomyEntry struct {
	CanonicalClass string `json:"canonical_class"`
	CWE            string `json:"cwe"`
	OWASP          string `json:"owasp"`
	ISO27001       string `json:"iso27001"`
	NIST           string `json:"nist"`
	NCSAControl    string `json:"ncsa_control"`
	RootCause      string `json:"root_cause"`
	Remediation    string `json:"remediation"`
}

var canonicalTaxonomy = map[string]TaxonomyEntry{
	"missing-security-headers": {
		CanonicalClass: "missing-security-headers",
		CWE:            "CWE-693",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.9",
		NIST:           "NIST SP 800-53 SC-8/CM-6",
		NCSAControl:    "NCSA-WebSec-01 (HTTP Hardening)",
		RootCause:      "Defensive HTTP response headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) are omitted at the web server or reverse proxy layer.",
		Remediation:    "Configure Strict-Transport-Security (max-age>=31536000; includeSubDomains), Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options or frame-ancestors at the edge/reverse proxy.",
	},
	"cors-misconfiguration": {
		CanonicalClass: "cors-misconfiguration",
		CWE:            "CWE-942",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.26",
		NIST:           "NIST SP 800-53 AC-4/SC-7",
		NCSAControl:    "NCSA-WebSec-02 (Cross-Origin Isolation)",
		RootCause:      "Overly permissive Access-Control-Allow-Origin reflection or wildcard combined with credentials allows untrusted origins to read authenticated responses.",
		Remediation:    "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and never reflect arbitrary Origin headers with Access-Control-Allow-Credentials: true.",
	},
	"insecure-cookie": {
		CanonicalClass: "insecure-cookie",
		CWE:            "CWE-614",
		OWASP:          "A07:2021 Identification and Authentication Failures",
		ISO27001:       "ISO 27001:2022 A.8.5",
		NIST:           "NIST SP 800-53 SC-23/IA-5",
		NCSAControl:    "NCSA-IAM-02 (Session Protection)",
		RootCause:      "Session or authentication cookies lack HttpOnly, Secure, or SameSite attributes.",
		Remediation:    "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session and authentication cookies.",
	},
	"cacheable-sensitive-response": {
		CanonicalClass: "cacheable-sensitive-response",
		CWE:            "CWE-525",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.26",
		NIST:           "NIST SP 800-53 SC-28",
		NCSAControl:    "NCSA-WebSec-03 (Cache Control)",
		RootCause:      "Authenticated or login responses omit Cache-Control: no-store, allowing shared proxies or browser caches to retain sensitive content.",
		Remediation:    "Set Cache-Control: no-store, no-cache, must-revalidate and Pragma: no-cache on authenticated, profile, and login responses.",
	},
	"insecure-http-methods": {
		CanonicalClass: "insecure-http-methods",
		CWE:            "CWE-749",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.9",
		NIST:           "NIST SP 800-53 CM-7",
		NCSAControl:    "NCSA-WebSec-01 (Least Functionality)",
		RootCause:      "Legacy or unnecessary HTTP methods such as TRACE or TRACK are enabled on the web server.",
		Remediation:    "Disable TRACE/TRACK and restrict allowed HTTP methods to only those required by the application.",
	},
	"csrf-protection-missing": {
		CanonicalClass: "csrf-protection-missing",
		CWE:            "CWE-352",
		OWASP:          "A01:2021 Broken Access Control",
		ISO27001:       "ISO 27001:2022 A.8.26",
		NIST:           "NIST SP 800-53 SC-23",
		NCSAControl:    "NCSA-AppSec-02 (State-Changing Integrity)",
		RootCause:      "State-changing HTML forms lack anti-CSRF tokens or SameSite cookie protections.",
		Remediation:    "Enforce synchronizer-token CSRF validation on all state-changing endpoints and configure SameSite cookies.",
	},
	"sensitive-file-exposure": {
		CanonicalClass: "sensitive-file-exposure",
		CWE:            "CWE-538",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.9",
		NIST:           "NIST SP 800-53 CM-7/AC-3",
		NCSAControl:    "NCSA-WebSec-04 (Artifact Exposure Control)",
		RootCause:      "Backup, environment (.env), VCS (.git), actuator, or debug metadata files are exposed inside the public web root.",
		Remediation:    "Remove sensitive files from public web roots and deny access to dotfiles, backups, and diagnostic endpoints at the edge/reverse proxy.",
	},
	"information-disclosure": {
		CanonicalClass: "information-disclosure",
		CWE:            "CWE-200",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.12",
		NIST:           "NIST SP 800-53 SI-11",
		NCSAControl:    "NCSA-WebSec-04 (Error & Banner Minimization)",
		RootCause:      "Detailed server banners, stack traces, or debug endpoints disclose internal architecture or version details.",
		Remediation:    "Disable verbose error pages/debug routes in production and strip unnecessary version headers.",
	},
	"broken-access-control": {
		CanonicalClass: "broken-access-control",
		CWE:            "CWE-284",
		OWASP:          "A01:2021 Broken Access Control",
		ISO27001:       "ISO 27001:2022 A.8.3",
		NIST:           "NIST SP 800-53 AC-3/AC-6",
		NCSAControl:    "NCSA-IAM-01 (Access Control Enforcement)",
		RootCause:      "Protected administrative or API routes return application content without enforcing authentication or authorization checks.",
		Remediation:    "Enforce server-side authentication and role-based access control middleware on every protected endpoint.",
	},
	"weak-tls": {
		CanonicalClass: "weak-tls",
		CWE:            "CWE-326",
		OWASP:          "A02:2021 Cryptographic Failures",
		ISO27001:       "ISO 27001:2022 A.8.24",
		NIST:           "NIST SP 800-53 SC-8/SC-13",
		NCSAControl:    "NCSA-Crypto-01 (Transport Security TLS 1.2+)",
		RootCause:      "Deprecated TLS protocol versions (TLS 1.0/1.1), weak cipher suites, expired certificates, or disabled certificate verification weaken transport confidentiality.",
		Remediation:    "Enforce TLS 1.2+ with modern AEAD cipher suites (ECDHE+AES-GCM/ChaCha20), maintain valid non-expired certificates, and keep TLS verification enabled.",
	},
	"hardcoded-secret": {
		CanonicalClass: "hardcoded-secret",
		CWE:            "CWE-798",
		OWASP:          "A07:2021 Identification and Authentication Failures",
		ISO27001:       "ISO 27001:2022 A.8.24",
		NIST:           "NIST SP 800-53 IA-5",
		NCSAControl:    "NCSA-IAM-03 (Credential & Key Management)",
		RootCause:      "Credentials, private keys, or API tokens are embedded directly in source code, client JavaScript bundles, or configuration files.",
		Remediation:    "Rotate exposed secrets immediately and inject credentials via environment variables or a dedicated secrets manager.",
	},
	"client-side-secret-exposure": {
		CanonicalClass: "client-side-secret-exposure",
		CWE:            "CWE-798",
		OWASP:          "A02:2021 Cryptographic Failures",
		ISO27001:       "ISO 27001:2022 A.8.24",
		NIST:           "NIST SP 800-53 IA-5/SC-28",
		NCSAControl:    "NCSA-IAM-03 (Client Bundle Secret Hygiene)",
		RootCause:      "Cloud keys, private tokens, or internal credentials are bundled into publicly served JavaScript assets.",
		Remediation:    "Revoke and rotate leaked keys, move sensitive API integrations server-side, and add secret scanning in CI/CD.",
	},
	"sql-injection": {
		CanonicalClass: "sql-injection",
		CWE:            "CWE-89",
		OWASP:          "A03:2021 Injection",
		ISO27001:       "ISO 27001:2022 A.8.28",
		NIST:           "NIST SP 800-53 SI-10",
		NCSAControl:    "NCSA-AppSec-01 (Parameterized Input Validation)",
		RootCause:      "Untrusted input is concatenated or interpolated directly into SQL queries instead of using parameterized statements.",
		Remediation:    "Use parameterized queries / prepared statements or ORM bind parameters for all dynamic SQL inputs.",
	},
	"command-injection": {
		CanonicalClass: "command-injection",
		CWE:            "CWE-78",
		OWASP:          "A03:2021 Injection",
		ISO27001:       "ISO 27001:2022 A.8.28",
		NIST:           "NIST SP 800-53 SI-10",
		NCSAControl:    "NCSA-AppSec-01 (OS Command Execution Hygiene)",
		RootCause:      "Unsanitized input reaches an OS shell or command execution API.",
		Remediation:    "Avoid invoking a shell; pass fixed argument arrays directly to exec APIs and strictly allowlist user-controlled values.",
	},
	"xss": {
		CanonicalClass: "xss",
		CWE:            "CWE-79",
		OWASP:          "A03:2021 Injection",
		ISO27001:       "ISO 27001:2022 A.8.28",
		NIST:           "NIST SP 800-53 SI-10",
		NCSAControl:    "NCSA-AppSec-01 (Output Encoding & XSS Defense)",
		RootCause:      "Untrusted data is rendered into HTML/DOM sinks without contextual output encoding or sanitization.",
		Remediation:    "Use safe templating auto-escaping, avoid raw innerHTML/dangerouslySetInnerHTML sinks, or sanitize with a vetted HTML sanitizer.",
	},
	"code-injection": {
		CanonicalClass: "code-injection",
		CWE:            "CWE-94",
		OWASP:          "A03:2021 Injection",
		ISO27001:       "ISO 27001:2022 A.8.28",
		NIST:           "NIST SP 800-53 SI-10",
		NCSAControl:    "NCSA-AppSec-01 (Safe Expression Handling)",
		RootCause:      "Dynamic code evaluation (eval/exec/Function) executes attacker-influenced strings.",
		Remediation:    "Replace dynamic eval/exec constructs with safe parsers (e.g., JSON.parse, ast.literal_eval) and explicit dispatch tables.",
	},
	"insecure-deserialization": {
		CanonicalClass: "insecure-deserialization",
		CWE:            "CWE-502",
		OWASP:          "A08:2021 Software and Data Integrity Failures",
		ISO27001:       "ISO 27001:2022 A.8.28",
		NIST:           "NIST SP 800-53 SI-10",
		NCSAControl:    "NCSA-AppSec-03 (Data Integrity & Serialization)",
		RootCause:      "Untrusted serialized data is decoded using unsafe deserializers capable of arbitrary object instantiation.",
		Remediation:    "Replace unsafe deserializers (pickle, yaml.load, ObjectInputStream, unserialize) with strict JSON or safe_load schemas.",
	},
	"path-traversal": {
		CanonicalClass: "path-traversal",
		CWE:            "CWE-22",
		OWASP:          "A01:2021 Broken Access Control",
		ISO27001:       "ISO 27001:2022 A.8.3",
		NIST:           "NIST SP 800-53 AC-3/SI-10",
		NCSAControl:    "NCSA-AppSec-01 (Canonical Path Containment)",
		RootCause:      "User-supplied file paths are joined with base directories without canonical path containment checks.",
		Remediation:    "Canonicalize resolved paths and verify they remain strictly within the intended base directory before opening.",
	},
	"weak-cryptography": {
		CanonicalClass: "weak-cryptography",
		CWE:            "CWE-327",
		OWASP:          "A02:2021 Cryptographic Failures",
		ISO27001:       "ISO 27001:2022 A.8.24",
		NIST:           "NIST SP 800-53 SC-13",
		NCSAControl:    "NCSA-Crypto-02 (Approved Cryptographic Algorithms)",
		RootCause:      "Broken hash functions (MD5/SHA1 for security), insecure cipher modes (ECB), or non-cryptographic RNGs are used for security controls.",
		Remediation:    "Use Argon2id/bcrypt/scrypt for passwords, SHA-256+ for integrity, AES-GCM/ChaCha20-Poly1305 for encryption, and CSPRNGs for tokens.",
	},
	"ssrf": {
		CanonicalClass: "ssrf",
		CWE:            "CWE-918",
		OWASP:          "A10:2021 Server-Side Request Forgery",
		ISO27001:       "ISO 27001:2022 A.8.20",
		NIST:           "NIST SP 800-53 SC-7",
		NCSAControl:    "NCSA-NetSec-01 (Outbound Egress Filtering)",
		RootCause:      "Server-side HTTP clients fetch user-supplied URLs without host allowlisting or private/loopback IP blocking.",
		Remediation:    "Validate schemes (http/https), enforce host allowlists, and block loopback/link-local/RFC1918 destinations at connection time.",
	},
	"container-misconfiguration": {
		CanonicalClass: "container-misconfiguration",
		CWE:            "CWE-250",
		OWASP:          "A05:2021 Security Misconfiguration",
		ISO27001:       "ISO 27001:2022 A.8.9",
		NIST:           "NIST SP 800-53 AC-6/CM-6",
		NCSAControl:    "NCSA-Infra-01 (Container Least Privilege)",
		RootCause:      "Container image or manifest runs as privileged or root without least-privilege isolation.",
		Remediation:    "Run containers as a dedicated non-root USER, drop unnecessary Linux capabilities, and avoid privileged mode.",
	},
	"vulnerable-dependency": {
		CanonicalClass: "vulnerable-dependency",
		CWE:            "CWE-1104",
		OWASP:          "A06:2021 Vulnerable and Outdated Components",
		ISO27001:       "ISO 27001:2022 A.8.8",
		NIST:           "NIST SP 800-53 RA-5/SI-2",
		NCSAControl:    "NCSA-SupplyChain-01 (Third-Party Component Patching)",
		RootCause:      "Project depends on an unmaintained or known-vulnerable third-party library version.",
		Remediation:    "Upgrade the affected dependency to a patched version, regenerate lockfiles, and monitor SBOM advisories continuously.",
	},
	"unpinned-dependency": {
		CanonicalClass: "unpinned-dependency",
		CWE:            "CWE-1357",
		OWASP:          "A08:2021 Software and Data Integrity Failures",
		ISO27001:       "ISO 27001:2022 A.8.25",
		NIST:           "NIST SP 800-53 SR-3/SR-4",
		NCSAControl:    "NCSA-SupplyChain-02 (Deterministic Dependency Pinning)",
		RootCause:      "Dependencies or container base images use floating/unpinned versions (latest, *, >=), risking supply-chain drift.",
		Remediation:    "Pin exact versions and lockfile digests (package-lock.json, go.sum, pip --require-hashes, image @sha256 digests).",
	},
}

var rePlaceholderEvidence = regexp.MustCompile(`(?i)^\s*(tbd|todo|n/?a|none|placeholder|\[.*\]|\.\.\.|unknown)\s*$`)
var reVulnClassSanitize = regexp.MustCompile(`[^a-z0-9_-]+`)

// LookupTaxonomy resolves a canonical CWE/OWASP/ISO27001/NIST/NCSA entry from a raw vulnClass or title.
func LookupTaxonomy(vulnClass, name string) (TaxonomyEntry, bool) {
	key := normalizeVulnClassKey(vulnClass)
	if entry, ok := canonicalTaxonomy[key]; ok {
		return entry, true
	}
	combined := strings.ToLower(vulnClass + " " + name)
	switch {
	case strings.Contains(combined, "sql") && strings.Contains(combined, "inj"):
		return canonicalTaxonomy["sql-injection"], true
	case strings.Contains(combined, "command") && strings.Contains(combined, "inj"), strings.Contains(combined, "os-exec"):
		return canonicalTaxonomy["command-injection"], true
	case strings.Contains(combined, "xss") || strings.Contains(combined, "cross-site scripting"):
		return canonicalTaxonomy["xss"], true
	case strings.Contains(combined, "cors"):
		return canonicalTaxonomy["cors-misconfiguration"], true
	case strings.Contains(combined, "cookie"):
		return canonicalTaxonomy["insecure-cookie"], true
	case strings.Contains(combined, "cache-control") || strings.Contains(combined, "cacheable"):
		return canonicalTaxonomy["cacheable-sensitive-response"], true
	case strings.Contains(combined, "trace") || strings.Contains(combined, "http method"):
		return canonicalTaxonomy["insecure-http-methods"], true
	case strings.Contains(combined, "csrf"):
		return canonicalTaxonomy["csrf-protection-missing"], true
	case strings.Contains(combined, "header") || strings.Contains(combined, "hsts") || strings.Contains(combined, "csp"):
		return canonicalTaxonomy["missing-security-headers"], true
	case strings.Contains(combined, "client-side") && strings.Contains(combined, "secret"):
		return canonicalTaxonomy["client-side-secret-exposure"], true
	case strings.Contains(combined, "secret") || strings.Contains(combined, "hardcoded") || strings.Contains(combined, "api key") || strings.Contains(combined, "private key"):
		return canonicalTaxonomy["hardcoded-secret"], true
	case strings.Contains(combined, "deserial") || strings.Contains(combined, "pickle") || strings.Contains(combined, "yaml.load"):
		return canonicalTaxonomy["insecure-deserialization"], true
	case strings.Contains(combined, "traversal") || strings.Contains(combined, "path"):
		return canonicalTaxonomy["path-traversal"], true
	case strings.Contains(combined, "tls") || strings.Contains(combined, "ssl") || strings.Contains(combined, "cert"):
		return canonicalTaxonomy["weak-tls"], true
	case strings.Contains(combined, "md5") || strings.Contains(combined, "sha1") || strings.Contains(combined, "crypto") || strings.Contains(combined, "ecb"):
		return canonicalTaxonomy["weak-cryptography"], true
	case strings.Contains(combined, "ssrf"):
		return canonicalTaxonomy["ssrf"], true
	case strings.Contains(combined, "eval") || strings.Contains(combined, "code-inj"):
		return canonicalTaxonomy["code-injection"], true
	case strings.Contains(combined, "access") || strings.Contains(combined, "authz") || strings.Contains(combined, "idor") || strings.Contains(combined, "unauth"):
		return canonicalTaxonomy["broken-access-control"], true
	case strings.Contains(combined, "expos") || strings.Contains(combined, ".env") || strings.Contains(combined, ".git") || strings.Contains(combined, "actuator"):
		return canonicalTaxonomy["sensitive-file-exposure"], true
	case strings.Contains(combined, "unpinned") || strings.Contains(combined, "floating"):
		return canonicalTaxonomy["unpinned-dependency"], true
	case strings.Contains(combined, "dependency") || strings.Contains(combined, "outdated") || strings.Contains(combined, "cve-"):
		return canonicalTaxonomy["vulnerable-dependency"], true
	case strings.Contains(combined, "docker") || strings.Contains(combined, "root") || strings.Contains(combined, "privileg"):
		return canonicalTaxonomy["container-misconfiguration"], true
	case strings.Contains(combined, "disclos") || strings.Contains(combined, "banner") || strings.Contains(combined, "stack trace") || strings.Contains(combined, "debug"):
		return canonicalTaxonomy["information-disclosure"], true
	}
	return TaxonomyEntry{}, false
}

func normalizeVulnClassKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "-")
	s = strings.ReplaceAll(s, "_", "-")
	s = reVulnClassSanitize.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

// NormalizeSeverity enforces the 5-level canonical severity enum.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "med", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational", "note":
		return "info"
	default:
		return "low"
	}
}

// ComputeEvidenceDigest returns a deterministic 16-hex-char SHA-256 digest of concrete raw evidence.
func ComputeEvidenceDigest(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:8])
}

// ValidateAndNormalizeFinding acts as a strict government-grade schema & grounding
// validator for every Quick Scan finding (DAST, SAST, SCA, or AI-verified).
// It rejects empty/placeholder findings, stamps an immutable EvidenceSHA256 digest,
// assigns POE level & confidence, and enriches canonical CWE/OWASP/ISO27001/NIST/NCSA metadata.
func ValidateAndNormalizeFinding(f CandidateFinding) (CandidateFinding, error) {
	f.Name = strings.TrimSpace(f.Name)
	f.Summary = strings.TrimSpace(f.Summary)
	f.Evidence = strings.TrimSpace(f.Evidence)
	f.URL = strings.TrimSpace(f.URL)
	f.FilePath = strings.TrimSpace(f.FilePath)
	f.RuleID = strings.TrimSpace(f.RuleID)
	f.SourceTool = strings.TrimSpace(f.SourceTool)

	if len(f.Name) < 4 {
		return f, fmt.Errorf("finding schema error: name is required (min 4 chars)")
	}
	if len(f.Name) > 220 {
		f.Name = f.Name[:220]
	}
	if len(f.Summary) < 10 {
		return f, fmt.Errorf("finding schema error: summary is required (min 10 chars)")
	}
	if rePlaceholderEvidence.MatchString(f.Summary) {
		return f, fmt.Errorf("finding schema error: summary contains placeholder text")
	}
	if len(f.Evidence) < 6 || rePlaceholderEvidence.MatchString(f.Evidence) {
		return f, fmt.Errorf("finding schema error: concrete evidence is required")
	}

	rawEvidence := f.Evidence
	if f.EvidenceSHA256 == "" {
		f.EvidenceSHA256 = ComputeEvidenceDigest(rawEvidence)
	}
	f.Severity = NormalizeSeverity(f.Severity)

	if f.POELevel == "" {
		if f.Confirmed {
			f.POELevel = "L1"
		} else {
			f.POELevel = "L0"
		}
	}
	if f.Confidence <= 0 {
		switch f.POELevel {
		case "L3":
			f.Confidence = 98
		case "L2":
			f.Confidence = 92
		case "L1":
			f.Confidence = 85
		default:
			f.Confidence = 60
		}
	}
	if f.Confidence > 100 {
		f.Confidence = 100
	}

	if entry, ok := LookupTaxonomy(f.VulnClass, f.Name); ok {
		if strings.TrimSpace(f.VulnClass) == "" {
			f.VulnClass = entry.CanonicalClass
		} else {
			f.VulnClass = normalizeVulnClassKey(f.VulnClass)
		}
		if f.CWE == "" {
			f.CWE = entry.CWE
		}
		if f.OWASP == "" {
			f.OWASP = entry.OWASP
		}
		if f.ISO27001 == "" {
			f.ISO27001 = entry.ISO27001
		}
		if f.NIST == "" {
			f.NIST = entry.NIST
		}
		if f.NCSAControl == "" {
			f.NCSAControl = entry.NCSAControl
		}
		f.ComplianceRefs = []string{f.CWE, f.OWASP, f.ISO27001, f.NIST, f.NCSAControl}
		if !strings.Contains(f.Evidence, "sha256=") {
			f.Evidence = fmt.Sprintf("[%s | %s | %s | %s | POE %s | conf=%d%% | sha256=%s] %s",
				f.CWE, f.OWASP, f.ISO27001, f.NCSAControl, f.POELevel, f.Confidence, f.EvidenceSHA256, rawEvidence)
		}
	} else {
		f.VulnClass = normalizeVulnClassKey(f.VulnClass)
		if f.VulnClass == "" {
			f.VulnClass = "security-misconfiguration"
		}
		if !strings.Contains(f.Evidence, "sha256=") {
			f.Evidence = fmt.Sprintf("[POE %s | conf=%d%% | sha256=%s] %s",
				f.POELevel, f.Confidence, f.EvidenceSHA256, rawEvidence)
		}
	}

	return f, nil
}

// FindingFingerprint computes a stable deduplication hash for a normalized finding.
func FindingFingerprint(f CandidateFinding) string {
	loc := strings.ToLower(strings.TrimSpace(f.URL))
	if f.FilePath != "" {
		loc = fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(f.FilePath)), f.Line)
	}
	raw := strings.ToLower(strings.TrimSpace(f.VulnClass)) + "|" + loc + "|" + strings.ToLower(strings.TrimSpace(f.Name))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}
