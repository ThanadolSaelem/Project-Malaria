package quickscan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// SASTRule defines one deterministic RE2-safe static security check.
type SASTRule struct {
	ID             string
	Name           string
	VulnClass      string
	CWE            string
	Severity       string
	Languages      []string // empty = all text/source languages
	Pattern        *regexp.Regexp
	SanitizerHints []string // if nearby lines contain any of these, demote to AI IFA candidate
	HighConfidence bool     // true = confirm deterministically unless sanitizer/test context triggers
	Summary        string
}

var defaultExcludedDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	"node_modules":  true,
	"vendor":        true,
	"dist":          true,
	"build":         true,
	"out":           true,
	".next":         true,
	".nuxt":         true,
	"target":        true,
	"__pycache__":   true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".venv":         true,
	"venv":          true,
	"env":           true,
	"bin":           true,
	"obj":           true,
	"coverage":      true,
	".gradle":       true,
	".idea":         true,
	".vscode":       true,
	"third_party":   true,
	"bower_components": true,
}

var defaultExcludedSuffixes = []string{
	".min.js", ".min.css", ".bundle.js", ".chunk.js",
	".pb.go", ".d.ts", ".map", ".lock",
	".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
	".pdf", ".zip", ".tar", ".gz", ".jar", ".war", ".class",
	".exe", ".dll", ".so", ".dylib", ".bin", ".gguf", ".safetensors",
	".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".db", ".sqlite",
}

var langByExt = map[string]string{
	".go":         "go",
	".py":         "python",
	".js":         "javascript",
	".jsx":        "javascript",
	".mjs":        "javascript",
	".cjs":        "javascript",
	".ts":         "typescript",
	".tsx":        "typescript",
	".java":       "java",
	".kt":         "kotlin",
	".php":        "php",
	".cs":         "csharp",
	".rb":         "ruby",
	".rs":         "rust",
	".sh":         "shell",
	".bash":       "shell",
	".sql":        "sql",
	".yml":        "yaml",
	".yaml":       "yaml",
	".tf":         "terraform",
	".hcl":        "terraform",
	".dockerfile": "docker",
}

var buildManifestNames = map[string]bool{
	"go.mod":             true,
	"package.json":       true,
	"requirements.txt":   true,
	"pyproject.toml":     true,
	"pom.xml":            true,
	"build.gradle":       true,
	"build.gradle.kts":   true,
	"composer.json":      true,
	"cargo.toml":         true,
	"gemfile":            true,
	"dockerfile":         true,
	"docker-compose.yml": true,
	"docker-compose.yaml": true,
}

// DetectFileLanguage maps a source file path to a normalized language identifier.
func DetectFileLanguage(filePath string) string {
	base := strings.ToLower(filepath.Base(filePath))
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
		return "docker"
	}
	ext := strings.ToLower(filepath.Ext(base))
	return langByExt[ext]
}

// IsBuildManifest reports whether filePath is a known project/build manifest.
func IsBuildManifest(filePath string) bool {
	base := strings.ToLower(filepath.Base(filePath))
	if buildManifestNames[base] || strings.HasPrefix(base, "dockerfile.") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return ext == ".csproj" || ext == ".sln" || ext == ".tf"
}

// IsExcludedSASTDir reports whether a directory name should be skipped during SAST walking.
func IsExcludedSASTDir(dirName string) bool {
	return defaultExcludedDirs[strings.ToLower(strings.TrimSpace(dirName))]
}

// IsExcludedSASTFile reports whether a relative file path should be skipped by per-language exclusion rules.
func IsExcludedSASTFile(relPath string, customExcludes []string) bool {
	low := strings.ToLower(filepath.ToSlash(relPath))
	for _, suf := range defaultExcludedSuffixes {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	for _, part := range strings.Split(low, "/") {
		if defaultExcludedDirs[part] {
			return true
		}
	}
	return MatchesExcludedPath(relPath, customExcludes)
}

// IsTestSourceFile detects unit/integration test files so SAST findings there can be triaged by IFA.
func IsTestSourceFile(relPath string) bool {
	low := strings.ToLower(filepath.ToSlash(relPath))
	base := filepath.Base(low)
	return strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.Contains(low, "/tests/") ||
		strings.Contains(low, "/__tests__/") ||
		strings.Contains(low, "/fixtures/")
}

var builtinSASTRules = []SASTRule{
	{
		ID:             "SAST-SEC-001",
		Name:           "Hardcoded Cloud / VCS Access Token",
		VulnClass:      "hardcoded-secret",
		CWE:            "CWE-798",
		Severity:       "high",
		Pattern:        regexp.MustCompile(`(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{10,})`),
		SanitizerHints: []string{"example", "dummy", "placeholder", "fake", "redact", "xxxx"},
		HighConfidence: true,
		Summary:        "Source file contains a high-entropy cloud or VCS access token literal.",
	},
	{
		ID:             "SAST-SEC-002",
		Name:           "Embedded Private Key Material",
		VulnClass:      "hardcoded-secret",
		CWE:            "CWE-798",
		Severity:       "critical",
		Pattern:        regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
		SanitizerHints: []string{"example", "fixture", "test_key", "mock"},
		HighConfidence: true,
		Summary:        "PEM private key block is embedded directly inside the repository.",
	},
	{
		ID:             "SAST-SEC-003",
		Name:           "Hardcoded Password or Secret Assignment",
		VulnClass:      "hardcoded-secret",
		CWE:            "CWE-798",
		Severity:       "medium",
		Pattern:        regexp.MustCompile(`(?i)\b(?:password|passwd|db_pass|jwt_secret|api_secret|secret_key)\s*(?::=|=|:)\s*["'][^"'\s${}]{8,}["']`),
		SanitizerHints: []string{"os.getenv", "process.env", "os.environ", "example", "changeme", "placeholder", "dummy", "test", "mock"},
		HighConfidence: false,
		Summary:        "Potential hardcoded credential or signing secret assigned as a string literal.",
	},
	{
		ID:             "SAST-SQLI-001",
		Name:           "Dynamic SQL Query Construction (String Concatenation / Interpolation)",
		VulnClass:      "sql-injection",
		CWE:            "CWE-89",
		Severity:       "high",
		Languages:      []string{"python", "go", "javascript", "typescript", "java", "php", "csharp", "ruby"},
		Pattern:        regexp.MustCompile(`(?i)(?:execute|query|raw|exec|prepare)\s*\(\s*(?:f["'][^"']*(?:select|insert|update|delete)\b[^"']*\{|["'][^"']*(?:select|insert|update|delete)\b[^"']*["']\s*(?:\+|\.)|fmt\.sprintf\s*\(\s*["'][^"']*(?:select|insert|update|delete)\b)`),
		SanitizerHints: []string{"?", "$1", ":id", "prepared", "parameterized", "bindparam"},
		HighConfidence: false,
		Summary:        "SQL query appears to be built via string interpolation or concatenation instead of parameterized placeholders.",
	},
	{
		ID:             "SAST-CMDI-001",
		Name:           "OS Shell Command Execution Sink",
		VulnClass:      "command-injection",
		CWE:            "CWE-78",
		Severity:       "high",
		Languages:      []string{"python", "javascript", "typescript", "php", "go", "ruby"},
		Pattern:        regexp.MustCompile(`(?:subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\bchild_process\.(?:exec|execSync)\s*\(|\b(?:shell_exec|passthru|proc_open)\s*\(|exec\.Command\s*\(\s*["'](?:sh|bash|/bin/sh)["']\s*,\s*["']-c["'])`),
		SanitizerHints: []string{"shlex.quote", "escapeshellarg", "allowlist", "whitelist"},
		HighConfidence: false,
		Summary:        "Code invokes a shell command execution API; if any argument is untrusted, OS command injection may occur.",
	},
	{
		ID:             "SAST-DESER-001",
		Name:           "Unsafe Deserialization Sink",
		VulnClass:      "insecure-deserialization",
		CWE:            "CWE-502",
		Severity:       "high",
		Languages:      []string{"python", "java", "php", "ruby"},
		Pattern:        regexp.MustCompile(`(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)]*\)|\bObjectInputStream\b|\bunserialize\s*\(|\bMarshal\.load\s*\()`),
		SanitizerHints: []string{"SafeLoader", "CSafeLoader", "BaseLoader", "allowed_classes"},
		HighConfidence: false,
		Summary:        "Unsafe deserialization API detected; untrusted payloads can trigger arbitrary object instantiation or code execution.",
	},
	{
		ID:             "SAST-CODE-001",
		Name:           "Dynamic Code Evaluation Sink (eval / exec)",
		VulnClass:      "code-injection",
		CWE:            "CWE-94",
		Severity:       "high",
		Languages:      []string{"python", "javascript", "typescript", "php", "ruby"},
		Pattern:        regexp.MustCompile(`(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runInNewContext\s*\()`),
		SanitizerHints: []string{"ast.literal_eval", "json.parse", "safe"},
		HighConfidence: false,
		Summary:        "Dynamic code evaluation API detected; attacker-controlled inputs reaching eval/Function allow arbitrary code execution.",
	},
	{
		ID:             "SAST-XSS-001",
		Name:           "Raw HTML / DOM Injection Sink",
		VulnClass:      "xss",
		CWE:            "CWE-79",
		Severity:       "medium",
		Languages:      []string{"javascript", "typescript", "php"},
		Pattern:        regexp.MustCompile(`(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\bdocument\.write\s*\(|v-html\s*=)`),
		SanitizerHints: []string{"dompurify", "sanitize", "escapehtml", "purify.sanitize"},
		HighConfidence: false,
		Summary:        "Raw HTML sink renders content directly into the DOM; verify contextual sanitization is enforced.",
	},
	{
		ID:             "SAST-TLS-001",
		Name:           "Disabled TLS Certificate Verification",
		VulnClass:      "weak-tls",
		CWE:            "CWE-295",
		Severity:       "medium",
		Languages:      []string{"go", "python", "javascript", "typescript", "php", "java"},
		Pattern:        regexp.MustCompile(`(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))`),
		SanitizerHints: []string{"test", "localhost", "127.0.0.1", "dev_only"},
		HighConfidence: false,
		Summary:        "TLS certificate verification is explicitly disabled, exposing outbound connections to MitM attacks.",
	},
	{
		ID:             "SAST-CRYP-001",
		Name:           "Weak Cryptographic Primitive (MD5/SHA1/ECB)",
		VulnClass:      "weak-cryptography",
		CWE:            "CWE-327",
		Severity:       "low",
		Languages:      []string{"go", "python", "javascript", "typescript", "java", "php", "csharp"},
		Pattern:        regexp.MustCompile(`(?:AES\.MODE_ECB|Cipher\.getInstance\s*\(\s*["']AES/ECB|createHash\s*\(\s*["'](?:md5|sha1)["']\)|hashlib\.(?:md5|sha1)\s*\()`),
		SanitizerHints: []string{"checksum", "etag", "fingerprint", "cache_key", "non-security"},
		HighConfidence: false,
		Summary:        "Weak cryptographic cipher mode or legacy hash function detected; confirm it is not used for passwords, tokens, or integrity.",
	},
	{
		ID:             "SAST-PATH-001",
		Name:           "Potential Path Traversal on File Access",
		VulnClass:      "path-traversal",
		CWE:            "CWE-22",
		Severity:       "medium",
		Languages:      []string{"go", "python", "javascript", "typescript", "java", "php"},
		Pattern:        regexp.MustCompile(`(?:send_file|sendFile|os\.Open|ioutil\.ReadFile|os\.ReadFile|fs\.readFile(?:Sync)?)\s*\([^)]*(?:req\.|request\.|r\.URL|params\[|query\[|FormValue)`),
		SanitizerHints: []string{"filepath.clean", "abspath", "realpath", "hasprefix", "startswith", "basename"},
		HighConfidence: false,
		Summary:        "File-read API receives request-derived input directly; confirm canonical base-directory containment is enforced.",
	},
	{
		ID:             "SAST-IAC-001",
		Name:           "Privileged Container or Root Execution",
		VulnClass:      "container-misconfiguration",
		CWE:            "CWE-250",
		Severity:       "medium",
		Languages:      []string{"docker", "yaml"},
		Pattern:        regexp.MustCompile(`(?i)(?:^\s*privileged\s*:\s*true\b|^\s*allowPrivilegeEscalation\s*:\s*true\b|^\s*USER\s+root\b)`),
		SanitizerHints: []string{"build", "builder", "stage"},
		HighConfidence: false,
		Summary:        "Container or Kubernetes manifest grants privileged execution or runs as root.",
	},
	{
		ID:             "SAST-DEBUG-001",
		Name:           "Production Debug Mode Enabled",
		VulnClass:      "information-disclosure",
		CWE:            "CWE-200",
		Severity:       "medium",
		Languages:      []string{"python", "javascript", "typescript", "php"},
		Pattern:        regexp.MustCompile(`(?:\bapp\.run\s*\([^)]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b|\bAPP_DEBUG\s*=\s*true\b)`),
		SanitizerHints: []string{"os.getenv", "development", "localhost", "127.0.0.1"},
		HighConfidence: false,
		Summary:        "Application debug flag is enabled in source configuration, risking interactive debugger or stack-trace exposure.",
	},
}

func ruleAppliesToLang(rule SASTRule, lang string) bool {
	if len(rule.Languages) == 0 {
		return true
	}
	for _, l := range rule.Languages {
		if l == lang {
			return true
		}
	}
	return false
}
