package server

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// --- Path Confinement Guard (prevents reading /app/keys, /etc, /proc, etc.) ---

var forbiddenPathPrefixes = []string{
	"/app/keys",
	"/etc",
	"/proc",
	"/sys",
	"/root",
	"/dev",
	"/var/run",
}

func allowedScanRoots() []string {
	roots := []string{
		"/workspace",
		"/app/data",
		"/app/iast-sdks",
		"/app/skills",
		"/tmp",
		os.TempDir(),
	}
	if extra := strings.TrimSpace(os.Getenv("MALARIA_ALLOWED_SCAN_ROOTS")); extra != "" {
		for _, p := range strings.Split(extra, string(os.PathListSeparator)) {
			if p = strings.TrimSpace(p); p != "" {
				roots = append(roots, p)
			}
		}
	}
	return roots
}

func pathWithinRoot(target, root string) bool {
	if root == "" {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	if resolved, rerr := filepath.EvalSymlinks(absRoot); rerr == nil {
		absRoot = resolved
	}
	cleanTarget := filepath.Clean(target)
	cleanRoot := filepath.Clean(absRoot)
	if cleanTarget == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanTarget, cleanRoot+string(os.PathSeparator))
}

// confineEnterprisePath resolves symlinks and rejects any path outside approved scan workspaces
// or inside sensitive system/key directories (explicitly blocking /app/keys).
func confineEnterprisePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("path is required")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	resolved := abs
	if r, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		resolved = r
	}
	clean := filepath.Clean(resolved)

	// Explicitly deny sensitive directories even if nested inside an allowed root.
	for _, bad := range forbiddenPathPrefixes {
		if pathWithinRoot(clean, bad) {
			return "", fmt.Errorf("access denied: path %q is in a restricted directory", p)
		}
	}
	// Also block any filename ending in jwt.key or evidence_ed25519.key anywhere.
	baseLow := strings.ToLower(filepath.Base(clean))
	if baseLow == "jwt.key" || baseLow == "evidence_ed25519.key" {
		return "", fmt.Errorf("access denied: key material cannot be scanned")
	}

	for _, root := range allowedScanRoots() {
		if pathWithinRoot(clean, root) {
			return clean, nil
		}
	}
	return "", fmt.Errorf("path %q is outside allowed workspace roots (/workspace, /app/data, /app/iast-sdks, /app/skills, /tmp)", p)
}

// --- Strict Fixed-Subcommand Allowlist for Sandbox Fix Verifier ---

var (
	reSafeGoPkgArg = regexp.MustCompile(`^(\./[A-Za-z0-9_./-]*|\.\.\.|\./\.\.\.)$`)
	reSafeIdentArg = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,80}$`)
)

// validateSafeVerifyCommand strictly permits ONLY safe unit-test subcommands
// (blocking `python3 -c`, `npm run <arbitrary>`, `go run`, shell eval, and `..` traversal).
func validateSafeVerifyCommand(cmd []string) (string, []string, error) {
	if len(cmd) == 0 {
		return "", nil, nil
	}
	bin := filepath.Base(strings.TrimSpace(cmd[0]))
	args := cmd[1:]
	for _, a := range args {
		if strings.ContainsAny(a, ";|&`$><\n\r") || strings.Contains(a, "..") && a != "./..." && a != "..." {
			return "", nil, fmt.Errorf("forbidden characters or traversal in argument %q", a)
		}
	}

	switch bin {
	case "go":
		if len(args) == 0 || args[0] != "test" {
			return "", nil, fmt.Errorf("only 'go test' is allowed (not 'go %s')", strings.Join(args, " "))
		}
		out := []string{"test"}
		for i := 1; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-v" || a == "-race" || a == "-short" || a == "-count=1":
				out = append(out, a)
			case a == "-run" && i+1 < len(args) && reSafeIdentArg.MatchString(args[i+1]):
				out = append(out, "-run", args[i+1])
				i++
			case reSafeGoPkgArg.MatchString(a):
				out = append(out, a)
			default:
				return "", nil, fmt.Errorf("disallowed 'go test' argument %q", a)
			}
		}
		return "go", out, nil

	case "pytest":
		out := []string{}
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-q" || a == "-v" || a == "--tb=short" || a == "-x":
				out = append(out, a)
			case a == "-k" && i+1 < len(args) && reSafeIdentArg.MatchString(args[i+1]):
				out = append(out, "-k", args[i+1])
				i++
			case !strings.HasPrefix(a, "-") && reSafeIdentArg.MatchString(a):
				out = append(out, a)
			default:
				return "", nil, fmt.Errorf("disallowed pytest argument %q", a)
			}
		}
		return "pytest", out, nil

	case "npm":
		if len(args) != 1 || args[0] != "test" {
			return "", nil, fmt.Errorf("only exact 'npm test' is allowed")
		}
		return "npm", []string{"test"}, nil

	case "cargo":
		if len(args) == 0 || args[0] != "test" {
			return "", nil, fmt.Errorf("only 'cargo test' is allowed")
		}
		out := []string{"test"}
		for _, a := range args[1:] {
			if a == "--quiet" || a == "--lib" || (!strings.HasPrefix(a, "-") && reSafeIdentArg.MatchString(a)) {
				out = append(out, a)
			} else {
				return "", nil, fmt.Errorf("disallowed 'cargo test' argument %q", a)
			}
		}
		return "cargo", out, nil

	case "mvn":
		if len(args) != 1 || args[0] != "test" {
			return "", nil, fmt.Errorf("only exact 'mvn test' is allowed")
		}
		return "mvn", []string{"test"}, nil

	case "gradle":
		if len(args) != 1 || args[0] != "test" {
			return "", nil, fmt.Errorf("only exact 'gradle test' is allowed")
		}
		return "gradle", []string{"test"}, nil

	default:
		return "", nil, fmt.Errorf("command %q is not in the strict verifier allowlist (allowed: go test, pytest, npm test, cargo test, mvn test, gradle test)", bin)
	}
}

// --- Real Cryptographic SAML 2.0 XML-DSig Verification + Replay Protection ---

var (
	samlReplayMu   sync.Mutex
	samlReplaySeen = map[string]time.Time{}
)

func checkAndRecordSAMLReplay(assertionID string, expiresAt time.Time) error {
	id := strings.TrimSpace(assertionID)
	if id == "" {
		return fmt.Errorf("SAML assertion missing ID attribute (required for replay protection)")
	}
	now := time.Now().UTC()
	if expiresAt.IsZero() || expiresAt.Before(now) {
		expiresAt = now.Add(15 * time.Minute)
	}
	samlReplayMu.Lock()
	defer samlReplayMu.Unlock()
	for k, exp := range samlReplaySeen {
		if exp.Before(now) {
			delete(samlReplaySeen, k)
		}
	}
	if _, exists := samlReplaySeen[id]; exists {
		return fmt.Errorf("SAML assertion replay detected (ID=%s)", id)
	}
	samlReplaySeen[id] = expiresAt
	return nil
}

func parseX509Cert(pemOrB64 string) (*x509.Certificate, error) {
	trimmed := strings.TrimSpace(pemOrB64)
	var der []byte
	if strings.Contains(trimmed, "BEGIN CERTIFICATE") {
		blk, _ := pem.Decode([]byte(trimmed))
		if blk == nil {
			return nil, fmt.Errorf("invalid PEM block")
		}
		der = blk.Bytes
	} else {
		clean := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, trimmed)
		var err error
		der, err = base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, err
		}
	}
	return x509.ParseCertificate(der)
}

// verifySAMLXMLSignature performs real XML-C14N cryptographic signature validation using goxmldsig
// against the operator-configured IdP X.509 certificate, returning the cryptographically verified
// <Assertion> element (preventing XSW / XML Signature Wrapping attacks).
func verifySAMLXMLSignature(rawXML []byte, idpCertPEM string) (*etree.Element, error) {
	idpCert, err := parseX509Cert(idpCertPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid configured IdP certificate: %w", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(rawXML); err != nil {
		return nil, fmt.Errorf("malformed SAML XML: %w", err)
	}
	root := doc.Root()
	if root == nil {
		return nil, fmt.Errorf("empty SAML XML document")
	}

	valCtx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
		Roots: []*x509.Certificate{idpCert},
	})

	// Helper to locate a direct child element by local tag name (namespace-agnostic).
	findChild := func(parent *etree.Element, local string) *etree.Element {
		for _, ch := range parent.ChildElements() {
			if ch.Tag == local {
				return ch
			}
		}
		return nil
	}

	// Case 1: The <Response> element itself is cryptographically signed.
	if findChild(root, "Signature") != nil {
		validatedRoot, verr := valCtx.Validate(root)
		if verr != nil {
			return nil, fmt.Errorf("SAML Response XML-DSig verification failed: %w", verr)
		}
		assertion := findChild(validatedRoot, "Assertion")
		if assertion == nil {
			return nil, fmt.Errorf("signed SAML Response contains no direct Assertion")
		}
		return assertion, nil
	}

	// Case 2: The direct <Assertion> child is cryptographically signed.
	assertion := findChild(root, "Assertion")
	if assertion == nil {
		return nil, fmt.Errorf("SAML Response contains no direct Assertion")
	}
	if findChild(assertion, "Signature") == nil {
		return nil, fmt.Errorf("unsigned SAML Response/Assertion rejected")
	}
	// Propagate only the namespace prefix used by <Assertion> itself if inherited from <Response>.
	if assertion.Space != "" {
		nsKey := "xmlns:" + assertion.Space
		if assertion.SelectAttr(nsKey) == nil {
			if inherited := root.SelectAttr(nsKey); inherited != nil {
				assertion.Attr = append(assertion.Attr, *inherited)
			}
		}
	}
	validatedAssertion, verr := valCtx.Validate(assertion)
	if verr != nil {
		return nil, fmt.Errorf("SAML Assertion XML-DSig verification failed: %w", verr)
	}
	return validatedAssertion, nil
}
