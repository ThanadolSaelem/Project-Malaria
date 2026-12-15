package quickscan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// DependencyRecord represents one third-party component discovered in a build manifest (SBOM).
type DependencyRecord struct {
	Ecosystem string `json:"ecosystem"` // npm | go | pypi | maven | docker
	Name      string `json:"name"`
	Version   string `json:"version"`
	Manifest  string `json:"manifest"`
}

type offlineAdvisory struct {
	Ecosystem    string
	Package      string
	FixedVersion string // strictly less than this version is vulnerable
	CVE          string
	Severity     string
	Summary      string
}

// Curated offline high-impact advisory checks (works in 100% airgapped government environments).
var curatedOfflineAdvisories = []offlineAdvisory{
	{Ecosystem: "npm", Package: "lodash", FixedVersion: "4.17.21", CVE: "CVE-2021-23337", Severity: "high", Summary: "Command injection / prototype pollution in lodash < 4.17.21"},
	{Ecosystem: "npm", Package: "jsonwebtoken", FixedVersion: "9.0.0", CVE: "CVE-2022-23529", Severity: "high", Summary: "Insecure secretOrPublicKey handling in jsonwebtoken < 9.0.0"},
	{Ecosystem: "npm", Package: "axios", FixedVersion: "1.6.0", CVE: "CVE-2023-45857", Severity: "medium", Summary: "XSRF-TOKEN credential exposure in axios < 1.6.0"},
	{Ecosystem: "npm", Package: "express", FixedVersion: "4.19.2", CVE: "CVE-2024-29041", Severity: "medium", Summary: "Open redirect vulnerability in express < 4.19.2"},
	{Ecosystem: "npm", Package: "minimist", FixedVersion: "1.2.6", CVE: "CVE-2021-44906", Severity: "high", Summary: "Prototype pollution in minimist < 1.2.6"},
	{Ecosystem: "npm", Package: "jquery", FixedVersion: "3.5.0", CVE: "CVE-2020-11022", Severity: "medium", Summary: "HTML parsing XSS in jQuery < 3.5.0"},
	{Ecosystem: "pypi", Package: "pyyaml", FixedVersion: "5.4.0", CVE: "CVE-2020-14343", Severity: "critical", Summary: "Arbitrary code execution in PyYAML < 5.4"},
	{Ecosystem: "pypi", Package: "django", FixedVersion: "3.2.25", CVE: "CVE-2024-27351", Severity: "high", Summary: "End-of-life / vulnerable Django release < 3.2.25"},
	{Ecosystem: "pypi", Package: "flask", FixedVersion: "2.2.5", CVE: "CVE-2023-30861", Severity: "high", Summary: "Session cookie disclosure via Vary: Cookie in Flask < 2.2.5"},
	{Ecosystem: "pypi", Package: "requests", FixedVersion: "2.31.0", CVE: "CVE-2023-32681", Severity: "medium", Summary: "Proxy-Authorization header leak across redirects in requests < 2.31.0"},
	{Ecosystem: "pypi", Package: "jinja2", FixedVersion: "3.1.4", CVE: "CVE-2024-34064", Severity: "medium", Summary: "HTML attribute injection in Jinja2 < 3.1.4"},
	{Ecosystem: "go", Package: "golang.org/x/crypto", FixedVersion: "0.17.0", CVE: "CVE-2023-48795", Severity: "medium", Summary: "SSH Terrapin prefix truncation in golang.org/x/crypto < v0.17.0"},
	{Ecosystem: "go", Package: "golang.org/x/net", FixedVersion: "0.23.0", CVE: "CVE-2023-45288", Severity: "high", Summary: "HTTP/2 CONTINUATION flood DoS in golang.org/x/net < v0.23.0"},
}

var (
	rePyReqLine    = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.*+-]+)?`)
	reGoModReq     = regexp.MustCompile(`^\s*([a-zA-Z0-9.-]+\.[a-zA-Z0-9.-]+/[a-zA-Z0-9_./-]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)`)
	reDockerFrom   = regexp.MustCompile(`(?i)^\s*FROM\s+([^\s]+)`)
	reSemverPrefix = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)
)

// AuditProjectDependencies inspects discovered build manifests to generate a lightweight SBOM,
// flag known vulnerable dependency versions (offline-safe), and detect floating container tags.
func AuditProjectDependencies(rootDir string, manifests []string) ([]DependencyRecord, []CandidateFinding) {
	var deps []DependencyRecord
	var findings []CandidateFinding

	for _, rel := range manifests {
		full := filepath.Join(rootDir, rel)
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) == 0 {
			continue
		}
		base := strings.ToLower(filepath.Base(rel))

		switch {
		case base == "package.json":
			var pkg struct {
				Dependencies    map[string]string `json:"dependencies"`
				DevDependencies map[string]string `json:"devDependencies"`
			}
			if json.Unmarshal(raw, &pkg) == nil {
				for name, ver := range pkg.Dependencies {
					deps = append(deps, DependencyRecord{Ecosystem: "npm", Name: strings.ToLower(name), Version: ver, Manifest: rel})
					if strings.TrimSpace(ver) == "*" || strings.EqualFold(strings.TrimSpace(ver), "latest") {
						findings = append(findings, CandidateFinding{
							VulnClass:  "unpinned-dependency",
							Name:       fmt.Sprintf("Unpinned Floating npm Dependency (%s: %s)", name, ver),
							Severity:   "low",
							Summary:    fmt.Sprintf("Manifest %s declares floating version %q for npm package %q.", rel, ver, name),
							Evidence:   fmt.Sprintf("file=%s dependency=%s version=%s", rel, name, ver),
							FilePath:   rel,
							RuleID:     "SCA-PIN-NPM",
							SourceTool: "sca-auditor",
							POELevel:   "L1",
							Confidence: 90,
							Confirmed:  true,
						})
					}
				}
				for name, ver := range pkg.DevDependencies {
					deps = append(deps, DependencyRecord{Ecosystem: "npm", Name: strings.ToLower(name), Version: ver, Manifest: rel})
				}
			}

		case base == "requirements.txt":
			for idx, line := range strings.Split(string(raw), "\n") {
				trim := strings.TrimSpace(line)
				if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "-") {
					continue
				}
				if m := rePyReqLine.FindStringSubmatch(trim); len(m) >= 2 {
					name := strings.ToLower(m[1])
					ver := ""
					if len(m) >= 4 {
						ver = strings.TrimSpace(m[3])
					}
					deps = append(deps, DependencyRecord{Ecosystem: "pypi", Name: name, Version: ver, Manifest: fmt.Sprintf("%s:%d", rel, idx+1)})
				}
			}

		case base == "go.mod":
			for idx, line := range strings.Split(string(raw), "\n") {
				trim := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "require "))
				if m := reGoModReq.FindStringSubmatch(trim); len(m) >= 3 {
					deps = append(deps, DependencyRecord{
						Ecosystem: "go",
						Name:      strings.ToLower(m[1]),
						Version:   m[2],
						Manifest:  fmt.Sprintf("%s:%d", rel, idx+1),
					})
				}
			}

		case base == "dockerfile" || strings.HasPrefix(base, "dockerfile."):
			for idx, line := range strings.Split(string(raw), "\n") {
				if m := reDockerFrom.FindStringSubmatch(line); len(m) >= 2 {
					img := strings.TrimSpace(m[1])
					if strings.EqualFold(img, "scratch") || strings.HasPrefix(img, "$") {
						continue
					}
					deps = append(deps, DependencyRecord{Ecosystem: "docker", Name: img, Version: "image", Manifest: fmt.Sprintf("%s:%d", rel, idx+1)})
					if strings.HasSuffix(strings.ToLower(img), ":latest") || (!strings.Contains(img, ":") && !strings.Contains(img, "@")) {
						findings = append(findings, CandidateFinding{
							VulnClass:  "unpinned-dependency",
							Name:       fmt.Sprintf("Unpinned Floating Container Base Image (%s)", img),
							Severity:   "low",
							Summary:    fmt.Sprintf("%s:%d pulls floating base image %q without a pinned version or SHA256 digest.", rel, idx+1, img),
							Evidence:   fmt.Sprintf("file=%s line=%d | FROM %s", rel, idx+1, img),
							FilePath:   rel,
							Line:       idx + 1,
							RuleID:     "SCA-PIN-DOCKER",
							SourceTool: "sca-auditor",
							POELevel:   "L1",
							Confidence: 90,
							Confirmed:  true,
						})
					}
				}
			}
		}
	}

	// Match discovered dependencies against curated offline advisories using exact semver comparison.
	for _, dep := range deps {
		for _, adv := range curatedOfflineAdvisories {
			if dep.Ecosystem != adv.Ecosystem || dep.Name != adv.Package {
				continue
			}
			if dep.Version != "" && semverLessThan(dep.Version, adv.FixedVersion) {
				findings = append(findings, CandidateFinding{
					VulnClass:  "vulnerable-dependency",
					Name:       fmt.Sprintf("Vulnerable %s Dependency %s (%s < %s · %s)", adv.Ecosystem, dep.Name, dep.Version, adv.FixedVersion, adv.CVE),
					Severity:   adv.Severity,
					Summary:    fmt.Sprintf("%s. Found %s@%s in %s; upgrade to >= %s.", adv.Summary, dep.Name, dep.Version, dep.Manifest, adv.FixedVersion),
					Evidence:   fmt.Sprintf("manifest=%s package=%s version=%s fixed_in=%s cve=%s", dep.Manifest, dep.Name, dep.Version, adv.FixedVersion, adv.CVE),
					FilePath:   strings.Split(dep.Manifest, ":")[0],
					RuleID:     "SCA-" + adv.CVE,
					SourceTool: "sca-auditor",
					POELevel:   "L2",
					Confidence: 95,
					Confirmed:  true,
				})
			}
		}
	}

	return deps, findings
}

func parseSemverTuple(raw string) (major, minor, patch int, ok bool) {
	m := reSemverPrefix.FindStringSubmatch(raw)
	if len(m) < 2 {
		return 0, 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	if len(m) >= 3 && m[2] != "" {
		minor, _ = strconv.Atoi(m[2])
	}
	if len(m) >= 4 && m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	return major, minor, patch, true
}

func semverLessThan(cur, fixed string) bool {
	c1, c2, c3, ok1 := parseSemverTuple(cur)
	f1, f2, f3, ok2 := parseSemverTuple(fixed)
	if !ok1 || !ok2 {
		return false
	}
	if c1 != f1 {
		return c1 < f1
	}
	if c2 != f2 {
		return c2 < f2
	}
	return c3 < f3
}
