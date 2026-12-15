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
	"time"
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
func runHTTPX(ctx context.Context, targetURL string, authHeaders map[string]string) (*HTTPXResult, bool) {
	bin, err := exec.LookPath("httpx")
	if err != nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	args := []string{
		"-u", targetURL,
		"-json", "-silent", "-no-color",
		"-tech-detect", "-status-code", "-title", "-follow-redirects",
		"-timeout", "10", "-retries", "1",
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	cmd := exec.CommandContext(cctx, bin, args...)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil, true
	}
	parsed := ParseHTTPXJSON(out)
	if len(parsed) == 0 {
		return nil, true
	}
	return &parsed[0], true
}

// ParseKatanaJSONL extracts unique same-origin URLs from `katana -jsonl` or plain line output.
func ParseKatanaJSONL(raw []byte, baseHost string, excludePaths []string) []string {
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
		if len(urls) >= 80 {
			break
		}
	}
	return urls
}

// runKatana runs a bounded same-origin crawl (depth 2, JS parsing enabled) via `katana` if installed.
func runKatana(ctx context.Context, targetURL string, authHeaders map[string]string, excludePaths []string, rps int) ([]string, bool) {
	bin, err := exec.LookPath("katana")
	if err != nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()

	if rps <= 0 || rps > 20 {
		rps = 10
	}
	args := []string{
		"-u", targetURL,
		"-d", "2",
		"-jc",
		"-silent", "-no-color", "-jsonl",
		"-c", "4",
		"-rl", fmt.Sprintf("%d", rps),
		"-timeout", "8",
		"-ct", "18",
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	cmd := exec.CommandContext(cctx, bin, args...)
	out, _ := cmd.Output()
	baseHost := ""
	if pu, err := url.Parse(targetURL); err == nil {
		baseHost = pu.Host
	}
	return ParseKatanaJSONL(out, baseHost, excludePaths), true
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

// runNucleiDefensive executes policy-mapped defensive nuclei checks when both binary and local templates exist.
func runNucleiDefensive(ctx context.Context, targetURL, templateID, testPolicy string, authHeaders map[string]string, rps int) ([]CandidateFinding, bool) {
	bin, err := exec.LookPath("nuclei")
	if err != nil {
		return nil, false
	}
	tplDir := findLocalNucleiTemplates()
	if tplDir == "" {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	if rps <= 0 || rps > 25 {
		rps = 15
	}
	tags := NucleiPolicyTags(templateID, testPolicy)
	args := []string{
		"-u", targetURL,
		"-t", tplDir,
		"-tags", tags,
		"-severity", "low,medium,high,critical",
		"-jsonl", "-silent", "-nc",
		"-no-interactsh", "-disable-update-check",
		"-rl", fmt.Sprintf("%d", rps),
		"-timeout", "6",
		"-retries", "1",
		"-max-host-error", "10",
	}
	for k, v := range authHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
		}
	}
	cmd := exec.CommandContext(cctx, bin, args...)
	out, _ := cmd.Output()
	return ParseNucleiJSONL(out), true
}
