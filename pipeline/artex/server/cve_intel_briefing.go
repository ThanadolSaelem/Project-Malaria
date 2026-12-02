package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// taskCVEIntelPayload mirrors the relevant anti-FP-filtered fields returned by
// control_plane.py's GET /api/model-studio/reports/mapping?task_id=<id>.
type taskCVEIntelPayload struct {
	OK                 bool                `json:"ok"`
	TaskID             int64               `json:"task_id"`
	CVECount           int                 `json:"cve_count"`
	ConfirmedCVECount  int                 `json:"confirmed_cve_count"`
	CandidateCVECount  int                 `json:"candidate_cve_count"`
	FilteredCVECount   int                 `json:"filtered_cve_count"`
	KEVCount           int                 `json:"kev_count"`
	CWECount           int                 `json:"cwe_count"`
	CWEs               []string            `json:"cwes"`
	OWASPCategories    []string            `json:"owasp_categories"`
	MITRETechniques    []string            `json:"mitre_techniques"`
	CVEIntel           []taskCVEIntelEntry `json:"cve_intel"`
	Findings           []taskFindingMapRef `json:"findings"`
}

type taskCVEIntelEntry struct {
	CVE                string   `json:"cve"`
	CVSS               any      `json:"cvss"`
	Severity           string   `json:"severity"`
	EPSS               any      `json:"epss"`
	InCISAKEV          bool     `json:"in_cisa_kev"`
	CWE                string   `json:"cwe"`
	ConfirmationStatus string   `json:"confirmation_status"`
	BackportSuspected  bool     `json:"backport_suspected"`
	MatchedSoftware    []string `json:"matched_software"`
	AffectedPaths      []string `json:"affected_paths"`
	Summary            string   `json:"summary"`
	VerificationNote   string   `json:"verification_note"`
}

type taskFindingMapRef struct {
	ID          any      `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	CVEs        []string `json:"cves"`
	CWEs        []string `json:"cwes"`
	OWASP       string   `json:"owasp"`
	MITREAttack []string `json:"mitre_attack"`
}

type cveIntelCacheEntry struct {
	data      *taskCVEIntelPayload
	fetchedAt time.Time
}

var (
	cveIntelMu       sync.Mutex
	cveIntelCache    = map[int64]cveIntelCacheEntry{}
	cveIntelInFlight = map[int64]bool{}
)

const cveIntelCacheTTL = 45 * time.Second

func controlPlaneBaseURL() string {
	for _, k := range []string{"CONTROL_PLANE_URL", "MODEL_STUDIO_URL"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return "http://host.docker.internal:8010"
}

// fetchTaskCVEIntel retrieves anti-FP-verified CVE/CWE intelligence for taskID
// from control_plane.py with a 45s TTL cache and a per-task in-flight recursion
// guard (essential because report_studio.py calls back into get_shared_briefing).
func (s *Server) fetchTaskCVEIntel(taskID int64) *taskCVEIntelPayload {
	if taskID <= 0 {
		return nil
	}
	now := time.Now()
	cveIntelMu.Lock()
	if ent, ok := cveIntelCache[taskID]; ok && now.Sub(ent.fetchedAt) < cveIntelCacheTTL {
		cveIntelMu.Unlock()
		return ent.data
	}
	if cveIntelInFlight[taskID] {
		// Break recursion cleanly when report_studio.py calls back into get_shared_briefing.
		cveIntelMu.Unlock()
		return nil
	}
	cveIntelInFlight[taskID] = true
	cveIntelMu.Unlock()

	defer func() {
		cveIntelMu.Lock()
		delete(cveIntelInFlight, taskID)
		cveIntelMu.Unlock()
	}()

	url := fmt.Sprintf("%s/api/model-studio/reports/mapping?task_id=%d", controlPlaneBaseURL(), taskID)
	cl := &http.Client{Timeout: 4 * time.Second}
	resp, err := cl.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var payload taskCVEIntelPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || !payload.OK {
		return nil
	}

	cveIntelMu.Lock()
	cveIntelCache[taskID] = cveIntelCacheEntry{data: &payload, fetchedAt: time.Now()}
	cveIntelMu.Unlock()
	return &payload
}

func formatFloatAny(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

// buildCVEIntelBriefingForTask renders a compact, actionable Markdown block
// summarizing anti-FP-verified CVEs, CWEs, OWASP, and MITRE ATT&CK classes for
// a task so Planner, Worker, MainAgent, /chat, and Qwen Code (/ai) start with
// authoritative threat intelligence instead of guessing from scratch.
func (s *Server) buildCVEIntelBriefingForTask(taskID int64) string {
	data := s.fetchTaskCVEIntel(taskID)
	if data == nil {
		return ""
	}
	if len(data.CVEIntel) == 0 && len(data.CWEs) == 0 && len(data.OWASPCategories) == 0 && len(data.MITRETechniques) == 0 {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("[VERIFIED CVE / CWE THREAT INTELLIGENCE (ANTI-FP FILTERED)]\n")
	if len(data.CVEIntel) > 0 || data.FilteredCVECount > 0 {
		fmt.Fprintf(&sb, "- Active Mapped CVEs: %d confirmed, %d candidate (%d CISA KEV); %d false-positive/non-matching candidates suppressed.\n",
			data.ConfirmedCVECount, data.CandidateCVECount, data.KEVCount, data.FilteredCVECount)
	}

	if len(data.CVEIntel) > 0 {
		entries := make([]taskCVEIntelEntry, len(data.CVEIntel))
		copy(entries, data.CVEIntel)
		sort.SliceStable(entries, func(i, j int) bool {
			ci := entries[i].ConfirmationStatus == "confirmed"
			cj := entries[j].ConfirmationStatus == "confirmed"
			if ci != cj {
				return ci
			}
			if entries[i].InCISAKEV != entries[j].InCISAKEV {
				return entries[i].InCISAKEV
			}
			si, _ := formatFloatAny(entries[i].CVSS)
			sj, _ := formatFloatAny(entries[j].CVSS)
			return si > sj
		})
		limit := len(entries)
		if limit > 8 {
			limit = 8
		}
		for _, c := range entries[:limit] {
			statusTag := "CANDIDATE - MUST VERIFY LIVE"
			if c.ConfirmationStatus == "confirmed" {
				statusTag = "CONFIRMED"
			}
			meta := []string{statusTag}
			if score, ok := formatFloatAny(c.CVSS); ok && score > 0 {
				meta = append(meta, fmt.Sprintf("CVSS %.1f", score))
			}
			if c.InCISAKEV {
				meta = append(meta, "CISA KEV")
			}
			if epss, ok := formatFloatAny(c.EPSS); ok && epss > 0 {
				pct := epss
				if pct <= 1.0 {
					pct = pct * 100.0
				}
				meta = append(meta, fmt.Sprintf("EPSS %.1f%%", pct))
			}
			if c.CWE != "" {
				meta = append(meta, c.CWE)
			}
			if c.BackportSuspected {
				meta = append(meta, "Distro Backport Risk")
			}
			sw := ""
			if len(c.MatchedSoftware) > 0 {
				sw = " (" + strings.Join(c.MatchedSoftware, ", ") + ")"
			}
			sum := truncateUTF8(strings.ReplaceAll(c.Summary, "\n", " "), 150)
			fmt.Fprintf(&sb, "- %s [%s]%s: %s\n", c.CVE, strings.Join(meta, " | "), sw, sum)
		}
	}

	var stdParts []string
	if len(data.CWEs) > 0 {
		capN := len(data.CWEs)
		if capN > 10 {
			capN = 10
		}
		stdParts = append(stdParts, "CWEs: "+strings.Join(data.CWEs[:capN], ", "))
	}
	if len(data.OWASPCategories) > 0 {
		capN := len(data.OWASPCategories)
		if capN > 5 {
			capN = 5
		}
		stdParts = append(stdParts, "OWASP: "+strings.Join(data.OWASPCategories[:capN], ", "))
	}
	if len(data.MITRETechniques) > 0 {
		capN := len(data.MITRETechniques)
		if capN > 6 {
			capN = 6
		}
		stdParts = append(stdParts, "MITRE ATT&CK: "+strings.Join(data.MITRETechniques[:capN], ", "))
	}
	if len(stdParts) > 0 {
		fmt.Fprintf(&sb, "- Mapped Standards: %s\n", strings.Join(stdParts, " | "))
	}

	sb.WriteString("- Action Rule: For any Candidate CVE, CWE class, newly discovered versioned software/CMS/plugin, or WAF block, use `mcp__cve__cve_run(name=\"lookup_cve\"|\"search_cves\"|\"check_poc_exists\", arguments={...})` and `web_search(query=...)` to pull exact version constraints, PoCs, and bypass techniques, then verify LIVE against the target. NEVER report a Candidate CVE or version-only match as Confirmed without live reproducible PoC evidence.")
	return strings.TrimSpace(sb.String())
}

// buildTaskIntelBriefing combines Verified CVE/CWE Threat Intelligence AND
// Learned Techniques / pgvector Semantic Playbook Memory for Planner, Worker,
// and MainAgent so every autonomous mission starts armed with past wins.
func (s *Server) buildTaskIntelBriefing(taskID int64) string {
	var parts []string
	if compBrief := s.buildComplianceBriefingForTask(taskID); compBrief != "" {
		parts = append(parts, compBrief)
	}
	if cveBrief := s.buildCVEIntelBriefingForTask(taskID); cveBrief != "" {
		parts = append(parts, cveBrief)
	}
	if _, pbBrief := s.buildPlaybookBriefingForTask(taskID, ""); pbBrief != "" {
		parts = append(parts, pbBrief)
	}
	return strings.Join(parts, "\n\n")
}

// buildRetestCVEContext extracts CVE/CWE intelligence relevant to a specific
// finding (plus task-wide verified CVEs/CWEs) for get_finding_retest_context.
func (s *Server) buildRetestCVEContext(taskID, findingID int64, findingTitle string) map[string]any {
	data := s.fetchTaskCVEIntel(taskID)
	if data == nil {
		return nil
	}
	out := map[string]any{
		"task_cve_summary": map[string]any{
			"confirmed_cves": data.ConfirmedCVECount,
			"candidate_cves": data.CandidateCVECount,
			"kev_count":      data.KEVCount,
			"cwes":           data.CWEs,
			"owasp":          data.OWASPCategories,
			"mitre_attack":   data.MITRETechniques,
		},
		"research_guidance": "Before finalizing a retest verdict on a CVE/CWE-linked finding or vendor patch, verify exact affected/patched versions and PoC mechanics via web_search(query=...) or mcp__cve__cve_run(name=\"lookup_cve\"|\"check_poc_exists\", arguments={...}), then confirm live behavior against the target.",
	}

	// Find any finding-specific CVE/CWE mapping matching findingID or title
	var matchedCVEs []string
	var matchedCWEs []string
	for _, fm := range data.Findings {
		idMatch := false
		if n, ok := formatFloatAny(fm.ID); ok && int64(n) == findingID {
			idMatch = true
		}
		if !idMatch && findingTitle != "" && strings.EqualFold(strings.TrimSpace(fm.Title), strings.TrimSpace(findingTitle)) {
			idMatch = true
		}
		if idMatch {
			matchedCVEs = append(matchedCVEs, fm.CVEs...)
			matchedCWEs = append(matchedCWEs, fm.CWEs...)
			if fm.OWASP != "" {
				out["finding_owasp"] = fm.OWASP
			}
			if len(fm.MITREAttack) > 0 {
				out["finding_mitre_attack"] = fm.MITREAttack
			}
		}
	}
	if len(matchedCVEs) > 0 {
		out["finding_cves"] = matchedCVEs
	}
	if len(matchedCWEs) > 0 {
		out["finding_cwes"] = matchedCWEs
	}

	// Include up to 6 active CVE intel entries (prioritizing matched CVEs)
	if len(data.CVEIntel) > 0 {
		matchedSet := map[string]bool{}
		for _, c := range matchedCVEs {
			matchedSet[strings.ToUpper(strings.TrimSpace(c))] = true
		}
		var pri, rest []taskCVEIntelEntry
		for _, entry := range data.CVEIntel {
			if matchedSet[strings.ToUpper(strings.TrimSpace(entry.CVE))] {
				pri = append(pri, entry)
			} else {
				rest = append(rest, entry)
			}
		}
		combined := append(pri, rest...)
		if len(combined) > 6 {
			combined = combined[:6]
		}
		out["verified_cve_intel"] = combined
	}
	return out
}
