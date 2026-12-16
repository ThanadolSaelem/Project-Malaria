package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
)

var reExtractCWE = regexp.MustCompile(`(?i)CWE-\d+`)

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// GET /api/enterprise/tasks/{id}/compliance-report?pack_id=...&sign=true
// Evaluates active task findings against every control in the chosen Ed25519-signed Framework Pack(s)
// to produce a concrete Control Pass/Fail Compliance Matrix.
func (s *Server) enterpriseTaskComplianceReport(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:read") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}

	// Determine whether this task has actually been assessed (prevents false 100% PASS on unscanned tasks).
	assessed := false
	var assetCnt, gateCompletedCnt int
	_ = s.m.pg.QueryRow(`SELECT COUNT(*) FROM task_asset_links WHERE task_id=$1`, tid).Scan(&assetCnt)
	_ = s.m.pg.QueryRow(`SELECT COALESCE(jsonb_array_length(gate_results_json), 0) FROM task_scan_profiles WHERE task_id=$1`, tid).Scan(&gateCompletedCnt)
	if assetCnt > 0 || gateCompletedCnt > 0 {
		assessed = true
	}
	packs, err := s.m.pg.ListFrameworkPacks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(packs) == 0 {
		s.seedBuiltinFrameworkPacks()
		packs, _ = s.m.pg.ListFrameworkPacks()
	}

	packFilter := strings.TrimSpace(r.URL.Query().Get("pack_id"))
	findings, _, err := s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, 1, 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(findings) > 0 {
		assessed = true
	}
	suppressions, _ := s.m.pg.ListTaskSuppressions(tid)
	activeSupRules := map[string]bool{}
	now := time.Now().UTC()
	for _, sup := range suppressions {
		if sup.Status == "active" && (sup.ExpiresAt == nil || sup.ExpiresAt.After(now)) {
			if sup.RuleID != "" {
				activeSupRules[strings.ToLower(sup.RuleID)] = true
			}
			if sup.CWE != "" {
				activeSupRules[strings.ToUpper(sup.CWE)] = true
			}
		}
	}

	// Build active finding CWE index
	type activeFinding struct {
		ID       int64
		Name     string
		Severity string
		CWEs     map[string]bool
	}
	var active []activeFinding
	for _, f := range findings {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored || f.Status == db.FindingFixed || f.Status == db.FindingResolved {
			continue
		}
		if activeSupRules[strings.ToLower(f.VulnClass)] {
			continue
		}
		cweSet := map[string]bool{}
		blob := f.Name + " " + f.Summary + " " + f.Evidence + " " + f.VulnClass
		for _, m := range reExtractCWE.FindAllString(blob, 10) {
			cweSet[strings.ToUpper(m)] = true
		}
		// Fallback canonical mapping from vulnclass when evidence omits CWE literal
		if len(cweSet) == 0 {
			if norm, verr := quickscan.ValidateAndNormalizeFinding(quickscan.CandidateFinding{
				VulnClass: f.VulnClass,
				Name:      f.Name,
				Severity:  f.Severity,
				Summary:   f.Summary,
				Evidence:  f.Evidence,
			}); verr == nil && norm.CWE != "" {
				cweSet[strings.ToUpper(norm.CWE)] = true
			}
		}
		active = append(active, activeFinding{
			ID:       f.ID,
			Name:     f.Name,
			Severity: f.Severity,
			CWEs:     cweSet,
		})
	}

	type controlEval struct {
		ControlID       string  `json:"control_id"`
		Title           string  `json:"title"`
		Description     string  `json:"description"`
		Status          string  `json:"status"` // pass | fail | warn
		SeverityMin     string  `json:"severity_min"`
		MatchedFindings []int64 `json:"matched_findings"`
		MatchedTitles   []string `json:"matched_titles"`
	}
	type packReport struct {
		PackID              string        `json:"pack_id"`
		Name                string        `json:"name"`
		Version             string        `json:"version"`
		Jurisdiction        string        `json:"jurisdiction"`
		SignedBy            string        `json:"signed_by"`
		Assessed            bool          `json:"assessed"`
		TotalControls       int           `json:"total_controls"`
		PassedControls      int           `json:"passed_controls"`
		FailedControls      int           `json:"failed_controls"`
		WarnControls        int           `json:"warn_controls"`
		NotAssessedControls int           `json:"not_assessed_controls"`
		ScorePct            int           `json:"score_pct"`
		Controls            []controlEval `json:"controls"`
	}

	reports := []packReport{}
	for _, p := range packs {
		if packFilter != "" && p.PackID != packFilter {
			continue
		}
		pr := packReport{
			PackID:        p.PackID,
			Name:          p.Name,
			Version:       p.Version,
			Jurisdiction:  p.Jurisdiction,
			SignedBy:      p.SignedBy,
			Assessed:      assessed,
			TotalControls: len(p.Controls),
		}
		for _, c := range p.Controls {
			if !assessed {
				pr.NotAssessedControls++
				pr.Controls = append(pr.Controls, controlEval{
					ControlID:       c.ControlID,
					Title:           c.Title,
					Description:     c.Description,
					Status:          "not_assessed",
					SeverityMin:     c.SeverityMin,
					MatchedFindings: []int64{},
					MatchedTitles:   []string{},
				})
				continue
			}
			minRank := severityRank(c.SeverityMin)
			if minRank == 0 {
				minRank = 2 // default medium
			}
			var failIDs []int64
			var failTitles []string
			var warnIDs []int64
			var warnTitles []string

			for _, af := range active {
				matched := false
				for _, wantCWE := range c.CWEs {
					u := strings.ToUpper(strings.TrimSpace(wantCWE))
					if af.CWEs[u] && !activeSupRules[u] {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				if severityRank(af.Severity) >= minRank {
					failIDs = append(failIDs, af.ID)
					failTitles = append(failTitles, fmt.Sprintf("#%d [%s] %s", af.ID, strings.ToUpper(af.Severity), af.Name))
				} else {
					warnIDs = append(warnIDs, af.ID)
					warnTitles = append(warnTitles, fmt.Sprintf("#%d [%s] %s", af.ID, strings.ToUpper(af.Severity), af.Name))
				}
			}

			status := "pass"
			matchedIDs := []int64{}
			matchedTitles := []string{}
			if len(failIDs) > 0 {
				status = "fail"
				pr.FailedControls++
				matchedIDs = failIDs
				matchedTitles = failTitles
			} else if len(warnIDs) > 0 {
				status = "warn"
				pr.WarnControls++
				matchedIDs = warnIDs
				matchedTitles = warnTitles
			} else {
				pr.PassedControls++
			}
			pr.Controls = append(pr.Controls, controlEval{
				ControlID:       c.ControlID,
				Title:           c.Title,
				Description:     c.Description,
				Status:          status,
				SeverityMin:     c.SeverityMin,
				MatchedFindings: matchedIDs,
				MatchedTitles:   matchedTitles,
			})
		}
		if !assessed {
			pr.ScorePct = 0
		} else if pr.TotalControls > 0 {
			pr.ScorePct = (pr.PassedControls * 100) / pr.TotalControls
		} else {
			pr.ScorePct = 100
		}
		reports = append(reports, pr)
	}

	resp := map[string]any{
		"ok":               true,
		"task_id":          tid,
		"assessed":         assessed,
		"active_findings":  len(active),
		"evaluated_at":     time.Now().UTC().Format(time.RFC3339),
		"framework_matrix": reports,
	}
	if strings.EqualFold(r.URL.Query().Get("sign"), "true") {
		raw, _ := json.Marshal(resp)
		if env, pubHex, serr := SignDSSE("application/vnd.malaria.compliance-report+json", raw); serr == nil {
			resp["dsse_envelope"] = env
			resp["pubkey_hex"] = pubHex
		}
	}
	writeJSON(w, 200, resp)
}

// POST /api/enterprise/tasks/{id}/import/sarif
// Imports external SARIF 2.1.0 scan results (CodeQL, Semgrep, Trivy, Bandit, Grype, etc.) into the task.
func (s *Server) enterpriseImportTaskSARIF(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID               string `json:"id"`
						Name             string `json:"name"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := decode(r, &doc); err != nil {
		writeErr(w, 400, "invalid SARIF 2.1.0 JSON: "+err.Error())
		return
	}

	var cands []quickscan.CandidateFinding
	for _, run := range doc.Runs {
		toolName := strings.TrimSpace(run.Tool.Driver.Name)
		if toolName == "" {
			toolName = "external-sarif"
		}
		ruleMap := map[string]string{}
		for _, rl := range run.Tool.Driver.Rules {
			label := rl.ShortDescription.Text
			if label == "" {
				label = rl.Name
			}
			ruleMap[rl.ID] = label
		}
		for _, res := range run.Results {
			sev := "medium"
			switch strings.ToLower(res.Level) {
			case "error":
				sev = "high"
			case "note":
				sev = "low"
			}
			uri := "imported-sarif"
			line := 0
			if len(res.Locations) > 0 {
				if u := res.Locations[0].PhysicalLocation.ArtifactLocation.URI; u != "" {
					uri = u
				}
				line = res.Locations[0].PhysicalLocation.Region.StartLine
			}
			title := ruleMap[res.RuleID]
			if title == "" {
				title = res.RuleID
			}
			if title == "" {
				title = "Imported SARIF Finding"
			}
			cwe := reExtractCWE.FindString(res.RuleID + " " + title + " " + res.Message.Text)
			cands = append(cands, quickscan.CandidateFinding{
				VulnClass:  strings.ToLower(strings.ReplaceAll(strings.TrimSpace(res.RuleID), " ", "-")),
				Name:       fmt.Sprintf("[%s] %s", toolName, title),
				Severity:   sev,
				Summary:    res.Message.Text,
				Evidence:   fmt.Sprintf("sarif_tool=%s file=%s line=%d rule=%s | %s", toolName, uri, line, res.RuleID, res.Message.Text),
				CWE:        strings.ToUpper(cwe),
				POELevel:   "L1",
				Confidence: 82,
				FilePath:   uri,
				Line:       line,
				RuleID:     res.RuleID,
				SourceTool: "sarif-import:" + toolName,
				Confirmed:  true,
			})
			if len(cands) >= 200 {
				break
			}
		}
	}

	recorded := s.persistCandidateFindings(tid, cands, "sarif-import")
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "import", "sarif.import", "success", r.RemoteAddr,
		fmt.Sprintf("Imported %d SARIF findings into task #%d (parsed=%d)", recorded, tid, len(cands)),
		map[string]any{"task_id": tid, "parsed": len(cands), "recorded": recorded})

	writeJSON(w, 200, map[string]any{
		"ok":                true,
		"task_id":           tid,
		"parsed_results":    len(cands),
		"findings_recorded": recorded,
	})
}

// POST /api/enterprise/tasks/{id}/import/sbom
// Imports CycloneDX (1.4/1.5) or SPDX (2.3) JSON SBOMs, recording component counts and embedded vulnerabilities.
func (s *Server) enterpriseImportTaskSBOM(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "finding:write") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var raw map[string]any
	if err := decode(r, &raw); err != nil {
		writeErr(w, 400, "invalid SBOM JSON: "+err.Error())
		return
	}

	format := "unknown"
	componentCount := 0
	var cands []quickscan.CandidateFinding

	if bf, _ := raw["bomFormat"].(string); strings.EqualFold(bf, "CycloneDX") {
		format = "CycloneDX"
		if comps, ok := raw["components"].([]any); ok {
			componentCount = len(comps)
		}
		if vulns, ok := raw["vulnerabilities"].([]any); ok {
			for _, v := range vulns {
				vm, ok := v.(map[string]any)
				if !ok {
					continue
				}
				vid, _ := vm["id"].(string)
				desc, _ := vm["description"].(string)
				sev := "medium"
				if ratings, ok := vm["ratings"].([]any); ok && len(ratings) > 0 {
					if rm, ok := ratings[0].(map[string]any); ok {
						if rs, _ := rm["severity"].(string); rs != "" {
							sev = strings.ToLower(rs)
						}
					}
				}
				if vid == "" {
					vid = "SBOM-VULN"
				}
				if desc == "" {
					desc = "Imported vulnerability from CycloneDX SBOM: " + vid
				}
				cands = append(cands, quickscan.CandidateFinding{
					VulnClass:  "vulnerable-dependency",
					Name:       fmt.Sprintf("[SBOM] %s", vid),
					Severity:   sev,
					Summary:    desc,
					Evidence:   fmt.Sprintf("sbom_format=CycloneDX vuln_id=%s | %s", vid, desc),
					CWE:        "CWE-1395",
					POELevel:   "L1",
					Confidence: 85,
					RuleID:     vid,
					SourceTool: "sbom-import-cyclonedx",
					Confirmed:  true,
				})
				if len(cands) >= 200 {
					break
				}
			}
		}
	} else if sv, _ := raw["spdxVersion"].(string); strings.HasPrefix(strings.ToUpper(sv), "SPDX") {
		format = sv
		if pkgs, ok := raw["packages"].([]any); ok {
			componentCount = len(pkgs)
		}
	} else {
		writeErr(w, 400, "unsupported SBOM format: expected CycloneDX (bomFormat) or SPDX (spdxVersion)")
		return
	}

	recorded := s.persistCandidateFindings(tid, cands, "sbom-import")
	_, _ = s.m.pg.AppendLedgerEntry("operator", "user", "import", "sbom.import", "success", r.RemoteAddr,
		fmt.Sprintf("Imported %s SBOM into task #%d (components=%d vulns=%d)", format, tid, componentCount, recorded),
		map[string]any{"task_id": tid, "format": format, "components": componentCount, "findings_recorded": recorded})

	writeJSON(w, 200, map[string]any{
		"ok":                true,
		"task_id":           tid,
		"format":            format,
		"components_count":  componentCount,
		"findings_recorded": recorded,
	})
}

// GET /api/enterprise/tasks/{id}/export/spdx?source_path=...
// Exports a valid SPDX 2.3 JSON SBOM document.
func (s *Server) enterpriseExportTaskSPDX(w http.ResponseWriter, r *http.Request) {
	if !s.requirePerm(w, r, "report:read") {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	sourcePath := strings.TrimSpace(r.URL.Query().Get("source_path"))
	if sourcePath != "" {
		confined, cerr := confineEnterprisePath(sourcePath)
		if cerr != nil {
			writeErr(w, 403, cerr.Error())
			return
		}
		sourcePath = confined
	}
	now := time.Now().UTC().Format(time.RFC3339)

	packages := []map[string]any{{
		"SPDXID":           fmt.Sprintf("SPDXRef-Application-Task-%d", tid),
		"name":             fmt.Sprintf("malaria-assessment-task-%d", tid),
		"versionInfo":      "1.0.0",
		"downloadLocation": "NOASSERTION",
		"filesAnalyzed":    false,
		"licenseConcluded": "NOASSERTION",
		"licenseDeclared":  "NOASSERTION",
	}}
	relationships := []map[string]string{{
		"spdxElementId":      "SPDXRef-DOCUMENT",
		"relationshipType":   "DESCRIBES",
		"relatedSpdxElement": fmt.Sprintf("SPDXRef-Application-Task-%d", tid),
	}}

	if sourcePath != "" {
		if fi, serr := os.Stat(sourcePath); serr == nil && fi.IsDir() {
			var manifests []string
			_ = filepath.WalkDir(sourcePath, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				if d.IsDir() && p != sourcePath && quickscan.IsExcludedSASTDir(d.Name()) {
					return filepath.SkipDir
				}
				if !d.IsDir() {
					if rel, rerr := filepath.Rel(sourcePath, p); rerr == nil && quickscan.IsBuildManifest(rel) {
						manifests = append(manifests, rel)
					}
				}
				return nil
			})
			deps, _ := quickscan.AuditProjectDependencies(sourcePath, manifests)
			for i, dep := range deps {
				spdxID := fmt.Sprintf("SPDXRef-Package-%d", i+1)
				purl := fmt.Sprintf("pkg:%s/%s@%s", dep.Ecosystem, dep.Name, dep.Version)
				packages = append(packages, map[string]any{
					"SPDXID":           spdxID,
					"name":             dep.Name,
					"versionInfo":      dep.Version,
					"downloadLocation": "NOASSERTION",
					"filesAnalyzed":    false,
					"licenseConcluded": "NOASSERTION",
					"licenseDeclared":  "NOASSERTION",
					"externalRefs": []map[string]string{{
						"referenceCategory": "PACKAGE-MANAGER",
						"referenceType":     "purl",
						"referenceLocator":  purl,
					}},
				})
				relationships = append(relationships, map[string]string{
					"spdxElementId":      fmt.Sprintf("SPDXRef-Application-Task-%d", tid),
					"relationshipType":   "DEPENDS_ON",
					"relatedSpdxElement": spdxID,
				})
			}
		}
	}

	spdx := map[string]any{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              fmt.Sprintf("malaria-task-%d-sbom", tid),
		"documentNamespace": fmt.Sprintf("https://malaria.ncsa.local/spdx/task-%d-%d", tid, time.Now().UTC().Unix()),
		"creationInfo": map[string]any{
			"created":  now,
			"creators": []string{"Tool: Project-Malaria-ARTEX-2.0"},
		},
		"packages":      packages,
		"relationships": relationships,
	}

	w.Header().Set("Content-Type", "application/spdx+json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="malaria_task_%d.spdx.json"`, tid))
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(spdx)
}
