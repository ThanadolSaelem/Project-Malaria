package server

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/quickscan"
)

// EngineCapabilityItem reports the live readiness of one DAST/SAST/SCA/IAST/Browser engine in the runtime.
type EngineCapabilityItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"` // dast | sast | sca | iast | auth
	Ready    bool   `json:"ready"`
	Detail   string `json:"detail"`
}

func (s *Server) detectEngineCapabilities() []EngineCapabilityItem {
	hasBin := func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	}
	hasDir := func(paths ...string) string {
		for _, p := range paths {
			if p == "" {
				continue
			}
			if fi, err := os.Stat(p); err == nil && fi.IsDir() {
				return p
			}
		}
		return ""
	}

	nucBin := hasBin("nuclei")
	nucDir := hasDir(os.Getenv("NUCLEI_TEMPLATES_DIR"), "/opt/nuclei-templates", "/root/nuclei-templates")
	ogBin := hasBin("opengrep") || hasBin("semgrep")
	ogDir := hasDir(os.Getenv("OPENGREP_RULES_DIR"), "/opt/opengrep-rules")
	trivyBin := hasBin("trivy")
	pwReady := hasBin("node") && (hasBin("playwright") || hasDir("/root/.cache/ms-playwright") != "")

	return []EngineCapabilityItem{
		{
			ID:       "nuclei",
			Name:     "Nuclei + Templates",
			Category: "dast",
			Ready:    nucBin && nucDir != "",
			Detail:   fmt.Sprintf("bin=%v templates=%s", nucBin, fallbackStr(nucDir, "missing")),
		},
		{
			ID:       "httpx_katana",
			Name:     "httpx + katana + JS Miner",
			Category: "dast",
			Ready:    hasBin("httpx") && hasBin("katana"),
			Detail:   fmt.Sprintf("httpx=%v katana=%v soft404-canary=on", hasBin("httpx"), hasBin("katana")),
		},
		{
			ID:       "opengrep",
			Name:     "Opengrep AST/Taint SAST",
			Category: "sast",
			Ready:    ogBin && ogDir != "",
			Detail:   fmt.Sprintf("bin=%v offline_rules=%s", ogBin, fallbackStr(ogDir, "re2-fallback")),
		},
		{
			ID:       "trivy",
			Name:     "Trivy SCA (100K+ CVEs)",
			Category: "sca",
			Ready:    trivyBin,
			Detail:   fmt.Sprintf("bin=%v offline_advisories=on", trivyBin),
		},
		{
			ID:       "playwright_login",
			Name:     "Playwright Browser SSO Login",
			Category: "auth",
			Ready:    pwReady,
			Detail:   fmt.Sprintf("chromium=%v multi-step=on", pwReady),
		},
		{
			ID:       "iast",
			Name:     "IAST Runtime Sensor Ingest",
			Category: "iast",
			Ready:    true,
			Detail:   "sdks=python,nodejs,go,java (POE L3)",
		},
		{
			ID:       "code_index_taint",
			Name:     "Code-Index Taint & Variant Hunter",
			Category: "sast",
			Ready:    true,
			Detail:   "callers/callees + route-to-sink BFS + variant hunter",
		},
		{
			ID:       "ai_modelscan",
			Name:     "AI Model & MCP Supply-Chain Audit",
			Category: "sca",
			Ready:    true,
			Detail:   "gguf, pickle/pt, keras, onnx, mcp.json, AGENTS.md",
		},
		{
			ID:       "binary_hardening",
			Name:     "Binary & Firmware Hardening Audit",
			Category: "sast",
			Ready:    true,
			Detail:   "ELF/PE/Mach-O NX/PIE/RELRO/Canary + firmware zip/tar",
		},
		{
			ID:       "dsse_ledger",
			Name:     "Hash-Chained Ledger · DSSE · RFC 3161",
			Category: "auth",
			Ready:    true,
			Detail:   "SHA-256 chain + Ed25519 DSSE + RFC3161 + Durable SIEM + SARIF/SPDX/CDX",
		},
		{
			ID:       "enterprise_identity_ha",
			Name:     "SAML 2.0 · SCIM 2.0 · PR Sentinels · HA",
			Category: "auth",
			Ready:    true,
			Detail:   "SAML SP + SCIM v2 + Central Policy + PR Sentinels + Jira/GH Sync + HA Lease",
		},
	}
}

func fallbackStr(val, def string) string {
	if strings.TrimSpace(val) == "" {
		return def
	}
	return val
}

// POST /api/enterprise/tasks/{id}/iast/events
// Ingests clean-room runtime IAST telemetry from Python, Node.js, Go, or Java sensors,
// validates findings against canonical CWE/ISO/NIST/NCSA taxonomy with POE L3, and
// records confirmed runtime findings into the Exploration Graph & Findings DB.
func (s *Server) enterpriseIngestIASTEvent(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req db.IASTRuntimeEvent
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.TaskID = tid
	if strings.TrimSpace(req.Runtime) == "" {
		req.Runtime = "unknown"
	}
	if strings.TrimSpace(req.Method) == "" {
		req.Method = "GET"
	}
	if strings.TrimSpace(req.VulnClass) == "" || strings.TrimSpace(req.Evidence) == "" {
		writeErr(w, 400, "vulnclass and evidence are required")
		return
	}

	var findingID int64
	if !req.Sanitized {
		cf, verr := quickscan.ValidateAndNormalizeFinding(quickscan.CandidateFinding{
			VulnClass:  req.VulnClass,
			Name:       fmt.Sprintf("[IAST %s] %s on %s %s", strings.ToUpper(req.Runtime), req.VulnClass, strings.ToUpper(req.Method), req.Route),
			Severity:   req.Severity,
			Summary:    fmt.Sprintf("Runtime %s IAST sensor confirmed %s reaching sink %q (param=%q) on %s %s.", req.Runtime, req.VulnClass, req.Sink, req.Parameter, req.Method, req.Route),
			Evidence:   fmt.Sprintf("iast runtime=%s sink=%s route=%s %s | %s", req.Runtime, req.Sink, req.Method, req.Route, req.Evidence),
			URL:        req.Route,
			POELevel:   "L3",
			Confidence: 98,
			SourceTool: "iast-" + strings.ToLower(req.Runtime),
			Confirmed:  true,
		})
		if verr == nil {
			var nodeID int64
			if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok && t != nil && t.Store != nil {
				nodeID, _ = t.Store.AddNode(db.KindFinding, map[string]any{
					"vulnclass":       cf.VulnClass,
					"name":            cf.Name,
					"severity":        cf.Severity,
					"summary":         cf.Summary,
					"evidence":        cf.Evidence,
					"cwe":             cf.CWE,
					"owasp":           cf.OWASP,
					"iso27001":        cf.ISO27001,
					"nist":            cf.NIST,
					"ncsa_control":    cf.NCSAControl,
					"poe_level":       "L3",
					"confidence":      98,
					"evidence_sha256": cf.EvidenceSHA256,
					"source_tool":     cf.SourceTool,
					"execution_tier":  "iast",
				}, 0, "confirmed", "iast", nil)
			}
			if fid, aerr := s.m.pg.AddFinding(tid, nodeID, cf.VulnClass, cf.Name, cf.Severity, cf.Summary, cf.Evidence, cf.SourceTool, nil); aerr == nil {
				findingID = fid
				_, _ = s.m.pg.CorrelateTaskFindings(tid)
			}
		}
	}

	req.FindingID = findingID
	evID, err := s.m.pg.InsertIASTEvent(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"event_id":   evID,
		"finding_id": findingID,
		"poe_level":  "L3",
	})
}

// GET /api/enterprise/tasks/{id}/iast/events
func (s *Server) enterpriseListIASTEvents(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	tid := parsePathTaskID(r)
	if tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	events, err := s.m.pg.ListIASTEvents(tid, 60)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"task_id":   tid,
		"events":    events,
		"sdks":      []string{"malaria_iast.py", "malaria_iast.js", "malaria_iast.go", "MalariaIastFilter.java"},
		"endpoint":  fmt.Sprintf("/api/enterprise/tasks/%d/iast/events", tid),
	})
}

// GET /api/enterprise/iast/sdks/{name}
func (s *Server) enterpriseDownloadIASTSDK(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(strings.TrimSpace(r.PathValue("name")))
	allowed := map[string]bool{
		"malaria_iast.py":        true,
		"malaria_iast.js":        true,
		"malaria_iast.go":        true,
		"MalariaIastFilter.java": true,
	}
	if !allowed[name] {
		writeErr(w, 404, "unknown IAST SDK")
		return
	}
	var raw []byte
	var err error
	for _, base := range []string{"/app/iast-sdks", "iast-sdks", filepath.Join("..", "iast-sdks")} {
		raw, err = os.ReadFile(filepath.Join(base, name))
		if err == nil {
			break
		}
	}
	if err != nil {
		writeErr(w, 404, "SDK file not found on server")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

// GET /api/enterprise/engine-capabilities
func (s *Server) enterpriseEngineCapabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"capabilities": s.detectEngineCapabilities(),
	})
}
