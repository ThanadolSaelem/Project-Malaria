package quickscan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestResolveGatePlanMatrix(t *testing.T) {
	t.Run("full_adaptive_runs_all_6_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})
		if len(plan) != 6 {
			t.Fatalf("expected 6 gates, got %d", len(plan))
		}
		if plan[0].ID != GateReachability || plan[5].ID != GateAccessControl {
			t.Fatalf("unexpected order: %+v", plan)
		}
	})

	t.Run("explore_only_runs_explore_phase_only", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "explore_only", TemplateID: "owasp_wstg_v42"})
		for _, g := range plan {
			if g.Phase != "explore" {
				t.Fatalf("explore_only included non-explore gate %s (%s)", g.ID, g.Phase)
			}
		}
		if len(plan) != 3 {
			t.Fatalf("expected 3 explore gates (G1..G3), got %d", len(plan))
		}
	})

	t.Run("test_only_skips_recon_and_runs_test_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "test_only", TemplateID: "owasp_top10_2021"})
		if len(plan) != 3 {
			t.Fatalf("expected 3 test gates (G4..G6), got %d", len(plan))
		}
		for _, g := range plan {
			if g.Phase != "test" {
				t.Fatalf("test_only included non-test gate %s", g.ID)
			}
		}
	})

	t.Run("retest_runs_gate_r_only", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "retest"})
		if len(plan) != 1 || plan[0].ID != GateRetest {
			t.Fatalf("expected [GR], got %+v", plan)
		}
	})

	t.Run("retry_failed_selects_only_failed_gates", func(t *testing.T) {
		prev := []db.QuickGateResult{
			{GateID: GateReachability, Outcome: OutcomePassed},
			{GateID: GateDiscovery, Outcome: OutcomePassedAIRefined},
			{GateID: GateConfigHygiene, Outcome: OutcomeFailedWAF},
			{GateID: GateInputSurface, Outcome: OutcomeFailedTool},
			{GateID: GateAccessControl, Outcome: OutcomePassed},
		}
		plan := ResolveGatePlan(PlanRequest{Operation: "retry_failed", PreviousResults: prev})
		if len(plan) != 2 || plan[0].ID != GateConfigHygiene || plan[1].ID != GateInputSurface {
			t.Fatalf("expected [G4, G5], got %+v", plan)
		}
	})

	t.Run("owasp_api_2023_tailored_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "owasp_api_2023"})
		if len(plan) != 5 {
			t.Fatalf("expected 5 gates for owasp_api_2023, got %d", len(plan))
		}
	})
}

func TestExecutePipelineCleanPassZeroAI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>Portal</title></head><body><a href="/about">About</a><a href="/api/me">Me</a></body></html>`))
		case "/api/me", "/admin", "/api/admin":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	aiCalls := 0
	intentsCreated := 0
	st := &RunState{TaskID: 1, TargetURL: srv.URL, HTTPClient: srv.Client()}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		CreateGateIntent: func(_ context.Context, _ GateSpec) (int64, error) {
			intentsCreated++
			return int64(100 + intentsCreated), nil
		},
		RunAI: func(_ context.Context, _ GateSpec, _ string, _ LogicOutput, _ int64) (string, int, string, bool, error) {
			aiCalls++
			return "ok", 0, "glm-small", true, nil
		},
	})

	if rep.GateStatus != "ready" || rep.ExitCode != "Success" {
		t.Fatalf("expected ready/Success, got %s/%s (%s)", rep.GateStatus, rep.ExitCode, rep.ExitReason)
	}
	if rep.PassedCount != 6 || rep.FailedCount != 0 {
		t.Fatalf("expected 6 passed / 0 failed, got %d / %d", rep.PassedCount, rep.FailedCount)
	}
	if aiCalls != 0 {
		t.Fatalf("expected 0 AI calls on clean logic pass, got %d", aiCalls)
	}
	if intentsCreated != 6 {
		t.Fatalf("expected 6 Exploration Graph intents created, got %d", intentsCreated)
	}
}

func TestExecutePipelineWAFGracefulDegradation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" || r.URL.Path == "/api/me" || r.URL.Path == "/api/admin" {
			w.Header().Set("CF-RAY", "abc123")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Attention Required! | Cloudflare — Access denied"))
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>App</title></head><body><a href="/admin">Admin</a></body></html>`))
	}))
	defer srv.Close()

	var aiStages []string
	var finishedStates = map[string]string{}
	st := &RunState{TaskID: 2, TargetURL: srv.URL, HTTPClient: srv.Client()}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		CreateGateIntent: func(_ context.Context, spec GateSpec) (int64, error) {
			return int64(len(spec.ID)*100 + int(spec.ID[1])), nil
		},
		FinishGateIntent: func(_ context.Context, _ int64, state string, meta map[string]any) error {
			finishedStates[meta["gate_id"].(string)] = state
			return nil
		},
		RunAI: func(_ context.Context, spec GateSpec, stage string, _ LogicOutput, _ int64) (string, int, string, bool, error) {
			aiStages = append(aiStages, spec.ID+":"+stage)
			// Simulate Quick AI ALSO failing to bypass WAF on G6
			return "", 0, "glm-small-local", false, errors.New("still 403 behind WAF")
		},
	})

	if rep.GateStatus != "ready_incomplete" || rep.ExitCode != "WAFBlocked" {
		t.Fatalf("expected ready_incomplete/WAFBlocked, got %s/%s (%s)", rep.GateStatus, rep.ExitCode, rep.ExitReason)
	}
	if finishedStates[GateAccessControl] != "blocked" {
		t.Fatalf("expected G6 intent state=blocked, got %q", finishedStates[GateAccessControl])
	}
	if rep.PassedCount < 4 {
		t.Fatalf("expected other gates to still pass cleanly, got passed=%d failed=%d", rep.PassedCount, rep.FailedCount)
	}
	if len(aiStages) == 0 || !strings.Contains(strings.Join(aiStages, ","), "G6:ai_fallback") {
		t.Fatalf("expected G6:ai_fallback attempt before degrading, got %v", aiStages)
	}
}

func TestExecutePipelineG1UnreachableShortCircuits(t *testing.T) {
	st := &RunState{
		TaskID:     3,
		TargetURL:  "http://127.0.0.1:1",
		HTTPClient: NewDefaultHTTPClient(200 * time.Millisecond),
	}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		PerGateTimeout: 500 * time.Millisecond,
	})
	if !rep.ShortCircuit {
		t.Fatalf("expected short-circuit when G1 target is completely unreachable")
	}
	if rep.Results[0].Outcome != OutcomeFailedUnreach {
		t.Fatalf("expected G1 failed_unreachable, got %s", rep.Results[0].Outcome)
	}
	if rep.SkippedCount != 5 {
		t.Fatalf("expected remaining 5 gates skipped, got %d", rep.SkippedCount)
	}
}

func TestValidateAndNormalizeFindingSchema(t *testing.T) {
	// Valid finding should be enriched with canonical CWE & OWASP metadata.
	f, err := ValidateAndNormalizeFinding(CandidateFinding{
		VulnClass: "CORS Misconfiguration",
		Name:      "Wildcard Origin With Credentials",
		Severity:  "MED",
		Summary:   "Server reflects arbitrary Origin header alongside Access-Control-Allow-Credentials: true.",
		Evidence:  "GET /api/me -> ACAO: * | ACAC: true",
		URL:       "https://app.example.test/api/me",
	})
	if err != nil {
		t.Fatalf("expected valid finding, got error: %v", err)
	}
	if f.Severity != "medium" {
		t.Fatalf("expected normalized severity=medium, got %q", f.Severity)
	}
	if f.CWE != "CWE-942" || !strings.Contains(f.Evidence, "CWE-942") {
		t.Fatalf("expected CWE-942 enrichment, got cwe=%q ev=%q", f.CWE, f.Evidence)
	}

	// Placeholder/hallucinated evidence must be rejected.
	if _, err := ValidateAndNormalizeFinding(CandidateFinding{
		Name:     "Fake Finding",
		Summary:  "Some long summary without real proof.",
		Evidence: "TBD",
	}); err == nil {
		t.Fatalf("expected placeholder evidence to be rejected by schema validator")
	}
}

func TestBundleParsersAndLoginSequence(t *testing.T) {
	tmp := t.TempDir()
	openapiPath := filepath.Join(tmp, "openapi.json")
	_ = os.WriteFile(openapiPath, []byte(`{
		"openapi": "3.0.0",
		"paths": {
			"/api/health": {"get": {}},
			"/api/admin/users/{id}": {"get": {"security": [{"bearerAuth": []}]}},
			"/logout": {"post": {}}
		}
	}`), 0o600)

	postmanPath := filepath.Join(tmp, "postman.json")
	_ = os.WriteFile(postmanPath, []byte(`{
		"item": [{
			"name": "Profile",
			"request": {
				"url": {"raw": "{{baseUrl}}/api/profile"},
				"header": [{"key": "X-API-Key", "value": "demo-key-123"}]
			}
		}]
	}`), 0o600)

	harPath := filepath.Join(tmp, "explore.har")
	_ = os.WriteFile(harPath, []byte(`{
		"log": {"entries": [
			{"request": {"url": "https://target.test/dashboard"}},
			{"request": {"url": "https://target.test/logout"}}
		]}
	}`), 0o600)

	bundle := &db.ScanContextBundle{
		AuthType:          "login_sequence",
		OpenAPIPath:       openapiPath,
		PostmanPath:       postmanPath,
		ManualExplorePath: harPath,
		ExcludePaths:      []string{"/logout"},
		RateLimitRPS:      8,
	}
	inputs := LoadBundleInputs(bundle, "https://target.test")
	if len(inputs.SeedURLs) < 3 {
		t.Fatalf("expected >=3 seed URLs from OpenAPI+Postman+HAR, got %v", inputs.SeedURLs)
	}
	for _, u := range inputs.SeedURLs {
		if strings.Contains(u, "/logout") {
			t.Fatalf("excluded /logout should not appear in SeedURLs: %v", inputs.SeedURLs)
		}
	}
	if inputs.Headers["X-API-Key"] != "demo-key-123" {
		t.Fatalf("expected Postman X-API-Key header, got %v", inputs.Headers)
	}

	// Verify deterministic LoginSequence replay against mock auth server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" && r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc999"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"access_token":"tok-xyz-123"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	hdrs, reqs, _, err := ExecuteLoginSequence(context.Background(), srv.Client(), srv.URL, map[string]any{
		"login_url":       "/api/login",
		"username":        "tester",
		"password":        "pass1234",
		"token_json_path": "data.access_token",
	})
	if err != nil {
		t.Fatalf("expected LoginSequence success, got error: %v", err)
	}
	if reqs != 1 || hdrs["Authorization"] != "Bearer tok-xyz-123" || !strings.Contains(hdrs["Cookie"], "sid=abc999") {
		t.Fatalf("unexpected LoginSequence result: reqs=%d hdrs=%v", reqs, hdrs)
	}
}

func TestExternalToolParsers(t *testing.T) {
	hx := ParseHTTPXJSON([]byte(`{"url":"https://app.test","status_code":200,"title":"Demo","webserver":"nginx","tech":["React","Express"]}` + "\n"))
	if len(hx) != 1 || hx[0].WebServer != "nginx" || len(hx[0].Tech) != 2 {
		t.Fatalf("unexpected httpx parse: %+v", hx)
	}

	kt := ParseKatanaJSONL([]byte(`{"request":{"endpoint":"https://app.test/api/v1/items"}}`+"\n"+`{"request":{"endpoint":"https://other.test/bad"}}`+"\n"+`{"request":{"endpoint":"https://app.test/logout"}}`+"\n"), "app.test", []string{"/logout"})
	if len(kt) != 1 || kt[0] != "https://app.test/api/v1/items" {
		t.Fatalf("unexpected katana parse: %v", kt)
	}

	nuc := ParseNucleiJSONL([]byte(`{"template-id":"cors-misconfig","matched-at":"https://app.test/api","info":{"name":"Permissive CORS","severity":"medium","description":"Reflects arbitrary origin","classification":{"cwe-id":["CWE-942"]}}}` + "\n"))
	if len(nuc) != 1 || nuc[0].CWE != "CWE-942" || nuc[0].SourceTool != "nuclei" {
		t.Fatalf("unexpected nuclei parse: %+v", nuc)
	}

	sg := ParseSemgrepJSON([]byte(`{"results":[{"check_id":"python.sql-injection","path":"/repo/app.py","start":{"line":42},"extra":{"message":"Unsanitized SQL query","severity":"ERROR","lines":"cur.execute(f'SELECT * FROM u WHERE id={uid}')","metadata":{"cwe":["CWE-89"]}}}]}`), "/repo", "opengrep")
	if len(sg) != 1 || sg[0].FilePath != "app.py" || sg[0].Line != 42 || !sg[0].Confirmed {
		t.Fatalf("unexpected semgrep/opengrep parse: %+v", sg)
	}
}

func TestExecuteSASTFiveStagePipeline(t *testing.T) {
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module demo\ngo 1.22\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "app.py"), []byte(
		"import subprocess\n"+
			"AWS_KEY = 'AKIA1234567890ABCDEF'\n"+
			"def run_user(cmd):\n"+
			"    subprocess.run(cmd, shell=True)\n"+
			"def get_user(cur, uid):\n"+
			"    cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n",
	), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM python:3.12\nUSER root\n"), 0o600)
	// Excluded vendor directory that must be skipped by S2
	_ = os.MkdirAll(filepath.Join(repo, "node_modules", "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "node_modules", "pkg", "bad.js"), []byte("eval(userInput)\n"), 0o600)

	plan := ResolveGatePlan(PlanRequest{Operation: "sast"})
	if len(plan) != 5 || plan[0].ID != GateSASTDiscovery || plan[4].ID != GateSASTConsolidate {
		t.Fatalf("expected 5 SAST gates S1..S5, got %+v", plan)
	}

	st := &RunState{
		TaskID:               99,
		ScanKind:             "sast",
		SourcePath:           repo,
		DisableExternalTools: true,
	}
	var recorded []CandidateFinding
	var lastTel db.ScanTelemetry
	ifaCalled := false

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		RecordFinding: func(_ context.Context, _ int64, f CandidateFinding) error {
			recorded = append(recorded, f)
			return nil
		},
		SaveTelemetry: func(tel db.ScanTelemetry) error {
			lastTel = tel
			return nil
		},
		RunAI: func(_ context.Context, spec GateSpec, stage string, logicOut LogicOutput, _ int64) (string, int, string, bool, error) {
			if spec.ID == GateSASTIFAVerify && stage == "ai_refine" {
				ifaCalled = true
				return "AI IFA verified SQLi and OS command injection candidates", 2, "qwen3.5-9b", true, nil
			}
			return "ok", 0, "qwen3.5-9b", true, nil
		},
	})

	if rep.GateStatus != "ready" || rep.ExitCode != "Success" {
		t.Fatalf("expected ready/Success, got %s/%s (%s)", rep.GateStatus, rep.ExitCode, rep.ExitReason)
	}
	if !ifaCalled {
		t.Fatalf("expected Gate S4 AI IFA verifier to be invoked on ambiguous SAST candidates")
	}
	if len(recorded) == 0 {
		t.Fatalf("expected at least 1 deterministic high-confidence SAST finding (hardcoded AWS key)")
	}
	for _, f := range recorded {
		if strings.Contains(f.FilePath, "node_modules") {
			t.Fatalf("excluded node_modules file should not produce findings: %+v", f)
		}
	}
	if lastTel.ScanKind != "sast" || lastTel.FilesScanned < 2 || lastTel.FilesSkipped < 1 {
		t.Fatalf("unexpected SAST telemetry: %+v", lastTel)
	}
}

func TestSoft404CanarySuppressesSPAFalsePositives(t *testing.T) {
	// SPA catch-all returns HTTP 200 index.html for EVERY path (the #1 cause of false positives in legacy DAST).
	spaHTML := `<!doctype html><html><head><title>Gov Portal SPA</title></head><body><div id="root">Loading...</div></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(spaHTML))
	}))
	defer srv.Close()

	st := &RunState{TaskID: 201, TargetURL: srv.URL, HTTPClient: srv.Client(), DisableExternalTools: true}
	exp := AuditSignedExposures(context.Background(), st)
	if len(exp) != 0 {
		t.Fatalf("expected 0 false-positive exposures on SPA catch-all, got %+v", exp)
	}
	if st.Soft404 == nil || !st.Soft404.Calibrated || st.Soft404Suppressed < 4 {
		t.Fatalf("expected Soft-404 canary calibrated and >=4 suppressed, got cal=%v supp=%d", st.Soft404, st.Soft404Suppressed)
	}

	g6 := runGate6AccessControl(context.Background(), st)
	if len(g6.Findings) != 0 {
		t.Fatalf("expected Gate G6 to suppress SPA HTTP-200 catch-all on /admin, got %+v", g6.Findings)
	}
}

func TestActiveCORSReflectionSignedExposuresAndJSMiner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if orig := r.Header.Get("Origin"); orig != "" {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Target</title></head><body><script src="/static/app.js"></script></body></html>`))
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`const ep = "/api/internal/export"; const key = "AKIA9988776655443322";`))
		case "/.git/HEAD":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})
	st := &RunState{TaskID: 202, TargetURL: srv.URL, HTTPClient: srv.Client(), DisableExternalTools: true}
	var recorded []CandidateFinding
	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		RecordFinding: func(_ context.Context, _ int64, f CandidateFinding) error {
			recorded = append(recorded, f)
			return nil
		},
	})

	var sawCORS, sawGit, sawJSSecret bool
	for _, f := range recorded {
		if f.EvidenceSHA256 == "" || f.NCSAControl == "" || f.ISO27001 == "" {
			t.Fatalf("expected SHA256 + ISO27001 + NCSA compliance refs on every finding, got %+v", f)
		}
		if f.CWE == "CWE-942" && f.Severity == "high" && f.POELevel == "L2" {
			sawCORS = true
		}
		if f.CWE == "CWE-538" && strings.Contains(f.URL, "/.git/HEAD") {
			sawGit = true
		}
		if f.CWE == "CWE-798" && strings.Contains(f.URL, "/static/app.js") {
			sawJSSecret = true
		}
	}
	if !sawCORS || !sawGit || !sawJSSecret {
		t.Fatalf("expected CORS=%v, Git=%v, JSSecret=%v (all findings=%+v)", sawCORS, sawGit, sawJSSecret, recorded)
	}
	if rep.Telemetry.TrustScore < 85 || !strings.Contains(rep.Telemetry.AssuranceLevel, "High") {
		t.Fatalf("expected High Audit-Ready trust score >=85, got %d (%s)", rep.Telemetry.TrustScore, rep.Telemetry.AssuranceLevel)
	}
}

func TestSCADependencyAuditAndOfflineAdvisories(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"lodash":"4.17.15","express":"*"}}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("pyyaml==5.3.1\nrequests==2.32.3\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\ngo 1.22\nrequire golang.org/x/net v0.20.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM python:latest\nUSER app\n"), 0o600)

	deps, rawFindings := AuditProjectDependencies(dir, []string{"package.json", "requirements.txt", "go.mod", "Dockerfile"})
	if len(deps) < 5 {
		t.Fatalf("expected >=5 SBOM dependencies, got %d", len(deps))
	}
	var cves, unpinned int
	for _, rf := range rawFindings {
		f, err := ValidateAndNormalizeFinding(rf)
		if err != nil {
			t.Fatalf("SCA finding failed schema validation: %v", err)
		}
		if f.CWE == "CWE-1104" {
			cves++
		}
		if f.CWE == "CWE-1357" {
			unpinned++
		}
		if !strings.Contains(f.NCSAControl, "NCSA-SupplyChain") {
			t.Fatalf("expected NCSA-SupplyChain control mapping, got %q", f.NCSAControl)
		}
	}
	if cves < 3 || unpinned < 2 {
		t.Fatalf("expected >=3 offline CVE findings and >=2 unpinned dependency findings, got cves=%d unpinned=%d", cves, unpinned)
	}
}

func TestParseTrivyJSONAndBrowserLoginOutput(t *testing.T) {
	trivyRaw := []byte(`{
		"Results": [{
			"Target": "package-lock.json",
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2024-99999",
				"PkgName": "lodash",
				"InstalledVersion": "4.17.19",
				"FixedVersion": "4.17.21",
				"Severity": "HIGH",
				"Title": "Prototype Pollution",
				"Description": "Transitive prototype pollution in lodash",
				"CweIDs": ["CWE-1321"]
			}],
			"Misconfigurations": [{
				"ID": "DS002",
				"Title": "Image user should not be root",
				"Description": "Container runs as root user",
				"Severity": "HIGH",
				"Status": "FAIL",
				"Resolution": "Add USER nonroot"
			}]
		}]
	}`)
	findings, vcnt := ParseTrivyJSON(trivyRaw)
	if vcnt != 1 || len(findings) != 2 {
		t.Fatalf("expected 1 vuln and 2 total Trivy findings, got vcnt=%d len=%d", vcnt, len(findings))
	}
	if findings[0].SourceTool != "trivy" || findings[0].POELevel != "L2" || findings[0].EvidenceSHA256 == "" {
		t.Fatalf("unexpected Trivy finding metadata: %+v", findings[0])
	}

	hdrs, det, err := ParseBrowserLoginOutput([]byte(`{"ok":true,"final_url":"https://sso.gov.test/dashboard","cookie_count":2,"token_source":"access_token","headers":{"Cookie":"JSESSIONID=xyz","Authorization":"Bearer eyJabc"}}`))
	if err != nil || hdrs["Cookie"] != "JSESSIONID=xyz" || !strings.Contains(det, "Playwright browser login succeeded") {
		t.Fatalf("unexpected browser login parse: hdrs=%v det=%q err=%v", hdrs, det, err)
	}
	if _, _, err := ParseBrowserLoginOutput([]byte(`{"ok":false,"error":"MFA challenge required"}`)); err == nil {
		t.Fatalf("expected failed browser login to return error")
	}
}

func TestParseAndGroundDirectiveAntiHallucination(t *testing.T) {
	// 1) Valid Thai natural-language directive with inline excludes, Bearer token, and specific gates.
	msg := "ช่วยตรวจเว็บ https://portal.gov.th ห้ามแตะ /logout และใช้ Authorization Bearer tok_real_123 เฉพาะ G1 กับ G4"
	llmJSON := `{"scan_kind":"dast","operation":"full","target_url":"https://portal.gov.th","template_id":"owasp_top10_2021","quick_gates":["G1","G4","FAKE"],"exclude_paths":["/logout","/hallucinated"],"auth_headers":{"Authorization":"Bearer tok_real_123","X-Fake":"invented_secret"},"notes":"Check headers only"}`
	assigned, err := ParseAndGroundDirective(llmJSON, msg, "", []string{"https://portal.gov.th"}, "adaptive_hunter", "full")
	if err != nil {
		t.Fatalf("expected clean parse, got err=%v", err)
	}
	if assigned.TargetURL != "https://portal.gov.th" || assigned.TemplateID != "owasp_top10_2021" {
		t.Fatalf("unexpected target/template: %+v", assigned)
	}
	if len(assigned.QuickGates) != 2 || assigned.QuickGates[0] != "G1" || assigned.QuickGates[1] != "G4" {
		t.Fatalf("expected grounded gates [G1 G4], got %v", assigned.QuickGates)
	}
	if len(assigned.ExcludePaths) != 1 || assigned.ExcludePaths[0] != "/logout" {
		t.Fatalf("expected hallucinated exclude stripped, got %v", assigned.ExcludePaths)
	}
	if assigned.AuthHeaders["Authorization"] != "Bearer tok_real_123" || assigned.AuthHeaders["X-Fake"] != "" {
		t.Fatalf("expected grounded Authorization only, got %v", assigned.AuthHeaders)
	}

	// 2) Hallucinated target URL from LLM must be replaced with real fallback target.
	badLLM := `{"scan_kind":"dast","operation":"full","target_url":"https://hallucinated.invalid"}`
	grounded, err := ParseAndGroundDirective(badLLM, "สแกน 10.255.250.102", "", []string{"10.255.250.102"}, "owasp_wstg_v42", "full")
	if err != nil {
		t.Fatalf("expected parse ok, got %v", err)
	}
	if grounded.TargetURL != "10.255.250.102" {
		t.Fatalf("expected hallucinated target replaced with 10.255.250.102, got %q", grounded.TargetURL)
	}

	// 3) SAST natural-language directive with attached workspace folder.
	sastLLM := `{"scan_kind":"sast","operation":"sast","source_path":"/workspace/task-repo"}`
	sastAssigned, err := ParseAndGroundDirective(sastLLM, "รัน SAST ตรวจโค้ดโฟลเดอร์นี้", "/workspace/task-repo", nil, "adaptive_hunter", "full")
	if err != nil || sastAssigned.ScanKind != "sast" || sastAssigned.Operation != "sast" || sastAssigned.SourcePath != "/workspace/task-repo" {
		t.Fatalf("unexpected SAST assignment: %+v err=%v", sastAssigned, err)
	}
}

func TestSPAFullPipelineDiscoveryExposuresAndAIEscalation(t *testing.T) {
	// Realistic Angular SPA mock server (mirrors Juice Shop structure: >200KB main.js,
	// SPA catch-all soft-404, /ftp directory listing, /metrics, /api-docs, /rest/admin/application-configuration,
	// and wildcard CORS JSON API).
	spaShell := `<!doctype html><html><head><title>Mock SPA Shop</title></head><body><app-root></app-root><script src="main.js"></script></body></html>`
	bigJS := strings.Repeat("// angular framework runtime padding\n", 5000) + // ~185KB padding past old 128KB cap!
		`const endpoints = ["rest/user/login", "rest/products/search", "/api/Products", "/rest/admin/application-configuration", "/api/Feedbacks"];`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(spaShell))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /ftp\n"))
		case "/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(bigJS))
		case "/ftp":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>listing directory /ftp</title></head><body><h1>listing directory /ftp</h1><ul id="files"><li><a href="/ftp/acquisitions.md">acquisitions.md</a></li></ul></body></html>`))
		case "/metrics":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("# HELP process_cpu_seconds_total Total CPU\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 4.2\n"))
		case "/api-docs":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div></body></html>`))
		case "/rest/admin/application-configuration":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			_, _ = w.Write([]byte(`{"config":{"version":"17.0.0","application":{"name":"Mock Shop"}}}`))
		case "/api/Products", "/api/Feedbacks":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			_, _ = w.Write([]byte(`{"status":"success","data":[{"id":1,"name":"Apple"}]}`))
		default:
			// Catch-all SPA fallback returning HTTP 200 index.html (Soft-404!)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(spaShell))
		}
	}))
	defer srv.Close()

	st := &RunState{
		TaskID:               99,
		ScanKind:             "dast",
		TargetURL:            srv.URL,
		TemplateID:           "owasp_wstg_v42",
		DisableExternalTools: true, // test deterministic Go + AI escalation cleanly offline
		HTTPClient:           srv.Client(),
	}

	var recorded []CandidateFinding
	var aiGates []string
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "owasp_wstg_v42"})
	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		RecordFinding: func(_ context.Context, _ int64, f CandidateFinding) error {
			recorded = append(recorded, f)
			return nil
		},
		RunAI: func(_ context.Context, spec GateSpec, _ string, logicOut LogicOutput, _ int64) (string, int, string, bool, error) {
			aiGates = append(aiGates, spec.ID)
			return "AI verified " + spec.ID, 0, "qwen3.5-9b", true, nil
		},
	})

	if !st.IsSPA {
		t.Fatalf("expected SPA detection to be true")
	}
	if len(st.DiscoveredAPIs) < 3 {
		t.Fatalf("expected >200KB JS bundle miner to extract >=3 SPA API routes, got %d: %v", len(st.DiscoveredAPIs), st.DiscoveredAPIs)
	}
	if rep.AIUsedCount < 2 {
		t.Fatalf("expected SPA gates (G3/G5/G6) to escalate to Quick AI at least twice, got ai_used=%d (gates=%v)", rep.AIUsedCount, aiGates)
	}
	names := make([]string, 0, len(recorded))
	for _, f := range recorded {
		names = append(names, f.Name)
	}
	joined := strings.Join(names, " | ")
	for _, want := range []string{"Directory Listing", "Prometheus Metrics", "API Documentation", "Application Configuration", "Wildcard CORS"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected finding containing %q, got findings: %s", want, joined)
		}
	}
	if st.Soft404Suppressed < 4 {
		t.Fatalf("expected Soft-404 Canary to suppress catch-all SPA responses (>=4), got %d", st.Soft404Suppressed)
	}
}

func TestUnlimitedGateWithAIWatchdogLoopAdvance(t *testing.T) {
	// Simulate a slow/hanging endpoint on Gate G2 (/robots.txt stalls until gateCtx cancelled)
	// while Gate G1 and Gate G3 respond cleanly, verifying that:
	// 1) Unlimited mode (PerGateTimeout: 0) does NOT kill the gate prematurely,
	// 2) AI Watchdog runs periodically, receives live progress telemetry, first says "continue",
	//    then detects stall/loop and says "advance",
	// 3) Pipeline cleanly advances to Gate G3 without failing or leaking goroutines (checked with -race!).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			// Simulate a hung endpoint that blocks until request context is cancelled by AI Watchdog
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Watchdog Test</title></head><body><a href="/about">About</a></body></html>`))
		}
	}))
	defer srv.Close()

	st := &RunState{
		TaskID:               101,
		ScanKind:             "dast",
		TargetURL:            srv.URL,
		DisableExternalTools: true,
		HTTPClient:           &http.Client{Timeout: 10 * time.Second},
	}

	checksOnG2 := 0
	plan := ResolveGatePlan(PlanRequest{Operation: "full", ExplicitGates: []string{GateReachability, GateDiscovery, GateAuthBaseline}})
	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		PerGateTimeout:   0, // UNLIMITED
		WatchdogInterval: 120 * time.Millisecond,
		CheckWatchdog: func(_ context.Context, snap WatchdogSnapshot) (WatchdogDecision, error) {
			if snap.GateID == GateDiscovery {
				checksOnG2++
				if checksOnG2 == 1 {
					return WatchdogDecision{Decision: "continue", Reason: "first check — giving crawler more time", ModelUsed: "qwen3.5-9b"}, nil
				}
				return WatchdogDecision{Decision: "advance", Reason: "detected stalled /robots.txt probe — moving to G3", ModelUsed: "qwen3.5-9b"}, nil
			}
			return WatchdogDecision{Decision: "continue", Reason: "healthy", ModelUsed: "qwen3.5-9b"}, nil
		},
	})

	if checksOnG2 < 2 {
		t.Fatalf("expected AI Watchdog to evaluate G2 at least twice (continue -> advance), got %d", checksOnG2)
	}
	if len(rep.Results) != 3 {
		t.Fatalf("expected 3 gate results, got %d", len(rep.Results))
	}
	if !strings.Contains(rep.Results[1].Summary, "AI Watchdog advanced") {
		t.Fatalf("expected G2 summary to note AI Watchdog advance, got %q", rep.Results[1].Summary)
	}
	if rep.Results[2].Outcome != OutcomePassed {
		t.Fatalf("expected pipeline to advance cleanly and pass G3, got %+v", rep.Results[2])
	}
}
