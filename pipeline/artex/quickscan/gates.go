// Package quickscan implements Malaria's 2-tier Quick Scan engine:
// deterministic configuration/surface gate runners coupled with a single
// selectable AI orchestrator model for validation, refinement, and fallback.
package quickscan

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Gate identifiers for the 6+1 DAST Quick Scan pipeline and 5-Stage SAST pipeline.
const (
	GateReachability  = "G1" // Reachability, TLS & Stack Fingerprint
	GateDiscovery     = "G2" // Attack Surface & Route Discovery
	GateAuthBaseline  = "G3" // Auth & Session Hygiene Baseline
	GateConfigHygiene = "G4" // Security Headers, CORS & Exposure Audit
	GateInputSurface  = "G5" // Input Surface & Form/CSRF Audit
	GateAccessControl = "G6" // Protected Route Access & Evidence Check
	GateRetest        = "GR" // Open Finding Re-Verification

	// 5-Stage SAST Quick Scan pipeline gates
	GateSASTDiscovery   = "S1" // Language, Source & Build Discovery
	GateSASTExclusions  = "S2" // Per-Language Exclusions & Scope Filter
	GateSASTStaticScan  = "S3" // Static Rule, Secret & Taint Sink Scanner
	GateSASTIFAVerify   = "S4" // AI IFA False-Positive & Sanitizer Verifier
	GateSASTConsolidate = "S5" // Findings Consolidation, Taxonomy & Quality Gate
)

// Gate outcomes emitted by the 3-Stage Gate State Machine.
const (
	OutcomePassed           = "passed"
	OutcomePassedAIRefined  = "passed_ai_refined"
	OutcomePassedAIFallback = "passed_ai_fallback"
	OutcomeFailedWAF        = "failed_waf_blocked"
	OutcomeFailedAuth       = "failed_auth_required"
	OutcomeFailedUnreach    = "failed_unreachable"
	OutcomeFailedTool       = "failed_tool_error"
	OutcomeSkipped          = "skipped"
	OutcomeRunning          = "running"
)

// GateSpec defines metadata for one deterministic Gate in the Quick Scan pipeline.
type GateSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Phase       string   `json:"phase"` // explore | test | verify
	Description string   `json:"description"`
	Categories  []string `json:"categories"` // matching OWASP/WSTG category tokens
}

// AllGates returns the ordered canonical 6+1 gate definitions.
func AllGates() []GateSpec {
	return []GateSpec{
		{
			ID:          GateReachability,
			Name:        "Reachability & Stack Fingerprint",
			Phase:       "explore",
			Description: "Verify HTTP/HTTPS reachability, redirect chain, TLS metadata, and server technology headers.",
			Categories:  []string{"info", "recon", "information gathering", "configuration"},
		},
		{
			ID:          GateDiscovery,
			Name:        "Attack Surface & Route Discovery",
			Phase:       "explore",
			Description: "Collect routes from robots.txt, sitemap, well-known metadata, HTML links/scripts, and attached OpenAPI bundles.",
			Categories:  []string{"info", "recon", "information gathering", "api", "mapping"},
		},
		{
			ID:          GateAuthBaseline,
			Name:        "Auth & Session Baseline",
			Phase:       "explore",
			Description: "Audit authentication endpoints, session cookie security flags, and token header hygiene.",
			Categories:  []string{"athn", "sess", "authentication", "session", "identity", "api2"},
		},
		{
			ID:          GateConfigHygiene,
			Name:        "Security Headers, CORS & Exposure Audit",
			Phase:       "test",
			Description: "Evaluate defensive HTTP headers, CORS policy, HTTP methods, and publicly exposed metadata files.",
			Categories:  []string{"conf", "cryp", "configuration", "cryptography", "a02", "a05", "a06", "api8"},
		},
		{
			ID:          GateInputSurface,
			Name:        "Input Surface & Validation Controls",
			Phase:       "test",
			Description: "Inventory forms, query parameters, anti-CSRF protections, and content-type enforcement.",
			Categories:  []string{"inpv", "errh", "clnt", "busl", "input", "injection", "client", "a03", "a04", "a10"},
		},
		{
			ID:          GateAccessControl,
			Name:        "Access Control, API Policy & Evidence",
			Phase:       "test",
			Description: "Check unauthenticated access status on protected paths, rate-limit headers, and capture visual evidence.",
			Categories:  []string{"athz", "api", "authorization", "access", "a01", "api1", "api3", "api4", "api5"},
		},
		{
			ID:          GateRetest,
			Name:        "Targeted Finding Re-Verification",
			Phase:       "verify",
			Description: "Re-check previously reported open findings and verify whether remediations hold.",
			Categories:  []string{"retest", "verify"},
		},
	}
}

// SASTGates returns the ordered 5-stage SAST Quick Scan gate definitions.
func SASTGates() []GateSpec {
	return []GateSpec{
		{
			ID:          GateSASTDiscovery,
			Name:        "Source & Build Discovery",
			Phase:       "discover",
			Description: "Inspect target repository or local path, identify programming languages, frameworks, and build manifests.",
			Categories:  []string{"sast", "discovery"},
		},
		{
			ID:          GateSASTExclusions,
			Name:        "Per-Language Exclusions & Scope Filter",
			Phase:       "filter",
			Description: "Exclude vendor, node_modules, minified bundles, build artifacts, binaries, and custom excluded paths.",
			Categories:  []string{"sast", "exclusions"},
		},
		{
			ID:          GateSASTStaticScan,
			Name:        "Static Rule & Taint Sink Scanner",
			Phase:       "scan",
			Description: "Run RE2-safe multi-language security rules (plus Semgrep/Opengrep/Bandit/Gosec when available) and sanitizer-context heuristics.",
			Categories:  []string{"sast", "injection", "secrets", "crypto", "iac"},
		},
		{
			ID:          GateSASTIFAVerify,
			Name:        "AI IFA False-Positive & Sanitizer Verifier",
			Phase:       "ifa",
			Description: "Use the single Quick Scan AI model to verify ambiguous SAST candidates, detect sanitizers, and filter false positives.",
			Categories:  []string{"sast", "ifa", "triage"},
		},
		{
			ID:          GateSASTConsolidate,
			Name:        "SAST Findings & FixGroup Consolidation",
			Phase:       "report",
			Description: "Validate findings against canonical CWE/OWASP schema, deduplicate, and correlate into FixGroups for reporting.",
			Categories:  []string{"sast", "report"},
		},
	}
}

// GateSpecByID looks up a gate definition by ID across both DAST (G1..G6/GR) and SAST (S1..S5).
func GateSpecByID(id string) (GateSpec, bool) {
	up := strings.ToUpper(strings.TrimSpace(id))
	for _, g := range AllGates() {
		if g.ID == up {
			return g, true
		}
	}
	for _, g := range SASTGates() {
		if g.ID == up {
			return g, true
		}
	}
	return GateSpec{}, false
}

// IsFailedOutcome reports whether a gate outcome represents an unresolved failure
// eligible for user-initiated retry or Deep Scan escalation.
func IsFailedOutcome(outcome string) bool {
	switch outcome {
	case OutcomeFailedWAF, OutcomeFailedAuth, OutcomeFailedUnreach, OutcomeFailedTool:
		return true
	default:
		return false
	}
}

// PlanRequest specifies how to compute the ordered list of Gates for a Quick Scan run.
type PlanRequest struct {
	Operation        string               // full | explore_only | test_only | retest | retry_failed
	TemplateID       string               // adaptive_hunter | owasp_top10_2021 | owasp_api_2023 | owasp_wstg_v42 | custom
	Categories       []string             // optional selected compliance categories
	ExplicitGates    []string             // optional user-checked gate IDs (G1..G6)
	PreviousResults  []db.QuickGateResult // prior gate scorecard (used by retry_failed)
	HasBaselineAsset bool                 // true if task already has discovered endpoints/assets
}

// ResolveGatePlan deterministically computes the ordered gates to execute for a
// given Scan Operation Mode, Assessment Template, category subset, and prior outcomes.
func ResolveGatePlan(req PlanRequest) []GateSpec {
	op := strings.ToLower(strings.TrimSpace(req.Operation))
	if op == "" {
		op = "full"
	}

	// 1) Targeted retry of previously failed gates only.
	if op == "retry_failed" {
		var retry []GateSpec
		seen := map[string]bool{}
		for _, prev := range req.PreviousResults {
			if IsFailedOutcome(prev.Outcome) {
				if spec, ok := GateSpecByID(prev.GateID); ok && !seen[spec.ID] {
					seen[spec.ID] = true
					retry = append(retry, spec)
				}
			}
		}
		if len(retry) > 0 {
			return retry
		}
		// If nothing failed previously, fall back to Test phase gates.
		op = "test_only"
	}

	// 2) Finding re-verification mode runs Gate R only.
	if op == "retest" {
		spec, _ := GateSpecByID(GateRetest)
		return []GateSpec{spec}
	}

	// 2b) 5-stage SAST Quick Scan pipeline (S1..S5).
	if op == "sast" || op == "sast_full" {
		if len(req.ExplicitGates) > 0 {
			var subset []GateSpec
			seen := map[string]bool{}
			for _, gid := range req.ExplicitGates {
				if spec, ok := GateSpecByID(gid); ok && strings.HasPrefix(spec.ID, "S") && !seen[spec.ID] {
					seen[spec.ID] = true
					subset = append(subset, spec)
				}
			}
			if len(subset) > 0 {
				return subset
			}
		}
		return SASTGates()
	}

	// 3) Explicit user-selected gates override template inference (still honoring phase mode).
	selected := map[string]bool{}
	if len(req.ExplicitGates) > 0 {
		for _, gid := range req.ExplicitGates {
			if spec, ok := GateSpecByID(gid); ok && spec.ID != GateRetest {
				selected[spec.ID] = true
			}
		}
	} else {
		// Map Assessment Template + Categories to relevant gates.
		tpl := strings.ToLower(strings.TrimSpace(req.TemplateID))
		if len(req.Categories) > 0 {
			// Always include G1 reachability when running full/explore without baseline
			if op != "test_only" || !req.HasBaselineAsset {
				selected[GateReachability] = true
			}
			for _, rawCat := range req.Categories {
				cat := strings.ToLower(strings.TrimSpace(rawCat))
				for _, g := range AllGates() {
					if g.ID == GateRetest {
						continue
					}
					for _, tok := range g.Categories {
						if strings.Contains(cat, tok) || strings.Contains(tok, cat) {
							selected[g.ID] = true
						}
					}
				}
			}
		} else {
			switch tpl {
			case "owasp_api_2023":
				selected[GateReachability] = true
				selected[GateDiscovery] = true
				selected[GateAuthBaseline] = true
				selected[GateConfigHygiene] = true
				selected[GateAccessControl] = true
			default:
				// adaptive_hunter, owasp_top10_2021, owasp_wstg_v42, custom -> all 6 core gates
				for _, g := range AllGates() {
					if g.ID != GateRetest {
						selected[g.ID] = true
					}
				}
			}
		}
	}

	// 4) Filter by Scan Operation Mode phase.
	var plan []GateSpec
	for _, g := range AllGates() {
		if g.ID == GateRetest || !selected[g.ID] {
			continue
		}
		switch op {
		case "explore_only":
			if g.Phase == "explore" {
				plan = append(plan, g)
			}
		case "test_only":
			if g.Phase == "test" {
				plan = append(plan, g)
			}
		default: // full
			plan = append(plan, g)
		}
	}

	// Safety net: if category filter emptied the phase, run phase defaults.
	if len(plan) == 0 {
		for _, g := range AllGates() {
			if g.ID == GateRetest {
				continue
			}
			if (op == "explore_only" && g.Phase == "explore") ||
				(op == "test_only" && g.Phase == "test") ||
				(op == "full") {
				plan = append(plan, g)
			}
		}
	}
	return plan
}
