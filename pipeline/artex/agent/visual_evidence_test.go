package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEvaluateVisualEvidenceStatus(t *testing.T) {
	t.Run("explicit screenshot_id marks verified", func(t *testing.T) {
		st, warn := evaluateVisualEvidenceStatus(18, 42, "shot_123_abc", "https://199.19.95.67/admin", "IDOR", "Admin access", "HTTP 200")
		if st != "verified" || warn != "" {
			t.Fatalf("expected verified with empty warning, got status=%q warn=%q", st, warn)
		}
	})

	t.Run("web finding without screenshot triggers UNVERIFIED_MISSING_SCREENSHOT", func(t *testing.T) {
		t.Setenv("ARTEX_SKIP_SCREENSHOT_CHECK", "1")
		st, warn := evaluateVisualEvidenceStatus(18, 42, "", "https://199.19.95.67/admin", "BOLA", "Admin dashboard exposed", "GET /admin 200 OK")
		if st != "UNVERIFIED_MISSING_SCREENSHOT" {
			t.Fatalf("expected UNVERIFIED_MISSING_SCREENSHOT, got %q", st)
		}
		if !strings.Contains(warn, "capture_evidence_screenshot") || !strings.Contains(warn, "finding_id=42") {
			t.Fatalf("expected actionable warning citing capture_evidence_screenshot and finding_id=42, got %q", warn)
		}
	})

	t.Run("live screenshot check endpoint marks verified when finding already has screenshot", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":                            true,
				"has_verified_finding_evidence": true,
				"finding_verified_screenshots":  1,
				"task_verified_screenshots":     2,
			})
		}))
		defer srv.Close()
		t.Setenv("ARTEX_SKIP_SCREENSHOT_CHECK", "")
		t.Setenv("ARTEX_SCREENSHOTS_URL", srv.URL)

		st, warn := evaluateVisualEvidenceStatus(18, 42, "", "https://199.19.95.67/admin", "XSS", "Reflected XSS", "HTTP 200")
		if st != "verified" || warn != "" {
			t.Fatalf("expected verified from live check, got status=%q warn=%q", st, warn)
		}
	})

	t.Run("non-web binary/network finding is not_applicable", func(t *testing.T) {
		t.Setenv("ARTEX_SKIP_SCREENSHOT_CHECK", "1")
		st, warn := evaluateVisualEvidenceStatus(18, 99, "", "10.0.0.5:22", "WEAK_CIPHER", "Deprecated SSH cipher enabled", "ssh-rsa supported")
		if st != "not_applicable" || warn != "" {
			t.Fatalf("expected not_applicable for non-web SSH cipher, got status=%q warn=%q", st, warn)
		}
	})
}

func TestVisualEvidenceProtocolsPresent(t *testing.T) {
	if !strings.Contains(visualEvidenceWorkerProtocol, "capture_evidence_screenshot") ||
		!strings.Contains(visualEvidenceWorkerProtocol, "expected_text") ||
		!strings.Contains(visualEvidenceWorkerProtocol, "local_image_path") {
		t.Fatal("visualEvidenceWorkerProtocol missing required capture-at-discovery instructions")
	}
	if !strings.Contains(visualEvidencePlannerProtocol, "Capture-at-Discovery") {
		t.Fatal("visualEvidencePlannerProtocol missing Capture-at-Discovery requirement")
	}
}
