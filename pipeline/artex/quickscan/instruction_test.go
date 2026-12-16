package quickscan

import (
	"strings"
	"testing"
)

func TestParseUserInstructionThaiThoroughAndFocus(t *testing.T) {
	prof := ParseUserInstruction("ตรวจเจาะลึก https://fednet-ops-railway-production.up.railway.app เน้นเช็ค API auth และ /admin/upload")
	if !prof.Thorough || prof.Intensity != "thorough" {
		t.Fatalf("expected thorough intensity, got %+v", prof)
	}
	if prof.KatanaDepth != 5 || prof.KatanaMaxURLs != 500 || prof.G5APICap != 18 || prof.G6RouteCap != 30 || prof.AIProbeBudget != 6 {
		t.Fatalf("unexpected thorough budgets: %+v", prof)
	}
	for _, want := range []string{"auth", "api", "upload"} {
		if !prof.HasFocus(want) {
			t.Errorf("expected focus area %q in %v", want, prof.FocusAreas)
		}
	}
	foundPath := false
	for _, p := range prof.FocusPaths {
		if p == "/admin/upload" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Fatalf("expected explicit focus path /admin/upload, got %v", prof.FocusPaths)
	}
	pb := prof.PromptBlock()
	if !strings.Contains(pb, "Thorough mode active") || !strings.Contains(pb, "/admin/upload") {
		t.Fatalf("unexpected PromptBlock: %s", pb)
	}
}

func TestParseUserInstructionStandardAndPrioritization(t *testing.T) {
	std := ParseUserInstruction("ตรวจ https://example.com")
	if std.Thorough || std.Intensity != "standard" || std.KatanaDepth != 3 || std.G5APICap != 6 || std.G6RouteCap != 12 || std.AIProbeBudget != 3 {
		t.Fatalf("unexpected standard profile: %+v", std)
	}

	focusOnly := ParseUserInstruction("ช่วยเช็ค upload และ IDOR บน https://example.com")
	if focusOnly.Thorough || focusOnly.AIProbeBudget != 4 {
		t.Fatalf("expected standard intensity with +1 AI probe budget for explicit focus, got %+v", focusOnly)
	}

	urls := []string{
		"https://example.com/about",
		"https://example.com/news",
		"https://example.com/api/upload/file",
		"https://example.com/admin/users",
	}
	ordered := PrioritizeURLsForFocus(urls, focusOnly)
	if !strings.Contains(ordered[0], "/upload") || !strings.Contains(ordered[1], "/admin/users") {
		t.Fatalf("expected upload and admin/users prioritized first, got %v", ordered)
	}
}

func TestParseUserInstructionNegationAndWordBoundaries(t *testing.T) {
	// Negated thorough requests MUST NOT trigger thorough mode!
	for _, neg := range []string{
		"ไม่ต้องเจาะลึก ตรวจเร็วๆ https://example.com",
		"ไม่เจาะลึก https://example.com",
		"please do not do a thorough scan, just quick https://example.com",
		"skip deep scan on https://example.com",
	} {
		p := ParseUserInstruction(neg)
		if p.Thorough || p.Intensity != "standard" {
			t.Errorf("negated prompt %q falsely triggered thorough: %+v", neg, p)
		}
	}

	// Ordinary words containing substrings ("platform", "performance", "rapid", "restaurant",
	// "environment", "profile", "associate") MUST NOT trigger unrelated focus areas!
	for _, benign := range []string{
		"check the platform information and performance of https://example.com",
		"scan https://example.com, it is a rapid prototype for a restaurant, prevent leaks in the environment",
		"check the user profile page and the associate lessons on https://example.com",
	} {
		p := ParseUserInstruction(benign)
		if len(p.FocusAreas) != 0 {
			t.Errorf("benign prompt %q falsely matched focus areas %v", benign, p.FocusAreas)
		}
	}
}
