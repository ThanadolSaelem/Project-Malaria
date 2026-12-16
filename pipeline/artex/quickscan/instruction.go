package quickscan

import (
	"fmt"
	"regexp"
	"strings"
)

// InstructionProfile translates free-form operator chat instructions (Thai & English)
// into concrete, measurable Quick Scan execution parameters across Logic Gates and the
// Single-Model Quick Scan AI orchestrator.
type InstructionProfile struct {
	Raw           string   `json:"raw,omitempty"`
	Intensity     string   `json:"intensity"` // standard | thorough
	Thorough      bool     `json:"thorough"`
	FocusAreas    []string `json:"focus_areas,omitempty"` // auth | api | idor | upload | injection | config
	FocusPaths    []string `json:"focus_paths,omitempty"` // explicit /path hints mentioned by operator
	KatanaDepth   int      `json:"katana_depth"`
	KatanaMaxURLs int      `json:"katana_max_urls"`
	G5APICap      int      `json:"g5_api_cap"`
	G6RouteCap    int      `json:"g6_route_cap"`
	AIProbeBudget int      `json:"ai_probe_budget"`
}

var (
	reStripURLForPaths = regexp.MustCompile(`https?://[^\s"'<>)\]}]+`)
	reExplicitRelPath  = regexp.MustCompile(`(?:^|[\s,(\['"])(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]{2,120})`)
)

// ParseUserInstruction inspects an operator's chat prompt / task goal and computes
// an InstructionProfile with deterministic depth budgets and focus-area priorities.
func ParseUserInstruction(raw string) InstructionProfile {
	trimmed := strings.TrimSpace(raw)
	prof := InstructionProfile{
		Raw:           trimmed,
		Intensity:     "standard",
		Thorough:      false,
		KatanaDepth:   3,
		KatanaMaxURLs: 250,
		G5APICap:      6,
		G6RouteCap:    12,
		AIProbeBudget: 3,
	}
	if trimmed == "" {
		return prof
	}

	low := strings.ToLower(trimmed)

	// 1) Detect thorough / in-depth intent in Thai & English.
	thoroughKeywords := []string{
		"เจาะลึก", "เชิงลึก", "ละเอียด", "เข้มข้น", "เต็มรูปแบบ",
		"ทุกจุด", "ทุกเส้นทาง", "ลึกๆ", "ตรวจสอบลึก", "สแกนลึก",
		"thorough", "in-depth", "in depth", "deep dive", "deeply",
		"intensive", "exhaustive", "comprehensive", "full audit", "deep check",
	}
	for _, kw := range thoroughKeywords {
		if strings.Contains(low, kw) {
			prof.Thorough = true
			prof.Intensity = "thorough"
			break
		}
	}
	if prof.Thorough {
		prof.KatanaDepth = 5
		prof.KatanaMaxURLs = 500
		prof.G5APICap = 18
		prof.G6RouteCap = 30
		prof.AIProbeBudget = 6
	}

	// 2) Extract domain focus areas (Thai & English) so G4/G5/G6 & AI prioritize them.
	focusDict := []struct {
		Area     string
		Keywords []string
	}{
		{"auth", []string{"auth", "login", "session", "jwt", "oauth", "sso", "cookie", "token", "ล็อกอิน", "ยืนยันตัวตน", "เซสชัน"}},
		{"api", []string{"api", "rest", "graphql", "swagger", "openapi", "endpoint", "json"}},
		{"idor", []string{"idor", "bola", "access control", "admin", "privilege", "rbac", "แอดมิน", "สิทธิ์", "เข้าถึง"}},
		{"upload", []string{"upload", "file", "attachment", "ftp", "storage", "อัปโหลด", "ไฟล์"}},
		{"injection", []string{"sqli", "sql", "xss", "ssti", "ssrf", "cmdi", "injection", "input", "form", "csrf", "ฟอร์ม", "ฉีด"}},
		{"config", []string{"header", "cors", "tls", "ssl", "csp", "config", "secret", "env", "backup", "exposure", "ตั้งค่า", "ความลับ"}},
	}
	for _, entry := range focusDict {
		for _, kw := range entry.Keywords {
			if strings.Contains(low, kw) {
				prof.FocusAreas = appendUnique(prof.FocusAreas, entry.Area)
				break
			}
		}
	}

	// 3) Extract explicit /path hints (after removing full URLs so scheme/host aren't misread).
	noURLs := reStripURLForPaths.ReplaceAllString(trimmed, " ")
	for _, m := range reExplicitRelPath.FindAllStringSubmatch(noURLs, 10) {
		if len(m) >= 2 {
			p := strings.TrimRight(strings.TrimSpace(m[1]), ".,;:)\"'")
			if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && len(p) > 1 {
				prof.FocusPaths = appendUnique(prof.FocusPaths, p)
			}
		}
	}

	// Even without "เจาะลึก", explicit focus areas grant +1 extra AI read-only probe so Qwen verifies them.
	if !prof.Thorough && (len(prof.FocusAreas) > 0 || len(prof.FocusPaths) > 0) {
		prof.AIProbeBudget = 4
	}

	return prof
}

// EffectiveInstruction ensures RunState always has valid defaults even in direct unit tests.
func (st *RunState) EffectiveInstruction() InstructionProfile {
	if st == nil {
		return ParseUserInstruction("")
	}
	if st.Instruction.KatanaDepth > 0 {
		return st.Instruction
	}
	if strings.TrimSpace(st.UserInstruction) != "" {
		st.Instruction = ParseUserInstruction(st.UserInstruction)
		return st.Instruction
	}
	return ParseUserInstruction("")
}

// HasFocus reports whether the operator requested focus on a given domain area.
func (p InstructionProfile) HasFocus(area string) bool {
	for _, f := range p.FocusAreas {
		if strings.EqualFold(f, area) {
			return true
		}
	}
	return false
}

// SummaryTag returns a compact human-readable label for logs and UI messages.
func (p InstructionProfile) SummaryTag() string {
	if len(p.FocusAreas) == 0 && len(p.FocusPaths) == 0 {
		return p.Intensity
	}
	parts := []string{}
	if len(p.FocusAreas) > 0 {
		parts = append(parts, "focus="+strings.Join(p.FocusAreas, ","))
	}
	if len(p.FocusPaths) > 0 {
		parts = append(parts, fmt.Sprintf("paths=%d", len(p.FocusPaths)))
	}
	return fmt.Sprintf("%s (%s)", p.Intensity, strings.Join(parts, " "))
}

// PromptBlock formats the operator's instruction and active focus directives for the Quick Scan AI prompt.
func (p InstructionProfile) PromptBlock() string {
	if strings.TrimSpace(p.Raw) == "" && !p.Thorough && len(p.FocusAreas) == 0 && len(p.FocusPaths) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Operator Instruction & Scan Intensity:\n")
	fmt.Fprintf(&b, "- Intensity: %s (HTTP read-only probe budget=%d)\n", p.Intensity, p.AIProbeBudget)
	if strings.TrimSpace(p.Raw) != "" {
		rawClip := strings.TrimSpace(p.Raw)
		if len(rawClip) > 360 {
			rawClip = rawClip[:360] + "..."
		}
		fmt.Fprintf(&b, "- Original user directive: %q\n", rawClip)
	}
	if len(p.FocusAreas) > 0 {
		fmt.Fprintf(&b, "- Priority focus areas: %s — actively inspect endpoints related to these areas first.\n", strings.Join(p.FocusAreas, ", "))
	}
	if len(p.FocusPaths) > 0 {
		fmt.Fprintf(&b, "- Explicit operator paths to inspect: %s\n", strings.Join(p.FocusPaths, ", "))
	}
	if p.Thorough {
		b.WriteString("- Thorough mode active: use your read-only GET probe budget to verify edge cases, API error handling, auth boundaries, and sensitive exposures instead of stopping at surface headers.\n")
	}
	return b.String()
}

// PrioritizeURLsForFocus performs a stable ordering that places URLs matching the operator's
// FocusPaths or FocusAreas ahead of generic routes so capped probes always check them first.
func PrioritizeURLsForFocus(urls []string, prof InstructionProfile) []string {
	if len(urls) <= 1 || (len(prof.FocusAreas) == 0 && len(prof.FocusPaths) == 0) {
		return urls
	}
	areaPatterns := map[string][]string{
		"auth":      {"/login", "/auth", "/signin", "/oauth", "/sso", "/token", "/session", "/logout", "/me", "/account"},
		"api":       {"/api/", "/rest/", "/graphql", "/swagger", "/openapi", "/v1/", "/v2/"},
		"idor":      {"/admin", "/user", "/users", "/case", "/cases", "/order", "/orders", "/profile", "/internal", "/role", "/billing"},
		"upload":    {"/upload", "/file", "/files", "/attachment", "/ftp", "/media", "/import", "/export", "/download"},
		"injection": {"/search", "/query", "/filter", "/report", "/render", "/preview", "/proxy", "/fetch", "/calc"},
		"config":    {"/config", "/settings", "/env", "/metrics", "/debug", "/health", "/status", "/backup", "/.well-known"},
	}

	var priority []string
	var rest []string
	for _, u := range urls {
		low := strings.ToLower(u)
		matched := false
		for _, fp := range prof.FocusPaths {
			if strings.Contains(low, strings.ToLower(fp)) {
				matched = true
				break
			}
		}
		if !matched {
			for _, area := range prof.FocusAreas {
				for _, pat := range areaPatterns[area] {
					if strings.Contains(low, pat) {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
		}
		if matched {
			priority = append(priority, u)
		} else {
			rest = append(rest, u)
		}
	}
	return append(priority, rest...)
}
