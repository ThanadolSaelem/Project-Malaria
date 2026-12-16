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

	// Negated thorough phrases stripped BEFORE intensity matching so "ไม่ต้องเจาะลึก" / "do not do a thorough scan" never trigger thorough mode!
	reNegatedThorough = regexp.MustCompile(`(?i)(?:ไม่ต้อง(?:ตรวจ|สแกน)?\s*(?:เจาะลึก|เชิงลึก|ละเอียด|เข้มข้น|เต็มรูปแบบ)|ไม่(?:เอา|ต้อง|ได้)?(?:เจาะลึก|ละเอียด)|(?:do\s+not|don't|dont|not|no|skip|avoid)\s+(?:do\s+)?(?:a\s+|an\s+)?(?:thorough|in-depth|in\s+depth|deep(?:\s+dive|\s+check|\s+scan)?|intensive|exhaustive|comprehensive|full\s+audit))`)

	reThoroughEN = regexp.MustCompile(`(?i)\b(?:thorough|in-depth|in\s+depth|deep\s+dive|deeply|intensive|exhaustive|comprehensive|full\s+audit|deep\s+check)\b`)

	// Word-boundary English regexes prevent false matches like "platform"->"form", "rapid"->"api",
	// "restaurant"->"rest", "environment"->"env", "profile"->"file", "associate"->"sso".
	focusAreaMatchers = []struct {
		Area       string
		ENPattern  *regexp.Regexp
		THKeywords []string
	}{
		{"auth", regexp.MustCompile(`(?i)\b(?:auth|authentication|login|signin|session|jwt|oauth|sso|cookie|cookies|token|tokens)\b`), []string{"ล็อกอิน", "ยืนยันตัวตน", "เซสชัน"}},
		{"api", regexp.MustCompile(`(?i)\b(?:api|apis|rest|restful|graphql|swagger|openapi|endpoint|endpoints|json)\b`), nil},
		{"idor", regexp.MustCompile(`(?i)\b(?:idor|bola|bfla|access\s+control|admin|privilege|rbac)\b`), []string{"แอดมิน", "สิทธิ์", "เข้าถึง"}},
		{"upload", regexp.MustCompile(`(?i)\b(?:upload|uploads|file\s+upload|attachment|attachments|ftp|storage)\b`), []string{"อัปโหลด", "ไฟล์"}},
		{"injection", regexp.MustCompile(`(?i)\b(?:sqli|sql\s+injection|sql|xss|ssti|ssrf|cmdi|injection|input\s+validation|form|forms|csrf)\b`), []string{"ฟอร์ม", "ฉีด"}},
		{"config", regexp.MustCompile(`(?i)\b(?:header|headers|cors|tls|ssl|csp|config|configuration|secret|secrets|env|\.env|backup|backups|exposure)\b`), []string{"ตั้งค่า", "ความลับ"}},
	}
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

	// Remove full URLs before matching keywords/paths so hostnames/URL tokens don't cause false positives.
	noURLs := reStripURLForPaths.ReplaceAllString(trimmed, " ")
	// Strip explicitly negated thorough phrases first ("ไม่ต้องเจาะลึก", "do not do a thorough scan").
	cleanedForIntensity := reNegatedThorough.ReplaceAllString(noURLs, " ")
	low := strings.ToLower(cleanedForIntensity)

	// 1) Detect thorough / in-depth intent in Thai & English.
	thoroughThai := []string{
		"เจาะลึก", "เชิงลึก", "ละเอียด", "เข้มข้น", "เต็มรูปแบบ",
		"ทุกจุด", "ทุกเส้นทาง", "ลึกๆ", "ตรวจสอบลึก", "สแกนลึก",
	}
	if reThoroughEN.MatchString(cleanedForIntensity) {
		prof.Thorough = true
		prof.Intensity = "thorough"
	} else {
		for _, kw := range thoroughThai {
			if strings.Contains(low, kw) {
				prof.Thorough = true
				prof.Intensity = "thorough"
				break
			}
		}
	}
	if prof.Thorough {
		prof.KatanaDepth = 5
		prof.KatanaMaxURLs = 500
		prof.G5APICap = 18
		prof.G6RouteCap = 30
		prof.AIProbeBudget = 6
	}

	// 2) Extract domain focus areas using strict word boundaries (English) + Thai cues.
	lowNoURL := strings.ToLower(noURLs)
	for _, fm := range focusAreaMatchers {
		matched := fm.ENPattern.MatchString(noURLs)
		if !matched {
			for _, kw := range fm.THKeywords {
				if strings.Contains(lowNoURL, kw) {
					matched = true
					break
				}
			}
		}
		if matched {
			prof.FocusAreas = appendUnique(prof.FocusAreas, fm.Area)
		}
	}

	// 3) Extract explicit /path hints (excluding URLs already stripped above).
	for _, m := range reExplicitRelPath.FindAllStringSubmatch(noURLs, 10) {
		if len(m) >= 2 {
			p := strings.TrimRight(strings.TrimSpace(m[1]), ".,;:)\"'")
			if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && len(p) > 1 {
				prof.FocusPaths = appendUnique(prof.FocusPaths, p)
			}
		}
	}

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

func (p InstructionProfile) HasFocus(area string) bool {
	for _, f := range p.FocusAreas {
		if strings.EqualFold(f, area) {
			return true
		}
	}
	return false
}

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
