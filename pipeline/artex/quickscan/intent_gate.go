package quickscan

import (
	"regexp"
	"strings"
)

// ChatScanIntent describes whether a human chat message should stay in conversational /
// lightweight read-only mode OR auto-create an ARTEX Mission Task and launch a scan pipeline.
// Fail-safe rule: when in doubt, NEVER auto-create a task or launch active scanning.
type ChatScanIntent struct {
	ShouldCreateTask bool   `json:"should_create_task"`
	OverrideEngine   string `json:"override_engine,omitempty"` // "" | "quick" | "deep" (from explicit /quickscan, /deepscan)
	Category         string `json:"category"`                  // chat_only_mode | explicit_no_task | quick_check | chat_question | explicit_scan
	Reason           string `json:"reason"`
}

var (
	// Explicit slash commands always override Chat-Only mode and start a scan.
	reSlashScan      = regexp.MustCompile(`(?i)^\s*/(scan|quickscan|quick-scan|deepscan|deep-scan|pentest|sast)\b`)
	reExplicitNoTask = regexp.MustCompile(`(?i)(?:ไม่ต้อง(?:สร้าง|เปิด)\s*(?:task|ทาสก์|ภารกิจ)|อย่าเพิ่ง(?:สแกน|เจาะ|สร้าง\s*task|เปิด\s*task)|ไม่ต้อง(?:สแกน|เจาะ)|แค่(?:ถาม|แชท|คุย|ดูเฉยๆ)|(?:don't|do\s+not|dont|no)\s+(?:create\s+a?\s*task|start\s+a?\s*scan|scan|pentest|attack)|just\s+chat|chat\s+only)`)

	// Lightweight single-item lookups / quick read-only checks that must NOT spawn a full Mission Task.
	reQuickCheckCue = regexp.MustCompile(`(?i)(?:(?:เช็ค|ตรวจ|ดู|ดึง|ขอ)\s*(?:แค่\s*)?(?:header|headers|response\s*header|http\s*header|ssl|tls|cert|certificate|dns|whois|robots\.txt|sitemap|status|สถานะ|banner|tech|framework)|(?:check|inspect|show|get|fetch|view)\s+(?:the\s+)?(?:only\s+)?(?:headers?|response\s*headers?|http\s*headers?|ssl|tls|cert|certificate|dns|whois|robots\.txt|sitemap|status\s*code|server\s*header)|curl\s+-[a-z]*i\b|แปปเดียว|แป๊บเดียว|ดูเฉยๆ|เช็คเร็วๆ|เช็คแปป|เช็คแป๊บ|เข้าได้ไหม|ล่มไหม|ใช้\s*(?:tech|framework|server|ภาษา)\s*อะไร)`)

	// Strong explicit scan / assessment launch verbs (Thai & English).
	reExplicitScanLaunch = regexp.MustCompile(`(?i)(?:เริ่ม(?:สแกน|ตรวจ|เจาะ|ทดสอบ|ทำ\s*va|ทำ\s*pentest)|สร้าง\s*(?:task|ทาสก์|ภารกิจ)|เปิด\s*(?:task|ทาสก์|ภารกิจ)|(?:สแกน|ตรวจช่องโหว่|ตรวจเว็บ|ตรวจระบบ|ตรวจเจาะลึก|ทดสอบเจาะ|เจาะระบบ|ทำ\s*pentest|ทำ\s*va|สแกนโค้ด|ตรวจโค้ด)|\b(?:start\s+(?:a\s+)?(?:scan|pentest|audit|assessment)|run\s+(?:a\s+)?(?:quick\s*scan|deep\s*scan|full\s*scan|scan|sast|dast|pentest|audit|va)|launch\s+(?:a\s+)?(?:scan|task|assessment)|create\s+(?:a\s+)?task|quick\s*scan|deep\s*scan|full\s*scan|pentest|vulnerability\s+assessment|security\s+audit|sast\s+scan)\b)`)

	// Purely informational / conversational questions without a scan launch directive.
	reInfoQuestion = regexp.MustCompile(`(?i)(?:คืออะไร|หมายความว่า|อธิบาย|แปลว่า|ต่างกันยังไง|ช่วยสรุป|สรุป\s*finding|มี\s*bug\s*ตรงไหน|ทำไมถึง|ไหม\s*$|หรือเปล่า\s*$|\?\s*$|\b(?:what\s+is|explain|summarize|how\s+does|why\s+did|can\s+you\s+explain)\b)`)
)

// ClassifyChatScanIntent decides deterministically whether a chat turn should auto-create a Mission Task.
// Policy: FAIL-SAFE TOWARD CHAT — only auto-create a task on explicit scan/assessment intent.
func ClassifyChatScanIntent(userMsg, scanEngine string, hasAttachments bool) ChatScanIntent {
	msg := strings.TrimSpace(userMsg)
	eng := strings.ToLower(strings.TrimSpace(scanEngine))
	if msg == "" {
		return ChatScanIntent{ShouldCreateTask: false, Category: "chat_question", Reason: "empty message"}
	}

	// 1) Explicit slash commands (/scan, /quickscan, /deepscan, /pentest, /sast) always launch a scan.
	if m := reSlashScan.FindStringSubmatch(msg); len(m) >= 2 {
		cmd := strings.ToLower(m[1])
		ov := ""
		switch cmd {
		case "quickscan", "quick-scan", "sast":
			ov = "quick"
		case "deepscan", "deep-scan", "pentest":
			ov = "deep"
		}
		return ChatScanIntent{
			ShouldCreateTask: true,
			OverrideEngine:   ov,
			Category:         "explicit_scan",
			Reason:           "explicit slash command /" + cmd,
		}
	}

	// 2) Chat-Only mode: NEVER auto-create a task unless an explicit slash command was used above.
	if eng == "chat" {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "chat_only_mode",
			Reason:           "operator selected Chat-Only mode",
		}
	}

	// 3) Hard negative / no-task cues always block auto-task creation.
	if reExplicitNoTask.MatchString(msg) {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "explicit_no_task",
			Reason:           "operator explicitly requested chat/no-scan/no-task",
		}
	}

	hasStrongScanVerb := reExplicitScanLaunch.MatchString(msg)

	// 4) Lightweight quick-check requests (headers, SSL/TLS, DNS, robots.txt, "แปปเดียว", "เข้าได้ไหม")
	// NEVER spawn a pentest Mission Task unless paired with an unmistakable explicit scan/task command
	// (e.g., "สร้าง task", "เริ่มสแกน", "quick scan", "deep scan", "pentest").
	if reQuickCheckCue.MatchString(msg) {
		strongOverride := regexp.MustCompile(`(?i)(?:สร้าง\s*(?:task|ทาสก์)|เปิด\s*(?:task|ทาสก์)|เริ่มสแกน|full\s*scan|quick\s*scan|deep\s*scan|pentest|ตรวจช่องโหว่|ตรวจเจาะลึก)`)
		if !strongOverride.MatchString(msg) {
			return ChatScanIntent{
				ShouldCreateTask: false,
				Category:         "quick_check",
				Reason:           "lightweight inspection / header check requested — keep in chat without spawning a scan task",
			}
		}
	}

	// 5) Require an explicit scan/assessment launch verb (do NOT auto-pentest just because a URL was pasted!).
	if hasStrongScanVerb {
		return ChatScanIntent{
			ShouldCreateTask: true,
			Category:         "explicit_scan",
			Reason:           "explicit scan/assessment launch verb detected",
		}
	}

	// 6) Pure questions or ambiguous mentions of URLs stay safely in chat!
	if reInfoQuestion.MatchString(msg) {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "chat_question",
			Reason:           "informational question without scan command",
		}
	}

	// 7) Default fail-safe: even with attachments or pasted URLs, do NOT auto-launch a scan without an explicit scan directive.
	_ = hasAttachments
	return ChatScanIntent{
		ShouldCreateTask: false,
		Category:         "chat_question",
		Reason:           "no explicit scan/task launch directive found (fail-safe chat default)",
	}
}
