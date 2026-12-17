package quickscan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// MinScanLaunchConfidence is the minimum LLM confidence required to auto-create
// an ARTEX Mission Task and launch active scanning from natural-language chat.
// Any score below this threshold fails safe to Chat / Quick-Check mode.
const MinScanLaunchConfidence = 0.75

// ChatScanIntent describes whether a human chat message should stay in conversational /
// lightweight read-only mode OR auto-create an ARTEX Mission Task and launch a scan pipeline.
// Policy: LLM-first semantic classification with fail-safe default toward NOT creating a task.
type ChatScanIntent struct {
	ShouldCreateTask bool    `json:"should_create_task"`
	OverrideEngine   string  `json:"override_engine,omitempty"` // "" | "quick" | "deep" (from explicit /quickscan, /deepscan)
	Category         string  `json:"category"`                  // chat_only_mode | slash_command | chat_only | quick_check | start_scan | low_confidence_hold | llm_unavailable_failsafe
	Confidence       float64 `json:"confidence"`
	Reason           string  `json:"reason"`
	ModelUsed        string  `json:"model_used,omitempty"`
}

// reSlashScan matches only explicit operator slash commands at the start of the message.
// Natural-language intent is NEVER decided by keyword/regex lists — it is classified by LLM prompt.
var reSlashScan = regexp.MustCompile(`(?i)^\s*/(scan|quickscan|quick-scan|deepscan|deep-scan|pentest|sast)\b`)

// CheckHardIntentControls handles only explicit deterministic operator controls (0ms):
// 1. Empty message -> no task.
// 2. Explicit slash command (/scan, /quickscan, /deepscan, /pentest, /sast) -> create task immediately.
// 3. Explicit Chat Only mode ("chat") -> never auto-create a task.
// For all other natural-language messages, returns (zero, false) so the LLM semantic classifier decides.
func CheckHardIntentControls(userMsg, scanEngine string) (ChatScanIntent, bool) {
	msg := strings.TrimSpace(userMsg)
	eng := strings.ToLower(strings.TrimSpace(scanEngine))
	if msg == "" {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "chat_only",
			Confidence:       1.0,
			Reason:           "empty message",
		}, true
	}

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
			Category:         "slash_command",
			Confidence:       1.0,
			Reason:           "explicit slash command /" + cmd,
		}, true
	}

	if eng == "chat" {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "chat_only_mode",
			Confidence:       1.0,
			Reason:           "operator selected Chat Only mode",
		}, true
	}

	return ChatScanIntent{}, false
}

// ChatIntentClassifierSystemPrompt is the strict system prompt for the fast semantic intent router.
const ChatIntentClassifierSystemPrompt = `You are a strict, safety-first intent router for a cybersecurity platform (Project Malaria).
Decide whether the user's message is:
1. "chat_only" — normal conversation, Q&A, explaining vulnerabilities/concepts, discussing or summarizing existing tasks/findings/reports, asking hypothetical/planning questions ("if I want to scan X, how should I start?"), or explicitly asking NOT to create a task / NOT to scan.
2. "quick_check" — a lightweight, single read-only lookup on a target (e.g. checking HTTP response headers, SSL/TLS certificate, DNS/WHOIS, robots.txt, checking whether a site is reachable/up, or quick tech check) where creating a full Mission Task or active pentest would be unwanted/intrusive.
3. "start_scan" — the user is clearly and directly instructing the platform RIGHT NOW to launch a formal security scan, vulnerability assessment, pentest, DAST, or SAST audit against a specific target (URL, IP, domain, repo, folder, or attached code/file).

Safety bias (CRITICAL):
- When the message is ambiguous, merely pastes a URL without an explicit scan command, asks a question about a URL, or asks for a brief/header/status check, you MUST choose "chat_only" or "quick_check" — NEVER "start_scan".
- Only choose "start_scan" with confidence >= 0.80 when the operator unmistakably commands starting a security assessment/scan right now.

Output ONLY one compact valid JSON object with keys:
{"intent":"chat_only|quick_check|start_scan","confidence":0.0,"reason":"brief explanation"}`

// BuildChatIntentClassifierPrompt builds the compact user prompt passed to the fast LLM classifier.
func BuildChatIntentClassifierPrompt(userMsg, scanEngine string, detectedTargets []string, workspacePath string, hasAttachments bool) string {
	var b strings.Builder
	b.WriteString("Classify the operator's chat message into one intent: chat_only, quick_check, or start_scan.\n\n")
	fmt.Fprintf(&b, "Active mode: %s\n", strings.TrimSpace(scanEngine))
	if len(detectedTargets) > 0 {
		fmt.Fprintf(&b, "Detected URL/IP targets in message: %s\n", strings.Join(detectedTargets, ", "))
	} else {
		b.WriteString("Detected URL/IP targets in message: none\n")
	}
	if strings.TrimSpace(workspacePath) != "" {
		fmt.Fprintf(&b, "Attached/linked workspace path: %s\n", strings.TrimSpace(workspacePath))
	}
	fmt.Fprintf(&b, "Has file attachments: %v\n", hasAttachments)
	b.WriteString("\nOperator message:\n")
	b.WriteString(strings.TrimSpace(userMsg))
	b.WriteString("\n\nRespond with JSON only.")
	return b.String()
}

type rawIntentClassifierResponse struct {
	Intent     string  `json:"intent"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

func extractJSONObject(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < start {
		return ""
	}
	return s[start : end+1]
}

// ParseChatIntentClassification parses the LLM JSON classification and applies
// the strict fail-safe policy (only "start_scan" with confidence >= MinScanLaunchConfidence
// is permitted to auto-create a Mission Task).
func ParseChatIntentClassification(raw, modelName string) (ChatScanIntent, error) {
	cleaned := extractJSONObject(raw)
	if cleaned == "" {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "llm_unavailable_failsafe",
			Confidence:       0,
			Reason:           "intent classifier returned non-JSON output (fail-safe to chat)",
			ModelUsed:        modelName,
		}, fmt.Errorf("no JSON object found in intent classifier output")
	}

	var parsed rawIntentClassifierResponse
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "llm_unavailable_failsafe",
			Confidence:       0,
			Reason:           "intent classifier returned invalid JSON (fail-safe to chat)",
			ModelUsed:        modelName,
		}, err
	}

	intent := strings.ToLower(strings.TrimSpace(parsed.Intent))
	conf := parsed.Confidence
	if conf < 0 {
		conf = 0
	}
	if conf > 1 {
		conf = 1
	}
	reason := strings.TrimSpace(parsed.Reason)
	if reason == "" {
		reason = "classified by LLM intent router"
	}

	switch intent {
	case "start_scan":
		if conf >= MinScanLaunchConfidence {
			return ChatScanIntent{
				ShouldCreateTask: true,
				Category:         "start_scan",
				Confidence:       conf,
				Reason:           reason,
				ModelUsed:        modelName,
			}, nil
		}
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "low_confidence_hold",
			Confidence:       conf,
			Reason:           fmt.Sprintf("confidence %.2f below fail-safe threshold %.2f (%s)", conf, MinScanLaunchConfidence, reason),
			ModelUsed:        modelName,
		}, nil
	case "quick_check":
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "quick_check",
			Confidence:       conf,
			Reason:           reason,
			ModelUsed:        modelName,
		}, nil
	case "chat_only":
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "chat_only",
			Confidence:       conf,
			Reason:           reason,
			ModelUsed:        modelName,
		}, nil
	default:
		return ChatScanIntent{
			ShouldCreateTask: false,
			Category:         "llm_unavailable_failsafe",
			Confidence:       conf,
			Reason:           fmt.Sprintf("unknown intent %q (fail-safe to chat)", intent),
			ModelUsed:        modelName,
		}, fmt.Errorf("unknown intent value %q", intent)
	}
}
