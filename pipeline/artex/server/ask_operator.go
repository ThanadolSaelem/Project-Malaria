package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/notify"
	actool "github.com/Autumn-27/norma/tool"
)

const askOperatorMaxImage = 10 << 20

var askOperatorImageExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true}

// formatAskOperatorMessage renders a clean, structured human-in-the-loop prompt
// combining the question, optional discovered artifacts (scripts/programs/C2 endpoints),
// and optional numbered next-step choices.
func formatAskOperatorMessage(category, question string, artifacts, options []string) (chatText, notifyTitle, notifySummary string) {
	cat := strings.ToLower(strings.TrimSpace(category))
	header := "OPERATOR INPUT REQUESTED"
	notifyTitle = "Operator Confirmation Required"
	switch cat {
	case "artifact_confirmation", "c2_discovery", "script_discovery":
		header = "ARTIFACT / SCRIPT DISCOVERY — OPERATOR CONFIRMATION REQUIRED"
		notifyTitle = "ตรวจพบสคริปต์/โปรแกรมต้องสงสัย — รอยืนยันการตรวจสอบต่อ"
	case "environmental_block":
		header = "OPERATOR INPUT REQUESTED (ENVIRONMENTAL BLOCK)"
		notifyTitle = "Operator Input Required (Environmental Block)"
	}

	var sb strings.Builder
	sb.WriteString(header)
	sb.WriteString(": ")
	sb.WriteString(question)

	cleanArts := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		if s := strings.TrimSpace(a); s != "" {
			cleanArts = append(cleanArts, s)
		}
	}
	if len(cleanArts) > 0 {
		sb.WriteString("\n\nDiscovered scripts / programs / artifacts:")
		for _, a := range cleanArts {
			sb.WriteString("\n- ")
			sb.WriteString(a)
		}
	}

	cleanOpts := make([]string, 0, len(options))
	for _, o := range options {
		if s := strings.TrimSpace(o); s != "" {
			cleanOpts = append(cleanOpts, s)
		}
	}
	if len(cleanOpts) > 0 {
		sb.WriteString("\n\nNext-step options (reply with your choice or custom instructions):")
		for i, o := range cleanOpts {
			sb.WriteString("\n")
			if strings.HasPrefix(o, fmt.Sprintf("%d)", i+1)) || strings.HasPrefix(o, fmt.Sprintf("%d.", i+1)) {
				sb.WriteString(o)
			} else {
				sb.WriteString(fmt.Sprintf("%d) %s", i+1, o))
			}
		}
	}

	notifySummary = sb.String()
	sb.WriteString("\n\n(this intent is pausing; reply here to resume it with your decision)")
	return sb.String(), notifyTitle, notifySummary
}

// toolAskOperator lets a worker formally request operator input (captcha, OTP,
// 2FA, a decision, or confirmation after discovering suspicious scripts/programs/C2):
// the question and an optional screenshot land in the intent's transcript as a user-role
// turn with an attachment card, a notification event is dispatched to configured notify
// channels, and the intent pauses. The operator replies through the existing
// message-to-worker flow; the reply resumes the run with the answer as the next input (#41).
func (s *Server) toolAskOperator() actool.CoreTool {
	return wrTool("ask_operator",
		"Ask the human operator for input or confirmation before proceeding (a captcha solution, an OTP/2FA code, an environmental block handoff, OR confirmation when suspicious scripts, binaries/programs, archives, or a C2 console are discovered on a target). The prompt (plus optional artifacts list, numbered options, and screenshot) appears in this intent's chat and triggers configured notification channels, then pauses this intent until the operator replies to resume. When the block is environmental (a sandboxed or filtered network path, a missing binary or key, a proxy or TLS failure this runtime cannot fix), do not retry or work around it: include in the question the exact single command the operator should run in their own terminal, as one copy-pastable line, plus what to paste back, then wait.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"question": map[string]any{
					"type":        "string",
					"description": "What you found and need the operator to confirm or provide (e.g. discovered scripts/programs on C2 and asking how to proceed, or exact command for an environmental block).",
				},
				"category": map[string]any{
					"type":        "string",
					"enum":        []string{"artifact_confirmation", "c2_discovery", "decision", "environmental_block"},
					"description": "Optional prompt category. Use 'artifact_confirmation' or 'c2_discovery' whenever notifying the operator about discovered scripts, programs, archives, or C2 consoles.",
				},
				"artifacts": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional list of discovered scripts, binaries, archives, URLs, or C2 endpoints/ports for the operator to review before confirming.",
				},
				"options": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional numbered next-step choices for the operator (e.g. ['ดาวน์โหลดแบบปลอดภัยเพื่อวิเคราะห์โค้ด (Static Analysis ไม่รัน)', 'ตรวจพอร์ต/ปลายทางอื่นแบบ Read-Only', 'หยุดและสรุปรายงาน']).",
				},
				"image_path": map[string]any{
					"type":        "string",
					"description": "Optional path to a screenshot (png/jpg/jpeg/webp/gif, max 10MB), e.g. the browser_take_screenshot or capture_evidence_screenshot output. It is copied into the task uploads and shown to the operator.",
				},
			},
			"required": []any{"question"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Question  string   `json:"question"`
				Category  string   `json:"category"`
				Artifacts []string `json:"artifacts"`
				Options   []string `json:"options"`
				ImagePath string   `json:"image_path"`
			}
			_ = json.Unmarshal(in, &req)
			q := strings.TrimSpace(req.Question)
			if q == "" {
				return actool.Errorf("Error: question is required"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 || ri.IntentID == 0 {
				return actool.Errorf("Error: ask_operator can only be used inside a worker intent run"), nil
			}
			taskID := fmt.Sprintf("%d", ri.TaskID)
			t := s.m.ResolveTask(taskID)
			if t == nil {
				return actool.Errorf("Error: task not found"), nil
			}
			att, err := stageAskOperatorImage(s.m.dir, taskID, req.ImagePath)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			text, notifyTitle, notifySummary := formatAskOperatorMessage(req.Category, q, req.Artifacts, req.Options)
			act := userActivityWithAttachments("worker", text, att)
			node := ri.IntentID
			act.NodeID = &node
			s.engine.emitActivity(t, act)

			// Best-effort push to ARTEX notification channels (Telegram/Email/Webhook/etc.)
			// so the operator is alerted immediately without watching the task UI.
			if s.m != nil && s.m.pg != nil {
				vclass := "operator_confirmation"
				if c := strings.TrimSpace(req.Category); c != "" {
					vclass = c
				}
				snap := notify.Snapshot{
					Kind:      notify.EventOperatorInputRequested,
					FindingID: 0,
					TaskID:    ri.TaskID,
					VulnClass: vclass,
					Name:      fmt.Sprintf("[Task #%d] %s", ri.TaskID, notifyTitle),
					Severity:  "high",
					Summary:   notifySummary,
				}
				if _, nErr := s.m.pg.AddNotificationEvent(context.Background(), notify.EventOperatorInputRequested, 0, snap); nErr != nil {
					log.Printf("[notify] failed to enqueue operator_input_requested task=%d intent=%d: %v", ri.TaskID, ri.IntentID, nErr)
				}
			}

			// The control call runs on a detached context: pausing may cancel the
			// run's context, and the pause bookkeeping itself must complete.
			if _, err := s.applyIntentControl(context.Background(), t, ri.IntentID, "pause", firstLine(q, 120), ""); err != nil {
				return actool.Errorf("Error: question delivered but pausing the intent failed: " + err.Error()), nil
			}
			return actool.Text("Question delivered to the operator (and notification queued). This intent is pausing now: finish your current step, record everything you already know as facts, and stop. The operator's reply will resume this run and arrive as your next input."), nil
		})
}

// stageAskOperatorImage copies the referenced image into the task's uploads dir
// (the same place chat uploads land, so the transcript attachment card resolves)
// and returns the attachment descriptor. Empty src returns no attachment.
func stageAskOperatorImage(dataDir, taskID, src string) ([]chatAttachment, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	ext := strings.ToLower(filepath.Ext(src))
	if !askOperatorImageExt[ext] {
		return nil, fmt.Errorf("image_path must be a png/jpg/jpeg/webp/gif file, got %q", filepath.Base(src))
	}
	st, err := os.Stat(src)
	if err != nil {
		return nil, fmt.Errorf("image not readable: %v", err)
	}
	if st.Size() > askOperatorMaxImage {
		return nil, fmt.Errorf("image too large (%s, max 10MB)", humanBytes(st.Size()))
	}
	dir := filepath.Join(dataDir, "tasks", taskID, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("ask-operator-%d%s", time.Now().Unix(), ext)
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return nil, err
	}
	return []chatAttachment{{Name: name, Path: "uploads/" + name, Size: st.Size()}}, nil
}
