package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/quickscan"
)

func TestRecordFactBoundToAutoAndPentestWithTaskIDSchema(t *testing.T) {
	seeds := agent.BuiltinToolSeeds()
	var rf *agent.ToolSeed
	for i := range seeds {
		if seeds[i].Key == "record_fact" {
			rf = &seeds[i]
			break
		}
	}
	if rf == nil {
		t.Fatal("record_fact not found in BuiltinToolSeeds")
	}
	for _, want := range []string{"worker", "mainagent", "auto", "pentest"} {
		if !contains(rf.Agents, want) {
			t.Errorf("record_fact default agents = %v, missing %q", rf.Agents, want)
		}
	}
	props, _ := rf.Schema["properties"].(map[string]any)
	if _, ok := props["task_id"]; !ok {
		t.Errorf("record_fact schema missing optional task_id property for /chat persistence")
	}
}

func TestEvaluatePreReportPersistenceGate(t *testing.T) {
	// Case 1: Chat ran 43 Bash/tool calls (like Task #63) with 0 report_finding and 0 record_fact -> MUST trigger gate!
	blocked := evaluatePreReportPersistenceGate(63, chatPersistenceCounts{
		TechToolCalls:        43,
		ReportFindingCalls:   0,
		RecordFactCalls:      0,
		ExistingTaskFindings: 3,
		ExistingTaskFacts:    4,
	})
	if blocked == nil {
		t.Fatal("expected pre-report persistence gate to trigger when tech calls >= 3 and 0 findings/facts recorded in chat")
	}
	if blocked["needs_persistence"] != true || blocked["ok"] != false {
		t.Fatalf("unexpected gate payload: %v", blocked)
	}
	instr, _ := blocked["instruction"].(string)
	if !strings.Contains(instr, "report_finding") || !strings.Contains(instr, "record_fact") || !strings.Contains(instr, "confirm_all_persisted=true") {
		t.Fatalf("gate instruction missing required guidance: %s", instr)
	}

	// Case 2: Once agent persisted at least one finding -> gate passes!
	if got := evaluatePreReportPersistenceGate(63, chatPersistenceCounts{
		TechToolCalls:      12,
		ReportFindingCalls: 1,
		RecordFactCalls:    0,
	}); got != nil {
		t.Fatalf("expected gate to allow report once report_finding was called, got %v", got)
	}

	// Case 3: Once agent persisted at least one fact -> gate passes!
	if got := evaluatePreReportPersistenceGate(63, chatPersistenceCounts{
		TechToolCalls:      5,
		ReportFindingCalls: 0,
		RecordFactCalls:    1,
	}); got != nil {
		t.Fatalf("expected gate to allow report once record_fact was called, got %v", got)
	}

	// Case 4: Pure report generation request with <3 tech calls in chat -> gate passes!
	if got := evaluatePreReportPersistenceGate(63, chatPersistenceCounts{
		TechToolCalls:      2,
		ReportFindingCalls: 0,
		RecordFactCalls:    0,
	}); got != nil {
		t.Fatalf("expected gate to allow report with <3 tech calls, got %v", got)
	}
}

func TestWantsDeepMissionExecutionAndDelegatorDirective(t *testing.T) {
	shouldWake := []string{
		"ตรวจเชิงลึกพอร์ต 3389 กับ IIS เพิ่มให้หน่อย",
		"สแกนต่อเลย",
		"ขยายไปทดสอบช่องโหว่เพิ่มเติม",
		"/deepscan 103.29.189.74",
		"investigate open ports and exploit paths",
	}
	for _, msg := range shouldWake {
		if !wantsDeepMissionExecution(msg) {
			t.Errorf("wantsDeepMissionExecution(%q) = false, want true", msg)
		}
	}

	shouldNotWake := []string{
		"สถานะการตรวจสอบเป็นยังไงบ้าง",
		"สรุปผลหน่อย",
		"สร้างรายงาน docx ให้หน่อย",
		"generate report for this task",
	}
	for _, msg := range shouldNotWake {
		if wantsDeepMissionExecution(msg) {
			t.Errorf("wantsDeepMissionExecution(%q) = true, want false", msg)
		}
	}

	brief := &quickscan.MissionBrief{
		MissionNature:     "incident_compromise_triage",
		CoreQuestion:      "ตรวจว่า 103.29.189.74 ถูกบุกรุกหรือไม่",
		ExpectedOutputs:   []string{"คำตัดสินสถานะการบุกรุก"},
		RecommendedEngine: "deep_autonomous",
		ReportFraming:     "incident_triage",
	}
	dir := formatDeepScanDelegatorDirective(63, "103.29.189.74", "resumed", "running", "", brief)
	if !strings.Contains(dir, "Do NOT run duplicate curl/nmap/Bash") || !strings.Contains(dir, "/function/tasks/detail?id=63") || !strings.Contains(dir, "[CASE ASSESSMENT BRIEF]") {
		t.Fatalf("delegator directive missing required anti-duplication rule, task link, or brief: %s", dir)
	}
}

func TestIsTaskCapableChatAgent(t *testing.T) {
	capable := []string{"auto", "pentest", "retester", "AUTO", "Pentest", "incident_responder", "cloud_auditor"}
	for _, key := range capable {
		if !isTaskCapableChatAgent(key) {
			t.Errorf("isTaskCapableChatAgent(%q) = false, want true", key)
		}
	}

	nonCapable := []string{"", "   ", "chatbot", "reporter", "goals", "planner", "worker", "mainagent", "CHATBOT"}
	for _, key := range nonCapable {
		if isTaskCapableChatAgent(key) {
			t.Errorf("isTaskCapableChatAgent(%q) = true, want false", key)
		}
	}
}

func TestEngineBootstrappingGuard(t *testing.T) {
	e := &Engine{}
	if e.isBootstrapping("63") {
		t.Fatalf("expected task 63 not to be bootstrapping initially")
	}
	e.setBootstrapping("63", true)
	if !e.isBootstrapping("63") {
		t.Fatalf("expected task 63 to be bootstrapping after setBootstrapping(true)")
	}
	if e.isBootstrapping("64") {
		t.Fatalf("expected unrelated task 64 not to be bootstrapping")
	}
	e.setBootstrapping("63", false)
	if e.isBootstrapping("63") {
		t.Fatalf("expected task 63 not to be bootstrapping after setBootstrapping(false)")
	}
}

