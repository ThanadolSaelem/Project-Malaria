package quickscan

import (
	"strings"
	"testing"
)

func TestDefaultMissionBriefZeroVABias(t *testing.T) {
	// Real case: ThaiCERT email asking whether 103.29.189.74 was compromised / exposed intrusion files
	// Even when the UI mode is "quick", it MUST classify as incident_compromise_triage & deep_autonomous (NOT generic Web VA!)
	b := DefaultMissionBrief(
		"ฝ่ายเฝ้าระวัง ได้รับอีเมลจากคุณ Navneet Raj เรื่อง พบเซิร์ฟเวอร์ในประเทศไทย IP Address 103.29.189.74 ที่อาจถูกบุกรุกและเปิดเผยไฟล์ที่เกี่ยวข้องกับการโจมตี dump ไฟล์จาก IP นี้แล้วตรวจได้ไหม",
		"quick",
		[]string{"103.29.189.74"},
		"",
	)
	if b.MissionNature != "incident_compromise_triage" {
		t.Fatalf("expected incident_compromise_triage, got %q", b.MissionNature)
	}
	if b.FitsQuickScan() {
		t.Fatalf("compromise triage must NOT blindly route into Quick Scan Web VA (engine=%q)", b.RecommendedEngine)
	}
	if b.ReportFraming != "incident_triage" {
		t.Fatalf("expected report_framing=incident_triage, got %q", b.ReportFraming)
	}
	if len(b.ExpectedOutputs) == 0 || len(b.RecommendedApproach) == 0 || len(b.OutOfScopeOrNoise) == 0 {
		t.Fatalf("expected non-empty expected_outputs, recommended_approach, and out_of_scope_or_noise: %+v", b)
	}

	// Explicit VA / Quick Scan request SHOULD still fit Quick Scan DAST
	va := DefaultMissionBrief(
		"ทำ VA ตรวจช่องโหว่ OWASP และ security headers เว็บ https://portal.example.go.th",
		"quick",
		[]string{"https://portal.example.go.th"},
		"",
	)
	if va.MissionNature != "vulnerability_assessment" || !va.FitsQuickScan() || va.RecommendedEngine != "quick_dast" {
		t.Fatalf("expected explicit VA in quick mode -> quick_dast, got %+v", va)
	}

	// Explicit OSINT / C2 check should NOT force Web VA
	osint := DefaultMissionBrief(
		"ช่วยค้นหาข้อมูล C2 server และ OSINT attribution ของ 199.19.95.66",
		"quick",
		[]string{"199.19.95.66"},
		"",
	)
	if osint.MissionNature != "osint_threat_intel" || osint.FitsQuickScan() || osint.ReportFraming != "attacker_infra" {
		t.Fatalf("expected osint_threat_intel + deep_autonomous + attacker_infra, got %+v", osint)
	}
}

func TestParseAndGroundMissionBriefAntiHallucinationAndVAGuard(t *testing.T) {
	// Even if an LLM mistakenly emits recommended_engine="quick_dast" for an incident_compromise_triage
	// AND hallucinates an unmentioned target, GroundMissionBrief must strip the hallucinated target
	// and override engine to deep_autonomous!
	raw := `{
		"mission_nature": "incident_compromise_triage",
		"core_question": "ตรวจสอบว่า 103.29.189.74:8080 ถูกบุกรุกและยังมีไฟล์โจมตีหลงเหลือหรือไม่",
		"expected_outputs": ["คำตัดสินสถานะการบุกรุก", "สถานะพอร์ต 8080 และไฟล์ตกค้าง"],
		"recommended_approach": ["ตรวจสอบพอร์ต 8080", "เช็ค passive intel"],
		"focus_targets": ["http://103.29.189.74:8080/", "http://hallucinated.evil.test/"],
		"out_of_scope_or_noise": ["Missing HTTP Security Headers"],
		"recommended_engine": "quick_dast",
		"report_framing": "incident_triage",
		"rationale": "Incident triage case"
	}`
	b, err := ParseAndGroundMissionBrief(
		raw,
		"ตรวจว่า http://103.29.189.74:8080/ ถูกบุกรุกหรือไม่",
		"quick",
		[]string{"http://103.29.189.74:8080/"},
		"",
	)
	if err != nil {
		t.Fatalf("ParseAndGroundMissionBrief error: %v", err)
	}
	if b.RecommendedEngine != "deep_autonomous" {
		t.Fatalf("expected VA guard to force deep_autonomous for incident_compromise_triage, got %q", b.RecommendedEngine)
	}
	for _, ft := range b.FocusTargets {
		if strings.Contains(ft, "hallucinated.evil.test") {
			t.Fatalf("hallucinated target leaked into focus_targets: %v", b.FocusTargets)
		}
	}
	formatted := b.FormatForTaskGoal("ตรวจว่า http://103.29.189.74:8080/ ถูกบุกรุกหรือไม่")
	for _, want := range []string{"[CASE ASSESSMENT BRIEF]", "Mission Nature: incident_compromise_triage", "Report Framing: incident_triage", "Missing HTTP Security Headers"} {
		if !strings.Contains(formatted, want) {
			t.Fatalf("FormatForTaskGoal missing %q:\n%s", want, formatted)
		}
	}
}
