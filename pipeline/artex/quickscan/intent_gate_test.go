package quickscan

import "testing"

func TestClassifyChatScanIntentFailSafe(t *testing.T) {
	noTaskCases := []struct {
		msg    string
		engine string
	}{
		{"เช็ค header ของ https://franchise.dbd.go.th แปปเดียว", "quick"},
		{"เช็ค header ของ https://franchise.dbd.go.th แปปเดียว", "deep"},
		{"ช่วยดู response header กับ TLS cert ของ https://example.com หน่อย", "deep"},
		{"https://example.com เข้าได้ไหม ใช้ framework อะไร", "quick"},
		{"ไม่ต้องสร้าง task แค่ดู robots.txt ของ https://example.com", "deep"},
		{"อย่าเพิ่งสแกน https://example.com แค่ถามก่อน", "quick"},
		{"just check headers on https://example.com", "quick"},
		{"https://example.com", "deep"},
		{"เริ่มสแกน https://example.com", "chat"}, // Chat-Only mode blocks auto-scan!
		{"ตรวจช่องโหว่ https://example.com", "chat"},
	}
	for _, tc := range noTaskCases {
		got := ClassifyChatScanIntent(tc.msg, tc.engine, false)
		if got.ShouldCreateTask {
			t.Errorf("expected NO task for (%q, engine=%s), but got ShouldCreateTask=true (%+v)", tc.msg, tc.engine, got)
		}
	}

	launchCases := []struct {
		msg        string
		engine     string
		wantEngine string
	}{
		{"เริ่มสแกน https://example.com", "quick", ""},
		{"สร้าง task ตรวจช่องโหว่ https://example.com", "deep", ""},
		{"ตรวจเว็บ https://example.com", "quick", ""},
		{"ตรวจเจาะลึก https://example.com", "quick", ""},
		{"run quick scan on https://example.com", "quick", ""},
		{"pentest https://example.com", "deep", ""},
		{"/scan https://example.com", "chat", ""},
		{"/quickscan https://example.com", "chat", "quick"},
		{"/deepscan https://example.com", "chat", "deep"},
	}
	for _, tc := range launchCases {
		got := ClassifyChatScanIntent(tc.msg, tc.engine, false)
		if !got.ShouldCreateTask {
			t.Errorf("expected ShouldCreateTask=true for (%q, engine=%s), got %+v", tc.msg, tc.engine, got)
		}
		if tc.wantEngine != "" && got.OverrideEngine != tc.wantEngine {
			t.Errorf("expected OverrideEngine=%q for %q, got %q", tc.wantEngine, tc.msg, got.OverrideEngine)
		}
	}
}
