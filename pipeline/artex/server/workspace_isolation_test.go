package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/quickscan"
)

func TestSanitizeAssetFolderSlug(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://103.29.189.74/login?x=1", "103.29.189.74"},
		{"https://api.example.com:8443/v1", "api.example.com_8443"},
		{"http://portal.gov.th:80/home", "portal.gov.th"},
		{"10.255.250.102:8080", "10.255.250.102_8080"},
		{"../../etc/passwd", "etc-passwd"},
		{"", "general"},
	}
	for _, tc := range cases {
		if got := sanitizeAssetFolderSlug(tc.in); got != tc.want {
			t.Errorf("sanitizeAssetFolderSlug(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAutoTaskAssetWorkspacesAndCrossTaskIsolation(t *testing.T) {
	origRoot := sharedWorkspaceRoot
	sharedWorkspaceRoot = t.TempDir()
	defer func() { sharedWorkspaceRoot = origRoot }()

	// Auto-provision multi-asset task 62
	primary62, all62 := ensureTaskAssetsWorkspaces(62, []string{"https://103.29.189.74", "https://api.turbon.example:8443"})
	if len(all62) != 2 {
		t.Fatalf("expected 2 asset workspaces for task 62, got %d (%v)", len(all62), all62)
	}
	for _, sub := range []string{"uploads", "folders", "artifacts"} {
		if st, err := os.Stat(filepath.Join(primary62, sub)); err != nil || !st.IsDir() {
			t.Fatalf("expected isolated subdir %s under %s", sub, primary62)
		}
	}

	// Auto-provision task 17 (AEON)
	dir17, err := ensureTaskAssetWorkspace(17, "aeon.co.th")
	if err != nil {
		t.Fatalf("ensureTaskAssetWorkspace(17): %v", err)
	}

	// Strict scope checks: Task 62 can ONLY access task-62 paths, NEVER task-17 or legacy global dirs
	if !workspacePathBelongsToScope(primary62, 62, 424) {
		t.Fatalf("task 62 should own %s", primary62)
	}
	if workspacePathBelongsToScope(dir17, 62, 424) {
		t.Fatalf("CROSS-TASK LEAK: task 62 must NEVER accept task 17 workspace %s", dir17)
	}
	if workspacePathBelongsToScope(primary62, 17, 100) {
		t.Fatalf("CROSS-TASK LEAK: task 17 must NEVER accept task 62 workspace %s", primary62)
	}
	for _, legacy := range []string{
		filepath.Join(sharedWorkspaceRoot, "shared"),
		filepath.Join(sharedWorkspaceRoot, "shared", "uploads"),
		filepath.Join(sharedWorkspaceRoot, "shared", "uploads", "foo.jpg"),
		filepath.Join(sharedWorkspaceRoot, "shared", "uploaded-folder"),
		filepath.Join(sharedWorkspaceRoot, "shared", "uploaded-folder", "original_files"),
	} {
		if !isLegacyUnscopedSharedPath(legacy) {
			t.Fatalf("expected %q to be flagged as legacy unscoped shared path", legacy)
		}
		if workspacePathBelongsToScope(legacy, 62, 424) {
			t.Fatalf("legacy global path %q must NEVER be allowed for task 62", legacy)
		}
	}
}

func TestMigrateConvUploadsToTaskWorkspaceIsolation(t *testing.T) {
	origRoot := sharedWorkspaceRoot
	sharedWorkspaceRoot = t.TempDir()
	defer func() { sharedWorkspaceRoot = origRoot }()

	conv424, err := ensureConvWorkspace(424)
	if err != nil {
		t.Fatalf("ensureConvWorkspace(424): %v", err)
	}
	conv999, err := ensureConvWorkspace(999)
	if err != nil {
		t.Fatalf("ensureConvWorkspace(999): %v", err)
	}
	if err := os.WriteFile(filepath.Join(conv424, "uploads", "turbon_email.jpg"), []byte("img62"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conv999, "uploads", "aeon_secret.py"), []byte("secret17"), 0o644); err != nil {
		t.Fatal(err)
	}

	task62Dir, err := ensureTaskAssetWorkspace(62, "103.29.189.74")
	if err != nil {
		t.Fatal(err)
	}
	copied := migrateConvUploadsToTaskWorkspace(424, task62Dir)
	if copied != 1 {
		t.Fatalf("expected 1 migrated file from conv-424, got %d", copied)
	}
	if _, err := os.Stat(filepath.Join(task62Dir, "uploads", "turbon_email.jpg")); err != nil {
		t.Fatalf("expected turbon_email.jpg inside task-62 dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(task62Dir, "uploads", "aeon_secret.py")); !os.IsNotExist(err) {
		t.Fatalf("CROSS-CONV LEAK: conv-999 file must NOT exist in task-62 dir")
	}
}

func TestHasAnalyzableSourceFilesAndStatusGuard(t *testing.T) {
	imgDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(imgDir, "messageImage_1798606720950.jpg"), []byte("fakejpg"), 0o644)
	_ = os.WriteFile(filepath.Join(imgDir, "report.pdf"), []byte("fakepdf"), 0o644)
	if hasAnalyzableSourceFiles(imgDir) {
		t.Fatalf("image/PDF-only folder must NOT be treated as SAST-analyzable source code")
	}
	if hasAnalyzableSourceFiles(filepath.Join(imgDir, "messageImage_1798606720950.jpg")) {
		t.Fatalf("single image upload must NOT trigger SAST")
	}

	codeDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(codeDir, "app.py"), []byte("print('ok')\n"), 0o644)
	if !hasAnalyzableSourceFiles(codeDir) {
		t.Fatalf("directory with app.py should be SAST-analyzable")
	}

	if !isStatusOrQuestionOnlyMsg("สถานะการตรวจสอบเป็นยังไงบ้าง") {
		t.Fatalf("status question must be detected as status-only")
	}
	if isStatusOrQuestionOnlyMsg("ขยายไป DAST G4-G6") {
		t.Fatalf("explicit DAST gate command must NOT be blocked as status-only")
	}
	if isStatusOrQuestionOnlyMsg("รัน SAST ตรวจโค้ดโฟลเดอร์นี้") {
		t.Fatalf("explicit SAST command must NOT be blocked as status-only")
	}
}

func TestQuickScanDirectiveNeverFallsBackToSASTOnDAST(t *testing.T) {
	// Even if a workspace path is provided, an explicit DAST G4-G6 request MUST stay DAST with zero SourcePath.
	assigned, err := quickscan.ParseAndGroundDirective(
		`{"should_start_scan":true,"scan_kind":"sast","operation":"sast","source_path":"/workspace/shared/tasks/task-62/103.29.189.74"}`,
		"ขยายไป DAST G4-G6",
		"/workspace/shared/tasks/task-62/103.29.189.74",
		[]string{"103.29.189.74"},
		"adaptive_hunter",
		"full",
	)
	if err != nil {
		t.Fatalf("ParseAndGroundDirective: %v", err)
	}
	if assigned.ScanKind != "dast" {
		t.Fatalf("expected scan_kind=dast for DAST G4-G6 request, got %q", assigned.ScanKind)
	}
	if assigned.SourcePath != "" {
		t.Fatalf("expected empty source_path for DAST request, got %q", assigned.SourcePath)
	}
	if assigned.TargetURL != "103.29.189.74" {
		t.Fatalf("expected grounded target_url=103.29.189.74, got %q", assigned.TargetURL)
	}
	if len(assigned.QuickGates) != 3 || assigned.QuickGates[0] != "G4" || assigned.QuickGates[1] != "G5" || assigned.QuickGates[2] != "G6" {
		t.Fatalf("expected quick_gates=[G4 G5 G6], got %v", assigned.QuickGates)
	}
}
