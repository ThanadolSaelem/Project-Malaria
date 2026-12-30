package server

import (
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reTaskWorkspaceSegment = regexp.MustCompile(`(?i)^task-(\d+)$`)
	reConvWorkspaceSegment = regexp.MustCompile(`(?i)^conv-(\d+)$`)
)

// sanitizeAssetFolderSlug converts a target URL, IP:port, domain, or asset label
// into a clean, collision-resistant, path-traversal-safe folder name.
func sanitizeAssetFolderSlug(target string) string {
	raw := strings.TrimSpace(target)
	if raw == "" {
		return "general"
	}
	candidate := ""
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			candidate = strings.ToLower(u.Hostname())
			if p := strings.TrimSpace(u.Port()); p != "" && p != "80" && p != "443" {
				candidate += "_" + p
			}
		}
	}
	if candidate == "" {
		if _, host, port, ok := parseTarget(raw); ok && host != "" {
			candidate = strings.ToLower(host)
			if port > 0 && port != 80 && port != 443 {
				candidate += "_" + strconv.Itoa(port)
			}
		}
	}
	if candidate == "" {
		candidate = strings.ToLower(raw)
	}
	slug := sanitizeFolderSegment(candidate)
	slug = strings.Trim(slug, ".-_")
	if slug == "" || slug == "item" {
		return "general"
	}
	if len(slug) > 64 {
		slug = strings.Trim(slug[:64], ".-_")
	}
	if slug == "" {
		return "general"
	}
	return slug
}

// isLegacyUnscopedSharedPath returns true for old global shared upload directories
// (/workspace/shared/uploads, /workspace/shared/uploaded-folder, or bare /workspace/shared)
// that caused cross-task contamination.
func isLegacyUnscopedSharedPath(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(s)))
	rootNorm := strings.ToLower(filepath.ToSlash(filepath.Clean(sharedWorkspaceRoot)))
	sharedBase := rootNorm + "/shared"
	if norm == sharedBase {
		return true
	}
	for _, legacy := range []string{
		sharedBase + "/uploads",
		sharedBase + "/uploaded-folder",
		"/shared/uploads",
		"/shared/uploaded-folder",
	} {
		if norm == legacy || strings.HasPrefix(norm, legacy+"/") || strings.Contains(norm, legacy+"/") || strings.HasSuffix(norm, legacy) {
			return true
		}
	}
	return false
}

// parseTaskIDFromWorkspacePath extracts <id> from .../shared/tasks/task-<id>/...
func parseTaskIDFromWorkspacePath(p string) (int64, bool) {
	norm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "tasks") {
			if m := reTaskWorkspaceSegment.FindStringSubmatch(parts[i+1]); len(m) == 2 {
				if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && id > 0 {
					return id, true
				}
			}
		}
	}
	return 0, false
}

// parseConvIDFromWorkspacePath extracts <id> from .../shared/chats/conv-<id>/...
func parseConvIDFromWorkspacePath(p string) (int64, bool) {
	norm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "chats") {
			if m := reConvWorkspaceSegment.FindStringSubmatch(parts[i+1]); len(m) == 2 {
				if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && id > 0 {
					return id, true
				}
			}
		}
	}
	return 0, false
}

// workspacePathBelongsToScope checks whether wsPath is safe to use for (taskID, convID).
// It strictly rejects legacy global upload paths and any path owned by a different task or conversation.
func workspacePathBelongsToScope(wsPath string, taskID, convID int64) bool {
	s := strings.TrimSpace(wsPath)
	if s == "" || isLegacyUnscopedSharedPath(s) {
		return false
	}
	if pTaskID, ok := parseTaskIDFromWorkspacePath(s); ok {
		return taskID > 0 && pTaskID == taskID
	}
	if pConvID, ok := parseConvIDFromWorkspacePath(s); ok {
		return convID > 0 && pConvID == convID
	}
	// Reject unscoped drafts from another scope when taskID is known.
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(s)))
	if strings.Contains(norm, "/shared/drafts/") || strings.Contains(norm, "/shared/sessions/") {
		return taskID == 0 && convID == 0
	}
	return true
}

func ensureIsolatedDirTree(base string, subdirs ...string) (string, error) {
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	for _, sub := range subdirs {
		if sub == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Join(base, sub), 0o755); err != nil {
			return "", err
		}
	}
	return base, nil
}

// ensureTaskAssetWorkspace auto-creates /workspace/shared/tasks/task-<taskID>/<asset-slug>/
// along with isolated uploads/, folders/, and artifacts/ subdirectories.
func ensureTaskAssetWorkspace(taskID int64, assetTarget string) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("invalid taskID: %d", taskID)
	}
	assetSlug := sanitizeAssetFolderSlug(assetTarget)
	base := filepath.Join(sharedWorkspaceRoot, "shared", "tasks", fmt.Sprintf("task-%d", taskID), assetSlug)
	return ensureIsolatedDirTree(base, "uploads", "folders", "artifacts")
}

// ensureTaskAssetsWorkspaces auto-provisions one isolated folder per unique asset/target
// under /workspace/shared/tasks/task-<taskID>/<asset-slug>/.
func ensureTaskAssetsWorkspaces(taskID int64, targets []string) (string, []string) {
	if taskID <= 0 {
		return "", nil
	}
	if len(targets) == 0 {
		if dir, err := ensureTaskAssetWorkspace(taskID, "general"); err == nil {
			return dir, []string{dir}
		}
		return "", nil
	}
	seen := map[string]bool{}
	var dirs []string
	for _, t := range targets {
		slug := sanitizeAssetFolderSlug(t)
		if seen[slug] {
			continue
		}
		seen[slug] = true
		if dir, err := ensureTaskAssetWorkspace(taskID, t); err == nil {
			dirs = append(dirs, dir)
		}
	}
	if len(dirs) == 0 {
		if dir, err := ensureTaskAssetWorkspace(taskID, "general"); err == nil {
			return dir, []string{dir}
		}
		return "", nil
	}
	return dirs[0], dirs
}

// ensureConvWorkspace auto-creates /workspace/shared/chats/conv-<convID>/ for pre-task chat uploads.
func ensureConvWorkspace(convID int64) (string, error) {
	if convID <= 0 {
		return "", fmt.Errorf("invalid convID: %d", convID)
	}
	base := filepath.Join(sharedWorkspaceRoot, "shared", "chats", fmt.Sprintf("conv-%d", convID))
	return ensureIsolatedDirTree(base, "uploads", "folders")
}

// ensureScopedMiscWorkspace auto-creates /workspace/shared/<subSlug>/<idSlug>/ for drafts or ad-hoc sessions.
func ensureScopedMiscWorkspace(sub, id string) (string, error) {
	subSlug := sanitizeFolderSegment(sub)
	if subSlug == "" {
		subSlug = "drafts"
	}
	idSlug := sanitizeFolderSegment(id)
	if idSlug == "" {
		idSlug = "default"
	}
	base := filepath.Join(sharedWorkspaceRoot, "shared", subSlug, idSlug)
	return ensureIsolatedDirTree(base, "uploads", "folders")
}

// migrateConvUploadsToTaskWorkspace copies any pre-task files uploaded in conv-<convID>
// into the newly provisioned task-<taskID>/<asset-slug>/ workspace without overwriting
// existing files and without touching any other conversation or task.
func migrateConvUploadsToTaskWorkspace(convID int64, taskAssetDir string) int {
	if convID <= 0 || strings.TrimSpace(taskAssetDir) == "" {
		return 0
	}
	convDir := filepath.Join(sharedWorkspaceRoot, "shared", "chats", fmt.Sprintf("conv-%d", convID))
	info, err := os.Stat(convDir)
	if err != nil || !info.IsDir() {
		return 0
	}
	copied := 0
	for _, sub := range []string{"uploads", "folders"} {
		srcRoot := filepath.Join(convDir, sub)
		if st, serr := os.Stat(srcRoot); serr != nil || !st.IsDir() {
			continue
		}
		dstRoot := filepath.Join(taskAssetDir, sub)
		_ = filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || p == srcRoot {
				return nil
			}
			rel, rerr := filepath.Rel(srcRoot, p)
			if rerr != nil || rel == "" || strings.HasPrefix(rel, "..") {
				return nil
			}
			dst := filepath.Join(dstRoot, rel)
			if d.IsDir() {
				_ = os.MkdirAll(dst, 0o755)
				return nil
			}
			if _, stErr := os.Stat(dst); stErr == nil {
				return nil // already present
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return nil
			}
			if copyFileOnce(p, dst) == nil {
				copied++
			}
			return nil
		})
	}
	return copied
}

func copyFileOnce(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// resolveTaskIsolatedWorkspace returns (and auto-provisions) the isolated folder for taskID.
// If an asset subfolder already exists under task-<taskID>/ and preferredTarget is empty, it reuses it.
func (s *Server) resolveTaskIsolatedWorkspace(taskID int64, preferredTarget string) string {
	if taskID <= 0 {
		return ""
	}
	target := strings.TrimSpace(preferredTarget)
	if target == "" && s != nil {
		_, _, metaTarget, _, _ := s.taskPrimaryMetadata(taskID)
		target = strings.TrimSpace(metaTarget)
	}
	taskRoot := filepath.Join(sharedWorkspaceRoot, "shared", "tasks", fmt.Sprintf("task-%d", taskID))
	if target == "" {
		if entries, err := os.ReadDir(taskRoot); err == nil {
			var dirs []string
			for _, e := range entries {
				if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
					dirs = append(dirs, e.Name())
				}
			}
			sort.Strings(dirs)
			for _, name := range dirs {
				if name != "general" {
					return filepath.Join(taskRoot, name)
				}
			}
			if len(dirs) > 0 {
				return filepath.Join(taskRoot, dirs[0])
			}
		}
	}
	dir, err := ensureTaskAssetWorkspace(taskID, target)
	if err != nil {
		return ""
	}
	return dir
}

// resolveExistingTaskWorkspace returns an existing isolated folder for taskID without creating
// an empty directory when none exists yet (used for read-only briefings/dossiers).
func (s *Server) resolveExistingTaskWorkspace(taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	taskRoot := filepath.Join(sharedWorkspaceRoot, "shared", "tasks", fmt.Sprintf("task-%d", taskID))
	entries, err := os.ReadDir(taskRoot)
	if err != nil {
		return ""
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for _, name := range dirs {
		if name != "general" {
			return filepath.Join(taskRoot, name)
		}
	}
	if len(dirs) > 0 {
		return filepath.Join(taskRoot, dirs[0])
	}
	return ""
}

// resolveUploadScopeBase resolves and auto-creates the isolated workspace base directory
// for a chatUpload call (task, session/conv, or staging/draft).
func (s *Server) resolveUploadScopeBase(sub, id string) (baseDir string, taskID int64, convID int64, err error) {
	switch sub {
	case "tasks":
		rawID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "task-")
		if tid, perr := strconv.ParseInt(rawID, 10, 64); perr == nil && tid > 0 {
			taskID = tid
			target := ""
			if s != nil {
				_, _, metaTarget, _, _ := s.taskPrimaryMetadata(tid)
				target = strings.TrimSpace(metaTarget)
				if target == "" && s.m != nil {
					if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok && t != nil {
						target = strings.TrimSpace(t.Name)
					}
				}
			}
			dir, derr := ensureTaskAssetWorkspace(tid, target)
			return dir, tid, 0, derr
		}
	case "sessions":
		if m := reConvWorkspaceSegment.FindStringSubmatch(strings.TrimSpace(id)); len(m) == 2 {
			if cid, perr := strconv.ParseInt(m[1], 10, 64); perr == nil && cid > 0 {
				convID = cid
				if s != nil && s.m != nil && s.m.pg != nil {
					if links, lerr := s.m.pg.ListConversationLinks(cid); lerr == nil {
						for _, l := range links {
							if l.TaskID != nil && *l.TaskID > 0 {
								dir, derr := ensureTaskAssetWorkspace(*l.TaskID, l.Target)
								return dir, *l.TaskID, cid, derr
							}
						}
					}
				}
				dir, derr := ensureConvWorkspace(cid)
				return dir, 0, cid, derr
			}
		}
	}
	dir, derr := ensureScopedMiscWorkspace(sub, id)
	return dir, 0, 0, derr
}

// isAnalyzableSourceFile checks if a single filename is a source code, script, IaC,
// or package manifest file suitable for SAST/SCA (explicitly excluding images & office docs).
func isAnalyzableSourceFile(name string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(name)))
	if base == "" {
		return false
	}
	switch base {
	case "dockerfile", "makefile", "jenkinsfile", "vagrantfile",
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum", "requirements.txt", "pyproject.toml", "pipfile", "poetry.lock",
		"pom.xml", "build.gradle", "build.gradle.kts", "cargo.toml", "cargo.lock",
		"composer.json", "composer.lock", "gemfile", "gemfile.lock":
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
		".go", ".java", ".kt", ".kts", ".scala", ".php", ".rb", ".rs",
		".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".m",
		".sh", ".bash", ".zsh", ".ps1", ".bat", ".pl", ".lua",
		".sql", ".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".toml",
		".html", ".htm", ".vue", ".svelte", ".xml", ".jsp", ".asp", ".aspx",
		".env", ".conf", ".ini", ".properties":
		return true
	}
	return false
}

// hasAnalyzableSourceFiles returns true if targetPath is a source code file or a directory
// containing at least one analyzable source/config/manifest file. Pure image/PDF/Office
// uploads return false so they NEVER falsely trigger SAST.
func hasAnalyzableSourceFiles(targetPath string) bool {
	p := strings.TrimSpace(targetPath)
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return isAnalyzableSourceFile(info.Name())
	}
	found := false
	scanned := 0
	_ = filepath.WalkDir(p, func(cur string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if cur != p && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "__pycache__" || name == "venv" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		scanned++
		if isAnalyzableSourceFile(d.Name()) {
			found = true
			return fs.SkipAll
		}
		if scanned >= 400 {
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// isStatusOrQuestionOnlyMsg detects pure status/summary/conversational questions
// that have no explicit scan command and should NEVER auto-launch a new Quick Scan.
func isStatusOrQuestionOnlyMsg(userMsg string) bool {
	low := strings.ToLower(strings.TrimSpace(userMsg))
	if low == "" {
		return true
	}
	if strings.HasPrefix(low, "/") {
		return false
	}
	// Explicit scan/action triggers override question phrasing
	actionTokens := []string{
		"ขยายไป", "สแกน", "รัน ", "รันต่อ", "เริ่มตรวจ", "ตรวจเว็บ", "ตรวจโค้ด", "วิเคราะห์โค้ด",
		"quick scan", "quickscan", "deep scan", "deepscan", "pentest", "sast", "dast",
		"retest", "retry", "test_only", "explore_only",
		"g1", "g2", "g3", "g4", "g5", "g6", "s1", "s2", "s3", "s4", "s5",
		"scan ", "audit ", "exploit", "fuzz",
	}
	for _, tok := range actionTokens {
		if strings.Contains(low, tok) {
			return false
		}
	}
	statusTokens := []string{
		"สถานะ", "เป็นยังไง", "เป็นอย่างไร", "ถึงไหน", "เสร็จหรือยัง", "เสร็จยัง",
		"คืบหน้า", "สรุปผล", "เจออะไร", "พบอะไร", "มีอะไรบ้าง", "ผลเป็นไง",
		"status", "progress", "what did you find", "summary", "how is it going",
	}
	for _, tok := range statusTokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}
