package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	wireAgentAugment(pg, skillDir, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, orig) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })

	// after: the Skill meta-tool is packed in
	var def agent.DeferredInfo
	extra, def, cleanup = agent.ToolAugment(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}
	if !strings.Contains(def.SkillGuidance, skillName) {
		t.Fatalf("expected SkillGuidance to advertise visible skill %q, got %q", skillName, def.SkillGuidance)
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

func containsCJK(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Han) {
			return true
		}
	}
	return false
}

func TestLocalizedShellSessionTools_ZeroCJK(t *testing.T) {
	tools := localizedShellSessionTools()
	if len(tools) != 5 {
		t.Fatalf("expected 5 shell session tools, got %d", len(tools))
	}
	for _, tl := range tools {
		if containsCJK(tl.Description()) {
			t.Errorf("tool %s description still contains CJK: %q", tl.Name(), tl.Description())
		}
		rawSchema, err := json.Marshal(tl.InputSchema())
		if err != nil {
			t.Fatalf("marshal schema for %s: %v", tl.Name(), err)
		}
		if containsCJK(string(rawSchema)) {
			t.Errorf("tool %s schema still contains CJK: %s", tl.Name(), string(rawSchema))
		}
	}
}

func TestBuildSkillGuidance_UTF8AndScriptGuard(t *testing.T) {
	reg := skill.NewRegistry()
	longThaiDesc := strings.Repeat("คู่มือการเขียนภาษาไทยที่ชัดเจนและเป็นทางการ ", 12)
	reg.Add(skill.Skill{
		Name:        "thai-clear-technical-writing",
		Description: longThaiDesc,
	})
	guidance := buildSkillGuidance(reg)
	if !utf8.ValidString(guidance) {
		t.Fatalf("buildSkillGuidance produced invalid UTF-8 string")
	}
	if containsCJK(guidance) {
		t.Fatalf("buildSkillGuidance must not contain CJK characters")
	}
	if !strings.Contains(guidance, "Strict Script Purity Rule") {
		t.Fatalf("expected Strict Script Purity Rule in SkillGuidance")
	}
}
