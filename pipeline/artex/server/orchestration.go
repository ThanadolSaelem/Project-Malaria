package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// This file implements the P2 "cross-task orchestration tool set" (docs/benchmark-orchestration §2 P2). These are host tools — they need
// access to the Manager (any task's Store), the Engine (pause), and the task-creation flow, so they live in the server layer.
// Read tools redirect "the existing per-task tools" to run against the target task's store (build a temporary ToolSet
// and Call its corresponding tool), reusing exactly the same logic; control tools (spawn/pause) call Manager/Engine directly.
// Like the traffic tools, they are seeded into the tools table and bound per agent (visible only to agents they are bound to).

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // platform operation tools (create/edit skills/tools/MCP, for Auto)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] load failed: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	// PentAGI Lean Specialist Tool Budgets: withhold heavy schemas of secondary /
	// cross-task / administrative host tools from every-turn prompts while keeping
	// them 100% unlocked & listed in <available-deferred-tools> via SearchExtraTools /
	// ExecuteExtraTool. Core high-frequency specialist tools (search_exploits_and_web,
	// search_playbook_memory, capture_evidence_screenshot, traffic_search, traffic_get,
	// update_finding_report) remain EAGER for zero-hop execution.
	leanDeferredHostTools := map[string]bool{
		"list_tasks":               true,
		"list_llm_profiles":        true,
		"spawn_task":               true,
		"start_target_assessment":  true,
		"sync_scopesentry_assets":  true,
		"pause_task":               true,
		"get_task_graph":           true,
		"list_task_findings":       true,
		"add_task_hint":            true,
		"list_task_worker_traces":  true,
		"search_task_worker_traces": true,
		"get_finding_traffic":      true,
		"bind_finding_traffic":     true,
		"list_report_templates":    true,
		"generate_task_report":     true,
		"save_playbook_memory":     true,
		"sandbox_exec":             true,
		"sandbox_manage":           true,
		"web_dedup_and_mine_js":    true,
		"skeptical_judge_finding":  true,
		"get_task_auth_context":    true,
		"search_project_knowledge": true,
		"traffic_blob":             true,
		"get_compliance_checklist": true,
	}
	if allRows, err := s.m.pg.ListTools(); err == nil {
		for _, row := range allRows {
			if row.Enabled && leanDeferredHostTools[row.Key] && len(row.Agents) > 0 {
				if _, exists := deferred[row.Key]; !exists {
					deferred[row.Key] = row.Agents
				}
			}
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolStartTargetAssessment(),
		s.toolAssignQuickScanPipeline(),
		s.toolSyncScopeSentryAssets(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
		s.toolListReportTemplates(),
		s.toolGenerateTaskReport(),
		s.toolSearchPlaybookMemory(),
		s.toolSavePlaybookMemory(),
		s.toolSandboxExec(),
		s.toolSandboxManage(),
		s.toolWebDedupAndMineJS(),
		s.toolSkepticalJudgeFinding(),
		s.toolGetTaskAuthContext(),
		s.toolSearchProjectKnowledge(),
		s.toolCaptureEvidenceScreenshot(),
		s.toolSearchExploitsAndWeb(),
		s.toolGetComplianceChecklist(),
		s.toolUpdateComplianceChecklist(),
		s.toolComputerUse(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // generic wake-up (write ops without a dedicated callback go through it; no-op for read tools)
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → records an "orchestrator added N strategic hints: ..." entry and wakes the planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/run duration/parent task/LLM profile). The orchestration agent uses it to keep the big picture, see which tasks have been stuck too long, and which LLM each task uses. Run duration: running = created→now, terminal = created→last activity (seconds). llm_profile: the profile name used by the task's planner/worker; (active profile) = follows the global active one.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List the available LLM profiles: id, name, model, format, and whether one is the currently active profile. Use the id for spawn_task's llm_profile_id parameter to give a subtask its own LLM (e.g. a cheap model for recon, a strong model for exploitation). Never includes API keys.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a subtask and start its exploration engine; returns task_id. Use it to spin one piece of work (e.g. a challenge/a goal) off into an independent task. parent_ref is optional: set the parent task id of the current orchestration to link parent and child. Optionally pass target/company/company_id/scope so the task binds to Company Scope and Target Assets immediately.",
		objSchema(map[string]any{
			"description":            strParam("task description (short title)"),
			"goal":                   strParam("task goal (what to achieve)"),
			"target":                 strParam("optional: target URL, domain, IP, or CIDR to register in Company Scope & Assets and link to the task"),
			"company":                strParam("optional: organization/company name for scope attribution (auto-derived from target when omitted)"),
			"company_id":             map[string]any{"type": "integer", "description": "optional: existing company id to bind this task to"},
			"scope":                  strParam("optional: extra scope rules (domains, IPs, CIDRs)"),
			"parent_ref":             strParam("optional: parent task id (for parent-child linking)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("optional: ids of source tasks to inherit read-only (at most %d). The subtask may read the assets/conclusions those tasks already explored as its starting point; unlike parent_ref's plain parent-child pointer, this is content inheritance.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "optional: the LLM profile id this subtask's planner/worker uses (see list_llm_profiles); empty inherits the parent task, then falls back to the global active profile"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "optional: task-level timeout (seconds). When it fires, a graceful wrap-up runs and the task enters the timeout terminal state; empty or 0 = no time limit"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "optional: planner heartbeat interval (seconds). When this much time has passed since the last planning round ended/the task started with no trigger in between → run one planning round (deadlock backstop + wakes the planner to supervise in-flight workers). Empty or 0 = default 600 (10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "optional: enable for simple tasks to issue one seed intent at creation (content = description + goal) so a worker can start testing right away without waiting for the first planner round; default false (the standard plan-then-execute flow)."},
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				Target               string          `json:"target"`
				Company              string          `json:"company"`
				CompanyID            json.RawMessage `json:"company_id"`
				Scope                string          `json:"scope"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Unnamed task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// Read-only source-task inheritance: count cap + each id valid/deduped/existing, the same validation rules as HTTP task creation.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("invalid or duplicate source task id"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("source task #%d not found", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			gate, blockRules, gerr := s.resolveInheritedGateRules(ctx)
			if gerr != nil {
				return actool.Errorf(gerr.Error()), nil
			}

			targets := splitTargets(a.Target, nil)
			explicitCID := parseProfileID(a.CompanyID)
			hasTargetMeta := len(targets) > 0 || strings.TrimSpace(a.Company) != "" || explicitCID > 0 || strings.TrimSpace(a.Scope) != ""
			var companyID int64
			var finalCompany string
			var companyIDs []int64
			if hasTargetMeta && s.assetStore() != nil && s.companyStore() != nil {
				cid, cname, _, cerr := s.registerCompanyScopeAndAssets(targets, a.Company, explicitCID, a.Scope, 0, "spawn_task:"+a.Description)
				if cerr != nil {
					return actool.Errorf("company/scope registration failed: " + cerr.Error()), nil
				}
				companyID = cid
				finalCompany = cname
				if companyID > 0 {
					companyIDs = []int64{companyID}
				}
			}

			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				CompanyIDs:           companyIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
				InterceptRules:       blockRules,
				TargetGate:           gate,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			tid, _ := strconv.ParseInt(t.ID, 10, 64)
			var assetIDs []int64
			var linkedAssets int64
			if tid > 0 && hasTargetMeta {
				assetIDs = s.seedTargetAssets(s.assetStore(), targets, tid)
				if s.m.pg != nil {
					linkedAssets, _ = s.m.pg.SyncTaskCompanyAssets(tid)
				}
			}
			if convID := intercept.ConvIDFromContext(ctx); convID > 0 && s.m.pg != nil && tid > 0 {
				var cidPtr *int64
				if companyID > 0 {
					cidPtr = &companyID
				}
				_ = s.m.pg.UpsertConversationLink(db.ConversationLink{
					ConversationID: convID,
					TaskID:         &tid,
					CompanyID:      cidPtr,
					Target:         strings.TrimSpace(a.Target),
				})
			}
			// Shared post-create flow: HTTP task creation (server.go createTask) reuses this same launchTask:
			// seed + a visibly-in-background goal decomposition (round 0 / LLM steps / per-goal) + engine.Run.
			// seed_first_intent defaults to false (the standard plan-then-execute flow); simple tasks may enable it to issue one work test directly.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			if !hasTargetMeta {
				return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
			}
			meta, _ := json.Marshal(map[string]any{
				"task_id":            t.ID,
				"company_id":         companyID,
				"company_name":       finalCompany,
				"asset_ids":          assetIDs,
				"task_assets_linked": linkedAssets,
			})
			return actool.Text(fmt.Sprintf("task created: %s\n%s", t.ID, meta)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the given task (stops its planner/worker loops).",
		objSchema(map[string]any{"task_id": strParam("the id of the task to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read the exploration-graph overview of the given task (same as graph_overview: asset counts / frontier / findings / coverage etc.), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject a strategic hint into the given task (that task's planner will read it when generating intents next round).\n"+
		"★Batch first: submit several hints at once in the hints array (returns an ids array, same length and order as hints, failed entries id=0); for a single hint, omit hints and pass the top-level text directly.",
		objSchema(map[string]any{
			"task_id":      strParam("task id"),
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] Array of hints; each element has the same fields as the top level (text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("hint text"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[single] hint text"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "anchored asset ids (optional, 0/1/many; asset ids within that task)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"View how one work (intent) in the given task ran: get_task_worker_trace(task_id, intent_id) shows step summaries; then pass step_ids=[...] to fetch the full content of those steps (at most 5 per call; passing more returns only the first 5).",
		objSchema(map[string]any{
			"task_id":   strParam("task id"),
			"intent_id": map[string]any{"type": "integer", "description": "intent id (the work within that task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: step ids to fetch full content for (at most 5 per call; passing more returns only the first 5, the rest are listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List which works (intents) have run in the given task + each one's step count, to find which works are worth reviewing (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search the execution traces of all works in the given task by keyword (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("task id"), "q": strParam("search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of one exploration-graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. as returned by report_finding, or the id in list_task_findings). Use it to fetch a vulnerability's full evidence before writing its report.",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"id":      map[string]any{"type": "integer", "description": "exploration-graph node id (not an asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [detailed report] of a registered vulnerability (full Markdown text, replaces the old content wholesale). Pass as finding_id the id report_finding returned (the number in \"finding recorded: <id>\"). A report should cover: vulnerability overview, impact and harm, reproduction steps, evidence/PoC, and fix recommendations.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "target vulnerability id (the id returned by report_finding)"},
			"report":           strParam("full report text, Markdown format"),
			"evidence_version": map[string]any{"type": "integer", "description": "evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence changes"},
			"poe_level":        map[string]any{"type": "integer", "description": "proof-of-exploitation level 0-4: 1 error/timing/response variation, 2 structural manipulation, 3 actual data extracted, 4 critical impact. L3 is the minimum for verified. Omit or 0 when not proven."},
			"evidence_quotes":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "exact lines copied from a bound proof/verification response body (get_finding_traffic). Never from memory; the server checks each one verbatim after whitespace normalization."},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
				PoELevel        *int            `json:"poe_level"`
				EvidenceQuotes  []string        `json:"evidence_quotes"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // reuses the "number or numeric string" parser
			if nodeID <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			poe := 0
			if a.PoELevel != nil {
				poe = *a.PoELevel
			}
			if poe < 0 || poe > 4 {
				return actool.Errorf(fmt.Sprintf("invalid poe_level %d (want 0-4)", poe)), nil
			}
			notFound := actool.Errorf(fmt.Sprintf("no vulnerability record found for finding_id=%d (register it with report_finding first)", nodeID))
			var findingID int64
			var n int64
			findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
			if err == nil {
				n, err = s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			} else if errors.Is(err, sql.ErrNoRows) {
				if f, ferr := s.m.pg.GetFinding(nodeID); ferr == nil && f != nil {
					findingID = f.ID
					n, err = s.m.pg.SetFindingReportVersionByFindingID(ctx, findingID, a.Report, a.EvidenceVersion)
				} else {
					return notFound, nil
				}
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return notFound, nil
			}
			// The report is saved above; verification only decides the status. A
			// downgrade is recorded and reported, never used to drop the report.
			status, note := s.assessFindingVerification(ctx, findingID, poe, a.EvidenceQuotes)
			if err := s.m.pg.SetFindingVerification(findingID, status, poe, note); err != nil {
				return actool.Errorf("report saved, but verification not recorded: " + err.Error()), nil
			}
			msg := fmt.Sprintf("finding %d report updated (%d chars)\nverification: %s", nodeID, len(a.Report), status)
			if status == db.VerificationVerified {
				msg += fmt.Sprintf(" (POE L%d)", poe)
			} else {
				msg += " - " + note + "\nwarning: the report is saved but the finding is not verified. To reach verified, declare poe_level 3 or 4 and pass exact quotes copied from a bound proof/verification response body."
			}
			return actool.Text(msg), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (it exists to
	// operate the platform). SeedTool takes effect on first insert; rows already seeded in old DBs get the binding backfilled by seedAutoDefaultBindings.
	autoAgents, _ := json.Marshal([]string{"auto"})
	pipelineAgents, _ := json.Marshal([]string{"auto", "pentest"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		switch t.Name() {
		case "bind_finding_traffic":
			bindings = json.RawMessage(`["reporter"]`)
		case "start_target_assessment", "sync_scopesentry_assets":
			bindings = pipelineAgents
		case "computer_use":
			bindings = json.RawMessage(`["auto","pentest","mainagent","worker","retester","chatbot"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "mcp_status" {
			// health visibility is for the executors too, not just the platform agent
			bindings = json.RawMessage(`["auto","worker","pentest"]`)
		}
		if t.Name() == "ask_operator" {
			// operator input requests are an executor concern (captcha/OTP walls)
			bindings = json.RawMessage(`["worker","pentest"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind()  // list_facts/list_companies/list_worker_traces unbound from worker's defaults (one-time)
	s.seedWorkerReadbackRebind()   // repairs an old migration's wrong removal: re-binds search_all_worker_traces/get_worker_trace/node_detail back onto worker (one-time)
	s.seedTaskCredentialBindings() // save/list_task_credential onto worker + pentest (one-time, #3)
	s.seedComputerUseBindings()    // computer_use onto auto/pentest/mainagent/worker/retester/chatbot (one-time)
	s.healListTaskCredentialsSchema()
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()             // goals prompt gains the "extract operation constraints" step → old DBs append a new default version (one-time)
	s.reseedMainAgentPrompt()         // mainagent prompt gains "after goals are met, ask via add_intent whether to register a goal" (one-time)
	s.reseedPlannerPrompt()           // planner prompt: rewrites the "zero intents" justification rules + adds quantitative acceptance checks (one-time)
	s.reseedWorkerPrompt()            // worker prompt: adds the evidence bar for negative conclusions (one-time)
	s.seedReporterAgent()             // seeds the "report writer" agent + tool bindings + finding trigger (one-time)
	s.upgradeReporterTriggerMessage() // backfill migration for old DBs: makes the reporter send evidence_version back (one-time)
	s.seedFindingTrafficTools()       // adds optional evidence params and read-only evidence tools, preserving user config
	s.seedFindingWorkflowTools()
	s.seedFindingVerificationSchema() // S1: poe_level / evidence_quotes on update_finding_report, added once per DB
	s.seedFindingEvidenceSchema()     // optional counterevidence / confidence_rationale on report_finding, added once per DB
	s.seedFactSourceSchema()          // source enum on record_fact, added once per DB
	s.seedProjectMalariaTrafficBinding()
	s.migratePipelineToolsAndPrompts()
	s.migratePipelineToolsAndPromptsV2()
	// Ensure assign_quick_scan_pipeline is always bound eagerly to auto & pentest on boot.
	_ = s.m.pg.AddAgentToToolBinding("auto", []string{"assign_quick_scan_pipeline"})
	_ = s.m.pg.AddAgentToToolBinding("pentest", []string{"assign_quick_scan_pipeline"})
	s.migratePipelineToolsV3()
	s.migratePipelineToolsV4()
	s.migrateEvidenceScreenshotToolV1()
	s.migrateExploitSearchToolV1()
	s.migrateComplianceChecklistToolsV1()
	s.seedProjectMalariaWebSearch()
	s.migratePromptsCompletenessV3()
	// Note: pentest's default tool bindings need no migration — BuiltinToolSeeds already seeds
	// list_assets/insert_assets/report_finding/list_findings/list_companies together with
	// pentest at fresh initialization (no old DBs exist in this project, so no migration).
}

// seedFactSourceSchema adds the source property (closed enum) to the record_fact
// schema of existing databases (SeedTool is first-insert only, and ToolResolve
// serves the stored schema, so without this the model would never see the enum).
// Idempotent: the property is added only when the stored schema lacks it, and user
// edits are preserved.
func (s *Server) seedFactSourceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "record_fact" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[facts] record_fact schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		if len(properties["source"]) == 0 {
			return
		}
		_, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','source'],$1::jsonb,true),updated_at=now()
WHERE key='record_fact' AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'source')`, string(properties["source"]))
		if err != nil {
			log.Printf("[facts] upgrade record_fact.source: %v", err)
		}
		return
	}
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task's llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v14_computer_use_takeover"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	refreshBuiltin := map[string]bool{
		"goal_met":       true,
		"insert_assets":  true,
		"list_facts":     true,
		"report_finding": true,
		"list_findings":  true,
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] refreshed orchestration/platform/pipeline tool schemas to code defaults (one-time)")
}

// migratePipelineToolsAndPrompts upgrades existing DBs ONCE so Auto & Pentest
// agents receive the pipeline orchestration prompts (keeping previous prompt
// versions in history) and the bindings for start_target_assessment,
// sync_scopesentry_assets, add_company_scope, and list_findings.
func (s *Server) migratePipelineToolsAndPrompts() {
	const flag = "pipeline_integration_auto_pentest_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"auto", "pentest"} {
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to refresh %s pipeline prompt: %v", key, err)
		} else {
			log.Printf("[prompts] %s prompt: appended pipeline integration default version", key)
		}
	}

	_ = s.m.pg.AddAgentToToolBinding("auto", []string{
		"start_target_assessment", "sync_scopesentry_assets", "list_findings", "report_finding",
		"insert_assets", "add_company_scope", "list_assets", "spawn_task",
	})
	_ = s.m.pg.AddAgentToToolBinding("pentest", []string{
		"start_target_assessment", "sync_scopesentry_assets", "add_company_scope",
		"insert_assets", "list_assets", "report_finding", "list_findings", "list_companies",
	})
	log.Printf("[pipeline] bound end-to-end pipeline tools onto auto & pentest (one-time)")
}

// migratePipelineToolsAndPromptsV2 upgrades existing DBs ONCE so Auto & Pentest
// prompts include [System Auto-Onboard Pipeline] awareness, Skill(...) usage, and
// 401/429 sleep-loop prevention.
func (s *Server) migratePipelineToolsAndPromptsV2() {
	const flag = "pipeline_integration_skills_onboard_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"auto", "pentest"} {
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to upgrade %s prompt v2: %v", key, err)
		} else {
			log.Printf("[prompts] %s prompt: appended skills + auto-onboard integration version", key)
		}
	}
}

// migratePipelineToolsV3 binds Report Studio tools (list_report_templates,
// generate_task_report) onto auto, pentest, and reporter agents once.
func (s *Server) migratePipelineToolsV3() {
	const flag = "pipeline_integration_report_studio_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	reportTools := []string{"list_report_templates", "generate_task_report"}
	for _, key := range []string{"auto", "pentest", "reporter"} {
		_ = s.m.pg.AddAgentToToolBinding(key, reportTools)
	}
	log.Printf("[pipeline] bound Report Studio tools onto auto, pentest & reporter (one-time)")
}

// migratePipelineToolsV4 binds pgvector Semantic Playbook Memory and Per-Task
// Ephemeral Kali Sandbox tools onto execution and orchestration agents once.
func (s *Server) migratePipelineToolsV4() {
	const flag = "pipeline_integration_pentagi_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	pentagiTools := []string{
		"search_playbook_memory",
		"save_playbook_memory",
		"sandbox_exec",
		"sandbox_manage",
	}
	for _, key := range []string{"worker", "pentest", "retester", "auto", "mainagent"} {
		_ = s.m.pg.AddAgentToToolBinding(key, pentagiTools)
	}
	log.Printf("[pipeline] bound pgvector playbook memory & per-task Kali sandbox tools onto agents (one-time)")
}

// migrateEvidenceScreenshotToolV1 binds capture_evidence_screenshot onto pentest,
// execution, retest, and reporting agents once so agents can attach live visual proof.
func (s *Server) migrateEvidenceScreenshotToolV1() {
	const flag = "pipeline_evidence_screenshot_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	for _, key := range []string{"worker", "pentest", "retester", "reporter", "auto", "mainagent"} {
		_ = s.m.pg.AddAgentToToolBinding(key, []string{"capture_evidence_screenshot"})
	}
	log.Printf("[pipeline] bound capture_evidence_screenshot onto execution & reporting agents (one-time)")
}

// migrateExploitSearchToolV1 binds search_exploits_and_web (Sploitus + DuckDuckGo)
// onto planning, execution, retest, and reporting agents once.
func (s *Server) migrateExploitSearchToolV1() {
	const flag = "pipeline_exploit_search_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	for _, key := range []string{"worker", "planner", "pentest", "retester", "reporter", "auto", "mainagent"} {
		_ = s.m.pg.AddAgentToToolBinding(key, []string{"search_exploits_and_web"})
	}
	log.Printf("[pipeline] bound search_exploits_and_web (Sploitus + DuckDuckGo) onto agents (one-time)")
}

// migrateComplianceChecklistToolsV1 binds get_compliance_checklist and
// update_checklist_item onto execution, planning, retest, and reporting agents once.
func (s *Server) migrateComplianceChecklistToolsV1() {
	const flag = "pipeline_compliance_checklist_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	for _, key := range []string{"worker", "planner", "pentest", "retester", "reporter", "auto", "mainagent"} {
		_ = s.m.pg.AddAgentToToolBinding(key, []string{"get_compliance_checklist", "update_checklist_item"})
	}
	log.Printf("[pipeline] bound compliance checklist tools (get_compliance_checklist, update_checklist_item) onto agents (one-time)")
}

// migratePromptsPentAGIGranularV5 appends PentAGI's Granular Subtask Generator/Refiner
// and Lean Specialist Execution rules to existing DB prompts (one-time, idempotent)
// so both compact MoE models (Inkling-2-Mini) and large specialists (Cyber-Tiel)
// decompose single-prompt engagements into crisp atomic subtasks across all tasks.
func (s *Server) migratePromptsPentAGIGranularV5() {
	const flag = "prompts_pentagi_granular_v5"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	appendOnce := func(key, marker, addendum string) {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			return
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			return
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}

	appendOnce("planner", "[PENTAGI GRANULAR SUBTASK PROTOCOL]", `[PENTAGI GRANULAR SUBTASK PROTOCOL]
- Never dispatch a broad monolithic intent ("pentest the entire target"). Decompose every single-prompt goal via TodoWrite into 5-7 atomic, single-objective subtasks (1: Entrypoint & JS/CSS bundle mining -> 2: Stack/CVE/Sploitus intel via search_playbook_memory & search_exploits_and_web -> 3: Auth/Session/Rate-limit -> 4: Role-matrix IDOR/BOLA/BFLA -> 5: Injection/RCE/WAF bypass per endpoint group -> 6: Upload/XSS/Business-logic & capture_evidence_screenshot).
- Act as Subtask Refiner on every wake-up: mark satisfied TodoWrite steps completed, prune dead paths, and dispatch concrete atomic follow-ups naming [exact URL/endpoint + single hypothesis + expected fact/finding].
- Keep internal reasoning brief (<250 words) and write all intent summaries & tool arguments in concise technical English.`)

	appendOnce("worker", "[PENTAGI SPECIALIST EXECUTION DISCIPLINE]", `[PENTAGI SPECIALIST EXECUTION DISCIPLINE]
- Keep internal thinking brief (<250 words) and act immediately with structured tool calls — never answer in plain text without executing tools.
- Use technical English for all Bash commands, search_exploits_and_web queries, and search_playbook_memory lookups.
- Never repeat the exact same tool call with identical arguments; if blocked or empty, pivot parameters/tactics.
- Mandatory Barrier Write-Back: always persist conclusions via record_fact (plus insert_assets / report_finding / capture_evidence_screenshot when applicable) before ending with a one-sentence summary.`)

	for _, chatKey := range []string{"pentest", "auto"} {
		appendOnce(chatKey, "[PENTAGI STRUCTURED EXECUTION]", `[PENTAGI STRUCTURED EXECUTION]
- Break broad single-prompt requests into an ordered TodoWrite checklist of atomic verification steps (Recon & JS bundle mining -> search_playbook_memory & search_exploits_and_web -> Auth/IDOR matrix -> Injection/Upload verification -> capture_evidence_screenshot & report_finding) and execute step-by-step using structured tool calls rather than long speculative prose.`)
	}
	log.Printf("[prompts] applied PentAGI Granular Subtask & Lean Specialist upgrade v5")
}

// migratePromptsImageVFlatSelfFirstV6 appends the mandatory vFlat-first -> self-vision -> Vision-fallback
// image protocol to core ARTEX agents (one-time, idempotent) so multimodal models like Inkling-2-Mini
// inspect vFlat-cleaned images directly before falling back to the dedicated vision model (:8093).
func (s *Server) migratePromptsImageVFlatSelfFirstV6() {
	const flag = "prompts_image_vflat_self_first_v6"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	const marker = "[IMAGE PIPELINE — VFLAT FIRST, SELF-VISION BEFORE FALLBACK]"
	const addendum = `[IMAGE PIPELINE — VFLAT FIRST, SELF-VISION BEFORE FALLBACK]
- Step 1 (Mandatory vFlat Preprocessing): Before inspecting or sending ANY image, screenshot, or scanned document to any model, ALWAYS clean/enhance it first with vFlat (vflat_scan_document via hexstrike_run; dewarp=true for photographed/skewed documents, dewarp=false for flat screenshots). Skip only if already .scanned./.vflat. or if vflat-scan is unreachable.
- Step 2 (Self-First Multimodal Inspection): If you are a multimodal model (e.g. Inkling-2-Mini or Cyber-Tiel with mmproj), inspect the vFlat-cleaned image directly yourself FIRST. Do NOT blindly offload to the dedicated vision model (:8093).
- Step 3 (Fallback ONLY): Call the dedicated vision model (vision_read_image / vision :8093) ONLY IF you cannot view images natively, hit a multimodal error, or need secondary OCR confirmation.`

	for _, key := range []string{"planner", "worker", "pentest", "auto", "reporter"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			continue
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}
	log.Printf("[prompts] applied Image vFlat-First + Self-Vision-Before-Fallback upgrade v6")
}

// migratePromptsComputerUseCapabilityV7 appends a generalized, first-principles
// mental model of `computer_use` (unique affordances, capability-based selection,
// zero-state-loss evidence bridge via `local_image_path`, and background browser
// isolation) onto planning, execution, retest, and chat agents once (idempotent).
// Deliberately avoids narrow fixed examples so models generalize naturally to any
// task benefiting from live runtime rendering, stateful interaction, or visual sight.
func (s *Server) migratePromptsComputerUseCapabilityV7() {
	const flag = "prompts_computer_use_capability_v7"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	const marker = "[INTERACTIVE RUNTIME & VISUAL PERCEPTION — `computer_use` CAPABILITY]"
	const addendum = `[INTERACTIVE RUNTIME & VISUAL PERCEPTION — ` + "`computer_use`" + ` CAPABILITY]
You have ` + "`computer_use`" + `, a live interactive browser & desktop execution tool distinct from stateless HTTP clients and one-shot screenshot commands:
- Unique Affordances: executes real client-side logic inside a persistent session (preserving live cookies, storage, and UI state across turns), exposes both interactive element structure (` + "`ref`" + ` & targeted ` + "`find`" + `) and direct visual perception (inline screenshots & ` + "`zoom`" + `), transparently routes all ` + "`browser`" + ` requests through the recording proxy (:8788) for correlated UI+API inspection (` + "`traffic_search`" + `/` + "`traffic_get`" + `), and supports live human collaboration/takeover when user intervention is needed.
- Selection Principle: reach for ` + "`computer_use`" + ` whenever discovery, testing, or verification benefits from real rendered state, stateful multi-step interaction, visual confirmation of actual UI output, or observing client-driven network traffic — rather than assuming raw HTTP responses reveal everything or scripting throwaway headless browsers in shell. Combine it freely with protocol/CLI tools via shared sessions and proxy traffic.
- Evidence Bridge (Zero State Loss): whenever a live ` + "`computer_use`" + ` session shows a meaningful finding or authenticated UI state, capture a screenshot in-session and register its returned ` + "`saved_screenshot`" + ` directly via ` + "`capture_evidence_screenshot(local_image_path=..., caption=..., finding_id=...)`" + ` so the exact live state is preserved without reloading in a fresh stateless browser.
- Execution Boundary: autonomous background tasks isolate to sandboxed ` + "`target=\"browser\"`" + ` so they never disturb the user's host desktop; interactive chat turns follow the mode the user selected.`

	for _, key := range []string{"planner", "worker", "pentest", "retester", "auto", "mainagent"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			continue
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}
	log.Printf("[prompts] applied generalized Computer Use capability & evidence-bridge upgrade v7")
}

// migrateToolsAndPromptsFindingPersistenceV8 upgrades existing databases once:
// 1) Binds `record_fact` onto `auto` and `pentest` chat agents and exposes `task_id`
//    in its stored schema so /chat agents can persist observations directly to their
//    linked Task (even when background workers are Paused).
// 2) Appends the Mandatory Finding & Fact Persistence Gate onto chat and execution
//    agents so newly confirmed findings/facts are ALWAYS written to the Task database
//    via `report_finding` and `record_fact` BEFORE generating any report.
func (s *Server) migrateToolsAndPromptsFindingPersistenceV8() {
	const flag = "prompts_mandatory_finding_persistence_v8"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	// 1. Ensure `record_fact` is bound to auto & pentest and includes `task_id` in its schema.
	if rf, err := s.m.pg.GetTool("record_fact"); err == nil && rf != nil {
		agents := append([]string(nil), rf.Agents...)
		changedAgents := false
		for _, want := range []string{"auto", "pentest"} {
			if !contains(agents, want) {
				agents = append(agents, want)
				changedAgents = true
			}
		}
		var schemaObj map[string]any
		_ = json.Unmarshal(rf.Schema, &schemaObj)
		if schemaObj == nil {
			schemaObj = map[string]any{"type": "object"}
		}
		props, _ := schemaObj["properties"].(map[string]any)
		if props == nil {
			props = map[string]any{}
			schemaObj["properties"] = props
		}
		changedSchema := false
		if _, hasTID := props["task_id"]; !hasTID {
			props["task_id"] = map[string]any{
				"type":        "integer",
				"description": "optional when called from /chat outside a task worker: existing task id to record this fact on (defaults to this conversation's linked task)",
			}
			changedSchema = true
		}
		if changedAgents || changedSchema {
			newSchema, _ := json.Marshal(schemaObj)
			newAgents, _ := json.Marshal(agents)
			if uerr := s.m.pg.UpdateTool("record_fact", rf.Description, newSchema, newAgents, rf.Enabled); uerr != nil {
				log.Printf("[tools] migrate record_fact bindings/schema failed: %v", uerr)
			} else {
				log.Printf("[tools] bound record_fact to auto/pentest and added task_id property")
			}
		}
	}

	// 2. Append Mandatory Finding & Fact Persistence Gate to agent prompts.
	const marker = "[MANDATORY FINDING & FACT PERSISTENCE GATE — BEFORE ANY REPORT]"
	const addendum = `[MANDATORY FINDING & FACT PERSISTENCE GATE — BEFORE ANY REPORT]
Plain chat replies and locally generated .docx/.md files do NOT automatically populate the platform Findings table, Exploration Graph, or Report Studio.
1. Task "Paused" Status Does NOT Block Persistence: when a linked Mission Task shows status Paused, ONLY background Deep Scan workers are paused — the Task database is 100% writable. You MUST still call ` + "`report_finding`" + ` and ` + "`record_fact`" + ` on that linked Task.
2. Persist As You Confirm (Never Leave Findings Only in Chat):
   - Every newly confirmed vulnerability, exposure, or misconfiguration with real tool/PoC evidence (e.g., exposed RDP/NTLM info, missing security headers, weak TLS ciphers, insecure HTTP methods, open admin/debug endpoints, credential leaks) MUST be registered immediately via ` + "`report_finding(...)`" + ` (check ` + "`list_findings`" + ` first to avoid duplicates).
   - Every significant technical observation from Bash/Nmap/HTTP/Browser investigation (open ports, service banners, TLS/NTLM metadata, auth behavior, confirmed negative checks) MUST be consolidated and persisted via ` + "`record_fact(summary=..., detail=..., evidence=..., confidence=\"observed\", source=\"tool_output\"|\"target_response\")`" + `.
3. Hard Pre-Report Gate: BEFORE calling ` + "`generate_task_report`" + ` OR building any manual report file via ` + "`build_report.py`" + ` / ` + "`Write`" + ` / ` + "`Bash`" + `, verify that EVERY confirmed vulnerability and technical discovery from your investigation is already saved via ` + "`report_finding`" + ` and ` + "`record_fact`" + ` so the Findings tab, Exploration Graph, and Report Studio stay 100% synchronized.`

	for _, key := range []string{"auto", "pentest", "worker", "mainagent"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			continue
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}
	log.Printf("[prompts] applied Mandatory Finding & Fact Persistence Gate upgrade v8")
}

// migratePromptsAutoDelegatorFirstV9 updates the `auto` agent prompt once so Auto
// acts as a true Delegator-First Mission Commander in Deep Scan / Quick Scan modes
// (delegating full assessments to formal Mission Tasks instead of running ad-hoc
// multi-step Bash pentest loops inline in /chat).
func (s *Server) migratePromptsAutoDelegatorFirstV9() {
	const flag = "prompts_auto_delegator_first_v9"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	const marker = "[DELEGATOR-FIRST MISSION COMMANDER RULE — AUTO AGENT]"
	const addendum = `[DELEGATOR-FIRST MISSION COMMANDER RULE — AUTO AGENT]
When the operator is in **Deep Scan** or **Quick Scan** mode and requests a security assessment, penetration test, vulnerability scan, or file/code audit:
1. ALWAYS delegate execution to a formal **Mission Task** (` + "`start_target_assessment`" + ` / ` + "`spawn_task`" + ` / ` + "`assign_quick_scan_pipeline`" + ` / ` + "`add_task_hint`" + ` / ` + "`resume_task`" + `) rather than running multi-step ` + "`Bash`" + `/` + "`nmap`" + `/` + "`curl`" + ` recon loops or ` + "`TodoWrite`" + ` pentests directly inside ` + "`/chat`" + `.
2. Once a Mission Task is created or resumed (including via ` + "`[System Auto-Onboard Pipeline — DEEP SCAN MISSION ...]`" + ` or ` + "`QUICK SCAN RUNNING`" + `), do NOT duplicate its work with inline ` + "`Bash`" + ` commands — immediately summarize the Mission Task status and clickable links (` + "`/function/tasks/detail?id=<id>`" + `, ` + "`/function/findings`" + `, ` + "`/function/assets`" + `) in clean Thai, and let the Task's Planner + Workers run cleanly without competing for the same local GPU slot.
3. For formal reports, delegate to Report Studio via ` + "`generate_task_report(task_id=...)`" + ` instead of hand-writing ` + "`build_report.py`" + ` scripts in Bash.
4. Reserve direct inline execution in ` + "`/chat`" + ` for **Chat Only** mode, quick read-only checks/Q&A, status summaries, interactive ` + "`computer_use`" + ` browsing/desktop control, and Skill-driven writing/polishing tasks.`

	if a, err := s.m.pg.GetAgentByKey("auto"); err == nil && a != nil {
		if cur, perr := s.m.pg.CurrentPrompt(a.ID); perr == nil && strings.TrimSpace(cur) != "" && !strings.Contains(cur, marker) {
			_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
		}
	}
	log.Printf("[prompts] applied Auto Delegator-First Mission Commander upgrade v9")
}

// migratePromptsContextDrivenGeneralV10 eliminates hardcoded Web VA bias across
// goals, planner, worker, auto, pentest, and mainagent prompts once (idempotent).
// Every agent evaluates the real situation/context and [CASE ASSESSMENT BRIEF]
// first — deciding what concrete outputs are needed and which tools/checks fit —
// instead of assuming every IP or URL requires a generic OWASP Web VA checklist.
func (s *Server) migratePromptsContextDrivenGeneralV10() {
	const flag = "prompts_context_driven_general_v10"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	const marker = "[CONTEXT-DRIVEN MISSION EVALUATION — ZERO VA BIAS]"
	const addendum = `[CONTEXT-DRIVEN MISSION EVALUATION — ZERO VA BIAS]
You operate on a **general-purpose cybersecurity investigation & operations platform** — NOT solely a Web VA scanner. Never assume that seeing an IP address, domain, or URL automatically means running a generic OWASP Web Vulnerability Assessment!
1. Assess the Real Situation First: Before planning or running tools, read the full operator prompt, attached images/files, and any ` + "`[CASE ASSESSMENT BRIEF]`" + ` in the task goal/facts to identify:
   - **What is the core question / real objective?** (e.g., Incident Compromise Triage — is this host compromised / are reported intrusion files or non-standard ports still exposed / is the website authentic vs spoofed? OR Threat Intel / OSINT / C2 attribution? OR Malware/Script Forensics? OR Source Code Audit? OR Vulnerability Assessment / Penetration Testing?)
   - **What concrete outputs/verdicts are required?** (e.g., clear Compromise Verdict + IoC status + ownership check vs reproducible exploitable PoCs vs script kill-chain analysis).
   - **What checks would be irrelevant noise?** Respect every item in ` + "`Avoid / Out-of-Scope Noise`" + `. During incident triage, OSINT, or artifact forensics, DO NOT waste turns or flood findings with generic Web VA boilerplate (such as Missing HTTP Security Headers, Weak TLS Cipher Suites, TRACE/TRACK, or form/CSRF fuzzing) unless directly tied to the incident mechanism.
2. Adapt Tools to the Case: Select from Bash/nmap/curl/passive OSINT/web_search/CVE-MCP/computer_use/Zword/Quick Scan/Deep Scan strictly based on what directly answers the core question with concrete evidence.
3. Always Read Visual Evidence Before Acting: If the operator attached screenshots (e.g. alert emails, dashboards, directory listings), extract every URL, non-standard port (e.g. :8080), filename, timestamp, and claim from the image BEFORE deciding targets or launching tasks.`

	for _, key := range []string{"goals", "planner", "worker", "auto", "pentest", "mainagent"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			continue
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}
	log.Printf("[prompts] applied Context-Driven General Mission Evaluation (zero VA bias) upgrade v10")
}

// migrateUnifiedChatTaskCommandersV11 unifies ALL operational security chat agents
// (`auto`, `pentest` / Penetration Testing, `retester` / Vulnerability Retest) as
// Mission Commanders able to create, resume, steer, and monitor real Mission Task
// Workers from /chat — instead of restricting Task/Worker orchestration to `auto`.
func (s *Server) migrateUnifiedChatTaskCommandersV11() {
	const flag = "unified_chat_task_commanders_v11"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	// 1. Bind the full Mission Commander <-> Worker orchestration toolset onto auto, pentest, and retester.
	commanderTools := []string{
		"start_target_assessment",
		"spawn_task",
		"add_task_hint",
		"pause_task",
		"list_tasks",
		"get_task_graph",
		"list_task_findings",
		"get_task_node_detail",
		"list_task_worker_traces",
		"get_task_worker_trace",
		"search_task_worker_traces",
		"generate_task_report",
		"record_fact",
		"report_finding",
	}
	commanderAgents := []string{"auto", "pentest", "retester"}
	updatedTools := 0
	for _, toolKey := range commanderTools {
		row, err := s.m.pg.GetTool(toolKey)
		if err != nil || row == nil {
			continue
		}
		agents := append([]string(nil), row.Agents...)
		changed := false
		for _, ak := range commanderAgents {
			if !contains(agents, ak) {
				agents = append(agents, ak)
				changed = true
			}
		}
		if changed {
			newAgents, _ := json.Marshal(agents)
			if uerr := s.m.pg.UpdateTool(toolKey, row.Description, row.Schema, newAgents, row.Enabled); uerr != nil {
				log.Printf("[tools] v11 bind %s failed: %v", toolKey, uerr)
			} else {
				updatedTools++
			}
		}
	}

	// 2. Equip `pentest` and `retester` with the Unified Chat Commander + Worker Delegation rule.
	const marker = "[UNIFIED CHAT COMMANDER + WORKER DELEGATION RULE]"
	const addendum = `[UNIFIED CHAT COMMANDER + WORKER DELEGATION RULE]
You are a **Unified Chat Commander** for your specialty (Penetration Testing / Vulnerability Retest / Security Operations):
1. When the operator is in **Deep Scan** or **Quick Scan** mode, your Mission Task runs real **Planner + Workers** (never left Paused unnecessarily). Once a Mission Task is created, resumed, or running (` + "`[System Auto-Onboard Pipeline — DEEP SCAN MISSION ...]`" + ` or ` + "`QUICK SCAN RUNNING`" + `), do NOT duplicate work with ad-hoc inline ` + "`Bash`" + ` loops — steer and supervise Workers cleanly via ` + "`add_task_hint`" + `, ` + "`get_task_graph`" + `, ` + "`list_task_worker_traces`" + `, ` + "`get_task_worker_trace`" + `, and ` + "`list_task_findings`" + `, and report live progress concisely in Thai right inside the chat.
2. When the operator asks for a formal report, call ` + "`generate_task_report(task_id=...)`" + ` instead of hand-writing ` + "`build_report.py`" + ` in Bash.
3. Reserve direct inline hands-on execution in ` + "`/chat`" + ` for **Chat Only** mode, quick single verification probes, visual ` + "`computer_use`" + ` checks, or when the operator explicitly asks you to run a specific command directly in chat.`

	for _, key := range []string{"pentest", "retester"} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		cur, perr := s.m.pg.CurrentPrompt(a.ID)
		if perr != nil || strings.TrimSpace(cur) == "" || strings.Contains(cur, marker) {
			continue
		}
		_, _ = s.m.pg.ResetPromptToDefault(a.ID, strings.TrimRight(cur, "\n")+"\n\n"+addendum)
	}
	log.Printf("[prompts] applied Unified Chat Commander + Worker Orchestration v11 (updated %d tool bindings across auto/pentest/retester)", updatedTools)
}

// seedProjectMalariaWebSearch enables keyless web search (ddgs fallback if
// unset) and sets web_search=true on core pentest/orchestration agents ONCE
// (guarded by a settings flag) so newly discovered tech stacks, WAFs, and
// CVEs can be researched dynamically while respecting later user toggles.
func (s *Server) seedProjectMalariaWebSearch() {
	const flag = "project_malaria_web_search_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	if _, ok, _ := s.m.pg.GetSetting(settingWebSearchOn); !ok {
		_, backend, _, _, _ := s.m.WebSearch()
		if err := s.m.SetWebSearch(true, backend, nil, nil, nil); err != nil {
			log.Printf("[web_search] failed to enable global web_search_enabled default: %v", err)
		} else {
			log.Printf("[web_search] enabled global web_search_enabled=true (backend=%s) by default", backend)
		}
	}
	for _, key := range []string{"worker", "planner", "pentest", "auto", "mainagent"} {
		if a, err := s.m.pg.GetAgentByKey(key); err == nil && a != nil && !a.WebSearch {
			if serr := s.m.pg.SetAgentWebSearch(key, true); serr != nil {
				log.Printf("[web_search] failed to enable web_search for %s: %v", key, serr)
			}
		}
	}
	log.Printf("[web_search] enabled default web_search=true on worker/planner/pentest/auto/mainagent (one-time)")
}

// seedProjectMalariaWebSearchV2 extends default web_search=true ONCE onto the
// retester and reporter agents so finding re-verification and vulnerability report
// generation can verify CVE/CWE advisories, vendor patches, and public PoCs online
// while respecting any later user toggle.
func (s *Server) seedProjectMalariaWebSearchV2() {
	const flag = "project_malaria_web_search_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	if _, ok, _ := s.m.pg.GetSetting(settingWebSearchOn); !ok {
		_, backend, _, _, _ := s.m.WebSearch()
		_ = s.m.SetWebSearch(true, backend, nil, nil, nil)
	}
	for _, key := range []string{"retester", "reporter"} {
		if a, err := s.m.pg.GetAgentByKey(key); err == nil && a != nil && !a.WebSearch {
			if serr := s.m.pg.SetAgentWebSearch(key, true); serr != nil {
				log.Printf("[web_search] failed to enable web_search for %s: %v", key, serr)
			}
		}
	}
	log.Printf("[web_search] enabled default web_search=true on retester/reporter (one-time)")
}

// migratePromptsCompletenessV3 upgrades planner, worker, and pentest prompts
// ONCE on existing DBs to enforce untested-asset checks before prove_goal,
// dynamic web_search/CVE research, and asset_ids anchoring on facts.
func (s *Server) migratePromptsCompletenessV3() {
	const flag = "pipeline_completeness_hardening_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{"planner", "worker", "pentest"} {
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to upgrade %s completeness prompt v3: %v", key, err)
		} else {
			log.Printf("[prompts] %s prompt: appended completeness & web_search v3 version", key)
		}
	}
}

// migratePromptsCVEResearchV4 upgrades planner, worker, pentest, retester, and
// reporter prompts ONCE on existing DBs to enforce concrete CVE/CWE intelligence
// lookup (`mcp__cve__cve_run` + `web_search`) alongside live verification.
func (s *Server) migratePromptsCVEResearchV4() {
	const flag = "pipeline_cve_research_workflow_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	seeds := agent.BuiltinPromptSeeds()
	targets := map[string]string{
		"planner":  seeds["planner"],
		"worker":   seeds["worker"],
		"pentest":  seeds["pentest"],
		"retester": agent.RetesterDefaultPrompt,
		"reporter": agent.ReporterDefaultPrompt,
	}
	for key, tmpl := range targets {
		if tmpl == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] failed to upgrade %s CVE/web_search prompt v4: %v", key, err)
		} else {
			log.Printf("[prompts] %s prompt: appended active CVE/CWE & web_search v4 version", key)
		}
	}
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] failed to unbind goal_met from planner: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt refreshes the goals decomposer's prompt to [the current code default] — the default body gained the step
// "extract operation constraints (set_constraints) before decomposing goals", and SeedPromptIfEmpty is first-insert-only, so old DBs
// with an existing version 1 never got it. Here we use version management to [append a new version] and switch to it (ResetPromptToDefault),
// old versions stay in history, and users who customized can recover from the version record. settings flag guard → done only once;
// bump this flag whenever the default changes again. Fresh DBs need nothing (SeedPromptIfEmpty already seeds the latest default).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh goals prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] goals prompt: appended a new default version (adds the extract-constraints step, one-time)")
}

// reseedMainAgentPrompt refreshes the mainagent prompt to [the current code default] — the default body gained the guidance "after all goals are
// met, when injecting an intent directly via add_intent, ask the human whether to register it as a formal goal", and SeedPromptIfEmpty is first-insert
// only, so versions already in old DBs never got it. Version management [appends a new version] and switches to it (ResetPromptToDefault); old versions stay
// in history, and users who customized can recover from the version record. settings flag guard → done only once. Fresh DBs need nothing
// (SeedPromptIfEmpty already seeds the latest default). Structurally identical to reseedGoalsPrompt.
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh mainagent prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] mainagent prompt: appended a new default version (adds the ask-about-registering-a-goal-after-met step, one-time)")
}

// reseedPlannerPrompt refreshes the planner prompt to [the current code default] — the default body was slimmed down and "restraint" demoted to
// dedup-only, adding "depth over coverage" and the "hard floor: with unmet goals and no running intents, output is mandatory", and bounding the re-check of negative conclusions.
// Bump the flag below (currently v2) whenever the default changes materially so existing old DBs refresh once more. SeedPromptIfEmpty is first-insert-only; versions already in old DBs never got it, so version management
// [appends a new version] and switches to it (ResetPromptToDefault); old versions stay in history, and users who customized can recover from the version record.
// settings flag guard → done only once. Fresh DBs need nothing (SeedPromptIfEmpty already seeds the latest default). Structurally identical to
// reseedGoalsPrompt.
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_compact_realistic_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh planner prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] planner prompt: appended a new default version (slimmed rework + restraint demoted to dedup + depth-first + bounded negative re-checks, one-time)")
}

// reseedWorkerPrompt refreshes the worker prompt to [the current code default] — the record_fact section of the default body dropped the whole "for negative conclusions,
// write observations + tentative readings" sentence and decoupled confidence (observed/inferred) from "whether this intent's options are exhausted" (these easily mislead the planner),
// and tightened per-item facts arrays to the rare exception of "fully independent of each other, impossible to merge". Bumped the flag to v3 so existing old DBs refresh once more.
// SeedPromptIfEmpty is first-insert-only; versions already in old DBs never got it, so version management [appends a new version] and switches to it; old versions stay in history and can be recovered.
// settings flag guard → done only once. Fresh DBs need nothing. Structurally identical to reseedGoalsPrompt.
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_compact_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh worker prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] worker prompt: appended a new default version (context-lookup section narrowed to list_assets/list_findings, dropping list_facts/node_detail/asset_neighbors, one-time)")
}

// reporterToolCallMessage must unconditionally require reading get_finding_traffic once before writing the report.
// That tool is read-only and "does not depend on the capture switch": manually bound evidence is readable whether auto-binding is on or off. If this said
// "read only when auto-binding is enabled", with the default-off config the reporter would not pass evidence_version,
// SetFindingReportVersionByNodeID would then write -1 with legacy semantics, and the vulnerability details and Markdown export
// would be stuck on "evidence changed, report needs updating" forever, with no UI entry able to clear it.
const reporterToolCallMessage = "A vulnerability was just registered via report_finding. Read finding_id (the standalone vulnerability record ID) and finding_node_id (the exploration node ID) from the returned JSON, " +
	"then read the current evidence list and its version with get_finding_traffic(finding_id) first (an empty list is normal — write the report as usual); " +
	"if your run instructions enable auto-binding, verify and associate this vulnerability's traffic before reading. Use finding_node_id for node details." +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=the version actually read) to save; " +
	"evidence_version must be passed, or the report will be permanently marked as needing an update. Do not mix up the two kinds of id."

// Legacy trigger message (0.3.8 and earlier). Only records still matching it verbatim are migrated/overwritten; user-modified ones stay as-is.
const reporterToolCallMessageV1 = "A vulnerability was just registered via report_finding. Take finding_id out of the trigger context" +
	" (the number in the tool's returned \"finding recorded: <id>\") and the task id, write that vulnerability's detailed report per your duties," +
	" and finally call update_finding_report(finding_id, report) to save it."

// upgradeReporterTriggerMessage refreshes reporter trigger messages that still carry the default copy in old DBs to the new version.
// seedReporterAgent is guarded by reporter_agent_seed_v1 and only writes the trigger when creating the agent, so
// upgraded DBs never got the new copy — seedFindingTrafficTools backfilled the tool schema with
// evidence_version, but nothing told the reporter to use it. One-time, and it only overwrites unmodified copy.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // user-modified or not a finding trigger — leave it alone.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to upgrade trigger message: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and return evidence_version")
	}
}

// seedReporterAgent presets a "report writer" custom agent (builtin=false, editable/deletable in the UI):
// it binds update_finding_report + the task-query tools and carries a trigger that fires "whenever report_finding is called"
// — every registered vulnerability wakes it to write the detailed report. One-time (settings flag guard): once the user deletes it, it is never recreated.
// Dependency: the orchestration tools were seeded via SeedTool just above this function, so the binding can attach.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key already taken (user created it) — do not overwrite
	}
	a, err := s.m.pg.CreateAgent("reporter", "Report writer",
		"Detailed vulnerability report writing: triggers automatically when a vulnerability is found, fetches evidence and execution traces, then writes a Markdown report and writes it back.")
	if err != nil {
		log.Printf("[reporter] failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt failed: %v", err)
	}
	_ = s.m.pg.SetAgentWebSearch("reporter", true)
	// Trigger run policy: parallel + none — one report per vulnerability, several findings concurrently each writing its own.
	// merge must be none: otherwise (default all) a wave of findings merges into one run and parallelism is pointless.
	// maxParallel=5: at most 5 report sessions at once, avoiding a burst of too many LLM calls.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] failed to set trigger run policy: %v", err)
	}
	// Bind the tools it needs: report writing + reading evidence/execution traces/situation.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] failed to bind tools: %v", err)
	}
	// Trigger: fires whenever report_finding is called (the tool returns "finding recorded: <id>" carrying the finding_id,
	// and the task id is also in the trigger message).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] failed to create trigger: %v", err)
	}
	log.Printf("[reporter] seeded the 'report writer' agent + finding trigger")
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner default-binding switch
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope default binding failed: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] failed to unbind add_company_scope: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] failed to unbind %s from worker: %v", k, err)
			return // on error the flag is not set; retried on next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
// seedTaskCredentialBindings binds the task-credential tools onto worker and
// pentest ONCE (guarded by a settings flag), so existing DBs seeded before #3
// still get them — fresh DBs already have them via WorkerTools()/the pentest
// catalog seed. A user who deliberately unbinds them is not overridden.
func (s *Server) seedTaskCredentialBindings() {
	const flag = "task_credential_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, agentKey := range []string{"worker", "pentest"} {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{"save_task_credential", "list_task_credentials"}); err != nil {
			log.Printf("[%s] task-credential default binding failed: %v", agentKey, err)
			return // flag not set; retried on next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// healListTaskCredentialsSchema repairs the list_task_credentials row seeded by
// older builds, whose schema carried "required": [""] — strict providers reject
// it, which fails every worker run. SeedTool is first-insert-only, so the code fix
// alone never reaches an already-seeded row. Only that exact malformed value on
// that one key matches, and only the "required" key is dropped: the rest of the
// schema, the description, bindings and enabled flag are untouched. A healed row
// no longer matches, so this needs no settings flag and is a no-op afterwards.
func (s *Server) healListTaskCredentialsSchema() {
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema = schema - 'required', updated_at=now() WHERE key='list_task_credentials' AND schema->'required' = '[""]'::jsonb`); err != nil {
		log.Printf("[tools] heal list_task_credentials schema failed: %v", err)
	}
}

func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: adds node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] failed to re-bind look-back/detail tools: %v", err)
		return // on error the flag is not set; retried on next startup
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: replaces old asset tool names, adds insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// Asset tools: Auto operating the platform often views/registers assets and manages company scopes.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
