package quickscan

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestResolveGatePlanMatrix(t *testing.T) {
	t.Run("full_adaptive_runs_all_6_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})
		if len(plan) != 6 {
			t.Fatalf("expected 6 gates, got %d", len(plan))
		}
		if plan[0].ID != GateReachability || plan[5].ID != GateAccessControl {
			t.Fatalf("unexpected order: %+v", plan)
		}
	})

	t.Run("explore_only_runs_explore_phase_only", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "explore_only", TemplateID: "owasp_wstg_v42"})
		for _, g := range plan {
			if g.Phase != "explore" {
				t.Fatalf("explore_only included non-explore gate %s (%s)", g.ID, g.Phase)
			}
		}
		if len(plan) != 3 {
			t.Fatalf("expected 3 explore gates (G1..G3), got %d", len(plan))
		}
	})

	t.Run("test_only_skips_recon_and_runs_test_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "test_only", TemplateID: "owasp_top10_2021"})
		if len(plan) != 3 {
			t.Fatalf("expected 3 test gates (G4..G6), got %d", len(plan))
		}
		for _, g := range plan {
			if g.Phase != "test" {
				t.Fatalf("test_only included non-test gate %s", g.ID)
			}
		}
	})

	t.Run("retest_runs_gate_r_only", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "retest"})
		if len(plan) != 1 || plan[0].ID != GateRetest {
			t.Fatalf("expected [GR], got %+v", plan)
		}
	})

	t.Run("retry_failed_selects_only_failed_gates", func(t *testing.T) {
		prev := []db.QuickGateResult{
			{GateID: GateReachability, Outcome: OutcomePassed},
			{GateID: GateDiscovery, Outcome: OutcomePassedAIRefined},
			{GateID: GateConfigHygiene, Outcome: OutcomeFailedWAF},
			{GateID: GateInputSurface, Outcome: OutcomeFailedTool},
			{GateID: GateAccessControl, Outcome: OutcomePassed},
		}
		plan := ResolveGatePlan(PlanRequest{Operation: "retry_failed", PreviousResults: prev})
		if len(plan) != 2 || plan[0].ID != GateConfigHygiene || plan[1].ID != GateInputSurface {
			t.Fatalf("expected [G4, G5], got %+v", plan)
		}
	})

	t.Run("owasp_api_2023_tailored_gates", func(t *testing.T) {
		plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "owasp_api_2023"})
		if len(plan) != 5 {
			t.Fatalf("expected 5 gates for owasp_api_2023, got %d", len(plan))
		}
	})
}

func TestExecutePipelineCleanPassZeroAI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>Portal</title></head><body><a href="/about">About</a><a href="/api/me">Me</a></body></html>`))
		case "/api/me", "/admin", "/api/admin":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	aiCalls := 0
	intentsCreated := 0
	st := &RunState{TaskID: 1, TargetURL: srv.URL, HTTPClient: srv.Client()}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		CreateGateIntent: func(_ context.Context, _ GateSpec) (int64, error) {
			intentsCreated++
			return int64(100 + intentsCreated), nil
		},
		RunAI: func(_ context.Context, _ GateSpec, _ string, _ LogicOutput, _ int64) (string, int, string, bool, error) {
			aiCalls++
			return "ok", 0, "glm-small", true, nil
		},
	})

	if rep.GateStatus != "ready" || rep.ExitCode != "Success" {
		t.Fatalf("expected ready/Success, got %s/%s (%s)", rep.GateStatus, rep.ExitCode, rep.ExitReason)
	}
	if rep.PassedCount != 6 || rep.FailedCount != 0 {
		t.Fatalf("expected 6 passed / 0 failed, got %d / %d", rep.PassedCount, rep.FailedCount)
	}
	if aiCalls != 0 {
		t.Fatalf("expected 0 AI calls on clean logic pass, got %d", aiCalls)
	}
	if intentsCreated != 6 {
		t.Fatalf("expected 6 Exploration Graph intents created, got %d", intentsCreated)
	}
}

func TestExecutePipelineWAFGracefulDegradation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" || r.URL.Path == "/api/me" || r.URL.Path == "/api/admin" {
			w.Header().Set("CF-RAY", "abc123")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Attention Required! | Cloudflare — Access denied"))
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>App</title></head><body><a href="/admin">Admin</a></body></html>`))
	}))
	defer srv.Close()

	var aiStages []string
	var finishedStates = map[string]string{}
	st := &RunState{TaskID: 2, TargetURL: srv.URL, HTTPClient: srv.Client()}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		CreateGateIntent: func(_ context.Context, spec GateSpec) (int64, error) {
			return int64(len(spec.ID)*100 + int(spec.ID[1])), nil
		},
		FinishGateIntent: func(_ context.Context, _ int64, state string, meta map[string]any) error {
			finishedStates[meta["gate_id"].(string)] = state
			return nil
		},
		RunAI: func(_ context.Context, spec GateSpec, stage string, _ LogicOutput, _ int64) (string, int, string, bool, error) {
			aiStages = append(aiStages, spec.ID+":"+stage)
			// Simulate Quick AI ALSO failing to bypass WAF on G6
			return "", 0, "glm-small-local", false, errors.New("still 403 behind WAF")
		},
	})

	if rep.GateStatus != "ready_incomplete" || rep.ExitCode != "WAFBlocked" {
		t.Fatalf("expected ready_incomplete/WAFBlocked, got %s/%s (%s)", rep.GateStatus, rep.ExitCode, rep.ExitReason)
	}
	if finishedStates[GateAccessControl] != "blocked" {
		t.Fatalf("expected G6 intent state=blocked, got %q", finishedStates[GateAccessControl])
	}
	if rep.PassedCount < 4 {
		t.Fatalf("expected other gates to still pass cleanly, got passed=%d failed=%d", rep.PassedCount, rep.FailedCount)
	}
	if len(aiStages) == 0 || !strings.Contains(strings.Join(aiStages, ","), "G6:ai_fallback") {
		t.Fatalf("expected G6:ai_fallback attempt before degrading, got %v", aiStages)
	}
}

func TestExecutePipelineG1UnreachableShortCircuits(t *testing.T) {
	st := &RunState{
		TaskID:     3,
		TargetURL:  "http://127.0.0.1:1",
		HTTPClient: NewDefaultHTTPClient(200 * time.Millisecond),
	}
	plan := ResolveGatePlan(PlanRequest{Operation: "full", TemplateID: "adaptive_hunter"})

	rep := ExecutePipeline(context.Background(), plan, st, Callbacks{
		PerGateTimeout: 500 * time.Millisecond,
	})
	if !rep.ShortCircuit {
		t.Fatalf("expected short-circuit when G1 target is completely unreachable")
	}
	if rep.Results[0].Outcome != OutcomeFailedUnreach {
		t.Fatalf("expected G1 failed_unreachable, got %s", rep.Results[0].Outcome)
	}
	if rep.SkippedCount != 5 {
		t.Fatalf("expected remaining 5 gates skipped, got %d", rep.SkippedCount)
	}
}
