package harness

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

func newTestManager(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mgr := NewManager(st, Callbacks{
		Evaluate: func(toolName, payload, sessionID string) EvaluationResult {
			if toolName == "read_file" || toolName == "bash" {
				return EvaluationResult{
					RiskScore:          96,
					Action:             "tarpit",
					HarnessOutcome:     "blocked",
					Explanation:        "critical threat",
					AssignedExpertID:   "exp-deception",
					AssignedExpertName: "Deception Hunter",
				}
			}
			return EvaluationResult{RiskScore: 10, Action: "allow", HarnessOutcome: "allowed", Explanation: "clean"}
		},
		ResolveRoute: func() (string, bool, string) {
			return "offline-heuristic/matesec-l3-guard", false, "healthy"
		},
	})
	mgr.Start(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		mgr.Stop(ctx)
	})
	return mgr, st
}

func TestManagerLifecyclePauseResumeAndHITL(t *testing.T) {
	mgr, st := newTestManager(t)
	evCh, unsub := mgr.Subscribe()
	defer unsub()

	// Pause rejects sync submission.
	mgr.Pause()
	if _, err := mgr.SubmitSync(context.Background(), RespondInput{ScenarioID: "mcp-exfil", ToolName: "read_file"}); !errors.Is(err, ErrRuntimePaused) {
		t.Fatalf("expected ErrRuntimePaused, got %v", err)
	}

	// Resume accepts submission and scales workers.
	mgr.Resume()
	if got := mgr.ScaleWorkers(6); got != 6 {
		t.Fatalf("expected 6 workers, got %d", got)
	}

	run, err := mgr.SubmitSync(context.Background(), RespondInput{
		ScenarioID: "mcp-exfil",
		SessionID:  "sess-mgr-1",
		ToolName:   "read_file",
		Payload:    "read id_rsa",
		HitlMode:   "smart",
	})
	if err != nil {
		t.Fatalf("SubmitSync: %v", err)
	}
	if run.Status != "awaiting_approval" || len(run.ApprovalIDs) != 1 || len(run.CheckpointIDs) != 1 {
		t.Fatalf("unexpected run: %+v", run)
	}

	// Approve -> parent run transitions awaiting_approval -> completed.
	appr, cp, updatedRun, err := mgr.ResumeAfterApproval(run.ApprovalIDs[0], true, "ops-lead")
	if err != nil || appr == nil || cp == nil || updatedRun == nil {
		t.Fatalf("ResumeAfterApproval failed: err=%v appr=%v cp=%v run=%v", err, appr, cp, updatedRun)
	}
	if updatedRun.Status != "completed" || len(updatedRun.CheckpointIDs) != 2 {
		t.Fatalf("expected completed run with 2 checkpoints, got %+v", updatedRun)
	}
	persisted, _ := st.GetHarnessRun(run.RunID)
	if persisted == nil || persisted.Status != "completed" {
		t.Fatalf("expected persisted completed status, got %+v", persisted)
	}

	// Ensure SSE subscriber received events.
	select {
	case <-evCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("expected runtime event on subscriber channel")
	}
}

func TestManagerCancelRunAndPatrolCircuitRecovery(t *testing.T) {
	mgr, st := newTestManager(t)

	// Cancel awaiting_approval run.
	run, err := mgr.SubmitSync(context.Background(), RespondInput{
		ScenarioID: "ransom",
		SessionID:  "sess-cancel-1",
		ToolName:   "bash",
		Payload:    "rm -rf /",
		HitlMode:   "smart",
	})
	if err != nil {
		t.Fatalf("SubmitSync: %v", err)
	}
	cancelled, err := mgr.CancelRun(run.RunID)
	if err != nil || cancelled == nil || cancelled.Status != "cancelled" {
		t.Fatalf("expected cancelled run, got %+v err=%v", cancelled, err)
	}

	// Seed expired open circuit -> patrol-circuit-recovery restores it automatically.
	expired := time.Now().UnixMilli() - 5000
	if err := st.UpsertProviderCircuit(store.ProviderCircuitRecord{
		ProviderID:      "openai",
		State:           "open",
		LastError:       "401 unauthorized",
		CooldownUntilMs: expired,
	}); err != nil {
		t.Fatalf("seed circuit: %v", err)
	}
	job, err := mgr.TriggerPatrolNow("patrol-circuit-recovery")
	if err != nil || job == nil || job.RunCount != 1 {
		t.Fatalf("expected patrol run_count=1, got %+v err=%v", job, err)
	}
	circuits, _ := st.ListProviderCircuits()
	if len(circuits) != 0 {
		t.Fatalf("expected expired circuit recovered/removed, got %+v", circuits)
	}
}

func TestManagerPanicRecoveryBurstShedAndHealth(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	mgr := NewManager(st, Callbacks{
		Evaluate: func(toolName, payload, sessionID string) EvaluationResult {
			if toolName == "boom" {
				panic("simulated worker panic")
			}
			return EvaluationResult{RiskScore: 10, Action: "allow", HarnessOutcome: "allowed"}
		},
	})
	mgr.Start(context.Background())
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		mgr.Stop(ctx)
	}()

	if _, err := mgr.SubmitSync(context.Background(), RespondInput{SessionID: "s-panic", ToolName: "boom"}); err == nil {
		t.Fatalf("expected error from recovered panic")
	}

	shed := 0
	for i := 0; i < 12; i++ {
		if _, err := mgr.SubmitSync(context.Background(), RespondInput{SessionID: "s-flood", ToolName: "ok"}); errors.Is(err, ErrBurstShed) {
			shed++
		}
	}
	if shed == 0 {
		t.Fatalf("expected burst shedding after %d req/s", burstLimitPerSec)
	}

	health := mgr.HealthSnapshot()
	if health.PanicRecoveries != 1 || health.BurstShedCount == 0 || health.TotalSamples == 0 || health.Goroutines == 0 {
		t.Fatalf("unexpected health snapshot: %+v", health)
	}
}
