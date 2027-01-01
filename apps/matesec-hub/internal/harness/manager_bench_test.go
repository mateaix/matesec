package harness

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/matesec/matesec-hub/internal/store"
)

func BenchmarkManagerSubmitSync(b *testing.B) {
	st, err := store.Open(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer st.Close()

	mgr := NewManager(st, Callbacks{
		Evaluate: func(toolName, payload, sessionID string) EvaluationResult {
			return EvaluationResult{RiskScore: 15, Action: "allow", HarnessOutcome: "allowed"}
		},
	})
	mgr.Start(context.Background())
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		mgr.Stop(ctx)
	}()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := mgr.SubmitSync(context.Background(), RespondInput{
			ScenarioID: "bench",
			SessionID:  fmt.Sprintf("bench-s-%d", i),
			ToolName:   "http_get",
			Payload:    "health",
		})
		if err != nil {
			b.Fatalf("SubmitSync: %v", err)
		}
	}
}
