package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestStorageHealthAndSlimAndPrune(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	for i := 0; i < 12; i++ {
		_ = st.SaveHarnessRun(HarnessRunRecord{
			RunID:       fmt.Sprintf("run-%02d", i),
			CreatedAtMs: int64(1000 + i),
			Status:      "completed",
		})
	}
	before := st.GetStorageHealth()
	if before.RunsCount != 12 {
		t.Fatalf("expected 12 runs, got %d", before.RunsCount)
	}

	res, err := st.SlimAndPrune(100, 5, 100)
	if err != nil {
		t.Fatalf("SlimAndPrune: %v", err)
	}
	if res.PrunedRuns != 7 || res.HealthAfter.RunsCount != 5 {
		t.Fatalf("unexpected slim result: %+v", res)
	}
}
