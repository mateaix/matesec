package siem

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookNotifierDeliveryAndCooldown(t *testing.T) {
	var hits atomic.Int32
	var lastText atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if txt, ok := body["text"].(string); ok {
			lastText.Store(txt)
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	notifier := NewWebhookNotifier(WebhookConfig{
		URL:          srv.URL,
		Enabled:      true,
		MinSeverity:  4,
		CooldownSecs: 60,
	})

	// Below threshold: ignored.
	notifier.Notify(WebhookAlert{DedupKey: "low", AgentID: "a1", Action: "allow", Severity: 2, Summary: "low"})
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits for severity below threshold, got %d", hits.Load())
	}

	// First high-severity alert delivered, second identical key suppressed by cooldown.
	notifier.Notify(WebhookAlert{DedupKey: "dup-1", AgentID: "a1", Action: "tarpit", Stage: "l1_cel", Severity: 5, Summary: "honey loot replay"})
	notifier.Notify(WebhookAlert{DedupKey: "dup-1", AgentID: "a1", Action: "tarpit", Stage: "l1_cel", Severity: 5, Summary: "honey loot replay"})
	time.Sleep(150 * time.Millisecond)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit due to cooldown dedup, got %d", hits.Load())
	}
	if txt, _ := lastText.Load().(string); txt == "" {
		t.Fatalf("expected universal text payload")
	}

	// Synchronous test trigger works.
	if err := notifier.SendTest(context.Background()); err != nil {
		t.Fatalf("SendTest failed: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 total hits after SendTest, got %d", hits.Load())
	}
}
