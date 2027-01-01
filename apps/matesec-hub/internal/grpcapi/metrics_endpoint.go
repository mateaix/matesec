package grpcapi

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (h *HubServer) registerOpsEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
			"hub_id": h.hubID,
		})
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		b := h.ActiveBundle()
		if b == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "reason": "no active bundle"})
			return
		}
		if _, err := h.store.ListAgents(); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "reason": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ready",
			"hub_id": h.hubID,
			"etag":   b.ETag,
		})
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		agents, _ := h.store.ListAgents()
		now := time.Now().UnixMilli()
		online := 0
		for _, a := range agents {
			if a.LastHeartbeatMs > 0 && now-a.LastHeartbeatMs < 60_000 {
				online++
			}
		}

		h.mu.RLock()
		panicOn := h.panicEnabled
		h.mu.RUnlock()
		panicVal := 0
		if panicOn {
			panicVal = 1
		}

		agg := h.aggregatedMetrics()

		var sb strings.Builder
		sb.WriteString("# HELP matesec_hub_up Whether the MateSec Hub control plane is up.\n")
		sb.WriteString("# TYPE matesec_hub_up gauge\n")
		sb.WriteString("matesec_hub_up 1\n")

		sb.WriteString("# HELP matesec_hub_agents_total Total registered edge gateway nodes.\n")
		sb.WriteString("# TYPE matesec_hub_agents_total gauge\n")
		fmt.Fprintf(&sb, "matesec_hub_agents_total %d\n", len(agents))

		sb.WriteString("# HELP matesec_hub_agents_online Online edge gateway nodes (heartbeat < 60s).\n")
		sb.WriteString("# TYPE matesec_hub_agents_online gauge\n")
		fmt.Fprintf(&sb, "matesec_hub_agents_online %d\n", online)

		sb.WriteString("# HELP matesec_hub_panic_enabled Global panic circuit breaker status (1=active).\n")
		sb.WriteString("# TYPE matesec_hub_panic_enabled gauge\n")
		fmt.Fprintf(&sb, "matesec_hub_panic_enabled %d\n", panicVal)

		sb.WriteString("# HELP matesec_requests_total Total requests inspected across edge agents.\n")
		sb.WriteString("# TYPE matesec_requests_total counter\n")
		fmt.Fprintf(&sb, "matesec_requests_total %d\n", agg.RequestsTotal)

		sb.WriteString("# HELP matesec_requests_allowed_total Total requests allowed across edge agents.\n")
		sb.WriteString("# TYPE matesec_requests_allowed_total counter\n")
		fmt.Fprintf(&sb, "matesec_requests_allowed_total %d\n", agg.AllowedTotal)

		sb.WriteString("# HELP matesec_requests_blocked_total Total requests hard-blocked across edge agents.\n")
		sb.WriteString("# TYPE matesec_requests_blocked_total counter\n")
		fmt.Fprintf(&sb, "matesec_requests_blocked_total %d\n", agg.BlockedTotal)

		sb.WriteString("# HELP matesec_requests_tarpitted_total Total requests trapped in Tarpits.\n")
		sb.WriteString("# TYPE matesec_requests_tarpitted_total counter\n")
		fmt.Fprintf(&sb, "matesec_requests_tarpitted_total %d\n", agg.TarpittedTotal)

		sb.WriteString("# HELP matesec_honey_loot_hits_total Total Honey-LOOT canary replays caught.\n")
		sb.WriteString("# TYPE matesec_honey_loot_hits_total counter\n")
		fmt.Fprintf(&sb, "matesec_honey_loot_hits_total %d\n", agg.HoneyLootHits)

		sb.WriteString("# HELP matesec_dlp_redactions_total Total egress DLP secret redactions.\n")
		sb.WriteString("# TYPE matesec_dlp_redactions_total counter\n")
		fmt.Fprintf(&sb, "matesec_dlp_redactions_total %d\n", agg.DlpRedactionsTotal)

		if h.runtime != nil {
			hl := h.runtime.HealthSnapshot()
			sb.WriteString("# HELP matesec_harness_latency_microseconds Harness execution latency quantiles in microseconds.\n")
			sb.WriteString("# TYPE matesec_harness_latency_microseconds gauge\n")
			fmt.Fprintf(&sb, "matesec_harness_latency_microseconds{quantile=\"0.5\"} %d\n", hl.P50Us)
			fmt.Fprintf(&sb, "matesec_harness_latency_microseconds{quantile=\"0.95\"} %d\n", hl.P95Us)
			fmt.Fprintf(&sb, "matesec_harness_latency_microseconds{quantile=\"0.99\"} %d\n", hl.P99Us)

			sb.WriteString("# HELP matesec_harness_goroutines Active Go runtime goroutines.\n")
			sb.WriteString("# TYPE matesec_harness_goroutines gauge\n")
			fmt.Fprintf(&sb, "matesec_harness_goroutines %d\n", hl.Goroutines)

			sb.WriteString("# HELP matesec_harness_heap_alloc_bytes Allocated heap memory in bytes.\n")
			sb.WriteString("# TYPE matesec_harness_heap_alloc_bytes gauge\n")
			fmt.Fprintf(&sb, "matesec_harness_heap_alloc_bytes %.0f\n", hl.HeapAllocMB*1024*1024)

			sb.WriteString("# HELP matesec_harness_panic_recoveries_total Worker panic recoveries.\n")
			sb.WriteString("# TYPE matesec_harness_panic_recoveries_total counter\n")
			fmt.Fprintf(&sb, "matesec_harness_panic_recoveries_total %d\n", hl.PanicRecoveries)

			sb.WriteString("# HELP matesec_harness_burst_shed_total Requests shed by burst protection.\n")
			sb.WriteString("# TYPE matesec_harness_burst_shed_total counter\n")
			fmt.Fprintf(&sb, "matesec_harness_burst_shed_total %d\n", hl.BurstShedCount)

			sb.WriteString("# HELP matesec_storage_db_bytes SQLite database file size in bytes.\n")
			sb.WriteString("# TYPE matesec_storage_db_bytes gauge\n")
			fmt.Fprintf(&sb, "matesec_storage_db_bytes %d\n", hl.Storage.DBBytes)

			sb.WriteString("# HELP matesec_storage_wal_bytes SQLite WAL file size in bytes.\n")
			sb.WriteString("# TYPE matesec_storage_wal_bytes gauge\n")
			fmt.Fprintf(&sb, "matesec_storage_wal_bytes %d\n", hl.Storage.WALBytes)
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sb.String()))
	})
}
