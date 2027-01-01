package grpcapi

import (
	"net/http"
	"strings"
	"testing"
)

func TestOpsEndpointsHealthReadyMetrics(t *testing.T) {
	_, handler, cleanup := newTestGovernanceHub(t)
	defer cleanup()

	rr := doJSONReq(t, handler, http.MethodGet, "/healthz", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"ok"`) {
		t.Fatalf("/healthz unexpected status=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = doJSONReq(t, handler, http.MethodGet, "/readyz", nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"ready"`) {
		t.Fatalf("/readyz unexpected status=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = doJSONReq(t, handler, http.MethodGet, "/metrics", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("/metrics unexpected status=%d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("/metrics unexpected content-type=%q", ct)
	}
	body := rr.Body.String()
	for _, metric := range []string{
		"matesec_hub_up 1",
		"matesec_hub_agents_total",
		"matesec_requests_total",
		"matesec_harness_latency_microseconds{quantile=\"0.99\"}",
		"matesec_storage_db_bytes",
	} {
		if !strings.Contains(body, metric) {
			t.Fatalf("/metrics missing %q in output:\n%s", metric, body)
		}
	}
}
