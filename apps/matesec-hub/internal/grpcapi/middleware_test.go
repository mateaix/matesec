package grpcapi

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWithHardeningHeadersPanicGzipAndSSEBypass(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panic":
			panic("boom")
		case "/api/v1/harness/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: snapshot\ndata: {}\n\n"))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","message":"hello matesec"}`))
		}
	})
	h := withHardening(inner)

	// 1. Security headers + gzip on normal JSON
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" || rr.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %v", rr.Header())
	}
	if rr.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding")
	}
	gr, err := gzip.NewReader(rr.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	body, _ := io.ReadAll(gr)
	_ = gr.Close()
	if !strings.Contains(string(body), "hello matesec") {
		t.Fatalf("unexpected decoded body: %q", string(body))
	}

	// 2. SSE bypasses gzip
	sseReq := httptest.NewRequest(http.MethodGet, "/api/v1/harness/events", nil)
	sseReq.Header.Set("Accept-Encoding", "gzip")
	sseRR := httptest.NewRecorder()
	h.ServeHTTP(sseRR, sseReq)
	if sseRR.Header().Get("Content-Encoding") != "" {
		t.Fatalf("SSE must NOT be gzipped, got %q", sseRR.Header().Get("Content-Encoding"))
	}

	// 3. Panic recovery returns clean 500 JSON
	pRR := httptest.NewRecorder()
	h.ServeHTTP(pRR, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if pRR.Code != http.StatusInternalServerError || !strings.Contains(pRR.Body.String(), "internal server error") {
		t.Fatalf("expected 500 JSON from panic recovery, got %d %s", pRR.Code, pRR.Body.String())
	}
}
