package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerSPAFallback(t *testing.T) {
	h := Handler()

	for _, p := range []string{"/", "/overview", "/events", "/incidents/ev-1", "/agents/models", "/agents/vendors", "/policies"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rr.Code)
		}
		ct := rr.Header().Get("Content-Type")
		if !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s expected text/html Content-Type, got %q", p, ct)
		}
		if !strings.Contains(rr.Body.String(), "<div id=\"app\">") {
			t.Fatalf("GET %s did not return SPA index.html", p)
		}
	}

	// Missing asset or API route must return 404, not index.html.
	for _, p := range []string{"/assets/nonexistent.js", "/api/v1/does-not-exist"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET %s expected 404, got %d", p, rr.Code)
		}
	}
}
