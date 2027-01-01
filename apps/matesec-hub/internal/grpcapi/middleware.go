package grpcapi

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
)

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	return g.gz.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	_ = g.gz.Flush()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// withHardening wraps the HTTP handler with panic recovery, security response headers,
// and gzip compression (explicitly bypassing SSE streams so Flush stays unbuffered).
func withHardening(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers on every response.
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("HTTP panic recovered on %s %s: %v", r.Method, r.URL.Path, rec)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "internal server error"})
			}
		}()

		// Never gzip SSE streams or binary/already-compressed assets.
		isSSE := r.URL.Path == "/api/v1/harness/events" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")
		if isSSE || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}

		// Skip compression for tiny image/icon assets.
		lp := strings.ToLower(r.URL.Path)
		if strings.HasSuffix(lp, ".png") || strings.HasSuffix(lp, ".webp") || strings.HasSuffix(lp, ".jpg") || strings.HasSuffix(lp, ".ico") {
			next.ServeHTTP(w, r)
			return
		}

		gz, _ := gzipPool.Get().(*gzip.Writer)
		if gz == nil {
			next.ServeHTTP(w, r)
			return
		}
		gz.Reset(w)
		h.Set("Content-Encoding", "gzip")
		h.Add("Vary", "Accept-Encoding")
		h.Del("Content-Length")

		grw := &gzipResponseWriter{ResponseWriter: w, gz: gz}
		next.ServeHTTP(grw, r)
		_ = gz.Close()
		gzipPool.Put(gz)
	})
}
