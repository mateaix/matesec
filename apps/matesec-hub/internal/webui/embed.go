// Package webui embeds compiled Vue 3 console assets using go:embed.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed static/*
var embeddedFiles embed.FS

func Handler() http.Handler {
	sub, err := fs.Sub(embeddedFiles, "static")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")

		// Root or exact static file -> delegate directly to http.FileServer.
		if clean == "" {
			fileServer.ServeHTTP(w, r)
			return
		}
		if info, statErr := fs.Stat(sub, clean); statErr == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}

		// Never mask missing API endpoints or hashed asset files with index.html.
		if strings.HasPrefix(clean, "assets/") || strings.HasPrefix(clean, "api/") {
			http.NotFound(w, r)
			return
		}

		// SPA fallback: serve index.html so deep links (/events, /agents/models, etc.)
		// survive full browser reloads with HTTP 200.
		indexBytes, readErr := fs.ReadFile(sub, "index.html")
		if readErr != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}
