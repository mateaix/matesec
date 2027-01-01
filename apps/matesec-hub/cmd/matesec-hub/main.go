package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/matesec/matesec-hub/internal/compiler"
	"github.com/matesec/matesec-hub/internal/grpcapi"
	"github.com/matesec/matesec-hub/internal/siem"
	"github.com/matesec/matesec-hub/internal/store"
	"google.golang.org/grpc"
)

func main() {
	grpcAddr := flag.String("grpc-addr", "127.0.0.1:9090", "gRPC listen address")
	httpAddr := flag.String("http-addr", "127.0.0.1:9443", "HTTP REST & Web UI listen address")
	dbPath := flag.String("db", "data/matesec-hub.db", "SQLite WAL database path")
	bundleDir := flag.String("bundle-dir", "../../bundles/default", "Directory of default rule bundle to compile on boot")
	ocsfLog := flag.String("ocsf-log", "data/ocsf-events.jsonl", "OCSF JSON Lines output log path")
	signKeyHex := flag.String("sign-key", "", "Optional Ed25519 signing seed hex (64 chars)")
	signKeyFile := flag.String("sign-key-file", "", "Path to persist Ed25519 signing seed across restarts (defaults to <db-dir>/signing.key)")
	adminToken := flag.String("admin-token", os.Getenv("MATESEC_ADMIN_TOKEN"), "Optional bearer token protecting admin API routes (or set MATESEC_ADMIN_TOKEN)")
	requireAgentAuth := flag.Bool("require-agent-auth", os.Getenv("MATESEC_REQUIRE_AGENT_AUTH") == "1", "Require per-agent credentials (X-MateSec-Agent-Id/Key) on telemetry/event/command endpoints")
	alertWebhook := flag.String("alert-webhook", os.Getenv("MATESEC_ALERT_WEBHOOK"), "Optional webhook URL (Feishu/DingTalk/WeCom/Slack/JSON) for high-severity alerts")
	exportBundle := flag.String("export-bundle", "", "Optional path to write compiled .tar.zst and exit (for CI/cross-lang checks)")
	exportPubKey := flag.String("export-pubkey", "", "Optional path to write verifying public key hex when using --export-bundle")
	flag.Parse()

	resolvedSeed := strings.TrimSpace(*signKeyHex)
	keyFile := strings.TrimSpace(*signKeyFile)
	if keyFile == "" && *exportBundle == "" {
		keyFile = filepath.Join(filepath.Dir(*dbPath), "signing.key")
	}
	if resolvedSeed == "" && keyFile != "" {
		if raw, err := os.ReadFile(keyFile); err == nil {
			resolvedSeed = strings.TrimSpace(string(raw))
			log.Printf("Loaded persisted Ed25519 signing key from %s", keyFile)
		}
	}

	comp, err := compiler.NewCompiler(resolvedSeed)
	if err != nil {
		log.Fatalf("init compiler failed: %v", err)
	}
	if resolvedSeed == "" && keyFile != "" {
		if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
			log.Fatalf("mkdir signing key dir: %v", err)
		}
		if err := os.WriteFile(keyFile, []byte(comp.SeedHex()+"\n"), 0o600); err != nil {
			log.Fatalf("persist signing key %s: %v", keyFile, err)
		}
		log.Printf("Generated and persisted Ed25519 signing key to %s (0600)", keyFile)
	}

	compiled, err := comp.CompileAndPack(*bundleDir)
	if err != nil {
		log.Fatalf("compile default bundle failed: %v", err)
	}
	log.Printf("Compiled & signed bundle %s v%s etag=%s rules=%d pubkey=%s",
		compiled.Manifest.BundleID, compiled.Manifest.Version, compiled.ETag, compiled.RuleCount, compiled.VerifyingKeyHex)
	for _, line := range compiled.DryRunSummary {
		log.Printf("  cel-go dry-run: %s", line)
	}

	if *exportBundle != "" {
		if err := os.MkdirAll(filepath.Dir(*exportBundle), 0o755); err != nil {
			log.Fatalf("mkdir export dir: %v", err)
		}
		if err := os.WriteFile(*exportBundle, compiled.ArchiveBytes, 0o644); err != nil {
			log.Fatalf("write export bundle: %v", err)
		}
		if *exportPubKey != "" {
			if err := os.WriteFile(*exportPubKey, []byte(compiled.VerifyingKeyHex), 0o644); err != nil {
				log.Fatalf("write export pubkey: %v", err)
			}
		}
		fmt.Printf("Exported signed bundle to %s (etag=%s)\n", *exportBundle, compiled.ETag)
		return
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("open sqlite failed: %v", err)
	}
	defer st.Close()

	emitter, err := siem.NewEmitter(*ocsfLog)
	if err != nil {
		log.Fatalf("init SIEM emitter failed: %v", err)
	}
	defer emitter.Close()

	hub := grpcapi.NewHubServer("hub-local-01", st, comp, emitter, compiled)
	hub.SetBundleDir(*bundleDir)
	if *adminToken != "" {
		hub.SetAdminToken(*adminToken)
		log.Printf("Admin API authentication enabled via --admin-token / MATESEC_ADMIN_TOKEN")
	}
	if *requireAgentAuth {
		hub.SetRequireAgentAuth(true)
		log.Printf("Per-agent credential auth enabled via --require-agent-auth / MATESEC_REQUIRE_AGENT_AUTH")
	}
	if strings.TrimSpace(*alertWebhook) != "" {
		_ = hub.SetAlertWebhook(siem.WebhookConfig{
			URL:          strings.TrimSpace(*alertWebhook),
			Enabled:      true,
			MinSeverity:  4,
			CooldownSecs: 60,
		})
		log.Printf("Alert webhook enabled via --alert-webhook / MATESEC_ALERT_WEBHOOK")
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hub.StopRuntime(stopCtx)
	}()

	grpcLis, err := net.Listen("tcp", *grpcAddr)
	if err != nil {
		log.Fatalf("listen gRPC %s: %v", *grpcAddr, err)
	}
	grpcSrv := grpc.NewServer()
	hub.RegisterGRPC(grpcSrv)

	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           hub.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// WriteTimeout kept 0 so long-lived SSE (/api/v1/harness/events) stays open.
	}

	go func() {
		log.Printf("MateSec Hub gRPC listening on %s", *grpcAddr)
		if err := grpcSrv.Serve(grpcLis); err != nil {
			log.Printf("gRPC server stopped: %v", err)
		}
	}()

	go func() {
		log.Printf("MateSec Hub HTTP/REST/UI listening on http://%s", *httpAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server failed: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("Shutting down MateSec Hub...")

	grpcSrv.GracefulStop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
