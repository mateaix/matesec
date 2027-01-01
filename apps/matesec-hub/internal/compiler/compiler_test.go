package compiler

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompileAndPackDefaultBundle(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "bundles", "default")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("default bundle dir missing: %v", err)
	}
	c, err := NewCompiler("")
	if err != nil {
		t.Fatalf("NewCompiler: %v", err)
	}
	bundle, err := c.CompileAndPack(dir)
	if err != nil {
		t.Fatalf("CompileAndPack: %v", err)
	}
	if bundle.RuleCount < 5 {
		t.Fatalf("expected >=5 rules, got %d", bundle.RuleCount)
	}
	if bundle.Manifest.Signature == "" || bundle.Manifest.SHA256 == "" {
		t.Fatalf("expected signed manifest")
	}
	if len(bundle.ArchiveBytes) == 0 {
		t.Fatalf("expected non-empty .tar.zst archive")
	}
	t.Logf("Compiled %s etag=%s summary=%v", bundle.Manifest.BundleID, bundle.ETag, bundle.DryRunSummary)
}

func TestCompilerSeedPersistenceRoundTrip(t *testing.T) {
	c1, err := NewCompiler("")
	if err != nil {
		t.Fatalf("NewCompiler: %v", err)
	}
	seed := c1.SeedHex()
	if len(seed) != 64 {
		t.Fatalf("expected 64-char hex seed, got %d", len(seed))
	}
	c2, err := NewCompiler(seed)
	if err != nil {
		t.Fatalf("NewCompiler(seed): %v", err)
	}
	if c1.VerifyingKeyHex() != c2.VerifyingKeyHex() {
		t.Fatalf("expected identical verifying key after reload: %s != %s", c1.VerifyingKeyHex(), c2.VerifyingKeyHex())
	}
}
