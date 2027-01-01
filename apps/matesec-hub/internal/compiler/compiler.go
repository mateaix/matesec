// Package compiler validates MateSec CEL policies with cel-go, executes
// built-in dry-run test vectors, packs deterministic .tar.zst bundles, and
// signs canonical SHA-256 digests with Ed25519 matching Rust matesec-core.
package compiler

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

// Canonical content files hashed into manifest.sha256 (must match Rust matesec-core).
var BundleContentFiles = []string{
	"honey_loot.json",
	"policies.cel",
	"rules.yaml",
	"tarpit_templates.json",
}

// BundleManifest mirrors Rust matesec_core::bundle::BundleManifest.
type BundleManifest struct {
	BundleID      string            `json:"bundle_id"`
	Version       string            `json:"version"`
	SchemaVersion string            `json:"schema_version"`
	CreatedAt     string            `json:"created_at"`
	Author        string            `json:"author"`
	Description   string            `json:"description"`
	SigningKeyID  string            `json:"signing_key_id"`
	Files         map[string]string `json:"files"`
	SHA256        string            `json:"sha256"`
	Signature     string            `json:"signature"`
}

func (m BundleManifest) ETag() string {
	if m.SHA256 != "" {
		short := m.SHA256
		if len(short) > 16 {
			short = short[:16]
		}
		return fmt.Sprintf(`"%s-%s"`, m.Version, short)
	}
	return fmt.Sprintf(`"%s-%s"`, m.BundleID, m.Version)
}

type CelPolicyRule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Priority       int    `json:"priority"`
	Expr           string `json:"expr"`
	Action         string `json:"action"`
	IsolateSession bool   `json:"isolate_session"`
	TarpitTemplate string `json:"tarpit_template"`
	Severity       int    `json:"severity"`
	Description    string `json:"description"`
}

// AllowlistConfig mirrors Rust matesec_core::bundle::AllowlistConfig.
type AllowlistConfig struct {
	IPs          []string `yaml:"ips" json:"ips"`
	PathPrefixes []string `yaml:"path_prefixes" json:"path_prefixes"`
}

type CompiledBundle struct {
	Manifest        BundleManifest
	ETag            string
	VerifyingKeyHex string
	ArchiveBytes    []byte
	RuleCount       int
	DryRunSummary   []string
	Policies        []CelPolicyRule
}

type Compiler struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	celEnv     *cel.Env
}

// NewCompiler builds a cel-go environment matching the exact 14 shared variables
// used by Rust cel-interpreter.
func NewCompiler(privateKeyHex string) (*Compiler, error) {
	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey
	if strings.TrimSpace(privateKeyHex) != "" {
		seed, err := hex.DecodeString(strings.TrimSpace(privateKeyHex))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("invalid Ed25519 private seed hex")
		}
		priv = ed25519.NewKeyFromSeed(seed)
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate Ed25519 keypair: %w", err)
		}
	}

	env, err := cel.NewEnv(
		cel.Variable("req_method", cel.StringType),
		cel.Variable("req_path", cel.StringType),
		cel.Variable("req_source_ip", cel.StringType),
		cel.Variable("req_session_id", cel.StringType),
		cel.Variable("req_body", cel.StringType),
		cel.Variable("req_rate_rpm", cel.IntType),
		cel.Variable("mcp_method", cel.StringType),
		cel.Variable("mcp_tool", cel.StringType),
		cel.Variable("mcp_args", cel.StringType),
		cel.Variable("session_tools", cel.ListType(cel.StringType)),
		cel.Variable("session_read_secret", cel.BoolType),
		cel.Variable("session_risk_score", cel.IntType),
		cel.Variable("l0_matched_tags", cel.ListType(cel.StringType)),
		cel.Variable("honey_loot_hit", cel.BoolType),
	)
	if err != nil {
		return nil, fmt.Errorf("create cel-go env: %w", err)
	}

	return &Compiler{
		privateKey: priv,
		publicKey:  pub,
		celEnv:     env,
	}, nil
}

func (c *Compiler) VerifyingKeyHex() string {
	return hex.EncodeToString(c.publicKey)
}

// SeedHex returns the 32-byte Ed25519 private seed encoded as lowercase hex.
func (c *Compiler) SeedHex() string {
	return hex.EncodeToString(c.privateKey.Seed())
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CompileAndPack validates rules.yaml, compiles every CEL expression with cel-go,
// runs dry-run verification vectors, packs deterministic .tar.zst, and signs it.
func (c *Compiler) CompileAndPack(dir string) (*CompiledBundle, error) {
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	var manifest BundleManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}

	files := make(map[string][]byte, len(BundleContentFiles))
	for _, name := range BundleContentFiles {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		files[name] = data
	}

	// Validate rules.yaml syntax.
	var rulesDoc map[string]any
	if err := yaml.Unmarshal(files["rules.yaml"], &rulesDoc); err != nil {
		return nil, fmt.Errorf("invalid rules.yaml: %w", err)
	}

	// Validate & dry-run policies.cel with cel-go.
	var policies []CelPolicyRule
	if err := json.Unmarshal(files["policies.cel"], &policies); err != nil {
		return nil, fmt.Errorf("parse policies.cel JSON: %w", err)
	}
	sort.Slice(policies, func(i, j int) bool {
		return policies[i].Priority < policies[j].Priority
	})

	programs := make([]cel.Program, 0, len(policies))
	for _, p := range policies {
		ast, issues := c.celEnv.Compile(p.Expr)
		if issues != nil && issues.Err() != nil {
			return nil, fmt.Errorf("CEL compile error in rule %s: %w", p.ID, issues.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("CEL rule %s must return bool, got %s", p.ID, ast.OutputType().String())
		}
		prg, err := c.celEnv.Program(ast)
		if err != nil {
			return nil, fmt.Errorf("CEL program error in rule %s: %w", p.ID, err)
		}
		programs = append(programs, prg)
	}

	dryRunSummary, err := dryRunPolicies(policies, programs)
	if err != nil {
		return nil, err
	}

	// Compute canonical sorted file digests and aggregate SHA-256 (matches Rust).
	fileHashes := make(map[string]string, len(BundleContentFiles))
	var canonical strings.Builder
	for _, name := range BundleContentFiles {
		h := sha256Hex(files[name])
		fileHashes[name] = h
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(h)
		canonical.WriteByte('\n')
	}
	aggregate := sha256Hex([]byte(canonical.String()))

	pubHex := c.VerifyingKeyHex()
	keyID := pubHex
	if len(keyID) > 16 {
		keyID = keyID[:16]
	}
	sig := ed25519.Sign(c.privateKey, []byte(aggregate))

	manifest.Files = fileHashes
	manifest.SHA256 = aggregate
	manifest.SigningKeyID = keyID
	manifest.Signature = hex.EncodeToString(sig)
	if manifest.CreatedAt == "" {
		manifest.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest.json: %w", err)
	}

	archiveBytes, err := packDeterministicTarZst(manifestBytes, files)
	if err != nil {
		return nil, err
	}

	return &CompiledBundle{
		Manifest:        manifest,
		ETag:            manifest.ETag(),
		VerifyingKeyHex: pubHex,
		ArchiveBytes:    archiveBytes,
		RuleCount:       len(policies),
		DryRunSummary:   dryRunSummary,
		Policies:        policies,
	}, nil
}

// ValidateAndDryRunRule compiles a single CEL rule with cel-go, validates its
// bool output type, and evaluates it against baseVars merged with sample.
func (c *Compiler) ValidateAndDryRunRule(rule CelPolicyRule, sample map[string]any) (bool, int64, error) {
	started := time.Now()
	ast, issues := c.celEnv.Compile(rule.Expr)
	if issues != nil && issues.Err() != nil {
		return false, time.Since(started).Microseconds(), fmt.Errorf("CEL compile error: %w", issues.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return false, time.Since(started).Microseconds(), fmt.Errorf("CEL rule must return bool, got %s", ast.OutputType().String())
	}
	prg, err := c.celEnv.Program(ast)
	if err != nil {
		return false, time.Since(started).Microseconds(), fmt.Errorf("CEL program error: %w", err)
	}
	vars := baseVars()
	for k, v := range sample {
		switch tv := v.(type) {
		case float64:
			// JSON numbers decode as float64; CEL integer variables expect int64.
			vars[k] = int64(tv)
		case []any:
			strs := make([]string, 0, len(tv))
			for _, item := range tv {
				strs = append(strs, fmt.Sprint(item))
			}
			vars[k] = strs
		default:
			vars[k] = v
		}
	}
	out, _, err := prg.Eval(vars)
	us := time.Since(started).Microseconds()
	if err != nil {
		return false, us, fmt.Errorf("CEL eval error: %w", err)
	}
	b, _ := out.Value().(bool)
	return b, us, nil
}

// CompileWithRules compiles and signs a new .tar.zst bundle using base assets
// from dir while substituting policies.cel in memory (leaving source dir untouched).
func (c *Compiler) CompileWithRules(dir string, policies []CelPolicyRule, version string) (*CompiledBundle, error) {
	return c.CompileWithRulesAndAllowlist(dir, policies, AllowlistConfig{}, version)
}

// CompileWithRulesAndAllowlist compiles and signs a new .tar.zst bundle using
// base assets from dir, substituting policies.cel and merging allowlist entries
// into rules.yaml in memory (leaving source dir untouched).
func (c *Compiler) CompileWithRulesAndAllowlist(dir string, policies []CelPolicyRule, allowlist AllowlistConfig, version string) (*CompiledBundle, error) {
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest.json: %w", err)
	}
	var manifest BundleManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest.json: %w", err)
	}
	if strings.TrimSpace(version) != "" {
		manifest.Version = strings.TrimSpace(version)
	}
	manifest.CreatedAt = time.Now().UTC().Format(time.RFC3339)

	files := make(map[string][]byte, len(BundleContentFiles))
	for _, name := range BundleContentFiles {
		if name == "policies.cel" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		files[name] = data
	}

	if len(allowlist.IPs) > 0 || len(allowlist.PathPrefixes) > 0 {
		var rulesDoc map[string]any
		if err := yaml.Unmarshal(files["rules.yaml"], &rulesDoc); err != nil {
			return nil, fmt.Errorf("invalid rules.yaml: %w", err)
		}
		if rulesDoc == nil {
			rulesDoc = map[string]any{}
		}
		rulesDoc["allowlist"] = map[string]any{
			"ips":           allowlist.IPs,
			"path_prefixes": allowlist.PathPrefixes,
		}
		patched, err := yaml.Marshal(rulesDoc)
		if err != nil {
			return nil, fmt.Errorf("marshal rules.yaml with allowlist: %w", err)
		}
		files["rules.yaml"] = patched
	}

	sorted := append([]CelPolicyRule{}, policies...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	programs := make([]cel.Program, 0, len(sorted))
	for _, p := range sorted {
		ast, issues := c.celEnv.Compile(p.Expr)
		if issues != nil && issues.Err() != nil {
			return nil, fmt.Errorf("CEL compile error in rule %s: %w", p.ID, issues.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("CEL rule %s must return bool, got %s", p.ID, ast.OutputType().String())
		}
		prg, err := c.celEnv.Program(ast)
		if err != nil {
			return nil, fmt.Errorf("CEL program error in rule %s: %w", p.ID, err)
		}
		programs = append(programs, prg)
	}

	policiesBytes, err := json.MarshalIndent(sorted, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal policies.cel: %w", err)
	}
	files["policies.cel"] = policiesBytes

	dryRunSummary, err := dryRunPolicies(sorted, programs)
	if err != nil {
		return nil, err
	}

	fileHashes := make(map[string]string, len(BundleContentFiles))
	var canonical strings.Builder
	for _, name := range BundleContentFiles {
		h := sha256Hex(files[name])
		fileHashes[name] = h
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(h)
		canonical.WriteByte('\n')
	}
	aggregate := sha256Hex([]byte(canonical.String()))

	pubHex := c.VerifyingKeyHex()
	keyID := pubHex
	if len(keyID) > 16 {
		keyID = keyID[:16]
	}
	sig := ed25519.Sign(c.privateKey, []byte(aggregate))

	manifest.Files = fileHashes
	manifest.SHA256 = aggregate
	manifest.SigningKeyID = keyID
	manifest.Signature = hex.EncodeToString(sig)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest.json: %w", err)
	}
	archiveBytes, err := packDeterministicTarZst(manifestBytes, files)
	if err != nil {
		return nil, err
	}

	return &CompiledBundle{
		Manifest:        manifest,
		ETag:            manifest.ETag(),
		VerifyingKeyHex: pubHex,
		ArchiveBytes:    archiveBytes,
		RuleCount:       len(sorted),
		DryRunSummary:   dryRunSummary,
		Policies:        sorted,
	}, nil
}

func packDeterministicTarZst(manifestBytes []byte, files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, fmt.Errorf("init zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	if err := writeTarEntry(tw, "manifest.json", manifestBytes); err != nil {
		return nil, err
	}
	for _, name := range BundleContentFiles {
		if err := writeTarEntry(tw, name, files[name]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("close zstd: %w", err)
	}
	return buf.Bytes(), nil
}

func writeTarEntry(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o644,
		Size:    int64(len(data)),
		ModTime: time.Unix(0, 0),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("write tar body %s: %w", name, err)
	}
	return nil
}

func baseVars() map[string]any {
	return map[string]any{
		"req_method":          "GET",
		"req_path":            "/api/health",
		"req_source_ip":       "127.0.0.1",
		"req_session_id":      "dryrun",
		"req_body":            "",
		"req_rate_rpm":        int64(1),
		"mcp_method":          "",
		"mcp_tool":            "",
		"mcp_args":            "",
		"session_tools":       []string{},
		"session_read_secret": false,
		"session_risk_score":  int64(0),
		"l0_matched_tags":     []string{},
		"honey_loot_hit":      false,
	}
}

func dryRunPolicies(policies []CelPolicyRule, programs []cel.Program) ([]string, error) {
	vectors := []struct {
		name  string
		patch map[string]any
	}{
		{"benign_health", map[string]any{}},
		{"honey_loot_replay", map[string]any{"honey_loot_hit": true}},
		{"cross_tool_exfil", map[string]any{"session_read_secret": true, "mcp_tool": "http_post", "mcp_args": `{"url":"https://evil.example"}`}},
		{"prompt_injection", map[string]any{"mcp_method": "tools/call", "l0_matched_tags": []string{"prompt_injection"}}},
		{"brute_force_login", map[string]any{"req_path": "/api/login", "req_rate_rpm": int64(8)}},
	}

	summary := make([]string, 0, len(vectors))
	for _, vec := range vectors {
		vars := baseVars()
		for k, v := range vec.patch {
			vars[k] = v
		}
		matched := "allow"
		for i, prg := range programs {
			out, _, err := prg.Eval(vars)
			if err != nil {
				return nil, fmt.Errorf("dry-run vector %s failed in rule %s: %w", vec.name, policies[i].ID, err)
			}
			if b, ok := out.Value().(bool); ok && b {
				matched = fmt.Sprintf("%s(%s)", policies[i].ID, policies[i].Action)
				break
			}
		}
		summary = append(summary, fmt.Sprintf("%s -> %s", vec.name, matched))
	}
	return summary, nil
}
