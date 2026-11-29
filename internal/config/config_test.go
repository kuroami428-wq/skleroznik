package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"skleroznik/internal/config"
	"skleroznik/internal/testutil"
)

func TestLoadAndDefaults(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Storage.HistoryDir = ""
	cfg.Storage.MaxHistoryDepth = 0
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SKLEROZNIK_CONFIG", path)
	loaded, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Storage.HistoryDir != filepath.Join(cfg.Storage.Root, ".history") || loaded.Storage.MaxHistoryDepth != 30 {
		t.Fatalf("history defaults: %+v", loaded.Storage)
	}
	for i, name := range []string{"public", "internal", "confidential", "restricted"} {
		if w, ok := loaded.SensitivityWeight(name); !ok || w != i+1 {
			t.Errorf("weight(%s) = %d, %v", name, w, ok)
		}
	}
	if _, ok := loaded.SensitivityWeight("unknown"); ok {
		t.Fatal("unknown sensitivity accepted")
	}
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name   string
		change func(*config.Config)
	}{
		{"missing root", func(c *config.Config) { c.Storage.Root = "" }},
		{"missing index", func(c *config.Config) { c.Index.DBPath = "" }},
		{"history is storage root", func(c *config.Config) { c.Storage.HistoryDir = c.Storage.Root }},
		{"negative max history depth", func(c *config.Config) { c.Storage.MaxHistoryDepth = -1 }},
		{"negative lock ttl", func(c *config.Config) { c.Encryption.LockTTLMinutes = -5 }},
		// A fully absent list is fine (the built-in four levels are substituted
		// by Validate), but a partial list breaks the access gate ordering and
		// must be rejected.
		{"partial levels", func(c *config.Config) { c.Sensitivities = c.Sensitivities[:2] }},
		{"duplicate name", func(c *config.Config) { c.Sensitivities[1].Name = "public" }},
		{"duplicate weight", func(c *config.Config) { c.Sensitivities[1].Weight = 1 }},
		{"nonpositive weight", func(c *config.Config) { c.Sensitivities[0].Weight = 0 }},
		{"reversed clearance", func(c *config.Config) { c.Sensitivities[0].Weight, c.Sensitivities[3].Weight = 4, 1 }},
		{"missing scopes", func(c *config.Config) { c.Scopes = nil }},
		{"scope escape", func(c *config.Config) { s := c.Scopes["system"]; s.Path = "../outside"; c.Scopes["system"] = s }},
		{"duplicate scope path", func(c *config.Config) {
			s := c.Scopes["recipes"]
			s.Path = c.Scopes["system"].Path
			c.Scopes["recipes"] = s
		}},
		{"nested scope paths", func(c *config.Config) {
			s := c.Scopes["recipes"]
			s.Path = filepath.Join(c.Scopes["system"].Path, "sub")
			c.Scopes["recipes"] = s
		}},
		{"unknown default", func(c *config.Config) {
			s := c.Scopes["system"]
			s.DefaultSensitivity = "missing"
			c.Scopes["system"] = s
		}},
		{"unknown allowed level", func(c *config.Config) {
			s := c.Scopes["system"]
			s.AllowedSensitivities = append(s.AllowedSensitivities, "missing")
			c.Scopes["system"] = s
		}},
		{"disallowed default", func(c *config.Config) {
			s := c.Scopes["system"]
			s.DefaultSensitivity = "restricted"
			c.Scopes["system"] = s
		}},
		{"invalid regex", func(c *config.Config) { c.Verifier.ForbiddenPatterns[0].Pattern = "[" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testutil.Config(t)
			tt.change(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	// Validate must also work for a config constructed in Go, without Load's private cache.
	cfg := testutil.Config(t)
	raw, _ := yaml.Marshal(cfg)
	var constructed config.Config
	if err := yaml.Unmarshal(raw, &constructed); err != nil {
		t.Fatal(err)
	}
	if err := constructed.Validate(); err != nil {
		t.Fatal(err)
	}
	if w, ok := constructed.SensitivityWeight("restricted"); !ok || w != 4 {
		t.Fatalf("weight=%d, known=%v", w, ok)
	}
}

func TestExpandPathAndLoadErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for input, want := range map[string]string{"~": home, "~/notes": filepath.Join(home, "notes"), "relative": "relative", "/absolute": "/absolute"} {
		if got := config.ExpandPath(input); got != want {
			t.Errorf("ExpandPath(%q)=%q, want %q", input, got, want)
		}
	}
	if _, err := config.Load(filepath.Join(home, "missing")); err == nil {
		t.Fatal("missing config accepted")
	}
	p := filepath.Join(home, "broken.yaml")
	if err := os.WriteFile(p, []byte("storage: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(p); err == nil {
		t.Fatal("invalid YAML accepted")
	}
}

// TestEnsureDefaultConfig covers the out-of-the-box first run: an empty home
// gets a valid skleroznik.yaml written automatically, a second call is a
// no-op, and an explicit-but-missing SKLEROZNIK_CONFIG is respected as a typo
// (not silently replaced).
func TestEnsureDefaultConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	t.Setenv("SKLEROZNIK_CONFIG", "")

	want := filepath.Join(home, ".agents", "knowledge", "skleroznik.yaml")
	if got := config.DefaultConfigPath(); got != want {
		t.Fatalf("default path: %s, want %s", got, want)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Fatal("config must not exist before the first run")
	}

	created, err := config.EnsureDefaultConfig()
	if err != nil || !created {
		t.Fatalf("first run must create the config: created=%v err=%v", created, err)
	}
	raw, err := os.ReadFile(want)
	if err != nil {
		t.Fatal(err)
	}
	// The universal template: no Fedora-only rules baked in.
	if strings.Contains(string(raw), "apt") {
		t.Fatal("default template must not contain distro-specific patterns")
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("auto-created config must load: %v", err)
	}
	if cfg.SourcePath != want {
		t.Fatalf("SourcePath: %s, want %s", cfg.SourcePath, want)
	}
	if cfg.Storage.MaxHistoryDepth != 30 || len(cfg.Scopes) == 0 {
		t.Fatalf("auto-created config is incomplete: %+v", cfg.Storage)
	}

	// Second call: the file exists, nothing is rewritten.
	created, err = config.EnsureDefaultConfig()
	if err != nil || created {
		t.Fatalf("second call must be a no-op: created=%v err=%v", created, err)
	}

	// An explicitly configured but missing path is a user error, not a blank
	// slate — EnsureDefaultConfig must leave it alone.
	t.Setenv("SKLEROZNIK_CONFIG", filepath.Join(home, "custom", "skleroznik.yaml"))
	created, err = config.EnsureDefaultConfig()
	if err != nil || created {
		t.Fatalf("SKLEROZNIK_CONFIG set: must not create anything, created=%v err=%v", created, err)
	}
}

// TestMinimalConfigYAML: schema and sensitivities are part of the data model,
// not user settings — a config without those sections loads and gets the four
// built-in clearance levels with weights 1..4.
func TestMinimalConfigYAML(t *testing.T) {
	raw := `
storage:
  root: "~/kb"
index:
  db_path: "~/cache/index.db"
scopes:
  recipes:
    path: "02_recipes"
    default_sensitivity: "internal"
    allowed_sensitivities: ["public", "internal"]
`
	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("minimal config must load: %v", err)
	}
	for i, name := range []string{"public", "internal", "confidential", "restricted"} {
		if w, ok := cfg.SensitivityWeight(name); !ok || w != i+1 {
			t.Errorf("weight(%s) = %d, %v", name, w, ok)
		}
		if _, ok := cfg.SensitivityWeight("unknown"); ok {
			t.Errorf("unknown sensitivity %q accepted", name)
		}
	}
	if !cfg.IsAllowedStatus("verified") || cfg.IsAllowedStatus("archived") {
		t.Fatal("built-in status list is broken")
	}
}

// TestLegacyConfigYAML: old skleroznik.yaml files carrying schema: and
// sensitivities: sections (now ignored) must still load — and a section with
// values that would no longer pass validation must be silently dropped, not
// break the boot.
func TestLegacyConfigYAML(t *testing.T) {
	raw := `
storage:
  root: "~/kb"
index:
  db_path: "~/cache/index.db"
sensitivities:
  - name: "topsecret"
    weight: 99
    description: "A level that no longer exists"
schema:
  required_fields: [id]
  allowed_statuses: [archived]
scopes:
  work:
    path: "10_work"
    default_sensitivity: "internal"
    allowed_sensitivities: ["public", "internal"]
`
	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("legacy config must load: %v", err)
	}
	if _, ok := cfg.SensitivityWeight("topsecret"); ok {
		t.Fatal("legacy sensitivity leaked into the config")
	}
	if cfg.IsAllowedStatus("archived") {
		t.Fatal("legacy schema statuses leaked into the config")
	}
	if cfg.DefaultScope() != "work" {
		t.Fatalf("DefaultScope = %q, want work", cfg.DefaultScope())
	}
}

// TestNegativeValuesRejected: a negative number in the raw YAML is always a
// manual-edit typo — ParseBytes must reject it, not silently substitute a
// default (max_history_depth) or keep it (lock_ttl_minutes).
func TestNegativeValuesRejected(t *testing.T) {
	base := `
storage:
  root: "~/kb"
  max_history_depth: %d
index:
  db_path: "~/cache/index.db"
encryption:
  lock_ttl_minutes: %d
scopes:
  notes:
    path: "10_notes"
    default_sensitivity: "internal"
    allowed_sensitivities: ["public", "internal"]
`
	raw := fmt.Sprintf(base, -1, 15)
	if _, err := config.ParseBytes([]byte(raw)); err == nil {
		t.Fatal("negative max_history_depth must be rejected")
	}
	raw = fmt.Sprintf(base, 30, -5)
	if _, err := config.ParseBytes([]byte(raw)); err == nil {
		t.Fatal("negative lock_ttl_minutes must be rejected")
	}
	// Zero values stay legal: 0 max_history_depth defaults to 30, 0 ttl to 15.
	cfg, err := config.ParseBytes([]byte(fmt.Sprintf(base, 0, 0)))
	if err != nil {
		t.Fatalf("zero values must be accepted: %v", err)
	}
	if cfg.Storage.MaxHistoryDepth != 30 || cfg.LockTTL() != 15*time.Minute {
		t.Fatalf("zero defaults: depth=%d ttl=%v", cfg.Storage.MaxHistoryDepth, cfg.LockTTL())
	}
}

// TestUnknownTopLevelKeyRejected: a typo in a top-level key (`enryption:`
// instead of `encryption:`) must fail loudly instead of being silently ignored
// while defaults kick in. Legacy schema:/sensitivities: sections stay allowed
// (TestLegacyConfigYAML covers the full boot).
func TestUnknownTopLevelKeyRejected(t *testing.T) {
	raw := `
storage:
  root: "~/kb"
index:
  db_path: "~/cache/index.db"
enryption:
  levels: ["restricted"]
scopes:
  notes:
    path: "10_notes"
    default_sensitivity: "internal"
    allowed_sensitivities: ["public", "internal"]
`
	_, err := config.ParseBytes([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), "enryption") {
		t.Fatalf("typo in top-level key must be rejected, got: %v", err)
	}
	// Two more typos on top: every unknown key is reported, sorted, not just
	// the first one.
	raw += "\nscopes_extra: {}\nverifire: {}\n"
	_, err = config.ParseBytes([]byte(raw))
	if err == nil || !strings.Contains(err.Error(), `"enryption, scopes_extra, verifire"`) {
		t.Fatalf("all unknown keys must be reported in order, got: %v", err)
	}
}

// TestDefaultScope: "recipes" wins when present; otherwise the alphabetically
// first scope — a config with only custom names must not fall back to the
// historical "recipes" hardcode.
func TestDefaultScope(t *testing.T) {
	load := func(t *testing.T, scopes string) *config.Config {
		t.Helper()
		raw := `
storage:
  root: "~/kb"
index:
  db_path: "~/cache/index.db"
scopes:
` + scopes
		cfg, err := config.ParseBytes([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := load(t, "  recipes:\n    path: \"r\"\n    default_sensitivity: \"internal\"\n    allowed_sensitivities: [\"public\", \"internal\"]\n  work:\n    path: \"w\"\n    default_sensitivity: \"internal\"\n    allowed_sensitivities: [\"public\", \"internal\"]\n").DefaultScope(); got != "recipes" {
		t.Fatalf("with recipes: DefaultScope = %q, want recipes", got)
	}
	if got := load(t, "  work:\n    path: \"w\"\n    default_sensitivity: \"internal\"\n    allowed_sensitivities: [\"public\", \"internal\"]\n  notes:\n    path: \"n\"\n    default_sensitivity: \"internal\"\n    allowed_sensitivities: [\"public\", \"internal\"]\n").DefaultScope(); got != "notes" {
		t.Fatalf("custom-only: DefaultScope = %q, want notes", got)
	}
}
