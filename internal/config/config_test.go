package config_test

import (
	"os"
	"path/filepath"
	"testing"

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
		{"missing levels", func(c *config.Config) { c.Sensitivities = nil }},
		{"duplicate name", func(c *config.Config) { c.Sensitivities[1].Name = "public" }},
		{"duplicate weight", func(c *config.Config) { c.Sensitivities[1].Weight = 1 }},
		{"nonpositive weight", func(c *config.Config) { c.Sensitivities[0].Weight = 0 }},
		{"reversed clearance", func(c *config.Config) { c.Sensitivities[0].Weight, c.Sensitivities[3].Weight = 4, 1 }},
		{"missing scopes", func(c *config.Config) { c.Scopes = nil }},
		{"scope escape", func(c *config.Config) { s := c.Scopes["system"]; s.Path = "../outside"; c.Scopes["system"] = s }},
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
