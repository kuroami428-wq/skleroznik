package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version       string                 `yaml:"version"`
	Storage       StorageConfig          `yaml:"storage"`
	Index         IndexConfig            `yaml:"index"`
	Sensitivities []SensitivityConfig    `yaml:"sensitivities"`
	Scopes        map[string]ScopeConfig `yaml:"scopes"`
	Schema        SchemaConfig           `yaml:"schema"`
	Verifier      VerifierConfig         `yaml:"verifier"`
	Encryption    EncryptionConfig       `yaml:"encryption"`

	sensitivityWeights map[string]int
}

// EncryptionConfig controls at-rest locking of note bodies.
type EncryptionConfig struct {
	// Levels lists sensitivity levels whose note bodies are encrypted on disk.
	Levels []string `yaml:"levels" json:"levels"`
	// LockTTLMinutes is how long the unlock session stays alive. <=0 means 15.
	LockTTLMinutes int `yaml:"lock_ttl_minutes" json:"lock_ttl_minutes"`
}

// EncryptsLevel reports whether note bodies of this sensitivity are encrypted at rest.
func (c *Config) EncryptsLevel(sensitivity string) bool {
	for _, lvl := range c.Encryption.Levels {
		if lvl == sensitivity {
			return true
		}
	}
	return false
}

// LockTTL returns the unlock session duration (15 minutes when unset).
func (c *Config) LockTTL() time.Duration {
	if c.Encryption.LockTTLMinutes <= 0 {
		return 15 * time.Minute
	}
	return time.Duration(c.Encryption.LockTTLMinutes) * time.Minute
}

type StorageConfig struct {
	Root            string `yaml:"root"`
	HistoryDir      string `yaml:"history_dir"`
	VaultDir        string `yaml:"vault_dir"`
	MaxHistoryDepth int    `yaml:"max_history_depth"`
}

type IndexConfig struct {
	DBPath             string `yaml:"db_path"`
	AutoReindexOnStart bool   `yaml:"auto_reindex_on_start"`
}

type SensitivityConfig struct {
	Name        string `yaml:"name" json:"name"`
	Weight      int    `yaml:"weight" json:"weight"`
	Description string `yaml:"description" json:"description"`
}

type ScopeConfig struct {
	Path                 string   `yaml:"path" json:"path"`
	Description          string   `yaml:"description" json:"description"`
	DefaultSensitivity   string   `yaml:"default_sensitivity" json:"default_sensitivity"`
	AllowedSensitivities []string `yaml:"allowed_sensitivities" json:"allowed_sensitivities"`
	AllowProjects        bool     `yaml:"allow_projects" json:"allow_projects"`
}

type SchemaConfig struct {
	RequiredFields  []string `yaml:"required_fields"`
	AllowedStatuses []string `yaml:"allowed_statuses"`
}

type VerifierConfig struct {
	ForbiddenPatterns []ForbiddenPattern `yaml:"forbidden_patterns"`
}

type ForbiddenPattern struct {
	Pattern string `yaml:"pattern"`
	Message string `yaml:"message"`
}

func ExpandPath(p string) string {
	if strings.HasPrefix(p, "~/") || p == "~" {
		home, err := os.UserHomeDir()
		if err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func DefaultConfigPath() string {
	if envPath := os.Getenv("SKLEROZNIK_CONFIG"); envPath != "" {
		return ExpandPath(envPath)
	}
	candidates := []string{
		ExpandPath("~/.agents/knowledge/skleroznik.yaml"),
		ExpandPath("~/.config/skleroznik/skleroznik.yaml"),
		"/home/ver/projects/skleroznik/configs/skleroznik.yaml",
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = DefaultConfigPath()
	} else {
		path = ExpandPath(path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml config %s: %w", path, err)
	}

	cfg.Storage.Root = ExpandPath(cfg.Storage.Root)
	cfg.Storage.HistoryDir = ExpandPath(cfg.Storage.HistoryDir)
	if cfg.Storage.HistoryDir == "" {
		cfg.Storage.HistoryDir = filepath.Join(cfg.Storage.Root, ".history")
	}
	cfg.Storage.VaultDir = ExpandPath(cfg.Storage.VaultDir)
	if cfg.Storage.VaultDir == "" {
		cfg.Storage.VaultDir = filepath.Join(cfg.Storage.Root, ".vault")
	}
	cfg.Index.DBPath = ExpandPath(cfg.Index.DBPath)
	if cfg.Storage.MaxHistoryDepth <= 0 {
		cfg.Storage.MaxHistoryDepth = 30
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if c.Storage.Root == "" {
		return fmt.Errorf("storage.root is required")
	}
	if c.Index.DBPath == "" {
		return fmt.Errorf("index.db_path is required")
	}
	if c.Storage.HistoryDir != "" && filepath.Clean(c.Storage.HistoryDir) == filepath.Clean(c.Storage.Root) {
		return fmt.Errorf("storage.history_dir must differ from storage.root")
	}
	if c.Storage.VaultDir != "" && filepath.Clean(c.Storage.VaultDir) == filepath.Clean(c.Storage.Root) {
		return fmt.Errorf("storage.vault_dir must differ from storage.root")
	}
	knownLevels := make(map[string]bool, len(c.Sensitivities))
	for _, s := range c.Sensitivities {
		knownLevels[s.Name] = true
	}
	for _, lvl := range c.Encryption.Levels {
		if !knownLevels[lvl] {
			return fmt.Errorf("encryption.levels contains unknown sensitivity %q", lvl)
		}
	}
	if len(c.Sensitivities) == 0 {
		return fmt.Errorf("at least one sensitivity level must be configured")
	}
	if len(c.Scopes) == 0 {
		return fmt.Errorf("at least one scope must be configured")
	}
	weights := make(map[string]int, len(c.Sensitivities))
	usedWeights := make(map[int]bool, len(c.Sensitivities))
	for _, s := range c.Sensitivities {
		if s.Name == "" || s.Weight <= 0 {
			return fmt.Errorf("sensitivity must have a name and a positive weight: %q", s.Name)
		}
		if _, exists := weights[s.Name]; exists || usedWeights[s.Weight] {
			return fmt.Errorf("duplicate sensitivity name or weight: %q", s.Name)
		}
		weights[s.Name] = s.Weight
		usedWeights[s.Weight] = true
	}
	previous := 0
	for _, name := range []string{"public", "internal", "confidential", "restricted"} {
		if w, ok := weights[name]; ok {
			if w <= previous {
				return fmt.Errorf("sensitivity order must be public < internal < confidential < restricted")
			}
			previous = w
		}
	}
	for name, sc := range c.Scopes {
		if !filepath.IsLocal(sc.Path) || filepath.Clean(sc.Path) == "." {
			return fmt.Errorf("scope %q must have a path inside storage.root", name)
		}
		if _, ok := weights[sc.DefaultSensitivity]; !ok {
			return fmt.Errorf("scope %q has unknown default_sensitivity %q", name, sc.DefaultSensitivity)
		}
		if !c.IsAllowedSensitivityForScope(name, sc.DefaultSensitivity) {
			return fmt.Errorf("scope %q does not allow its default sensitivity", name)
		}
		for _, level := range sc.AllowedSensitivities {
			if _, ok := weights[level]; !ok {
				return fmt.Errorf("scope %q has unknown allowed sensitivity %q", name, level)
			}
		}
	}
	for _, fp := range c.Verifier.ForbiddenPatterns {
		if _, err := regexp.Compile(fp.Pattern); err != nil {
			return fmt.Errorf("invalid forbidden pattern %q: %w", fp.Pattern, err)
		}
	}
	c.sensitivityWeights = weights
	return nil
}

func (c *Config) SensitivityWeight(name string) (int, bool) {
	w, ok := c.sensitivityWeights[name]
	return w, ok
}

func (c *Config) EnsureDirectories() error {
	if err := os.MkdirAll(c.Storage.Root, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Storage.HistoryDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Storage.VaultDir, 0o700); err != nil {
		return err
	}
	// The index stores confidential metadata: keep the directory private too.
	if err := os.MkdirAll(filepath.Dir(c.Index.DBPath), 0o700); err != nil {
		return err
	}
	for name, sc := range c.Scopes {
		mode := os.FileMode(0o755)
		if name == "restricted" || sc.DefaultSensitivity == "restricted" {
			mode = 0o700
		}
		dir := filepath.Join(c.Storage.Root, sc.Path)
		if err := os.MkdirAll(dir, mode); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) IsAllowedStatus(status string) bool {
	for _, s := range c.Schema.AllowedStatuses {
		if s == status {
			return true
		}
	}
	return false
}

func (c *Config) IsAllowedSensitivityForScope(scope, sensitivity string) bool {
	sc, ok := c.Scopes[scope]
	if !ok {
		return false
	}
	for _, allowed := range sc.AllowedSensitivities {
		if allowed == sensitivity {
			return true
		}
	}
	return false
}
