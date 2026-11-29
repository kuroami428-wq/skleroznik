package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version string        `yaml:"version"`
	Storage StorageConfig `yaml:"storage"`
	Index   IndexConfig   `yaml:"index"`
	// Sensitivities are part of the data model, not a user setting: the four
	// clearance levels are always the built-in defaults (DefaultSensitivities).
	// The yaml:"-" tag keeps legacy `sensitivities:` sections in old configs
	// silently ignored and stops the config editor from writing them back.
	Sensitivities []SensitivityConfig    `yaml:"-" json:"sensitivities"`
	Scopes        map[string]ScopeConfig `yaml:"scopes"`
	Verifier      VerifierConfig         `yaml:"verifier"`
	Encryption    EncryptionConfig       `yaml:"encryption"`

	// SourcePath is the skleroznik.yaml this config was loaded from — the web
	// config editor writes back to exactly this file. Never serialized.
	SourcePath string `yaml:"-" json:"-"`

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

type VerifierConfig struct {
	ForbiddenPatterns []ForbiddenPattern `yaml:"forbidden_patterns" json:"forbidden_patterns"`
}

type ForbiddenPattern struct {
	Pattern string `yaml:"pattern" json:"pattern"`
	Message string `yaml:"message" json:"message"`
}

// AllowedStatuses are the note lifecycles built into the data model. They are
// not configurable: legacy `schema:` sections in user YAML are silently
// ignored by the parser.
func AllowedStatuses() []string {
	return []string{"draft", "verified", "deprecated"}
}

// DefaultSensitivities returns the four built-in clearance levels with
// ascending weights. They are part of the data model: users pick which levels
// a scope allows and which are encrypted at rest, but the levels themselves
// (and their order) are fixed.
func DefaultSensitivities() []SensitivityConfig {
	return []SensitivityConfig{
		{Name: "public", Weight: 1, Description: "Общедоступные сниппеты, мануалы, открытые рецепты"},
		{Name: "internal", Weight: 2, Description: "Внутренние настройки локальной системы, окружение, рабочие заметки"},
		{Name: "confidential", Weight: 3, Description: "Контекст и бизнес-логика конкретных проектов"},
		{Name: "restricted", Weight: 4, Description: "Особо чувствительные данные (требуют явного уровня допуска)"},
	}
}

// baseSensitivityNames lists the required built-in clearance levels in
// ascending order — every config must carry exactly these.
var baseSensitivityNames = []string{"public", "internal", "confidential", "restricted"}

// DefaultListenAddr is the one address both sides agree on: the default of
// `sklr daemon --addr` and the default daemon URL of `sklr mcp` (overridable
// via SKLEROZNIK_DAEMON_URL). A single point of truth — a nonstandard port
// must not require remembering a second place to point the MCP proxy at.
const DefaultListenAddr = "127.0.0.1:7860"

// DefaultDaemonURL is DefaultListenAddr as an HTTP base URL.
const DefaultDaemonURL = "http://" + DefaultListenAddr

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
	cfg, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%w (config %s)", err, path)
	}
	cfg.SourcePath = path
	return cfg, nil
}

// ParseBytes parses, normalizes (~/ expansion, history/vault defaults) and
// validates a config from its raw YAML text. Both the daemon boot (Load) and
// the web config editor validate through it, so the rules are identical.
func ParseBytes(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	if err := checkKnownKeys(data); err != nil {
		return nil, err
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
	// Only a missing value is defaulted; a negative one must reach Validate
	// and be rejected, not silently become 30.
	if cfg.Storage.MaxHistoryDepth == 0 {
		cfg.Storage.MaxHistoryDepth = 30
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// knownConfigKeys are the top-level keys a skleroznik.yaml may carry. schema
// and sensitivities are no longer part of the model but stay accepted so a
// legacy config keeps loading untouched.
//
// A full KnownFields(true) decode would reject those legacy sections and break
// the backward-compatibility promise, so instead the top-level keys are
// checked explicitly: a typo like `enryption:` would otherwise be silently
// ignored and the default behavior would kick in without any hint why.
var knownConfigKeys = map[string]bool{
	"version":    true,
	"storage":    true,
	"index":      true,
	"scopes":     true,
	"verifier":   true,
	"encryption": true,
	// Legacy sections, silently ignored by the struct decoder.
	"schema":        true,
	"sensitivities": true,
}

func checkKnownKeys(data []byte) error {
	var root map[string]yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil // the struct pass above already surfaced the parse error
	}
	var unknown []string
	for name := range root {
		if !knownConfigKeys[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return fmt.Errorf("unknown config key(s) %q (known: version, storage, index, scopes, verifier, encryption; legacy ignored: schema, sensitivities)",
		strings.Join(unknown, ", "))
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
	// Guard against manual YAML edits: 0 is a meaningful value (defaults apply),
	// a negative number is always a typo and must not silently become one.
	if c.Storage.MaxHistoryDepth < 0 {
		return fmt.Errorf("storage.max_history_depth must not be negative")
	}
	if c.Encryption.LockTTLMinutes < 0 {
		return fmt.Errorf("encryption.lock_ttl_minutes must not be negative")
	}
	// Sensitivities are part of the data model: an empty list means the
	// built-in four levels (a legacy `sensitivities:` section in the YAML is
	// silently ignored by the parser).
	if len(c.Sensitivities) == 0 {
		c.Sensitivities = DefaultSensitivities()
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
	// All four built-in levels must be present, with strictly ascending
	// weights — this ordering is what the access gates rely on.
	previous := 0
	for _, name := range baseSensitivityNames {
		w, ok := weights[name]
		if !ok {
			return fmt.Errorf("sensitivity %q is required (built-in levels: public, internal, confidential, restricted)", name)
		}
		if w <= previous {
			return fmt.Errorf("sensitivity order must be public < internal < confidential < restricted")
		}
		previous = w
	}
	seenPaths := make(map[string]string, len(c.Scopes))
	for name, sc := range c.Scopes {
		if !filepath.IsLocal(sc.Path) || filepath.Clean(sc.Path) == "." {
			return fmt.Errorf("scope %q must have a path inside storage.root", name)
		}
		clean := filepath.ToSlash(filepath.Clean(sc.Path))
		// Two scopes on one folder (or nested folders) break scope inference
		// when scanning the disk: inferScopeAndProject would claim a note for
		// whichever scope it checks first.
		if prev, dup := seenPaths[clean]; dup {
			return fmt.Errorf("scopes %q and %q share the same path %q (scope folders must be distinct)", prev, name, sc.Path)
		}
		for prevPath, prev := range seenPaths {
			if strings.HasPrefix(clean+"/", prevPath+"/") || strings.HasPrefix(prevPath+"/", clean+"/") {
				return fmt.Errorf("scope %q path %q is nested inside scope %q path %q (scope folders must not overlap)", name, sc.Path, prev, prevPath)
			}
		}
		seenPaths[clean] = name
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
		// A blank pattern compiles — and matches every text, blocking the
		// promotion of every note forever. Reject it explicitly.
		if strings.TrimSpace(fp.Pattern) == "" {
			return fmt.Errorf("forbidden_patterns: pattern must not be empty (message %q)", fp.Message)
		}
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

// DefaultScope is where notes land when the caller does not name a scope:
// "recipes" when such a scope exists, otherwise the alphabetically first one.
func (c *Config) DefaultScope() string {
	if _, ok := c.Scopes["recipes"]; ok {
		return "recipes"
	}
	names := make([]string, 0, len(c.Scopes))
	for name := range c.Scopes {
		names = append(names, name)
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return names[0]
}

func (c *Config) IsAllowedStatus(status string) bool {
	for _, s := range AllowedStatuses() {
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
