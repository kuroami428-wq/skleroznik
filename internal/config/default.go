package config

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
)

// defaultConfigYAML is embedded so a fresh machine gets a working daemon with
// no manual copy step: `sklr daemon` writes this file to the default location
// when no configuration exists anywhere.
//
//go:embed skleroznik.yaml
var defaultConfigYAML []byte

// EnsureDefaultConfig creates the default skleroznik.yaml when the user has no
// configuration yet: nothing exists at the default path and SKLEROZNIK_CONFIG
// is not set (an explicit-but-missing path is a typo, not a blank slate).
// It reports whether the file was just created.
func EnsureDefaultConfig() (bool, error) {
	if os.Getenv("SKLEROZNIK_CONFIG") != "" {
		return false, nil
	}
	path := DefaultConfigPath()
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, fmt.Errorf("create config dir: %w", err)
	}
	if err := os.WriteFile(path, defaultConfigYAML, 0o600); err != nil {
		return false, fmt.Errorf("write default config %s: %w", path, err)
	}
	return true, nil
}
