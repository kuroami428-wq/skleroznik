package config

import (
	"os"
	"testing"
)

// TestDefaultConfigSync guards the two copies of the default template against
// drift: go:embed cannot reach ../../configs, so the template lives both in
// configs/skleroznik.yaml (the shipped, editable copy) and
// internal/config/skleroznik.yaml (the embedded one). A future edit of one
// without the other would silently change what a fresh machine gets.
func TestDefaultConfigSync(t *testing.T) {
	raw, err := os.ReadFile("../../configs/skleroznik.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(defaultConfigYAML) {
		t.Fatal("configs/skleroznik.yaml and internal/config/skleroznik.yaml have drifted — keep them byte-identical")
	}
	// The embedded template must itself be a valid config.
	if _, err := ParseBytes(defaultConfigYAML); err != nil {
		t.Fatalf("embedded default config must load: %v", err)
	}
}
