// Package testutil provides isolated fixtures shared by the package tests.
package testutil

import (
	"path/filepath"
	"runtime"
	"testing"

	"skleroznik/internal/config"
)

func Config(t testing.TB) *config.Config {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	cfg, err := config.Load(filepath.Join(filepath.Dir(source), "../../configs/skleroznik.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The verifier fixture must not depend on the shipped template (the
	// out-of-the-box default is deliberately distro-neutral): the patterns the
	// tests assert on are pinned here.
	cfg.Verifier.ForbiddenPatterns = []config.ForbiddenPattern{
		{Pattern: `(?i)\bapt(-get)?\s+(install|update|upgrade|remove)\b`, Message: "Обнаружена команда apt/apt-get"},
		{Pattern: `(?i)\brm\s+(-rf|-fr)\s+/($|\s|\*|;)`, Message: "Обнаружена потенциально разрушительная команда rm -rf /"},
		{Pattern: `(?i)(BEGIN\s+((RSA|OPENSSH|EC|PGP|ENCRYPTED)\s+)?PRIVATE\s+KEY|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,})`, Message: "Обнаружен приватный ключ или API-токен"},
	}
	base := t.TempDir()
	cfg.Storage.Root = filepath.Join(base, "knowledge")
	cfg.Storage.HistoryDir = filepath.Join(cfg.Storage.Root, ".history")
	cfg.Storage.VaultDir = filepath.Join(cfg.Storage.Root, ".vault")
	cfg.Index.DBPath = filepath.Join(base, "cache", "index.db")
	if err := cfg.EnsureDirectories(); err != nil {
		t.Fatal(err)
	}
	return cfg
}
