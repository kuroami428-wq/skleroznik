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
