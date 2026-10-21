package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultSealAndUnseal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".vault")
	v := New(dir)

	original := strings.Join([]string{
		"Подключение к серверу:",
		"ssh admin@10.10.0.5 # пароль: SuperSecretPass42!",
		"API_KEY=sk-proj1234567890abcdefghijklmnop",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
		"-----END OPENSSH PRIVATE KEY-----",
	}, "\n")

	pass := "correct-horse-battery-staple"

	sealed, count, err := v.SealText(original, pass)
	if err != nil {
		t.Fatalf("SealText error: %v", err)
	}
	if count != 3 {
		t.Fatalf("expected 3 extracted secrets, got %d; sealed:\n%s", count, sealed)
	}
	if strings.Contains(sealed, "SuperSecretPass42!") ||
		strings.Contains(sealed, "sk-proj1234567890") ||
		strings.Contains(sealed, "b3BlbnNzaC1rZXktdjE") {
		t.Fatalf("sealed text still contains raw secret:\n%s", sealed)
	}
	if !HasPlaceholders(sealed) {
		t.Fatalf("expected {{secret:...}} placeholders in:\n%s", sealed)
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("expected 3 .sec files in vault, got %d (err=%v)", len(entries), err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions for %s, got %o", e.Name(), info.Mode().Perm())
		}
	}

	// Wrong password must fail
	if _, _, err := v.UnsealText(sealed, "wrong-password"); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey on wrong password, got %v", err)
	}

	// Right password must restore original text identically
	unsealed, unlocked, err := v.UnsealText(sealed, pass)
	if err != nil {
		t.Fatalf("UnsealText error: %v", err)
	}
	if unlocked != 3 {
		t.Fatalf("expected 3 unlocked secrets, got %d", unlocked)
	}
	if unsealed != original {
		t.Fatalf("unsealed text mismatch:\ngot:\n%s\nwant:\n%s", unsealed, original)
	}
}
