package vault

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 { // POSIX perms only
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

func TestSealBodyRoundtrip(t *testing.T) {
	const password = "мастер-пароль-сессии"
	plaintext := "Тело заметки с паролем: hunter2-secret\n## Раздел\nтекст"
	blob, err := SealBody(plaintext, password)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedBody(blob) || !strings.HasPrefix(blob, BodyEncPrefix) {
		t.Fatalf("marker not detected: %q", blob[:min(len(blob), 40)])
	}
	// The PBKDF2 salt must travel inside the blob.
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(blob, BodyEncPrefix))
	if err != nil || string(raw[:5]) != magicBodyV2 {
		t.Fatalf("missing SKLB2 magic: %v", err)
	}
	got, err := UnsealBody(blob, password)
	if err != nil || got != plaintext {
		t.Fatalf("roundtrip: %q, %v", got, err)
	}
	if _, err := UnsealBody(blob, "wrong-password"); err == nil {
		t.Fatal("wrong password must fail authentication")
	}
	tampered := blob[:len(blob)-4] + "AAAA"
	if _, err := UnsealBody(tampered, password); err == nil {
		t.Fatal("tampered blob must fail authentication")
	}
	if IsEncryptedBody("обычный текст заметки") {
		t.Fatal("plaintext body must not be detected as encrypted")
	}
}

// TestTruncatedBlobsDoNotPanic: corrupted/short vault files and body blobs
// must return errors, never panic on out-of-range slices.
func TestTruncatedBlobsDoNotPanic(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	hash, err := v.StoreSecret("секретное значение", "ключ")
	if err != nil {
		t.Fatal(err)
	}

	sealed, err := SealBody("тело заметки для шифрования", "пароль")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, BodyEncPrefix))
	if err != nil {
		t.Fatal(err)
	}

	// Every truncation of the blob and the .sec file must be safe.
	for n := 0; n <= 48; n++ {
		trunc := BodyEncPrefix + base64.StdEncoding.EncodeToString(raw[:n])
		if _, err := UnsealBody(trunc, "пароль"); err == nil && n < len(raw)-16 {
			t.Fatalf("truncated blob of %d bytes must not decrypt", n)
		}
		secPath := filepath.Join(dir, hash+".sec")
		data, err := os.ReadFile(secPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(secPath, data[:n], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := v.LoadSecret(hash, "ключ"); err == nil {
			t.Fatalf("truncated vault file of %d bytes must not decrypt", n)
		}
		if err := os.WriteFile(secPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Wrong magic with valid length.
	if _, err := UnsealBody(BodyEncPrefix+base64.StdEncoding.EncodeToString(append([]byte("XXXXX"), raw[5:]...)), "пароль"); err == nil {
		t.Fatal("wrong body magic must be rejected")
	}
}
