package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestEnvelopeKeyPairAndSeal: vault.pub seals without any session; the private
// key is readable only with the master password; unseal roundtrips.
func TestEnvelopeKeyPairAndSeal(t *testing.T) {
	dir := t.TempDir()
	pub, err := EnsureKeyPair(dir, "мастер-пароль")
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 32 {
		t.Fatalf("pub key: %d bytes", len(pub))
	}
	// Files exist with sane permissions.
	if info, err := os.Stat(filepath.Join(dir, privFile)); err != nil ||
		(runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) { // POSIX perms only
		t.Fatalf("vault.key.enc must be 0600: %v", err)
	}

	// Sealing needs no session/key: only vault.pub.
	loaded, err := LoadPublicKey(dir)
	if err != nil || !bytes.Equal(loaded, pub) {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	plaintext := "односторонне зашифрованный текст отчёта"
	sealed, err := SealEnvelope([]byte(plaintext), loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, BodyEncPrefixV3) || !IsEncryptedBody(sealed) {
		t.Fatalf("sealed blob format: %q", sealed[:20])
	}
	if strings.Contains(sealed, plaintext) {
		t.Fatal("plaintext must not leak into the blob")
	}

	// Wrong password cannot unwrap the private key.
	if _, err := UnlockPrivateKey(dir, "неверный"); err == nil {
		t.Fatal("wrong password must not open vault.key.enc")
	}
	priv, err := UnlockPrivateKey(dir, "мастер-пароль")
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnsealEnvelope(sealed, priv)
	if err != nil {
		t.Fatal(err)
	}
	if got != plaintext {
		t.Fatalf("unseal mismatch: %q", got)
	}

	// EnsureKeyPair is idempotent: a second call with ANOTHER password must
	// keep the existing pair (no re-generation over vault.pub).
	pub2, err := EnsureKeyPair(dir, "другой-пароль")
	if err != nil || !bytes.Equal(pub2, pub) {
		t.Fatalf("key pair must be stable: %v", err)
	}

	// Corrupted/truncated blobs fail cleanly.
	if _, err := UnsealEnvelope(BodyEncPrefixV3+sealed[len(BodyEncPrefixV3):len(BodyEncPrefixV3)+20], priv); err == nil {
		t.Fatal("truncated envelope must fail")
	}
}
