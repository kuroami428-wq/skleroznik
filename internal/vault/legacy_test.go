package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skleroznik/internal/lock"
)

// TestLegacySecretSKLV1: a pre-PBKDF2 SKLV1 .sec file must still open with the
// legacy KDF and reject wrong passwords.
func TestLegacySecretSKLV1(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	v := New(dir)

	plaintext := "легаситное секретное значение"
	hash := SecretHash(plaintext)
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		t.Fatal(err)
	}
	key := deriveAESKeyLegacy("старый-пароль", salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), []byte(hash))
	out := append(append(append([]byte(magicHeaderV1), salt...), nonce...), ct...)
	if err := os.WriteFile(filepath.Join(dir, hash+".sec"), out, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := v.LoadSecret(hash, "старый-пароль")
	if err != nil {
		t.Fatalf("legacy SKLV1 must open: %v", err)
	}
	if got != plaintext {
		t.Fatalf("legacy roundtrip mismatch: %q", got)
	}
	if _, err := v.LoadSecret(hash, "неверный"); err != ErrInvalidSecretKey {
		t.Fatalf("wrong password must fail with ErrInvalidSecretKey, got %v", err)
	}
}

// TestLegacyBodyEncV1: an enc:v1: body blob (global-salt KDF) must decrypt.
func TestLegacyBodyEncV1(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	plaintext := "старое тело заметки, зашифрованное первой версией"
	salt, err := lock.EnsureSalt()
	if err != nil {
		t.Fatal(err)
	}
	key := deriveAESKeyLegacy("пароль", salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), []byte(magicBodyV1))
	raw := append(append([]byte(magicBodyV1), nonce...), ct...)
	blob := BodyEncPrefixV1 + base64.StdEncoding.EncodeToString(raw)

	got, err := UnsealBody(blob, "пароль")
	if err != nil {
		t.Fatalf("legacy enc:v1 must open: %v", err)
	}
	if got != plaintext {
		t.Fatalf("legacy body roundtrip mismatch: %q", got)
	}
	if _, err := UnsealBody(blob, "другой-пароль"); err == nil {
		t.Fatal("wrong password must fail")
	}
	if !IsEncryptedBody(blob) || strings.Contains(blob, plaintext) {
		t.Fatal("IsEncryptedBody must detect enc:v1 and plaintext must not leak")
	}
}
