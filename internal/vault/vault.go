package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"skleroznik/internal/lock"
)

var (
	ErrInvalidSecretKey = errors.New("неверный секретный пароль (ошибка аутентификации AES-GCM)")
	ErrMissingSecretKey = errors.New("обнаружены секреты, но не указан пароль шифрования (--secret или SKLEROZNIK_SECRET)")
)

const (
	magicHeaderV1 = "SKLV1"
	magicHeaderV2 = "SKLV2" // PBKDF2-HMAC-SHA256
	saltSize      = 16
	kdfRounds     = 10000 // legacy v1 KDF rounds

	magicBodyV1   = "SKLB1"
	magicBodyV2   = "SKLB2" // PBKDF2-HMAC-SHA256, salt embedded in the blob
	pbkdf2Iter    = 100_000
	derivedKeyLen = 32
)

// deriveKDFKey runs PBKDF2-HMAC-SHA256 for the V2 formats.
func deriveKDFKey(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, pbkdf2Iter, derivedKeyLen)
}

var (
	placeholderRe = regexp.MustCompile(`\{\{secret:([a-f0-9]{16,64})\}\}`)

	// 1. PEM blocks (Private keys, Certificates)
	pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----.*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----`)

	// 2. Standalone API tokens (GitHub, OpenAI, Google, Slack, etc.)
	apiTokenRe = regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)

	// 3. Key-Value password/token assignments: password=..., pass: ..., пароль: ..., token=...
	kvSecretRe = regexp.MustCompile(`(?i)((?:password|passwd|pass|пароль|secret|api[_-]?key|token|токен)\s*[:=]\s*["']?)([^\s"'` + "`" + `;#]{4,})(["']?)`)
)

type Vault struct {
	dir string
}

func New(dir string) *Vault {
	return &Vault{dir: dir}
}

func (v *Vault) Dir() string {
	return v.dir
}

func SecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:12]) // 24 hex chars (96 bits)
}

func deriveAESKeyLegacy(passphrase string, salt []byte) []byte {
	h := sha256.New()
	h.Write([]byte("skleroznik-aes256-gcm-v1:"))
	h.Write(salt)
	h.Write([]byte(passphrase))
	digest := h.Sum(nil)

	for i := 0; i < kdfRounds; i++ {
		h.Reset()
		h.Write(digest)
		h.Write(salt)
		digest = h.Sum(nil)
	}
	return digest
}

// StoreSecret encrypts plaintext using AES-256-GCM and saves it into <vault_dir>/<hash>.sec.
func (v *Vault) StoreSecret(plaintext, passphrase string) (string, error) {
	if strings.TrimSpace(passphrase) == "" {
		return "", ErrMissingSecretKey
	}
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		return "", fmt.Errorf("create vault dir: %w", err)
	}

	hash := SecretHash(plaintext)
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}

	key, err := deriveKDFKey(passphrase, salt)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), []byte(hash))

	out := make([]byte, 0, len(magicHeaderV2)+len(salt)+len(nonce)+len(ciphertext))
	out = append(out, []byte(magicHeaderV2)...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)

	secPath := filepath.Join(v.dir, hash+".sec")
	tmp, err := os.CreateTemp(v.dir, ".tmp-sec-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, secPath); err != nil {
		return "", err
	}

	return hash, nil
}

// LoadSecret reads <vault_dir>/<hash>.sec and decrypts it with passphrase using AES-256-GCM.
func (v *Vault) LoadSecret(hash, passphrase string) (string, error) {
	if strings.TrimSpace(passphrase) == "" {
		return "", ErrInvalidSecretKey
	}
	secPath := filepath.Join(v.dir, filepath.Base(hash)+".sec")
	raw, err := os.ReadFile(secPath)
	if err != nil {
		return "", fmt.Errorf("read secret %s: %w", hash, err)
	}

	// Bound checks come BEFORE any slicing: a truncated file must not panic.
	minLen := len(magicHeaderV2) + saltSize + 12 // magic + salt + nonce
	if len(raw) < minLen {
		return "", fmt.Errorf("corrupted vault file for %s", hash)
	}
	magic := magicHeaderV2
	if string(raw[:len(magicHeaderV2)]) != magicHeaderV2 {
		magic = magicHeaderV1 // legacy pre-PBKDF2 format
	}
	if string(raw[:len(magic)]) != magic {
		return "", fmt.Errorf("corrupted vault file for %s", hash)
	}

	offset := len(magic)
	salt := raw[offset : offset+saltSize]
	offset += saltSize

	var key []byte
	if magic == magicHeaderV2 {
		key, err = deriveKDFKey(passphrase, salt)
	} else {
		key = deriveAESKeyLegacy(passphrase, salt)
	}
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(raw) < offset+nonceSize+gcm.Overhead() {
		return "", fmt.Errorf("truncated vault file for %s", hash)
	}
	nonce := raw[offset : offset+nonceSize]
	ciphertext := raw[offset+nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(hash))
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	return string(plaintext), nil
}

// HasSecrets checks whether text contains any raw secrets that would be extracted by SealText.
func HasSecrets(text string) bool {
	if pemBlockRe.MatchString(text) || apiTokenRe.MatchString(text) {
		return true
	}
	matches := kvSecretRe.FindAllStringSubmatch(text, -1)
	for _, m := range matches {
		if len(m) >= 3 && !strings.HasPrefix(m[2], "{{secret:") && !strings.HasSuffix(m[2], "}}") {
			return true
		}
	}
	return false
}

// HasPlaceholders checks if text contains any {{secret:<hash>}} references.
func HasPlaceholders(text string) bool {
	return placeholderRe.MatchString(text)
}

// SealText finds all passwords, keys, certificates, and tokens in text,
// encrypts each into .vault/<hash>.sec, and replaces it with {{secret:<hash>}}.
func (v *Vault) SealText(text, passphrase string) (string, int, error) {
	if !HasSecrets(text) {
		return text, 0, nil
	}
	if strings.TrimSpace(passphrase) == "" {
		return text, 0, ErrMissingSecretKey
	}

	var firstErr error
	count := 0

	replaceSecret := func(secret string) string {
		if firstErr != nil || strings.HasPrefix(secret, "{{secret:") {
			return secret
		}
		h, err := v.StoreSecret(secret, passphrase)
		if err != nil {
			firstErr = err
			return secret
		}
		count++
		return "{{secret:" + h + "}}"
	}

	// 1. Replace PEM blocks
	out := pemBlockRe.ReplaceAllStringFunc(text, replaceSecret)
	if firstErr != nil {
		return text, 0, firstErr
	}

	// 2. Replace standalone API tokens
	out = apiTokenRe.ReplaceAllStringFunc(out, replaceSecret)
	if firstErr != nil {
		return text, 0, firstErr
	}

	// 3. Replace key=value secrets
	out = kvSecretRe.ReplaceAllStringFunc(out, func(full string) string {
		if firstErr != nil {
			return full
		}
		sub := kvSecretRe.FindStringSubmatch(full)
		if len(sub) < 4 || strings.HasPrefix(sub[2], "{{secret:") || strings.HasSuffix(sub[2], "}}") {
			return full
		}
		repl := replaceSecret(sub[2])
		return sub[1] + repl + sub[3]
	})
	if firstErr != nil {
		return text, 0, firstErr
	}

	return out, count, nil
}

// UnsealText replaces all {{secret:<hash>}} placeholders with decrypted secrets using passphrase.
func (v *Vault) UnsealText(text, passphrase string) (string, int, error) {
	if !HasPlaceholders(text) {
		return text, 0, nil
	}
	if strings.TrimSpace(passphrase) == "" {
		return text, 0, ErrInvalidSecretKey
	}

	var firstErr error
	unlocked := 0

	out := placeholderRe.ReplaceAllStringFunc(text, func(match string) string {
		if firstErr != nil {
			return match
		}
		sub := placeholderRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		plain, err := v.LoadSecret(sub[1], passphrase)
		if err != nil {
			firstErr = err
			return match
		}
		unlocked++
		return plain
	})

	if firstErr != nil {
		return text, 0, firstErr
	}
	return out, unlocked, nil
}

// --- Whole-body encryption (at-rest note locking) ---

const (
	// BodyEncPrefix marks a note body encrypted at rest (current v2 format:
	// the PBKDF2 salt travels inside the blob).
	BodyEncPrefix = "enc:v2:"
	// BodyEncPrefixV1 marks legacy bodies (key derived from the global salt file).
	BodyEncPrefixV1 = "enc:v1:"
)

// IsEncryptedBody reports whether a note body is an encrypted-at-rest blob
// (any supported format version).
func IsEncryptedBody(body string) bool {
	for _, prefix := range []string{BodyEncPrefix, BodyEncPrefixV1, BodyEncPrefixV3} {
		if !strings.HasPrefix(body, prefix) {
			continue
		}
		_, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(body, prefix))
		return err == nil && len(body) > len(prefix)+16
	}
	return false
}

// SealBody encrypts a whole note body with the master password (SKLB2: the
// PBKDF2 salt travels inside the blob, so deleting the global salt file does
// not make the notes unreadable). GCM authenticates the result.
func SealBody(plaintext, password string) (string, error) {
	if strings.TrimSpace(password) == "" {
		return "", ErrMissingSecretKey
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key, err := deriveKDFKey(password, salt)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plaintext), []byte(magicBodyV2))
	out := append(append([]byte(magicBodyV2), salt...), nonce...)
	out = append(out, ct...)
	return BodyEncPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// UnsealBody decrypts a body sealed by SealBody (enc:v2:) or a legacy enc:v1:
// blob (key derived from the password and the global salt file). A wrong
// password fails GCM authentication.
func UnsealBody(blob, password string) (string, error) {
	if strings.TrimSpace(password) == "" {
		return "", ErrMissingSecretKey
	}
	var magic, prefix string
	switch {
	case strings.HasPrefix(blob, BodyEncPrefix):
		magic, prefix = magicBodyV2, BodyEncPrefix
	case strings.HasPrefix(blob, BodyEncPrefixV1):
		magic, prefix = magicBodyV1, BodyEncPrefixV1
	default:
		return "", ErrInvalidSecretKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(blob, prefix))
	if err != nil || len(raw) < len(magic)+12 || string(raw[:len(magic)]) != magic {
		return "", ErrInvalidSecretKey
	}
	if magic == magicBodyV2 && len(raw) < len(magic)+saltSize+12 {
		// Salt and nonce must be fully present before the v2 slices below.
		return "", ErrInvalidSecretKey
	}
	newCipher := func(key []byte) (cipher.AEAD, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	var key []byte
	var nonce, ct []byte
	if magic == magicBodyV2 {
		salt := raw[len(magic) : len(magic)+saltSize]
		nonce, ct = raw[len(magic)+saltSize:len(magic)+saltSize+12], raw[len(magic)+saltSize+12:]
		if key, err = deriveKDFKey(password, salt); err != nil {
			return "", err
		}
	} else {
		nonce, ct = raw[len(magic):len(magic)+12], raw[len(magic)+12:]
		salt, saltErr := lock.EnsureSalt()
		if saltErr != nil {
			return "", saltErr
		}
		key = deriveAESKeyLegacy(password, salt)
	}
	aead, err := newCipher(key)
	if err != nil {
		return "", err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(magic))
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	return string(plain), nil
}
