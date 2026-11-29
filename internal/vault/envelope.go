package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// One-way envelope encryption (SKLB3 / enc:v3:) for notes written by agents
// while the session is locked: sealing needs only the public key file
// vault.pub, unsealing needs the private key — which lives on disk ONLY
// encrypted with the master password (vault.key.enc) and in daemon RAM while
// the session is open. The master password itself never touches the disk.
//
// Blob layout (before base64, under the enc:v3: prefix):
//   magic "SKLB3" (5) | ephemeral pub (32) | wrap nonce (12) |
//   wrapped DEK (32+16) | body nonce (12) | body ciphertext
// AAD for both GCM boxes is the magic, binding the format version.

const (
	// BodyEncPrefixV3 marks envelope-sealed bodies (X25519 hybrid).
	BodyEncPrefixV3 = "enc:v3:"
	magicBodyV3     = "SKLB3"

	magicKeyEnvelope = "SKLE3" // vault.key.enc: encrypted private key
	pubFile          = "vault.pub"
	privFile         = "vault.key.enc"
)

var ErrNoKeyPair = errors.New("пара ключей конверта ещё не создана: попросите пользователя задать мастер-пароль в веб-UI (замок 🔒)")

// writeAtomicFile writes data atomically (temp file + rename) with the mode.
func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-vault-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EnsureKeyPair returns the stored public key. On first call (no pair on
// disk) it generates an X25519 pair: the public key is stored in the clear,
// the private key wrapped with password. Password is required only for
// creation/repair. Both files are validated: a pub without priv means the
// wrapped key is lost and old seals can never be opened — a fresh pair is
// generated (old sealed notes were already unreadable); a priv without pub
// is repaired by re-deriving the public key from the private one.
func EnsureKeyPair(dir, password string) ([]byte, error) {
	if strings.TrimSpace(password) == "" {
		return nil, ErrMissingSecretKey
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault dir: %w", err)
	}
	pubPath := filepath.Join(dir, pubFile)
	privPath := filepath.Join(dir, privFile)

	pubRaw, pubErr := os.ReadFile(pubPath)
	pubOK := pubErr == nil && len(pubRaw) == 32
	privOK := checkKeyEnvelope(privPath)

	switch {
	case pubOK && privOK:
		return pubRaw, nil
	case privOK && !pubOK:
		priv, err := UnlockPrivateKey(dir, password)
		if err != nil {
			return nil, fmt.Errorf("repair %s: %w", pubFile, err)
		}
		key, err := ecdh.X25519().NewPrivateKey(priv)
		if err != nil {
			return nil, err
		}
		if err := writeAtomicFile(pubPath, key.PublicKey().Bytes(), 0o600); err != nil {
			return nil, err
		}
		return key.PublicKey().Bytes(), nil
	}
	// Fresh pair (covers both-missing and pub-without-priv cases).
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	envelope, err := wrapPrivateKey(priv.Bytes(), password)
	if err != nil {
		return nil, err
	}

	if err := writeAtomicFile(filepath.Join(dir, privFile), envelope, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomicFile(pubPath, priv.PublicKey().Bytes(), 0o600); err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// wrapPrivateKey seals the raw private key bytes with the password
// (PBKDF2 + AES-GCM), producing the vault.key.enc payload.
func wrapPrivateKey(priv []byte, password string) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	kdfKey, err := deriveKDFKey(password, salt)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(kdfKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	wrapped := gcm.Seal(nil, nonce, priv, []byte(magicKeyEnvelope))
	return append(append(append([]byte(magicKeyEnvelope), salt...), nonce...), wrapped...), nil
}

// PrivateKeyPath returns the on-disk path of the encrypted envelope key
// (vault.key.enc) inside dir.
func PrivateKeyPath(dir string) string { return filepath.Join(dir, privFile) }

// SealPrivateKey seals raw private key bytes under a password, producing the
// vault.key.enc payload (used by Rekey to stage the re-wrapped envelope).
func SealPrivateKey(priv []byte, password string) ([]byte, error) {
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("новый пароль пустой")
	}
	return wrapPrivateKey(priv, password)
}

// ReWrapPrivateKey re-encrypts vault.key.enc under a new master password. The
// old password must open the current envelope (otherwise the rekey is
// refused); the new envelope is written atomically.
func ReWrapPrivateKey(dir, oldPassword, newPassword string) ([]byte, error) {
	if strings.TrimSpace(newPassword) == "" {
		return nil, fmt.Errorf("новый пароль пустой")
	}
	priv, err := UnlockPrivateKey(dir, oldPassword)
	if err != nil {
		return nil, err
	}
	envelope, err := wrapPrivateKey(priv, newPassword)
	if err != nil {
		return nil, err
	}
	if err := writeAtomicFile(filepath.Join(dir, privFile), envelope, 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

// LoadPublicKey reads vault.pub (no secrets required — sealing only).
func LoadPublicKey(dir string) ([]byte, error) {
	pub, err := os.ReadFile(filepath.Join(dir, pubFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoKeyPair
		}
		return nil, err
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("corrupted %s: want 32 bytes, got %d", pubFile, len(pub))
	}
	return pub, nil
}

// UnlockPrivateKey decrypts vault.key.enc with the master password. Returns
// ErrNoKeyPair when the envelope pair was never created.
func UnlockPrivateKey(dir, password string) ([]byte, error) {
	if strings.TrimSpace(password) == "" {
		return nil, ErrMissingSecretKey
	}
	raw, err := os.ReadFile(filepath.Join(dir, privFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoKeyPair
		}
		return nil, err
	}
	minLen := len(magicKeyEnvelope) + saltSize + 12
	if len(raw) < minLen || string(raw[:len(magicKeyEnvelope)]) != magicKeyEnvelope {
		return nil, fmt.Errorf("corrupted %s", privFile)
	}
	salt := raw[len(magicKeyEnvelope) : len(magicKeyEnvelope)+saltSize]
	offset := len(magicKeyEnvelope) + saltSize
	kdfKey, err := deriveKDFKey(password, salt)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(kdfKey)
	if err != nil {
		return nil, err
	}
	priv, err := gcm.Open(nil, raw[offset:offset+gcm.NonceSize()], raw[offset+gcm.NonceSize():], []byte(magicKeyEnvelope))
	if err != nil {
		return nil, ErrInvalidSecretKey
	}
	if len(priv) != 32 {
		return nil, fmt.Errorf("corrupted private key material")
	}
	return priv, nil
}

// checkKeyEnvelope reports whether vault.key.enc exists and looks intact.
func checkKeyEnvelope(privPath string) bool {
	raw, err := os.ReadFile(privPath)
	if err != nil {
		return false
	}
	minLen := len(magicKeyEnvelope) + saltSize + 12
	return len(raw) >= minLen && string(raw[:len(magicKeyEnvelope)]) == magicKeyEnvelope
}

// HasKeyPair reports whether a complete envelope pair exists on disk.
func HasKeyPair(dir string) bool {
	pub, err := os.ReadFile(filepath.Join(dir, pubFile))
	if err != nil || len(pub) != 32 {
		return false
	}
	return checkKeyEnvelope(filepath.Join(dir, privFile))
}

// envelopeAESKey runs the raw X25519 shared secret through HKDF-SHA256 with
// context binding (magic || ephemeral pub || recipient pub), per SP 800-56A /
// RFC 9180 practice — raw Curve25519 output is never used as an AES key.
func envelopeAESKey(shared, ephPub, recipPub []byte) ([]byte, error) {
	info := make([]byte, 0, len(magicBodyV3)+len(ephPub)+len(recipPub))
	info = append(info, magicBodyV3...)
	info = append(info, ephPub...)
	info = append(info, recipPub...)
	return hkdf.Key(sha256.New, shared, nil, string(info), 32)
}

// SealEnvelope encrypts plaintext to the holder of the private key matching
// pub. Works with the session locked: only the public key is needed.
func SealEnvelope(plaintext, pub []byte) (string, error) {
	if len(pub) != 32 {
		return "", fmt.Errorf("invalid envelope public key")
	}
	recipient, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return "", err
	}
	wrapKey, err := envelopeAESKey(shared, ephemeral.PublicKey().Bytes(), pub)
	if err != nil {
		return "", err
	}
	wrapGCM, err := newGCM(wrapKey)
	if err != nil {
		return "", err
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", err
	}
	bodyGCM, err := newGCM(dek)
	if err != nil {
		return "", err
	}
	wrapNonce := make([]byte, wrapGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, wrapNonce); err != nil {
		return "", err
	}
	bodyNonce := make([]byte, bodyGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, bodyNonce); err != nil {
		return "", err
	}
	wrapped := wrapGCM.Seal(nil, wrapNonce, dek, []byte(magicBodyV3))
	bodyCT := bodyGCM.Seal(nil, bodyNonce, plaintext, []byte(magicBodyV3))

	out := append([]byte(magicBodyV3), ephemeral.PublicKey().Bytes()...)
	out = append(out, wrapNonce...)
	out = append(out, wrapped...)
	out = append(out, bodyNonce...)
	out = append(out, bodyCT...)
	return BodyEncPrefixV3 + base64.StdEncoding.EncodeToString(out), nil
}

// UnsealEnvelope decrypts an enc:v3: blob with the session private key.
func UnsealEnvelope(blob string, priv []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(blob, BodyEncPrefixV3))
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	// magic(5) + ephPub(32) + wrapNonce(12) + DEK(32)+tag(16) + bodyNonce(12) + tag(16)
	header := len(magicBodyV3) + 32 + 12
	minLen := header + 32 + 16 + 12 + 16
	if len(raw) < minLen || string(raw[:len(magicBodyV3)]) != magicBodyV3 {
		return "", ErrInvalidSecretKey
	}
	if len(priv) != 32 {
		return "", ErrInvalidSecretKey
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return "", err
	}
	ephPub, err := ecdh.X25519().NewPublicKey(raw[len(magicBodyV3) : len(magicBodyV3)+32])
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	shared, err := key.ECDH(ephPub)
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	wrapKey, err := envelopeAESKey(shared, ephPub.Bytes(), key.PublicKey().Bytes())
	if err != nil {
		return "", err
	}
	wrapGCM, err := newGCM(wrapKey)
	if err != nil {
		return "", err
	}
	off := len(magicBodyV3) + 32
	wrapNonce := raw[off : off+12]
	off += 12
	dek, err := wrapGCM.Open(nil, wrapNonce, raw[off:off+32+16], []byte(magicBodyV3))
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	off += 32 + 16
	bodyGCM, err := newGCM(dek)
	if err != nil {
		return "", err
	}
	bodyNonce := raw[off : off+12]
	off += 12
	plain, err := bodyGCM.Open(nil, bodyNonce, raw[off:], []byte(magicBodyV3))
	if err != nil {
		return "", ErrInvalidSecretKey
	}
	return string(plain), nil
}
