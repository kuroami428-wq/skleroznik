// Package lock manages the unlock session for at-rest note encryption.
//
// The master password and everything derived from it live ONLY in the memory
// of the core daemon process: the daemon is their single owner, so its death
// (or a reboot) immediately removes access — nothing is persisted to disk.
// The KDF salt is the only persistent piece and it is not a secret.
package lock

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const saltFile = "kdf.salt"

var (
	mu          sync.RWMutex
	password    []byte // master password, RAM only
	envelopeKey []byte // X25519 private key for enc:v3 envelopes, RAM only
	expires     time.Time
	generation  uint64 // bumped on every lock state change; caches key off it

	clearHooks []func() // run after the key is dropped (cache purge etc.)

	// sessionLLM holds per-note "🤖 Доступ LLM на сессию" grants: pure RAM,
	// never written to disk, wiped on lock/TTL/password change.
	sessionLLM sync.Map
)

var ErrNoSession = errors.New("сессия не разлочена: разлочьте через веб-UI (замок 🔒)")

// CacheDir returns (and creates, 0700) the cache directory for the KDF salt.
// SKLEROZNIK_CACHE_DIR overrides it (used by tests).
func CacheDir() (string, error) {
	if v := os.Getenv("SKLEROZNIK_CACHE_DIR"); v != "" {
		return createDir(v)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return createDir(filepath.Join(base, "skleroznik"))
}

func createDir(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// EnsureSalt returns the persistent KDF salt, creating it (0600) on first use.
// The same password therefore always derives the same master key.
func EnsureSalt() ([]byte, error) {
	dir, err := CacheDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, saltFile)
	if raw, err := os.ReadFile(path); err == nil && len(raw) >= 16 {
		return raw, nil
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, salt, 0o600); err != nil {
		return nil, err
	}
	return salt, nil
}

// OnClear registers fn to run whenever the session key is dropped (explicit
// lock or TTL expiry) so owners can purge caches holding decrypted data.
func OnClear(fn func()) {
	mu.Lock()
	defer mu.Unlock()
	clearHooks = append(clearHooks, fn)
}

func runClearHooks() {
	mu.RLock()
	hooks := append([]func(){}, clearHooks...)
	mu.RUnlock()
	for _, fn := range hooks {
		fn()
	}
}

// SetMasterPassword opens the session: the password is kept in daemon memory
// until ClearKey or the TTL. Per-note keys derive from it on demand. A
// previous key (if any) is zeroed and clear hooks run, so caches holding
// bodies decrypted with the old key are purged.
func SetMasterPassword(pw string, ttl time.Duration) error {
	if strings.TrimSpace(pw) == "" {
		return fmt.Errorf("пароль пустой")
	}
	mu.Lock()
	hadKey := len(password) > 0
	for i := range password {
		password[i] = 0
	}
	password = []byte(pw)
	// The old session's envelope key is meaningless with a new password.
	for i := range envelopeKey {
		envelopeKey[i] = 0
	}
	envelopeKey = nil
	expires = time.Now().Add(ttl)
	generation++
	// Clear inside the critical section: a grant landing between mu.Unlock
	// and an external clear would be wiped even though its session is live.
	clearSessionLLM()
	mu.Unlock()
	if hadKey {
		runClearHooks()
	}
	return nil
}

// SetEnvelopeKey stores the decrypted X25519 private key (RAM only) for
// enc:v3 envelope bodies. Cleared together with the session.
func SetEnvelopeKey(k []byte) {
	mu.Lock()
	for i := range envelopeKey {
		envelopeKey[i] = 0
	}
	envelopeKey = append([]byte{}, k...)
	generation++
	mu.Unlock()
}

// ClearEnvelopeKey drops the envelope key from RAM.
func ClearEnvelopeKey() {
	mu.Lock()
	for i := range envelopeKey {
		envelopeKey[i] = 0
	}
	envelopeKey = nil
	generation++
	mu.Unlock()
}

// EnvelopeKey returns a copy of the envelope private key while the session
// that unlocked it is alive.
func EnvelopeKey() ([]byte, bool) {
	mu.RLock()
	defer mu.RUnlock()
	if len(envelopeKey) == 0 {
		return nil, false
	}
	return append([]byte{}, envelopeKey...), true
}

// HasSession reports whether the unlock session is alive.
func HasSession() bool {
	_, ok := MasterPassword()
	return ok
}

// MasterPassword returns the session master password (a copy) while alive.
// A session that outlived its TTL is lazily torn down here: the key is zeroed,
// the generation bumped and clear hooks run, so stale caches cannot outlive
// the session merely because nobody called ClearKey.
func MasterPassword() (string, bool) {
	mu.RLock()
	live := len(password) > 0 && !time.Now().After(expires)
	if live {
		pw := string(password)
		mu.RUnlock()
		return pw, true
	}
	expired := len(password) > 0
	mu.RUnlock()
	if !expired {
		return "", false
	}
	// Upgrade to a write lock and tear the expired session down.
	mu.Lock()
	expired = len(password) > 0 && time.Now().After(expires)
	if expired {
		for i := range password {
			password[i] = 0
		}
		password = nil
		for i := range envelopeKey {
			envelopeKey[i] = 0
		}
		envelopeKey = nil
		expires = time.Time{}
		generation++
		clearSessionLLM()
	}
	mu.Unlock()
	if expired {
		runClearHooks()
	}
	return "", false
}

// Generation returns a counter bumped on every lock-state change; derived-key
// caches key off it so they invalidate automatically.
func Generation() uint64 {
	mu.RLock()
	defer mu.RUnlock()
	return generation
}

// ExpiresAt returns the current session expiry (zero when locked).
func ExpiresAt() time.Time {
	mu.RLock()
	defer mu.RUnlock()
	return expires
}

// GrantSessionLLM allows LLM reads of a note until the session ends. Grants
// are refused when no live session exists (a grant must never outlive or
// precede the session it belongs to).
func GrantSessionLLM(noteID string) {
	mu.RLock()
	live := len(password) > 0 && !time.Now().After(expires)
	mu.RUnlock()
	if !live {
		return
	}
	sessionLLM.Store(noteID, struct{}{})
}

// RevokeSessionLLM drops a per-note session LLM grant.
func RevokeSessionLLM(noteID string) { sessionLLM.Delete(noteID) }

// HasSessionLLM reports whether the note got a session-scoped LLM grant.
func HasSessionLLM(noteID string) bool {
	_, ok := sessionLLM.Load(noteID)
	return ok
}

// clearSessionLLM wipes all session LLM grants (called with the session teardown).
func clearSessionLLM() {
	sessionLLM.Range(func(k, _ any) bool {
		sessionLLM.Delete(k)
		return true
	})
}

// ClearKey removes the session from memory, zeroing the password and the
// envelope private key.
func ClearKey() {
	mu.Lock()
	hadKey := len(password) > 0 || len(envelopeKey) > 0
	for i := range password {
		password[i] = 0
	}
	password = nil
	for i := range envelopeKey {
		envelopeKey[i] = 0
	}
	envelopeKey = nil
	expires = time.Time{}
	if hadKey {
		generation++
	}
	// Same as SetMasterPassword: clear inside the critical section so a grant
	// racing with the teardown cannot survive it.
	clearSessionLLM()
	mu.Unlock()
	if hadKey {
		runClearHooks()
	}
}
