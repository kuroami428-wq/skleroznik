package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/lock"
	"skleroznik/internal/vault"
)

type FileStore struct {
	cfg       *config.Config
	mu        sync.Mutex        // guards pathCache AND read paths (they refresh the cache on miss)
	pathCache map[string]string // note id -> abs path, rebuilt on scans
	bodyCache sync.Map          // "gen|id|hash" -> decrypted body (RAM only)
}

var ErrNotFound = errors.New("note not found")

func NewFileStore(cfg *config.Config) *FileStore {
	s := &FileStore{cfg: cfg}
	// When the session key is dropped (explicit lock or TTL expiry) no
	// decrypted body may linger in RAM.
	lock.OnClear(func() {
		s.bodyCache.Range(func(k, _ any) bool {
			s.bodyCache.Delete(k)
			return true
		})
	})
	return s
}

// decryptBody decrypts an at-rest-encrypted body in place when the daemon
// session is unlocked; otherwise the ciphertext stays and BodyLocked is set.
// Decrypted bodies are cached per session generation to keep PBKDF2 off the
// hot path.
func (s *FileStore) decryptBody(note *domain.Note) {
	if !vault.IsEncryptedBody(note.Body) {
		return
	}
	note.BodyEncrypted = true
	// Capture the generation first and re-check it after decryption: if the
	// session ended meanwhile, the plaintext must neither be served nor land
	// in the cache of the new generation.
	gen := lock.Generation()
	cacheKey := fmt.Sprintf("%d|%s|%s", gen, note.ID, vault.SecretHash(note.Body))
	if plain, ok := s.bodyCache.Load(cacheKey); ok {
		note.Body = plain.(string)
		return
	}
	var plain string
	switch {
	case strings.HasPrefix(note.Body, vault.BodyEncPrefixV3):
		// One-way envelope (SKLB3): needs the session private key in RAM.
		priv, ok := lock.EnvelopeKey()
		if !ok {
			note.BodyLocked = true
			return
		}
		p, err := vault.UnsealEnvelope(note.Body, priv)
		if err != nil {
			note.BodyLocked = true
			return
		}
		plain = p
	default:
		password, ok := lock.MasterPassword()
		if !ok {
			note.BodyLocked = true
			return
		}
		p, err := vault.UnsealBody(note.Body, password)
		if err != nil {
			note.BodyLocked = true
			return
		}
		plain = p
	}
	note.Body = plain
	s.bodyCache.Store(cacheKey, plain)
	// The key may have been dropped between the generation check and the
	// Store above (after the clear hooks ran): purge our own entry so no
	// plaintext survives the session teardown.
	if gen != lock.Generation() {
		s.bodyCache.Delete(cacheKey)
		note.Body = ""
		note.BodyLocked = true
	}
}

func (s *FileStore) ValidateNote(n *domain.Note) error {
	if n == nil {
		return fmt.Errorf("note is required")
	}
	if strings.TrimSpace(n.ID) == "" {
		return fmt.Errorf("note id is required")
	}
	if strings.TrimSpace(n.Title) == "" {
		return fmt.Errorf("note title is required")
	}
	sc, ok := s.cfg.Scopes[n.Scope]
	if !ok {
		return fmt.Errorf("unknown scope %q", n.Scope)
	}
	if n.Sensitivity == "" {
		n.Sensitivity = sc.DefaultSensitivity
	}
	if !s.cfg.IsAllowedSensitivityForScope(n.Scope, n.Sensitivity) {
		return fmt.Errorf("sensitivity %q is not allowed for scope %q (allowed: %v)",
			n.Sensitivity, n.Scope, sc.AllowedSensitivities)
	}
	if n.Status == "" {
		n.Status = "draft"
	}
	if !s.cfg.IsAllowedStatus(n.Status) {
		return fmt.Errorf("invalid status %q (allowed: %v)", n.Status, s.cfg.Schema.AllowedStatuses)
	}
	if n.CreatedAt == "" {
		n.CreatedAt = time.Now().Format("2006-01-02")
	}
	if n.UpdatedAt == "" {
		n.UpdatedAt = time.Now().Format(time.RFC3339)
	}
	if n.Project != "" && !sc.AllowProjects {
		return fmt.Errorf("scope %q does not allow project sub-grouping (got project %q)", n.Scope, n.Project)
	}
	return nil
}

func (s *FileStore) ResolveNotePath(n *domain.Note) (absPath string, relPath string, err error) {
	sc, ok := s.cfg.Scopes[n.Scope]
	if !ok {
		return "", "", fmt.Errorf("unknown scope %q", n.Scope)
	}
	safeID := domain.SlugifyID(n.ID)
	n.ID = safeID

	var parts []string
	parts = append(parts, sc.Path)
	if n.Project != "" {
		safeProj := domain.SlugifyID(n.Project)
		n.Project = safeProj
		parts = append(parts, safeProj)
	}
	parts = append(parts, safeID+".md")

	relPath = filepath.Join(parts...)
	absPath = filepath.Join(s.cfg.Storage.Root, relPath)
	return absPath, relPath, nil
}

func (s *FileStore) Save(n *domain.Note) error {
	return s.save(n, true)
}

// SavePlain persists the body as-is, skipping at-rest encryption (used by sklr decrypt).
func (s *FileStore) SavePlain(n *domain.Note) error {
	return s.save(n, false)
}

func (s *FileStore) save(n *domain.Note, encrypt bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveUnlocked(n, encrypt)
}

// saveUnlocked is the save body without locking: callers that already hold
// s.mu (e.g. RestoreVersion closing its read-modify-write window) use it.
func (s *FileStore) saveUnlocked(n *domain.Note, encrypt bool) error {
	if err := s.ValidateNote(n); err != nil {
		return err
	}

	absPath, relPath, err := s.ResolveNotePath(n)
	if err != nil {
		return err
	}
	n.AbsPath = absPath
	n.RelPath = relPath
	// Resolve/normalize the ID before looking up previous versions.
	existing, err := s.findByIDUnlocked(n.ID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if existing != nil {
		n.CreatedAt = existing.CreatedAt
		if existing.AbsPath != absPath {
			if _, err := os.Lstat(absPath); err == nil {
				return fmt.Errorf("destination note already exists: %s", absPath)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	n.UpdatedAt = time.Now().Format(time.RFC3339Nano)
	if n.VerifiedHash != "" && n.VerifiedHash != n.ContentHash() {
		n.VerifiedHash = ""
		n.VerifiedAt = ""
		if n.Status == "verified" {
			n.Status = "draft"
		}
	}

	// Snapshot existing file before overwrite or move
	if existing != nil && existing.AbsPath != "" {
		if err := s.snapshotFile(existing.AbsPath, n.ID, existing.Sensitivity); err != nil {
			return fmt.Errorf("create history snapshot failed (aborting write): %w", err)
		}
	} else if _, err := os.Stat(absPath); err == nil {
		// Destination occupied but not in the store: reject when it holds
		// another note (a .md with a different frontmatter id); unparseable
		// junk files may be replaced (after a snapshot).
		if raw, rerr := os.ReadFile(absPath); rerr == nil {
			if other, perr := domain.ParseMarkdown(raw); perr == nil && other.ID != "" && other.ID != n.ID {
				return fmt.Errorf("destination path already holds note %q: %s", other.ID, absPath)
			}
		}
		if err := s.snapshotFile(absPath, n.ID, n.Sensitivity); err != nil {
			return fmt.Errorf("create history snapshot failed (aborting write): %w", err)
		}
	}

	// At-rest encryption for configured sensitivity levels runs after the history
	// snapshot and before rendering, so plaintext never reaches disk for these
	// notes. It is applied to a COPY: the caller keeps the plaintext body, which
	// keeps ContentHash() stable and lets agents receive readable additions.
	out := *n
	if encrypt && s.cfg.EncryptsLevel(n.Sensitivity) && !vault.IsEncryptedBody(n.Body) {
		password, ok := lock.MasterPassword()
		if !ok {
			return fmt.Errorf("заметка уровня %q шифруется на диске: нет ключа сессии — разлочьте через веб-UI (замок 🔒)", n.Sensitivity)
		}
		sealed, err := vault.SealBody(n.Body, password)
		if err != nil {
			return err
		}
		out.Body = sealed
	}
	n.BodyEncrypted = vault.IsEncryptedBody(out.Body)

	dirMode := os.FileMode(0o755)
	fileMode := os.FileMode(0o644)
	if n.Sensitivity == "restricted" || n.Scope == "restricted" {
		dirMode = 0o700
		fileMode = 0o600
	}

	if err := os.MkdirAll(filepath.Dir(absPath), dirMode); err != nil {
		return fmt.Errorf("create note directory: %w", err)
	}

	raw, err := out.RenderMarkdown()
	if err != nil {
		return err
	}

	if err := atomicWriteFile(absPath, raw, fileMode); err != nil {
		return err
	}
	// Remove the old location only once the new file has been committed.
	if existing != nil && existing.AbsPath != absPath {
		if err := os.Remove(existing.AbsPath); err != nil {
			return fmt.Errorf("remove previous note location: %w", err)
		}
	}
	// Refresh the fast-path cache.
	s.pathCache[n.ID] = absPath
	return nil
}

func (s *FileStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.findByIDUnlocked(domain.SlugifyID(id))
	if err != nil {
		return err
	}
	if err := s.snapshotFile(existing.AbsPath, existing.ID, existing.Sensitivity); err != nil {
		return fmt.Errorf("create history snapshot before delete failed: %w", err)
	}
	delete(s.pathCache, existing.ID)
	return os.Remove(existing.AbsPath)
}

// Purge removes a note completely: the .md file, every .history snapshot of
// it, the path-cache entry and any cached plaintext body. Unlike Delete it
// keeps no snapshot — this is the UI's explicit "delete for good" and leaves
// nothing on disk to resurrect.
func (s *FileStore) Purge(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	id = domain.SlugifyID(id)
	existing, err := s.findByIDUnlocked(id)
	if err == nil {
		if rmErr := os.Remove(existing.AbsPath); rmErr != nil && !os.IsNotExist(rmErr) {
			return rmErr
		}
		delete(s.pathCache, existing.ID)
		// Drop every cached plaintext of this note (keys are "gen|id|hash").
		s.bodyCache.Range(func(k, _ any) bool {
			if key, ok := k.(string); ok {
				if parts := strings.SplitN(key, "|", 3); len(parts) == 3 && parts[1] == existing.ID {
					s.bodyCache.Delete(k)
				}
			}
			return true
		})
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	// The note file may already be gone (e.g. soft-deleted via MCP, leaving
	// only .history snapshots) — the history tails must still be purged.
	entries, err := os.ReadDir(s.cfg.Storage.HistoryDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	prefix := id + "."
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".md.bak") {
			continue
		}
		if rmErr := os.Remove(filepath.Join(s.cfg.Storage.HistoryDir, e.Name())); rmErr != nil {
			return rmErr
		}
	}
	return nil
}

// SetLLMAccess flips the llm_access frontmatter flag without touching the
// (possibly encrypted) body — no session key or password required.
func (s *FileStore) SetLLMAccess(id string, allowed bool) (*domain.Note, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.findByIDUnlocked(domain.SlugifyID(id))
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(existing.AbsPath)
	if err != nil {
		return nil, err
	}
	parsed, err := domain.ParseMarkdown(raw)
	if err != nil {
		return nil, err
	}
	parsed.LLMAccess = allowed
	parsed.AbsPath, parsed.RelPath = existing.AbsPath, existing.RelPath
	// Identity comes from the store lookup, not the re-parse.
	parsed.ID, parsed.Sensitivity = existing.ID, existing.Sensitivity

	if err := s.snapshotFile(existing.AbsPath, existing.ID, existing.Sensitivity); err != nil {
		return nil, fmt.Errorf("create history snapshot failed (aborting write): %w", err)
	}
	out, err := parsed.RenderMarkdown()
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o644)
	if parsed.Sensitivity == "restricted" || parsed.Scope == "restricted" {
		mode = 0o600
	}
	if err := atomicWriteFile(existing.AbsPath, out, mode); err != nil {
		return nil, err
	}
	// Serve a consistent object: decrypt the body when the session allows it,
	// so callers never see BodyLocked=false with ciphertext still inside.
	s.decryptBody(parsed)
	return parsed, nil
}

// ListVersions returns version snapshots stored in .history for a note.
// Runs under the store lock: snapshotFile writes .md.bak in place (no
// temp+rename), so an unlocked read could see a half-written snapshot.
func (s *FileStore) ListVersions(id string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id = domain.SlugifyID(id)
	entries, err := os.ReadDir(s.cfg.Storage.HistoryDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []map[string]any{}, nil
		}
		return nil, err
	}
	prefix := id + "."
	out := []map[string]any{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".md.bak") {
			continue
		}
		size := int64(0)
		modified := ""
		if info, err := e.Info(); err == nil {
			size = info.Size()
			modified = info.ModTime().Format(time.RFC3339)
		}
		out = append(out, map[string]any{"file": e.Name(), "size": size, "modified": modified})
	}
	return out, nil
}

// GetVersion parses and decrypts a single .history snapshot (UI version
// history preview). The caller is responsible for the sensitivity gate.
// Runs under the store lock for the same reason as ListVersions.
func (s *FileStore) GetVersion(id, bakName string) (*domain.Note, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id = domain.SlugifyID(id)
	if strings.ContainsAny(bakName, "/\\") || !strings.HasPrefix(bakName, id+".") || !strings.HasSuffix(bakName, ".md.bak") {
		return nil, fmt.Errorf("invalid version file %q", bakName)
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.Storage.HistoryDir, filepath.Base(bakName)))
	if err != nil {
		return nil, err
	}
	note, err := domain.ParseMarkdown(raw)
	if err != nil {
		return nil, fmt.Errorf("cannot parse snapshot: %w", err)
	}
	s.decryptBody(note)
	return note, nil
}

// ClearBodyCache drops every cached plaintext body (used after a rekey, when
// cached blobs of the previous session generation are stale).
func (s *FileStore) ClearBodyCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodyCache.Range(func(k, _ any) bool {
		s.bodyCache.Delete(k)
		return true
	})
}

// Rekey changes the master password in one transaction (the store lock is
// held throughout): verifies the old password, decrypts every at-rest-encrypted
// body with the old password and re-seals it with the new one. New note files
// and the re-wrapped vault.key.enc are staged to temp files first and renamed
// only after every temp staged cleanly, so a failure leaves the originals —
// all under the old password — untouched. Returns the number of rekeyed
// bodies.
func (s *FileStore) Rekey(oldPassword, newPassword string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(newPassword) == "" {
		return 0, fmt.Errorf("новый пароль пустой")
	}
	// The old password must open the envelope private key, if a pair exists.
	var priv []byte
	if vault.HasKeyPair(s.VaultDir()) {
		p, err := vault.UnlockPrivateKey(s.VaultDir(), oldPassword)
		if err != nil {
			return 0, fmt.Errorf("старый пароль не открывает ключ конверта: %w", err)
		}
		priv = p
	}
	// Collect encrypted bodies. ScanAllUnlocked decrypts bodies (session may
	// be open), so re-read every located file raw: the rekey must operate on
	// the ciphertext, whatever the session state is. Any decryption failure
	// with the old password aborts the whole rekey before anything is written.
	notes, err := s.ScanAllUnlocked()
	if err != nil {
		return 0, err
	}
	type rekeyJob struct {
		n       *domain.Note
		absPath string
		plain   string
	}
	var jobs []rekeyJob
	for _, scanned := range notes {
		raw, rerr := os.ReadFile(scanned.AbsPath)
		if rerr != nil {
			return 0, rerr
		}
		parsed, perr := domain.ParseMarkdown(raw)
		if perr != nil {
			return 0, fmt.Errorf("%s: %w", scanned.ID, perr)
		}
		if !vault.IsEncryptedBody(parsed.Body) {
			continue
		}
		var plain string
		switch {
		case strings.HasPrefix(parsed.Body, vault.BodyEncPrefixV3):
			if priv == nil {
				return 0, fmt.Errorf("%s: тело enc:v3, но ключ конверта недоступен", parsed.ID)
			}
			p, err := vault.UnsealEnvelope(parsed.Body, priv)
			if err != nil {
				return 0, fmt.Errorf("%s: старый пароль не расшифровывает тело: %w", parsed.ID, err)
			}
			plain = p
		default:
			p, err := vault.UnsealBody(parsed.Body, oldPassword)
			if err != nil {
				return 0, fmt.Errorf("%s: старый пароль не расшифровывает тело: %w", parsed.ID, err)
			}
			plain = p
		}
		jobs = append(jobs, rekeyJob{n: parsed, absPath: scanned.AbsPath, plain: plain})
	}
	// Stage the new files to temp files; rename only after every temp staged
	// cleanly, so a failure mid-way keeps the originals intact. The re-wrapped
	// vault.key.enc is staged too and renamed together with the notes: only
	// the final renames make the new password effective, so a crash mid-rekey
	// can never leave the envelope under the new password while the notes are
	// still sealed with the old one.
	type staged struct{ tmp, final string }
	var renames []staged
	defer func() {
		for _, r := range renames {
			_ = os.Remove(r.tmp)
		}
	}()
	if priv != nil {
		envelope, err := vault.SealPrivateKey(priv, newPassword)
		if err != nil {
			return 0, err
		}
		tmp, err := os.CreateTemp(s.VaultDir(), ".tmp-skleroznik-*")
		if err != nil {
			return 0, err
		}
		if _, err := tmp.Write(envelope); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Close(); err != nil {
			return 0, err
		}
		renames = append(renames, staged{tmp: tmp.Name(), final: vault.PrivateKeyPath(s.VaultDir())})
	}
	for _, j := range jobs {
		out := *j.n
		sealed, err := vault.SealBody(j.plain, newPassword)
		if err != nil {
			return 0, err
		}
		out.Body = sealed
		out.BodyEncrypted = true
		raw, err := out.RenderMarkdown()
		if err != nil {
			return 0, err
		}
		fileMode := os.FileMode(0o644)
		if out.Sensitivity == "restricted" || out.Scope == "restricted" {
			fileMode = 0o600
		}
		tmp, err := os.CreateTemp(filepath.Dir(j.absPath), ".tmp-skleroznik-*")
		if err != nil {
			return 0, err
		}
		if _, err := tmp.Write(raw); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Chmod(fileMode); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return 0, err
		}
		if err := tmp.Close(); err != nil {
			return 0, err
		}
		renames = append(renames, staged{tmp: tmp.Name(), final: j.absPath})
	}
	for _, r := range renames {
		if err := os.Rename(r.tmp, r.final); err != nil {
			return 0, err
		}
	}
	// Cached plaintext of the old password must not survive the rekey.
	s.bodyCache.Range(func(k, _ any) bool {
		s.bodyCache.Delete(k)
		return true
	})
	return len(jobs), nil
}

// RestoreVersion restores a .history snapshot for a note; a deleted note is
// rebuilt from the snapshot's frontmatter. Everything goes through save(): the
// current file is snapshotted once there, and restored plaintext for encrypted
// levels is re-encrypted — with the session closed such a restore is refused
// instead of leaving plaintext on disk. maxSensitivity gates restoring
// snapshots above the caller's clearance (the note may no longer exist for an
// ordinary read check).
func (s *FileStore) RestoreVersion(id, bakName, maxSensitivity string) error {
	id = domain.SlugifyID(id)
	if strings.ContainsAny(bakName, "/\\") || !strings.HasPrefix(bakName, id+".") || !strings.HasSuffix(bakName, ".md.bak") {
		return fmt.Errorf("invalid version file %q", bakName)
	}
	bakPath := filepath.Join(s.cfg.Storage.HistoryDir, filepath.Base(bakName))
	raw, err := os.ReadFile(bakPath)
	if err != nil {
		return err
	}
	// Parse the snapshot once: its BODY is what IsEncryptedBody must inspect
	// (the raw file also contains the YAML frontmatter), and its frontmatter
	// drives the sensitivity gate and deleted-note resurrection.
	restored, err := domain.ParseMarkdown(raw)
	if err != nil {
		return fmt.Errorf("cannot parse snapshot: %w", err)
	}
	if restored.ID == "" {
		restored.ID = id
	}
	if maxSensitivity == "" {
		maxSensitivity = "confidential"
	}

	// Hold s.mu from the gate through the write: between reading the current
	// note and saving it another request could promote the note to a higher
	// level, and a stale snapshot must not silently downgrade it.
	s.mu.Lock()
	defer s.mu.Unlock()
	note, err := s.findByIDUnlocked(id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}

	// Gate on BOTH levels: the snapshot's content and the current note's.
	maxW, okMax := s.cfg.SensitivityWeight(maxSensitivity)
	if !okMax {
		return fmt.Errorf("unknown max sensitivity %q", maxSensitivity)
	}
	for _, lvl := range []string{restored.Sensitivity, noteSensitivity(note)} {
		if lvl == "" {
			continue
		}
		w, ok := s.cfg.SensitivityWeight(lvl)
		if !ok {
			return fmt.Errorf("unknown sensitivity %q in snapshot", lvl)
		}
		if w > maxW {
			return fmt.Errorf("access denied: sensitivity %q above requested maximum %q", lvl, maxSensitivity)
		}
	}

	if note == nil {
		// Deleted note: resurrect it from the snapshot frontmatter.
		return s.saveUnlocked(restored, true)
	}
	// Keep the current identity/location and the CURRENT sensitivity — a
	// restore never downgrades an promoted note. save() re-encrypts plaintext
	// bodies for encrypted levels; with the session closed that fails instead
	// of leaving plaintext on disk.
	restored.Scope = cmpOr(restored.Scope, note.Scope)
	restored.Project = cmpOr(restored.Project, note.Project)
	restored.Sensitivity = note.Sensitivity
	restored.LLMAccess = note.LLMAccess
	restored.Supersedes = note.Supersedes
	restored.CreatedAt = cmpOr(restored.CreatedAt, note.CreatedAt)
	return s.saveUnlocked(restored, true)
}

func noteSensitivity(n *domain.Note) string {
	if n == nil {
		return ""
	}
	return n.Sensitivity
}

func cmpOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func (s *FileStore) snapshotFile(srcPath, id, sensitivity string) error {
	id = domain.SlugifyID(id) // history prefixes and pruneHistory both key off the slug
	data, err := os.ReadFile(srcPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	if err := os.MkdirAll(s.cfg.Storage.HistoryDir, 0o700); err != nil {
		return err
	}

	// CreateTemp reserves a unique name even for writes in the same clock tick.
	ts := time.Now().UTC().Format("20060102-150405.000000000")
	f, err := os.CreateTemp(s.cfg.Storage.HistoryDir, fmt.Sprintf("%s.%s-*.md.bak", domain.SlugifyID(id), ts))
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		_ = f.Close()
		if !complete {
			_ = os.Remove(f.Name())
		}
	}()
	mode := os.FileMode(0o600)
	if sensitivity == "public" {
		mode = 0o644
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	complete = true

	s.pruneHistory(id)
	return nil
}

func (s *FileStore) pruneHistory(id string) {
	maxDepth := s.cfg.Storage.MaxHistoryDepth
	if maxDepth <= 0 {
		return
	}
	entries, err := os.ReadDir(s.cfg.Storage.HistoryDir)
	if err != nil {
		return
	}
	prefix := id + "."
	var matching []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), ".md.bak") {
			matching = append(matching, filepath.Join(s.cfg.Storage.HistoryDir, e.Name()))
		}
	}
	if len(matching) <= maxDepth {
		return
	}
	sort.Strings(matching)
	toDelete := matching[:len(matching)-maxDepth]
	for _, p := range toDelete {
		_ = os.Remove(p)
	}
}

// GetByID takes the full write lock, not just a read lock: on a cache miss it
// deletes the stale entry and rebuilds the path cache, and mutating the map
// under RLock would race concurrent readers.
func (s *FileStore) GetByID(id string) (*domain.Note, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findByIDUnlocked(id)
}

func (s *FileStore) findByIDUnlocked(id string) (*domain.Note, error) {
	id = domain.SlugifyID(id)
	// Fast path: cached absolute path, no full-directory rescan. Symlinks are
	// rejected the same way ScanAll skips them.
	if p, ok := s.pathCache[id]; ok {
		if info, lerr := os.Lstat(p); lerr == nil && info.Mode()&os.ModeSymlink == 0 {
			if raw, err := os.ReadFile(p); err == nil {
				if note, err := domain.ParseMarkdown(raw); err == nil {
					if note.ID == "" {
						note.ID = domain.SlugifyID(strings.TrimSuffix(filepath.Base(p), filepath.Ext(filepath.Base(p))))
					}
					if note.ID == id {
						rel, relErr := filepath.Rel(s.cfg.Storage.Root, p)
						if relErr != nil {
							rel = p
						}
						note.AbsPath = p
						note.RelPath = rel
						// Infer scope/project from the path BEFORE defaults, so a
						// missing sensitivity resolves to the scope's default.
						if note.Scope == "" || note.Project == "" {
							sc, proj := s.inferScopeAndProject(p)
							if note.Scope == "" {
								note.Scope = sc
							}
							if note.Project == "" {
								note.Project = proj
							}
						}
						s.applyNoteDefaults(note)
						s.decryptBody(note)
						return note, nil
					}
					// Cached path holds a different note id — stale entry.
				}
			}
		}
		delete(s.pathCache, id)
	}
	notes, err := s.ScanAllUnlocked()
	if err != nil {
		return nil, err
	}
	for _, n := range notes {
		if n.ID == id {
			return n, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrNotFound, id)
}

// inferScopeAndProject derives scope/project from a note path the same way
// ScanAllUnlocked does for files without frontmatter fields. Multi-segment
// scope paths (e.g. "recipes/sub") are matched too.
func (s *FileStore) inferScopeAndProject(absPath string) (scope, project string) {
	root := filepath.Clean(s.cfg.Storage.Root)
	rel, err := filepath.Rel(root, absPath)
	if err != nil || !filepath.IsLocal(rel) {
		return "", ""
	}
	dir := filepath.ToSlash(filepath.Dir(rel))
	if dir == "." {
		return "", ""
	}
	for name, sc := range s.cfg.Scopes {
		sp := strings.Trim(filepath.ToSlash(filepath.Clean(sc.Path)), "/")
		if sp == "" || sp == "." {
			continue
		}
		if dir == sp {
			return name, ""
		}
		if strings.HasPrefix(dir, sp+"/") {
			rest := dir[len(sp)+1:]
			segs := strings.SplitN(rest, "/", 2)
			if sc.AllowProjects && segs[0] != "" {
				return name, segs[0]
			}
			return name, ""
		}
	}
	return "", ""
}

func (s *FileStore) ScanAll() ([]*domain.Note, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ScanAllUnlocked()
}

func (s *FileStore) VaultDir() string {
	if s.cfg.Storage.VaultDir != "" {
		return s.cfg.Storage.VaultDir
	}
	return filepath.Join(s.cfg.Storage.Root, ".vault")
}

// applyNoteDefaults fills fields missing in frontmatter (scope inference,
// ids, sensitivity) for notes loaded outside the full scan.
func (s *FileStore) applyNoteDefaults(note *domain.Note) {
	if note.Status == "" {
		note.Status = "draft"
	}
	if note.Sensitivity == "" {
		if sc, ok := s.cfg.Scopes[note.Scope]; ok {
			note.Sensitivity = sc.DefaultSensitivity
		} else {
			note.Sensitivity = "internal"
		}
	}
}

func (s *FileStore) ScanAllUnlocked() ([]*domain.Note, error) {
	var notes []*domain.Note
	root := filepath.Clean(s.cfg.Storage.Root)
	histDir := filepath.Clean(s.cfg.Storage.HistoryDir)
	vaultDir := filepath.Clean(s.VaultDir())

	seenIDs := make(map[string]string)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		cleanPath := filepath.Clean(path)
		if cleanPath == histDir || strings.HasPrefix(cleanPath, histDir+string(filepath.Separator)) ||
			cleanPath == vaultDir || strings.HasPrefix(cleanPath, vaultDir+string(filepath.Separator)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if cleanPath != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		raw, err := os.ReadFile(cleanPath)
		if err != nil {
			return fmt.Errorf("read note %s: %w", cleanPath, err)
		}
		note, err := domain.ParseMarkdown(raw)
		if err != nil {
			if strings.HasPrefix(string(raw), "---\n") || strings.HasPrefix(string(raw), "---\r\n") {
				return fmt.Errorf("parse note %s: %w", cleanPath, err)
			}
			return nil
		}

		rel, err := filepath.Rel(root, cleanPath)
		if err != nil {
			rel = d.Name()
		}
		note.AbsPath = cleanPath
		note.RelPath = rel

		// Infer scope and project from folder hierarchy if missing
		longest := 0
		inferredScope, withinScope := "", ""
		for scopeName, sc := range s.cfg.Scopes {
			scopePath := filepath.Join(root, sc.Path)
			within, err := filepath.Rel(scopePath, cleanPath)
			if err != nil || !filepath.IsLocal(within) || len(scopePath) <= longest {
				continue
			}
			longest = len(scopePath)
			inferredScope, withinScope = scopeName, within
		}
		if note.Scope == "" {
			note.Scope = inferredScope
		}
		parts := strings.Split(filepath.ToSlash(withinScope), "/")
		if s.cfg.Scopes[inferredScope].AllowProjects && len(parts) >= 2 && note.Project == "" {
			note.Project = parts[0]
		}

		if note.ID == "" {
			base := strings.TrimSuffix(d.Name(), filepath.Ext(d.Name()))
			note.ID = domain.SlugifyID(base)
		}
		if previous, ok := seenIDs[note.ID]; ok {
			return fmt.Errorf("duplicate note id %q in %s and %s", note.ID, previous, cleanPath)
		}
		seenIDs[note.ID] = cleanPath
		if note.Status == "" {
			note.Status = "draft"
		}
		if note.Sensitivity == "" {
			if sc, ok := s.cfg.Scopes[note.Scope]; ok {
				note.Sensitivity = sc.DefaultSensitivity
			} else {
				note.Sensitivity = "internal"
			}
		}
		s.decryptBody(note)

		notes = append(notes, note)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(notes, func(i, j int) bool {
		return notes[i].ID < notes[j].ID
	})
	cache := make(map[string]string, len(notes))
	for _, n := range notes {
		cache[n.ID] = n.AbsPath
	}
	s.pathCache = cache
	return notes, nil
}

func atomicWriteFile(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	tmpFile, err := os.CreateTemp(dir, ".tmp-skleroznik-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, destPath)
}
