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
)

type FileStore struct {
	cfg *config.Config
	mu  sync.RWMutex
}

var ErrNotFound = errors.New("note not found")

func NewFileStore(cfg *config.Config) *FileStore {
	return &FileStore{cfg: cfg}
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
	s.mu.Lock()
	defer s.mu.Unlock()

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
		if err := s.snapshotFile(absPath, n.ID, n.Sensitivity); err != nil {
			return fmt.Errorf("create history snapshot failed (aborting write): %w", err)
		}
	}

	dirMode := os.FileMode(0o755)
	fileMode := os.FileMode(0o644)
	if n.Sensitivity == "restricted" || n.Scope == "restricted" {
		dirMode = 0o700
		fileMode = 0o600
	}

	if err := os.MkdirAll(filepath.Dir(absPath), dirMode); err != nil {
		return fmt.Errorf("create note directory: %w", err)
	}

	raw, err := n.RenderMarkdown()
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
	return nil
}

func (s *FileStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.findByIDUnlocked(id)
	if err != nil {
		return err
	}
	if err := s.snapshotFile(existing.AbsPath, existing.ID, existing.Sensitivity); err != nil {
		return fmt.Errorf("create history snapshot before delete failed: %w", err)
	}
	return os.Remove(existing.AbsPath)
}

func (s *FileStore) snapshotFile(srcPath, id, sensitivity string) error {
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

func (s *FileStore) GetByID(id string) (*domain.Note, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findByIDUnlocked(id)
}

func (s *FileStore) findByIDUnlocked(id string) (*domain.Note, error) {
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

func (s *FileStore) ScanAll() ([]*domain.Note, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ScanAllUnlocked()
}

func (s *FileStore) VaultDir() string {
	if s.cfg.Storage.VaultDir != "" {
		return s.cfg.Storage.VaultDir
	}
	return filepath.Join(s.cfg.Storage.Root, ".vault")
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

		notes = append(notes, note)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(notes, func(i, j int) bool {
		return notes[i].ID < notes[j].ID
	})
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
