package storage

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/testutil"
)

func testNote() *domain.Note {
	return &domain.Note{Frontmatter: domain.Frontmatter{ID: "one", Title: "Первая заметка", Scope: "projects", Project: "crm", Sensitivity: "internal"}, Body: "Достаточно подробное описание решения."}
}

func TestSaveOverwriteDeleteHistory(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(n.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(cfg.Storage.HistoryDir); len(entries) != 0 {
		t.Fatal("new note has a snapshot")
	}
	n.Body = "Обновленное подробное описание решения."
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(n.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(n.AbsPath); !os.IsNotExist(err) {
		t.Fatalf("note still exists: %v", err)
	}
	entries, err := os.ReadDir(cfg.Storage.HistoryDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d snapshots, want 2", len(entries))
	}
	want := map[string]bool{string(first): false, string(second): false}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(cfg.Storage.HistoryDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := want[string(raw)]; !ok {
			t.Fatalf("unexpected snapshot %q", raw)
		}
		want[string(raw)] = true
		info, _ := entry.Info()
		if info.Mode().Perm() != 0o600 {
			t.Errorf("snapshot mode %o", info.Mode().Perm())
		}
	}
	for raw, seen := range want {
		if !seen {
			t.Errorf("lost version %q", raw)
		}
	}
	if notes, err := store.ScanAll(); err != nil || len(notes) != 0 {
		t.Fatalf("history indexed as live notes: %d, %v", len(notes), err)
	}
	if err := store.Delete(n.ID); err == nil {
		t.Fatal("deleting absent note succeeded")
	}
}

func TestRapidSnapshotsAndRetention(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Storage.MaxHistoryDepth = 3
	store := NewFileStore(cfg)
	n := testNote()
	var versions [][]byte
	for i := 0; i < 12; i++ {
		n.Body = fmt.Sprintf("Version %d: sufficiently long body", i)
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(n.AbsPath)
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, raw)
	}
	entries, err := os.ReadDir(cfg.Storage.HistoryDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("snapshots=%d, want 3", len(entries))
	}
	for i, e := range entries {
		got, err := os.ReadFile(filepath.Join(cfg.Storage.HistoryDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, versions[8+i]) {
			t.Fatalf("retained wrong version: %s", got)
		}
	}
}

func TestMoveAndFailedMovePreserveOriginal(t *testing.T) {
	t.Run("normalized ID and project", func(t *testing.T) {
		cfg := testutil.Config(t)
		store := NewFileStore(cfg)
		n := testNote()
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		old := n.AbsPath
		n.ID = "ONE"
		n.Project = "ERP"
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Fatalf("old note remains: %v", err)
		}
		notes, err := store.ScanAll()
		if err != nil || len(notes) != 1 || notes[0].Project != "erp" {
			t.Fatalf("notes=%+v, err=%v", notes, err)
		}
	})
	t.Run("write failure", func(t *testing.T) {
		cfg := testutil.Config(t)
		store := NewFileStore(cfg)
		n := testNote()
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		old := n.AbsPath
		raw, _ := os.ReadFile(old)
		blocked := filepath.Join(cfg.Storage.Root, cfg.Scopes["projects"].Path, "blocked")
		if err := os.WriteFile(blocked, []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		n.Project = "blocked"
		if err := store.Save(n); err == nil {
			t.Fatal("move unexpectedly succeeded")
		}
		got, err := os.ReadFile(old)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("failed move lost original: %q, %v", got, err)
		}
	})
}

func TestBackupFailureAbortsMutation(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(n.AbsPath)
	cfg.Storage.HistoryDir = filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(cfg.Storage.HistoryDir, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.Body = "Changed body"
	if err := store.Save(n); err == nil {
		t.Fatal("write without history succeeded")
	}
	if err := store.Delete(n.ID); err == nil {
		t.Fatal("delete without history succeeded")
	}
	got, err := os.ReadFile(n.AbsPath)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("original changed: %v", err)
	}
}

func TestValidationAndRestrictedPermissions(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	for name, change := range map[string]func(*domain.Note){"id": func(n *domain.Note) { n.ID = "" }, "title": func(n *domain.Note) { n.Title = " " }, "scope": func(n *domain.Note) { n.Scope = "bad" }, "sensitivity": func(n *domain.Note) { n.Sensitivity = "bad" }, "status": func(n *domain.Note) { n.Status = "bad" }, "project": func(n *domain.Note) { n.Scope = "system" }} {
		t.Run(name, func(t *testing.T) {
			n := testNote()
			change(n)
			if err := store.Save(n); err == nil {
				t.Fatal("invalid note saved")
			}
		})
	}
	n := testNote()
	n.Sensitivity = "restricted"
	n.Project = "private"
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{n.AbsPath: 0o600, filepath.Dir(n.AbsPath): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode(%s)=%o, want %o", path, got, want)
		}
	}
}

func TestScanInferenceErrorsAndSymlinks(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	sc := cfg.Scopes["projects"]
	sc.Path = "nested/projects"
	cfg.Scopes["projects"] = sc
	dir := filepath.Join(cfg.Storage.Root, sc.Path, "crm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "inferred.md")
	if err := os.WriteFile(path, []byte("---\ntitle: Из файла\n---\nДостаточно длинный текст."), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Storage.Root, "README.md"), []byte("Plain markdown"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte("---\nid: leaked\n---\nsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.md")); err != nil {
		t.Fatal(err)
	}
	notes, err := store.ScanAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || notes[0].ID != "inferred" || notes[0].Scope != "projects" || notes[0].Project != "crm" || notes[0].Sensitivity != "confidential" {
		t.Fatalf("inferred notes: %+v", notes)
	}
	if err := os.WriteFile(path, []byte("---\ntitle: [\n---\nbody"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ScanAll(); err == nil {
		t.Fatal("corrupt frontmatter silently ignored")
	}
	cfg.Storage.Root = filepath.Join(t.TempDir(), "missing")
	if _, err := store.ScanAll(); err == nil {
		t.Fatal("missing storage silently treated as empty")
	}
}

func TestConcurrentSavesAndReads(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n := testNote()
			n.ID = fmt.Sprintf("note-%d", i)
			if err := store.Save(n); err != nil {
				t.Error(err)
				return
			}
			if _, err := store.GetByID(n.ID); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	notes, err := store.ScanAll()
	if err != nil || len(notes) != 8 {
		t.Fatalf("notes=%d, err=%v", len(notes), err)
	}
	for _, n := range notes {
		if !strings.HasPrefix(n.ID, "note-") {
			t.Error(n.ID)
		}
	}
}

func TestEditInvalidatesVerificationAndPreservesCreation(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	n.CreatedAt = "2020-01-02"
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	n.Status = "verified"
	n.VerifiedHash = n.ContentHash()
	n.VerifiedAt = "2026-10-21"
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	n.Body += " Changed."
	n.CreatedAt = "2026-10-21"
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetByID(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "draft" || got.VerifiedHash != "" || got.VerifiedAt != "" || got.CreatedAt != "2020-01-02" {
		t.Fatalf("stale verification or creation date: %+v", got)
	}
}

func TestScanRejectsDuplicateIDsAndSkipsHistory(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	raw, err := n.RenderMarkdown()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Storage.HistoryDir, "retained.md"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if notes, err := store.ScanAll(); err != nil || len(notes) != 1 {
		t.Fatalf("history scanned: %+v, %v", notes, err)
	}
	duplicate := filepath.Join(filepath.Dir(n.AbsPath), "duplicate.md")
	if err := os.WriteFile(duplicate, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ScanAll(); err == nil {
		t.Fatal("duplicate ID silently accepted")
	}
}

func TestMoveCannotOverwriteAnotherNote(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	originalPath := n.AbsPath
	other := testNote()
	other.ID = "other"
	other.Project = "erp"
	if err := store.Save(other); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(filepath.Dir(other.AbsPath), "one.md")
	if err := os.Rename(other.AbsPath, destination); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	n.Project = "erp"
	if err := store.Save(n); err == nil {
		t.Fatal("overwrote a different note at the destination")
	}
	got, err := os.ReadFile(destination)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("destination lost: %q, %v", got, err)
	}
	if _, err := os.Stat(originalPath); err != nil {
		t.Fatalf("original lost: %v", err)
	}
}
