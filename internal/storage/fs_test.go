package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"skleroznik/internal/domain"
	"skleroznik/internal/lock"
	"skleroznik/internal/testutil"
	"skleroznik/internal/vault"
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
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 { // POSIX perms only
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

// TestPurge: unlike Delete, Purge leaves no .history snapshots — the note is
// gone for good (.md, all versions, cache entries).
func TestPurge(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	n.Body = "Второе поколение тела, достаточно длинное для снимка."
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(cfg.Storage.HistoryDir); len(entries) == 0 {
		t.Fatal("precondition: overwrite should leave snapshots")
	}
	if err := store.Purge(n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(n.AbsPath); !os.IsNotExist(err) {
		t.Fatalf("note still exists: %v", err)
	}
	if entries, err := os.ReadDir(cfg.Storage.HistoryDir); err != nil || len(entries) != 0 {
		t.Fatalf("purge must remove all snapshots: %d, %v", len(entries), err)
	}
	// A soft-deleted note (.md gone via MCP Delete, .history tails remain) has
	// no live note to find, but Purge must still clean the tails up.
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(n.AbsPath); !os.IsNotExist(err) {
		t.Fatalf("soft delete must remove the .md: %v", err)
	}
	if entries, _ := os.ReadDir(cfg.Storage.HistoryDir); len(entries) == 0 {
		t.Fatal("precondition: soft delete leaves history snapshots")
	}
	if err := store.Purge(n.ID); err != nil {
		t.Fatalf("purge of a soft-deleted note must clean history tails: %v", err)
	}
	if entries, err := os.ReadDir(cfg.Storage.HistoryDir); err != nil || len(entries) != 0 {
		t.Fatalf("purge must remove tails of a soft-deleted note: %d, %v", len(entries), err)
	}
	// Purging an already-purged note stays a successful no-op.
	if err := store.Purge(n.ID); err != nil {
		t.Fatal("purging an absent note must be a successful no-op")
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

// TestListAndRestoreVersions covers version listing, restoring an older
// snapshot, the sensitivity gate and resurrecting a deleted note from history.
func TestListAndRestoreVersions(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	first := n.Body
	n.Body = "Вторая, совершенно новая редакция подробного текста."
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	versions, err := store.ListVersions(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 {
		t.Fatalf("want 1 snapshot, got %d", len(versions))
	}
	bak := versions[0]["file"].(string)

	// Restore the first version: the body must revert.
	if err := store.RestoreVersion(n.ID, bak, "restricted"); err != nil {
		t.Fatalf("restore: %v", err)
	}
	got, err := store.GetByID(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Body != first {
		t.Fatalf("restore did not revert the body: %q", got.Body)
	}

	// A ceiling below the note's sensitivity is denied.
	if err := store.RestoreVersion(n.ID, bak, "public"); err == nil {
		t.Fatal("restore above the sensitivity ceiling must be denied")
	}

	// Delete, then resurrect from history.
	if err := store.Delete(n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetByID(n.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("note must be gone: %v", err)
	}
	if err := store.RestoreVersion(n.ID, bak, "internal"); err != nil {
		t.Fatalf("resurrect deleted note: %v", err)
	}
	got, err = store.GetByID(n.ID)
	if err != nil {
		t.Fatalf("resurrected note must be readable: %v", err)
	}
	if got.Body != first {
		t.Fatalf("resurrected body mismatch: %q", got.Body)
	}
}

// TestRestorePlaintextIntoEncryptedLevel: a plaintext snapshot must not be
// written to disk for an encrypted level with the session closed; with the
// session open it lands re-encrypted.
func TestRestorePlaintextIntoEncryptedLevel(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	lock.ClearKey()
	cfg := testutil.Config(t)
	cfg.Encryption.Levels = []string{"restricted"}
	store := NewFileStore(cfg)
	if err := lock.SetMasterPassword("пароль-сессии", time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.ClearKey() })

	n := &domain.Note{Frontmatter: domain.Frontmatter{ID: "sec-note", Title: "Секретная заметка про ключи", Scope: "projects", Project: "crm", Sensitivity: "restricted"}, Body: "Секретное тело с подробным описанием ключей доступа."}
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(n.Body, "enc:v2:") {
		t.Fatal("caller note must keep plaintext")
	}

	// Hand-craft a plaintext snapshot in history (as an old unencrypted save would leave).
	plain := &domain.Note{Frontmatter: n.Frontmatter, Body: "Старое открытое секретное тело с длинным описанием ключей."}
	raw, err := plain.RenderMarkdown()
	if err != nil {
		t.Fatal(err)
	}
	bakName := n.ID + ".20250101-000000.000000000.md.bak"
	if err := os.WriteFile(filepath.Join(cfg.Storage.HistoryDir, bakName), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Session closed: restore must be refused, disk keeps the ciphertext.
	lock.ClearKey()
	if err := store.RestoreVersion(n.ID, bakName, "restricted"); err == nil {
		t.Fatal("plaintext restore without a session must be refused")
	}
	disk, err := os.ReadFile(n.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(disk, []byte("enc:v2:")) {
		t.Fatal("ciphertext on disk must be untouched by the refused restore")
	}

	// Session open: restore succeeds and the disk content is re-encrypted.
	if err := lock.SetMasterPassword("пароль-сессии", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.RestoreVersion(n.ID, bakName, "restricted"); err != nil {
		t.Fatalf("restore with open session: %v", err)
	}
	disk, err = os.ReadFile(n.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(disk, []byte("enc:v2:")) {
		t.Fatal("restored plaintext must be re-encrypted on disk")
	}
	if bytes.Contains(disk, []byte("Старое открытое")) {
		t.Fatal("plaintext must not leak to disk")
	}
}

// TestSetLLMAccess flips the flag without touching the body or identity.
func TestSetLLMAccess(t *testing.T) {
	cfg := testutil.Config(t)
	store := NewFileStore(cfg)
	n := testNote()
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	got, err := store.SetLLMAccess(n.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LLMAccess || got.ID != n.ID || got.Body != n.Body {
		t.Fatalf("SetLLMAccess damaged the note: %+v", got)
	}
	reread, err := store.GetByID(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reread.LLMAccess {
		t.Fatal("llm_access must persist")
	}
	if _, err := store.SetLLMAccess(n.ID, false); err != nil {
		t.Fatal(err)
	}
	if reread, err = store.GetByID(n.ID); err != nil || reread.LLMAccess {
		t.Fatalf("flag must flip back: %+v, %v", reread, err)
	}
}

// readFileBody reads the raw (still encrypted) body of a stored note.
func readFileBody(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := domain.ParseMarkdown(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Body
}

// TestRekey: the whole base re-seals under the new password, the envelope key
// is re-wrapped, wrong old password is refused and nothing is written on
// failure.
func TestRekey(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Encryption.Levels = []string{"restricted"}
	cfg.Storage.VaultDir = t.TempDir()
	store := NewFileStore(cfg)
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	lock.SetMasterPassword("старый-пароль", time.Minute)
	defer lock.ClearKey()

	n := testNote()
	n.Sensitivity = "restricted"
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	// Sanity: sealed under the old password; envelope pair created under it.
	if !vault.IsEncryptedBody(readFileBody(t, n.AbsPath)) {
		t.Fatal("note must be encrypted at rest")
	}
	if _, err := vault.EnsureKeyPair(cfg.Storage.VaultDir, "старый-пароль"); err != nil {
		t.Fatal(err)
	}
	priv, err := vault.UnlockPrivateKey(cfg.Storage.VaultDir, "старый-пароль")
	if err != nil {
		t.Fatal(err)
	}
	lock.SetEnvelopeKey(priv)

	// Wrong old password: refused, file untouched.
	before := readFileBody(t, n.AbsPath)
	if _, err := store.Rekey("неверный", "новый-пароль"); err == nil {
		t.Fatal("wrong old password must be refused")
	}
	if readFileBody(t, n.AbsPath) != before {
		t.Fatal("failed rekey must not touch files")
	}

	rekeyed, err := store.Rekey("старый-пароль", "новый-пароль")
	if err != nil {
		t.Fatal(err)
	}
	if rekeyed != 1 {
		t.Fatalf("rekeyed %d, want 1", rekeyed)
	}
	// The old password no longer decrypts; the new one does.
	raw := readFileBody(t, n.AbsPath)
	if _, err := vault.UnsealBody(raw, "старый-пароль"); err == nil {
		t.Fatal("old password must not decrypt after rekey")
	}
	plain, err := vault.UnsealBody(raw, "новый-пароль")
	if err != nil || plain != n.Body {
		t.Fatalf("new password roundtrip: %v, %q", err, plain)
	}
	// The envelope key re-opens with the new password.
	if _, err := vault.UnlockPrivateKey(cfg.Storage.VaultDir, "новый-пароль"); err != nil {
		t.Fatalf("re-wrapped envelope key: %v", err)
	}
	if _, err := vault.UnlockPrivateKey(cfg.Storage.VaultDir, "старый-пароль"); err == nil {
		t.Fatal("old password must not open the re-wrapped envelope key")
	}
}
