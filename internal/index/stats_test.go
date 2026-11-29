package index_test

import (
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
)

func statsTestNote(t *testing.T, store *storage.FileStore, id string) *domain.Note {
	t.Helper()
	n := &domain.Note{Frontmatter: domain.Frontmatter{
		ID: id, Title: "Заметка " + id, Scope: "recipes",
	}, Body: "Тело заметки " + id + ", достаточно длинное для сохранения."}
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestNoteStatsBasics: counters and dates live in note_stats (not in the .md
// files), RecordRead distinguishes actors, RecordEdit counts separately.
func TestNoteStatsBasics(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx := openIndex(t, cfg)
	n := statsTestNote(t, store, "stats-note")
	if err := idx.UpsertNote(n); err != nil {
		t.Fatal(err)
	}

	if st := idx.GetStats(n.ID); st.ReadCount != 0 || st.EditCount != 0 {
		t.Fatalf("fresh note must have zero stats: %+v", st)
	}
	idx.RecordRead(n.ID, "ui", "human")
	idx.RecordRead(n.ID, "ui", "human")
	idx.RecordRead(n.ID, "mcp", "claude-sonnet-4")
	idx.RecordEdit(n.ID)
	idx.RecordEdit(n.ID)
	idx.RecordEdit(n.ID)

	st := idx.GetStats(n.ID)
	if st.UIReads != 2 || st.MCPReads != 1 || st.ReadCount != 3 || st.EditCount != 3 {
		t.Fatalf("counters: %+v", st)
	}
	if st.LastUIRead == "" || st.LastMCPRead == "" {
		t.Fatalf("read dates must be stamped: %+v", st)
	}
	if st.LastRead != st.LastMCPRead && st.LastRead != st.LastUIRead {
		t.Fatalf("last_read_at must be max(ui, mcp): %+v", st)
	}
	if st.LastReadBy != "claude-sonnet-4" {
		t.Fatalf("last_read_by: %q", st.LastReadBy)
	}
	// A long identity is clipped to 64 runes (defense in depth).
	idx.RecordRead(n.ID, "mcp", string(make([]rune, 300)))
	if len([]rune(idx.GetStats(n.ID).LastReadBy)) != 64 {
		t.Fatal("last_read_by not clipped")
	}

	all := idx.ListStats()
	if got, ok := all[n.ID]; !ok || got.ReadCount != 4 {
		t.Fatalf("ListStats: %+v", all)
	}

	// DeleteStats drops the row (full deletion only).
	idx.DeleteStats(n.ID)
	if st := idx.GetStats(n.ID); st.ReadCount != 0 || st.EditCount != 0 {
		t.Fatalf("stats must be dropped: %+v", st)
	}
}

// TestNoteStatsSurviveReindex: read counters are stored OUTSIDE notes_meta,
// so a full reindex (ReindexAll) never resets them.
func TestNoteStatsSurviveReindex(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx := openIndex(t, cfg)
	n := statsTestNote(t, store, "reindex-stats")
	if err := idx.UpsertNote(n); err != nil {
		t.Fatal(err)
	}
	idx.RecordRead(n.ID, "mcp", "gemini-2.5-pro")
	idx.RecordRead(n.ID, "ui", "human")
	idx.RecordEdit(n.ID)

	// Touch the .md (e.g. an edit) and reindex everything.
	n.Body = "Тело заметки reindex-stats, обновлено и достаточно длинное."
	if err := store.Save(n); err != nil {
		t.Fatal(err)
	}
	all, err := store.ScanAll()
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.ReindexAll(all); err != nil {
		t.Fatal(err)
	}
	st := idx.GetStats(n.ID)
	if st.MCPReads != 1 || st.UIReads != 1 || st.EditCount != 1 {
		t.Fatalf("stats must survive ReindexAll: %+v", st)
	}
}

// TestNoteStatsIsolatedDB: a fresh Index on an existing database gets the
// note_stats table created in place (no migration errors).
func TestNoteStatsIsolatedDB(t *testing.T) {
	cfg := testutil.Config(t)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	idx.RecordRead("x", "ui", "human")
	if err := idx.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen the same database path and read the stats back.
	idx2, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx2.Close()
	if st := idx2.GetStats("x"); st.UIReads != 1 {
		t.Fatalf("stats must persist across reopen: %+v", st)
	}
}
