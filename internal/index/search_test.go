package index_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
)

func openIndex(t *testing.T, cfg *config.Config) *index.Index {
	t.Helper()
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := idx.Close(); err != nil {
			t.Error(err)
		}
	})
	return idx
}
func note(id, title, project, sensitivity string) *domain.Note {
	return &domain.Note{Frontmatter: domain.Frontmatter{ID: id, Title: title, Scope: "projects", Project: project, Sensitivity: sensitivity, Status: "draft"}, Body: "Подробная документация по установке программ."}
}
func put(t *testing.T, idx *index.Index, notes ...*domain.Note) {
	t.Helper()
	for _, n := range notes {
		if err := idx.UpsertNote(n); err != nil {
			t.Fatal(err)
		}
	}
}
func assertIDs(t *testing.T, results []domain.SearchResult, want ...string) {
	t.Helper()
	got := make([]string, 0, len(results))
	for _, r := range results {
		got = append(got, r.ID)
	}
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) || (len(got) > 0 && !reflect.DeepEqual(got, want)) {
		t.Fatalf("IDs=%v, want %v", got, want)
	}
}
func search(t *testing.T, idx *index.Index, q domain.SearchQuery) []domain.SearchResult {
	t.Helper()
	r, err := idx.Search(q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRussianSearchTransliterationMorphologyAndSynonyms(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	put(t, idx, note("antigravity", "Установка и конфигурирование Antigravity CLI", "crm", "internal"), note("other", "Отчет о продажах", "erp", "public"))
	for _, query := range []string{"как настроить антигравити", "КАК НАСТРОИТЬ АНТИГРАВИТИ?", "настройка antigravity", "установить antigravity", "конфигурировать antigravity", "antigravity"} {
		t.Run(query, func(t *testing.T) {
			results := search(t, idx, domain.SearchQuery{Query: query})
			assertIDs(t, results, "antigravity")
			if results[0].Score <= 0 {
				t.Error("expected an FTS relevance score")
			}
		})
	}
	// Different inflections must meet even without a shared literal word or an alias.
	m := note("morphology", "Управление серверами", "crm", "internal")
	m.Body = "Балансировка нагрузки."
	put(t, idx, m)
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "серверов"}), "morphology")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "nagruzka"}), "morphology")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "upravlenie"}), "morphology")
	b := note("body", "Инструкция", "crm", "internal")
	b.Body = "Установлен Neovim для редактирования кода."
	put(t, idx, b)
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "неовим"}), "body")
}

func TestProjectAndSensitivityFilters(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	levels := []string{"public", "internal", "confidential", "restricted"}
	for _, project := range []string{"crm", "crm-extra", "erp", ""} {
		for _, level := range levels {
			n := note(project+"-"+level, "Ошибка авторизации", project, level)
			n.Body += " Literal % marker."
			put(t, idx, n)
		}
	}
	// Exercise empty-query listing, FTS, relaxed FTS, and literal LIKE fallback.
	for _, query := range []string{"", "авторизация", "авторизация отсутствующийтермин", "%"} {
		for _, project := range []string{"crm", "", "all"} {
			for i, level := range levels {
				t.Run(fmt.Sprintf("%s/project=%s/max=%s", query, project, level), func(t *testing.T) {
					var want []string
					for _, p := range []string{"crm", "crm-extra", "erp", ""} {
						if project != "crm" || p == "crm" {
							for _, s := range levels[:i+1] {
								want = append(want, p+"-"+s)
							}
						}
					}
					assertIDs(t, search(t, idx, domain.SearchQuery{Query: query, Project: project, MaxSensitivity: level, Limit: 100}), want...)
				})
			}
		}
	}
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "авторизация", Project: "CRM", MaxSensitivity: "public"}), "crm-public")
	for _, query := range []string{"", "авторизация"} {
		assertIDs(t, search(t, idx, domain.SearchQuery{Query: query, MaxSensitivity: "unknown"}))
		results := search(t, idx, domain.SearchQuery{Query: query, Limit: 100})
		if len(results) != 12 {
			t.Fatalf("default clearance count=%d, want 12", len(results))
		}
	}
	projects, err := idx.ListProjects("public")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(projects, []string{"crm", "crm-extra", "erp"}) {
		t.Fatal(projects)
	}
	put(t, idx, note("secret", "Private", "private-project", "restricted"))
	projects, err = idx.ListProjects("")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range projects {
		if p == "private-project" {
			t.Fatal("restricted project leaked")
		}
	}
	projects, err = idx.ListProjects("unknown")
	if err != nil || len(projects) != 0 {
		t.Fatalf("unknown clearance: %v, %v", projects, err)
	}
}

func TestStatusScopeTagLimitAndLiteralFallback(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	a := note("a", "Alpha", "crm", "internal")
	a.Tags = []string{"go_api"}
	a.Tags = append(a.Tags, "Настройка")
	a.Body = "A literal % marker appears here."
	b := note("b", "Beta", "crm", "internal")
	b.Tags = []string{"goXapi"}
	b.Status = "deprecated"
	b.Scope = "recipes"
	put(t, idx, a, b)
	assertIDs(t, search(t, idx, domain.SearchQuery{}), "a")
	assertIDs(t, search(t, idx, domain.SearchQuery{Status: "all"}), "a", "b")
	assertIDs(t, search(t, idx, domain.SearchQuery{Status: "deprecated"}), "b")
	assertIDs(t, search(t, idx, domain.SearchQuery{Status: "all", Scope: "recipes"}), "b")
	assertIDs(t, search(t, idx, domain.SearchQuery{Status: "all", Tag: "go_api"}), "a")
	assertIDs(t, search(t, idx, domain.SearchQuery{Status: "all", Tag: "НАСТРОЙКА"}), "a")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "%", Status: "all"}), "a")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "_", Status: "all"}), "a")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "__", Status: "all"}))
	if results := search(t, idx, domain.SearchQuery{Status: "all", Limit: 1}); len(results) != 1 {
		t.Fatal(results)
	}
	if err := idx.DeleteNote("a"); err != nil {
		t.Fatal(err)
	}
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Alpha"}))
}

func TestReindexAllFromDisk(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx := openIndex(t, cfg)
	a := note("live", "Старая версия", "crm", "public")
	gone := note("gone", "Удаленная заметка", "erp", "public")
	for _, n := range []*domain.Note{a, gone} {
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		put(t, idx, n)
		if err := idx.EnqueueVerify(n.ID, n.ContentHash()); err != nil {
			t.Fatal(err)
		}
	}
	// Only disk changes: the index is now stale, and history contains obsolete versions.
	a.Title = "Актуальная версия"
	if err := store.Save(a); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete("gone"); err != nil {
		t.Fatal(err)
	}
	b := note("new", "Новая заметка", "erp", "confidential")
	if err := store.Save(b); err != nil {
		t.Fatal(err)
	}
	notes, err := store.ScanAll()
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.ReindexAll(notes); err != nil {
		t.Fatal(err)
	}
	assertIDs(t, search(t, idx, domain.SearchQuery{}), "live", "new")
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Старая"}))
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Актуальная"}), "live")
	queue, err := idx.ListPendingVerify()
	if err != nil {
		t.Fatal(err)
	}
	if len(queue) != 1 || queue[0].NoteID != "live" || queue[0].ContentHash != a.ContentHash() {
		t.Fatalf("stale queue after reindex: %+v", queue)
	}
	// Reopen a completely fresh SQLite file and restore everything from the source files.
	fresh := *cfg
	fresh.Index.DBPath = filepath.Join(t.TempDir(), "fresh.db")
	rebuilt := openIndex(t, &fresh)
	if err := rebuilt.ReindexAll(notes); err != nil {
		t.Fatal(err)
	}
	assertIDs(t, search(t, rebuilt, domain.SearchQuery{}), "live", "new")
	if err := rebuilt.ReindexAll(nil); err != nil {
		t.Fatal(err)
	}
	if count, err := rebuilt.CountNotes(); err != nil || count != 0 {
		t.Fatalf("empty reindex count=%d, %v", count, err)
	}
}

func TestReindexRollbackAndQueue(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	a := note("one", "Original", "crm", "internal")
	put(t, idx, a)
	if err := idx.EnqueueVerify(a.ID, a.ContentHash()); err != nil {
		t.Fatal(err)
	}
	if err := idx.UpdateVerifyStatus(a.ID, "deferred", "offline"); err != nil {
		t.Fatal(err)
	}
	items, err := idx.ListPendingVerify()
	if err != nil || len(items) != 1 || items[0].Attempts != 1 || items[0].LastError != "offline" {
		t.Fatalf("queue=%+v, %v", items, err)
	}
	bad := note("bad", "Bad", "crm", "typo")
	if err := idx.ReindexAll([]*domain.Note{note("two", "Replacement", "erp", "public"), bad}); err == nil {
		t.Fatal("invalid reindex succeeded")
	}
	assertIDs(t, search(t, idx, domain.SearchQuery{}), "one")
	a.Body = "Changed content for another review"
	if err := idx.EnqueueVerify(a.ID, a.ContentHash()); err != nil {
		t.Fatal(err)
	}
	items, err = idx.ListPendingVerify()
	if err != nil || len(items) != 1 || items[0].Attempts != 0 || items[0].LastError != "" || items[0].Status != "pending" {
		t.Fatalf("new content retained stale retry state: %+v, %v", items, err)
	}
	if err := idx.DeleteNote(a.ID); err != nil {
		t.Fatal(err)
	}
	items, err = idx.ListPendingVerify()
	if err != nil || len(items) != 0 {
		t.Fatalf("deleted queue=%+v, %v", items, err)
	}
}

func TestIndexPathAndPermissions(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Index.DBPath = filepath.Join(t.TempDir(), "index ?#% name.db")
	idx := openIndex(t, cfg)
	put(t, idx, note("one", "One", "crm", "restricted"))
	info, err := os.Stat(cfg.Index.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("index exposes restricted content: mode %o", info.Mode().Perm())
	}
}

func TestUpsertReplacesFTSAndRejectsInvalidBatch(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	n := note("one", "Original", "crm", "public")
	put(t, idx, n)
	n.Title, n.Project, n.Sensitivity = "Replacement", "erp", "restricted"
	put(t, idx, n)
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Original", MaxSensitivity: "restricted"}))
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Replacement"}))
	assertIDs(t, search(t, idx, domain.SearchQuery{Query: "Replacement", MaxSensitivity: "restricted"}), "one")
	for _, batch := range [][]*domain.Note{{n, n}, {nil}} {
		if err := idx.ReindexAll(batch); err == nil {
			t.Fatal("invalid batch accepted")
		}
		assertIDs(t, search(t, idx, domain.SearchQuery{MaxSensitivity: "restricted"}), "one")
	}
	if err := idx.UpsertNote(nil); err == nil {
		t.Fatal("nil note accepted")
	}
}
