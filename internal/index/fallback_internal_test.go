package index

import (
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/testutil"
)

// TestExecLikeFallbackAuthorship calls the non-FTS LIKE fallback directly to
// pin down that author/client/updated_by are searched there too (the external
// tests cannot tell the FTS and fallback paths apart).
func TestExecLikeFallbackAuthorship(t *testing.T) {
	cfg := testutil.Config(t)
	idx, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idx.Close() })

	n := &domain.Note{Frontmatter: domain.Frontmatter{
		ID: "fallback", Title: "Заметка про фоллбэк", Scope: "projects", Project: "crm",
		Sensitivity: "internal", Status: "draft", Source: "mcp",
		Author: "gemini-2.5-pro", Client: "zcode", UpdatedBy: "gemini-2.5-pro@zcode",
	}, Body: "Подробная документация по установке программ."}
	if err := idx.UpsertNote(n); err != nil {
		t.Fatal(err)
	}

	for _, q := range []string{"gemini-2.5-pro", "zcode", "gemini-2.5-pro@zcode"} {
		res, err := idx.execLikeFallback(q, domain.SearchQuery{Query: q, Limit: 20}, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(res) != 1 || res[0].ID != "fallback" {
			t.Errorf("query %q: got %v, want fallback", q, res)
		}
	}
	// The source filter must apply to the fallback path as well.
	res, err := idx.execLikeFallback("заметка", domain.SearchQuery{Query: "заметка", Source: "human", Limit: 20}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 0 {
		t.Errorf("source=human must exclude the mcp note: %v", res)
	}
	res, err = idx.execLikeFallback("заметка", domain.SearchQuery{Query: "заметка", Source: "mcp", Limit: 20}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].ID != "fallback" {
		t.Errorf("source=mcp must keep the note: %v", res)
	}
}
