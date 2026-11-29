package index_test

import (
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/testutil"
)

// TestSearchAuthorshipFields covers author/client/updated_by: the fields are
// searchable (FTS path) and travel through the results.
func TestSearchAuthorshipFields(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	mcpNote := note("agent-note", "Заметка про авторство", "crm", "internal")
	mcpNote.Body = "Тело заметки об авторстве моделей."
	mcpNote.Source = "mcp"
	mcpNote.Author = "claude-sonnet-4"
	mcpNote.Client = "zcode"
	mcpNote.UpdatedBy = "claude-sonnet-4@zcode"
	humanNote := note("human-note", "Человеческая заметка", "crm", "internal")
	humanNote.Source = "human"
	put(t, idx, mcpNote, humanNote)

	// A query hit on the model name / client / updated_by must find the note.
	for _, q := range []string{"claude-sonnet-4", "zcode", "claude-sonnet-4@zcode"} {
		if got := search(t, idx, domain.SearchQuery{Query: q}); len(got) != 1 || got[0].ID != "agent-note" {
			t.Errorf("query %q: got %v, want agent-note", q, got)
		}
	}
	results := search(t, idx, domain.SearchQuery{Query: "claude-sonnet-4"})
	if results[0].Author != "claude-sonnet-4" || results[0].Client != "zcode" || results[0].UpdatedBy != "claude-sonnet-4@zcode" {
		t.Fatalf("authorship fields lost in results: %+v", results[0])
	}

	// The source filter splits human-created from agent-created notes.
	assertIDs(t, search(t, idx, domain.SearchQuery{Source: "mcp"}), "agent-note")
	assertIDs(t, search(t, idx, domain.SearchQuery{Source: "human"}), "human-note")
	assertIDs(t, search(t, idx, domain.SearchQuery{Source: "all"}), "agent-note", "human-note")

	// Notes predating the source field count as human (NULL != 'mcp').
	legacy := note("legacy-note", "Старая заметка", "crm", "internal")
	legacy.Source = ""
	put(t, idx, legacy)
	assertIDs(t, search(t, idx, domain.SearchQuery{Source: "human"}), "human-note", "legacy-note")
}

// TestLiteralFallbackAuthorship exercises the non-FTS LIKE fallback
// (execLikeFallback) on the authorship columns: a query that FTS cannot
// answer (a literal % marker) still finds notes by author/client.
func TestLiteralFallbackAuthorship(t *testing.T) {
	idx := openIndex(t, testutil.Config(t))
	mcpNote := note("fallback-note", "Заметка про фоллбэк", "crm", "internal")
	mcpNote.Body = "A literal % marker appears here."
	mcpNote.Source = "mcp"
	mcpNote.Author = "gemini-2.5-pro"
	mcpNote.Client = "zcode"
	mcpNote.UpdatedBy = "gemini-2.5-pro@zcode"
	put(t, idx, mcpNote)

	for _, q := range []string{"gemini-2.5-pro", "zcode", "gemini-2.5-pro@zcode"} {
		got, err := idx.Search(domain.SearchQuery{Query: q})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].ID != "fallback-note" {
			t.Errorf("query %q: got %v, want fallback-note", q, got)
		}
	}
	// Direct call (internal test below) is not possible from index_test, so
	// force the fallback via a query whose FTS syntax errors out.
	got, err := idx.Search(domain.SearchQuery{Query: `%`})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "fallback-note" {
		t.Errorf("literal %% fallback: got %v, want fallback-note", got)
	}
}
