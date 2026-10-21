package domain

import (
	"reflect"
	"strings"
	"testing"
)

func TestMarkdownRoundTrip(t *testing.T) {
	n := &Note{Frontmatter: Frontmatter{ID: "antigravity", Title: "Установка: Antigravity CLI", Scope: "projects", Project: "crm", Sensitivity: "confidential", Status: "draft", Tags: []string{"CLI", "федора"}, Aliases: []string{"антигравити"}, CreatedAt: "2026-10-21"}, Body: "## Установка\n\n```sh\ndnf install example\n```"}
	raw, err := n.RenderMarkdown()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{raw, []byte(strings.ReplaceAll(string(raw), "\n", "\r\n"))} {
		got, err := ParseMarkdown(data)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, n) {
			t.Fatalf("round trip: got %+v, want %+v", got, n)
		}
	}
	if n2, err := ParseMarkdown([]byte("---\nid: empty\n---")); err != nil || n2.Body != "" {
		t.Fatalf("empty body: %+v, %v", n2, err)
	}
	for _, raw := range []string{"plain Markdown", "---\nid: missing", "---\ntags: [\n---\nbody"} {
		if _, err := ParseMarkdown([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestTransliterationAndSlug(t *testing.T) {
	for input, want := range map[string]string{"Настройка CRM / API": "nastroyka-crm-api", "Щёлкнуть Ёж": "shchyolknut-yozh", "../../Escape": "escape", " Hello__World ": "hello__world"} {
		if got := SlugifyID(input); got != want {
			t.Errorf("SlugifyID(%q)=%q, want %q", input, got, want)
		}
	}
	if got := TranslitRuToEn("Антигравити, Telegram!"); got != "antigraviti, telegram!" {
		t.Fatal(got)
	}
	if got := SlugifyID("!!!"); !strings.HasPrefix(got, "note-") {
		t.Fatal(got)
	}
}

func TestContentHashTracksContentNotVerificationMetadata(t *testing.T) {
	base := Note{Frontmatter: Frontmatter{ID: "one", Title: "Title", Scope: "projects", Project: "crm", Sensitivity: "internal", Tags: []string{"a", "b"}, Aliases: []string{"alias"}}, Body: "Some content"}
	hash := base.ContentHash()
	for name, change := range map[string]func(*Note){
		"title": func(n *Note) { n.Title += "changed" }, "body": func(n *Note) { n.Body += "changed" }, "scope": func(n *Note) { n.Scope = "recipes" }, "project": func(n *Note) { n.Project = "erp" }, "sensitivity": func(n *Note) { n.Sensitivity = "restricted" },
		"unambiguous tags": func(n *Note) { n.Tags = []string{"a,b"} }, "aliases": func(n *Note) { n.Aliases = []string{"other"} },
	} {
		t.Run(name, func(t *testing.T) {
			n := base
			change(&n)
			if n.ContentHash() == hash {
				t.Fatal("changed content retained its hash")
			}
		})
	}
	n := base
	n.Status = "verified"
	n.VerifiedAt = "today"
	n.VerifiedHash = hash
	n.UpdatedAt = "tomorrow"
	n.RelPath = "elsewhere.md"
	n.Body = " \n" + n.Body + "\n"
	if n.ContentHash() != hash {
		t.Fatal("verification metadata/outer whitespace changed content hash")
	}
}
