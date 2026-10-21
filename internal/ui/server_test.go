package ui

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
	"skleroznik/internal/verifier"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := testutil.Config(t)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idx.Close() })
	return NewServer(cfg, storage.NewFileStore(cfg), idx, verifier.New(cfg, idx))
}
func request(t *testing.T, s *Server, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	if w.Code != want {
		t.Fatalf("%s %s: status=%d, want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	return w
}
func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatal(w.Header())
	}
	var value T
	if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	return value
}
func postNote(t *testing.T, s *Server, id, project, sens string) domain.Note {
	t.Helper()
	payload := map[string]any{"id": id, "title": "Установка и конфигурирование Antigravity CLI", "scope": "projects", "project": project, "sensitivity": sens, "body": "Подробная инструкция по установке и настройке программы."}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return decode[domain.Note](t, request(t, s, "POST", "/api/note", string(raw), 200))
}

func TestSearchProjectsAndNoteAccess(t *testing.T) {
	s := newTestServer(t)
	for _, project := range []string{"crm", "erp"} {
		for _, sens := range []string{"public", "internal", "confidential", "restricted"} {
			postNote(t, s, project+"-"+sens, project, sens)
		}
	}
	for _, project := range []string{"crm", "", "all"} {
		for i, sens := range []string{"public", "internal", "confidential", "restricted"} {
			t.Run(fmt.Sprintf("%s/%s", project, sens), func(t *testing.T) {
				params := url.Values{"q": {"как настроить антигравити"}, "project": {project}, "max_sensitivity": {sens}}
				results := decode[[]domain.SearchResult](t, request(t, s, "GET", "/api/search?"+params.Encode(), "", 200))
				want := i + 1
				if project != "crm" {
					want *= 2
				}
				if len(results) != want {
					t.Fatalf("results=%d, want %d", len(results), want)
				}
				for _, r := range results {
					if project == "crm" && r.Project != "crm" {
						t.Fatalf("project leaked: %+v", r)
					}
				}
			})
		}
	}
	request(t, s, "GET", "/api/note?id=crm-restricted", "", 403)
	request(t, s, "GET", "/api/note?id=crm-internal&max_sensitivity=public", "", 403)
	request(t, s, "GET", "/api/note?id=crm-public&max_sensitivity=typo", "", 403)
	got := decode[domain.Note](t, request(t, s, "GET", "/api/note?id=crm-restricted&max_sensitivity=restricted", "", 200))
	if got.Body == "" || got.Sensitivity != "restricted" {
		t.Fatal(got)
	}
	request(t, s, "GET", "/api/note?id=missing", "", 404)
	postNote(t, s, "private", "private-project", "restricted")
	projects := decode[[]string](t, request(t, s, "GET", "/api/projects", "", 200))
	if len(projects) != 2 {
		t.Fatal(projects)
	}
	projects = decode[[]string](t, request(t, s, "GET", "/api/projects?max_sensitivity=restricted", "", 200))
	if len(projects) != 3 {
		t.Fatal(projects)
	}
	results := decode[[]domain.SearchResult](t, request(t, s, "GET", "/api/search?max_sensitivity=unknown", "", 200))
	if len(results) != 0 {
		t.Fatal(results)
	}
}

func TestSaveVerifyAndHistory(t *testing.T) {
	s := newTestServer(t)
	n := postNote(t, s, "one", "crm", "internal")
	queue, err := s.idx.ListPendingVerify()
	if err != nil || len(queue) != 1 || queue[0].ContentHash != n.ContentHash() {
		t.Fatalf("queue=%+v, err=%v", queue, err)
	}
	rep := decode[verifier.Report](t, request(t, s, "POST", "/api/verify?id=one", "", 200))
	if rep.PromotedStatus != "verified" || !rep.PassedStatic {
		t.Fatal(rep)
	}
	verified, err := s.store.GetByID("one")
	if err != nil {
		t.Fatal(err)
	}
	if verified.Status != "verified" || verified.VerifiedHash != verified.ContentHash() || verified.VerifiedAt == "" {
		t.Fatalf("verification not persisted: %+v", verified)
	}
	entries, err := os.ReadDir(s.cfg.Storage.HistoryDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("verification snapshot=%d, %v", len(entries), err)
	}
	payload := `{"id":"one","title":"Unsafe command","scope":"projects","project":"crm","sensitivity":"internal","body":"Run sudo apt-get install curl"}`
	n = decode[domain.Note](t, request(t, s, "POST", "/api/note", payload, 200))
	if n.Status != "draft" || len(n.VerificationNotes) == 0 || n.CreatedAt != verified.CreatedAt {
		t.Fatalf("unsafe note=%+v", n)
	}
	rep = decode[verifier.Report](t, request(t, s, "POST", "/api/verify?id=one", "", 200))
	if rep.PassedStatic || rep.PromotedStatus != "draft" {
		t.Fatal(rep)
	}
	postNote(t, s, "private", "crm", "restricted")
	request(t, s, "POST", "/api/verify?id=private", "", 403)
	request(t, s, "POST", "/api/verify?id=private&max_sensitivity=restricted", "", 200)
	request(t, s, "POST", "/api/verify?id=missing", "", 404)
}

func TestHTTPValidationMethodsAndErrors(t *testing.T) {
	s := newTestServer(t)
	w := request(t, s, "GET", "/", "", 200)
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "Склерозник") {
		t.Fatal("missing embedded UI")
	}
	request(t, s, "GET", "/missing", "", 404)
	for _, tt := range []struct{ method, path string }{{"PUT", "/api/note"}, {"GET", "/api/verify"}, {"POST", "/api/search"}, {"POST", "/api/projects"}} {
		request(t, s, tt.method, tt.path, "", 405)
	}
	for _, body := range []string{"{", `{"title":"Title","scope":"unknown","body":"Body"}`, `{"title":"","scope":"recipes"}`} {
		request(t, s, "POST", "/api/note", body, 400)
	}
	n := postNote(t, s, "one", "crm", "internal")
	// A failed history write must be surfaced, with the previous note intact.
	s.cfg.Storage.HistoryDir = filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(s.cfg.Storage.HistoryDir, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	request(t, s, "POST", "/api/verify?id=one", "", 500)
	persisted, err := s.store.GetByID(n.ID)
	if err != nil || persisted.Status != "draft" {
		t.Fatalf("failed verification changed disk: %+v, %v", persisted, err)
	}
	if err := s.idx.Close(); err != nil {
		t.Fatal(err)
	}
	request(t, s, "GET", "/api/search?q=antigravity", "", 500)
	request(t, s, "GET", "/api/projects", "", 500)
	request(t, s, "POST", "/api/note", `{"id":"two","title":"Second","scope":"recipes","body":"A sufficiently long note body."}`, 500)
}
