package ui

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/lock"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
	"skleroznik/internal/vault"
	"skleroznik/internal/verifier"

	"gopkg.in/yaml.v3"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	// The audit journal lives in the user's real state dir by default —
	// redirect it to a temp dir so tests never touch or rotate it.
	t.Setenv("SKLEROZNIK_STATE_DIR", t.TempDir())
	cfg := testutil.Config(t)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idx.Close() })
	return NewServer(cfg, storage.NewFileStore(cfg), idx, verifier.New(cfg))
}
func request(t *testing.T, s *Server, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:7860" // localOnly rejects foreign Host headers
	s.Handler().ServeHTTP(w, req)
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
	if _, err := s.store.GetByID("two"); err != nil {
		t.Fatalf("note must persist even when the index write fails: %v", err)
	}
}

func TestLockEndpointsAndEncryptedNotes(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })

	// Locked by default: saving a restricted note is refused until unlock.
	request(t, s, "POST", "/api/note", `{"id":"sec","title":"Секретная","scope":"projects","project":"crm","sensitivity":"restricted","body":"Подробная инструкция по настройке."}`, 400)
	status := decode[map[string]any](t, request(t, s, "GET", "/api/lock", "", 200))
	if status["unlocked"] != false {
		t.Fatal(status)
	}

	// Unlock via UI, then the restricted note auto-encrypts at rest.
	unlock := decode[map[string]any](t, request(t, s, "POST", "/api/unlock", `{"password":"пароль-сессии"}`, 200))
	if unlock["unlocked"] != true {
		t.Fatal(unlock)
	}
	note := postNote(t, s, "sec", "crm", "restricted")
	if note.Body == "" || note.BodyEncrypted != true {
		t.Fatalf("in-memory read: %+v", note)
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "sec.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "enc:v2:") || strings.Contains(string(raw), "Подробная инструкция") {
		t.Fatalf("body not encrypted on disk: %s", raw)
	}

	// Bulk encrypt is a no-op now; decrypt returns plaintext to disk; encrypt restores it.
	res := decode[map[string]any](t, request(t, s, "POST", "/api/encrypt", "", 200))
	if res["encrypted"] != float64(0) {
		t.Fatal(res)
	}
	res = decode[map[string]any](t, request(t, s, "POST", "/api/decrypt", "", 200))
	if res["decrypted"] != float64(1) {
		t.Fatal(res)
	}
	if raw, err = os.ReadFile(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "sec.md")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "enc:v2:") {
		t.Fatal("body still encrypted after decrypt")
	}
	res = decode[map[string]any](t, request(t, s, "POST", "/api/encrypt", "", 200))
	if res["encrypted"] != float64(1) {
		t.Fatal(res)
	}

	// Lock: body becomes unavailable and flagged; wrong password is rejected.
	request(t, s, "POST", "/api/lock", "", 204)
	status = decode[map[string]any](t, request(t, s, "GET", "/api/lock", "", 200))
	if status["unlocked"] != false {
		t.Fatal(status)
	}
	locked := decode[domain.Note](t, request(t, s, "GET", "/api/note?id=sec&max_sensitivity=restricted", "", 200))
	if !locked.BodyLocked || !strings.HasPrefix(locked.Body, "enc:v2:") || !locked.BodyEncrypted {
		t.Fatalf("locked note: %+v", locked)
	}
	request(t, s, "POST", "/api/unlock", `{"password":"wrong"}`, 401)
}

// TestMCPEndpoint exercises the daemon's HTTP MCP transport end to end:
// initialize → tools/list → add (locked refusal → unlocked success) →
// get with the LLM gate → delete with the sensitivity gate.
func TestMCPEndpoint(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })

	call := func(id int, name string, args map[string]any) (bool, string) {
		raw, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
		if err != nil {
			t.Fatal(err)
		}
		w := request(t, s, "POST", "/mcp", string(raw), 200)
		var resp struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("bad jsonrpc response: %s", w.Body.String())
		}
		return resp.Result.IsError, resp.Result.Content[0].Text
	}

	// initialize carries the agent protocol instructions.
	w := request(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, 200)
	var init struct {
		Result struct {
			Instructions string         `json:"instructions"`
			ServerInfo   map[string]any `json:"serverInfo"`
			Tools        []any          `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &init); err != nil {
		t.Fatal(err)
	}
	if init.Result.Instructions == "" || init.Result.ServerInfo["version"] != "2.0.0" {
		t.Fatalf("initialize: %s", w.Body.String())
	}
	// tools/list
	w = request(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &init); err != nil {
		t.Fatal(err)
	}
	if len(init.Result.Tools) != 8 {
		t.Fatalf("tools: %d", len(init.Result.Tools))
	}

	// Restricted add while locked: refused with the unlock hint.
	isErr, text := call(3, "skleroznik_add", map[string]any{"title": "Секретная", "scope": "projects", "project": "crm", "sensitivity": "restricted", "body": "Секретное тело"})
	if !isErr || !strings.Contains(text, "веб-UI") {
		t.Fatalf("locked add: %v, %q", isErr, text)
	}

	// Unlock via the human endpoint, then add succeeds and encrypts at rest.
	request(t, s, "POST", "/api/unlock", `{"password":"пароль-сессии"}`, 200)
	isErr, text = call(4, "skleroznik_add", map[string]any{"title": "Секретная", "scope": "projects", "project": "crm", "sensitivity": "restricted", "body": "Секретное тело", "tags": []string{"cli"}})
	if isErr {
		t.Fatalf("unlocked add: %q", text)
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "sekretnaya.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "enc:v2:") || strings.Contains(string(raw), "Секретное тело") {
		t.Fatalf("body not encrypted on disk: %s", raw)
	}

	// get: LLM gate scrubs by default and reveals after the flag is enabled.
	isErr, text = call(5, "skleroznik_get", map[string]any{"id": "sekretnaya", "max_sensitivity": "restricted"})
	if isErr || !strings.Contains(text, "access_hint") || strings.Contains(text, "Секретное тело") {
		t.Fatalf("gate scrub: %v, %s", isErr, text)
	}
	request(t, s, "POST", "/api/llm-access", `{"id":"sekretnaya","allowed":true}`, 200)
	isErr, text = call(6, "skleroznik_get", map[string]any{"id": "sekretnaya", "max_sensitivity": "restricted"})
	if isErr || !strings.Contains(text, "Секретное тело") {
		t.Fatalf("gate reveal: %v, %s", isErr, text)
	}

	// delete: restricted requires the raised ceiling, and even then an agent
	// must not delete an at-rest-encrypted note (hard rule, UI-only purge).
	isErr, text = call(7, "skleroznik_delete", map[string]any{"id": "sekretnaya"})
	if !isErr || !strings.Contains(text, "max_sensitivity=restricted") {
		t.Fatalf("delete denial: %v, %q", isErr, text)
	}
	isErr, text = call(8, "skleroznik_delete", map[string]any{"id": "sekretnaya", "max_sensitivity": "restricted"})
	if !isErr || !strings.Contains(text, "agent deletion is forbidden") {
		t.Fatalf("delete hard block: %v, %q", isErr, text)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "sekretnaya.md")); err != nil {
		t.Fatalf("encrypted note must survive the agent delete attempt: %v", err)
	}
}

func TestLocalOnlyMiddleware(t *testing.T) {
	s := newTestServer(t)
	t.Cleanup(func() { lock.ClearKey() })

	// Foreign Origin → rejected
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/note", strings.NewReader(`{"id":"x","title":"X","scope":"recipes","body":"Достаточно длинное тело заметки."}`))
	req.Host = "127.0.0.1:7860"
	req.Header.Set("Origin", "http://evil.example")
	req.Header.Set("Content-Type", "application/json")
	s.Handler().ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("foreign origin: %d", w.Code)
	}

	// Non-JSON mutation → rejected
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/note", strings.NewReader("hello"))
	req.Host = "127.0.0.1:7860"
	req.Header.Set("Content-Type", "text/plain")
	s.Handler().ServeHTTP(w, req)
	if w.Code != 415 {
		t.Fatalf("non-json mutation: %d", w.Code)
	}

	// Local Origin + JSON → passes the middleware (fails later on validation)
	w = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/note", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:7860"
	req.Header.Set("Origin", "http://127.0.0.1:7860")
	req.Header.Set("Content-Type", "application/json")
	s.Handler().ServeHTTP(w, req)
	if w.Code == 403 || w.Code == 415 {
		t.Fatalf("local origin must pass middleware: %d", w.Code)
	}

	// GET is unaffected by the mutation guard
	request(t, s, "GET", "/api/search?limit=1", "", 200)
}

func TestBodyPasswordDecrypt(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })

	// Unlock and save a restricted note (auto-encrypt at rest).
	request(t, s, "POST", "/api/unlock", `{"password":"пароль-сессии"}`, 200)
	postNote(t, s, "pw-note", "crm", "restricted")
	request(t, s, "POST", "/api/lock", "", 204)

	get := func(password string) (int, domain.Note) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/api/note?id=pw-note&max_sensitivity=restricted", nil)
		req.Host = "127.0.0.1:7860"
		if password != "" {
			req.Header.Set("X-Body-Password", password)
		}
		s.Handler().ServeHTTP(w, req)
		var n domain.Note
		_ = json.Unmarshal(w.Body.Bytes(), &n)
		return w.Code, n
	}
	if _, n := get(""); !n.BodyLocked || !strings.HasPrefix(n.Body, "enc:v2:") {
		t.Fatalf("no password must show the blob: %+v", n)
	}
	if _, n := get("wrong"); !n.BodyLocked || !strings.HasPrefix(n.Body, "enc:v2:") {
		t.Fatalf("wrong password must show the blob: %+v", n)
	}
	if _, n := get("пароль-сессии"); n.BodyLocked || !strings.Contains(n.Body, "Подробная инструкция") {
		t.Fatalf("right password must reveal the body: %+v", n)
	}
}

// TestDeleteNoteEndpoint covers DELETE /api/note?id=… (UI delete) with the
// sensitivity ceiling and index cleanup.
func TestDeleteNoteEndpoint(t *testing.T) {
	s := newTestServer(t)
	postNote(t, s, "del-note", "crm", "confidential")
	request(t, s, "DELETE", "/api/note?id=del-note", "", 200)
	if _, err := s.store.GetByID("del-note"); err == nil {
		t.Fatal("note still on disk after DELETE")
	}
	// Restricted note beyond the default ceiling must be denied.
	postNote(t, s, "sec-del", "crm", "restricted")
	request(t, s, "DELETE", "/api/note?id=sec-del", "", 403)
	request(t, s, "DELETE", "/api/note?id=sec-del&max_sensitivity=restricted", "", 200)
	if _, err := s.store.GetByID("sec-del"); err == nil {
		t.Fatal("restricted note still on disk")
	}
}

// TestMetaAndTreeEndpoints covers /api/meta (scope config + encrypted count)
// and /api/tree (full lightweight metadata for the sidebar tree).
func TestMetaAndTreeEndpoints(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })
	request(t, s, "POST", "/api/unlock", `{"password":"пароль-сессии"}`, 200)
	postNote(t, s, "enc-meta", "crm", "restricted")

	meta := decode[map[string]any](t, request(t, s, "GET", "/api/meta", "", 200))
	if _, ok := meta["scopes"].(map[string]any); !ok {
		t.Fatalf("scopes missing: %v", meta)
	}
	if meta["encrypted_count"] != float64(1) {
		t.Fatalf("encrypted_count: %v", meta["encrypted_count"])
	}
	tree := decode[[]map[string]any](t, request(t, s, "GET", "/api/tree?max_sensitivity=restricted", "", 200))
	if len(tree) != 1 || tree[0]["id"] != "enc-meta" {
		t.Fatalf("tree: %+v", tree)
	}
	// Default ceiling hides the restricted note.
	tree = decode[[]map[string]any](t, request(t, s, "GET", "/api/tree", "", 200))
	for _, item := range tree {
		if item["id"] == "enc-meta" {
			t.Fatal("restricted note leaked into default tree")
		}
	}
}

// TestOneWayEncryptedAddAndFilters: an agent can write an encrypted-level note
// while the session is locked (enc:v3 envelope, forced llm_access=false,
// metadata-only answer); encrypted/llm/source filters work server-side; after
// unlock + explicit llm_access the agent can read the body back.
func TestOneWayEncryptedAddAndFilters(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })

	// First unlock creates the envelope key pair.
	request(t, s, "POST", "/api/unlock", `{"password":"пароль"}`, 200)
	if !vault.HasKeyPair(s.store.VaultDir()) {
		t.Fatal("envelope key pair must be created on first unlock")
	}
	request(t, s, "POST", "/api/lock", "", 204)

	mcp := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"skleroznik_add","arguments":{"title":"Агентский секретный отчёт о ключах","scope":"projects","project":"crm","sensitivity":"restricted","body":"Секретный текст отчёта с ключами доступа.","encrypt":true}}}`
	w := request(t, s, "POST", "/mcp", mcp, 200)
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &meta); err != nil {
		t.Fatalf("metadata-only response expected, got: %s", resp.Result.Content[0].Text)
	}
	if meta["body_encrypted"] != true || meta["llm_access"] != false {
		t.Fatalf("sealed metadata flags: %v", meta)
	}
	if _, has := meta["body"]; has {
		t.Fatal("body must not be returned for a one-way sealed note")
	}
	id, _ := meta["id"].(string)

	// On disk: enc:v3 blob with llm_access false; the index knows both flags.
	n, err := s.store.GetByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(n.Body, "enc:v3:") || n.LLMAccess || !n.BodyEncrypted {
		t.Fatalf("sealed note state: body_locked=%v llm=%v enc=%v prefix=%q", n.BodyLocked, n.LLMAccess, n.BodyEncrypted, n.Body[:10])
	}
	rows, err := s.idx.Search(domain.SearchQuery{Query: "отчёт", MaxSensitivity: "restricted", EncryptedOnly: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("encrypted-only server filter missed the note: %+v", rows)
	}
	rows, err = s.idx.Search(domain.SearchQuery{Query: "отчёт", MaxSensitivity: "restricted", EncryptedOnly: true, LLMOnly: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == id {
			t.Fatal("llm_only filter must exclude the sealed note (llm_access=false)")
		}
	}

	// source filter: human notes via UI, mcp notes via agents.
	postNote(t, s, "human-note", "crm", "internal")
	rows, err = s.idx.Search(domain.SearchQuery{MaxSensitivity: "restricted", Source: "mcp", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == "human-note" {
			t.Fatal("source=mcp must not return human notes")
		}
	}
	rows, err = s.idx.Search(domain.SearchQuery{MaxSensitivity: "restricted", Source: "human", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.ID == id {
			t.Fatal("source=human must not return agent notes")
		}
	}

	// After unlock + explicit llm_access the agent reads the body back.
	request(t, s, "POST", "/api/unlock", `{"password":"пароль"}`, 200)
	request(t, s, "POST", "/api/llm-access", fmt.Sprintf(`{"id":%q,"allowed":true}`, id), 200)
	getReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"skleroznik_get","arguments":{"id":"` + id + `","max_sensitivity":"restricted"}}}`
	w = request(t, s, "POST", "/mcp", getReq, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var full struct {
		Body       string `json:"body"`
		BodyLocked bool   `json:"body_locked"`
	}
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &full); err != nil {
		t.Fatal(err)
	}
	if full.BodyLocked || full.Body != "Секретный текст отчёта с ключами доступа." {
		t.Fatalf("body must be readable after unlock+llm_access: %q locked=%v", full.Body, full.BodyLocked)
	}
}

// mcpCallWithClient drives /mcp with an X-MCP-Client header (what the stdio
// proxy forwards) and returns (isError, text, rawHeadersEcho).
func mcpCallWithClient(t *testing.T, s *Server, id int, name string, args map[string]any, client string) (bool, string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
	req.Host = "127.0.0.1:7860"
	if client != "" {
		req.Header.Set("X-MCP-Client", client)
	}
	s.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("/mcp: status=%d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad jsonrpc response: %s", w.Body.String())
	}
	return resp.Result.IsError, resp.Result.Content[0].Text
}

func decodeMCPMap(t *testing.T, text string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("not a json object: %q: %v", text, err)
	}
	return m
}

// TestMCPAuthorship covers Part 1 of the spec: author/client/updated_by
// capture from the model argument and the X-MCP-Client proxy header, their
// immutability on edits, and UI-side human authorship.
func TestMCPAuthorship(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	t.Cleanup(func() { lock.ClearKey() })

	// Agent add: model arg wins, client comes from the proxy header.
	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_add", map[string]any{
		"title": "Заметка про авторство", "scope": "recipes", "body": "Тело заметки об авторстве моделей.",
		"model": "claude-sonnet-4",
	}, "zcode")
	if isErr {
		t.Fatalf("add: %s", text)
	}
	n := decode[domain.Note](t, request(t, s, "GET", "/api/note?id=zametka-pro-avtorstvo", "", 200))
	if n.Author != "claude-sonnet-4" || n.Client != "zcode" || n.UpdatedBy != "claude-sonnet-4@zcode" || n.Source != "mcp" {
		t.Fatalf("authorship after mcpAdd: author=%q client=%q updated_by=%q source=%q", n.Author, n.Client, n.UpdatedBy, n.Source)
	}

	// Agent update: Author/Client must survive, UpdatedBy moves to the editor.
	isErr, text = mcpCallWithClient(t, s, 2, "skleroznik_update", map[string]any{
		"id": "zametka-pro-avtorstvo", "body": "Тело заметки об авторстве моделей, обновлено.",
		"model": "gemini-2.5-pro",
	}, "zcode")
	if isErr {
		t.Fatalf("update: %s", text)
	}
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=zametka-pro-avtorstvo", "", 200))
	if n.Author != "claude-sonnet-4" || n.Client != "zcode" || n.UpdatedBy != "gemini-2.5-pro@zcode" {
		t.Fatalf("authorship after mcpUpdate: %+v", n.Frontmatter)
	}

	// A 300-char client header must be clipped to 64 chars (sanitizeIdentity).
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_add", map[string]any{
		"title": "Длинный клиент", "scope": "recipes", "body": "Проверка санитизации идентичности клиента.",
	}, strings.Repeat("x", 300))
	if isErr {
		t.Fatalf("add long client: %s", text)
	}
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=dlinnyy-klient", "", 200))
	if len([]rune(n.Client)) != 64 {
		t.Fatalf("client not clipped: %d runes", len([]rune(n.Client)))
	}

	// No model reported (neither arg nor header): "zcode@zcode" / "mcp@zcode"
	// duplicate the client without adding information — author/updated_by must
	// be just the client, and a model equal to the client must not double up.
	isErr, text = mcpCallWithClient(t, s, 4, "skleroznik_add", map[string]any{
		"title": "Без модели", "scope": "recipes", "body": "Заметка, созданная клиентом без имени модели.",
	}, "zcode")
	if isErr {
		t.Fatalf("add no model: %s", text)
	}
	isErr, text = mcpCallWithClient(t, s, 5, "skleroznik_update", map[string]any{
		"id": "bez-modeli", "body": "Заметка без имени модели, обновлена клиентом.",
	}, "zcode")
	if isErr {
		t.Fatalf("update no model: %s", text)
	}
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=bez-modeli", "", 200))
	if n.Author != "zcode" || n.Client != "zcode" || n.UpdatedBy != "zcode" {
		t.Fatalf("no-model authorship: author=%q client=%q updated_by=%q", n.Author, n.Client, n.UpdatedBy)
	}

	// UI add: human authorship; UI edit preserves the agent creator.
	human := map[string]any{"id": "human-note", "title": "Человеческая заметка", "scope": "recipes", "body": "Тело человеческой заметки достаточно длинное."}
	rawH, _ := json.Marshal(human)
	decode[domain.Note](t, request(t, s, "POST", "/api/note", string(rawH), 200))
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=human-note", "", 200))
	if n.Author != "human" || n.Client != "web-ui" || n.UpdatedBy != "human" {
		t.Fatalf("human authorship: %+v", n.Frontmatter)
	}
	human["body"] = "Тело человеческой заметки, отредактировано в UI."
	rawH, _ = json.Marshal(human)
	decode[domain.Note](t, request(t, s, "POST", "/api/note", string(rawH), 200))
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=human-note", "", 200))
	if n.Author != "human" || n.Client != "web-ui" || n.UpdatedBy != "human" {
		t.Fatalf("human authorship after edit: %+v", n.Frontmatter)
	}
}

// TestMCPUpdateExtendedFields covers Part 2: max_sensitivity in the schema,
// scope/project/supersedes/sensitivity changes and encrypt:true / refused
// encrypt:false through skleroznik_update.
func TestMCPUpdateExtendedFields(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Encryption.Levels = []string{"restricted"}
	t.Cleanup(func() { lock.ClearKey() })

	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_add", map[string]any{
		"title": "Гибкая заметка", "scope": "recipes", "body": "Тело гибкой заметки для расширения правок.",
	}, "")
	if isErr {
		t.Fatalf("add: %s", text)
	}

	// encrypt:false (decryption) is refused outright on a plain note: the
	// removal of at-rest encryption is a UI-only operation. (On an encrypted
	// note the LLM gate refuses even earlier — this checks the explicit rule.)
	isErr, text = mcpCallWithClient(t, s, 2, "skleroznik_update", map[string]any{
		"id": "gibkaya-zametka", "encrypt": false,
	}, "")
	if !isErr || !strings.Contains(text, "forbidden") {
		t.Fatalf("encrypt:false: %v, %q", isErr, text)
	}

	// scope/project move: the file relocates to the new scope directory.
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_update", map[string]any{
		"id": "gibkaya-zametka", "scope": "projects", "project": "crm", "supersedes": []string{"staryy-recept"},
		"max_sensitivity": "restricted",
	}, "")
	if isErr {
		t.Fatalf("update scope/project: %s", text)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "gibkaya-zametka.md")); err != nil {
		t.Fatalf("file not moved: %v", err)
	}
	n := decode[domain.Note](t, request(t, s, "GET", "/api/note?id=gibkaya-zametka&max_sensitivity=restricted", "", 200))
	if n.Scope != "projects" || n.Project != "crm" || len(n.Supersedes) != 1 || n.Supersedes[0] != "staryy-recept" {
		t.Fatalf("scope/project/supersedes: %+v", n.Frontmatter)
	}

	// Sensitivity raise to a level the storage encrypts at rest, session closed:
	// the body must be envelope-sealed (enc:v3), llm_access off, metadata-only reply.
	if _, err := vault.EnsureKeyPair(s.store.VaultDir(), "пароль-сессии"); err != nil {
		t.Fatal(err)
	}
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_update", map[string]any{
		"id": "gibkaya-zametka", "sensitivity": "restricted", "max_sensitivity": "restricted",
	}, "")
	if isErr {
		t.Fatalf("sensitivity raise: %s", text)
	}
	m := decodeMCPMap(t, text)
	if m["body_encrypted"] != true {
		t.Fatalf("expected metadata-only encrypted reply: %s", text)
	}
	raw, err := os.ReadFile(filepath.Join(s.cfg.Storage.Root, "03_projects", "crm", "gibkaya-zametka.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "enc:v3:") || strings.Contains(string(raw), "Тело гибкой заметки") {
		t.Fatalf("body not envelope-sealed on disk: %.80s", raw)
	}
	n = decode[domain.Note](t, request(t, s, "GET", "/api/note?id=gibkaya-zametka&max_sensitivity=restricted", "", 200))
	if n.LLMAccess {
		t.Fatal("llm_access must be off after sealing")
	}

	// Sensitivity above the caller's ceiling is refused.
	isErr, text = mcpCallWithClient(t, s, 5, "skleroznik_update", map[string]any{
		"id": "gibkaya-zametka", "sensitivity": "restricted", "max_sensitivity": "public",
	}, "")
	if !isErr || !strings.Contains(text, "Access denied") {
		t.Fatalf("sensitivity above ceiling: %v, %q", isErr, text)
	}
}

// TestMCPUpdateEncryptTrue checks encrypt:true on a plain note: one-way
// envelope, session grant revoked, metadata-only answer.
func TestMCPUpdateEncryptTrue(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	t.Cleanup(func() { lock.ClearKey() })

	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_add", map[string]any{
		"title": "Печатная заметка", "scope": "recipes", "body": "Тело печатной заметки для запечатывания.",
	}, "")
	if isErr {
		t.Fatalf("add: %s", text)
	}
	if _, err := vault.EnsureKeyPair(s.store.VaultDir(), "пароль-сессии"); err != nil {
		t.Fatal(err)
	}
	// Grant a session LLM access so we can watch it be revoked by the seal.
	request(t, s, "POST", "/api/session-llm", `{"id":"pechatnaya-zametka","allowed":true}`, 200)

	isErr, text = mcpCallWithClient(t, s, 2, "skleroznik_update", map[string]any{
		"id": "pechatnaya-zametka", "encrypt": true, "max_sensitivity": "restricted",
	}, "")
	if isErr {
		t.Fatalf("encrypt:true: %s", text)
	}
	m := decodeMCPMap(t, text)
	if m["body_encrypted"] != true || m["llm_access"] != false {
		t.Fatalf("encrypt:true reply: %s", text)
	}
	// The sealed body is closed to the agent: skleroznik_get must scrub it
	// (the session grant the seal revoked would otherwise have revealed it).
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_get", map[string]any{
		"id": "pechatnaya-zametka", "max_sensitivity": "restricted",
	}, "")
	if isErr || !strings.Contains(text, "access_hint") || strings.Contains(text, "запечатывания") {
		t.Fatalf("get after seal: %v, %s", isErr, text)
	}
}

// TestReadStatsTracking covers the note_stats wiring: UI and MCP reads count
// only when the body was actually delivered, notrack=1 skips service rereads,
// edits bump edit_count, and a full purge drops the stats.
func TestReadStatsTracking(t *testing.T) {
	// Stats travel as extra JSON fields on top of domain.Note.
	type noteResp struct {
		domain.Note
		ReadCount  int    `json:"read_count"`
		UIReads    int    `json:"ui_reads"`
		MCPReads   int    `json:"mcp_reads"`
		EditCount  int    `json:"edit_count"`
		LastReadAt string `json:"last_read_at"`
		LastReadBy string `json:"last_read_by"`
	}
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	t.Cleanup(func() { lock.ClearKey() })

	postNote(t, s, "stat-note", "", "public")

	// UI read via GET /api/note counts; the response carries the stats.
	decode[noteResp](t, request(t, s, "GET", "/api/note?id=stat-note", "", 200))
	decode[noteResp](t, request(t, s, "GET", "/api/note?id=stat-note", "", 200))
	// The ?notrack=1 reread must not bump the counter.
	got := decode[noteResp](t, request(t, s, "GET", "/api/note?id=stat-note&notrack=1", "", 200))
	if got.ReadCount != 2 || got.UIReads != 2 || got.MCPReads != 0 {
		t.Fatalf("ui reads: %d/%d/%d", got.ReadCount, got.UIReads, got.MCPReads)
	}
	if got.LastReadBy != "human" || got.LastReadAt == "" {
		t.Fatalf("last read: %+v", got.Note.Frontmatter)
	}

	// An agent read through skleroznik_get counts as an MCP read (the note is
	// plain, so locking does not scrub it — a delivered body is a read).
	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_get", map[string]any{"id": "stat-note"}, "zcode")
	if isErr {
		t.Fatalf("mcp get: %s", text)
	}
	got = decode[noteResp](t, request(t, s, "GET", "/api/note?id=stat-note&notrack=1", "", 200))
	if got.ReadCount != 3 || got.MCPReads != 1 {
		t.Fatalf("mcp read must count exactly once: %d/%d", got.ReadCount, got.MCPReads)
	}

	// A scrubbed answer (encrypted note closed to the LLM) must NOT count.
	if _, err := vault.EnsureKeyPair(s.store.VaultDir(), "пароль-сессии"); err != nil {
		t.Fatal(err)
	}
	isErr, text = mcpCallWithClient(t, s, 2, "skleroznik_add", map[string]any{
		"title": "Запертая стат", "scope": "recipes", "body": "Тело запертой заметки о статистике чтений.", "encrypt": true,
	}, "")
	if isErr {
		t.Fatalf("encrypted add: %s", text)
	}
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_get", map[string]any{"id": "zapertaya-stat", "max_sensitivity": "restricted"}, "zcode")
	if isErr || !strings.Contains(text, "access_hint") || strings.Contains(text, "запертой заметки") {
		t.Fatalf("expected scrubbed hint, got: %v, %s", isErr, text)
	}
	sealed := decode[noteResp](t, request(t, s, "GET", "/api/note?id=zapertaya-stat&notrack=1&max_sensitivity=restricted", "", 200))
	if sealed.ReadCount != 0 || sealed.UIReads != 0 || sealed.MCPReads != 0 {
		t.Fatalf("scrubbed answer must not count a read: %+v", sealed.Note.Frontmatter)
	}

	// Open session, closed LLM gate: the body decrypts (BodyLocked=false) but
	// the gate still scrubs it — the agent receives only the access_hint and
	// must NOT be credited with a read.
	request(t, s, "POST", "/api/unlock", `{"password":"пароль-сессии"}`, 200)
	isErr, text = mcpCallWithClient(t, s, 4, "skleroznik_get", map[string]any{"id": "zapertaya-stat", "max_sensitivity": "restricted"}, "zcode")
	if isErr || !strings.Contains(text, "access_hint") || strings.Contains(text, "запертой заметки") {
		t.Fatalf("expected scrubbed hint on open session, got: %v, %s", isErr, text)
	}
	sealed = decode[noteResp](t, request(t, s, "GET", "/api/note?id=zapertaya-stat&notrack=1&max_sensitivity=restricted", "", 200))
	if sealed.ReadCount != 0 || sealed.MCPReads != 0 {
		t.Fatalf("open session + closed gate must not count a read: %+v", sealed.Note.Frontmatter)
	}
	request(t, s, "POST", "/api/lock", "", 204)

	// Edits: UI POST on an existing note and mcpUpdate both bump edit_count.
	payload := map[string]any{"id": "stat-note", "title": "Установка и конфигурирование Antigravity CLI", "scope": "projects", "body": "Обновлённое тело инструкции, достаточно длинное."}
	raw, _ := json.Marshal(payload)
	decode[noteResp](t, request(t, s, "POST", "/api/note", string(raw), 200))
	isErr, _ = mcpCallWithClient(t, s, 3, "skleroznik_update", map[string]any{"id": "stat-note", "body": "Обновлённое тело инструкции, вторая правка агента."}, "")
	if isErr {
		t.Fatal("mcp update failed")
	}
	got = decode[noteResp](t, request(t, s, "GET", "/api/note?id=stat-note&notrack=1", "", 200))
	if got.EditCount != 2 {
		t.Fatalf("edit_count: %d", got.EditCount)
	}

	// The tree carries the stats for feed sorting.
	var tree []map[string]any
	if err := json.Unmarshal(request(t, s, "GET", "/api/tree", "", 200).Body.Bytes(), &tree); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, item := range tree {
		if item["id"] == "stat-note" {
			found = true
			if item["read_count"].(float64) != 3 || item["edit_count"].(float64) != 2 {
				t.Fatalf("tree stats: %v", item)
			}
		}
	}
	if !found {
		t.Fatal("note missing from tree")
	}

	// A full purge (UI delete for good) drops the stats row entirely — check
	// via the index (the note file itself is gone, so the note 404s).
	request(t, s, "POST", "/api/delete", `{"id":"stat-note","purge":true,"max_sensitivity":"restricted"}`, 200)
	if st := s.idx.GetStats("stat-note"); st.ReadCount != 0 || st.EditCount != 0 {
		t.Fatalf("purge must drop stats: %+v", st)
	}
}

// TestAuditRotationAndSearchSpam covers the audit journal cap: rotation to
// audit.jsonl.1 (no third file), tail stitching across both files in
// /api/audit, and that ordinary confidential MCP searches do not flood the log.
func TestAuditRotationAndSearchSpam(t *testing.T) {
	s := newTestServer(t)
	path, err := auditPath()
	if err != nil {
		t.Fatal(err)
	}

	// A pre-rotated file with older records; the active file starts small.
	rec := func(n int) string {
		b, _ := json.Marshal(map[string]any{
			"ts": "2026-01-01T00:00:00Z", "actor": "ui", "action": "read",
			"note_id": fmt.Sprintf("old-%03d", n), "sensitivity": "restricted",
		})
		return string(b)
	}
	var oldLines []string
	for i := 0; i < 3; i++ {
		oldLines = append(oldLines, rec(i))
	}
	if err := os.WriteFile(path+".1", []byte(strings.Join(oldLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fill the active file past auditMaxBytes so the next audit write rotates.
	var big []string
	pad := strings.Repeat("x", 120)
	for i := 0; len(strings.Join(big, "\n")) < int(auditMaxBytes); i++ {
		b, _ := json.Marshal(map[string]any{
			"ts": "2026-01-02T00:00:00Z", "actor": "ui", "action": "read",
			"note_id": fmt.Sprintf("big-%03d", i), "sensitivity": "restricted",
			"extra": pad,
		})
		big = append(big, string(b))
	}
	if err := os.WriteFile(path, []byte(strings.Join(big, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// One more write must rotate: .1 is overwritten, no .2 ever appears.
	s.audit("ui", "read", "fresh-note", "restricted")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("active file missing after rotation: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() >= auditMaxBytes {
		t.Fatalf("active file not fresh: %+v, %v", fi, err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated file missing: %v", err)
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Fatal("a third audit file must never be created")
	}

	// /api/audit stitches the .1 tail: fresh record + rotated tail, capped by
	// the limit, with the overall on-disk count in "total".
	resp := decode[struct {
		Total int              `json:"total"`
		Rows  []map[string]any `json:"rows"`
	}](t, request(t, s, "GET", "/api/audit?limit=2", "", 200))
	if len(resp.Rows) != 2 {
		t.Fatalf("rows: %d", len(resp.Rows))
	}
	if resp.Rows[1]["note_id"] != "fresh-note" {
		t.Fatalf("newest record must come last: %+v", resp.Rows[1])
	}
	if resp.Total != len(big)+1 {
		t.Fatalf("total=%d, want %d (rotation overwrote the previous .1)", resp.Total, len(big)+1)
	}

	// Ordinary confidential searches must not spam the log…
	postNote(t, s, "spam-note", "", "public")
	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_search", map[string]any{"query": "smoke"}, "zcode")
	if isErr {
		t.Fatalf("search: %s", text)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"action":"search"`) {
		t.Fatal("confidential search must not be logged")
	}
	// …while a restricted search stays visible — with the calling client.
	isErr, text = mcpCallWithClient(t, s, 2, "skleroznik_search", map[string]any{"query": "smoke", "max_sensitivity": "restricted"}, "zcode")
	if isErr {
		t.Fatalf("restricted search: %s", text)
	}
	if raw, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"action":"search","actor":"mcp","client":"zcode"`) {
		t.Fatal("restricted search must be logged with the client")
	}

	// Agent delete is a mutation: logged with note_id and the client even
	// though no model was reported.
	isErr, text = mcpCallWithClient(t, s, 3, "skleroznik_delete", map[string]any{"id": "spam-note"}, "zcode")
	if isErr {
		t.Fatalf("delete: %s", text)
	}
	if raw, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"action":"delete","actor":"mcp","client":"zcode","note_id":"spam-note"`) {
		t.Fatal("agent delete must be logged with note_id and client")
	}
}

// TestConfigEndpoints covers the web config editor API: GET returns the file
// path plus raw and structured views; POST saves a valid patch atomically and
// rejects invalid YAML / invalid regex with 400 without touching the file.
func TestConfigEndpoints(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)

	// Give the in-memory config a real file on disk to save into.
	path := filepath.Join(t.TempDir(), "skleroznik.yaml")
	raw, err := yaml.Marshal(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s.cfg.SourcePath = path

	type cfgResp struct {
		Path               string `json:"path"`
		RawYAML            string `json:"raw_yaml"`
		MaxHistoryDepth    int    `json:"max_history_depth"`
		AutoReindexOnStart bool   `json:"auto_reindex_on_start"`
		StorageRoot        string `json:"storage_root"`
		ForbiddenPatterns  []struct {
			Pattern string `json:"pattern"`
			Message string `json:"message"`
		} `json:"forbidden_patterns"`
	}
	got := decode[cfgResp](t, request(t, s, "GET", "/api/config", "", 200))
	if got.Path != path || got.RawYAML == "" || got.MaxHistoryDepth <= 0 || got.StorageRoot == "" {
		t.Fatalf("GET /api/config: %+v", got)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Valid form patch: saved, file updated, restart required.
	depth := 77
	payload, _ := json.Marshal(map[string]any{"mode": "form", "max_history_depth": depth, "auto_reindex_on_start": false})
	saved := decode[map[string]any](t, request(t, s, "POST", "/api/config", string(payload), 200))
	if saved["saved"] != true || saved["restart_required"] != true {
		t.Fatalf("save response: %v", saved)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), "max_history_depth: 77") {
		t.Fatalf("patch not saved: %s", after)
	}

	// Invalid YAML: 400, file untouched.
	request(t, s, "POST", "/api/config", `{"raw_yaml":"storage: [broken"}`, 400)
	if b, _ := os.ReadFile(path); string(b) != string(after) {
		t.Fatal("failed save must not corrupt the file")
	}

	// Invalid regex in forbidden_patterns: 400, file untouched.
	bad, _ := json.Marshal(map[string]any{
		"mode": "form",
		"forbidden_patterns": []map[string]string{
			{"pattern": "(?i)[unclosed", "message": "oops"},
		},
	})
	request(t, s, "POST", "/api/config", string(bad), 400)
	if b, _ := os.ReadFile(path); string(b) != string(after) {
		t.Fatal("failed save must not corrupt the file")
	}

	// Valid full YAML replacement round-trips through validation; comments
	// in the raw text survive (the text is written back as-is).
	full := string(before) + "\n# edited via the UI\n"
	request(t, s, "POST", "/api/config", `{"raw_yaml":`+strconv.Quote(full)+`}`, 200)
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "# edited via the UI") {
		t.Fatal("raw yaml not saved")
	}

	// A blank forbidden pattern would compile — and match every text,
	// blocking promotion of every note forever. Must be rejected.
	blank, _ := json.Marshal(map[string]any{
		"mode": "form",
		"forbidden_patterns": []map[string]string{
			{"pattern": "  ", "message": "blank"},
		},
	})
	request(t, s, "POST", "/api/config", string(blank), 400)

	// A form save must not expand ~/ paths: the file keeps its relative
	// notation, so the YAML tab and the file stay in sync.
	if err := os.WriteFile(path, []byte("storage:\n  root: \"~/agents-kb\"\n  max_history_depth: 30\nindex:\n  db_path: \"~/cache/sklr.db\"\n  auto_reindex_on_start: true\nsensitivities:\n  - {name: public, weight: 1}\n  - {name: internal, weight: 2}\n  - {name: confidential, weight: 3}\n  - {name: restricted, weight: 4}\nscopes:\n  recipes:\n    path: 02_recipes\n    default_sensitivity: internal\n    allowed_sensitivities: [public, internal, confidential]\n    allow_projects: true\nschema:\n  allowed_statuses: [draft, verified, deprecated]\nverifier:\n  forbidden_patterns:\n    - {pattern: \"(?i)xxx\", message: m}\nencryption:\n  levels: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tilde, _ := json.Marshal(map[string]any{"mode": "form", "max_history_depth": 44})
	request(t, s, "POST", "/api/config", string(tilde), 200)
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "~/agents-kb") || !strings.Contains(string(b), "max_history_depth: 44") {
		t.Fatalf("form save must keep ~ paths and patch only form fields:\n%s", b)
	}

	// Removing every forbidden pattern saves a valid empty list (not a null
	// that would vanish on the next patch).
	if err := os.WriteFile(path, []byte("storage:\n  root: \"~/agents-kb\"\nindex:\n  db_path: \"~/cache/sklr.db\"\nscopes:\n  recipes:\n    path: 02_recipes\n    default_sensitivity: internal\n    allowed_sensitivities: [public, internal]\nverifier:\n  forbidden_patterns:\n    - {pattern: \"(?i)xxx\", message: m}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty, _ := json.Marshal(map[string]any{"mode": "form", "forbidden_patterns": []map[string]string{}})
	request(t, s, "POST", "/api/config", string(empty), 200)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "forbidden_patterns: []") || strings.Contains(string(b), "(?i)xxx") {
		t.Fatalf("empty forbidden_patterns must be saved as []:\n%s", b)
	}
	if _, err := config.ParseBytes(b); err != nil {
		t.Fatalf("saved config with empty patterns must load: %v", err)
	}
}

// TestCustomScopeServer runs the whole surface against a config whose scopes
// have nothing in common with the historical system/recipes/projects/restricted
// set: /api/meta advertises default_scope, an MCP add without a scope lands in
// the default scope, and tools/list describes the real scope keys.
func TestCustomScopeServer(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	s := newTestServer(t)
	s.cfg.Scopes = map[string]config.ScopeConfig{
		"work": {
			Path:                 "20_work",
			DefaultSensitivity:   "internal",
			AllowedSensitivities: []string{"public", "internal"},
			AllowProjects:        true,
		},
		"notes": {
			Path:                 "10_notes",
			DefaultSensitivity:   "internal",
			AllowedSensitivities: []string{"public", "internal"},
		},
	}
	// Revalidate so the private sensitivity-weights cache matches the swapped scopes.
	if err := s.cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	meta := decode[map[string]any](t, request(t, s, "GET", "/api/meta", "", 200))
	if meta["default_scope"] != "notes" {
		t.Fatalf("default_scope: %v", meta["default_scope"])
	}
	if _, ok := meta["scopes"].(map[string]any)["work"]; !ok {
		t.Fatalf("custom scopes missing from meta: %v", meta["scopes"])
	}

	isErr, text := mcpCallWithClient(t, s, 1, "skleroznik_add", map[string]any{
		"title": "Заметка без scope", "body": "Коротко: попала в default_scope.",
	}, "")
	if isErr {
		t.Fatalf("mcp add: %s", text)
	}
	note, err := s.store.GetByID("zametka-bez-scope")
	if err != nil {
		t.Fatalf("note not found: %v", err)
	}
	if note.Scope != "notes" {
		t.Fatalf("scope = %q, want notes (the config has no recipes)", note.Scope)
	}

	raw := request(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 200).Body.String()
	if !strings.Contains(raw, "notes, work") {
		t.Fatal("tools/list must advertise the real scope keys from the config")
	}
	if strings.Contains(raw, "system, recipes, projects") {
		t.Fatal("tools/list must not hardcode the historical scope set")
	}
}
