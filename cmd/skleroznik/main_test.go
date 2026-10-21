package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
	"skleroznik/internal/verifier"
)

func captureIO(t *testing.T, input string, fn func()) []byte {
	t.Helper()
	in, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if _, err := in.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, w
	defer func() { os.Stdin, os.Stdout = stdin, stdout; _ = w.Close() }()
	type readResult struct {
		data []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() { data, err := io.ReadAll(r); done <- readResult{data, err} }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil {
		t.Fatal(result.err)
	}
	return result.data
}
func decodeOutput[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return result
}

func TestCLICommands(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	ver := verifier.New(cfg, idx)
	for _, project := range []string{"crm", "erp"} {
		for _, sens := range []string{"public", "internal", "confidential", "restricted"} {
			captureIO(t, "", func() {
				runAdd(store, idx, ver, []string{"--id", project + "-" + sens, "--title", "Установка и конфигурирование Antigravity CLI", "--scope", "projects", "--project", project, "--sensitivity", sens, "--body", "Подробная инструкция по настройке программы.", "--json"})
			})
		}
	}
	for _, tt := range []struct {
		args    []string
		count   int
		project string
	}{
		{[]string{"как настроить антигравити", "--project", "crm", "--json"}, 3, "crm"},
		{[]string{"--project", "all", "как настроить антигравити", "--json"}, 6, ""},
		{[]string{"как настроить антигравити", "--json", "--max-sensitivity", "restricted"}, 8, ""},
		{[]string{"--max-sensitivity=public", "как настроить антигравити", "--project=crm", "--json"}, 1, "crm"},
	} {
		raw := captureIO(t, "", func() { runSearch(idx, tt.args) })
		got := decodeOutput[[]domain.SearchResult](t, raw)
		if len(got) != tt.count {
			t.Fatalf("search %v: %d results, want %d", tt.args, len(got), tt.count)
		}
		for _, n := range got {
			if tt.project != "" && n.Project != tt.project {
				t.Fatal(n)
			}
		}
	}
	got := decodeOutput[domain.Note](t, captureIO(t, "", func() { runGet(cfg, store, []string{"crm-restricted", "--json", "--max-sensitivity", "restricted"}) }))
	if got.Sensitivity != "restricted" || got.Body == "" {
		t.Fatal(got)
	}
	projects := decodeOutput[[]string](t, captureIO(t, "", func() { runProjects(idx, []string{"--json"}) }))
	if !reflect.DeepEqual(projects, []string{"crm", "erp"}) {
		t.Fatal(projects)
	}
	reports := decodeOutput[[]verifier.Report](t, captureIO(t, "", func() { runVerify(store, idx, ver, []string{"crm-internal", "--json"}) }))
	if len(reports) != 1 || reports[0].PromotedStatus != "verified" {
		t.Fatal(reports)
	}
	verified, err := store.GetByID("crm-internal")
	if err != nil || verified.VerifiedHash != verified.ContentHash() {
		t.Fatalf("persisted verification: %+v, %v", verified, err)
	}
	if err := store.Delete("erp-restricted"); err != nil {
		t.Fatal(err)
	}
	result := decodeOutput[map[string]any](t, captureIO(t, "", func() { runReindex(store, idx, []string{"--json"}) }))
	if result["indexed_count"] != float64(7) {
		t.Fatal(result)
	}
	doctor := decodeOutput[map[string]any](t, captureIO(t, "", func() { runDoctor(cfg, store, idx, []string{"--json"}) }))
	if doctor["healthy"] != true || doctor["files_on_disk"] != float64(7) || doctor["notes_in_index"] != float64(7) {
		t.Fatal(doctor)
	}
	// Exercise the human-readable commands as well as their JSON contract.
	text := captureIO(t, "", func() {
		runSearch(idx, []string{"antigravity", "--project", "crm"})
		runGet(cfg, store, []string{"crm-public"})
		runProjects(idx, nil)
		runDoctor(cfg, store, idx, nil)
		runReindex(store, idx, nil)
	})
	if !bytes.Contains(text, []byte("Antigravity")) || !bytes.Contains(text, []byte("Статус:          OK")) {
		t.Fatal(string(text))
	}
}

func TestAddFileAndStdinExplicitOverrides(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	ver := verifier.New(cfg, idx)
	markdown := "---\nid: imported\ntitle: Импорт\nscope: projects\nproject: crm\nsensitivity: internal\nstatus: verified\ntags: [original]\n---\nДостаточно подробная инструкция из файла."
	path := filepath.Join(t.TempDir(), "note.md")
	if err := os.WriteFile(path, []byte(markdown), 0o600); err != nil {
		t.Fatal(err)
	}
	got := decodeOutput[domain.Note](t, captureIO(t, "", func() {
		runAdd(store, idx, ver, []string{"--file", path, "--scope", "recipes", "--status", "draft", "--project=", "--tags=", "--json"})
	}))
	if got.Scope != "recipes" || got.Status != "draft" || got.Project != "" || len(got.Tags) != 0 {
		t.Fatalf("explicit default flags did not override frontmatter: %+v", got)
	}
	got = decodeOutput[domain.Note](t, captureIO(t, markdown, func() { runAdd(store, idx, ver, []string{"--json"}) }))
	if got.Scope != "projects" || got.Project != "crm" || got.Status != "verified" {
		t.Fatalf("implicit defaults overwrote frontmatter: %+v", got)
	}
	got = decodeOutput[domain.Note](t, captureIO(t, "A plain Markdown body from stdin.", func() { runAdd(store, idx, ver, []string{"--title", "Plain", "--json"}) }))
	if got.ID != "plain" || !strings.Contains(got.Body, "stdin") {
		t.Fatal(got)
	}
	got = decodeOutput[domain.Note](t, captureIO(t, "", func() {
		runAdd(store, idx, ver, []string{"--title", "Unsafe", "--status", "verified", "--body", "sudo apt-get install example", "--json"})
	}))
	if got.Status != "draft" || len(got.VerificationNotes) == 0 {
		t.Fatalf("static check bypassed: %+v", got)
	}
}

func TestMCPToolsAndAccess(t *testing.T) {
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	ver := verifier.New(cfg, idx)
	var input strings.Builder
	requests := []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize"},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
	}
	tool := func(id int, name string, args map[string]any) {
		requests = append(requests, map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	}
	tool(3, "skleroznik_add", map[string]any{"title": "Antigravity", "scope": "projects", "project": "crm", "sensitivity": "restricted", "tags": []string{"cli"}, "aliases": []string{"антигравити"}, "body": "Достаточно подробная инструкция по настройке."})
	tool(4, "skleroznik_get", map[string]any{"id": "antigravity"})
	tool(5, "skleroznik_get", map[string]any{"id": "antigravity", "max_sensitivity": "restricted"})
	tool(6, "skleroznik_search", map[string]any{"query": "антигравити", "project": "crm"})
	tool(7, "skleroznik_search", map[string]any{"query": "антигравити", "project": "crm", "max_sensitivity": "restricted"})
	tool(8, "unknown_tool", nil)
	requests = append(requests, map[string]any{"jsonrpc": "2.0", "id": 9, "method": "unknown/method"})
	for _, r := range requests {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		input.Write(raw)
		input.WriteByte('\n')
	}
	input.WriteString("{broken json\n")
	raw := captureIO(t, input.String(), func() { runMCP(cfg, store, idx, ver) })
	type response struct {
		ID     *int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			Tools           []any  `json:"tools"`
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	responses := make(map[int]response)
	d := json.NewDecoder(bytes.NewReader(raw))
	count := 0
	for {
		var r response
		err := d.Decode(&r)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("invalid MCP output %s: %v", raw, err)
		}
		count++
		if r.ID == nil {
			if r.Error == nil || r.Error.Code != -32700 {
				t.Fatalf("invalid parse error: %+v", r)
			}
			continue
		}
		responses[*r.ID] = r
	}
	if count != 10 || responses[1].Result.ProtocolVersion == "" || len(responses[2].Result.Tools) != 3 {
		t.Fatalf("MCP replies: %s", raw)
	}
	if !responses[4].Result.IsError || responses[5].Result.IsError || !responses[8].Result.IsError || responses[9].Error == nil || responses[9].Error.Code != -32601 {
		t.Fatalf("MCP access/errors: %s", raw)
	}
	for id, want := range map[int]int{6: 0, 7: 1} {
		r := responses[id]
		if len(r.Result.Content) != 1 {
			t.Fatal(r)
		}
		got := decodeOutput[[]domain.SearchResult](t, []byte(r.Result.Content[0].Text))
		if len(got) != want {
			t.Fatalf("MCP search %d: %+v", id, got)
		}
	}
}

// Fatal CLI paths run in a subprocess so os.Exit cannot terminate the test runner.
func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("SKLEROZNIK_TEST_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"skleroznik"}, os.Args[i+1:]...)
			main()
			os.Exit(0)
		}
	}
	os.Exit(2)
}
func writeCLIConfig(t *testing.T, cfg *config.Config) string {
	t.Helper()
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
func cliProcess(t *testing.T, path string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "SKLEROZNIK_TEST_HELPER=1", "SKLEROZNIK_CONFIG="+path, "GORACE=atexit_sleep_ms=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = strings.NewReader("")
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("CLI hung: %v", args)
	}
	return stdout.String(), stderr.String(), err
}

func TestCLIEntryPointAndAutomaticReindex(t *testing.T) {
	cfg := testutil.Config(t)
	path := writeCLIConfig(t, cfg)
	stdout, stderr, err := cliProcess(t, path, "add", "--id", "one", "--title", "Установка и конфигурирование Antigravity CLI", "--scope", "projects", "--project", "crm", "--sensitivity", "restricted", "--body", "Подробная инструкция по настройке программы.", "--json")
	if err != nil {
		t.Fatalf("add: %s, %v", stderr, err)
	}
	added := decodeOutput[domain.Note](t, []byte(stdout))
	for _, args := range [][]string{{"get", "one", "--json"}, {"get", "one", "--max-sensitivity", "unknown"}, {"unknown"}} {
		if _, stderr, err := cliProcess(t, path, args...); err == nil || stderr == "" {
			t.Fatalf("expected CLI failure for %v: %v, %q", args, err, stderr)
		}
	}
	// The existing index is nonempty; automatic reindexing must still notice disk edits.
	store := storage.NewFileStore(cfg)
	added.Title = "Обновленная инструкция Antigravity"
	added.Sensitivity = "public"
	if err := store.Save(&added); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = cliProcess(t, path, "search", "Обновленная", "--project", "crm", "--json")
	if err != nil {
		t.Fatalf("auto reindex: %s, %v", stderr, err)
	}
	got := decodeOutput[[]domain.SearchResult](t, []byte(stdout))
	if len(got) != 1 || got[0].ID != "one" {
		t.Fatalf("stale automatic index: %s", stdout)
	}
	if err := store.Delete("one"); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = cliProcess(t, path, "search", "--json")
	if err != nil {
		t.Fatalf("reindex empty: %s, %v", stderr, err)
	}
	if got := decodeOutput[[]domain.SearchResult](t, []byte(stdout)); len(got) != 0 {
		t.Fatal(got)
	}
	stdout, stderr, err = cliProcess(t, filepath.Join(t.TempDir(), "absent"), "--help")
	if err != nil || !strings.Contains(stdout, "Склерозник") {
		t.Fatalf("help requires config: %s %s, %v", stdout, stderr, err)
	}
}

func TestParsing(t *testing.T) {
	pos, flags := splitPositionalAndFlags([]string{"как настроить", "--project", "crm", "антигравити", "--json", "--limit=5"})
	if !reflect.DeepEqual(pos, []string{"как настроить", "антигравити"}) || !reflect.DeepEqual(flags, []string{"--project", "crm", "--json", "--limit=5"}) {
		t.Fatalf("pos=%v, flags=%v", pos, flags)
	}
	if got := splitCSV(" one, , два,three "); !reflect.DeepEqual(got, []string{"one", "два", "three"}) {
		t.Fatal(got)
	}
	if _, err := parseNoteInput([]byte("---\ntitle: [\n---\nbody")); err == nil {
		t.Fatal("corrupt frontmatter treated as plain text")
	}
	pos, flags = splitPositionalAndFlags([]string{"--json", "--", "--literal", "query"})
	if !reflect.DeepEqual(pos, []string{"--literal", "query"}) || !reflect.DeepEqual(flags, []string{"--json"}) {
		t.Fatalf("end of flags: %v, %v", pos, flags)
	}
}

func TestVerifyPendingPromotionAndAll(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Verifier.Enabled = true
	cfg.Verifier.Endpoint = ":invalid endpoint"
	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	ver := verifier.New(cfg, idx)
	for _, tt := range []struct{ id, body string }{{"safe", "Подробная безопасная инструкция по настройке."}, {"unsafe", "sudo apt-get install example"}} {
		n := &domain.Note{Frontmatter: domain.Frontmatter{ID: tt.id, Title: "Инструкция", Scope: "recipes"}, Body: tt.body}
		if err := store.Save(n); err != nil {
			t.Fatal(err)
		}
		if err := idx.UpsertNote(n); err != nil {
			t.Fatal(err)
		}
		if err := idx.EnqueueVerify(n.ID, n.ContentHash()); err != nil {
			t.Fatal(err)
		}
	}
	reports := decodeOutput[[]verifier.Report](t, captureIO(t, "", func() { runVerify(store, idx, ver, []string{"--pending", "--json"}) }))
	if len(reports) != 2 {
		t.Fatal(reports)
	}
	for _, r := range reports {
		if r.PromotedStatus != "draft" {
			t.Fatalf("premature promotion: %+v", r)
		}
	}
	reports = decodeOutput[[]verifier.Report](t, captureIO(t, "", func() { runVerify(store, idx, ver, []string{"--pending", "--promote-if-static-ok", "--json"}) }))
	if len(reports) != 1 || reports[0].NoteID != "safe" || reports[0].PromotedStatus != "verified" {
		t.Fatalf("explicit promotion: %+v", reports)
	}
	text := captureIO(t, "", func() { runVerify(store, idx, ver, []string{"--all"}) })
	if !strings.Contains(string(text), "[unsafe] Статус: draft") || !strings.Contains(string(text), "[safe] Статус: verified") {
		t.Fatal(string(text))
	}
}

func TestCLIReindexDoesNotEraseIndexOnCorruptDisk(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Index.AutoReindexOnStart = false
	path := writeCLIConfig(t, cfg)
	stdout, stderr, err := cliProcess(t, path, "add", "--id", "one", "--title", "Original", "--body", "A sufficiently detailed note body.", "--json")
	if err != nil {
		t.Fatalf("add: %s, %v", stderr, err)
	}
	n := decodeOutput[domain.Note](t, []byte(stdout))
	if err := os.WriteFile(n.AbsPath, []byte("---\ntitle: [\n---\nbody"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := cliProcess(t, path, "reindex", "--json"); err == nil || stderr == "" {
		t.Fatalf("corrupt disk accepted: %q, %v", stderr, err)
	}
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	results, err := idx.Search(domain.SearchQuery{Query: "Original"})
	if err != nil || len(results) != 1 {
		t.Fatalf("original index lost: %+v, %v", results, err)
	}
}
