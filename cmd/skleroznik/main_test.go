package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/testutil"
	"skleroznik/internal/ui"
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

// TestMCPProxyPassthrough checks that `sklr mcp` is a stateless stdio proxy:
// JSON-RPC lines go to the daemon's /mcp endpoint and responses come back
// one-per-line; notifications produce no output.
func TestMCPProxyPassthrough(t *testing.T) {
	t.Setenv("SKLEROZNIK_CACHE_DIR", t.TempDir())
	cfg := testutil.Config(t)
	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	ver := verifier.New(cfg)
	srv := ui.NewServer(cfg, store, idx, ver)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	t.Setenv("SKLEROZNIK_DAEMON_URL", ts.URL)

	seed := `{"id":"seed","title":"Заметка для прокси","scope":"recipes","body":"Тело через прокси."}`
	res, err := http.Post(ts.URL+"/api/note", "application/json", strings.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("seed note: %s", res.Status)
	}
	res.Body.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"skleroznik_search","arguments":{"query":"прокси"}}}`,
	}, "\n") + "\n"

	out := strings.TrimSpace(string(captureIO(t, input, func() { runMCPProxy() })))
	if out == "" {
		t.Fatal("proxy produced no output")
	}
	var lines []map[string]any
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		lines = append(lines, m)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d: %s", len(lines), out)
	}
	init := lines[0]["result"].(map[string]any)
	if init["instructions"] == "" || init["serverInfo"].(map[string]any)["version"] != "2.0.0" {
		t.Fatalf("initialize: %v", lines[0])
	}
	tools := lines[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 8 {
		t.Fatalf("tools/list: %d tools", len(tools))
	}
	content := lines[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, "seed") {
		t.Fatalf("search through proxy failed: %s", content)
	}
}

// TestMCPProxyClientHeader checks the authorship passthrough: the proxy
// remembers params.clientInfo.name from the initialize handshake (with
// SKLEROZNIK_CLIENT as the fallback) and forwards it to the daemon as
// X-MCP-Client with every request, X-MCP-Model from SKLEROZNIK_MODEL.
func TestMCPProxyClientHeader(t *testing.T) {
	var mu sync.Mutex
	var gotClient, gotModel []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotClient = append(gotClient, r.Header.Get("X-MCP-Client"))
		gotModel = append(gotModel, r.Header.Get("X-MCP-Model"))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted) // notifications: no body expected
	}))
	defer ts.Close()
	t.Setenv("SKLEROZNIK_DAEMON_URL", ts.URL)
	t.Setenv("SKLEROZNIK_CLIENT", "fallback-cli")
	t.Setenv("SKLEROZNIK_MODEL", "test-model-1")

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"zcode"}}}`,
	}, "\n") + "\n"
	_ = captureIO(t, input, func() { runMCPProxy() })

	mu.Lock()
	defer mu.Unlock()
	if len(gotClient) != 2 {
		t.Fatalf("expected 2 proxied requests, got %d", len(gotClient))
	}
	if gotClient[0] != "fallback-cli" {
		t.Fatalf("first request must carry the env fallback client, got %q", gotClient[0])
	}
	if gotClient[1] != "zcode" {
		t.Fatalf("initialize must switch the client to clientInfo.name, got %q", gotClient[1])
	}
	for i, m := range gotModel {
		if m != "test-model-1" {
			t.Fatalf("request %d: X-MCP-Model=%q, want test-model-1", i, m)
		}
	}
}

// TestMCPProxyDaemonUnreachable checks the degraded mode: the proxy answers a
// proper JSON-RPC error instead of crashing when the daemon is down.
func TestMCPProxyDaemonUnreachable(t *testing.T) {
	t.Setenv("SKLEROZNIK_DAEMON_URL", "http://127.0.0.1:1") // nothing listens here
	input := `{"jsonrpc":"2.0","id":7,"method":"tools/list"}` + "\n"
	out := strings.TrimSpace(string(captureIO(t, input, func() { runMCPProxy() })))
	var resp struct {
		ID    any `json:"id"`
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("bad output %q: %v", out, err)
	}
	if resp.Error.Code != -32603 || !strings.Contains(resp.Error.Message, "daemon unreachable") {
		t.Fatalf("unexpected error response: %s", out)
	}
}
