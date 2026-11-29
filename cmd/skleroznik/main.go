package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	"skleroznik/internal/config"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/ui"
	"skleroznik/internal/verifier"
)

// sklr is a single-binary core daemon with two interfaces:
//   - web UI on 127.0.0.1:7860 for the human (notes, unlock/lock, encryption);
//   - MCP on /mcp (HTTP) for AI agents, plus a stateless stdio proxy (`sklr mcp`)
//     for MCP clients that spawn local processes.
//
// The session key lives only in the daemon's memory: daemon down = access gone.

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage()
		return
	}
	// The stdio proxy is stateless and holds no keys: it must run without any
	// config file or storage directory (MCP clients spawn it anywhere).
	if cmd == "mcp" {
		runMCPProxy()
		return
	}

	// First run on a fresh machine: write the embedded default config so the
	// daemon starts out of the box, no manual copying required.
	if created, err := config.EnsureDefaultConfig(); err != nil {
		fatalf("ошибка автосоздания конфигурации: %v", err)
	} else if created {
		fmt.Println("📝 Создан дефолтный skleroznik.yaml (см. ~/.agents/knowledge)")
	}
	cfg, err := config.Load("")
	if err != nil {
		fatalf("ошибка загрузки конфигурации: %v", err)
	}
	if err := cfg.EnsureDirectories(); err != nil {
		fatalf("ошибка создания директорий хранилища: %v", err)
	}

	switch cmd {
	case "daemon", "serve":
		runDaemon(cfg)
	default:
		fatalf("неизвестная команда %q (используйте 'sklr help')", cmd)
	}
}

func printUsage() {
	fmt.Println(`Склерозник (sklr) — демон с двумя интерфейсами: web-UI для человека и MCP для ИИ.
Ключ шифрования живёт только в памяти демона: демон остановлен — доступ закрыт.

Использование:
  sklr daemon [flags]  Запустить ядро: web-UI + HTTP-MCP (по умолчанию 127.0.0.1:7860)
  sklr mcp             stdio-прокси MCP к ядру (для MCP-клиентов, например ZCode)

Примеры:
  sklr daemon
  sklr mcp  # прописать в MCP-клиент как: command=<путь к sklr>, args=["mcp"]`)
}

func runDaemon(cfg *config.Config) {
	addr := flag.NewFlagSet("daemon", flag.ExitOnError)
	listen := addr.String("addr", config.DefaultListenAddr, "Адрес web-UI и HTTP-MCP")
	_ = addr.Parse(os.Args[2:])

	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		fatalf("ошибка открытия индекса SQLite: %v", err)
	}
	defer func() { _ = idx.Close() }()

	if cfg.Index.AutoReindexOnStart {
		notes, err := store.ScanAll()
		if err != nil {
			fatalf("ошибка чтения файлов для автоиндексации: %v", err)
		}
		if err := idx.ReindexAll(notes); err != nil {
			fatalf("ошибка автоиндексации: %v", err)
		}
	}

	ver := verifier.New(cfg)
	srv := ui.NewServer(cfg, store, idx, ver)
	srv.SetBaseURL(*listen) // deep links (?note=<id>) baked into MCP responses
	watcherDone := watchStorageChanges(cfg, store, idx)

	url := fmt.Sprintf("http://%s/", *listen)
	fmt.Printf("🧠 Склерозник daemon запущен!\n")
	fmt.Printf("🌐 Web-UI для человека (Ctrl+Click): \033]8;;%s\033\\%s\033]8;;\033\\\n", url, url)
	fmt.Printf("🤖 MCP для ИИ: %smcp\n", url)
	fmt.Printf("📁 Хранилище: %s\n", cfg.Storage.Root)

	// Graceful shutdown: SIGINT/SIGTERM stop the watcher, close the SQLite
	// index and exit cleanly instead of killing mid-write.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()
	err = httpSrv.ListenAndServe()
	stop()
	watcherDone()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatalf("ошибка веб-сервера: %v", err)
	}
}

// runMCPProxy pipes MCP JSON-RPC from stdin to the daemon's /mcp endpoint and
// writes responses back to stdout. It holds no key: every access decision is
// made by the daemon. It does remember the MCP client's identity from the
// initialize handshake (params.clientInfo.name) and forwards it with every
// request as X-MCP-Client, so the daemon can attribute note authorship — the
// model name may additionally be provided by the client via SKLEROZNIK_MODEL.
func runMCPProxy() {
	target := os.Getenv("SKLEROZNIK_DAEMON_URL")
	if target == "" {
		target = config.DefaultDaemonURL
	}
	target = strings.TrimRight(target, "/")
	client := &http.Client{Timeout: 30 * time.Second}
	// Identity of the MCP client (e.g. "zcode", "antigravity", "codex").
	mcpClient := strings.TrimSpace(os.Getenv("SKLEROZNIK_CLIENT"))
	mcpModel := strings.TrimSpace(os.Getenv("SKLEROZNIK_MODEL"))

	scanner := newStdinLineScanner()
	out := newStdoutWriter()
	for line := range scanner {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var req map[string]any
		_ = json.Unmarshal([]byte(line), &req) // best effort: keep the id for errors
		if name := pickClientInfoName(req); name != "" {
			mcpClient = name
		}
		httpReq, err := http.NewRequest(http.MethodPost, target+"/mcp", strings.NewReader(line))
		if err != nil {
			continue
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if mcpClient != "" {
			httpReq.Header.Set("X-MCP-Client", mcpClient)
		}
		if mcpModel != "" {
			httpReq.Header.Set("X-MCP-Model", mcpModel)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			// Notifications (no id) expect no response — stay silent.
			if req["id"] == nil {
				continue
			}
			out.writeJSON(req["id"], map[string]any{
				"jsonrpc": "2.0",
				"error":   map[string]any{"code": -32603, "message": "daemon unreachable: run 'sklr daemon' (systemctl --user start skleroznik.service)"},
			})
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		// Non-2xx answers must stay JSON-RPC: raw HTML/text would corrupt the
		// stdio stream the MCP client parses line by line.
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
			if req["id"] == nil {
				continue // notification: no response expected
			}
			out.writeJSON(req["id"], map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32603,
					"message": fmt.Sprintf("daemon returned HTTP %d", resp.StatusCode),
				},
			})
			continue
		}
		if resp.StatusCode == http.StatusAccepted || len(body) == 0 {
			continue // notification: no response body
		}
		out.print(body)
	}
}

// pickClientInfoName extracts params.clientInfo.name from an MCP request
// (only meaningful on the initialize handshake); "" when absent.
func pickClientInfoName(req map[string]any) string {
	if req == nil {
		return ""
	}
	if method, _ := req["method"].(string); method != "initialize" {
		return ""
	}
	params, ok := req["params"].(map[string]any)
	if !ok {
		return ""
	}
	info, ok := params["clientInfo"].(map[string]any)
	if !ok {
		return ""
	}
	name, _ := info["name"].(string)
	return strings.TrimSpace(name)
}

func newStdinLineScanner() <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		buf := make([]byte, 0, 64*1024)
		chunk := make([]byte, 32*1024)
		for {
			n, err := os.Stdin.Read(chunk)
			if n > 0 {
				buf = append(buf, chunk[:n]...)
				for {
					idx := bytes.IndexByte(buf, '\n')
					if idx < 0 {
						break
					}
					lines <- string(buf[:idx])
					buf = buf[idx+1:]
				}
			}
			if err != nil {
				if len(buf) > 0 {
					lines <- string(buf)
				}
				return
			}
		}
	}()
	return lines
}

type stdoutWriter struct{ enc *json.Encoder }

func newStdoutWriter() *stdoutWriter {
	enc := json.NewEncoder(os.Stdout)
	return &stdoutWriter{enc: enc}
}

func (w *stdoutWriter) print(raw []byte) {
	_, _ = os.Stdout.Write(raw)
	_, _ = os.Stdout.Write([]byte("\n"))
}

func (w *stdoutWriter) writeJSON(id any, payload map[string]any) {
	if id != nil {
		payload["id"] = id
	}
	_ = w.enc.Encode(payload)
}

// watchStorageChanges keeps the FTS index in sync with external .md edits
// (fsnotify, debounced 1s full rescan) without a daemon restart. It reacts
// only to .md files and directories, skips the daemon's own atomic-write temp
// files, and starts watching directories created after startup. The returned
// func stops the loop (closing the watcher from outside — the loop only exits
// on closed channels or the stop signal), cancels any pending rescan and
// blocks until it has exited, so shutdown cannot deadlock.
func watchStorageChanges(cfg *config.Config, store *storage.FileStore, idx *index.Index) func() {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fsnotify: %v\n", err)
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	var mu sync.Mutex
	var timer *time.Timer
	var stopping bool          // set by the cleanup before waiting; blocks new schedules
	var pending sync.WaitGroup // rescans already handed to time.AfterFunc
	go func() {
		defer watcher.Close()
		defer close(done)
		rescan := func() {
			defer pending.Done()
			notes, err := store.ScanAll()
			if err != nil {
				return
			}
			_ = idx.ReindexAll(notes)
		}
		for {
			select {
			case <-stop:
				return
			case ev, ok := <-watcher.Events:
				if !ok {
					return
				}
				// Own atomic-write leftovers and non-.md churn never matter.
				if strings.HasPrefix(filepath.Base(ev.Name), ".tmp-skleroznik-") {
					continue
				}
				dirCreate := false
				if ev.Has(fsnotify.Create) {
					if info, ierr := os.Stat(ev.Name); ierr == nil && info.IsDir() && !strings.HasPrefix(filepath.Base(ev.Name), ".") {
						_ = watcher.Add(ev.Name) // new project folders stay watched
						dirCreate = true
					}
				}
				// Only .md files (or new folders) warrant a rescan; editor
				// swaps/temp files are ignored.
				if !dirCreate && !strings.HasSuffix(strings.ToLower(ev.Name), ".md") {
					continue
				}
				mu.Lock()
				if stopping {
					mu.Unlock()
					return
				}
				// Each event replaces the debounced rescan: cancelling a
				// not-yet-run one must release its WaitGroup ticket, or the
				// counter leaks and the shutdown pending.Wait() hangs.
				if timer != nil && timer.Stop() {
					pending.Done()
				}
				pending.Add(1)
				timer = time.AfterFunc(time.Second, rescan)
				mu.Unlock()
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				fmt.Fprintf(os.Stderr, "fsnotify error: %v\n", err)
			}
		}
	}()
	if err := filepath.WalkDir(cfg.Storage.Root, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if base := filepath.Base(path); strings.HasPrefix(base, ".") && path != cfg.Storage.Root {
			return filepath.SkipDir
		}
		if err := watcher.Add(path); err != nil {
			fmt.Fprintf(os.Stderr, "fsnotify add %s: %v\n", path, err)
		}
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "fsnotify walk: %v\n", err)
	}
	return func() {
		close(stop)
		// Block new schedules first, then kill the pending timer, wait for the
		// loop and for rescans already running — idx.Close() must not race them.
		mu.Lock()
		stopping = true
		if timer != nil && timer.Stop() {
			// The debounced rescan was scheduled (its WaitGroup ticket was
			// taken) but will never run: release the ticket or pending.Wait()
			// below would block forever.
			pending.Done()
		}
		mu.Unlock()
		<-done
		pending.Wait()
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Ошибка: "+format+"\n", args...)
	os.Exit(1)
}
