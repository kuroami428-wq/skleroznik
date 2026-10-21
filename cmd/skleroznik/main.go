package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/ui"
	"skleroznik/internal/vault"
	"skleroznik/internal/verifier"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		printUsage()
		return
	}

	cfg, err := config.Load("")
	if err != nil {
		fatalf("ошибка загрузки конфигурации: %v", err)
	}
	if err := cfg.EnsureDirectories(); err != nil {
		fatalf("ошибка создания директорий хранилища: %v", err)
	}

	store := storage.NewFileStore(cfg)
	idx, err := index.Open(cfg)
	if err != nil {
		fatalf("ошибка открытия индекса SQLite: %v", err)
	}
	defer func() { _ = idx.Close() }()

	if cfg.Index.AutoReindexOnStart && cmd != "reindex" {
		notes, err := store.ScanAll()
		if err != nil {
			fatalf("ошибка чтения файлов для автоиндексации: %v", err)
		}
		if err := idx.ReindexAll(notes); err != nil {
			fatalf("ошибка автоиндексации: %v", err)
		}
	}

	ver := verifier.New(cfg, idx)

	switch cmd {
	case "search":
		runSearch(idx, args)
	case "get", "show":
		runGet(cfg, store, args)
	case "add", "save":
		runAdd(store, idx, ver, args)
	case "projects":
		runProjects(idx, args)
	case "verify":
		runVerify(store, idx, ver, args)
	case "reindex":
		runReindex(store, idx, args)
	case "ui", "serve":
		runUI(cfg, store, idx, ver, args)
	case "doctor":
		runDoctor(cfg, store, idx, args)
	case "mcp":
		runMCP(cfg, store, idx, ver)
	default:
		fatalf("неизвестная команда %q (используйте 'sklr help')", cmd)
	}
}

func printUsage() {
	fmt.Println(`Склерозник (sklr) — единая база знаний и памяти для человека и ИИ-агентов
🌐 Веб-интерфейс (UI): http://127.0.0.1:7860/  (запуск: sklr ui)

Использование:
  sklr <команда> [флаги]

Команды:
  search [запрос]      Поиск заметок (по всем проектам или конкретному проекту)
  get <id>             Получить полный текст заметки по ID
  add                  Добавить или обновить заметку (из флагов, --file или stdin)
  projects             Список всех проектов в базе
  verify [id|--all]    Запустить 4-ступенчатый фактчекинг заметки
  reindex              Пересобрать поисковый индекс SQLite FTS5 из файлов на диске
  ui                   Запустить локальный веб-интерфейс (http://127.0.0.1:7860/)
  doctor               Проверить состояние конфига, папок и индекса
  mcp                  Запустить MCP-сервер (stdio JSON-RPC 2.0)

Примеры:
  sklr search "как настроить антигравити"
  sklr search "ошибка авторизации" --project crm
  sklr search "прокси" --scope recipes --json
  sklr add --title "Настройка прокси" --scope recipes --tags "fedora,proxy" --body "Текст..."
  sklr ui --addr 127.0.0.1:7860`)
}

func runSearch(idx *index.Index, args []string) {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	scope := fs.String("scope", "", "Раздел (system, recipes, projects, restricted, all)")
	project := fs.String("project", "", "Проект (имя проекта или all для поиска по всем)")
	maxSens := fs.String("max-sensitivity", "confidential", "Максимальный уровень допуска (public, internal, confidential, restricted)")
	status := fs.String("status", "", "Фильтр по статусу (verified, draft, deprecated, all)")
	tag := fs.String("tag", "", "Фильтр по тегу")
	limit := fs.Int("limit", 15, "Максимум результатов")
	asJSON := fs.Bool("json", false, "Вывод в формате JSON (для агентов)")

	queryParts, flagArgs := splitPositionalAndFlags(args)
	_ = fs.Parse(flagArgs)
	if len(fs.Args()) > 0 {
		queryParts = append(queryParts, fs.Args()...)
	}
	query := strings.TrimSpace(strings.Join(queryParts, " "))

	start := time.Now()
	results, err := idx.Search(domain.SearchQuery{
		Query:          query,
		Scope:          *scope,
		Project:        *project,
		MaxSensitivity: *maxSens,
		Status:         *status,
		Tag:            *tag,
		Limit:          *limit,
	})
	if err != nil {
		fatalf("ошибка поиска: %v", err)
	}
	elapsed := time.Since(start)

	if *asJSON {
		printJSON(results)
		return
	}

	if len(results) == 0 {
		fmt.Printf("Ничего не найдено по запросу %q.\n", query)
		return
	}

	fmt.Printf("Найдено совпадений: %d (за %s)\n\n", len(results), elapsed.Round(100*time.Microsecond))
	for i, r := range results {
		projInfo := ""
		if r.Project != "" {
			projInfo = fmt.Sprintf(" | Project: %s", r.Project)
		}
		fmt.Printf("[%d] %s  (Scope: %s%s | Status: %s | Sensitivity: %s)\n",
			i+1, r.ID, r.Scope, projInfo, r.Status, r.Sensitivity)
		fmt.Printf("    Заголовок: %s\n", r.Title)
		fmt.Printf("    Файл:      %s\n", r.RelPath)
		if len(r.Tags) > 0 {
			fmt.Printf("    Теги:      %s\n", strings.Join(r.Tags, ", "))
		}
		if r.Snippet != "" {
			fmt.Printf("    Фрагмент:  %s\n", r.Snippet)
		}
		fmt.Println()
	}
}

func runGet(cfg *config.Config, store *storage.FileStore, args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	maxSens := fs.String("max-sensitivity", "confidential", "Максимальный уровень допуска")
	secret := fs.String("secret", "", "Секретный пароль для расшифровки паролей/ключей из .vault/ (или SKLEROZNIK_SECRET)")
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")

	pos, flagArgs := splitPositionalAndFlags(args)
	_ = fs.Parse(flagArgs)
	if len(fs.Args()) > 0 {
		pos = append(pos, fs.Args()...)
	}
	if len(pos) == 0 {
		fatalf("укажите ID заметки: skleroznik get <id>")
	}
	id := pos[0]

	note, err := store.GetByID(id)
	if err != nil {
		fatalf("%v", err)
	}

	noteW, ok1 := cfg.SensitivityWeight(note.Sensitivity)
	maxW, ok2 := cfg.SensitivityWeight(*maxSens)
	if !ok1 || !ok2 || noteW > maxW {
		fatalf("доступ запрещен: заметка %q имеет уровень допуска %q (запрошен максимум %q)",
			id, note.Sensitivity, *maxSens)
	}

	secretKey := *secret
	if secretKey == "" {
		secretKey = os.Getenv("SKLEROZNIK_SECRET")
	}
	if secretKey != "" && vault.HasPlaceholders(note.Body) {
		v := vault.New(store.VaultDir())
		unsealed, _, err := v.UnsealText(note.Body, secretKey)
		if err != nil {
			fatalf("ошибка расшифровки секретов: %v", err)
		}
		note.Body = unsealed
	}

	if *asJSON {
		printJSON(note)
		return
	}

	fmt.Printf("ID:          %s\n", note.ID)
	fmt.Printf("Заголовок:   %s\n", note.Title)
	fmt.Printf("Раздел:      %s\n", note.Scope)
	if note.Project != "" {
		fmt.Printf("Проект:      %s\n", note.Project)
	}
	fmt.Printf("Допуск:      %s\n", note.Sensitivity)
	fmt.Printf("Статус:      %s\n", note.Status)
	fmt.Printf("Файл:        %s\n", note.RelPath)
	if len(note.Tags) > 0 {
		fmt.Printf("Теги:        %s\n", strings.Join(note.Tags, ", "))
	}
	if len(note.Aliases) > 0 {
		fmt.Printf("Алиасы:      %s\n", strings.Join(note.Aliases, ", "))
	}
	if len(note.VerificationNotes) > 0 {
		fmt.Printf("Замечания:   %s\n", strings.Join(note.VerificationNotes, "; "))
	}
	fmt.Println(strings.Repeat("─", 60))
	fmt.Println(note.Body)
}

func runAdd(store *storage.FileStore, idx *index.Index, ver *verifier.Verifier, args []string) {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	id := fs.String("id", "", "ID заметки (если пусто — генерируется из заголовка)")
	title := fs.String("title", "", "Заголовок заметки")
	scope := fs.String("scope", "recipes", "Раздел (system, recipes, projects, restricted)")
	project := fs.String("project", "", "Имя проекта (необязательно)")
	sens := fs.String("sensitivity", "", "Уровень допуска (public, internal, confidential, restricted)")
	status := fs.String("status", "draft", "Статус (draft, verified, deprecated)")
	tags := fs.String("tags", "", "Теги через запятую")
	aliases := fs.String("aliases", "", "Поисковые фразы-синонимы через запятую")
	file := fs.String("file", "", "Путь к готовому Markdown-файлу с frontmatter или текстом")
	body := fs.String("body", "", "Текст заметки в формате Markdown")
	secret := fs.String("secret", "", "Секретный пароль для шифрования паролей/ключей в .vault/ (или SKLEROZNIK_SECRET)")
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")
	_ = fs.Parse(args)
	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { explicitFlags[f.Name] = true })

	var note *domain.Note

	if *file != "" {
		raw, err := os.ReadFile(*file)
		if err != nil {
			fatalf("ошибка чтения файла %s: %v", *file, err)
		}
		note, err = parseNoteInput(raw)
		if err != nil {
			fatalf("ошибка Markdown: %v", err)
		}
	} else if *body != "" {
		note = &domain.Note{Body: *body}
	} else {
		stat, err := os.Stdin.Stat()
		if err != nil {
			fatalf("ошибка чтения stdin: %v", err)
		}
		if (stat.Mode() & os.ModeCharDevice) == 0 {
			raw, err := io.ReadAll(os.Stdin)
			if err != nil {
				fatalf("ошибка чтения stdin: %v", err)
			}
			note, err = parseNoteInput(raw)
			if err != nil {
				fatalf("ошибка Markdown: %v", err)
			}
		} else {
			fatalf("укажите --body, --file или передайте Markdown через stdin")
		}
	}

	if *title != "" {
		note.Title = *title
	}
	if *id != "" {
		note.ID = *id
	} else if note.ID == "" {
		note.ID = domain.SlugifyID(note.Title)
	}
	if note.Scope == "" || explicitFlags["scope"] {
		note.Scope = *scope
	}
	if explicitFlags["project"] {
		note.Project = *project
	}
	if *sens != "" {
		note.Sensitivity = *sens
	}
	if explicitFlags["status"] || note.Status == "" {
		note.Status = *status
	}
	if explicitFlags["tags"] {
		note.Tags = splitCSV(*tags)
	}
	if explicitFlags["aliases"] {
		note.Aliases = splitCSV(*aliases)
	}

	if existing, err := store.GetByID(note.ID); err == nil && existing != nil {
		note.CreatedAt = existing.CreatedAt
	}

	secretKey := *secret
	if secretKey == "" {
		secretKey = os.Getenv("SKLEROZNIK_SECRET")
	}
	sealedCount := 0
	if secretKey != "" && vault.HasSecrets(note.Body) {
		v := vault.New(store.VaultDir())
		sealed, cnt, err := v.SealText(note.Body, secretKey)
		if err != nil {
			fatalf("ошибка шифрования секретов в .vault/: %v", err)
		}
		note.Body = sealed
		sealedCount = cnt
	}

	// Synchronous static check (never blocks on LLM)
	staticIssues := ver.RunStaticChecks(note)
	if len(staticIssues) > 0 {
		note.Status = "draft"
		note.VerificationNotes = staticIssues
	}

	if err := store.Save(note); err != nil {
		fatalf("ошибка сохранения заметки: %v", err)
	}
	if err := idx.UpsertNote(note); err != nil {
		fatalf("ошибка индексации заметки: %v", err)
	}
	if err := idx.EnqueueVerify(note.ID, note.ContentHash()); err != nil {
		fatalf("ошибка очереди проверки: %v", err)
	}

	if *asJSON {
		printJSON(note)
		return
	}

	fmt.Printf("[OK] Заметка сохранена: %s (%s)\n", note.ID, note.RelPath)
	if sealedCount > 0 {
		fmt.Printf("[VAULT] Перехвачено и зашифровано секретов (AES-256-GCM в .vault/): %d\n", sealedCount)
	}
	if len(staticIssues) > 0 {
		fmt.Printf("[WARN] Замечания статического фактчекера (%d):\n", len(staticIssues))
		for _, iss := range staticIssues {
			fmt.Printf("  - %s\n", iss)
		}
	}
}

func runProjects(idx *index.Index, args []string) {
	fs := flag.NewFlagSet("projects", flag.ExitOnError)
	maxSens := fs.String("max-sensitivity", "confidential", "Максимальный уровень допуска")
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")
	_ = fs.Parse(args)

	projects, err := idx.ListProjects(*maxSens)
	if err != nil {
		fatalf("ошибка получения списка проектов: %v", err)
	}
	if *asJSON {
		printJSON(projects)
		return
	}
	if len(projects) == 0 {
		fmt.Println("Проекты пока не созданы.")
		return
	}
	fmt.Println("Доступные проекты:")
	for _, p := range projects {
		fmt.Printf("  - %s\n", p)
	}
}

func runVerify(store *storage.FileStore, idx *index.Index, ver *verifier.Verifier, args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	all := fs.Bool("all", false, "Проверить все заметки в базе")
	pending := fs.Bool("pending", false, "Проверить очередь ожидающих заметок")
	promoteStatic := fs.Bool("promote-if-static-ok", false, "Переводить в verified при успешной статической проверке, даже если Ollama выключена")
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")

	pos, flagArgs := splitPositionalAndFlags(args)
	_ = fs.Parse(flagArgs)
	if len(fs.Args()) > 0 {
		pos = append(pos, fs.Args()...)
	}

	var targets []*domain.Note
	if *all {
		var err error
		targets, err = store.ScanAll()
		if err != nil {
			fatalf("ошибка сканирования: %v", err)
		}
	} else if *pending || len(pos) == 0 {
		qItems, err := idx.ListPendingVerify()
		if err != nil {
			fatalf("ошибка чтения очереди: %v", err)
		}
		for _, it := range qItems {
			n, err := store.GetByID(it.NoteID)
			if err != nil {
				fatalf("ошибка чтения ожидающей заметки %s: %v", it.NoteID, err)
			}
			targets = append(targets, n)
		}
	} else {
		n, err := store.GetByID(pos[0])
		if err != nil {
			fatalf("%v", err)
		}
		targets = []*domain.Note{n}
	}

	var reports []*verifier.Report
	for _, n := range targets {
		rep, err := ver.VerifyFull(context.Background(), n)
		if err != nil {
			fatalf("ошибка проверки %s: %v", n.ID, err)
		}
		if *promoteStatic && rep.PassedStatic && rep.LLMStatus == "deferred" {
			rep.PromotedStatus = "verified"
			rep.Issues = nil
		}
		n.Status = rep.PromotedStatus
		n.VerificationNotes = rep.Issues
		if rep.PromotedStatus == "verified" {
			n.VerifiedAt = rep.CheckedAt
			n.VerifiedHash = rep.ContentHash
		} else {
			n.VerifiedAt, n.VerifiedHash = "", ""
		}
		if err := store.Save(n); err != nil {
			fatalf("ошибка сохранения результата проверки %s: %v", n.ID, err)
		}
		if err := idx.UpsertNote(n); err != nil {
			fatalf("ошибка индексации результата проверки %s: %v", n.ID, err)
		}
		if err := idx.UpdateVerifyStatus(n.ID, rep.LLMStatus, strings.Join(rep.Issues, "; ")); err != nil {
			fatalf("ошибка очереди проверки %s: %v", n.ID, err)
		}
		reports = append(reports, rep)
	}

	if *asJSON {
		printJSON(reports)
		return
	}
	for _, r := range reports {
		fmt.Printf("[%s] Статус: %s (StaticPass=%v, LLM=%s)\n",
			r.NoteID, r.PromotedStatus, r.PassedStatic, r.LLMStatus)
		for _, iss := range r.Issues {
			fmt.Printf("  - %s\n", iss)
		}
	}
}

func runReindex(store *storage.FileStore, idx *index.Index, args []string) {
	fs := flag.NewFlagSet("reindex", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")
	_ = fs.Parse(args)

	start := time.Now()
	notes, err := store.ScanAll()
	if err != nil {
		fatalf("ошибка чтения файлов: %v", err)
	}
	if err := idx.ReindexAll(notes); err != nil {
		fatalf("ошибка переиндексации: %v", err)
	}
	elapsed := time.Since(start)

	if *asJSON {
		printJSON(map[string]any{
			"indexed_count": len(notes),
			"elapsed_ms":    elapsed.Milliseconds(),
		})
		return
	}
	fmt.Printf("[OK] Переиндексировано заметок: %d (за %s)\n", len(notes), elapsed.Round(time.Millisecond))
}

func runUI(cfg *config.Config, store *storage.FileStore, idx *index.Index, ver *verifier.Verifier, args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7860", "Адрес локального веб-интерфейса")
	_ = fs.Parse(args)

	url := fmt.Sprintf("http://%s/", *addr)
	fmt.Printf("🧠 Склерозник (sklr) Web-UI запущен!\n")
	fmt.Printf("🌐 Открыть в браузере (Ctrl+Click): \033]8;;%s\033\\%s\033]8;;\033\\\n", url, url)
	fmt.Printf("📁 Хранилище: %s\n", cfg.Storage.Root)
	srv := ui.NewServer(cfg, store, idx, ver)
	if err := srv.Start(*addr); err != nil {
		fatalf("ошибка веб-сервера: %v", err)
	}
}

func runDoctor(cfg *config.Config, store *storage.FileStore, idx *index.Index, args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Вывод в формате JSON")
	_ = fs.Parse(args)

	notes, err := store.ScanAll()
	scanOK := err == nil
	dbCount, dbErr := idx.CountNotes()
	projects, _ := idx.ListProjects("restricted")

	status := map[string]any{
		"storage_root":     cfg.Storage.Root,
		"history_dir":      cfg.Storage.HistoryDir,
		"index_db":         cfg.Index.DBPath,
		"files_on_disk":    len(notes),
		"notes_in_index":   dbCount,
		"projects":         projects,
		"verifier_enabled": cfg.Verifier.Enabled,
		"verifier_model":   cfg.Verifier.Model,
		"healthy":          scanOK && dbErr == nil,
	}

	if *asJSON {
		printJSON(status)
		return
	}

	fmt.Println("=== Диагностика Склерозника ===")
	fmt.Printf("Хранилище:       %s\n", cfg.Storage.Root)
	fmt.Printf("История версий:  %s\n", cfg.Storage.HistoryDir)
	fmt.Printf("Индекс SQLite:   %s\n", cfg.Index.DBPath)
	fmt.Printf("Файлов на диске: %d\n", len(notes))
	fmt.Printf("Записей в FTS5:  %d\n", dbCount)
	fmt.Printf("Проекты:         %v\n", projects)
	fmt.Printf("Фактчекер:       enabled=%v (model=%s, endpoint=%s)\n",
		cfg.Verifier.Enabled, cfg.Verifier.Model, cfg.Verifier.Endpoint)
	if scanOK && dbErr == nil {
		fmt.Println("Статус:          OK")
	} else {
		fmt.Printf("Статус:          ERROR (scanErr=%v, dbErr=%v)\n", err, dbErr)
	}
}

// --- Minimal JSON-RPC 2.0 MCP Server over stdio ---

func runMCP(cfg *config.Config, store *storage.FileStore, idx *index.Index, ver *verifier.Verifier) {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var req map[string]any
		if err := json.Unmarshal(line, &req); err != nil {
			sendMCPError(nil, -32700, "Parse error")
			continue
		}
		id := req["id"]
		method, _ := req["method"].(string)

		switch method {
		case "initialize":
			sendMCPResult(id, map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "skleroznik", "version": "1.0.0"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			})
		case "notifications/initialized":
			// No response required for notifications
		case "tools/list":
			sendMCPResult(id, map[string]any{
				"tools": []map[string]any{
					{
						"name":        "skleroznik_search",
						"description": "Поиск в общей базе знаний (склерознике) по всем проектам, конкретному проекту или системным рецептам",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"query":           map[string]any{"type": "string", "description": "Поисковый запрос на русском или английском"},
								"scope":           map[string]any{"type": "string", "description": "Раздел: system, recipes, projects, all"},
								"project":         map[string]any{"type": "string", "description": "Имя проекта или all"},
								"max_sensitivity": map[string]any{"type": "string", "description": "Уровень допуска: public, internal, confidential, restricted"},
							},
							"required": []string{"query"},
						},
					},
					{
						"name":        "skleroznik_get",
						"description": "Получить полное содержимое заметки из склерозника по её ID",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"id":              map[string]any{"type": "string", "description": "ID заметки"},
								"max_sensitivity": map[string]any{"type": "string", "description": "Уровень допуска"},
							},
							"required": []string{"id"},
						},
					},
					{
						"name":        "skleroznik_add",
						"description": "Сохранить новое решение/заметку в склерозник",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"title":       map[string]any{"type": "string"},
								"scope":       map[string]any{"type": "string", "description": "system, recipes, projects"},
								"project":     map[string]any{"type": "string"},
								"sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
								"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
								"aliases":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
								"body":        map[string]any{"type": "string"},
							},
							"required": []string{"title", "scope", "body"},
						},
					},
				},
			})
		case "tools/call":
			params, _ := req["params"].(map[string]any)
			tName, _ := params["name"].(string)
			tArgs, _ := params["arguments"].(map[string]any)
			handleMCPToolCall(id, tName, tArgs, cfg, store, idx, ver)
		default:
			if id != nil {
				sendMCPError(id, -32601, "Method not found")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "ошибка чтения MCP: %v\n", err)
	}
}

func handleMCPToolCall(id any, name string, args map[string]any, cfg *config.Config, store *storage.FileStore, idx *index.Index, ver *verifier.Verifier) {
	switch name {
	case "skleroznik_search":
		q, _ := args["query"].(string)
		scope, _ := args["scope"].(string)
		proj, _ := args["project"].(string)
		sens, _ := args["max_sensitivity"].(string)
		if sens == "" {
			sens = "confidential"
		}
		res, err := idx.Search(domain.SearchQuery{
			Query:          q,
			Scope:          scope,
			Project:        proj,
			MaxSensitivity: sens,
			Limit:          10,
		})
		if err != nil {
			sendMCPText(id, "Error: "+err.Error(), true)
			return
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		sendMCPText(id, string(b), false)

	case "skleroznik_get":
		noteID, _ := args["id"].(string)
		sens, _ := args["max_sensitivity"].(string)
		if sens == "" {
			sens = "confidential"
		}
		note, err := store.GetByID(noteID)
		if err != nil {
			sendMCPText(id, "Error: "+err.Error(), true)
			return
		}
		nw, ok1 := cfg.SensitivityWeight(note.Sensitivity)
		mw, ok2 := cfg.SensitivityWeight(sens)
		if !ok1 || !ok2 || nw > mw {
			sendMCPText(id, "Access denied", true)
			return
		}
		b, _ := json.MarshalIndent(note, "", "  ")
		sendMCPText(id, string(b), false)

	case "skleroznik_add":
		title, _ := args["title"].(string)
		scope, _ := args["scope"].(string)
		proj, _ := args["project"].(string)
		sens, _ := args["sensitivity"].(string)
		body, _ := args["body"].(string)
		if scope == "" {
			scope = "recipes"
		}
		note := &domain.Note{
			Frontmatter: domain.Frontmatter{
				ID:          domain.SlugifyID(title),
				Title:       title,
				Scope:       scope,
				Project:     proj,
				Sensitivity: sens,
				Status:      "draft",
				CreatedAt:   time.Now().Format("2006-01-02"),
			},
			Body: body,
		}
		if rawTags, ok := args["tags"].([]any); ok {
			for _, t := range rawTags {
				if ts, ok := t.(string); ok {
					note.Tags = append(note.Tags, ts)
				}
			}
		}
		if rawAliases, ok := args["aliases"].([]any); ok {
			for _, a := range rawAliases {
				if as, ok := a.(string); ok {
					note.Aliases = append(note.Aliases, as)
				}
			}
		}
		note.VerificationNotes = ver.RunStaticChecks(note)
		if err := store.Save(note); err != nil {
			sendMCPText(id, "Error: "+err.Error(), true)
			return
		}
		if err := idx.UpsertNote(note); err != nil {
			sendMCPText(id, "Error: "+err.Error(), true)
			return
		}
		if err := idx.EnqueueVerify(note.ID, note.ContentHash()); err != nil {
			sendMCPText(id, "Error: "+err.Error(), true)
			return
		}
		b, _ := json.MarshalIndent(note, "", "  ")
		sendMCPText(id, string(b), false)
	default:
		sendMCPText(id, "Unknown tool: "+name, true)
	}
}

func sendMCPResult(id any, result any) {
	if id == nil {
		return // JSON-RPC notifications do not receive responses.
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	b, _ := json.Marshal(resp)
	fmt.Println(string(b))
}

func sendMCPError(id any, code int, message string) {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message},
	})
	fmt.Println(string(b))
}

func parseNoteInput(raw []byte) (*domain.Note, error) {
	if strings.HasPrefix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "---\n") {
		return domain.ParseMarkdown(raw)
	}
	return &domain.Note{Body: string(raw)}, nil
}

func sendMCPText(id any, text string, isErr bool) {
	sendMCPResult(id, map[string]any{
		"isError": isErr,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	})
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// splitPositionalAndFlags allows placing flags either before or after positional arguments.
func splitPositionalAndFlags(args []string) (pos []string, flags []string) {
	booleanFlags := map[string]bool{
		"-json": true, "--json": true,
		"-all": true, "--all": true,
		"-pending": true, "--pending": true,
		"-promote-if-static-ok": true, "--promote-if-static-ok": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !booleanFlags[a] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return pos, flags
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Ошибка: "+format+"\n", args...)
	os.Exit(1)
}
