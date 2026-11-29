# Склерозник (sklr)

Единая база знаний для человека и ИИ-агентов: **один демон — два интерфейса**.

## Архитектура

```
systemd user-сервис (автостарт)
   └─ sklr daemon  ← ядро; ключ шифрования живёт только в его RAM
        ├─ UI для человека:  http://127.0.0.1:7860/
        └─ MCP для ИИ:       http://127.0.0.1:7860/mcp  (HTTP-транспорт)
             └─ sklr mcp — stateless stdio-прокси (без ключей и состояния) для MCP-клиентов (ZCode)
```

- **CLI-интерфейса заметок нет**: человек работает в web-UI, агенты — через MCP.
- **Уровни допуска** public < internal < confidential < restricted; restricted-заметки
  скрыты от клиентов с дефолтным допуском (в т.ч. от удаления).
- **Шифрование тел на диске** (AES-256-GCM, PBKDF2-HMAC-SHA256 100k, соль внутри
  блоба SKLB2): уровни задаются в `encryption.levels` конфига. Пароль/ключ нигде
  не хранятся — только в памяти демона; демон остановлен → доступ закрыт.
- **Гейт LLM**: агент получает тело зашифрованной заметки только при
  `llm_access: true` И разлоченной сессии; иначе — `body_locked` + `access_hint`
  с инструкцией попросить пользователя.
- **Веб-UI**: поиск (с фаззи-фолбэком на опечатках), фильтры (допуск/статус/тег),
  редактор, разлочка/шифрование, удаление, версии (.history) и откат, галка
  «🤖 Доступ LLM», баннеры для залоченных заметок.
- **MCP-инструменты**: search, get, add (без молчаливой перезаписи), update
  (с `expected_hash` против конфликтов), delete, list, projects, history + откат.
  **Resources**: `skleroznik://note/{id}`.
- **Аудит**: чтения confidential/restricted и мутации агентов пишутся в
  `~/.local/state/skleroznik/audit.jsonl`.
- **Live-индексация**: внешние правки .md подхватываются через fsnotify.

## Запуск

```bash
sklr daemon        # ядро (UI + MCP)
sklr mcp           # stdio-прокси для MCP-клиентов
systemctl --user enable --now skleroznik.service   # автостарт
```

## Конфиг

`~/.agents/knowledge/skleroznik.yaml` (см. `configs/skleroznik.yaml`):
scopes/уровни допуска, `encryption.levels`, `encryption.lock_ttl_minutes`,
`verifier.forbidden_patterns` (статический фактчекер).

## Сборка

```bash
go build -trimpath -o ~/.local/bin/sklr ./cmd/skleroznik
go test ./...
```

Дорожная карта: граф заметок ([[wiki-links]], обратные ссылки, индикация
устаревших), Docker-обёртка.
