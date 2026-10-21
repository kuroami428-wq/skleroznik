# Склерозник (sklr)

Единая база знаний («склерозник») и подсистема памяти для человека и ИИ-агентов (Antigravity, Codex, ZCode, 1C-AI и др.) на языке Go.

## Возможности

- **Полнотекстовый поиск (FTS5):** Быстрый поиск заметок на SQLite FTS5 с поддержкой морфологии, русской стемматики и синонимов.
- **MCP-сервер:** Встроенный сервер Model Context Protocol (`sklr mcp`) по протоколу stdio JSON-RPC 2.0 (`tools/list`, `tools/call`: `skleroznik_search`, `skleroznik_get`, `skleroznik_add`).
- **Секретное хранилище (.vault):** Автоматическое маскирование и шифрование секретов (AES-256-GCM) в тексте заметок.
- **Веб-интерфейс:** Локальный UI для просмотра и поиска заметок (`sklr ui`).
- **Иерархия заметок:** Поддержка разделов (`01_system`, `02_recipes`, `03_projects`, `04_restricted`), уровней чувствительности (`public`, `internal`, `confidential`, `restricted`) и статусов (`draft`, `verified`, `outdated`).

## Сборка и установка

```bash
go build -o ~/.local/bin/sklr ./cmd/sklr
ln -sf ~/.local/bin/sklr ~/.local/bin/skleroznik
```

## Использование CLI

```bash
# Поиск по базе
sklr search "запрос"

# Поиск внутри проекта
sklr search "ошибка" --project skynet

# Чтение заметки
sklr get <id>

# Добавление заметки
sklr add --title "Название" --scope projects --project skynet --tags "tag1,tag2" --body "Текст"

# Запуск MCP-сервера
sklr mcp

# Запуск веб-интерфейса
sklr ui
```
