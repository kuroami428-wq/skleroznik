package index

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"modernc.org/sqlite"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
)

type Index struct {
	db  *sql.DB
	cfg *config.Config
}

func init() {
	// SQLite's built-in lower() only folds ASCII, including in LIKE fallbacks
	// and exact tag filters. Use Go's Unicode folding for Russian metadata.
	sqlite.MustRegisterDeterministicScalarFunction("skleroznik_lower", 1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			if args[0] == nil {
				return nil, nil
			}
			value, ok := args[0].(string)
			if !ok {
				return nil, fmt.Errorf("skleroznik_lower requires text")
			}
			return strings.ToLower(value), nil
		})
}

func Open(cfg *config.Config) (*Index, error) {
	if err := os.MkdirAll(filepath.Dir(cfg.Index.DBPath), 0o700); err != nil {
		return nil, fmt.Errorf("create index dir: %w", err)
	}

	// The index also contains restricted bodies; protect the file before SQLite
	// opens it (new WAL/SHM files inherit the database permissions).
	f, err := os.OpenFile(cfg.Index.DBPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create index file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Chmod(cfg.Index.DBPath+suffix, 0o600); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("protect sqlite sidecar: %w", err)
		}
	}
	dbPath, err := filepath.Abs(cfg.Index.DBPath)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: dbPath, RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	idx := &Index{db: db, cfg: cfg}
	if err := idx.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return idx, nil
}

func (idx *Index) Close() error {
	if idx.db != nil {
		return idx.db.Close()
	}
	return nil
}

func (idx *Index) initSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS notes_meta (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	scope TEXT NOT NULL,
	project TEXT NOT NULL DEFAULT '',
	sensitivity TEXT NOT NULL,
	sensitivity_weight INTEGER NOT NULL,
	status TEXT NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	aliases_json TEXT NOT NULL DEFAULT '[]',
	rel_path TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	content_hash TEXT NOT NULL,
	body TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_scope ON notes_meta(scope);
CREATE INDEX IF NOT EXISTS idx_notes_project ON notes_meta(project);
CREATE INDEX IF NOT EXISTS idx_notes_sens_weight ON notes_meta(sensitivity_weight);

CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
	id UNINDEXED,
	title,
	aliases,
	tags,
	project,
	body,
	search_extra,
	tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS verify_queue (
	note_id TEXT PRIMARY KEY,
	content_hash TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
`
	_, err := idx.db.Exec(schema)
	return err
}

func (idx *Index) ReindexAll(notes []*domain.Note) error {
	tx, err := idx.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM notes_meta`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notes_fts`); err != nil {
		return err
	}

	seenIDs := make(map[string]bool, len(notes))
	for _, n := range notes {
		if n != nil {
			if seenIDs[n.ID] {
				return fmt.Errorf("duplicate note id %q", n.ID)
			}
			seenIDs[n.ID] = true
		}
		if err := idx.upsertNoteTx(tx, n, false); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM verify_queue WHERE note_id NOT IN (SELECT id FROM notes_meta)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE verify_queue
SET content_hash = (SELECT content_hash FROM notes_meta WHERE id = note_id),
    status = 'pending', attempts = 0, last_error = '', updated_at = datetime('now')
WHERE content_hash != (SELECT content_hash FROM notes_meta WHERE id = note_id)`); err != nil {
		return err
	}

	return tx.Commit()
}

func (idx *Index) UpsertNote(n *domain.Note) error {
	tx, err := idx.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := idx.upsertNoteTx(tx, n, true); err != nil {
		return err
	}
	return tx.Commit()
}

func (idx *Index) DeleteNote(id string) error {
	tx, err := idx.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DELETE FROM notes_meta WHERE id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM notes_fts WHERE id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM verify_queue WHERE note_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (idx *Index) upsertNoteTx(tx *sql.Tx, n *domain.Note, replaceFTS bool) error {
	if n == nil || strings.TrimSpace(n.ID) == "" {
		return fmt.Errorf("note id is required")
	}
	weight, ok := idx.cfg.SensitivityWeight(n.Sensitivity)
	if !ok {
		return fmt.Errorf("unknown sensitivity %q", n.Sensitivity)
	}
	tagsJSON, _ := json.Marshal(n.Tags)
	aliasesJSON, _ := json.Marshal(n.Aliases)
	hash := n.ContentHash()

	_, err := tx.Exec(`
INSERT INTO notes_meta (
	id, title, scope, project, sensitivity, sensitivity_weight, status,
	tags_json, aliases_json, rel_path, updated_at, content_hash, body
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	title=excluded.title,
	scope=excluded.scope,
	project=excluded.project,
	sensitivity=excluded.sensitivity,
	sensitivity_weight=excluded.sensitivity_weight,
	status=excluded.status,
	tags_json=excluded.tags_json,
	aliases_json=excluded.aliases_json,
	rel_path=excluded.rel_path,
	updated_at=excluded.updated_at,
	content_hash=excluded.content_hash,
	body=excluded.body
`,
		n.ID, n.Title, n.Scope, n.Project, n.Sensitivity, weight, n.Status,
		string(tagsJSON), string(aliasesJSON), n.RelPath, n.UpdatedAt, hash, n.Body,
	)
	if err != nil {
		return err
	}

	if replaceFTS {
		if _, err := tx.Exec(`DELETE FROM notes_fts WHERE id = ?`, n.ID); err != nil {
			return err
		}
	}

	extra := buildSearchExtra(n)
	_, err = tx.Exec(`
INSERT INTO notes_fts (id, title, aliases, tags, project, body, search_extra)
VALUES (?, ?, ?, ?, ?, ?, ?)
`,
		n.ID,
		n.Title,
		strings.Join(n.Aliases, " "),
		strings.Join(n.Tags, " "),
		n.Project,
		n.Body,
		extra,
	)
	return err
}

func buildSearchExtra(n *domain.Note) string {
	combined := strings.Join([]string{
		n.ID,
		n.Title,
		strings.Join(n.Aliases, " "),
		strings.Join(n.Tags, " "),
		n.Project,
		n.Body,
	}, " ")
	translit := domain.TranslitRuToEn(combined)
	enToRu := TranslitEnToRu(combined)
	var stems []string
	for _, token := range tokenizeClean(combined) {
		stem := stemRussian(token)
		if stem != token {
			stems = append(stems, stem, domain.TranslitRuToEn(stem))
		}
	}
	return combined + " " + translit + " " + enToRu + " " + strings.Join(stems, " ")
}

func (idx *Index) EnqueueVerify(noteID, contentHash string) error {
	_, err := idx.db.Exec(`
INSERT INTO verify_queue (note_id, content_hash, status, attempts, last_error, updated_at)
VALUES (?, ?, 'pending', 0, '', datetime('now'))
ON CONFLICT(note_id) DO UPDATE SET
	content_hash=excluded.content_hash,
	status='pending',
	attempts=0,
	last_error='',
	updated_at=datetime('now')
`, noteID, contentHash)
	return err
}

type QueueItem struct {
	NoteID      string
	ContentHash string
	Status      string
	Attempts    int
	LastError   string
}

func (idx *Index) ListPendingVerify() ([]QueueItem, error) {
	rows, err := idx.db.Query(`SELECT note_id, content_hash, status, attempts, last_error FROM verify_queue WHERE status IN ('pending', 'deferred') ORDER BY updated_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]QueueItem, 0)
	for rows.Next() {
		var it QueueItem
		if err := rows.Scan(&it.NoteID, &it.ContentHash, &it.Status, &it.Attempts, &it.LastError); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

func (idx *Index) UpdateVerifyStatus(noteID, status, lastErr string) error {
	_, err := idx.db.Exec(`
UPDATE verify_queue
SET status = ?, attempts = attempts + 1, last_error = ?, updated_at = datetime('now')
WHERE note_id = ?
`, status, lastErr, noteID)
	return err
}

func (idx *Index) ListProjects(maxSensitivity string) ([]string, error) {
	maxW := idx.resolveMaxWeight(maxSensitivity)
	rows, err := idx.db.Query(`
SELECT DISTINCT project FROM notes_meta
WHERE project != '' AND sensitivity_weight <= ?
ORDER BY project ASC
`, maxW)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := make([]string, 0)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		if p != "" {
			projects = append(projects, p)
		}
	}
	return projects, rows.Err()
}

func (idx *Index) CountNotes() (int, error) {
	var count int
	err := idx.db.QueryRow(`SELECT COUNT(*) FROM notes_meta`).Scan(&count)
	return count, err
}

func (idx *Index) resolveMaxWeight(maxSensitivity string) int {
	if maxSensitivity == "" {
		// Default max sensitivity for general queries is confidential (weight 3),
		// keeping restricted (weight 4) hidden unless explicitly requested.
		if w, ok := idx.cfg.SensitivityWeight("confidential"); ok {
			return w
		}
		return 0
	}
	if w, ok := idx.cfg.SensitivityWeight(maxSensitivity); ok {
		return w
	}
	return 0 // Unknown sensitivity -> deny all
}

func (idx *Index) Search(q domain.SearchQuery) ([]domain.SearchResult, error) {
	if q.Limit <= 0 {
		q.Limit = 20
	}
	maxWeight := idx.resolveMaxWeight(q.MaxSensitivity)
	if maxWeight <= 0 {
		return []domain.SearchResult{}, nil
	}

	rawQuery := strings.TrimSpace(q.Query)
	if rawQuery == "" {
		return idx.listFiltered(q, maxWeight)
	}

	strictFTS, relaxedFTS := BuildFTSQueries(rawQuery)
	if strictFTS == "" {
		return idx.execLikeFallback(rawQuery, q, maxWeight)
	}

	results, err := idx.execFTSSearch(strictFTS, q, maxWeight)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		if relaxedFTS != "" && relaxedFTS != strictFTS {
			results, err = idx.execFTSSearch(relaxedFTS, q, maxWeight)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return idx.execLikeFallback(rawQuery, q, maxWeight)
	}
	return results, nil
}

func (idx *Index) listFiltered(q domain.SearchQuery, maxWeight int) ([]domain.SearchResult, error) {
	where, args := buildFilterClause(q, maxWeight, "m")
	sqlStr := fmt.Sprintf(`
SELECT m.id, m.title, m.scope, m.project, m.sensitivity, m.status,
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at, substr(m.body, 1, 240)
FROM notes_meta m
WHERE %s
ORDER BY m.updated_at DESC, m.id ASC
LIMIT ?
`, where)
	args = append(args, q.Limit)
	return idx.scanSearchResults(sqlStr, args, false)
}

func (idx *Index) execFTSSearch(ftsExpr string, q domain.SearchQuery, maxWeight int) ([]domain.SearchResult, error) {
	where, args := buildFilterClause(q, maxWeight, "m")
	// Weight columns: title(10.0), aliases(12.0), tags(8.0), project(6.0), body(2.0), search_extra(5.0)
	sqlStr := fmt.Sprintf(`
SELECT m.id, m.title, m.scope, m.project, m.sensitivity, m.status,
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at,
       snippet(notes_fts, 5, '[', ']', ' ... ', 24) AS snip,
       -bm25(notes_fts, 0.0, 10.0, 12.0, 8.0, 6.0, 2.0, 5.0) AS score
FROM notes_fts
JOIN notes_meta m ON m.id = notes_fts.id
WHERE notes_fts MATCH ? AND %s
ORDER BY score DESC, m.updated_at DESC
LIMIT ?
`, where)

	fullArgs := append([]any{ftsExpr}, args...)
	fullArgs = append(fullArgs, q.Limit)
	return idx.scanSearchResults(sqlStr, fullArgs, true)
}

func (idx *Index) execLikeFallback(rawQuery string, q domain.SearchQuery, maxWeight int) ([]domain.SearchResult, error) {
	where, args := buildFilterClause(q, maxWeight, "m")
	escape := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	pattern := "%" + escape.Replace(strings.ToLower(rawQuery)) + "%"
	translitPattern := "%" + escape.Replace(domain.TranslitRuToEn(rawQuery)) + "%"

	sqlStr := fmt.Sprintf(`
SELECT m.id, m.title, m.scope, m.project, m.sensitivity, m.status,
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at, substr(m.body, 1, 240)
FROM notes_meta m
WHERE %s AND (
	skleroznik_lower(m.title) LIKE ? ESCAPE '\' OR skleroznik_lower(m.body) LIKE ? ESCAPE '\'
	OR skleroznik_lower(m.aliases_json) LIKE ? ESCAPE '\' OR skleroznik_lower(m.tags_json) LIKE ? ESCAPE '\'
	OR skleroznik_lower(m.title) LIKE ? ESCAPE '\' OR skleroznik_lower(m.body) LIKE ? ESCAPE '\' OR skleroznik_lower(m.id) LIKE ? ESCAPE '\'
)
ORDER BY m.updated_at DESC
LIMIT ?
`, where)
	args = append(args, pattern, pattern, pattern, pattern, translitPattern, translitPattern, translitPattern, q.Limit)
	return idx.scanSearchResults(sqlStr, args, false)
}

func buildFilterClause(q domain.SearchQuery, maxWeight int, alias string) (string, []any) {
	clauses := []string{fmt.Sprintf("%s.sensitivity_weight <= ?", alias)}
	args := []any{maxWeight}

	if q.Scope != "" && q.Scope != "all" && q.Scope != "*" {
		clauses = append(clauses, fmt.Sprintf("%s.scope = ?", alias))
		args = append(args, q.Scope)
	}
	if q.Project != "" && q.Project != "all" && q.Project != "*" {
		if q.Project == "any" {
			clauses = append(clauses, fmt.Sprintf("%s.project != ''", alias))
		} else {
			clauses = append(clauses, fmt.Sprintf("%s.project = ?", alias))
			args = append(args, domain.SlugifyID(q.Project))
		}
	}
	if q.Status != "" && q.Status != "all" && q.Status != "*" {
		clauses = append(clauses, fmt.Sprintf("%s.status = ?", alias))
		args = append(args, q.Status)
	} else if q.Status == "" {
		// By default exclude deprecated unless requested
		clauses = append(clauses, fmt.Sprintf("%s.status != 'deprecated'", alias))
	}
	if q.Tag != "" {
		clauses = append(clauses, fmt.Sprintf("EXISTS (SELECT 1 FROM json_each(%s.tags_json) WHERE skleroznik_lower(value) = ?)", alias))
		args = append(args, strings.ToLower(q.Tag))
	}

	return strings.Join(clauses, " AND "), args
}

func (idx *Index) scanSearchResults(sqlStr string, args []any, hasScore bool) ([]domain.SearchResult, error) {
	rows, err := idx.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	results := make([]domain.SearchResult, 0)
	for rows.Next() {
		var r domain.SearchResult
		var tagsStr, aliasesStr string
		if hasScore {
			err = rows.Scan(&r.ID, &r.Title, &r.Scope, &r.Project, &r.Sensitivity, &r.Status,
				&tagsStr, &aliasesStr, &r.RelPath, &r.UpdatedAt, &r.Snippet, &r.Score)
		} else {
			err = rows.Scan(&r.ID, &r.Title, &r.Scope, &r.Project, &r.Sensitivity, &r.Status,
				&tagsStr, &aliasesStr, &r.RelPath, &r.UpdatedAt, &r.Snippet)
			r.Score = 1.0
		}
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsStr), &r.Tags)
		_ = json.Unmarshal([]byte(aliasesStr), &r.Aliases)
		r.Snippet = strings.TrimSpace(strings.ReplaceAll(r.Snippet, "\n", " "))
		results = append(results, r)
	}
	return results, rows.Err()
}

// --- Smart Query Processing (Russian Morphology, Synonyms & Transliteration) ---

var stopWords = map[string]bool{
	"как": true, "что": true, "где": true, "когда": true, "зачем": true, "почему": true,
	"для": true, "или": true, "при": true, "под": true, "над": true, "без": true,
	"это": true, "этот": true, "эта": true, "эти": true, "все": true, "всё": true,
	"мне": true, "мы": true, "ты": true, "он": true, "она": true, "они": true,
	"уже": true, "еще": true, "ещё": true, "там": true, "тут": true, "вот": true,
	"бы": true, "же": true, "ли": true, "то": true, "из": true, "от": true, "до": true,
	"по": true, "на": true, "за": true, "со": true, "во": true,
	"the": true, "and": true, "for": true, "with": true, "how": true, "what": true,
}

var itSynonyms = map[string][]string{
	"антигравити": {"antigravity", "agy"},
	"antigravity": {"антигравити", "agy"},
	"кодекс":      {"codex"},
	"codex":       {"кодекс"},
	"телеграм":    {"telegram", "tg", "тг"},
	"телега":      {"telegram", "tg", "тг"},
	"тг":          {"telegram", "телеграм"},
	"telegram":    {"телеграм", "тг"},
	"прокси":      {"proxy", "ws", "mtproto"},
	"proxy":       {"прокси"},
	"федора":      {"fedora", "rpm", "dnf"},
	"fedora":      {"федора", "rpm", "dnf"},
	"докер":       {"docker", "container"},
	"docker":      {"докер"},
	"питон":       {"python"},
	"python":      {"питон"},
	"постгрес":    {"postgres", "postgresql"},
	"база":        {"database", "db", "иб"},
	"настроить":   {"настрой", "setup", "config", "установ", "install"},
	"настройка":   {"настрой", "setup", "config", "установ", "install"},
	"поднять":     {"запуск", "установ", "настрой", "setup", "start", "install", "deploy"},
	"установить":  {"установ", "install", "setup", "dnf", "rpm"},
	"ошибка":      {"error", "fix", "проблема", "сбой", "fail"},
}

func BuildFTSQueries(raw string) (strict string, relaxed string) {
	tokens := tokenizeClean(raw)
	if len(tokens) == 0 {
		return "", ""
	}

	var groups []string
	for _, tok := range tokens {
		if stopWords[tok] && len(tokens) > 1 {
			continue
		}
		variants := expandTokenVariants(tok)
		if len(variants) == 0 {
			continue
		}
		if len(variants) == 1 {
			groups = append(groups, variants[0])
		} else {
			groups = append(groups, "("+strings.Join(variants, " OR ")+")")
		}
	}

	if len(groups) == 0 {
		return "", ""
	}
	strict = strings.Join(groups, " AND ")
	relaxed = strings.Join(groups, " OR ")
	return strict, relaxed
}

func tokenizeClean(s string) []string {
	s = strings.ToLower(s)
	var tokens []string
	var cur strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			cur.WriteRune(r)
		} else {
			if cur.Len() > 0 {
				t := strings.Trim(cur.String(), "-_")
				if len([]rune(t)) >= 2 {
					tokens = append(tokens, t)
				}
				cur.Reset()
			}
		}
	}
	if cur.Len() > 0 {
		t := strings.Trim(cur.String(), "-_")
		if len([]rune(t)) >= 2 {
			tokens = append(tokens, t)
		}
	}
	return tokens
}

func expandTokenVariants(tok string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}

	add(quoteFTS(tok) + "*")

	stem := stemRussian(tok)
	if stem != tok && len([]rune(stem)) >= 3 {
		add(quoteFTS(stem) + "*")
	}

	// Transliterations
	trEn := domain.TranslitRuToEn(tok)
	if trEn != tok && len(trEn) >= 3 {
		add(quoteFTS(trEn) + "*")
	}
	trRu := TranslitEnToRu(tok)
	if trRu != tok && len([]rune(trRu)) >= 3 {
		add(quoteFTS(trRu) + "*")
		if stem := stemRussian(trRu); stem != trRu {
			add(quoteFTS(stem) + "*")
		}
	}

	// Known IT synonyms
	for _, key := range []string{tok, stem} {
		if syns, ok := itSynonyms[key]; ok {
			for _, syn := range syns {
				add(quoteFTS(syn) + "*")
			}
		}
	}

	return out
}

func quoteFTS(s string) string {
	s = strings.ReplaceAll(s, `"`, "")
	return `"` + s + `"`
}

var ruSuffixes = []string{
	"ироваться", "ирование", "ирования", "ированию", "ированием", "ировать", "овать", "евать", "ться", "ать", "ять", "ить", "еть", "уть",
	"ость", "ение", "ание", "ами", "ями", "ого", "его", "ому", "ему",
	"кой", "ка", "ки", "ке", "ку", "ам", "ям", "ах", "ях", "ов", "ев", "ей",
	"ый", "ий", "ая", "яя", "ое", "ее", "ые", "ие", "ую", "юю",
	"а", "я", "о", "е", "и", "ы", "у", "ю",
}

func stemRussian(word string) string {
	runes := []rune(word)
	if len(runes) <= 4 {
		return word
	}
	for _, suf := range ruSuffixes {
		sufRunes := []rune(suf)
		if len(runes)-len(sufRunes) >= 4 && strings.HasSuffix(word, suf) {
			return string(runes[:len(runes)-len(sufRunes)])
		}
	}
	return word
}

var enToRuPairs = []struct {
	en string
	ru string
}{
	{"shch", "щ"}, {"sch", "щ"}, {"yo", "ё"}, {"zh", "ж"}, {"kh", "х"},
	{"ts", "ц"}, {"ch", "ч"}, {"sh", "ш"}, {"yu", "ю"}, {"ya", "я"},
	{"ph", "ф"}, {"th", "т"},
	{"a", "а"}, {"b", "б"}, {"v", "в"}, {"w", "в"}, {"g", "г"},
	{"d", "д"}, {"e", "е"}, {"z", "з"}, {"i", "и"}, {"y", "и"},
	{"j", "дж"}, {"k", "к"}, {"c", "к"}, {"q", "к"}, {"l", "л"},
	{"m", "м"}, {"n", "н"}, {"o", "о"}, {"p", "п"}, {"r", "р"},
	{"s", "с"}, {"t", "т"}, {"u", "у"}, {"f", "ф"}, {"h", "х"},
	{"x", "кс"},
}

func TranslitEnToRu(s string) string {
	res := strings.ToLower(s)
	for _, p := range enToRuPairs {
		res = strings.ReplaceAll(res, p.en, p.ru)
	}
	return res
}
