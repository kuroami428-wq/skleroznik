package index

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"

	"modernc.org/sqlite"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
)

type Index struct {
	db      *sql.DB
	cfg     *config.Config
	writeMu sync.Mutex // serializes write transactions (handlers may race)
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
	// note_stats (read counters) is a plain CREATE TABLE IF NOT EXISTS away
	// from the meta/FTS schema — nothing to migrate, just create it here.
	if err := idx.initStatsTable(); err != nil {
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
	body TEXT NOT NULL,
	llm_access INTEGER NOT NULL DEFAULT 0,
	body_encrypted INTEGER NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT '',
	author TEXT NOT NULL DEFAULT '',
	client TEXT NOT NULL DEFAULT '',
	updated_by TEXT NOT NULL DEFAULT ''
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

`
	if _, err := idx.db.Exec(schema); err != nil {
		return err
	}
	// Databases created before llm_access/body_encrypted/source existed: add
	// the missing columns in place (CREATE TABLE IF NOT EXISTS does not).
	for _, col := range []string{
		"llm_access INTEGER NOT NULL DEFAULT 0",
		"body_encrypted INTEGER NOT NULL DEFAULT 0",
		"source TEXT NOT NULL DEFAULT ''",
		"author TEXT NOT NULL DEFAULT ''",
		"client TEXT NOT NULL DEFAULT ''",
		"updated_by TEXT NOT NULL DEFAULT ''",
	} {
		if _, err := idx.db.Exec("ALTER TABLE notes_meta ADD COLUMN " + col); err != nil &&
			!strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

func (idx *Index) ReindexAll(notes []*domain.Note) error {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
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
	return tx.Commit()
}

func (idx *Index) UpsertNote(n *domain.Note) error {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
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
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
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
	return tx.Commit()
}

func (idx *Index) upsertNoteTx(tx *sql.Tx, n *domain.Note, replaceFTS bool) error {
	if n == nil || strings.TrimSpace(n.ID) == "" {
		return fmt.Errorf("note id is required")
	}
	// Content hash is computed from the note as the caller provided it (with
	// plaintext body), so it matches FileStore/Verifier/frontmatter hashes.
	hash := n.ContentHash()
	// Bodies encrypted at rest never enter the (plaintext) index, even when the
	// session is unlocked and the in-memory note carries the decrypted body.
	idxNote := *n
	if n.BodyEncrypted {
		idxNote.Body = ""
	}
	n = &idxNote
	weight, ok := idx.cfg.SensitivityWeight(n.Sensitivity)
	if !ok {
		return fmt.Errorf("unknown sensitivity %q", n.Sensitivity)
	}
	tagsJSON, _ := json.Marshal(n.Tags)
	aliasesJSON, _ := json.Marshal(n.Aliases)

	_, err := tx.Exec(`
INSERT INTO notes_meta (
	id, title, scope, project, sensitivity, sensitivity_weight, status,
	tags_json, aliases_json, rel_path, updated_at, content_hash, body,
	llm_access, body_encrypted, source, author, client, updated_by
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
	body=excluded.body,
	llm_access=excluded.llm_access,
	body_encrypted=excluded.body_encrypted,
	source=excluded.source,
	author=excluded.author,
	client=excluded.client,
	updated_by=excluded.updated_by
`,
		n.ID, n.Title, n.Scope, n.Project, n.Sensitivity, weight, n.Status,
		string(tagsJSON), string(aliasesJSON), n.RelPath, n.UpdatedAt, hash, n.Body,
		boolInt(n.LLMAccess), boolInt(n.BodyEncrypted), n.Source,
		n.Author, n.Client, n.UpdatedBy,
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
		// Authorship is searchable: agents can find their own notes by model
		// or client name ("notes written by claude-sonnet-4 via zcode").
		n.Author,
		n.Client,
		n.UpdatedBy,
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
		results, err = idx.execLikeFallback(rawQuery, q, maxWeight)
		if err != nil {
			return nil, err
		}
	}
	if len(results) == 0 {
		return idx.fuzzySearch(rawQuery, q, maxWeight)
	}
	return results, nil
}

// fuzzySearch rescues typo queries: compares query tokens against title/alias
// words of all accessible notes with bounded edit distance (Levenshtein).
func (idx *Index) fuzzySearch(rawQuery string, q domain.SearchQuery, maxWeight int) ([]domain.SearchResult, error) {
	where, args := buildFilterClause(q, maxWeight, "m")
	rows, err := idx.db.Query(fmt.Sprintf(`
SELECT m.id, m.title, m.scope, m.project, m.sensitivity, m.status,
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at,
       m.author, m.client, m.updated_by
FROM notes_meta m WHERE %s`, where), args...)
	if err != nil {
		return nil, err
	}
	// MaxOpenConns(1): an unclosed rows object would hold the only pooled
	// connection forever and deadlock every later query.
	defer rows.Close()
	type scored struct {
		r    domain.SearchResult
		dist int
	}
	tokens := []string{}
	for _, tok := range tokenizeClean(rawQuery) {
		if !stopWords[tok] && len([]rune(tok)) >= 3 {
			tokens = append(tokens, tok)
		}
	}
	if len(tokens) == 0 {
		return []domain.SearchResult{}, nil
	}
	// Fuzzy matches are low-confidence, but the caller's limit is respected:
	// 5 results when the query did not ask for more.
	maxResults := 5
	if q.Limit > 0 {
		maxResults = q.Limit
	}
	maxDist := func(word string) int {
		switch l := len([]rune(word)); {
		case l >= 7:
			return 3
		case l >= 5:
			return 2
		default:
			return 1
		}
	}
	var matches []scored
	var scanErr error
	for rows.Next() {
		var r domain.SearchResult
		var tagsStr, aliasesStr string
		if err := rows.Scan(&r.ID, &r.Title, &r.Scope, &r.Project, &r.Sensitivity, &r.Status,
			&tagsStr, &aliasesStr, &r.RelPath, &r.UpdatedAt, &r.Author, &r.Client, &r.UpdatedBy); err != nil {
			scanErr = err // do not swallow row corruption silently
			continue
		}
		_ = json.Unmarshal([]byte(tagsStr), &r.Tags)
		_ = json.Unmarshal([]byte(aliasesStr), &r.Aliases)
		best := -1
		meta := r.Title + " " + strings.Join(r.Aliases, " ") + " " + strings.Join(r.Tags, " ")
		words := tokenizeClean(meta + " " + domain.TranslitRuToEn(meta) + " " + TranslitEnToRu(meta))
		for _, tok := range tokens {
			for _, w := range words {
				if d := levenshtein(tok, w); d <= maxDist(w) && (best < 0 || d < best) {
					best = d
				}
			}
		}
		if best >= 0 {
			r.Snippet = "Нечёткое совпадение (расстояние " + fmt.Sprint(best) + "): " + r.Title
			r.Score = 0.5
			matches = append(matches, scored{r, best})
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].dist < matches[j].dist })
	out := make([]domain.SearchResult, 0, maxResults)
	for i, m := range matches {
		if i >= maxResults {
			break
		}
		out = append(out, m.r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, scanErr
}

// levenshtein computes the edit distance between two ASCII/rune strings.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

func (idx *Index) listFiltered(q domain.SearchQuery, maxWeight int) ([]domain.SearchResult, error) {
	where, args := buildFilterClause(q, maxWeight, "m")
	sqlStr := fmt.Sprintf(`
SELECT m.id, m.title, m.scope, m.project, m.sensitivity, m.status,
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at,
       m.author, m.client, m.updated_by, substr(m.body, 1, 240)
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
       m.author, m.client, m.updated_by,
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
       m.tags_json, m.aliases_json, m.rel_path, m.updated_at,
       m.author, m.client, m.updated_by, substr(m.body, 1, 240)
FROM notes_meta m
WHERE %s AND (
	skleroznik_lower(m.title) LIKE ? ESCAPE '\' OR skleroznik_lower(m.body) LIKE ? ESCAPE '\'
	OR skleroznik_lower(m.aliases_json) LIKE ? ESCAPE '\' OR skleroznik_lower(m.tags_json) LIKE ? ESCAPE '\'
	OR skleroznik_lower(m.title) LIKE ? ESCAPE '\' OR skleroznik_lower(m.body) LIKE ? ESCAPE '\' OR skleroznik_lower(m.id) LIKE ? ESCAPE '\'
	OR skleroznik_lower(m.author) LIKE ? ESCAPE '\' OR skleroznik_lower(m.client) LIKE ? ESCAPE '\' OR skleroznik_lower(m.updated_by) LIKE ? ESCAPE '\'
)
ORDER BY m.updated_at DESC
LIMIT ?
`, where)
	args = append(args, pattern, pattern, pattern, pattern, translitPattern, translitPattern, translitPattern,
		pattern, pattern, pattern, q.Limit)
	return idx.scanSearchResults(sqlStr, args, false)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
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
			clauses = append(clauses, fmt.Sprintf("(%s.project = ? OR %s.project = ?)", alias, alias))
			args = append(args, q.Project, domain.SlugifyID(q.Project))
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
	if q.EncryptedOnly {
		clauses = append(clauses, fmt.Sprintf("%s.body_encrypted = 1", alias))
	}
	if q.LLMOnly {
		clauses = append(clauses, fmt.Sprintf("%s.llm_access = 1", alias))
	}
	if q.Source != "" && q.Source != "all" && q.Source != "*" {
		if q.Source == "human" {
			// Notes created before the source field existed or hand-written in
			// .md carry no source: everything that is not explicitly
			// agent-created counts as human.
			clauses = append(clauses, fmt.Sprintf("(%s.source IS NULL OR %s.source != 'mcp')", alias, alias))
		} else {
			clauses = append(clauses, fmt.Sprintf("%s.source = ?", alias))
			args = append(args, q.Source)
		}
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
				&tagsStr, &aliasesStr, &r.RelPath, &r.UpdatedAt, &r.Author, &r.Client, &r.UpdatedBy,
				&r.Snippet, &r.Score)
		} else {
			err = rows.Scan(&r.ID, &r.Title, &r.Scope, &r.Project, &r.Sensitivity, &r.Status,
				&tagsStr, &aliasesStr, &r.RelPath, &r.UpdatedAt, &r.Author, &r.Client, &r.UpdatedBy,
				&r.Snippet)
			r.Score = 1.0
		}
		if err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsStr), &r.Tags)
		_ = json.Unmarshal([]byte(aliasesStr), &r.Aliases)
		r.Snippet = strings.TrimSpace(strings.ReplaceAll(r.Snippet, "\n", " "))
		// FTS matches can land in title/aliases/tags (body column empty for
		// at-rest-encrypted notes) — snippet() then yields an empty string.
		// Surface a metadata-based fallback instead of a blank fragment.
		if r.Snippet == "" && r.Title != "" {
			parts := []string{r.Title}
			if len(r.Tags) > 0 {
				parts = append(parts, "#"+strings.Join(r.Tags, " #"))
			}
			r.Snippet = "Совпадение в заголовке/метаданных: " + strings.Join(parts, " · ")
		}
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
