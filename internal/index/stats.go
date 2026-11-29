package index

// Read/edit statistics for notes. The guiding principle: counters and read
// dates are NEVER written into the .md files (that would churn Git diffs and
// spawn a .history snapshot on every view) — they live in this separate
// SQLite table and therefore survive ReindexAll, soft deletes and restores.

import (
	"database/sql"
	"time"
)

// NoteStats is one note_stats row plus the computed convenience fields
// (read_count, last_read_at) filled by StatsComputed.
type NoteStats struct {
	UIReads     int    `json:"ui_reads"`
	MCPReads    int    `json:"mcp_reads"`
	EditCount   int    `json:"edit_count"`
	LastUIRead  string `json:"last_ui_read_at"`
	LastMCPRead string `json:"last_mcp_read_at"`
	LastReadBy  string `json:"last_read_by"`

	// Computed on read (not stored).
	ReadCount int    `json:"read_count"`
	LastRead  string `json:"last_read_at"` // max(LastUIRead, LastMCPRead), UTC RFC3339
}

const statsSchema = `
CREATE TABLE IF NOT EXISTS note_stats (
	id TEXT PRIMARY KEY,
	ui_reads INTEGER NOT NULL DEFAULT 0,
	mcp_reads INTEGER NOT NULL DEFAULT 0,
	edit_count INTEGER NOT NULL DEFAULT 0,
	last_ui_read_at TEXT NOT NULL DEFAULT '',
	last_mcp_read_at TEXT NOT NULL DEFAULT '',
	last_read_by TEXT NOT NULL DEFAULT ''
);
`

// initStatsTable creates the table if needed (called after initSchema; a new
// table needs no ALTER TABLE migration).
func (idx *Index) initStatsTable() error {
	_, err := idx.db.Exec(statsSchema)
	return err
}

// compute fills the derived fields: read_count and last_read_at.
func (s *NoteStats) compute() {
	s.ReadCount = s.UIReads + s.MCPReads
	s.LastRead = maxTime(s.LastUIRead, s.LastMCPRead)
}

// maxTime returns the lexicographically greater RFC3339 timestamp ("" wins
// only when both are empty); both sides must be zero-terminated-or-UTC so the
// string compare equals the chronological one.
func maxTime(a, b string) string {
	if a >= b {
		return a
	}
	return b
}

// RecordRead bumps the read counter for actor ("ui" or "mcp") and stamps the
// reader identity (model/client for agents, "human" for the web UI).
func (idx *Index) RecordRead(id, actor, by string) {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	by = clampStr(by, 64)
	if actor == "mcp" {
		_, _ = idx.db.Exec(`
INSERT INTO note_stats (id, mcp_reads, last_mcp_read_at, last_read_by)
VALUES (?, 1, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	mcp_reads = mcp_reads + 1,
	last_mcp_read_at = excluded.last_mcp_read_at,
	last_read_by = excluded.last_read_by`,
			id, now, by)
		return
	}
	_, _ = idx.db.Exec(`
INSERT INTO note_stats (id, ui_reads, last_ui_read_at, last_read_by)
VALUES (?, 1, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	ui_reads = ui_reads + 1,
	last_ui_read_at = excluded.last_ui_read_at,
	last_read_by = excluded.last_read_by`,
		id, now, by)
}

// RecordEdit bumps the edit counter on every persisted note modification.
func (idx *Index) RecordEdit(id string) {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
	_, _ = idx.db.Exec(`
INSERT INTO note_stats (id, edit_count) VALUES (?, 1)
ON CONFLICT(id) DO UPDATE SET edit_count = edit_count + 1`, id)
}

// DeleteStats drops the row entirely — called ONLY on full deletion (Purge):
// a soft delete and a subsequent RestoreVersion must not lose statistics.
func (idx *Index) DeleteStats(id string) {
	idx.writeMu.Lock()
	defer idx.writeMu.Unlock()
	_, _ = idx.db.Exec(`DELETE FROM note_stats WHERE id = ?`, id)
}

// GetStats returns the stats of one note (zero-valued when never touched).
func (idx *Index) GetStats(id string) NoteStats {
	var s NoteStats
	var uiReads, mcpReads, editCount sql.NullInt64
	var lastUI, lastMCP, lastBy sql.NullString
	err := idx.db.QueryRow(`
SELECT ui_reads, mcp_reads, edit_count, last_ui_read_at, last_mcp_read_at, last_read_by
FROM note_stats WHERE id = ?`, id).
		Scan(&uiReads, &mcpReads, &editCount, &lastUI, &lastMCP, &lastBy)
	if err != nil {
		return s // sql.ErrNoRows or a db problem: zero stats, never fatal for a read
	}
	s.UIReads, s.MCPReads, s.EditCount = int(uiReads.Int64), int(mcpReads.Int64), int(editCount.Int64)
	s.LastUIRead, s.LastMCPRead, s.LastReadBy = lastUI.String, lastMCP.String, lastBy.String
	s.compute()
	return s
}

// ListStats returns stats for every note that has been read or edited.
func (idx *Index) ListStats() map[string]NoteStats {
	out := map[string]NoteStats{}
	rows, err := idx.db.Query(`
SELECT id, ui_reads, mcp_reads, edit_count, last_ui_read_at, last_mcp_read_at, last_read_by
FROM note_stats`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var s NoteStats
		var lastUI, lastMCP, lastBy sql.NullString
		if err := rows.Scan(&id, &s.UIReads, &s.MCPReads, &s.EditCount, &lastUI, &lastMCP, &lastBy); err != nil {
			continue
		}
		s.LastUIRead, s.LastMCPRead, s.LastReadBy = lastUI.String, lastMCP.String, lastBy.String
		s.compute()
		out[id] = s
	}
	_ = rows.Err()
	return out
}

// clampStr clips a stored identity string to n runes (defense in depth: the
// caller already sanitizes, but note_stats bypasses the frontmatter path).
func clampStr(v string, n int) string {
	if runes := []rune(v); len(runes) > n {
		return string(runes[:n])
	}
	return v
}
