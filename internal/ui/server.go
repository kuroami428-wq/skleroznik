package ui

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/lock"
	"skleroznik/internal/storage"
	"skleroznik/internal/vault"
	"skleroznik/internal/verifier"
)

//go:embed assets/index.html
var assetsFS embed.FS

type Server struct {
	cfg     *config.Config
	store   *storage.FileStore
	idx     *index.Index
	ver     *verifier.Verifier
	writeMu sync.Mutex // serializes store+index mutations from concurrent handlers
	auditMu sync.Mutex // serializes audit.jsonl writes and rotation reads
	baseURL string     // external deep-link base, e.g. http://127.0.0.1:7860
}

func NewServer(cfg *config.Config, store *storage.FileStore, idx *index.Index, ver *verifier.Verifier) *Server {
	return &Server{
		cfg:     cfg,
		store:   store,
		idx:     idx,
		ver:     ver,
		baseURL: "http://127.0.0.1:7860",
	}
}

// SetBaseURL derives the deep-link base from the daemon listen address:
// wildcard hosts (0.0.0.0, [::], empty) are normalized to 127.0.0.1 — the
// localOnly middleware refuses non-local Host headers anyway, so a deep link
// must always point at loopback to work in the user's browser. The host is
// re-joined via net.JoinHostPort so IPv6 addresses keep their brackets.
func (s *Server) SetBaseURL(addr string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// No port in the address (e.g. "127.0.0.1" or "http://127.0.0.1").
		host = strings.TrimPrefix(addr, "http://")
		host = strings.TrimSuffix(host, "/")
		port = ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	if port != "" {
		s.baseURL = "http://" + net.JoinHostPort(host, port)
	} else {
		s.baseURL = "http://" + host
	}
}

// noteURL returns the clickable deep link an agent can paste into the chat.
func (s *Server) noteURL(id string) string {
	return s.baseURL + "/?note=" + url.QueryEscape(id)
}

// sanitizeIdentity clips an authorship identity (MCP client/model from HTTP
// headers, or the model tool argument) to 64 printable characters before it
// lands in YAML frontmatter or the audit journal.
func sanitizeIdentity(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if runes := []rune(v); len(runes) > 64 {
		v = strings.TrimSpace(string(runes[:64]))
	}
	return v
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// formatActor renders a model and its client as one "model@client" identity.
func formatActor(model, client string) string {
	switch {
	case model != "" && client != "" && model != client:
		return model + "@" + client
	default:
		return firstNonEmpty(model, client)
	}
}

// mcpActor is the common identity for MCP writes: "model@client" when a model
// is known, otherwise just the client — "zcode@zcode" (add) and "mcp@zcode"
// (update) duplicate the client name without adding any information.
func mcpActor(model, mcpModel, client string) string {
	if m := firstNonEmpty(model, mcpModel); m != "" {
		return formatActor(m, client)
	}
	return firstNonEmpty(client, "mcp")
}

// noteJSON renders a note for API/MCP responses, adding the deep-link URL and
// the session-scoped LLM grant state (both transient, not part of the note).
func (s *Server) noteJSON(note *domain.Note, extra map[string]any) map[string]any {
	b, _ := json.Marshal(note)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	if note != nil {
		m["url"] = s.noteURL(note.ID)
		m["session_llm"] = lock.HasSessionLLM(note.ID)
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (s *Server) Start(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/note/", s.handleNoteRedirect)
	mux.HandleFunc("/audit", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/audit" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/?view=audit", http.StatusFound)
	})
	mux.HandleFunc("/api/search", s.handleSearch)
	mux.HandleFunc("/api/projects", s.handleProjects)
	mux.HandleFunc("/api/note", s.handleNote)
	mux.HandleFunc("/api/note-encrypt", s.handleNoteEncrypt)
	mux.HandleFunc("/api/verify", s.handleVerify)
	mux.HandleFunc("/api/lock", s.handleLock)
	mux.HandleFunc("/api/unlock", s.handleUnlock)
	mux.HandleFunc("/api/change-password", s.handleChangePassword)
	mux.HandleFunc("/api/encrypt", s.handleEncrypt)
	mux.HandleFunc("/api/decrypt", s.handleDecrypt)
	mux.HandleFunc("/api/llm-access", s.handleLLMAccess)
	mux.HandleFunc("/api/session-llm", s.handleSessionLLM)
	mux.HandleFunc("/api/delete", s.handleDelete)
	mux.HandleFunc("/api/meta", s.handleMeta)
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			s.handleConfigGet(w, r)
		case http.MethodPost:
			s.handleConfigPost(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/tree", s.handleTree)
	mux.HandleFunc("/api/history", s.handleHistory)
	mux.HandleFunc("/api/restore", s.handleRestore)
	mux.HandleFunc("/api/audit", s.handleAudit)
	mux.HandleFunc("/api/project/rename", s.handleProjectRename)
	mux.HandleFunc("/mcp", s.handleMCP)

	return s.localOnly(mux)
}

// localOnly protects the daemon from cross-origin browser tabs and DNS
// rebinding: the Host header is checked on every request (a rebinding attacker
// can spoof Origin-free GETs but not the Host), and mutating requests must
// carry a local Origin plus JSON bodies on /api and /mcp. Non-browser clients
// (curl, MCP agents) send no Origin and are unaffected.
func (s *Server) localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := r.Host; h != "" && !isLocalHost(h) {
			http.Error(w, "host mismatch", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if o := r.Header.Get("Origin"); o != "" && !isLocalOrigin(o) {
				http.Error(w, "cross-origin mutation rejected", http.StatusForbidden)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
				ct := r.Header.Get("Content-Type")
				if ct != "" && !strings.Contains(ct, "application/json") {
					http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func isLocalOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return isLocalHost(u.Host)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	maxSens := r.URL.Query().Get("max_sensitivity")
	if maxSens == "" {
		maxSens = "confidential"
	}
	projects, err := s.idx.ListProjects(maxSens)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, projects)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	sq := domain.SearchQuery{
		Query:          q.Get("q"),
		Scope:          q.Get("scope"),
		Project:        q.Get("project"),
		MaxSensitivity: q.Get("max_sensitivity"),
		Status:         q.Get("status"),
		Tag:            q.Get("tag"),
		EncryptedOnly:  q.Get("encrypted") == "1" || q.Get("encrypted") == "true",
		LLMOnly:        q.Get("llm_only") == "1" || q.Get("llm_only") == "true",
		Source:         q.Get("source"),
		Limit:          limit,
	}
	results, err := s.idx.Search(sq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, results)
}

func (s *Server) handleNote(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		maxSens := r.URL.Query().Get("max_sensitivity")
		if maxSens == "" {
			maxSens = "confidential"
		}
		s.deleteNoteChecked(w, id, maxSens, r.URL.Query().Get("purge") == "true" || r.URL.Query().Get("purge") == "1")

	case http.MethodGet:
		id := r.URL.Query().Get("id")
		maxSens := r.URL.Query().Get("max_sensitivity")
		if maxSens == "" {
			maxSens = "confidential"
		}
		note, err := s.store.GetByID(id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		noteW, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
		maxW, ok2 := s.cfg.SensitivityWeight(maxSens)
		if !ok1 || !ok2 || noteW > maxW {
			http.Error(w, "access denied for note sensitivity", http.StatusForbidden)
			return
		}
		// Per-note decryption with the password typed into the UI field: no
		// session needed. Wrong/absent password → the ciphertext stays (the
		// user sees the blob, per the requested UX). enc:v3 bodies open with
		// the same password by unwrapping the private key from vault.key.enc.
		if note.BodyEncrypted && note.BodyLocked {
			if pw := r.Header.Get("X-Body-Password"); pw != "" {
				if strings.HasPrefix(note.Body, vault.BodyEncPrefixV3) {
					if priv, err := vault.UnlockPrivateKey(s.store.VaultDir(), pw); err == nil {
						if plain, err := vault.UnsealEnvelope(note.Body, priv); err == nil {
							note.Body = plain
							note.BodyLocked = false
						}
					}
				} else if plain, err := vault.UnsealBody(note.Body, pw); err == nil {
					note.Body = plain
					note.BodyLocked = false
				}
			}
		}
		secretKey := r.Header.Get("X-Vault-Secret")
		if secretKey == "" {
			secretKey = r.URL.Query().Get("secret")
		}
		if secretKey != "" && vault.HasPlaceholders(note.Body) {
			v := vault.New(s.store.VaultDir())
			unsealed, _, err := v.UnsealText(note.Body, secretKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			note.Body = unsealed
		}
		// A read counts only when the body is actually visible to the user
		// (locked ciphertext is not a read) and the fetch is not a service
		// reread after a mutation — those pass ?notrack=1 so saving, restoring
		// or bulk ops do not inflate the view counter.
		if !note.BodyLocked && r.URL.Query().Get("notrack") != "1" {
			s.idx.RecordRead(note.ID, "ui", "human")
		}
		st := s.idx.GetStats(note.ID)
		writeJSON(w, s.noteJSON(note, map[string]any{
			"ui_reads":     st.UIReads,
			"mcp_reads":    st.MCPReads,
			"read_count":   st.ReadCount,
			"edit_count":   st.EditCount,
			"last_read_at": st.LastRead,
			"last_read_by": st.LastReadBy,
		}))

	case http.MethodPost:
		var req struct {
			ID          string   `json:"id"`
			Title       string   `json:"title"`
			Scope       string   `json:"scope"`
			Project     string   `json:"project"`
			Sensitivity string   `json:"sensitivity"`
			Tags        []string `json:"tags"`
			Aliases     []string `json:"aliases"`
			Supersedes  []string `json:"supersedes"` // nil = keep the existing list on edit
			Status      string   `json:"status"`
			Body        string   `json:"body"`
			KeepBody    bool     `json:"keep_body"` // body untouched (locked notes): reuse the stored body
			Secret      string   `json:"secret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ID == "" {
			req.ID = domain.SlugifyID(req.Title)
		}
		note := &domain.Note{
			Frontmatter: domain.Frontmatter{
				ID:          req.ID,
				Title:       req.Title,
				Scope:       req.Scope,
				Project:     req.Project,
				Sensitivity: req.Sensitivity,
				Status:      "draft",
				Tags:        req.Tags,
				Aliases:     req.Aliases,
				Supersedes:  req.Supersedes,
				Author:      "human",
				Client:      "web-ui",
				UpdatedBy:   "human",
				CreatedAt:   time.Now().Format("2006-01-02"),
			},
			Body: req.Body,
		}
		note.Source = "human" // edits below keep the original creator
		// Preserve immutable history fields on edit; keep_body reuses the stored
		// body of an at-rest-encrypted note (plaintext when the session is open,
		// the ciphertext blob otherwise) instead of overwriting it with "".
		var existing *domain.Note
		var existingLocked bool
		if e, err := s.store.GetByID(note.ID); err == nil && e != nil {
			existing = e
			note.CreatedAt = existing.CreatedAt
			note.LLMAccess = existing.LLMAccess
			// Authorship of the creator survives UI edits; only UpdatedBy moves.
			note.Author = existing.Author
			note.Client = existing.Client
			if req.Supersedes != nil {
				note.Supersedes = req.Supersedes
			} else {
				note.Supersedes = existing.Supersedes
			}
			note.Source = existing.Source
			if req.KeepBody && existing.BodyEncrypted {
				note.Body = existing.Body
				existingLocked = existing.BodyLocked
			}
		}

		// Vault secrets: an explicit secret wins, otherwise the session master
		// password seals them (SKLV2).
		secretKey := req.Secret
		if secretKey == "" {
			secretKey, _ = lock.MasterPassword()
		}
		if vault.HasSecrets(note.Body) && secretKey != "" {
			v := vault.New(s.store.VaultDir())
			if sealed, _, err := v.SealText(note.Body, secretKey); err == nil {
				note.Body = sealed
			}
		}

		if existingLocked {
			// The body is unreadable ciphertext: static rules cannot inspect it,
			// so prior verification notes stand and promotion is rejected (the
			// same guard as handleVerify for locked bodies).
			note.VerificationNotes = existing.VerificationNotes
			switch req.Status {
			case "verified":
				http.Error(w, "тело залочено: статическая проверка невозможна — разлочьте сессию и повторите", http.StatusConflict)
				return
			case "deprecated":
				note.Status = "deprecated"
			default:
				note.Status = "draft"
			}
		} else {
			// Static checks run on the plaintext BEFORE any encryption, so the
			// forbidden-pattern rules never inspect base64 blobs.
			issues := s.ver.RunStaticChecks(note)
			note.VerificationNotes = issues

			// Explicit promotion: "verified" requires a clean static pass.
			switch req.Status {
			case "verified":
				if len(issues) > 0 {
					http.Error(w, "cannot promote to verified: "+strings.Join(issues, "; "), http.StatusBadRequest)
					return
				}
				note.Status = "verified"
				note.VerifiedAt = time.Now().Format(time.RFC3339)
				note.VerifiedHash = note.ContentHash()
			case "deprecated":
				note.Status = "deprecated"
			default:
				note.Status = "draft"
			}
		}

		// At-rest encryption: an explicit body password works without a session,
		// and the session master password is used automatically when present
		// (storage encrypts a copy in that case — see FileStore.save).
		if _, sessionOK := lock.MasterPassword(); !sessionOK && s.cfg.EncryptsLevel(note.Sensitivity) && !vault.IsEncryptedBody(note.Body) {
			if pw := r.Header.Get("X-Body-Password"); pw != "" {
				if sealed, err := vault.SealBody(note.Body, pw); err == nil {
					note.Body = sealed
					note.BodyEncrypted = true
				}
			}
		}

		s.writeMu.Lock()
		// Re-read under the write lock: a concurrent edit or llm_access flip
		// between the early read and this save must not be clobbered. The
		// re-read also decides whether this counts as an edit: a note created
		// concurrently between the early read and this lock is an update.
		existed := existing != nil
		if e, err := s.store.GetByID(note.ID); err == nil && e != nil {
			existed = true
			note.CreatedAt = e.CreatedAt
			note.LLMAccess = e.LLMAccess
			note.Author = e.Author
			note.Client = e.Client
			note.Source = e.Source
			if req.Supersedes != nil {
				note.Supersedes = req.Supersedes
			} else {
				note.Supersedes = e.Supersedes
			}
			if req.KeepBody && e.BodyEncrypted {
				note.Body = e.Body
				existingLocked = e.BodyLocked
			}
		}
		saveErr := s.store.Save(note)
		if saveErr == nil && existed {
			s.idx.RecordEdit(note.ID) // edit of an existing note, not a fresh save
		}
		var idxErr error
		if saveErr == nil {
			idxErr = s.idx.UpsertNote(note)
		}
		s.writeMu.Unlock()
		if saveErr != nil {
			http.Error(w, saveErr.Error(), http.StatusBadRequest)
			return
		}
		if idxErr != nil {
			http.Error(w, idxErr.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, s.noteJSON(note, nil))

	default:
		http.Error(w, fmt.Sprintf("method %s not allowed", r.Method), http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	note, err := s.store.GetByID(id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	maxSens := r.URL.Query().Get("max_sensitivity")
	if maxSens == "" {
		maxSens = "confidential"
	}
	noteW, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
	maxW, ok2 := s.cfg.SensitivityWeight(maxSens)
	if !ok1 || !ok2 || noteW > maxW {
		http.Error(w, "access denied for note sensitivity", http.StatusForbidden)
		return
	}
	if note.BodyLocked {
		http.Error(w, "тело залочено: разлочьте сессию перед фактчекингом", http.StatusConflict)
		return
	}
	rep, err := s.ver.VerifyFull(r.Context(), note)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	note.Status = rep.PromotedStatus
	note.VerificationNotes = rep.Issues
	if rep.PromotedStatus == "verified" {
		note.VerifiedAt = rep.CheckedAt
		note.VerifiedHash = rep.ContentHash
	} else {
		note.VerifiedAt, note.VerifiedHash = "", ""
	}
	s.writeMu.Lock()
	saveErr := s.store.Save(note)
	if saveErr == nil {
		saveErr = s.idx.UpsertNote(note)
	}
	s.writeMu.Unlock()
	if saveErr != nil {
		http.Error(w, saveErr.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

// handleDelete removes a note (UI delete button / thin clients).
func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID             string `json:"id"`
		MaxSensitivity string `json:"max_sensitivity"`
		Purge          bool   `json:"purge"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	maxSens := req.MaxSensitivity
	if maxSens == "" {
		maxSens = "confidential"
	}
	s.deleteNoteChecked(w, req.ID, maxSens, req.Purge)
}

// deleteNoteChecked deletes a note after the sensitivity ceiling check. With
// purge the file, its .history snapshots and cached plaintext are removed for
// good; otherwise a history snapshot is kept (the soft delete). Purging a
// soft-deleted note (.md already gone, only .history tails remain) still
// cleans those tails up — but only with restricted clearance, since the note's
// sensitivity can no longer be read from disk.
func (s *Server) deleteNoteChecked(w http.ResponseWriter, id, maxSens string, purge bool) {
	note, err := s.store.GetByID(id)
	if err != nil {
		if purge && maxSens == "restricted" && errors.Is(err, storage.ErrNotFound) {
			// Purge slugifies internally; stats must be keyed the same way or
			// a non-slug id would leave an orphan row in note_stats.
			id = domain.SlugifyID(id)
			s.writeMu.Lock()
			delErr := s.store.Purge(id)
			s.writeMu.Unlock()
			if delErr != nil {
				http.Error(w, delErr.Error(), http.StatusInternalServerError)
				return
			}
			s.idx.DeleteStats(id) // full deletion: stats die with the note
			writeJSON(w, map[string]any{"deleted": id, "purged": true})
			return
		}
		writeStoreError(w, err)
		return
	}
	noteW, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
	maxW, ok2 := s.cfg.SensitivityWeight(maxSens)
	if !ok1 || !ok2 || noteW > maxW {
		http.Error(w, "access denied for note sensitivity", http.StatusForbidden)
		return
	}
	s.writeMu.Lock()
	var delErr error
	if purge {
		delErr = s.store.Purge(note.ID)
	} else {
		delErr = s.store.Delete(note.ID)
	}
	if delErr == nil {
		delErr = s.idx.DeleteNote(note.ID)
	}
	if delErr == nil && purge {
		s.idx.DeleteStats(note.ID) // full deletion: stats die with the note
	}
	s.writeMu.Unlock()
	if delErr != nil {
		http.Error(w, delErr.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"deleted": note.ID, "purged": purge})
}

// handleMeta returns the UI configuration: scopes (with allow_projects and
// allowed sensitivities), sensitivity levels, encryption settings and the
// count of already-encrypted bodies (drives the first-password UX).
// handleConfigGet serves the web config editor: the path of the active
// skleroznik.yaml, the raw file text (comments preserved) and the structured
// view the form tab edits.
func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	raw := ""
	if s.cfg.SourcePath != "" {
		if b, err := os.ReadFile(s.cfg.SourcePath); err == nil {
			raw = string(b)
		}
	}
	writeJSON(w, map[string]any{
		"path":     s.cfg.SourcePath,
		"raw_yaml": raw,
		// Structured view of the fields the form edits (plus read-only paths
		// shown for orientation).
		"encryption":            s.cfg.Encryption,
		"forbidden_patterns":    s.cfg.Verifier.ForbiddenPatterns,
		"max_history_depth":     s.cfg.Storage.MaxHistoryDepth,
		"auto_reindex_on_start": s.cfg.Index.AutoReindexOnStart,
		"storage_root":          s.cfg.Storage.Root,
		"index_db_path":         s.cfg.Index.DBPath,
		"scopes":                s.cfg.Scopes,
	})
}

// handleConfigPost validates and atomically saves skleroznik.yaml. Two modes:
// a full raw_yaml replacement, or mode=form — a patch of the editor's fields
// (encryption, forbidden_patterns, max_history_depth, auto_reindex_on_start)
// merged onto the current config so the untouched sections survive.
//
// The running daemon keeps pointers to the loaded config everywhere (FileStore,
// Index, Verifier, the fsnotify watcher), so nothing is swapped in memory:
// the file is saved, the response always reports restart_required=true, and
// the restart picks the new file up. That trades instant hot-reload for zero
// in-memory races.
func (s *Server) handleConfigPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawYAML            string                    `json:"raw_yaml"`
		Mode               string                    `json:"mode"`
		Encryption         *config.EncryptionConfig  `json:"encryption"`
		ForbiddenPatterns  []config.ForbiddenPattern `json:"forbidden_patterns"`
		MaxHistoryDepth    *int                      `json:"max_history_depth"`
		AutoReindexOnStart *bool                     `json:"auto_reindex_on_start"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if s.cfg.SourcePath == "" {
		http.Error(w, "config source path is unknown (started without a file?)", http.StatusInternalServerError)
		return
	}

	switch {
	case req.RawYAML != "":
		// Validate the exact text the user saved (ParseBytes applies the same
		// ~/ expansion and defaults the daemon used at boot); the text itself
		// is written back byte-for-byte, comments survive.
		if _, err := config.ParseBytes([]byte(req.RawYAML)); err != nil {
			http.Error(w, "config validation failed: "+err.Error(), http.StatusBadRequest)
			return
		}
	case req.Mode == "form":
		// Patch the form fields onto the raw file text — not onto the expanded
		// in-memory config — so ~/ paths in skleroznik.yaml stay relative and
		// the YAML tab does not desync after a form save. Validation runs on a
		// fully expanded copy of the patched text.
		rawData, err := os.ReadFile(s.cfg.SourcePath)
		if err != nil {
			http.Error(w, "read config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		var c config.Config
		if err := yaml.Unmarshal(rawData, &c); err != nil {
			http.Error(w, "current skleroznik.yaml does not parse: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.Encryption != nil {
			c.Encryption = *req.Encryption
		}
		if req.ForbiddenPatterns != nil {
			c.Verifier.ForbiddenPatterns = req.ForbiddenPatterns
		}
		if req.MaxHistoryDepth != nil {
			c.Storage.MaxHistoryDepth = *req.MaxHistoryDepth
		}
		if req.AutoReindexOnStart != nil {
			c.Index.AutoReindexOnStart = *req.AutoReindexOnStart
		}
		patched, err := yaml.Marshal(&c)
		if err != nil {
			http.Error(w, "YAML marshal error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := config.ParseBytes(patched); err != nil {
			http.Error(w, "config validation failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		req.RawYAML = string(patched) // the patched (unexpanded) text is what gets written
	default:
		http.Error(w, `provide either "raw_yaml" or "mode":"form"`, http.StatusBadRequest)
		return
	}

	dataToWrite := []byte(req.RawYAML)
	// Atomic save: temp file next to the target (same filesystem), 0o600,
	// then rename — a crash mid-write never truncates the real config.
	dir := filepath.Dir(s.cfg.SourcePath)
	tmp, err := os.CreateTemp(dir, ".skleroznik-yaml-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(dataToWrite); err != nil {
		tmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmp.Close(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.Rename(tmpName, s.cfg.SourcePath); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ok = true
	s.audit("ui", "update-config", "", "")
	writeJSON(w, map[string]any{"saved": true, "applied": false, "restart_required": true})
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	notes, err := s.store.ScanAll()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	encrypted := 0
	for _, n := range notes {
		if n.BodyEncrypted {
			encrypted++
		}
	}
	writeJSON(w, map[string]any{
		"scopes":          s.cfg.Scopes,
		"sensitivities":   s.cfg.Sensitivities,
		"default_scope":   s.cfg.DefaultScope(),
		"encryption":      s.cfg.Encryption,
		"encrypted_count": encrypted,
		"has_keypair":     vault.HasKeyPair(s.store.VaultDir()),
	})
}

// handleTree returns lightweight metadata for every accessible note — the
// sidebar tree and feed render from it without heavy snippets.
func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	maxSens := r.URL.Query().Get("max_sensitivity")
	if maxSens == "" {
		maxSens = "confidential"
	}
	notes, err := s.store.ScanAll()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	maxW, okMax := s.cfg.SensitivityWeight(maxSens)
	stats := s.idx.ListStats()
	items := make([]map[string]any, 0, len(notes))
	for _, n := range notes {
		nw, ok := s.cfg.SensitivityWeight(n.Sensitivity)
		if !ok || !okMax || nw > maxW {
			continue
		}
		item := map[string]any{
			"id":             n.ID,
			"title":          n.Title,
			"scope":          n.Scope,
			"project":        n.Project,
			"sensitivity":    n.Sensitivity,
			"status":         n.Status,
			"tags":           n.Tags,
			"llm_access":     n.LLMAccess,
			"body_encrypted": n.BodyEncrypted,
			"body_locked":    n.BodyLocked,
			"session_llm":    lock.HasSessionLLM(n.ID),
			"source":         n.Source,
			"author":         n.Author,
			"client":         n.Client,
			"updated_by":     n.UpdatedBy,
			"updated_at":     n.UpdatedAt,
		}
		if st, ok := stats[n.ID]; ok {
			item["ui_reads"] = st.UIReads
			item["mcp_reads"] = st.MCPReads
			item["read_count"] = st.ReadCount
			item["edit_count"] = st.EditCount
			item["last_read_at"] = st.LastRead
			item["last_read_by"] = st.LastReadBy
		}
		items = append(items, item)
	}
	writeJSON(w, items)
}

// handleLock reports session status (GET) or locks the session immediately (POST).
func (s *Server) handleLock(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{
			"unlocked":   lock.HasSession(),
			"expires_at": lock.ExpiresAt().Format(time.RFC3339),
		})
	case http.MethodPost:
		lock.ClearKey()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, fmt.Sprintf("method %s not allowed", r.Method), http.StatusMethodNotAllowed)
	}
}

// handleUnlock derives the session key from the password posted from the web UI.
func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Password) == "" {
		http.Error(w, "password required", http.StatusBadRequest)
		return
	}
	if err := lock.SetMasterPassword(req.Password, s.cfg.LockTTL()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// One-way envelope (SKLB3): on first unlock create the X25519 pair
	// (vault.pub in the clear + private key wrapped with the password); on
	// every unlock load the decrypted private key into RAM. This MUST happen
	// before the verification scan — enc:v3 bodies open via the envelope key.
	//
	// The password MUST also open the existing vault.key.enc: otherwise a
	// second "new password" (with encrypted_count == 0 on screen) would leave
	// the daemon unlocked under a password that can never unwrap the envelope
	// key, making every future enc:v3 note permanently unreadable.
	if _, err := vault.EnsureKeyPair(s.store.VaultDir(), req.Password); err != nil {
		lock.ClearKey() // also zeroes the envelope key
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	priv, kerr := vault.UnlockPrivateKey(s.store.VaultDir(), req.Password)
	if kerr != nil {
		lock.ClearKey()
		http.Error(w, "invalid master password", http.StatusUnauthorized)
		return
	}
	lock.SetEnvelopeKey(priv)
	// Existing encrypted notes must open with the new password; otherwise the session stays locked.
	notes, err := s.store.ScanAll()
	if err != nil {
		lock.ClearKey()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, n := range notes {
		if n.BodyEncrypted && n.BodyLocked {
			lock.ClearKey() // also zeroes the envelope key
			http.Error(w, "invalid master password", http.StatusUnauthorized)
			return
		}
	}
	writeJSON(w, map[string]any{
		"unlocked":   true,
		"expires_at": time.Now().Add(s.cfg.LockTTL()).Format(time.RFC3339),
	})
}

// handleEncrypt bulk-encrypts plaintext bodies of configured sensitivity levels.
func (s *Server) handleEncrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !lock.HasSession() {
		http.Error(w, "сессия не разлочена: сначала unlock", http.StatusConflict)
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	notes, err := s.store.ScanAll()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	encrypted, locked := 0, 0
	for _, n := range notes {
		if n.BodyLocked {
			locked++
			continue
		}
		if !s.cfg.EncryptsLevel(n.Sensitivity) || n.BodyEncrypted || strings.TrimSpace(n.Body) == "" {
			continue
		}
		if err := s.store.Save(n); err != nil {
			http.Error(w, fmt.Sprintf("%s: %v", n.ID, err), http.StatusInternalServerError)
			return
		}
		// n.Body is plaintext (save encrypts a copy); refresh the index so no
		// plaintext lingers in SQLite after encryption.
		if err := s.idx.UpsertNote(n); err != nil {
			http.Error(w, fmt.Sprintf("%s: %v", n.ID, err), http.StatusInternalServerError)
			return
		}
		encrypted++
	}
	writeJSON(w, map[string]any{"encrypted": encrypted, "skipped_locked": locked})
}

// handleDecrypt bulk-removes at-rest encryption (bodies return to plaintext on disk).
func (s *Server) handleDecrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !lock.HasSession() {
		http.Error(w, "сессия не разлочена: сначала unlock", http.StatusConflict)
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	notes, err := s.store.ScanAll()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	decrypted := 0
	for _, n := range notes {
		if !n.BodyEncrypted || n.BodyLocked {
			continue
		}
		if err := s.store.SavePlain(n); err != nil {
			http.Error(w, fmt.Sprintf("%s: %v", n.ID, err), http.StatusInternalServerError)
			return
		}
		// Refresh the index so the decrypted body becomes searchable immediately.
		if err := s.idx.UpsertNote(n); err != nil {
			http.Error(w, fmt.Sprintf("%s: %v", n.ID, err), http.StatusInternalServerError)
			return
		}
		decrypted++
	}
	writeJSON(w, map[string]any{"decrypted": decrypted})
}

// handleLLMAccess flips the per-note "allow LLM" flag without touching the body.
func (s *Server) handleLLMAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string `json:"id"`
		Allowed bool   `json:"allowed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	s.writeMu.Lock()
	note, err := s.store.SetLLMAccess(req.ID, req.Allowed)
	var idxErr error
	if err == nil {
		idxErr = s.idx.UpsertNote(note) // keep the llm_access filter column fresh
	}
	s.writeMu.Unlock()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if idxErr != nil {
		http.Error(w, idxErr.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, s.noteJSON(note, nil))
}

// handleSessionLLM grants or revokes a RAM-only per-note LLM access grant
// (nothing is written to the .md frontmatter; it dies with the session).
func (s *Server) handleSessionLLM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string `json:"id"`
		Allowed bool   `json:"allowed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	if req.Allowed {
		lock.GrantSessionLLM(req.ID)
	} else {
		lock.RevokeSessionLLM(req.ID)
	}
	writeJSON(w, map[string]any{"id": req.ID, "session_llm": req.Allowed})
}

// handleHistory lists a note's .history versions or previews one snapshot
// (?file=...). Preview is sensitivity-gated and decrypts when the session
// allows it.
func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	maxSens := r.URL.Query().Get("max_sensitivity")
	if maxSens == "" {
		maxSens = "confidential"
	}
	maxW, okMax := s.cfg.SensitivityWeight(maxSens)
	if !okMax {
		http.Error(w, "invalid max_sensitivity", http.StatusBadRequest)
		return
	}
	if file := r.URL.Query().Get("file"); file != "" {
		note, err := s.store.GetVersion(id, file)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		nw, ok := s.cfg.SensitivityWeight(note.Sensitivity)
		if !ok || nw > maxW {
			http.Error(w, "access denied for snapshot sensitivity", http.StatusForbidden)
			return
		}
		writeJSON(w, s.noteJSON(note, map[string]any{"file": file}))
		return
	}
	versions, err := s.store.ListVersions(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": id, "versions": versions})
}

// handleRestore rolls a note back to a .history snapshot (UI history modal).
func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID             string `json:"id"`
		File           string `json:"file"`
		MaxSensitivity string `json:"max_sensitivity"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" || req.File == "" {
		http.Error(w, "id and file required", http.StatusBadRequest)
		return
	}
	maxSens := req.MaxSensitivity
	if maxSens == "" {
		maxSens = "confidential"
	}
	s.writeMu.Lock()
	err := s.store.RestoreVersion(req.ID, req.File, maxSens)
	var idxErr error
	var fresh *domain.Note
	if err == nil {
		fresh, err = s.store.GetByID(req.ID)
		if err == nil {
			idxErr = s.idx.UpsertNote(fresh)
		}
	}
	s.writeMu.Unlock()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if idxErr != nil {
		http.Error(w, idxErr.Error(), http.StatusInternalServerError)
		return
	}
	s.audit("ui", "restore", fresh.ID, fresh.Sensitivity)
	writeJSON(w, s.noteJSON(fresh, nil))
}

// handleAudit returns the tail of the access log journal (audit.jsonl). When
// the active file does not fill the requested limit, the tail of the rotated
// audit.jsonl.1 is stitched in (chronological order: .1 first, then active).
// The response carries the overall record count so the UI can show
// "shown X of total". A missing file is not an error: nothing logged yet.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	noteID := r.URL.Query().Get("note_id")
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	path, err := auditPath()
	if err != nil {
		writeJSON(w, map[string]any{"total": 0, "rows": []any{}})
		return
	}
	readFile := func(p string) (lines []string) {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}
	parse := func(lines []string, out []map[string]any) []map[string]any {
		for _, line := range lines {
			if line == "" {
				continue
			}
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if noteID != "" && rec["note_id"] != noteID {
				continue
			}
			out = append(out, rec)
		}
		return out
	}
	// total counts every valid record on disk (both files), not just the tail.
	total := len(parse(readFile(path+".1"), nil)) + len(parse(readFile(path), nil))
	// Chronological order: rotated .1 holds older records, so it comes first;
	// the last `limit` of the union is the requested tail.
	rows := parse(readFile(path+".1"), nil)
	rows = parse(readFile(path), rows)
	if len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	writeJSON(w, map[string]any{"total": total, "rows": rows})
}

// handleNoteEncrypt encrypts (true) or decrypts (false) a single note's body
// on demand. Encryption works with an open session (enc:v2, master password)
// or, with the session locked, via the one-way envelope (enc:v3) when the
// keypair exists; decryption requires an open session.
func (s *Server) handleNoteEncrypt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string `json:"id"`
		Encrypt bool   `json:"encrypt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	s.writeMu.Lock()
	note, err := s.store.GetByID(req.ID)
	if err != nil {
		s.writeMu.Unlock()
		writeStoreError(w, err)
		return
	}
	switch {
	case req.Encrypt && note.BodyEncrypted:
		s.writeMu.Unlock()
		http.Error(w, "тело уже зашифровано", http.StatusConflict)
		return
	case req.Encrypt && lock.HasSession():
		// Seal with the session master password (enc:v2) and persist as-is.
		pw, _ := lock.MasterPassword()
		sealed, serr := vault.SealBody(note.Body, pw)
		if serr != nil {
			s.writeMu.Unlock()
			http.Error(w, serr.Error(), http.StatusInternalServerError)
			return
		}
		note.Body = sealed
		err = s.store.SavePlain(note)
	case req.Encrypt:
		// Session locked: seal via the one-way envelope if the keypair exists.
		pub, perr := vault.LoadPublicKey(s.store.VaultDir())
		if perr != nil {
			s.writeMu.Unlock()
			http.Error(w, "сессия заперта и пара ключей конверта ещё не создана: разлочьте сессию (замок 🔒)", http.StatusConflict)
			return
		}
		sealed, serr := vault.SealEnvelope([]byte(note.Body), pub)
		if serr != nil {
			s.writeMu.Unlock()
			http.Error(w, serr.Error(), http.StatusInternalServerError)
			return
		}
		note.Body = sealed
		note.LLMAccess = false // written-only for agents
		err = s.store.SavePlain(note)
	default:
		// Decrypt: needs the plaintext in memory, i.e. an open session.
		if note.BodyEncrypted && note.BodyLocked {
			s.writeMu.Unlock()
			http.Error(w, "тело залочено: разлочьте сессию, чтобы расшифровать", http.StatusConflict)
			return
		}
		if !note.BodyEncrypted {
			s.writeMu.Unlock()
			http.Error(w, "тело уже в открытом виде", http.StatusConflict)
			return
		}
		err = s.store.SavePlain(note)
	}
	var idxErr error
	if err == nil {
		idxErr = s.idx.UpsertNote(note)
	}
	s.writeMu.Unlock()
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if idxErr != nil {
		http.Error(w, idxErr.Error(), http.StatusInternalServerError)
		return
	}
	s.audit("ui", "encrypt-note", note.ID, note.Sensitivity)
	writeJSON(w, s.noteJSON(note, nil))
}

// handleChangePassword rekeys the whole base under a new master password:
// every enc:v1/v2/v3 body is decrypted with the old password and re-sealed
// with the new one, vault.key.enc is re-wrapped, and the live session is
// switched to the new password. The store transaction stages files before
// renaming, so a failure keeps the originals.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
		strings.TrimSpace(req.NewPassword) == "" || strings.TrimSpace(req.OldPassword) == "" {
		http.Error(w, "old_password and new_password required", http.StatusBadRequest)
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	// A fully unencrypted base (no keypair, no encrypted notes) has nothing to
	// verify the old password against — accept the change as the initial setup.
	rekeyed, err := s.store.Rekey(req.OldPassword, req.NewPassword)
	if err != nil {
		if strings.Contains(err.Error(), "старый пароль") {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Switch the live session (zeroes the old password, bumps the generation)
	// and load the re-wrapped envelope key.
	if err := lock.SetMasterPassword(req.NewPassword, s.cfg.LockTTL()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if vault.HasKeyPair(s.store.VaultDir()) {
		if priv, err := vault.UnlockPrivateKey(s.store.VaultDir(), req.NewPassword); err == nil {
			lock.SetEnvelopeKey(priv)
		}
	}
	s.audit("ui", "change-password", "", "")
	writeJSON(w, map[string]any{"rekeyed": rekeyed, "unlocked": true})
}

// handleProjectRename moves every note of a project to the new project slug
// (files move via Save, the index is refreshed per note).
func (s *Server) handleProjectRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Scope   string `json:"scope"`
		Project string `json:"project"`
		NewName string `json:"new_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Scope == "" || req.Project == "" || strings.TrimSpace(req.NewName) == "" {
		http.Error(w, "scope, project and new_name required", http.StatusBadRequest)
		return
	}
	newSlug := domain.SlugifyID(req.NewName)
	if newSlug == "" || newSlug == req.Project {
		http.Error(w, "новое имя проекта пустое или совпадает со старым", http.StatusBadRequest)
		return
	}
	s.writeMu.Lock()
	moved := 0
	var firstErr error
	notes, err := s.store.ScanAll()
	if err == nil {
		for _, n := range notes {
			if n.Scope != req.Scope || n.Project != req.Project {
				continue
			}
			n.Project = newSlug
			if err := s.store.Save(n); err != nil {
				firstErr = fmt.Errorf("%s: %w", n.ID, err)
				break
			}
			if err := s.idx.UpsertNote(n); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", n.ID, err)
			}
			moved++
		}
	} else {
		firstErr = err
	}
	// Remove the old project folder when it is left empty by the move.
	if firstErr == nil && moved > 0 {
		if sc, ok := s.cfg.Scopes[req.Scope]; ok {
			_ = os.Remove(filepath.Join(s.cfg.Storage.Root, sc.Path, req.Project))
		}
	}
	s.writeMu.Unlock()
	if firstErr != nil {
		http.Error(w, firstErr.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"scope": req.Scope, "from": req.Project, "to": newSlug, "moved": moved})
}

// --- MCP over HTTP (Streamable, JSON responses) for AI agents ---

// mcpInstructions is delivered to every client in the initialize response so
// all agents learn the knowledge-base conventions and the encryption-access
// protocol without any extra configuration. The deep-link base is baked in so
// agents paste ready URLs instead of inventing them.
func (s *Server) mcpInstructions() string {
	return fmt.Sprintf(`Skleroznik: shared knowledge base; sensitivity levels public<internal<confidential<restricted. Search here first (skleroznik_search), details via skleroznik_get.
NOTE STYLE: Write ultra-concise notes: literally a few words — commands, paths, root cause → fix. No fluff, no long intros, no session logs, no decorative formatting/dividers. Target ≤ 30 lines; split large topics into small [[id]]-linked notes.
USER LINK: every response carries "url" (%s/?note=<id>). Give it to the user — one click opens the note in the web UI (password field appears there if encrypted).
ENCRYPTED BODIES: body_locked:true and/or access_hint means the body is hidden by encryption. Never guess content. Ask the user to open %s/?note=<id>, unlock the session (🔒) and enable "🤖 LLM Access" on the note, then re-read with the same tool.
WRITE-ONLY: skleroznik_add encrypt:true (and encryption.levels) seals the body one-way (enc:v3): an agent can write but not read it; the reply is metadata + url only.
AUTHORSHIP: pass model (your LLM name, e.g. claude-sonnet-4) to skleroznik_add/skleroznik_update; client and model are saved as note authorship.
RULES: encrypted bodies are not indexed (search by title/tags); raise max_sensitivity for restricted notes; encrypted notes cannot be deleted (skleroznik_delete) — user only; editing (skleroznik_update) works only after the session is unlocked and the user enables "🤖 LLM Access"; decryption via MCP is forbidden; plain deletion requires explicit user confirmation.`, s.baseURL, s.baseURL)
}

// mcpScopeList renders the real scope keys from the config as a sorted,
// comma-joined list for the MCP tool schemas — the tools must advertise the
// scopes this installation actually has, not a hardcoded set.
func (s *Server) mcpScopeList() string {
	names := make([]string, 0, len(s.cfg.Scopes))
	for name := range s.cfg.Scopes {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func (s *Server) mcpTools() []map[string]any {
	scopeAny := s.mcpScopeList() + " or all"
	scopeOnly := s.mcpScopeList()
	return []map[string]any{
		{
			"name":        "skleroznik_search",
			"description": "Search the knowledge base",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":           map[string]any{"type": "string", "description": "Search query"},
					"scope":           map[string]any{"type": "string", "description": "Scope: " + scopeAny},
					"project":         map[string]any{"type": "string", "description": "Project name or all"},
					"max_sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
					"status":          map[string]any{"type": "string", "description": "draft, verified, deprecated"},
					"tag":             map[string]any{"type": "string", "description": "Tag"},
					"encrypted":       map[string]any{"type": "boolean", "description": "Only encrypted bodies"},
					"llm_only":        map[string]any{"type": "boolean", "description": "Only notes with '🤖 LLM Access'"},
					"source":          map[string]any{"type": "string", "description": "human (web UI) or mcp (agent)"},
					"limit":           map[string]any{"type": "number", "description": "Max results, default 10"},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "skleroznik_update",
			"description": "Partially update a note. expected_hash = overwrite guard; status=verified needs a clean static check",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string", "description": "Note ID"},
					"title":           map[string]any{"type": "string", "description": "New title"},
					"body":            map[string]any{"type": "string", "description": "New text. Ultra-concise: commands, paths, root cause → fix; ≤30 lines; no fluff"},
					"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "New tags"},
					"aliases":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "New aliases"},
					"scope":           map[string]any{"type": "string", "description": "New scope"},
					"project":         map[string]any{"type": "string", "description": "New project"},
					"supersedes":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "IDs this note replaces"},
					"sensitivity":     map[string]any{"type": "string", "description": "New clearance level"},
					"encrypt":         map[string]any{"type": "boolean", "description": "true = seal body one-way (enc:v3); decrypt via MCP is forbidden (user only)"},
					"model":           map[string]any{"type": "string", "description": "Your LLM model name (authorship)"},
					"status":          map[string]any{"type": "string", "description": "draft, verified, deprecated"},
					"max_sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
					"expected_hash":   map[string]any{"type": "string", "description": "Hash from a previous read"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "skleroznik_list",
			"description": "List notes (id, title, scope, status), no bodies",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"scope":           map[string]any{"type": "string", "description": scopeAny + " (omit for all)"},
					"project":         map[string]any{"type": "string"},
					"max_sensitivity": map[string]any{"type": "string"},
					"limit":           map[string]any{"type": "number", "description": "default 100"},
				},
			},
		},
		{
			"name":        "skleroznik_projects",
			"description": "List projects",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "skleroznik_history",
			"description": "Note versions: list, or roll back via restore (version file name). restricted needs max_sensitivity=restricted",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string", "description": "Note ID"},
					"restore":         map[string]any{"type": "string", "description": "Version file name"},
					"max_sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "skleroznik_get",
			"description": "Read a full note by ID; encrypted bodies need llm_access=true + unlocked session",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string", "description": "Note ID"},
					"max_sensitivity": map[string]any{"type": "string", "description": "Clearance"},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "skleroznik_add",
			"description": "Save a new note",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":       map[string]any{"type": "string"},
					"scope":       map[string]any{"type": "string", "description": "Scope: " + scopeOnly + " (default: " + s.cfg.DefaultScope() + ")"},
					"project":     map[string]any{"type": "string"},
					"sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
					"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"aliases":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"body":        map[string]any{"type": "string", "description": "Ultra-concise: commands, paths, root cause → fix; ≤30 lines; no fluff"},
					"encrypt":     map[string]any{"type": "boolean", "description": "Seal body one-way (enc:v3): agent writes, only the user reads"},
					"model":       map[string]any{"type": "string", "description": "Your LLM model name (authorship)"},
				},
				"required": []string{"title", "scope", "body"},
			},
		},
		{
			"name":        "skleroznik_delete",
			"description": "Delete a note by ID (moves to .history). Encrypted notes are NEVER deletable by an agent; the rest need max_sensitivity + explicit user confirmation",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string", "description": "Note ID"},
					"max_sensitivity": map[string]any{"type": "string", "description": "public, internal, confidential, restricted"},
				},
				"required": []string{"id"},
			},
		},
	}
}

// handleMCP speaks JSON-RPC 2.0 over HTTP (Streamable transport, JSON responses).
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed: use POST", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		sendMCPError(w, nil, -32700, "Parse error")
		return
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		sendMCPError(w, nil, -32700, "Parse error")
		return
	}
	id := req["id"]
	method, _ := req["method"].(string)
	// Authorship identity forwarded by the stdio proxy (see runMCPProxy).
	mcpClient := sanitizeIdentity(r.Header.Get("X-MCP-Client"))
	mcpModel := sanitizeIdentity(r.Header.Get("X-MCP-Model"))

	switch method {
	case "initialize":
		sendMCPResult(w, id, map[string]any{
			"protocolVersion": "2024-11-05",
			"serverInfo":      map[string]any{"name": "skleroznik", "version": "2.0.0"},
			"instructions":    s.mcpInstructions(),
			"capabilities":    map[string]any{"tools": map[string]any{}, "resources": map[string]any{}},
		})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		sendMCPResult(w, id, map[string]any{"tools": s.mcpTools()})
	case "tools/call":
		params, _ := req["params"].(map[string]any)
		tName, _ := params["name"].(string)
		tArgs, _ := params["arguments"].(map[string]any)
		s.mcpToolCall(w, id, tName, tArgs, mcpClient, mcpModel)
	case "resources/list":
		s.mcpListResources(w, id)
	case "resources/read":
		params, _ := req["params"].(map[string]any)
		uri, _ := params["uri"].(string)
		s.mcpReadResource(w, id, uri, mcpClient, mcpModel)
	default:
		if id != nil {
			sendMCPError(w, id, -32601, "Method not found")
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

func (s *Server) mcpToolCall(w http.ResponseWriter, id any, name string, args map[string]any, mcpClient, mcpModel string) {
	switch name {
	case "skleroznik_search":
		q, _ := args["query"].(string)
		scope, _ := args["scope"].(string)
		proj, _ := args["project"].(string)
		sens, _ := args["max_sensitivity"].(string)
		tag, _ := args["tag"].(string)
		status, _ := args["status"].(string)
		src, _ := args["source"].(string)
		encOnly, _ := args["encrypted"].(bool)
		llmOnly, _ := args["llm_only"].(bool)
		limitF, _ := args["limit"].(float64)
		if sens == "" {
			sens = "confidential"
		}
		limit := 10
		if limitF > 0 {
			limit = int(limitF)
		}
		// Ordinary confidential searches are not logged — the tool is meant to
		// be called on every task and would drown the journal. Restricted
		// searches stay visible: that is the interesting access.
		if sens == "restricted" {
			s.auditExt("mcp", "search", "", sens, mcpModel, mcpClient)
		}
		res, err := s.idx.Search(domain.SearchQuery{
			Query:          q,
			Scope:          scope,
			Project:        proj,
			MaxSensitivity: sens,
			Status:         status,
			Tag:            tag,
			EncryptedOnly:  encOnly,
			LLMOnly:        llmOnly,
			Source:         src,
			Limit:          limit,
		})
		if err != nil {
			sendMCPText(w, id, "Error: "+err.Error(), true)
			return
		}
		for i := range res {
			res[i].URL = s.noteURL(res[i].ID)
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		sendMCPText(w, id, string(b), false)

	case "skleroznik_get":
		noteID, _ := args["id"].(string)
		sens, _ := args["max_sensitivity"].(string)
		if sens == "" {
			sens = "confidential"
		}
		note, err := s.store.GetByID(noteID)
		if err != nil {
			sendMCPText(w, id, "Error: "+err.Error(), true)
			return
		}
		nw, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
		mw, ok2 := s.cfg.SensitivityWeight(sens)
		if !ok1 || !ok2 || nw > mw {
			sendMCPText(w, id, "Access denied", true)
			return
		}
		if note.Sensitivity == "confidential" || note.Sensitivity == "restricted" {
			s.auditExt("mcp", "read", note.ID, note.Sensitivity, mcpModel, mcpClient)
		}
		// LLM gate: an at-rest-encrypted body is served only when the note
		// explicitly allows LLM access (frontmatter or a session grant) AND
		// the session key is alive. Otherwise the agent gets an explicit hint
		// — with the ready deep link — what to ask the user for.
		if note.BodyEncrypted && (note.BodyLocked || !(note.LLMAccess || lock.HasSessionLLM(note.ID))) {
			hint := "Body hidden by encryption. Ask the user to open " + s.noteURL(note.ID) + " and: "
			if note.BodyLocked {
				hint += "unlock the session (🔒 in the web UI)"
				if !note.LLMAccess {
					hint += "; then toggle '🤖 LLM Access' on the note (or grant session-only access) if the agent needs it"
				}
			} else {
				hint += "toggle '🤖 LLM Access' on the note (session already unlocked)"
			}
			note.AccessHint = hint
		}
		// A read is counted only when the body was actually delivered: a
		// scrubbed/hint answer (locked session, closed LLM gate) is not a read.
		// Note: an open session with a closed LLM gate still scrubs the body
		// (see scrubNoteForMCP), so BodyLocked alone is not enough here.
		blocked := note.BodyEncrypted && (note.BodyLocked || !(note.LLMAccess || lock.HasSessionLLM(note.ID)))
		if !blocked {
			s.idx.RecordRead(note.ID, "mcp", firstNonEmpty(mcpModel, mcpClient, "mcp"))
		}
		b, _ := json.Marshal(s.noteJSON(s.scrubNoteForMCP(note), nil))
		sendMCPText(w, id, string(b), false)

	case "skleroznik_add":
		s.mcpAdd(w, id, args, mcpClient, mcpModel)

	case "skleroznik_delete":
		s.mcpDelete(w, id, args, mcpClient, mcpModel)

	case "skleroznik_update":
		s.mcpUpdate(w, id, args, mcpClient, mcpModel)

	case "skleroznik_list":
		scope, _ := args["scope"].(string)
		proj, _ := args["project"].(string)
		sens, _ := args["max_sensitivity"].(string)
		if sens == "" {
			sens = "confidential"
		}
		limitF, _ := args["limit"].(float64)
		limit := 100
		if limitF > 0 {
			limit = int(limitF)
		}
		type listRow struct {
			ID          string `json:"id"`
			URL         string `json:"url"`
			Title       string `json:"title"`
			Scope       string `json:"scope"`
			Project     string `json:"project,omitempty"`
			Sensitivity string `json:"sensitivity"`
			Status      string `json:"status"`
			UpdatedAt   string `json:"updated_at,omitempty"`
		}
		rows := []listRow{}
		// Reuse the search pipeline with an empty query (listFiltered path).
		res, err := s.idx.Search(domain.SearchQuery{
			Scope:          scope,
			Project:        proj,
			MaxSensitivity: sens,
			Limit:          limit,
		})
		if err != nil {
			sendMCPText(w, id, "Error: "+err.Error(), true)
			return
		}
		for _, r := range res {
			rows = append(rows, listRow{ID: r.ID, URL: s.noteURL(r.ID), Title: r.Title, Scope: r.Scope, Project: r.Project, Sensitivity: r.Sensitivity, Status: r.Status, UpdatedAt: r.UpdatedAt})
		}
		b, _ := json.MarshalIndent(rows, "", "  ")
		sendMCPText(w, id, string(b), false)

	case "skleroznik_projects":
		projects, err := s.idx.ListProjects("restricted")
		if err != nil {
			sendMCPText(w, id, "Error: "+err.Error(), true)
			return
		}
		b, _ := json.MarshalIndent(projects, "", "  ")
		sendMCPText(w, id, string(b), false)

	case "skleroznik_history":
		s.mcpHistory(w, id, args, mcpClient, mcpModel)

	default:
		sendMCPText(w, id, "Unknown tool: "+name, true)
	}
}

// mcpAdd stores a new note (serialized against concurrent UI/MCP mutations).
// Bodies of at-rest-encryption levels are sealed one-way (enc:v3 envelope)
// when the session is locked — an agent can write but not read them back;
// such notes are forced llm_access:false and answered metadata-only.
func (s *Server) mcpAdd(w http.ResponseWriter, id any, args map[string]any, mcpClient, mcpModel string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	title, _ := args["title"].(string)
	scope, _ := args["scope"].(string)
	proj, _ := args["project"].(string)
	sens, _ := args["sensitivity"].(string)
	body, _ := args["body"].(string)
	encrypt, _ := args["encrypt"].(bool)
	model, _ := args["model"].(string)
	model = sanitizeIdentity(model)
	if scope == "" {
		scope = s.cfg.DefaultScope()
	}
	note := &domain.Note{
		Frontmatter: domain.Frontmatter{
			ID:          domain.SlugifyID(title),
			Title:       title,
			Scope:       scope,
			Project:     proj,
			Sensitivity: sens,
			Status:      "draft",
			Source:      "mcp",
			// Authorship: the agent's model (explicit "model" arg wins, then the
			// proxy header), the MCP client from the proxy, and "model@client".
			Client:    mcpClient,
			Author:    firstNonEmpty(model, mcpModel, mcpClient, "mcp"),
			UpdatedBy: mcpActor(model, mcpModel, mcpClient),
			CreatedAt: time.Now().Format("2006-01-02"),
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
	// Never silently overwrite an existing note on slug collision: agents
	// must use skleroznik_update for edits.
	if existing, err := s.store.GetByID(note.ID); err == nil && existing != nil {
		sendMCPText(w, id, fmt.Sprintf("Error: note %q already exists — use skleroznik_update for edits or pick another ID", note.ID), true)
		return
	}
	// Static checks run on the plaintext BEFORE any sealing.
	note.VerificationNotes = s.ver.RunStaticChecks(note)

	if encrypt || s.cfg.EncryptsLevel(note.Sensitivity) {
		// A sealed body is written-only for the agent: reading it back always
		// needs explicit user consent, whatever the lock state is.
		note.LLMAccess = false
		// encrypt=true always uses the one-way envelope (the tool promises
		// enc:v3 regardless of the lock); with a locked session EncryptsLevel
		// notes are envelope-sealed too, since SKLB2 needs the password.
		if encrypt || !lock.HasSession() {
			pub, err := vault.LoadPublicKey(s.store.VaultDir())
			if err != nil && lock.HasSession() {
				// With an open session the pair can be created/repaired on the fly.
				if pw, ok := lock.MasterPassword(); ok {
					pub, err = vault.EnsureKeyPair(s.store.VaultDir(), pw)
				}
			}
			if err != nil {
				sendMCPText(w, id, "Error: body of level "+note.Sensitivity+" is encrypted at rest, "+err.Error(), true)
				return
			}
			sealed, serr := vault.SealEnvelope([]byte(note.Body), pub)
			if serr != nil {
				sendMCPText(w, id, "Error: "+serr.Error(), true)
				return
			}
			note.Body = sealed
		}
		// EncryptsLevel with an open session: Save() applies the regular SKLB2 sealing.
	}
	if err := s.store.Save(note); err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	s.auditExt("mcp", "add", note.ID, note.Sensitivity, firstNonEmpty(model, mcpModel), mcpClient)
	if err := s.idx.UpsertNote(note); err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	if vault.IsEncryptedBody(note.Body) {
		// One-way sealed (enc:v3): metadata only — the blob is not the agent's
		// text to read back, in any lock state.
		meta, _ := json.Marshal(map[string]any{
			"id":             note.ID,
			"url":            s.noteURL(note.ID),
			"rel_path":       note.RelPath,
			"sensitivity":    note.Sensitivity,
			"body_encrypted": true,
			"llm_access":     false,
			"note":           "body sealed one-way (enc:v3): an agent wrote it but cannot read it back. Give the user the url; after unlocking the session and enabling '🤖 LLM Access' the note can be re-read.",
		})
		sendMCPText(w, id, string(meta), false)
		return
	}
	b, _ := json.Marshal(s.noteJSON(s.scrubNoteForMCP(note), nil))
	sendMCPText(w, id, string(b), false)
}

// mcpDelete removes a note after the sensitivity ceiling check.
func (s *Server) mcpDelete(w http.ResponseWriter, id any, args map[string]any, mcpClient, mcpModel string) {
	noteID, _ := args["id"].(string)
	sens, _ := args["max_sensitivity"].(string)
	if sens == "" {
		sens = "confidential"
	}
	note, err := s.store.GetByID(noteID)
	if err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	nw, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
	mw, ok2 := s.cfg.SensitivityWeight(sens)
	if !ok1 || !ok2 || nw > mw {
		sendMCPText(w, id, fmt.Sprintf("Access denied: note %q has sensitivity %q above requested maximum %q (pass max_sensitivity=restricted)",
			note.ID, note.Sensitivity, sens), true)
		return
	}
	// Hard rule independent of max_sensitivity: an agent must not delete what
	// it cannot read (or what the storage policy encrypts at rest) — deletion
	// of such notes is the user's job in the web UI.
	if note.BodyEncrypted || s.cfg.EncryptsLevel(note.Sensitivity) {
		sendMCPText(w, id, fmt.Sprintf("Error: note %q is encrypted (level %q) — agent deletion is forbidden. Ask the user to delete it in the web UI", note.ID, note.Sensitivity), true)
		return
	}
	s.auditExt("mcp", "delete", note.ID, note.Sensitivity, mcpModel, mcpClient)
	s.writeMu.Lock()
	delErr := s.store.Delete(note.ID)
	var idxErr error
	if delErr == nil {
		idxErr = s.idx.DeleteNote(note.ID)
	}
	s.writeMu.Unlock()
	if delErr != nil {
		sendMCPText(w, id, "Error: "+delErr.Error(), true)
		return
	}
	if idxErr != nil {
		sendMCPText(w, id, "Error: file deleted but the index was not updated (a reindex will fix it): "+idxErr.Error(), true)
		return
	}
	b, _ := json.MarshalIndent(map[string]any{
		"deleted":  note.ID,
		"title":    note.Title,
		"rel_path": note.RelPath,
	}, "", "  ")
	sendMCPText(w, id, string(b), false)
}

// mcpUpdate partially updates a note (serialized; expected_hash guards against
// concurrent overwrites). Static checks run whenever the body is readable
// plaintext — including an encrypted body decrypted by the open session.
func (s *Server) mcpUpdate(w http.ResponseWriter, id any, args map[string]any, mcpClient, mcpModel string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	noteID, _ := args["id"].(string)
	note, err := s.store.GetByID(noteID)
	if err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	sens, _ := args["max_sensitivity"].(string)
	if sens == "" {
		sens = "confidential"
	}
	nw, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
	mw, ok2 := s.cfg.SensitivityWeight(sens)
	if !ok1 || !ok2 || nw > mw {
		sendMCPText(w, id, "Access denied", true)
		return
	}
	if expected, _ := args["expected_hash"].(string); expected != "" && expected != note.ContentHash() {
		sendMCPText(w, id, fmt.Sprintf("Error: version conflict — note %q was modified (hash %q != expected %q). Re-read and retry", note.ID, note.ContentHash(), expected), true)
		return
	}
	// GetByID decrypted the body into memory; answering with the raw note
	// would leak it. A note closed to the LLM (locked, or no llm_access and
	// no session grant) must not be editable by an agent at all — refuse.
	if note.BodyEncrypted && (note.BodyLocked || !(note.LLMAccess || lock.HasSessionLLM(note.ID))) {
		sendMCPText(w, id, "Error: note is encrypted and closed to the LLM — agent edits unavailable. Ask the user to open "+s.noteURL(note.ID)+", unlock the session (🔒) and enable '🤖 LLM Access' if needed", true)
		return
	}
	if title, ok := args["title"].(string); ok && title != "" {
		note.Title = title
	}
	if body, ok := args["body"].(string); ok {
		// BodyLocked means the stored body is unreadable ciphertext: replacing
		// it would silently destroy the encrypted content.
		if note.BodyLocked {
			sendMCPText(w, id, "Error: body is locked — edits unavailable, ask the user to unlock the session", true)
			return
		}
		note.Body = body
	}
	if rawTags, ok := args["tags"].([]any); ok {
		note.Tags = nil
		for _, t := range rawTags {
			if ts, ok := t.(string); ok {
				note.Tags = append(note.Tags, ts)
			}
		}
	}
	if rawAliases, ok := args["aliases"].([]any); ok {
		note.Aliases = nil
		for _, a := range rawAliases {
			if as, ok := a.(string); ok {
				note.Aliases = append(note.Aliases, as)
			}
		}
	}
	// Optional scope/project move: Save() relocates the file to the new
	// directory and re-indexes; ValidateNote inside Save rejects unknown
	// scopes and project use in scopes that forbid it.
	if scopeNew, ok := args["scope"].(string); ok && scopeNew != "" && scopeNew != note.Scope {
		note.Scope = scopeNew
	}
	if projNew, ok := args["project"].(string); ok && projNew != note.Project {
		note.Project = projNew
	}
	if rawSup, ok := args["supersedes"].([]any); ok {
		note.Supersedes = nil
		for _, sID := range rawSup {
			if sup, ok := sID.(string); ok && strings.TrimSpace(sup) != "" {
				note.Supersedes = append(note.Supersedes, sup)
			}
		}
	}
	// Sensitivity change: allowed only downward relative to the caller's
	// ceiling (max_sensitivity) and only to a level valid for the scope (Save's
	// ValidateNote enforces the latter).
	if sensNew, ok := args["sensitivity"].(string); ok && sensNew != "" && sensNew != note.Sensitivity {
		sensW, okS := s.cfg.SensitivityWeight(sensNew)
		if !okS || sensW > mw {
			sendMCPText(w, id, fmt.Sprintf("Access denied: sensitivity %q exceeds max_sensitivity=%q", sensNew, sens), true)
			return
		}
		note.Sensitivity = sensNew
		if s.cfg.EncryptsLevel(sensNew) {
			// The note is becoming at-rest-encrypted: the agent loses standing
			// read access immediately (explicit flag + RAM session grant).
			note.LLMAccess = false
			lock.RevokeSessionLLM(note.ID)
		}
	}
	// Authorship: the creator fields are immutable from here; only the
	// "last editor" stamp advances. Decryption via MCP is refused outright.
	model, _ := args["model"].(string)
	model = sanitizeIdentity(model)
	if v, ok := args["encrypt"].(bool); ok && !v {
		sendMCPText(w, id, "Error: decryption (encrypt:false) via MCP is forbidden — only the user can remove encryption, in the web UI (🔓 button on the note)", true)
		return
	}
	encryptReq, _ := args["encrypt"].(bool)
	note.UpdatedBy = mcpActor(model, mcpModel, mcpClient)
	var issues []string
	if !note.BodyLocked {
		issues = s.ver.RunStaticChecks(note)
		note.VerificationNotes = issues
	}
	switch status, _ := args["status"].(string); status {
	case "verified":
		if note.BodyLocked {
			sendMCPText(w, id, "Error: body is locked — static check impossible, verified unavailable", true)
			return
		}
		if len(issues) > 0 {
			sendMCPText(w, id, "Error: cannot promote to verified: "+strings.Join(issues, "; "), true)
			return
		}
		note.Status = "verified"
		note.VerifiedAt = time.Now().Format(time.RFC3339)
		note.VerifiedHash = note.ContentHash()
	case "deprecated":
		note.Status = "deprecated"
	case "", "draft":
		if status == "draft" {
			note.Status = "draft"
			note.VerifiedAt, note.VerifiedHash = "", ""
		}
	default:
		sendMCPText(w, id, "Error: invalid status "+status, true)
		return
	}
	// One-way sealing on request (encrypt:true) or when the note moves to a
	// level the storage policy encrypts at rest while the session is closed —
	// SKLB2 with an open session is applied by Save() itself.
	if encryptReq || (s.cfg.EncryptsLevel(note.Sensitivity) && !vault.IsEncryptedBody(note.Body) && !lock.HasSession()) {
		pub, err := vault.LoadPublicKey(s.store.VaultDir())
		if err != nil && lock.HasSession() {
			if pw, ok := lock.MasterPassword(); ok {
				pub, err = vault.EnsureKeyPair(s.store.VaultDir(), pw)
			}
		}
		if err != nil {
			sendMCPText(w, id, "Error: failed to seal the body with the enc:v3 envelope — "+err.Error(), true)
			return
		}
		sealed, serr := vault.SealEnvelope([]byte(note.Body), pub)
		if serr != nil {
			sendMCPText(w, id, "Error: "+serr.Error(), true)
			return
		}
		note.Body = sealed
		note.LLMAccess = false
		lock.RevokeSessionLLM(note.ID)
	}
	s.auditExt("mcp", "update", note.ID, note.Sensitivity, firstNonEmpty(model, mcpModel), mcpClient)
	if err := s.store.Save(note); err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	s.idx.RecordEdit(note.ID)
	if err := s.idx.UpsertNote(note); err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	if vault.IsEncryptedBody(note.Body) {
		// Sealed here: the agent must not read back what it just locked —
		// metadata and the deep link only (same contract as mcpAdd).
		meta, _ := json.Marshal(map[string]any{
			"id":             note.ID,
			"url":            s.noteURL(note.ID),
			"rel_path":       note.RelPath,
			"sensitivity":    note.Sensitivity,
			"body_encrypted": true,
			"llm_access":     false,
			"note":           "body sealed one-way (enc:v3): only the user can read it, after unlocking the session and enabling '🤖 LLM Access'.",
		})
		sendMCPText(w, id, string(meta), false)
		return
	}
	b, _ := json.Marshal(s.noteJSON(s.scrubNoteForMCP(note), nil))
	sendMCPText(w, id, string(b), false)
}

// mcpHistory lists versions or restores one (restore is serialized and gated
// by the sensitivity ceiling inside RestoreVersion — the note may be deleted,
// so no GetByID precondition on the restore path). Restoring into a note
// closed to the LLM is refused: the response would otherwise carry the body.
func (s *Server) mcpHistory(w http.ResponseWriter, id any, args map[string]any, mcpClient, mcpModel string) {
	noteID, _ := args["id"].(string)
	restore, _ := args["restore"].(string)
	sens, _ := args["max_sensitivity"].(string)
	if sens == "" {
		sens = "confidential"
	}
	if restore == "" {
		// Listing works for deleted notes too (resurrection needs the list).
		note, noteErr := s.store.GetByID(noteID)
		if noteErr == nil {
			nw, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
			mw, ok2 := s.cfg.SensitivityWeight(sens)
			if !ok1 || !ok2 || nw > mw {
				sendMCPText(w, id, fmt.Sprintf("Access denied: note %q has sensitivity %q above requested maximum %q (pass max_sensitivity=restricted)",
					note.ID, note.Sensitivity, sens), true)
				return
			}
		}
		versions, err := s.store.ListVersions(noteID)
		if err != nil {
			sendMCPText(w, id, "Error: "+err.Error(), true)
			return
		}
		b, _ := json.MarshalIndent(map[string]any{
			"id":       noteID,
			"deleted":  noteErr != nil,
			"versions": versions,
		}, "", "  ")
		sendMCPText(w, id, string(b), false)
		return
	}
	s.writeMu.Lock()
	restoreErr := s.store.RestoreVersion(noteID, restore, sens)
	s.writeMu.Unlock()
	if restoreErr != nil {
		sendMCPText(w, id, "Error: "+restoreErr.Error(), true)
		return
	}
	fresh, err := s.store.GetByID(noteID)
	if err != nil {
		sendMCPText(w, id, "Error: restored, but the note cannot be re-read: "+err.Error(), true)
		return
	}
	// A resurrected/restored note may be closed to the LLM; its body must not
	// reach the agent through the restore response.
	if fresh.BodyEncrypted && (fresh.BodyLocked || !(fresh.LLMAccess || lock.HasSessionLLM(fresh.ID))) {
		sendMCPText(w, id, "Restored, but the encrypted body is closed to the LLM — content is withheld. Open "+s.noteURL(fresh.ID)+", unlock the session and/or enable '🤖 LLM Access'", false)
		return
	}
	s.auditExt("mcp", "restore", fresh.ID, fresh.Sensitivity, mcpModel, mcpClient)
	if err := s.idx.UpsertNote(fresh); err != nil {
		sendMCPText(w, id, "Error: "+err.Error(), true)
		return
	}
	b, _ := json.Marshal(s.noteJSON(s.scrubNoteForMCP(fresh), nil))
	sendMCPText(w, id, string(b), false)
}

// audit appends a JSONL line for sensitive-note reads and all mutations.
// actor distinguishes who drove the action: "mcp" (agent tools) or "ui"
// (user-driven handlers like restore/encrypt/change-password), so the UI's
// «Журнал обращений ИИ» does not misattribute human actions to the agent.
// Best-effort: audit failures never break the primary operation.
func (s *Server) audit(actor, action, noteID, sensitivity string) {
	s.auditExt(actor, action, noteID, sensitivity, "", "")
}

// auditMaxBytes caps audit.jsonl: once the active file reaches this size it is
// renamed to audit.jsonl.1 (overwriting the previous .1 — at most two files on
// disk, ~400 KB), and a fresh file starts. With ~150-byte records that keeps
// the last 1000+ entries reachable without rewriting the file on every line.
const auditMaxBytes int64 = 200 << 10

// auditPath resolves the audit journal location: SKLEROZNIK_STATE_DIR when set
// (tests use it to keep their hands off the user's real state directory),
// %LocalAppData%\skleroznik on Windows, ~/.local/state/skleroznik otherwise.
func auditPath() (string, error) {
	if dir := os.Getenv("SKLEROZNIK_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "audit.jsonl"), nil
	}
	if runtime.GOOS == "windows" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(cache, "skleroznik", "audit.jsonl"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "skleroznik", "audit.jsonl"), nil
}

// auditExt additionally records the calling model and MCP client when known.
func (s *Server) auditExt(actor, action, noteID, sensitivity, model, client string) {
	if sensitivity != "confidential" && sensitivity != "restricted" && action == "read" {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	path, err := auditPath()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() >= auditMaxBytes {
		// Rotation must happen before the write: .1 is overwritten wholesale,
		// so no third file ever appears.
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	rec := map[string]any{
		"ts": time.Now().Format(time.RFC3339), "actor": actor,
		"action": action, "note_id": noteID, "sensitivity": sensitivity,
	}
	if model != "" {
		rec["model"] = model
	}
	if client != "" {
		rec["client"] = client
	}
	out, _ := json.Marshal(rec)
	_, _ = f.Write(append(out, '\n'))
}

// mcpListResources exposes notes as MCP resources (skleroznik://note/{id}).
// The listing is capped at confidential: IDs and titles of restricted notes
// must not leak through resource discovery.
func (s *Server) mcpListResources(w http.ResponseWriter, id any) {
	res, err := s.idx.Search(domain.SearchQuery{MaxSensitivity: "confidential", Limit: 200})
	if err != nil {
		sendMCPError(w, id, -32603, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(res))
	for _, r := range res {
		items = append(items, map[string]any{
			"uri":         "skleroznik://note/" + r.ID,
			"name":        r.Title,
			"mimeType":    "text/markdown",
			"description": fmt.Sprintf("%s/%s (%s)", r.Scope, r.Project, r.Sensitivity),
		})
	}
	sendMCPResult(w, id, map[string]any{"resources": items})
}

// mcpReadResource returns a note body by skleroznik://note/{id} URI. Elevation
// above confidential is reserved for skleroznik_get with max_sensitivity.
func (s *Server) mcpReadResource(w http.ResponseWriter, id any, uri string, mcpClient, mcpModel string) {
	const prefix = "skleroznik://note/"
	if !strings.HasPrefix(uri, prefix) {
		sendMCPError(w, id, -32602, "unsupported uri: "+uri)
		return
	}
	note, err := s.store.GetByID(strings.TrimPrefix(uri, prefix))
	if err != nil {
		sendMCPError(w, id, -32602, err.Error())
		return
	}
	nw, ok1 := s.cfg.SensitivityWeight(note.Sensitivity)
	mw, ok2 := s.cfg.SensitivityWeight("confidential")
	if !ok1 || !ok2 || nw > mw {
		sendMCPError(w, id, -32602, "access denied for note sensitivity")
		return
	}
	s.auditExt("mcp", "read", note.ID, note.Sensitivity, mcpModel, mcpClient)
	text := note.Body
	if note.BodyEncrypted && (note.BodyLocked || !(note.LLMAccess || lock.HasSessionLLM(note.ID))) {
		scrubbed := *note
		scrubbed.Body = ""
		scrubbed.BodyLocked = true
		scrubbed.AccessHint = "Body hidden by encryption. Open " + s.noteURL(note.ID) + ", unlock the session and/or enable '🤖 LLM Access'."
		text = scrubbed.AccessHint // the hint must actually reach the agent
	} else {
		// The body was actually delivered — count the read (see skleroznik_get).
		s.idx.RecordRead(note.ID, "mcp", firstNonEmpty(mcpModel, mcpClient, "mcp"))
	}
	sendMCPResult(w, id, map[string]any{
		"contents": []map[string]any{{
			"uri":      uri,
			"mimeType": "text/markdown",
			"text":     text,
		}},
	})
}

// scrubNoteForMCP strips the body of a note whose encryption policy forbids
// LLM reads (session locked, no llm_access and no session grant). Every MCP
// response that may carry a full note must go through it — GetByID decrypts
// bodies into memory as soon as the session is open, so marshaling a raw note
// leaks them.
func (s *Server) scrubNoteForMCP(note *domain.Note) *domain.Note {
	if note == nil || !note.BodyEncrypted || note.LLMAccess || lock.HasSessionLLM(note.ID) {
		return note
	}
	scrubbed := *note
	scrubbed.Body = ""
	scrubbed.BodyLocked = true
	if scrubbed.AccessHint == "" {
		scrubbed.AccessHint = "Body hidden by encryption. Ask the user to open " + s.noteURL(note.ID) + ", unlock the session (🔒) and/or enable '🤖 LLM Access' on the note."
	}
	return &scrubbed
}

// handleNoteRedirect serves GET /note/<id> as a 302 to the UI deep link so
// plain links from old notes/docs still land in the web app.
func (s *Server) handleNoteRedirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/note/")
	if id == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/?note="+url.QueryEscape(id), http.StatusFound)
}

func sendMCPResult(w http.ResponseWriter, id any, result any) {
	if id == nil {
		w.WriteHeader(http.StatusAccepted) // JSON-RPC notifications do not receive responses.
		return
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	b, _ := json.Marshal(resp)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func sendMCPError(w http.ResponseWriter, id any, code int, message string) {
	if id == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message},
	})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func sendMCPText(w http.ResponseWriter, id any, text string, isErr bool) {
	sendMCPResult(w, id, map[string]any{
		"isError": isErr,
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	})
}

func writeStoreError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, storage.ErrNotFound) {
		status = http.StatusNotFound
	}
	http.Error(w, err.Error(), status)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
