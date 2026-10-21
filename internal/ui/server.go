package ui

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/storage"
	"skleroznik/internal/vault"
	"skleroznik/internal/verifier"
)

//go:embed assets/index.html
var assetsFS embed.FS

type Server struct {
	cfg   *config.Config
	store *storage.FileStore
	idx   *index.Index
	ver   *verifier.Verifier
}

func NewServer(cfg *config.Config, store *storage.FileStore, idx *index.Index, ver *verifier.Verifier) *Server {
	return &Server{
		cfg:   cfg,
		store: store,
		idx:   idx,
		ver:   ver,
	}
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
	mux.HandleFunc("/api/search", s.handleSearch)
	mux.HandleFunc("/api/projects", s.handleProjects)
	mux.HandleFunc("/api/note", s.handleNote)
	mux.HandleFunc("/api/verify", s.handleVerify)

	return mux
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
		secretKey := r.Header.Get("X-Vault-Secret")
		if secretKey == "" {
			secretKey = r.URL.Query().Get("secret")
		}
		if secretKey != "" && vault.HasPlaceholders(note.Body) {
			v := vault.New(s.cfg.Storage.VaultDir)
			unsealed, _, err := v.UnsealText(note.Body, secretKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			note.Body = unsealed
		}
		writeJSON(w, note)

	case http.MethodPost:
		var req struct {
			ID          string   `json:"id"`
			Title       string   `json:"title"`
			Scope       string   `json:"scope"`
			Project     string   `json:"project"`
			Sensitivity string   `json:"sensitivity"`
			Tags        []string `json:"tags"`
			Aliases     []string `json:"aliases"`
			Body        string   `json:"body"`
			Secret      string   `json:"secret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ID == "" {
			req.ID = domain.SlugifyID(req.Title)
		}
		secretKey := req.Secret
		if secretKey == "" {
			secretKey = os.Getenv("SKLEROZNIK_SECRET")
		}
		if vault.HasSecrets(req.Body) && secretKey != "" {
			v := vault.New(s.cfg.Storage.VaultDir)
			sealed, _, err := v.SealText(req.Body, secretKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			req.Body = sealed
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
				CreatedAt:   time.Now().Format("2006-01-02"),
			},
			Body: req.Body,
		}
		if existing, err := s.store.GetByID(note.ID); err == nil && existing != nil {
			note.CreatedAt = existing.CreatedAt
		}

		// Run synchronous static checks immediately
		issues := s.ver.RunStaticChecks(note)
		note.VerificationNotes = issues

		if err := s.store.Save(note); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.idx.UpsertNote(note); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.idx.EnqueueVerify(note.ID, note.ContentHash()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, note)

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
	if err := s.store.Save(note); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.idx.UpsertNote(note); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.idx.UpdateVerifyStatus(note.ID, rep.LLMStatus, strings.Join(rep.Issues, "; ")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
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
