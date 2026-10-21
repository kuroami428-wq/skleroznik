package verifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
	"skleroznik/internal/index"
)

type Report struct {
	NoteID         string   `json:"note_id"`
	ContentHash    string   `json:"content_hash"`
	PassedStatic   bool     `json:"passed_static"`
	LLMStatus      string   `json:"llm_status"` // "reviewed", "deferred", "disabled"
	PromotedStatus string   `json:"promoted_status"`
	Issues         []string `json:"issues,omitempty"`
	CheckedAt      string   `json:"checked_at"`
}

type Verifier struct {
	cfg    *config.Config
	idx    *index.Index
	rules  []staticRule
	client *http.Client
}

type staticRule struct {
	pattern *regexp.Regexp
	message string
}

func New(cfg *config.Config, idx *index.Index) *Verifier {
	v := &Verifier{cfg: cfg, idx: idx, client: http.DefaultClient}
	for _, fp := range cfg.Verifier.ForbiddenPatterns {
		if re, err := regexp.Compile(fp.Pattern); err == nil {
			v.rules = append(v.rules, staticRule{re, fp.Message})
		}
	}
	return v
}

// RunStaticChecks runs synchronous, zero-latency deterministic checks (secrets, OS commands, structure).
func (v *Verifier) RunStaticChecks(n *domain.Note) []string {
	var issues []string
	combined := strings.Join([]string{n.Title, n.Body, strings.Join(n.Tags, "\n"), strings.Join(n.Aliases, "\n")}, "\n")

	for _, rule := range v.rules {
		if rule.pattern.MatchString(combined) {
			issues = append(issues, rule.message)
		}
	}

	if utf8.RuneCountInString(strings.TrimSpace(n.Body)) < 15 {
		issues = append(issues, "Слишком короткое описание заметки (менее 15 символов)")
	}

	return issues
}

// VerifyFull runs the full 4-stage pipeline:
// 1. Static checks -> 2. FTS context lookup -> 3. Local LLM review -> 4. PromotionPolicy
func (v *Verifier) VerifyFull(ctx context.Context, n *domain.Note) (*Report, error) {
	rep := &Report{
		NoteID:      n.ID,
		ContentHash: n.ContentHash(),
		CheckedAt:   time.Now().Format(time.RFC3339),
	}

	// Stage 1: Static Rules
	staticIssues := v.RunStaticChecks(n)
	if len(staticIssues) > 0 {
		rep.PassedStatic = false
		rep.LLMStatus = "skipped"
		rep.PromotedStatus = "draft"
		rep.Issues = staticIssues
		return rep, nil
	}
	rep.PassedStatic = true

	if !v.cfg.Verifier.Enabled || v.cfg.Verifier.Endpoint == "" {
		rep.LLMStatus = "disabled"
		rep.PromotedStatus = "verified"
		return rep, nil
	}

	// Stage 2: Retrieve related notes for contradiction check
	var relatedContext strings.Builder
	if v.idx != nil {
		related, err := v.idx.Search(domain.SearchQuery{
			Query:          n.Title,
			Scope:          n.Scope,
			Project:        n.Project,
			MaxSensitivity: n.Sensitivity,
			Limit:          3,
		})
		if err == nil {
			for _, r := range related {
				if r.ID == n.ID {
					continue
				}
				relatedContext.WriteString(fmt.Sprintf("- [%s] %s: %s\n", r.ID, r.Title, r.Snippet))
			}
		}
	}

	// Stage 3: Call Local LLM Reviewer (Ollama)
	llmIssues, llmAvailable := v.callOllamaReviewer(ctx, n, relatedContext.String())
	if !llmAvailable {
		rep.LLMStatus = "deferred"
		// Keep existing verified status if hash matches, otherwise remain draft until LLM is online
		if n.Status == "verified" && n.VerifiedHash == rep.ContentHash {
			rep.PromotedStatus = "verified"
		} else {
			rep.PromotedStatus = "draft"
			rep.Issues = append(rep.Issues, "Локальная модель верификации (Ollama) недоступна; выполнена только статическая проверка")
		}
		return rep, nil
	}

	rep.LLMStatus = "reviewed"
	rep.Issues = append(rep.Issues, llmIssues...)

	// Stage 4: Deterministic Promotion Policy
	if len(rep.Issues) == 0 {
		rep.PromotedStatus = "verified"
	} else {
		rep.PromotedStatus = "draft"
	}
	return rep, nil
}

type ollamaChatReq struct {
	Model    string          `json:"model"`
	Messages []ollamaMessage `json:"messages"`
	Stream   bool            `json:"stream"`
	Format   string          `json:"format"`
}

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatResp struct {
	Message ollamaMessage `json:"message"`
}

type llmReviewResult struct {
	Issues *[]string `json:"issues"`
}

func (v *Verifier) callOllamaReviewer(ctx context.Context, n *domain.Note, related string) (issues []string, available bool) {
	timeout := time.Duration(v.cfg.Verifier.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sysPrompt := fmt.Sprintf(
		"Ты технический фактчекер базы знаний для окружения %s. "+
			"Проверь заметку на явные ошибки команд, опасные инструкции или прямые противоречия существующим заметкам. "+
			"Ответь СТРОГО валидным JSON объектом формата: {\"issues\": [\"описание проблемы\"]}. "+
			"Если критических ошибок нет, верни {\"issues\": []}.",
		v.cfg.Verifier.TargetOS,
	)

	userPrompt := fmt.Sprintf("Заголовок: %s\nРаздел: %s (Проект: %s)\nТекст:\n%s\n\nСуществующие заметки по теме:\n%s",
		n.Title, n.Scope, n.Project, n.Body, related)

	payload, _ := json.Marshal(ollamaChatReq{
		Model: v.cfg.Verifier.Model,
		Messages: []ollamaMessage{
			{Role: "system", Content: sysPrompt},
			{Role: "user", Content: userPrompt},
		},
		Stream: false,
		Format: "json",
	})

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.cfg.Verifier.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, false
	}

	var chatResp ollamaChatResp
	if err := json.NewDecoder(resp.Body).Decode(&chatResp); err != nil {
		return nil, false
	}

	var rev llmReviewResult
	if err := json.Unmarshal([]byte(chatResp.Message.Content), &rev); err != nil {
		return nil, false
	}
	if rev.Issues == nil {
		return nil, false
	}
	return *rev.Issues, true
}
