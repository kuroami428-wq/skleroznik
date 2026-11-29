package verifier

import (
	"context"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"skleroznik/internal/config"
	"skleroznik/internal/domain"
)

// Report describes the result of a verification pass.
type Report struct {
	NoteID         string   `json:"note_id"`
	ContentHash    string   `json:"content_hash"`
	PassedStatic   bool     `json:"passed_static"`
	PromotedStatus string   `json:"promoted_status"`
	Issues         []string `json:"issues,omitempty"`
	CheckedAt      string   `json:"checked_at"`
}

type staticRule struct {
	pattern *regexp.Regexp
	message string
}

// Verifier runs deterministic, zero-latency checks. Promotion draft→verified
// is an explicit action (UI/MCP) that requires PassedStatic; there is no LLM.
type Verifier struct {
	cfg   *config.Config
	rules []staticRule
}

func New(cfg *config.Config) *Verifier {
	v := &Verifier{cfg: cfg}
	for _, fp := range cfg.Verifier.ForbiddenPatterns {
		if re, err := regexp.Compile(fp.Pattern); err == nil {
			v.rules = append(v.rules, staticRule{re, fp.Message})
		}
	}
	return v
}

// RunStaticChecks runs synchronous deterministic checks (forbidden patterns,
// embedded secrets, minimal length).
func (v *Verifier) RunStaticChecks(n *domain.Note) []string {
	var issues []string
	combined := strings.Join([]string{n.Title, n.Body, strings.Join(n.Tags, "\n"), strings.Join(n.Aliases, "\n")}, "\n")

	for _, rule := range v.rules {
		if rule.pattern.MatchString(combined) {
			issues = append(issues, rule.message)
		}
	}

	if utf8.RuneCountInString(strings.TrimSpace(n.Body)) < 15 {
		issues = append(issues, "Body is too short (under 15 characters)")
	}

	// "Wall of text" guard: notes are meant to be ultra-concise (commands,
	// paths, root cause → fix). A draft with a sprawling body is still saved,
	// but it cannot reach verified without being compressed. Trailing blank
	// lines (editor artifacts) must not trip the line limit.
	trimmed := strings.TrimRight(n.Body, " \t\n")
	if runes := utf8.RuneCountInString(trimmed); runes > 6000 || strings.Count(trimmed, "\n") > 120 {
		issues = append(issues, "Body is too long (>6000 chars or >120 lines) — compress it: commands, paths, root cause → fix, no fluff")
	}

	return issues
}

// VerifyFull runs the static pipeline only: passed → verified, failed → draft.
func (v *Verifier) VerifyFull(_ context.Context, n *domain.Note) (*Report, error) {
	return v.verify(n), nil
}

func (v *Verifier) verify(n *domain.Note) *Report {
	rep := &Report{
		NoteID:      n.ID,
		ContentHash: n.ContentHash(),
		CheckedAt:   time.Now().Format(time.RFC3339),
	}
	staticIssues := v.RunStaticChecks(n)
	rep.Issues = staticIssues
	rep.PassedStatic = len(staticIssues) == 0
	if rep.PassedStatic {
		rep.PromotedStatus = "verified"
	} else {
		rep.PromotedStatus = "draft"
	}
	return rep
}
