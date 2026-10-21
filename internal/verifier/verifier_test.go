package verifier

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/index"
	"skleroznik/internal/testutil"
)

func TestStaticChecks(t *testing.T) {
	cfg := testutil.Config(t)
	v := New(cfg, nil)
	for _, tt := range []struct{ name, body, issue string }{
		{"apt-get", "sudo apt-get install curl", "apt"},
		{"apt update", "sudo apt update", "apt"},
		{"root removal", "sudo rm -rf /", "разрушительная"},
		{"root glob", "rm -rf /*", "разрушительная"},
		{"reversed flags", "sudo rm -fr / --no-preserve-root", "разрушительная"},
		{"rsa", "-----BEGIN RSA PRIVATE KEY-----\nexample", "приватный ключ"},
		{"openssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nexample", "приватный ключ"},
		{"ec", "-----BEGIN EC PRIVATE KEY-----\nexample", "приватный ключ"},
		{"pkcs8", "-----BEGIN PRIVATE KEY-----\nexample", "приватный ключ"},
		{"encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nexample", "приватный ключ"},
		{"pgp", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nexample", "приватный ключ"},
		{"token", "Token: ghp_" + strings.Repeat("a", 36), "приватный ключ"},
		{"short unicode", "Мало текста.", "короткое"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := &domain.Note{Body: tt.body}
			issues := v.RunStaticChecks(n)
			if !strings.Contains(strings.Join(issues, " "), tt.issue) {
				t.Fatalf("missing %q: %v", tt.issue, issues)
			}
			rep, err := v.VerifyFull(context.Background(), n)
			if err != nil || rep.PassedStatic || rep.PromotedStatus != "draft" || rep.LLMStatus != "skipped" {
				t.Fatalf("unsafe promotion: %+v, %v", rep, err)
			}
		})
	}
	for _, body := range []string{"sudo dnf install curl", "rm -rf /tmp/skleroznik-test", "-----BEGIN PUBLIC KEY-----\nexample", "Достаточно подробный безопасный текст."} {
		if issues := v.RunStaticChecks(&domain.Note{Body: body}); len(issues) != 0 {
			t.Errorf("false positive for %q: %v", body, issues)
		}
	}
	n := &domain.Note{Frontmatter: domain.Frontmatter{Title: "sudo apt-get install curl"}, Body: "Достаточно подробный безопасный текст."}
	if len(v.RunStaticChecks(n)) == 0 {
		t.Fatal("title was not checked")
	}
	n.Title = "Safe"
	n.Tags = []string{"-----BEGIN PRIVATE KEY-----"}
	if len(v.RunStaticChecks(n)) == 0 {
		t.Fatal("secret in metadata was not checked")
	}
}

func TestVerifyDisabledAndOllamaPolicies(t *testing.T) {
	cfg := testutil.Config(t)
	n := &domain.Note{Frontmatter: domain.Frontmatter{ID: "one", Title: "Безопасная инструкция", Status: "draft", Sensitivity: "internal"}, Body: "Достаточно подробная безопасная инструкция."}
	rep, err := New(cfg, nil).VerifyFull(context.Background(), n)
	if err != nil || !rep.PassedStatic || rep.LLMStatus != "disabled" || rep.PromotedStatus != "verified" || rep.ContentHash != n.ContentHash() || rep.CheckedAt == "" {
		t.Fatalf("disabled policy: %+v, %v", rep, err)
	}
	for _, tt := range []struct {
		name, review, status string
		httpStatus           int
	}{
		{"clean", `{"issues":[]}`, "verified", 200},
		{"issues", `{"issues":["Противоречие"]}`, "draft", 200},
		{"missing issues", `{}`, "draft", 200},
		{"null result", `null`, "draft", 200},
		{"null issues", `{"issues":null}`, "draft", 200},
		{"invalid result", `not json`, "draft", 200},
		{"unavailable", `{"issues":[]}`, "draft", 503},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testutil.Config(t)
			cfg.Verifier.Enabled = true
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("incorrect request")
				}
				var req ollamaChatReq
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				if req.Stream || req.Format != "json" || len(req.Messages) != 2 {
					t.Errorf("request=%+v", req)
				}
				w.WriteHeader(tt.httpStatus)
				if err := json.NewEncoder(w).Encode(ollamaChatResp{Message: ollamaMessage{Content: tt.review}}); err != nil {
					t.Error(err)
				}
			})
			cfg.Verifier.Endpoint = "http://ollama.test/api/chat"
			v := New(cfg, nil)
			v.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w.Result(), nil
			})}
			rep, err := v.VerifyFull(context.Background(), n)
			if err != nil || rep.PromotedStatus != tt.status {
				t.Fatalf("report=%+v, err=%v", rep, err)
			}
			if tt.name != "clean" && tt.name != "issues" && rep.LLMStatus != "deferred" {
				t.Fatalf("malformed/unavailable review accepted: %+v", rep)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeferredReviewKeepsOnlyMatchingVerifiedHash(t *testing.T) {
	cfg := testutil.Config(t)
	cfg.Verifier.Enabled = true
	cfg.Verifier.Endpoint = ":invalid endpoint"
	n := &domain.Note{Frontmatter: domain.Frontmatter{ID: "one", Title: "Safe", Status: "verified", Sensitivity: "internal"}, Body: "A sufficiently long description."}
	n.VerifiedHash = n.ContentHash()
	v := New(cfg, nil)
	rep, err := v.VerifyFull(context.Background(), n)
	if err != nil || rep.PromotedStatus != "verified" || rep.LLMStatus != "deferred" {
		t.Fatalf("matching hash: %+v, %v", rep, err)
	}
	n.Body += " Modified."
	rep, err = v.VerifyFull(context.Background(), n)
	if err != nil || rep.PromotedStatus != "draft" {
		t.Fatalf("changed hash: %+v, %v", rep, err)
	}
}

func TestRelatedContextRespectsProjectAndSensitivity(t *testing.T) {
	cfg := testutil.Config(t)
	idx, err := index.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idx.Close()
	n := &domain.Note{Frontmatter: domain.Frontmatter{ID: "current", Title: "Настройка сервера", Scope: "projects", Project: "crm", Sensitivity: "confidential", Status: "draft"}, Body: "Достаточно подробная инструкция по настройке сервера."}
	for _, tt := range []struct{ id, project, sensitivity, body string }{{"allowed", "crm", "internal", "ALLOWED_REFERENCE"}, {"other", "erp", "internal", "OTHER_PROJECT_SECRET"}, {"private", "crm", "restricted", "RESTRICTED_SECRET"}} {
		related := *n
		related.ID, related.Project, related.Sensitivity, related.Body = tt.id, tt.project, tt.sensitivity, tt.body
		if err := idx.UpsertNote(&related); err != nil {
			t.Fatal(err)
		}
	}
	if err := idx.UpsertNote(n); err != nil {
		t.Fatal(err)
	}
	cfg.Verifier.Enabled = true
	cfg.Verifier.Endpoint = "http://ollama.test/api/chat"
	v := New(cfg, idx)
	v.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var req ollamaChatReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		prompt := req.Messages[1].Content
		if !strings.Contains(prompt, "ALLOWED_REFERENCE") || strings.Contains(prompt, "OTHER_PROJECT_SECRET") || strings.Contains(prompt, "RESTRICTED_SECRET") || strings.Contains(prompt, "- [current]") {
			t.Fatalf("context leaked or omitted a related note: %s", prompt)
		}
		w := httptest.NewRecorder()
		if err := json.NewEncoder(w).Encode(ollamaChatResp{Message: ollamaMessage{Content: `{"issues":[]}`}}); err != nil {
			t.Fatal(err)
		}
		return w.Result(), nil
	})}
	rep, err := v.VerifyFull(context.Background(), n)
	if err != nil || rep.PromotedStatus != "verified" {
		t.Fatalf("report=%+v, %v", rep, err)
	}
}
