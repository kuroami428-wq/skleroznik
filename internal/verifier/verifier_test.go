package verifier

import (
	"context"
	"strings"
	"testing"

	"skleroznik/internal/domain"
	"skleroznik/internal/testutil"
)

func TestStaticChecks(t *testing.T) {
	cfg := testutil.Config(t)
	v := New(cfg)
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
		{"short unicode", "Мало текста.", "too short"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := &domain.Note{Body: tt.body}
			issues := v.RunStaticChecks(n)
			if !strings.Contains(strings.Join(issues, " "), tt.issue) {
				t.Fatalf("missing %q: %v", tt.issue, issues)
			}
			rep, err := v.VerifyFull(context.Background(), n)
			if err != nil || rep.PassedStatic || rep.PromotedStatus != "draft" {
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

func TestStaticChecksLengthLimit(t *testing.T) {
	cfg := testutil.Config(t)
	v := New(cfg)
	const msg = "Body is too long"

	// Exactly at the limits (6000 runes / 120 lines) must pass…
	atRunes := strings.Repeat("а", 6000)
	atLines := strings.Repeat("строка\n", 120)
	for _, body := range []string{atRunes, atLines} {
		if issues := v.RunStaticChecks(&domain.Note{Body: body}); len(issues) != 0 {
			t.Errorf("boundary body must pass: %v", issues)
		}
	}

	// …one rune / one line over must trip the guard. The 121st line must end
	// with text (a trailing newline would be trimmed away as an artifact).
	for _, body := range []string{atRunes + "б", atLines + "лишняя\nещё"} {
		issues := v.RunStaticChecks(&domain.Note{Body: body})
		if !strings.Contains(strings.Join(issues, " "), msg) {
			t.Errorf("over-limit body must fail: %v", issues)
		}
	}

	// Trailing blank lines are editor artifacts and must not trip the limit.
	padded := strings.Repeat("строка\n", 120) + "\n\n\n"
	if issues := v.RunStaticChecks(&domain.Note{Body: padded}); len(issues) != 0 {
		t.Errorf("trailing blank lines must be ignored: %v", issues)
	}
}

// The context-retrieval stage was removed together with the Ollama reviewer;
// only the deterministic static pipeline remains.
func TestVerifyFullPromotesOnlyCleanNotes(t *testing.T) {
	cfg := testutil.Config(t)
	v := New(cfg)
	clean := &domain.Note{Frontmatter: domain.Frontmatter{Title: "Настройка сервера", Scope: "projects", Sensitivity: "confidential"}, Body: "Достаточно подробная инструкция по настройке сервера."}
	rep, err := v.VerifyFull(context.Background(), clean)
	if err != nil || !rep.PassedStatic || rep.PromotedStatus != "verified" {
		t.Fatalf("clean note: %+v, %v", rep, err)
	}
	dirty := &domain.Note{Frontmatter: domain.Frontmatter{Title: "Настройка сервера", Scope: "projects", Sensitivity: "confidential"}, Body: "sudo apt-get install curl и много текста про это"}
	rep, err = v.VerifyFull(context.Background(), dirty)
	if err != nil || rep.PassedStatic || rep.PromotedStatus != "draft" {
		t.Fatalf("dirty note: %+v, %v", rep, err)
	}
}
