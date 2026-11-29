package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Frontmatter struct {
	ID                string   `yaml:"id" json:"id"`
	Title             string   `yaml:"title" json:"title"`
	Scope             string   `yaml:"scope" json:"scope"`
	Project           string   `yaml:"project,omitempty" json:"project,omitempty"`
	Sensitivity       string   `yaml:"sensitivity" json:"sensitivity"`
	Status            string   `yaml:"status" json:"status"`
	Tags              []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Aliases           []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	CreatedAt         string   `yaml:"created_at" json:"created_at"`
	UpdatedAt         string   `yaml:"updated_at,omitempty" json:"updated_at,omitempty"`
	VerifiedAt        string   `yaml:"verified_at,omitempty" json:"verified_at,omitempty"`
	VerifiedHash      string   `yaml:"verified_hash,omitempty" json:"verified_hash,omitempty"`
	VerificationNotes []string `yaml:"verification_notes,omitempty" json:"verification_notes,omitempty"`
	Supersedes        []string `yaml:"supersedes,omitempty" json:"supersedes,omitempty"`
	// LLMAccess explicitly allows LLM/agent reads of the body of an
	// at-rest-encrypted note while a session key is alive. Absent = no access.
	LLMAccess bool `yaml:"llm_access,omitempty" json:"llm_access,omitempty"`
	// Source records who created the note: "human" (web UI) or "mcp" (agent).
	Source string `yaml:"source,omitempty" json:"source,omitempty"`
	// Authorship: Author/Client capture the creator (e.g. "claude-sonnet-4" +
	// "zcode", or "human" + "web-ui"), UpdatedBy — the last editor as
	// "model@client". Deliberately NOT part of ContentHash(): setting or
	// changing authorship must never invalidate a verified_hash.
	Author    string `yaml:"author,omitempty" json:"author,omitempty"`
	Client    string `yaml:"client,omitempty" json:"client,omitempty"`
	UpdatedBy string `yaml:"updated_by,omitempty" json:"updated_by,omitempty"`
}

type Note struct {
	Frontmatter `yaml:",inline"`
	Body        string `yaml:"-" json:"body"`
	RelPath     string `yaml:"-" json:"rel_path"`
	AbsPath     string `yaml:"-" json:"abs_path,omitempty"`
	// BodyEncrypted means the body on disk is an encrypted blob (enc:v1:…);
	// it stays true even after successful in-memory decryption so the index
	// never receives the plaintext.
	BodyEncrypted bool `yaml:"-" json:"body_encrypted,omitempty"`
	// BodyLocked means the body is currently unavailable (no/expired session key).
	BodyLocked bool `yaml:"-" json:"body_locked,omitempty"`
	// AccessHint is set for LLM/agent responses when the body was scrubbed:
	// instructions what to ask the user for to gain access.
	AccessHint string `yaml:"-" json:"access_hint,omitempty"`
}

type SearchQuery struct {
	Query          string `json:"query"`
	Scope          string `json:"scope,omitempty"`
	Project        string `json:"project,omitempty"`
	MaxSensitivity string `json:"max_sensitivity,omitempty"`
	Status         string `json:"status,omitempty"`
	Tag            string `json:"tag,omitempty"`
	// EncryptedOnly restricts results to notes whose bodies are encrypted at rest.
	EncryptedOnly bool `json:"encrypted_only,omitempty"`
	// LLMOnly restricts results to notes with llm_access enabled.
	LLMOnly bool `json:"llm_only,omitempty"`
	// Source filters by origin: "human" or "mcp"; empty = all.
	Source string `json:"source,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type SearchResult struct {
	ID          string   `json:"id"`
	URL         string   `json:"url,omitempty"` // deep link http://127.0.0.1:7860/?note=<id>
	Title       string   `json:"title"`
	Scope       string   `json:"scope"`
	Project     string   `json:"project,omitempty"`
	Sensitivity string   `json:"sensitivity"`
	Status      string   `json:"status"`
	Tags        []string `json:"tags,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	Snippet     string   `json:"snippet"`
	RelPath     string   `json:"rel_path"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	Author      string   `json:"author,omitempty"`
	Client      string   `json:"client,omitempty"`
	UpdatedBy   string   `json:"updated_by,omitempty"`
	Score       float64  `json:"score"`
}

var nonSlugRegex = regexp.MustCompile(`[^a-z0-9а-яё_-]+`)

func SlugifyID(input string) string {
	s := strings.ToLower(strings.TrimSpace(input))
	s = TranslitRuToEn(s)
	s = strings.ReplaceAll(s, " ", "-")
	s = nonSlugRegex.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if s == "" {
		return fmt.Sprintf("note-%d", time.Now().UnixNano())
	}
	return s
}

func (n *Note) ContentHash() string {
	// Encode lists structurally so a comma inside a tag cannot collide with
	// multiple tags. Verification metadata must not invalidate its own hash.
	content := struct {
		ID, Title, Scope, Project, Sensitivity string
		Tags, Aliases, Supersedes              []string
		Body                                   string
	}{n.ID, n.Title, n.Scope, n.Project, n.Sensitivity,
		append([]string{}, n.Tags...), append([]string{}, n.Aliases...), append([]string{}, n.Supersedes...), strings.TrimSpace(n.Body)}
	raw, _ := json.Marshal(content)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func ParseMarkdown(raw []byte) (*Note, error) {
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.HasPrefix(content, "---\n") {
		return nil, fmt.Errorf("missing YAML frontmatter delimiter '---'")
	}

	rest := content[4:]
	endIdx := strings.Index(rest, "\n---\n")
	sepLen := 5
	if endIdx == -1 {
		if strings.HasSuffix(rest, "\n---") {
			endIdx = len(rest) - 4
			sepLen = 4
		} else {
			return nil, fmt.Errorf("unclosed YAML frontmatter delimiter '---'")
		}
	}

	yamlPart := rest[:endIdx]
	bodyPart := strings.TrimSpace(rest[endIdx+sepLen:])

	var fm Frontmatter
	if err := yaml.Unmarshal([]byte(yamlPart), &fm); err != nil {
		return nil, fmt.Errorf("parse frontmatter: %w", err)
	}

	return &Note{
		Frontmatter: fm,
		Body:        bodyPart,
	}, nil
}

func (n *Note) RenderMarkdown() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("---\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&n.Frontmatter); err != nil {
		return nil, fmt.Errorf("encode frontmatter: %w", err)
	}
	_ = enc.Close()
	buf.WriteString("---\n\n")
	buf.WriteString(strings.TrimSpace(n.Body))
	buf.WriteString("\n")
	return buf.Bytes(), nil
}

var ruToEnMap = map[rune]string{
	'а': "a", 'б': "b", 'в': "v", 'г': "g", 'д': "d",
	'е': "e", 'ё': "yo", 'ж': "zh", 'з': "z", 'и': "i",
	'й': "y", 'к': "k", 'л': "l", 'м': "m", 'н': "n",
	'о': "o", 'п': "p", 'р': "r", 'с': "s", 'т': "t",
	'у': "u", 'ф': "f", 'х': "kh", 'ц': "ts", 'ч': "ch",
	'ш': "sh", 'щ': "shch", 'ъ': "", 'ы': "y", 'ь': "",
	'э': "e", 'ю': "yu", 'я': "ya",
}

func TranslitRuToEn(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if repl, ok := ruToEnMap[r]; ok {
			b.WriteString(repl)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
