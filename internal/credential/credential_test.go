package credential

import (
	"strings"
	"testing"
)

func TestTokenFormats(t *testing.T) {
	for _, s := range []string{
		"ghp_" + strings.Repeat("a", 36), "github_pat_" + strings.Repeat("b", 30), "glpat-" + strings.Repeat("c", 20),
		"sk-" + strings.Repeat("d", 24), "AKIA" + strings.Repeat("E", 16), "AIza" + strings.Repeat("f", 35),
		"xoxb-" + strings.Repeat("1", 12), "postgres://app:hunter2@db/prod", "-----BEGIN PRIVATE KEY-----",
	} {
		if !Token("prefix " + s) {
			t.Errorf("credential format missed: %.12s", s)
		}
	}
	for _, s := range []string{"", "plain text", "https://example.org/a:b", "postgres://user:${DB_PASS}@db/x", "postgres://user:<password>@db/x", "postgres://user:password@localhost/db", "sk-short", "api_key=your_long_api_key_goes_here"} {
		if Contains(s) {
			t.Errorf("benign text flagged: %q", s)
		}
	}
	if !Contains("password = " + strings.Repeat("z", 24)) {
		t.Error("generic assignment missed")
	}
}

// The cheap word tests must accept everything that the patterns accept.
func TestMaskKeepsCaseInsensitiveFormats(t *testing.T) {
	for _, secret := range []string{"AKIA" + strings.Repeat("E", 16), "a\u212aia" + strings.Repeat("e", 16), "GHP_" + strings.Repeat("A", 36), "\u017fk-" + strings.Repeat("d", 24)} {
		if material.MatchString(secret) && strings.Contains(Mask(secret, "[x]"), secret) {
			t.Errorf("not masked: %q", secret)
		}
	}
}
