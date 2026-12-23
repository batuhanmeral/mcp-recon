// Package credential recognizes credential material in text without retaining it.
package credential

import "regexp"

var material = regexp.MustCompile(`(?i)(-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\bAKIA[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bAIza[A-Za-z0-9_-]{35}|\bsk-[A-Za-z0-9_-]{20,}\b)`)
var assignment = regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?token|password|secret)[ \t]*[=:][ \t]*["']?([A-Za-z0-9_+./=-]{20,})`)

var privateKey = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)`)

// Mask replaces every value in a known credential format, including the whole
// body of a private key.
func Mask(text, replacement string) string {
	text = privateKey.ReplaceAllLiteralString(text, replacement)
	return material.ReplaceAllLiteralString(text, replacement)
}

// urlPassword matches scheme://user:password@host, except when the password is
// a variable reference or a documentation placeholder.
var urlPassword = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"']*:([^\s/@"']+)@`)
var placeholder = regexp.MustCompile(`(?i)^(?:<.*>|\[.*\]|\$.*|%.*%|\{.*\}|your[_-].*|x{3,}|\*{3,}|pass(?:word)?|pwd|secret)$`)

// Token reports whether text holds a value in a known credential format or a
// URL with an embedded password.
func Token(text string) bool {
	if material.MatchString(text) {
		return true
	}
	for _, m := range urlPassword.FindAllStringSubmatch(text, -1) {
		if !Placeholder(m[1]) {
			return true
		}
	}
	return false
}

// Contains also accepts generic "password: value" assignments, which suit
// free-form metadata text.
func Contains(text string) bool {
	if Token(text) {
		return true
	}
	for _, m := range assignment.FindAllStringSubmatch(text, -1) {
		if !Placeholder(m[1]) {
			return true
		}
	}
	return false
}

// Placeholder reports whether a value is a variable reference or a stand-in
// from documentation instead of a literal credential.
func Placeholder(value string) bool { return placeholder.MatchString(value) }
