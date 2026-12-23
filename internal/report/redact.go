package report

import (
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/batuhanmeral/mcp-recon/internal/credential"
	"github.com/batuhanmeral/mcp-recon/internal/model"
)

const hidden = "[REDACTED]"

var (
	templateExpression      = regexp.MustCompile(`\{[^{}]*\}`)
	validTemplateExpression = regexp.MustCompile(`^\{[+#./;?&]?[A-Za-z0-9_%.]+(?::[0-9]+|\*)?(?:,[A-Za-z0-9_%.]+(?::[0-9]+|\*)?)*\}$`)
	terminalEscape          = regexp.MustCompile(`\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])`)
	credentialHeader        = regexp.MustCompile(`(?im)\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|mcp-session-id)\s*:[^\r\n]*`)
	bearer                  = regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+[a-z0-9._~+/=-]+`)
	assignment              = regexp.MustCompile(`(?i)((?:"|')?\b(?:api[_-]?key|(?:aws[_-]?)?secret[_-]?access[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token|credential|session[_-]?id)\b(?:"|')?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)`)
	credentialToken         = regexp.MustCompile(`\b(?:gh[pousr]_[a-zA-Z0-9_]{8,}|github_pat_[a-zA-Z0-9_]{8,}|glpat-[a-zA-Z0-9_-]{8,}|xox[baprs]-[a-zA-Z0-9-]{10,}|sk-[a-zA-Z0-9_-]{12,}|AKIA[A-Z0-9]{16}|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)\b`)
	urlPattern              = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)
)

// Redact removes terminal controls and common credentials from untrusted text.
// Call RedactSecrets as well when credentials supplied by the caller are known.
func Redact(text string) string {
	if strings.ContainsRune(text, '\x1b') {
		text = terminalEscape.ReplaceAllString(text, "")
	}
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, text)
	if strings.Contains(text, "://") {
		text = urlPattern.ReplaceAllStringFunc(text, redactURL)
	}
	// Each pattern runs only on text that holds a word its matches need.
	lower := credential.Fold(text)
	if credential.ContainsAny(lower, "authorization", "cookie", "x-api-key", "mcp-session-id") {
		text = credentialHeader.ReplaceAllString(text, "[REDACTED_HEADER]")
	}
	if credential.ContainsAny(lower, "bearer", "basic") {
		text = bearer.ReplaceAllString(text, "Bearer "+hidden)
	}
	if credential.ContainsAny(lower, "key", "token", "secret", "passw", "credential", "session") {
		text = assignment.ReplaceAllString(text, "${1}"+hidden)
	}
	if credential.ContainsAny(text, "gh", "glpat-", "xox", "sk-", "AKIA", "eyJ") {
		text = credentialToken.ReplaceAllString(text, hidden)
	}
	return credential.Mask(text, hidden)
}

func redactURL(raw string) string {
	// Hide RFC 6570 expressions while parsing URI structure. Choose a
	// collision-free host-safe prefix and restore only surviving placeholders.
	prefix := "mcprecontemplate"
	for strings.Contains(strings.ToLower(raw), prefix) {
		prefix += "x"
	}
	expressions := []string{}
	invalid := false
	protected := templateExpression.ReplaceAllStringFunc(raw, func(expr string) string {
		if !validTemplateExpression.MatchString(expr) {
			invalid = true
		}
		token := fmt.Sprintf("%s%d", prefix, len(expressions))
		expressions = append(expressions, expr)
		return token
	})
	if invalid || strings.ContainsAny(protected, "{}") {
		return "[REDACTED_URL]"
	}
	u, err := url.Parse(protected)
	if err != nil {
		return "[REDACTED_URL]"
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		u.RawQuery = ""
	} else {
		for key := range query {
			if sensitiveKey(key) {
				query[key] = []string{hidden}
			}
		}
		u.RawQuery = query.Encode()
	}
	result := u.String()
	for i := len(expressions) - 1; i >= 0; i-- {
		result = strings.ReplaceAll(result, fmt.Sprintf("%s%d", prefix, i), expressions[i])
	}
	return result
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return r
	}, key))
	if key == "key" || key == "session" || key == "headers" || key == "userinfo" {
		return true
	}
	for _, part := range []string{"password", "passwd", "secret", "token", "cookie", "authorization", "credential", "apikey", "sessionid"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

// RedactSecrets returns an independent copy, masking explicit credentials in
// every string (including map keys), followed by generic redaction.
func RedactSecrets(results []model.Result, secrets []string) []model.Result {
	return redactSecrets(results, secrets, nil)
}

func redactSecrets(results []model.Result, secrets []string, transform func(string) string) []model.Result {
	ordered := append([]string(nil), secrets...)
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	mask := func(s string) string {
		for _, secret := range ordered {
			if secret != "" {
				s = strings.ReplaceAll(s, secret, hidden)
			}
		}
		return s
	}
	// Redact normalizes URLs, which decodes percent-escapes; mask again so an
	// encoded reflection of a secret cannot come back as plaintext.
	clean := func(s string) string {
		s = mask(s)
		if transform != nil {
			s = transform(s)
		}
		return mask(Redact(s))
	}
	out := copyValue(reflect.ValueOf(results), clean).Interface().([]model.Result)
	// Header names remain useful evidence; raw values can contain vendor-specific
	// credentials even when their names do not match known credential headers.
	for i := range out {
		for name := range out[i].Headers {
			out[i].Headers[name] = hidden
		}
	}
	return out
}

func copyValue(v reflect.Value, clean func(string) string) reflect.Value {
	switch v.Kind() {
	case reflect.String:
		out := reflect.New(v.Type()).Elem()
		out.SetString(clean(v.String()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(copyValue(v.Elem(), clean))
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(copyValue(v.Elem(), clean))
		return out
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(copyValue(v.Index(i), clean))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(copyValue(v.Index(i), clean))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		keys := v.MapKeys()
		if v.Type().Key().Kind() == reflect.String {
			sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		}
		for _, key := range keys {
			value := v.MapIndex(key)
			if key.Kind() == reflect.String && sensitiveKey(key.String()) {
				value = maskedValue(value)
			} else {
				value = copyValue(value, clean)
			}
			out.SetMapIndex(copyValue(key, clean), value)
		}
		return out
	case reflect.Struct:
		// time.Time and other opaque value types are immutable for this contract.
		if v.Type().PkgPath() == "time" {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() && v.Type().Field(i).PkgPath == "" {
				out.Field(i).Set(copyValue(v.Field(i), clean))
			}
		}
		return out
	default:
		return v
	}
}

func maskedValue(v reflect.Value) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	if out.Kind() == reflect.String {
		out.SetString(hidden)
	} else if out.Kind() == reflect.Interface {
		out.Set(reflect.ValueOf(hidden))
	}
	return out
}
