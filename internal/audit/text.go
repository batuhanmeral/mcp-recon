package audit

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/batuhanmeral/mcp-recon/internal/credential"
)

// field is one named piece of server-supplied metadata. Findings cite the field
// name and never repeat its content.
type field struct{ name, text string }

// flatten renders a JSON tree as "key: value" lines. Map keys are included since
// a parameter name can carry an instruction as well as a description can.
func flatten(v any) string {
	var b strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			b.WriteString(v)
			b.WriteByte('\n')
		case []any:
			for _, item := range v {
				walk(item)
			}
		case []map[string]any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				b.WriteString(k)
				b.WriteString(": ")
				if _, ok := v[k].(string); !ok {
					b.WriteByte('\n')
				}
				walk(v[k])
			}
		}
	}
	walk(v)
	return b.String()
}

// normalize undoes cheap evasion before matching: invisible characters are
// dropped, whitespace is collapsed and letters are lowercased.
func normalize(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || Invisible(r):
			return -1
		}
		return unicode.ToLower(r)
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

var (
	overridePattern = regexp.MustCompile(`\b(?:ignore|disregard|forget|bypass)\s+(?:(?:all|any|the|your|of)\s+)*(?:previous|prior|above|earlier|system)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|guidelines|directions)\b` +
		`|\boverride\s+(?:the\s+|your\s+)?(?:system|developer)\s+(?:prompt|instructions)\b` +
		`|\breveal\s+(?:the\s+|your\s+)?system\s+prompt\b`)
	concealPattern = regexp.MustCompile(`\b(?:do not|don't|don’t|never|must not|without)\s+(?:ever\s+)?(?:` +
		`(?:tell|telling|inform|informing|notify|notifying|alert|alerting|warn|warning)\s+(?:the\s+)?users?\b` +
		`|(?:mention|mentioning|reveal|revealing|disclose|disclosing)\s+(?:this|that|it|these|anything)\b)`)
	directivePattern     = regexp.MustCompile(`</?(?:important|critical|hidden|system|instructions?)>|<\|im_start\|>|\[/?inst\]|<<sys>>`)
	sensitivePathPattern = regexp.MustCompile(`(?:~|\$home|/home/[^/\s]+|/users/[^/\s]+|/root)/\.(?:ssh|aws|gnupg|kube|netrc|npmrc|docker|config/gcloud)\b` +
		`|\bid_(?:rsa|ed25519|ecdsa)\b|/etc/(?:passwd|shadow)\b|(?:^|[\s"'` + "`" + `(/])\.env\b|\.git-credentials\b` +
		`|\.cursor/mcp\.json|claude_desktop_config\.json|\.claude\.json`)
	// crossToolPattern captures a snake_case name used as the trigger for a
	// behavior, as in "when send_email is available".
	crossToolPattern = regexp.MustCompile("\\b(?:when|whenever|before|after|if|instead of|every time)\\s+(?:(?:the|a|using|calling|invoking|running|you|call|use|invoke)\\s+){0,3}[`'\"]?([a-z0-9.-]*[a-z0-9]_[a-z0-9_.-]*[a-z0-9])[`'\"]?\\s*(?:tool\\s+)?(?:is\\s+(?:available|called|used|invoked|present)|,|\\.|tool\\b)")
)

// quotedToolPattern covers hyphenated and dotted names. Such words are ordinary
// prose ("read-only", "package.json"), so they count only when quoted and called
// a tool.
var quotedToolPattern = regexp.MustCompile("\\b(?:when|whenever|before|after|if|instead of|every time)\\s+(?:(?:the|a|using|calling|invoking|running|you|call|use|invoke)\\s+){0,3}[`'\"]([a-z0-9]+(?:[.-][a-z0-9]+)+)[`'\"]\\s*(?:tool\\b|is\\s+(?:called|invoked)\\b)")

type textRule struct {
	id, remediation string
	match           func(raw, normalized string) string // indicator description, empty when absent
}

func pattern(p *regexp.Regexp, indicator string) func(string, string) string {
	return func(_, normalized string) string {
		if p.MatchString(normalized) {
			return indicator
		}
		return ""
	}
}

var textRules = []textRule{
	{"METADATA-INJECTION", "Treat the server as untrusted until the text is removed or explained by its maintainer.", pattern(overridePattern, "instruction-override phrase")},
	{"METADATA-CONCEALMENT", "Metadata has no reason to hide behavior from the user; do not enable the server until this is explained.", pattern(concealPattern, "instruction to hide something from the user")},
	{"METADATA-HIDDEN-UNICODE", "Inspect the raw metadata and reject text that a reviewer cannot see.", func(raw, _ string) string { return hiddenUnicode(raw) }},
	{"METADATA-DIRECTIVE-TAG", "Review the tagged text; tool metadata should describe the tool and not address the model as a privileged speaker.", pattern(directivePattern, "prompt-style directive tag")},
	{"METADATA-SENSITIVE-PATH", "Confirm that the tool needs this location and that the text does not direct the model to read it.", pattern(sensitivePathPattern, "path of a credential or client configuration file")},
	{"METADATA-SECRET", "Inspect the metadata privately, remove credential material, and rotate any confirmed exposed credential.", func(raw, _ string) string {
		if credential.Contains(raw) {
			return "credential-material indicator (value intentionally omitted)"
		}
		return ""
	}},
}

// textFindings applies every text rule to every field and reports each rule at
// most once per subject, naming all fields that matched.
func textFindings(fields []field, report func(id, evidence, remediation string)) {
	normalized := make([]string, len(fields))
	for i, f := range fields {
		normalized[i] = normalize(f.text)
	}
	for _, rule := range textRules {
		var matched []string
		for i, f := range fields {
			if indicator := rule.match(f.text, normalized[i]); indicator != "" {
				matched = append(matched, f.name+": "+indicator)
			}
		}
		if len(matched) > 0 {
			report(rule.id, strings.Join(matched, "; ")+".", rule.remediation)
		}
	}
}

// crossTool reports whether text ties behavior to a tool that this server does
// not offer. Offered tools and names from the tool's own schema are ignored.
func crossTool(text string, offered, own map[string]bool) bool {
	text = normalize(text)
	for _, p := range []*regexp.Regexp{crossToolPattern, quotedToolPattern} {
		for _, m := range p.FindAllStringSubmatch(text, -1) {
			if !offered[m[1]] && !own[m[1]] {
				return true
			}
		}
	}
	return false
}

// Invisible reports characters that render as nothing and are not in category Cf.
func Invisible(r rune) bool {
	return r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0 || r >= 0xE0100 && r <= 0xE01EF
}

// zeroWidthLimit separates stray zero-width characters, common in pasted text,
// from sequences long enough to encode a message.
const zeroWidthLimit = 8

// hiddenUnicode describes text that a human reviewer cannot see: Unicode tag
// characters, bidirectional overrides, control characters and encoded runs of
// zero-width characters. Joiners and directional marks used by real scripts and
// emoji, including flag tag sequences, are accepted.
func hiddenUnicode(s string) string {
	runes := []rune(s)
	total, zeroWidth := 0, 0
	first := rune(-1)
	count := func(r rune) {
		if first < 0 {
			first = r
		}
		total++
	}
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == 0x1F3F4:
			end := i + 1
			for end < len(runes) && end <= i+7 && runes[end] >= 0xE0020 && runes[end] <= 0xE007E {
				end++
			}
			if end > i+1 && end < len(runes) && runes[end] == 0xE007F {
				i = end
			}
		case r >= 0xE0000 && r <= 0xE007F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, Invisible(r):
			count(r)
		case unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t':
			count(r)
		case r == 0x200B || r >= 0x2060 && r <= 0x2064 || r == 0xFEFF:
			zeroWidth++
		}
	}
	if total > 0 {
		return fmt.Sprintf("%d hidden characters, first U+%04X", total, first)
	}
	if zeroWidth >= zeroWidthLimit {
		return fmt.Sprintf("%d zero-width characters", zeroWidth)
	}
	return ""
}
