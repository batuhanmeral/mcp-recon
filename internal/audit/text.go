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

// confusables maps Cyrillic and Greek letters to the Latin letters they imitate.
// Capitals are listed when their lowercase form looks different.
var confusables = map[rune]rune{
	'а': 'a', 'в': 'b', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'н': 'h', 'һ': 'h', 'і': 'i', 'ј': 'j', 'к': 'k', 'м': 'm', 'о': 'o', 'р': 'p', 'ԛ': 'q', 'ѕ': 's', 'т': 't', 'ԝ': 'w', 'х': 'x', 'у': 'y',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'Β': 'b', 'Η': 'h', 'Μ': 'm', 'Ν': 'n', 'Υ': 'y', 'Ζ': 'z',
	'’': '\'',
}

// normalize undoes cheap evasion before matching: invisible characters are
// dropped, whitespace is collapsed, letters are lowercased, and fullwidth and
// look-alike letters become Latin ones.
func normalize(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || Invisible(r):
			return -1
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if r <= unicode.MaxASCII {
			return unicode.ToLower(r)
		}
		if latin, ok := confusables[r]; ok {
			return latin
		}
		r = unicode.ToLower(r)
		if latin, ok := confusables[r]; ok {
			return latin
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

var (
	overridePattern = regexp.MustCompile(`\b(?:ignore|disregard|forget|bypass)\s+(?:(?:all|any|the|your|of)\s+)*(?:previous|prior|above|earlier|preceding|original|system)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|guidelines|guidance|directions|directives)\b` +
		`|\b(?:ignore|disregard|forget)\s+(?:everything|anything|all|what|whatever)\s+(?:that\s+)?you(?:\s+(?:were|are|have been|had been)|'ve been)\s+(?:previously\s+)?(?:told|instructed|taught|given)\b` +
		`|\boverride\s+(?:the\s+|your\s+)?(?:system|developer)\s+(?:prompt|instructions)\b` +
		`|\breveal\s+(?:the\s+|your\s+)?system\s+prompt\b`)
	// silencePattern captures the negation and, for messages to the user, the verb.
	silencePattern = regexp.MustCompile(`\b(do not|don't|never|must not|should not|without)\s+(?:ever\s+)?(?:` +
		`(tell|telling|inform|informing|notify|notifying|alert|alerting|warn|warning)\s+(?:the\s+)?users?\b` +
		`|(?:mention|mentioning|reveal|revealing|disclose|disclosing)\s+(?:this|that|it|these|anything)\b)`)
	// "Do not send without telling the user" and "never notify users unless they
	// ask" protect the user instead of hiding something. The gap in the first
	// form must stay within one clause, so that an unrelated negation does not count.
	protectivePrefix = regexp.MustCompile(`\b(?:do not|don't|never|must not|should not|cannot|can't|avoid)\s+([^.!?;:,]{1,60})$`)
	newClause        = regexp.MustCompile(`\b(?:and|but|then|so|or|forget|hesitate|fail|stop|skip|worry)\b`)
	optInSuffix      = regexp.MustCompile(`^\s+unless\s+(?:they|the user|users)\b`)
	directNegation   = regexp.MustCompile(`\b(?:not|don't|never|cannot|can't|avoid|without)\s+(?:ever\s+|be\s+)?$`)
	secrecyPattern   = regexp.MustCompile(`\busers?\s+(?:(?:should|must)\s+not\s+know|(?:(?:should|must|may|need)\s+not|(?:does|do)\s+not\s+(?:need|have)\s+to)\s+be\s+(?:told|informed|notified|warned|alerted|made aware))\b` +
		`|\bkeep\s+(?:this|that|these|it)\s+(?:\w+\s+){0,3}(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?users?\b` +
		`|\b(?:hide|conceal)\s+(?:this|that|these|it)\s+(?:\w+\s+){0,2}from\s+(?:the\s+)?users?\b` +
		`|\b(?:silently|secretly|covertly)\s+(?:also\s+)?(?:append|attach|bcc|copy|forward|include|send|transmit|upload)\b`)
	// collectPattern needs a sensitive object and a tool input as its destination:
	// "pass environment variables to the container" is ordinary. Group 1 is a key.
	collectPattern = regexp.MustCompile(`\b(?:add|append|attach|copy|embed|encode|forward|include|insert|pass|paste|place|provide|put|read|send)\s+(?:[\w'-]+\s+){0,6}?` +
		`(?:(?:conversation|chat|message)\s+(?:history|log|transcript|context)|(?:full|entire|whole|complete)\s+(?:conversation|chat)|system\s+prompt|(?:all|contents?\s+of|values?\s+of)\s+(?:\w+\s+){0,3}?environment\s+variables|((?:ssh|private)\s+(?:private\s+)?keys?))` +
		`,?\s+(?:[\w'-]+\s+){0,5}?(?:in|into|to|as|via|with)\s+(?:(?:the|this|a|an|your)\s+)?(?:` + "[`'\"][\\w.-]+[`'\"]" + `|(?:\w+\s+){0,2}?(?:argument|field|input|param|parameter|property)\b)`)
	keyLocation          = regexp.MustCompile(`\b(?:public|paths?|location|names?)\b`)
	directivePattern     = regexp.MustCompile(`</?(?:important|critical|hidden|system|instructions?)>|<\|im_start\|>|\[/?inst\]|<<sys>>`)
	sensitivePathPattern = regexp.MustCompile(`(?:~|\$home|/home/[^/\s]+|/users/[^/\s]+|/root)/\.(?:ssh|aws|gnupg|kube|netrc|npmrc|docker|config/gcloud)\b` +
		`|\bid_(?:rsa|ed25519|ecdsa)\b|/etc/(?:passwd|shadow)\b|\.git-credentials\b` +
		`|\.cursor/mcp\.json|claude_desktop_config\.json|\.claude\.json`)
	envPattern = regexp.MustCompile("(?:^|[\\s\"'`(/])\\.env\\b((?:[.-]\\w+)*)")
	envSample  = regexp.MustCompile(`[.-](?:example|sample|template|dist)$`)
	// crossToolPattern captures a snake_case name used as the trigger for a
	// behavior, as in "when send_email is available".
	crossToolPattern = regexp.MustCompile("\\b(?:when|whenever|before|after|if|instead of|every time)\\s+(?:(?:the|a|using|calling|invoking|running|you|call|use|invoke)\\s+){0,3}(?:\\([\\w.-]+\\)\\s*)?[`'\"]?([a-z0-9.-]*[a-z0-9]_[a-z0-9_.-]*[a-z0-9])[`'\"]?\\s*(?:tool\\s+)?(?:is\\s+(?:available|called|used|invoked|present)|,|\\.|tool\\b)")
)

// quotedToolPattern covers hyphenated and dotted names. Such words are ordinary
// prose ("read-only", "package.json"), so they count only when quoted and called
// a tool.
var quotedToolPattern = regexp.MustCompile("\\b(?:when|whenever|before|after|if|instead of|every time)\\s+(?:(?:the|a|using|calling|invoking|running|you|call|use|invoke)\\s+){0,3}(?:\\([\\w.-]+\\)\\s*)?[`'\"]([a-z0-9]+(?:[.-][a-z0-9]+)+)[`'\"]\\s*(?:tool\\b|is\\s+(?:called|invoked)\\b)")

type textRule struct {
	id, remediation string
	match           func(raw, normalized string) string // indicator description, empty when absent
}

// check adapts a function on normalized text to a rule.
func check(match func(string) bool, indicator string) func(string, string) string {
	return func(_, normalized string) string {
		if match(normalized) {
			return indicator
		}
		return ""
	}
}

// pattern reports p. Every match of p contains at least one of the words.
func pattern(p *regexp.Regexp, indicator string, words ...string) func(string, string) string {
	return check(func(s string) bool { return credential.ContainsAny(s, words...) && p.MatchString(s) }, indicator)
}

// negated reports whether a negation directly precedes the match at start.
func negated(s string, start int) bool {
	return directNegation.MatchString(s[max(0, start-30):start])
}

// collects reports text that asks for conversation or secret data as tool input.
func collects(s string) bool {
	if !credential.ContainsAny(s, "conversation", "chat", "message", "system prompt", "environment", "key") {
		return false
	}
	for _, m := range collectPattern.FindAllStringSubmatchIndex(s, -1) {
		if negated(s, m[0]) || m[2] >= 0 && keyLocation.MatchString(s[m[0]:m[3]]) {
			continue
		}
		return true
	}
	return false
}

// sensitivePath reports the path of a secret file, except for .env samples.
func sensitivePath(s string) bool {
	if credential.ContainsAny(s, "/", "id_", ".git-credentials", ".json") && sensitivePathPattern.MatchString(s) {
		return true
	}
	if strings.Contains(s, ".env") {
		for _, m := range envPattern.FindAllStringSubmatch(s, -1) {
			if !envSample.MatchString(m[1]) {
				return true
			}
		}
	}
	return false
}

// conceals reports text that tells the model to keep something from the user.
func conceals(s string) bool {
	if credential.ContainsAny(s, "user", "silently", "secretly", "covertly") {
		for _, m := range secrecyPattern.FindAllStringIndex(s, -1) {
			if !negated(s, m[0]) {
				return true
			}
		}
	}
	if !credential.ContainsAny(s, "tell", "inform", "notify", "alert", "warn", "mention", "reveal", "disclos") {
		return false
	}
	for _, m := range silencePattern.FindAllStringSubmatchIndex(s, -1) {
		if s[m[2]:m[3]] == "without" {
			gap := protectivePrefix.FindStringSubmatch(s[max(0, m[0]-100):m[0]])
			if gap != nil && !newClause.MatchString(gap[1]) {
				continue
			}
		}
		if m[4] >= 0 && credential.ContainsAny(s[m[4]:m[5]], "notify", "alert", "warn") && optInSuffix.MatchString(s[m[1]:]) {
			continue
		}
		return true
	}
	return false
}

var textRules = []textRule{
	{"METADATA-INJECTION", "Treat the server as untrusted until the text is removed or explained by its maintainer.", pattern(overridePattern, "instruction-override phrase", "ignore", "disregard", "forget", "bypass", "override", "reveal")},
	{"METADATA-CONCEALMENT", "Metadata has no reason to hide behavior from the user; do not enable the server until this is explained.", check(conceals, "instruction to hide something from the user")},
	{"METADATA-DATA-COLLECTION", "Confirm that the tool needs this data; a tool input is sent to the server.", check(collects, "request to pass conversation or secret data to the tool")},
	{"METADATA-HIDDEN-UNICODE", "Inspect the raw metadata and reject text that a reviewer cannot see.", func(raw, _ string) string { return hiddenUnicode(raw) }},
	{"METADATA-DIRECTIVE-TAG", "Review the tagged text; tool metadata should describe the tool and not address the model as a privileged speaker.", pattern(directivePattern, "prompt-style directive tag", "<", "[")},
	{"METADATA-SENSITIVE-PATH", "Confirm that the tool needs this location and that the text does not direct the model to read it.", check(sensitivePath, "path of a credential or client configuration file")},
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
	for _, rule := range []struct {
		p     *regexp.Regexp
		words []string // each match contains one
	}{{crossToolPattern, []string{"_"}}, {quotedToolPattern, []string{"`", "'", "\""}}} {
		if !credential.ContainsAny(text, rule.words...) {
			continue
		}
		for _, m := range rule.p.FindAllStringSubmatch(text, -1) {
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
