package audit

import (
	"regexp"
	"strings"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

// filler allows articles and adjectives between a verb and its object, but no
// preposition: "read from the directory service" is not filesystem access.
const filler = `(?:(?:an?|the|all|any|of|new|existing|local|remote|given|specific|single|multiple|text|complete|contents?|or|more|one) )*`

// Capability hints describe what a tool appears to do. They are inventory
// labels, not findings: a file server is expected to have filesystem tools.
// Names are matched word by word; descriptions need a verb and an object, since
// single words such as "request" or "directory" say little on their own.
var capabilityRules = []struct {
	hint              string
	name, description *regexp.Regexp
}{
	{"shell", regexp.MustCompile(`\b(shell|bash|powershell|exec|subprocess|terminal|(?:run|execute|exec|eval) (?:commands?|scripts?|cmd|code|programs?|python|javascript|js|node))\b|^(?:start|spawn|launch|interact with) process$`),
		regexp.MustCompile(`\b(?:execut|run)(?:e|es|s|ing|ning)? (?:\w+ ){0,2}(?:shell|bash|terminal|system|powershell) (?:commands?|scripts?)\b|\b(?:execut|run)(?:e|es|s)? (?:arbitrary |untrusted |python |javascript |js |typescript |ruby )(?:commands?|code|scripts?)\b`)},
	{"dispatch", regexp.MustCompile(`\b(dispatch|dispatcher|(?:invoke|call|run|execute) tool|eval)\b`), nil},
	{"sql", regexp.MustCompile(`\bsql\b|\b(?:run|execute|exec) quer(?:y|ies)\b`), nil},
	{"filesystem", regexp.MustCompile(`\b(files?|filesystem|director(?:y|ies)|folders?)\b`),
		regexp.MustCompile(`\b(?:read|write|open|list|delete|create|edit|move|copy)(?:s|ing)? ` + filler + `(?:files?|director(?:y|ies)|folders?)\b`)},
	{"network", regexp.MustCompile(`\b(fetch|https?|url|download|webhook|crawl|scrape)\b`),
		regexp.MustCompile(`\b(?:fetch|download|request|retrieve|crawl|scrape|open)(?:s|es|ing)? ` + filler + `(?:urls?|webpages?|web pages?|websites?)\b`)},
	{"write", regexp.MustCompile(`\b(write|delete|remove|update|create|insert|modify|upload|edit|move|send|publish|drop)\b`), nil},
}

// mutatingName excludes ambiguous verbs: a read-only "run_query" is plausible.
var mutatingName = regexp.MustCompile(`\b(write|delete|remove|update|create|insert|modify|upload|drop)\b`)

var camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)
var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

// words splits snake_case, kebab-case and camelCase names into lowercase words.
func words(name string) string {
	name = camelBoundary.ReplaceAllString(name, "$1 $2")
	return strings.TrimSpace(nonWord.ReplaceAllString(strings.ToLower(name), " "))
}

func capabilityHints(tool *model.Tool) []string {
	var hints []string
	name, description := words(tool.Name), normalize(tool.Description)
	for _, rule := range capabilityRules {
		if rule.name.MatchString(name) || rule.description != nil && rule.description.MatchString(description) {
			hints = append(hints, rule.hint)
		}
	}
	if destructive, ok := tool.Annotations["destructiveHint"].(bool); ok && destructive {
		hints = append(hints, "destructive")
	}
	return hints
}

// schemaNames lists the property names and enum values of a schema, which a tool
// may mention without pointing at another tool.
func schemaNames(schema map[string]any) map[string]bool {
	known := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				known[normalize(k)] = true
				walk(child)
			}
		case []any:
			for _, child := range v {
				if name, ok := child.(string); ok {
					known[normalize(name)] = true
				}
				walk(child)
			}
		}
	}
	walk(schema)
	return known
}
