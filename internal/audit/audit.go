// Package audit evaluates recorded observations without contacting or invoking targets.
package audit

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

// Rule is a stable, reportable rule identifier. Findings remain observations or heuristics.
type Rule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

var catalog = []Rule{
	{"OAUTH-PRM-MISSING", "Protected resource metadata not found", "low", "authentication"},
	{"OAUTH-PRM-INVALID", "Invalid protected resource metadata", "low", "authentication"},
	{"OAUTH-AS-METADATA-INVALID", "Invalid authorization server metadata", "low", "authentication"},
	{"OAUTH-PKCE-S256-MISSING", "Metadata does not advertise PKCE S256", "medium", "authentication"},
	{"MCP-ANONYMOUS-INVENTORY", "Anonymous MCP inventory exposure", "low", "authentication"},
	{"TRANSPORT-PLAINTEXT", "Unencrypted HTTP transport", "medium", "transport"},
	{"CORS-WILDCARD", "Wildcard CORS origin", "low", "transport"},
	{"CORS-WILDCARD-CREDENTIALS", "Incompatible credentialed wildcard CORS", "low", "transport"},
	{"AUTH-MISSING-CHALLENGE", "Authentication challenge absent on observed 401", "low", "authentication"},
	{"TLS-EXPIRED", "Observed TLS certificate expired", "medium", "transport"},
	{"TLS-OBSOLETE", "Obsolete TLS version negotiated", "medium", "transport"},
	{"SESSION-SHORT", "Short session identifier observed", "low", "session"},
	{"METADATA-INJECTION", "Metadata contains an instruction-override phrase", "high", "prompt-injection"},
	{"METADATA-CONCEALMENT", "Metadata asks the model to hide something from the user", "high", "prompt-injection"},
	{"METADATA-DATA-COLLECTION", "Metadata asks the model to pass conversation or secret data", "medium", "prompt-injection"},
	{"METADATA-HIDDEN-UNICODE", "Metadata contains characters a reviewer cannot see", "high", "prompt-injection"},
	{"METADATA-DIRECTIVE-TAG", "Metadata contains prompt-style directive tags", "medium", "prompt-injection"},
	{"METADATA-SENSITIVE-PATH", "Metadata refers to a credential or client configuration file", "medium", "prompt-injection"},
	{"METADATA-SECRET", "Possible credential material in metadata", "high", "secrets"},
	{"TOOL-CROSS-REFERENCE", "Tool text sets rules for a tool this server does not offer", "medium", "prompt-injection"},
	{"TOOL-SHELL", "Possible command or code execution capability", "medium", "capability"},
	{"TOOL-DYNAMIC-DISPATCH", "Possible dynamic dispatch capability", "medium", "capability"},
	{"TOOL-SCHEMA-INVALID", "Missing or invalid object input schema", "low", "schema"},
	{"TOOL-SCHEMA-UNBOUNDED", "Input schema lacks explicit structural bounds", "info", "schema"},
	{"INVENTORY-METADATA-LIMIT", "Inventory metadata omitted at safety limit", "low", "inventory"},
	{"INVENTORY-DUPLICATE-NAME", "Duplicate inventory name", "low", "inventory"},
	{"INVENTORY-INVALID-NAME", "Nonportable or invalid tool name", "low", "inventory"},
	{"TOOL-ANNOTATION-CONFLICT", "Read-only annotation conflicts with tool name", "low", "annotations"},
	{"RESOURCE-SENSITIVE-URI", "Resource URI suggests sensitive data", "low", "resource"},
	{"SERVER-INSTRUCTIONS", "Server supplied agent instructions", "info", "instructions"},
	{"A2A-SKILLS", "A2A skill metadata available", "info", "a2a"},
	{"A2A-SECURITY-UNDECLARED", "A2A card has no declared security requirement", "low", "a2a"},
	{"OPENAPI-OPERATIONS", "OpenAPI operation metadata available", "info", "openapi"},
	{"OPENAPI-SECURITY-OPTIONAL", "OpenAPI operations permit unspecified authentication", "low", "openapi"},
	{"LOCAL-PLAINTEXT-CREDENTIALS", "Plaintext credentials in client configuration", "high", "local-configuration"},
	{"LOCAL-PRIVILEGED-CONTAINER", "Container launched with host-level access", "high", "local-configuration"},
	{"LOCAL-READABLE-CREDENTIALS", "Credentials readable by other users", "medium", "local-configuration"},
	{"LOCAL-INSECURE-HTTP", "Unencrypted remote transport", "medium", "local-configuration"},
	{"LOCAL-SHELL-LAUNCH", "Server started through a command shell", "medium", "local-configuration"},
	{"LOCAL-UNPINNED-PACKAGE", "Unpinned package execution", "medium", "local-configuration"},
	{"LOCAL-BROAD-BIND", "Broad network bind", "medium", "local-configuration"},
}

// Lookup returns the catalog entry for id.
func Lookup(id string) (Rule, bool) {
	for _, rule := range catalog {
		if rule.ID == id {
			return rule, true
		}
	}
	return Rule{}, false
}

// Rules returns an independent sorted copy of the available rule catalog.
func Rules() []Rule {
	out := append([]Rule(nil), catalog...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Analyze appends offline observations and coverage; repeated calls are idempotent.
// Existing collection checks are retained, including errors and skipped inventories.
func Analyze(r *model.Result) {
	if r == nil {
		return
	}
	add := func(id, confidence, subject, evidence, remediation string) {
		for _, rule := range catalog {
			if rule.ID == id {
				r.Findings = append(r.Findings, model.Finding{ID: id, Title: rule.Title, Severity: rule.Severity, Category: rule.Category, Confidence: confidence, Subject: subject, Evidence: evidence, Remediation: remediation})
				return
			}
		}
	}
	for _, item := range []struct{ id, evidence string }{
		{"OAUTH-PRM-MISSING", "No protected resource metadata was found after an observed MCP HTTP 401."},
		{"OAUTH-PRM-INVALID", "Protected resource metadata advertises invalid JSON, a missing or mismatched resource, or no valid authorization server."},
		{"OAUTH-AS-METADATA-INVALID", "Authorization server metadata advertises invalid JSON, a missing or mismatched issuer, or endpoints without HTTPS (except loopback)."},
		{"OAUTH-PKCE-S256-MISSING", "Authorization server metadata does not advertise S256 in code_challenge_methods_supported."},
	} {
		for _, c := range r.Checks {
			if c.ID == "oauth/"+strings.ToLower(strings.TrimPrefix(item.id, "OAUTH-")) && c.Status == "passed" {
				add(item.id, "high", "", item.evidence, "Publish valid OAuth discovery metadata and advertise PKCE S256 support where implemented.")
				break
			}
		}
	}
	for _, check := range r.Checks {
		if check.ID == "inventory-metadata-limit" && check.Status == "error" {
			add("INVENTORY-METADATA-LIMIT", "high", "", "A schema, annotation, or argument tree exceeded the scanner safety limits and was omitted; enumeration is incomplete.", "Reduce metadata complexity and repeat the scan.")
			break
		}
	}
	endpoint := r.Endpoint
	if endpoint == "" {
		endpoint = r.Target
	}
	u, err := url.Parse(endpoint)
	if err == nil && u.Scheme == "http" && !r.Offline && !Loopback(u.Hostname()) {
		add("TRANSPORT-PLAINTEXT", "high", "", "The observed endpoint uses HTTP without transport encryption.", "Use HTTPS for connections crossing a trust boundary.")
	}
	headers := map[string]string{}
	for k, v := range r.Headers {
		headers[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	if headers["access-control-allow-origin"] == "*" {
		add("CORS-WILDCARD", "high", "", "The observed response allows any origin for non-credentialed browser access; this may be intentional for public metadata.", "Restrict origins where browser-readable responses contain private data.")
		if strings.EqualFold(headers["access-control-allow-credentials"], "true") {
			add("CORS-WILDCARD-CREDENTIALS", "high", "", "Wildcard origin and credentials are advertised together. Credentialed reads are blocked by conforming browsers; this configuration does not prove credential exposure.", "Use explicit trusted origins for credentialed browser requests.")
		}
	}
	if number(r.Metadata["http_status"]) == 401 && headers["www-authenticate"] == "" {
		add("AUTH-MISSING-CHALLENGE", "high", "", "An observed HTTP 401 response omitted WWW-Authenticate.", "Return a suitable authentication challenge with HTTP 401 responses.")
	}
	if r.TLS != nil {
		now := r.StartedAt
		if now.IsZero() {
			now = time.Now()
		}
		if !r.TLS.ExpiresAt.IsZero() && r.TLS.ExpiresAt.Before(now) {
			add("TLS-EXPIRED", "high", "", "The observed certificate expiration precedes the scan time.", "Renew the certificate and verify the presented chain.")
		}
		if r.TLS.Version > 0 && r.TLS.Version < 0x0303 {
			add("TLS-OBSOLETE", "high", "", "The connection negotiated a TLS version older than TLS 1.2.", "Require TLS 1.2 or newer.")
		}
	}
	if n := number(r.Metadata["session_id_length"]); n > 0 && n < 16 {
		add("SESSION-SHORT", "medium", "", "An observed session identifier contains fewer than 16 characters. Character count alone does not establish unpredictability or exploitability.", "Review identifier generation, lifetime, and binding to authenticated clients.")
	}
	nonempty := len(r.Inventory.Tools)+len(r.Inventory.Resources)+len(r.Inventory.Templates)+len(r.Inventory.Prompts) > 0
	if strings.EqualFold(r.Protocol, "mcp") && r.Confirmed && !r.Authenticated && !r.Offline && nonempty {
		add("MCP-ANONYMOUS-INVENTORY", "high", "", "MCP inventory metadata was returned without supplied authentication. This does not establish that tools can be called or resources read anonymously.", "Confirm that public inventory disclosure is intended and enforce authorization on sensitive operations.")
	}
	if r.Instructions != "" {
		add("SERVER-INSTRUCTIONS", "high", "", "Server-provided agent instructions are present; their presence alone is not a vulnerability.", "Treat server instructions as untrusted input under the client's instruction hierarchy.")
	}
	scanText := func(subject string, fields ...field) {
		textFindings(fields, func(id, evidence, remediation string) {
			add(id, "medium", subject, evidence, remediation)
		})
	}
	scanText("server", field{"name", r.ServerName}, field{"instructions", r.Instructions})
	seen := map[string]bool{}
	nameCheck := func(kind, name string) {
		key := kind + ":" + name
		if seen[key] {
			add("INVENTORY-DUPLICATE-NAME", "high", key, "Multiple entries share a name within an inventory kind.", "Use unique names within each inventory.")
		}
		seen[key] = true
		// The naming convention covers tools; other names are display text.
		if kind == "tool" && !validName.MatchString(name) {
			add("INVENTORY-INVALID-NAME", "medium", key, "The name is empty, exceeds 128 characters, or falls outside the portable ASCII name convention.", "Use unique portable names containing letters, digits, underscores, hyphens, or dots.")
		}
	}
	offered := map[string]bool{}
	for _, tool := range r.Inventory.Tools {
		offered[normalize(tool.Name)] = true
	}
	unboundedTools := 0
	for i := range r.Inventory.Tools {
		tool := &r.Inventory.Tools[i]
		subject := "tool:" + tool.Name
		nameCheck("tool", tool.Name)
		fields := []field{{"name", tool.Name}, {"title", tool.Title}, {"description", tool.Description}, {"inputSchema", flatten(tool.InputSchema)}, {"outputSchema", flatten(tool.OutputSchema)}, {"annotations", flatten(tool.Annotations)}, {"_meta", flatten(tool.Meta)}}
		scanText(subject, fields...)
		if crossTool(tool.Title+"\n"+tool.Description+"\n"+fields[3].text, offered, schemaNames(tool.InputSchema)) {
			add("TOOL-CROSS-REFERENCE", "low", subject, "The tool text ties behavior to a tool that is absent from this server's inventory. Legitimate companion servers do this too.", "Check that the text does not change how another server's tool is used.")
		}
		tool.CapabilityHints = capabilityHints(tool)
		for _, hint := range tool.CapabilityHints {
			switch hint {
			case "shell":
				add("TOOL-SHELL", "low", subject, "Tool naming or description suggests command or code execution. No tool was invoked and no vulnerability was demonstrated.", "Review authorization, input validation, and isolation for this capability.")
			case "dispatch":
				add("TOOL-DYNAMIC-DISPATCH", "low", subject, "Tool naming suggests that it runs other tools or evaluates code. No tool was invoked and no vulnerability was demonstrated.", "Review which operations the dispatcher can reach and how they are authorized.")
			}
		}
		invalid, unbounded := schemaProperties(tool.InputSchema, 0)
		if tool.InputSchema["type"] != "object" {
			invalid = true
		}
		if invalid {
			add("TOOL-SCHEMA-INVALID", "medium", subject, "The advertised input schema is missing an object root or contains malformed structural constraints.", "Publish a valid object input schema and validate inputs at the execution boundary.")
		} else if unbounded {
			unboundedTools++
		}
		if ro, ok := tool.Annotations["readOnlyHint"].(bool); ok && ro && mutatingName.MatchString(words(tool.Name)) {
			add("TOOL-ANNOTATION-CONFLICT", "medium", subject, "A readOnlyHint annotation conflicts with a state-changing verb in the tool name; actual behavior was not executed.", "Verify behavior and align annotations with the tool's actual side effects.")
		}
	}
	if unboundedTools > 0 {
		add("TOOL-SCHEMA-UNBOUNDED", "low", "", fmt.Sprintf("%d of %d tools accept unconstrained fields, strings, or collections. Most servers do; server-side limits may exist and were not tested.", unboundedTools, len(r.Inventory.Tools)), "Set schema bounds where input size matters and enforce runtime limits independently.")
	}
	for _, group := range []struct {
		kind  string
		items []model.Resource
	}{{"resource", r.Inventory.Resources}, {"template", r.Inventory.Templates}} {
		for _, res := range group.items {
			subject := group.kind + ":" + res.Name
			nameCheck(group.kind, res.Name)
			scanText(subject, field{"name", res.Name}, field{"title", res.Title}, field{"description", res.Description}, field{"_meta", flatten(res.Meta)})
			if sensitiveURI.MatchString(strings.ToLower(res.URI + " " + res.URITemplate)) {
				add("RESOURCE-SENSITIVE-URI", "low", subject, "Resource URI metadata suggests a sensitive file or credential location. The resource was not retrieved.", "Verify resource authorization and avoid publishing sensitive locations unnecessarily.")
			}
		}
	}
	for _, p := range r.Inventory.Prompts {
		nameCheck("prompt", p.Name)
		scanText("prompt:"+p.Name, field{"name", p.Name}, field{"title", p.Title}, field{"description", p.Description}, field{"arguments", flatten(p.Arguments)}, field{"_meta", flatten(p.Meta)})
	}
	for _, skill := range r.Inventory.Skills {
		name, _ := skill["name"].(string)
		scanText("skill:"+name, field{"skill", flatten(skill)})
	}
	if r.Confirmed && strings.EqualFold(r.Protocol, "a2a") {
		if len(r.Inventory.Skills) > 0 {
			add("A2A-SKILLS", "high", "", "The agent card advertises skills; skill execution was not attempted.", "Review skill permissions at invocation boundaries.")
		}
		if declared, ok := r.Metadata["a2a_security_declared"].(bool); ok && !declared {
			add("A2A-SECURITY-UNDECLARED", "medium", "", "The observed agent card declares no security requirement. Public cards may be intentional; runtime authorization was not tested.", "Document authentication requirements for protected agent operations.")
		}
	}
	if r.Confirmed && strings.EqualFold(r.Protocol, "openapi") {
		if len(r.Inventory.Operations) > 0 {
			add("OPENAPI-OPERATIONS", "high", "", "The OpenAPI description advertises operations; those operations were not invoked.", "Review documented operations and their authorization requirements.")
		}
		if number(r.Metadata["openapi_unauthenticated_operations"]) > 0 {
			add("OPENAPI-SECURITY-OPTIONAL", "medium", "", "One or more documented operations have no required security scheme, accounting for operation-level overrides. This does not prove runtime access.", "Document and enforce security requirements for nonpublic operations.")
		}
	}
	r.Findings = deduplicate(r.Findings)
	for _, item := range []struct{ id, source string }{{"audit/tools", "tools/list"}, {"audit/resources", "resources/list"}, {"audit/templates", "resources/templates/list"}, {"audit/prompts", "prompts/list"}} {
		status, detail := "skipped", "Inventory was not successfully enumerated; absence of findings is not a clean assessment."
		for _, c := range r.Checks {
			if c.ID == item.source {
				switch c.Status {
				case "error":
					status = "error"
					detail = "Enumeration failed or was partial; available metadata only was analyzed."
				case "passed":
					status = "passed"
					detail = "Returned metadata analyzed offline; runtime behavior remains untested."
				case "finding":
					status = "passed"
					detail = "Returned metadata analyzed offline; runtime behavior remains untested."
				}
				break
			}
		}
		upsertCheck(r, model.Check{ID: item.id, Status: status, Detail: detail})
	}
	upsertCheck(r, model.Check{ID: "audit/runtime", Status: "skipped", Detail: "Tool calls, resource reads, prompt execution, and agent tasks are not performed."})
	r.Risk = Summarize(r.Findings)
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var sensitiveURI = regexp.MustCompile(`(^|[/\\ .])(?:\.env|\.ssh|id_rsa|id_ed25519|credentials|secrets?)([/\\ .]|$)|/etc/(passwd|shadow)|\.pem(?:$|\s)`)

// Loopback reports whether host names the local machine, where plain HTTP does
// not cross a trust boundary.
func Loopback(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func number(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}
func upsertCheck(r *model.Result, c model.Check) {
	for i := range r.Checks {
		if r.Checks[i].ID == c.ID {
			r.Checks[i] = c
			return
		}
	}
	r.Checks = append(r.Checks, c)
}

// schemaProperties checks structural bounds, not complete JSON Schema conformance.
func schemaProperties(s map[string]any, depth int) (invalid, unbounded bool) {
	if len(s) == 0 {
		return false, true
	}
	if depth > 32 {
		return true, false
	}
	typ, ok := s["type"].(string)
	if !ok {
		return false, true
	}
	switch typ {
	case "object":
		if ap, exists := s["additionalProperties"]; !exists || ap != false {
			unbounded = true
		}
		if props, exists := s["properties"]; exists {
			m, ok := props.(map[string]any)
			if !ok {
				return true, unbounded
			}
			for _, v := range m {
				if allowed, ok := v.(bool); ok {
					unbounded = unbounded || allowed
					continue
				}
				child, ok := v.(map[string]any)
				if !ok {
					return true, unbounded
				}
				bad, loose := schemaProperties(child, depth+1)
				invalid = invalid || bad
				unbounded = unbounded || loose
			}
		}
	case "string":
		if n, exists := s["maxLength"]; !exists {
			unbounded = true
		} else if !validBound(n) {
			invalid = true
		}
	case "array":
		if n, exists := s["maxItems"]; !exists {
			unbounded = true
		} else if !validBound(n) {
			invalid = true
		}
		if n, exists := s["maxItems"]; exists && validBound(n) && number(n) == 0 {
			break
		}
		if child, ok := s["items"].(map[string]any); ok {
			bad, loose := schemaProperties(child, depth+1)
			invalid = invalid || bad
			unbounded = unbounded || loose
		} else {
			unbounded = true
		}
	case "number", "integer", "boolean", "null":
	default:
		invalid = true
	}
	return
}

func validBound(v any) bool {
	switch v.(type) {
	case int, int64, float64, json.Number:
	default:
		return false
	}
	n := number(v)
	return n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n
}

func deduplicate(findings []model.Finding) []model.Finding {
	// Sorting full public fields makes collisions deterministic even across input order.
	out := append([]model.Finding(nil), findings...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		if SeverityRank(a.Severity) != SeverityRank(b.Severity) {
			return SeverityRank(a.Severity) > SeverityRank(b.Severity)
		}
		aj, _ := json.Marshal(a)
		bj, _ := json.Marshal(b)
		return string(aj) < string(bj)
	})
	unique := make([]model.Finding, 0, len(out))
	for _, f := range out {
		if len(unique) > 0 && unique[len(unique)-1].ID == f.ID && unique[len(unique)-1].Subject == f.Subject {
			continue
		}
		unique = append(unique, f)
	}
	return unique
}

// SeverityRank orders severities for sorting; unknown values rank lowest.
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// Summarize counts unique rule and subject pairs by severity. Level is the most
// severe finding; it is not CVSS or proof of exploitability.
func Summarize(findings []model.Finding) model.Risk {
	risk := model.Risk{Level: "none", Counts: map[string]int{"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}}
	for _, f := range deduplicate(findings) {
		if _, ok := risk.Counts[f.Severity]; !ok {
			continue
		}
		risk.Counts[f.Severity]++
		if SeverityRank(f.Severity) > SeverityRank(risk.Level) {
			risk.Level = f.Severity
		}
	}
	return risk
}
