// Package report provides sanitized, versioned scan reports and baseline diffs.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/model"
)

const SchemaVersion = "1.0"

type Envelope struct {
	SchemaVersion string         `json:"schema_version"`
	Results       []model.Result `json:"results"`
}

func sanitized(results []model.Result, secrets ...string) []model.Result {
	return sanitizedWithTransform(results, nil, secrets...)
}

func sanitizedWithTransform(results []model.Result, transform func(string) string, secrets ...string) []model.Result {
	out := redactSecrets(results, secrets, transform)
	if out == nil {
		out = []model.Result{}
	}
	for i := range out {
		sort.SliceStable(out[i].Findings, func(a, b int) bool {
			x, y := out[i].Findings[a], out[i].Findings[b]
			if x.ID != y.ID {
				return x.ID < y.ID
			}
			if x.Subject != y.Subject {
				return x.Subject < y.Subject
			}
			if x.Severity != y.Severity {
				return x.Severity < y.Severity
			}
			return x.Evidence < y.Evidence
		})
	}
	return out
}

// Render writes a sanitized report without changing the caller's results.
// Explicit secrets and generic redaction share a single independent copy.
func Render(w io.Writer, format string, results []model.Result, secrets ...string) error {
	var transform func(string) string
	if format == "text" || format == "html" {
		transform = escapePresentation
	}
	results = sanitizedWithTransform(results, transform, secrets...)
	enc := json.NewEncoder(w)
	switch format {
	case "json":
		enc.SetIndent("", "  ")
		return enc.Encode(Envelope{SchemaVersion, results})
	case "ndjson":
		for _, result := range results {
			if err := enc.Encode(result); err != nil {
				return err
			}
		}
		return nil
	case "sarif":
		enc.SetIndent("", "  ")
		return enc.Encode(sarifReport(results))
	case "text":
		var b strings.Builder
		for _, result := range results {
			writeText(&b, result)
		}
		_, err := io.WriteString(w, b.String())
		return err
	case "html":
		data, err := json.MarshalIndent(Envelope{SchemaVersion, results}, "", "  ")
		if err != nil {
			return err
		}
		for i := range results {
			bySeverity(results[i].Findings)
		}
		return htmlReport.Execute(w, struct {
			Results []model.Result
			JSON    string
		}{results, string(data)})
	default:
		return fmt.Errorf("unsupported report format %q", Redact(format))
	}
}

// bySeverity puts the most severe findings first for human readers. Machine
// formats keep the stable ID order.
func bySeverity(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		return audit.SeverityRank(findings[i].Severity) > audit.SeverityRank(findings[j].Severity)
	})
}

func riskSummary(r model.Risk) string {
	var parts []string
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		if n := r.Counts[severity]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, severity))
		}
	}
	if len(parts) == 0 {
		return r.Level
	}
	return r.Level + " (" + strings.Join(parts, ", ") + ")"
}

// named shows a display title next to the name, since clients may show only the title.
func named(name, title string) string {
	if title == "" || title == name {
		return name
	}
	return name + " \"" + title + "\""
}

func writeText(b *strings.Builder, r model.Result) {
	fmt.Fprintf(b, "%s [%s]\n", r.Target, r.Status)
	fmt.Fprintf(b, "  Protocol: %s confirmed=%t\n", strings.TrimSpace(r.Protocol+" "+r.ProtocolVersion), r.Confirmed)
	if r.ServerName != "" {
		fmt.Fprintf(b, "  Server: %s\n", strings.TrimSpace(r.ServerName+" "+r.ServerVersion))
	}
	fmt.Fprintf(b, "  Risk: %s\n", riskSummary(r.Risk))
	bySeverity(r.Findings)
	for _, f := range r.Findings {
		subject := ""
		if f.Subject != "" {
			subject = " (" + f.Subject + ")"
		}
		fmt.Fprintf(b, "  [%s] %s: %s%s\n    %s\n    Remediation: %s\n", f.Severity, f.ID, f.Title, subject, f.Evidence, f.Remediation)
	}
	v := r.Inventory
	if r.Protocol == "local-mcp" {
		writeLocalServers(b, r)
		return
	}
	fmt.Fprintf(b, "  Inventory: %d tools, %d resources, %d templates, %d prompts, %d skills, %d operations\n", len(v.Tools), len(v.Resources), len(v.Templates), len(v.Prompts), len(v.Skills), len(v.Operations))
	for _, item := range v.Tools {
		hints := ""
		if len(item.CapabilityHints) > 0 {
			hints = " [" + strings.Join(item.CapabilityHints, ", ") + "]"
		}
		fmt.Fprintf(b, "    Tool %s%s: %s\n", named(item.Name, item.Title), hints, item.Description)
	}
	for _, item := range v.Resources {
		fmt.Fprintf(b, "    Resource %s (%s): %s\n", named(item.Name, item.Title), item.URI, item.Description)
	}
	for _, item := range v.Templates {
		fmt.Fprintf(b, "    Resource template %s (%s): %s\n", named(item.Name, item.Title), item.URITemplate, item.Description)
	}
	for _, item := range v.Prompts {
		fmt.Fprintf(b, "    Prompt %s: %s\n", named(item.Name, item.Title), item.Description)
	}
	for _, item := range v.Skills {
		data, _ := json.Marshal(item) // Decoded from JSON, so it always encodes.
		fmt.Fprintf(b, "    Skill: %s\n", data)
	}
	for _, item := range v.Operations {
		fmt.Fprintf(b, "    Operation: %s\n", item)
	}
	if r.Instructions != "" {
		fmt.Fprintf(b, "  Server instructions: %s\n", r.Instructions)
	}
	writeCoverage(b, r)
}

func writeLocalServers(b *strings.Builder, r model.Result) {
	var servers []struct{ Name, URL, Command, Transport string }
	data, err := json.Marshal(r.Metadata["servers"])
	if err == nil {
		err = json.Unmarshal(data, &servers)
	}
	if err == nil {
		fmt.Fprintf(b, "  Servers: %d\n", len(servers))
		for _, s := range servers {
			fmt.Fprintf(b, "    %s [%s]: %s\n", s.Name, s.Transport, strings.TrimSpace(s.Command+" "+s.URL))
		}
	}
	writeCoverage(b, r)
}

func writeCoverage(b *strings.Builder, r model.Result) {
	for _, c := range r.Checks {
		fmt.Fprintf(b, "  Check %s: %s: %s\n", c.ID, c.Status, c.Detail)
	}
	for _, message := range r.Errors {
		fmt.Fprintf(b, "  Error: %s\n", message)
	}
}

// Escape makes line breaks and invisible characters in server text visible, so
// that a name cannot forge report lines.
func Escape(s string) string { return escapePresentation(s) }

// escapePresentation is applied inside the redaction copy, after explicit
// secrets are masked and before generic redaction removes terminal controls.
func escapePresentation(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			switch {
			case !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029' && !audit.Invisible(r):
				b.WriteRune(r)
			case r > 0xFFFF:
				fmt.Fprintf(&b, `\U%08x`, r)
			default:
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
	}
	return b.String()
}

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{"risk": riskSummary}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>mcp-recon report</title><style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17212b;background:#f6f8fa}section{background:white;padding:1rem;margin:1rem 0;border:1px solid #ccd5df}pre{white-space:pre-wrap;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5df;text-align:left;padding:.5rem}</style></head><body><h1>mcp-recon report</h1>{{range .Results}}<section><h2>{{.Target}}</h2><p>Status: {{.Status}} · Protocol: {{.Protocol}} · Risk: {{risk .Risk}}</p><p>Tools: {{len .Inventory.Tools}} · Resources: {{len .Inventory.Resources}} · Templates: {{len .Inventory.Templates}} · Prompts: {{len .Inventory.Prompts}} · Skills: {{len .Inventory.Skills}} · Operations: {{len .Inventory.Operations}}</p><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence and remediation</th></tr></thead><tbody>{{range .Findings}}<tr><td>{{.Severity}}</td><td>{{.ID}}: {{.Title}}<br>{{.Subject}}</td><td>{{.Evidence}}<br>{{.Remediation}}</td></tr>{{end}}</tbody></table>{{range .Errors}}<p>Error: {{.}}</p>{{end}}</section>{{end}}<details><summary>Full sanitized report</summary><pre>{{.JSON}}</pre></details></body></html>`))

// sarifPath maps a scan target to a relative artifact path. GitHub code scanning
// rejects results without a physical location, and a target has no source file.
func sarifPath(target string) string {
	if i := strings.Index(target, "://"); i >= 0 {
		target = target[i+3:]
	}
	path := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./", r) {
			return r
		}
		return '_'
	}, target)
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" && part != "." && part != ".." {
			parts = append(parts, part)
		}
	}
	return "mcp-recon/" + strings.Join(parts, "/")
}

func sarifReport(results []model.Result) map[string]any {
	rules := []map[string]any{}
	findings := []map[string]any{}
	ruleIndices := map[string]int{}
	success := true
	// Build descriptors in rule ID order independently of target order.
	all := []model.Finding{}
	for _, r := range results {
		all = append(all, r.Findings...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	for _, f := range all {
		if _, ok := ruleIndices[f.ID]; ok {
			continue
		}
		ruleIndices[f.ID] = len(rules)
		rules = append(rules, map[string]any{"id": f.ID, "name": f.ID, "shortDescription": map[string]string{"text": f.Title}, "help": map[string]string{"text": f.Remediation}})
	}
	for _, r := range results {
		if r.Status != "complete" {
			success = false
		}
		for _, f := range r.Findings {
			level := "warning"
			switch strings.ToLower(f.Severity) {
			case "critical", "high":
				level = "error"
			case "info", "informational", "low":
				level = "note"
			}
			digest := sha256.Sum256([]byte(r.Target + "\x00" + f.ID + "\x00" + f.Subject))
			findings = append(findings, map[string]any{"ruleId": f.ID, "ruleIndex": ruleIndices[f.ID], "level": level, "message": map[string]string{"text": f.Title + ": " + f.Evidence}, "locations": []any{map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": sarifPath(r.Target)}, "region": map[string]int{"startLine": 1}}, "logicalLocations": []any{map[string]string{"name": r.Target, "fullyQualifiedName": r.Target + "#" + f.Subject, "kind": "resource"}}}}, "partialFingerprints": map[string]string{"mcp-recon/v1": hex.EncodeToString(digest[:])}, "properties": map[string]string{"confidence": f.Confidence, "category": f.Category, "remediation": f.Remediation}})
		}
	}
	return map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]any{"name": "mcp-recon", "version": model.Version, "rules": rules}}, "invocations": []any{map[string]any{"executionSuccessful": success}}, "results": findings}}}
}

// WriteFile publishes a complete private report atomically, refusing to replace
// any existing path (including symlinks). The destination directory must exist.
func WriteFile(path string, format string, results []model.Result, secrets ...string) (err error) {
	if _, statErr := os.Lstat(path); statErr == nil {
		return fmt.Errorf("report destination already exists")
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".mcp-recon-report-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	defer file.Close()
	if err = Render(file, format, results, secrets...); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	// Link is an atomic no-replace operation; unlike Rename it cannot overwrite a
	// destination created by another process between our initial check and publish.
	if err = os.Link(temp, path); err != nil {
		return err
	}
	return nil
}
