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
		for _, result := range results {
			if _, err := fmt.Fprintf(w, "%s [%s] protocol=%s confirmed=%t risk=%s (%d)\n", result.Target, result.Status, result.Protocol, result.Confirmed, result.Risk.Level, result.Risk.Score); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "  Inventory: %d tools, %d resources, %d templates, %d prompts, %d skills\n", len(result.Inventory.Tools), len(result.Inventory.Resources), len(result.Inventory.Templates), len(result.Inventory.Prompts), len(result.Inventory.Skills)); err != nil {
				return err
			}
			var inventory strings.Builder
			for _, item := range result.Inventory.Tools {
				fmt.Fprintf(&inventory, "    Tool %s: %s\n", item.Name, item.Description)
			}
			for _, item := range result.Inventory.Resources {
				fmt.Fprintf(&inventory, "    Resource %s (%s): %s\n", item.Name, item.URI, item.Description)
			}
			for _, item := range result.Inventory.Templates {
				fmt.Fprintf(&inventory, "    Resource template %s (%s): %s\n", item.Name, item.URITemplate, item.Description)
			}
			for _, item := range result.Inventory.Prompts {
				fmt.Fprintf(&inventory, "    Prompt %s: %s\n", item.Name, item.Description)
			}
			for _, item := range result.Inventory.Skills {
				data, err := json.Marshal(item)
				if err != nil {
					return err
				}
				fmt.Fprintf(&inventory, "    Skill: %s\n", data)
			}
			for _, item := range result.Inventory.Operations {
				fmt.Fprintf(&inventory, "    Operation: %s\n", item)
			}
			if _, err := io.WriteString(w, inventory.String()); err != nil {
				return err
			}
			for _, finding := range result.Findings {
				if _, err := fmt.Fprintf(w, "  [%s] %s: %s (%s)\n    %s\n    Remediation: %s\n", finding.Severity, finding.ID, finding.Title, finding.Subject, finding.Evidence, finding.Remediation); err != nil {
					return err
				}
			}
			for _, check := range result.Checks {
				if _, err := fmt.Fprintf(w, "  Check %s: %s — %s\n", check.ID, check.Status, check.Detail); err != nil {
					return err
				}
			}
			for _, message := range result.Errors {
				if _, err := fmt.Fprintf(w, "  Error: %s\n", message); err != nil {
					return err
				}
			}
		}
		return nil
	case "html":
		data, err := json.MarshalIndent(Envelope{SchemaVersion, results}, "", "  ")
		if err != nil {
			return err
		}
		return htmlReport.Execute(w, struct {
			Results []model.Result
			JSON    string
		}{results, string(data)})
	default:
		return fmt.Errorf("unsupported report format %q", Redact(format))
	}
}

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
			if unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

var htmlReport = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>mcp-recon report</title><style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#17212b;background:#f6f8fa}section{background:white;padding:1rem;margin:1rem 0;border:1px solid #ccd5df}pre{white-space:pre-wrap;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5df;text-align:left;padding:.5rem}</style></head><body><h1>mcp-recon report</h1>{{range .Results}}<section><h2>{{.Target}}</h2><p>Status: {{.Status}} · Protocol: {{.Protocol}} · Risk: {{.Risk.Level}} ({{.Risk.Score}})</p><p>Tools: {{len .Inventory.Tools}} · Resources: {{len .Inventory.Resources}} · Prompts: {{len .Inventory.Prompts}}</p><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence and remediation</th></tr></thead><tbody>{{range .Findings}}<tr><td>{{.Severity}}</td><td>{{.ID}}: {{.Title}}<br>{{.Subject}}</td><td>{{.Evidence}}<br>{{.Remediation}}</td></tr>{{end}}</tbody></table>{{range .Errors}}<p>Error: {{.}}</p>{{end}}</section>{{end}}<details><summary>Full sanitized report</summary><pre>{{.JSON}}</pre></details></body></html>`))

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
			findings = append(findings, map[string]any{"ruleId": f.ID, "ruleIndex": ruleIndices[f.ID], "level": level, "message": map[string]string{"text": f.Title + ": " + f.Evidence}, "locations": []any{map[string]any{"logicalLocations": []any{map[string]string{"name": r.Target, "fullyQualifiedName": r.Target + "#" + f.Subject, "kind": "resource"}}}}, "partialFingerprints": map[string]string{"mcp-recon/v1": hex.EncodeToString(digest[:])}, "properties": map[string]string{"confidence": f.Confidence, "category": f.Category, "remediation": f.Remediation}})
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
