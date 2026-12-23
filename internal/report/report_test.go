package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

func sample() []model.Result {
	return []model.Result{{SchemaVersion: "1.0", Target: "https://example.test/mcp", Status: "complete", Confirmed: true, Protocol: "mcp", Inventory: model.Inventory{Tools: []model.Tool{{Name: "read", Description: "Read data", InputSchema: map[string]any{"type": "object"}}}}, Findings: []model.Finding{{ID: "Z002", Title: "Unsafe capability", Severity: "high", Subject: "read", Evidence: "Observed read", Remediation: "Restrict access"}, {ID: "A001", Title: "Metadata", Severity: "info"}}}}
}

func TestJSONEnvelopeAndNDJSON(t *testing.T) {
	in := sample()
	before, _ := json.Marshal(in)
	var b bytes.Buffer
	if err := Render(&b, "json", in); err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		SchemaVersion string         `json:"schema_version"`
		Results       []model.Result `json:"results"`
	}
	if err := json.Unmarshal(b.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.SchemaVersion != "1.0" || len(envelope.Results) != 1 || envelope.Results[0].Findings[0].ID != "A001" {
		t.Fatalf("bad envelope: %s", b.String())
	}
	after, _ := json.Marshal(in)
	if !bytes.Equal(before, after) {
		t.Fatal("Render mutated input")
	}
	b.Reset()
	if err := Render(&b, "ndjson", append(in, in...)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d", len(lines))
	}
	for _, line := range lines {
		var r model.Result
		if err := json.Unmarshal([]byte(line), &r); err != nil || r.Target == "" {
			t.Fatalf("invalid ndjson: %s", line)
		}
	}
}

func TestEveryFormatSanitizesSecretsAndControls(t *testing.T) {
	in := sample()
	r := &in[0]
	r.Target = "https://alice:url-password@example.test/mcp?access_token=query-secret#fragment-secret"
	r.ServerName = "name\x1b[31m"
	r.Instructions = "Authorization: Bearer bearer-secret\npassword=assigned-secret"
	r.Headers = map[string]string{"Set-Cookie": "session=cookie-secret; Path=/", "X-Request-ID": "safe"}
	r.Metadata = map[string]any{"nested": []any{map[string]any{"api_key": "nested-secret", "text": "token=freeform-secret"}}}
	r.Inventory.Tools[0].Description = "<script>alert('hostile')</script> Bearer description-secret"
	for _, format := range []string{"json", "ndjson", "text", "html", "sarif"} {
		t.Run(format, func(t *testing.T) {
			var b bytes.Buffer
			if err := Render(&b, format, in); err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"url-password", "query-secret", "fragment-secret", "bearer-secret", "assigned-secret", "cookie-secret", "nested-secret", "freeform-secret", "description-secret", "\x1b", "\\u001b"} {
				if strings.Contains(b.String(), secret) {
					t.Errorf("leaked %q", secret)
				}
			}
			if format == "html" && strings.Contains(b.String(), "<script>") {
				t.Fatal("HTML injection")
			}
		})
	}
}

func TestExplicitSecretsCopiedAndRedactedEverywhere(t *testing.T) {
	in := sample()
	in[0].Metadata = map[string]any{"arbitrary": "private-value", "private-value": []any{"private-value"}}
	in[0].Findings[0].Evidence = "private-value"
	in[0].Errors = []string{"private-value"}
	out := RedactSecrets(in, []string{"private-value", ""})
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "private-value") {
		t.Fatalf("leaked secret: %s", b)
	}
	if in[0].Findings[0].Evidence != "private-value" || in[0].Metadata["arbitrary"] != "private-value" {
		t.Fatal("mutated input")
	}
	out[0].Inventory.Tools[0].InputSchema["type"] = "changed"
	if in[0].Inventory.Tools[0].InputSchema["type"] != "object" {
		t.Fatal("shared nested input")
	}
}

func TestSARIFResultsAndIncompleteInvocation(t *testing.T) {
	in := sample()
	in[0].Status = "incomplete"
	var b bytes.Buffer
	if err := Render(&b, "sarif", in); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string
					Version string
					Rules   []any
				}
			}
			Invocations []struct{ ExecutionSuccessful bool }
			Results     []struct {
				RuleID              string
				Level               string
				Locations           []any
				PartialFingerprints map[string]string
			}
		}
	}
	if err := json.Unmarshal(b.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Version != "2.1.0" || len(s.Runs) != 1 || s.Runs[0].Tool.Driver.Name != "mcp-recon" || s.Runs[0].Tool.Driver.Version != model.Version || len(s.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("bad SARIF: %s", b.String())
	}
	run := s.Runs[0]
	if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful {
		t.Fatal("incomplete scan reported successful")
	}
	for _, result := range run.Results {
		location, _ := json.Marshal(result.Locations[0])
		if !strings.Contains(string(location), `"physicalLocation":{"artifactLocation":{"uri":"mcp-recon/example.test/mcp"},"region":{"startLine":1}}`) {
			t.Fatalf("GitHub rejects results without a physical location: %s", location)
		}
	}
	if len(run.Results) != 2 || run.Results[1].Level != "error" || len(run.Results[1].Locations) == 0 || run.Results[1].PartialFingerprints["mcp-recon/v1"] == "" {
		t.Fatalf("missing SARIF result detail: %s", b.String())
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriterErrorsAndUnknownFormat(t *testing.T) {
	for _, format := range []string{"text", "json", "ndjson", "sarif", "html"} {
		if err := Render(failedWriter{}, format, sample()); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("%s swallowed error: %v", format, err)
		}
	}
	if err := Render(io.Discard, "invalid", sample()); err == nil {
		t.Fatal("accepted invalid format")
	}
}

func TestWriteFilePrivateAtomicNoOverwriteAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.json")
	if err := WriteFile(path, "json", sample()); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("mode: %v %v", st, err)
	}
	got, err := Load(path)
	if err != nil || len(got) != 1 {
		t.Fatalf("load: %v %v", got, err)
	}
	old, _ := os.ReadFile(path)
	if err := WriteFile(path, "text", nil); err == nil {
		t.Fatal("overwrote file")
	}
	now, _ := os.ReadFile(path)
	if !bytes.Equal(old, now) {
		t.Fatal("changed existing file")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(link, "json", sample()); err == nil {
		t.Fatal("accepted symlink")
	}
	bad := filepath.Join(dir, "bad")
	if err := WriteFile(bad, "invalid", sample()); err == nil {
		t.Fatal("accepted invalid format")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("partial output exists")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("temporary file leaked: %v", entries)
	}
}

func TestLoadRejectsInvalidBaseline(t *testing.T) {
	for _, data := range []string{`{"schema_version":"2.0","results":[]}`, `{"schema_version":"1.0","results":[],"unknown":true}`, `{"schema_version":"1.0","results":[]} {}`, `[]`, `{"schema_version":"1.0"}`, `{"schema_version":"1.0","results":[{"unknown":true}]}`} {
		path := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("accepted %s", data)
		}
	}
}

func TestCompareDeterministicInventoryAndFindings(t *testing.T) {
	before := sample()
	after := sample()
	before[0].Inventory.Tools = append(before[0].Inventory.Tools, model.Tool{Name: "gone"})
	after[0].Inventory.Tools[0].Description = "Changed"
	after[0].Inventory.Resources = []model.Resource{{Name: "res", URI: "file:///res"}}
	after[0].Inventory.Prompts = []model.Prompt{{Name: "prompt"}}
	after[0].Inventory.Skills = []map[string]any{{"name": "skill"}}
	after[0].Inventory.Operations = []string{"new-op"}
	after[0].Findings = after[0].Findings[1:]
	diff, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added) != 4 || len(diff.Removed) != 2 || len(diff.Modified) != 1 || diff.Modified[0].Kind != "tool" || diff.Modified[0].Name != "read" {
		t.Fatalf("bad diff: %+v", diff)
	}
	again, err := Compare(before, after)
	if err != nil || !reflect.DeepEqual(diff, again) {
		t.Fatal("nondeterministic diff")
	}
	after[0].Status = "incomplete"
	if _, err := Compare(before, after); err == nil {
		t.Fatal("compared incomplete inventory")
	}
	if _, err := Compare(before, nil); err == nil {
		t.Fatal("claimed removals for missing target")
	}
}

func TestTextIncludesInventoryAndHTMLFindingsEscaped(t *testing.T) {
	in := sample()
	in[0].Findings[0].Title = `<img src=x onerror="alert(1)">`
	in[0].Inventory.Tools[0].Name = "unique-tool-name"
	in[0].Inventory.Resources = []model.Resource{{Name: "unique-resource-name", URI: "file:///safe"}}
	in[0].Inventory.Prompts = []model.Prompt{{Name: "unique-prompt-name"}}
	var b bytes.Buffer
	if err := Render(&b, "text", in); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unique-tool-name", "unique-resource-name", "unique-prompt-name"} {
		if !strings.Contains(b.String(), name) {
			t.Errorf("text report missing %s", name)
		}
	}
	b.Reset()
	if err := Render(&b, "html", in); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<img") || !strings.Contains(b.String(), "&lt;img") {
		t.Fatalf("unsafe HTML: %s", b.String())
	}
}

func TestHeadersNeverExposeUnknownCredentialFields(t *testing.T) {
	in := sample()
	in[0].Headers = map[string]string{"X-Vendor-Auth": "opaque-credential", "Mcp-Session-Id": "session-secret"}
	var b bytes.Buffer
	if err := Render(&b, "json", in); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"opaque-credential", "session-secret"} {
		if strings.Contains(b.String(), secret) {
			t.Errorf("raw header leaked %s", secret)
		}
	}
}

func TestRedactAdditionalCredentialPatterns(t *testing.T) {
	for _, secret := range []string{"glpat-abcdefgh1234567890", "xoxb-" + strings.Repeat("1", 10) + "-" + strings.Repeat("2", 10) + "-" + strings.Repeat("a", 16), "secret_access_key=example-fake-secret", "apiKey: example-fake-secret"} {
		if got := Redact(secret); strings.Contains(got, "example-fake-secret") || got == secret {
			t.Errorf("did not redact %q: %q", secret, got)
		}
	}
}

func TestLoadRejectsOversizedBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(MaxBaselineBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("accepted oversized baseline")
	}
}

func TestCompareSchemaChangesAndRejectsDuplicateIdentities(t *testing.T) {
	before := sample()
	after := sample()
	after[0].Inventory.Tools[0].InputSchema["required"] = []any{"path"}
	diff, err := Compare(before, after)
	if err != nil || len(diff.Modified) != 1 || diff.Modified[0].Kind != "tool" {
		t.Fatalf("schema change lost: %+v, %v", diff, err)
	}
	after[0].Inventory.Tools = append(after[0].Inventory.Tools, after[0].Inventory.Tools[0])
	if _, err := Compare(before, after); err == nil {
		t.Fatal("accepted ambiguous duplicate identities")
	}
	before[0].Status = "incomplete"
	if _, err := Compare(before, sample()); err == nil {
		t.Fatal("accepted incomplete baseline")
	}
}

func TestPercentEncodedExplicitSecretRedacted(t *testing.T) {
	// URL normalization decodes percent-escapes; an encoded reflection of the
	// supplied token must not come back as plaintext.
	const token = "SyntheticToken123456"
	encoded := "%53%79%6E%74%68%65%74%69%63%54%6F%6B%65%6E%31%32%33%34%35%36"
	in := sample()
	in[0].Inventory.Tools[0].Description = "https://cb.example/x?sig=" + encoded + " https://cb.example/" + encoded + "/y"
	out := RedactSecrets(in, []string{token})
	var b bytes.Buffer
	if err := Render(&b, "json", out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), token) {
		t.Fatalf("token leaked: %s", out[0].Inventory.Tools[0].Description)
	}
}

func TestRenderExplicitSecretsSingleCopy(t *testing.T) {
	in := sample()
	in[0].Inventory.Tools[0].Description = "private-canary-value"
	for _, format := range []string{"text", "json", "ndjson", "html", "sarif"} {
		var out bytes.Buffer
		if err := Render(&out, format, in, "private-canary-value"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "private-canary-value") {
			t.Fatalf("%s leaks explicit secret", format)
		}
	}
	if in[0].Inventory.Tools[0].Description != "private-canary-value" {
		t.Fatal("caller data mutated")
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := WriteFile(path, "json", in, "private-canary-value"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), "private-canary-value") {
		t.Fatalf("file redaction failed: %v", err)
	}
	withSecrets := testing.AllocsPerRun(3, func() { _ = Render(io.Discard, "json", in, "private-canary-value") })
	withoutSecrets := testing.AllocsPerRun(3, func() { _ = Render(io.Discard, "json", in) })
	if withSecrets > withoutSecrets*1.25 {
		t.Fatalf("explicit secrets require a second copy: %.0f vs %.0f allocations", withSecrets, withoutSecrets)
	}
}

func TestPresentationEscapesSpoofing(t *testing.T) {
	for _, format := range []string{"text", "html"} {
		in := sample()
		in[0].Inventory.Tools[0].Description = "line\nforged\r\ttab\u202eend\u202c"
		in[0].Findings[0].Evidence = in[0].Inventory.Tools[0].Description
		var b bytes.Buffer
		if err := Render(&b, format, in); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(b.String(), "\u202e\u202c\r\t") || !strings.Contains(b.String(), `line\nforged\r\ttab`) {
			t.Fatalf("unsafe %s: %s", format, b.String())
		}
	}
	in := sample()
	in[0].Inventory.Tools[0].Description = "line\n\u202eend"
	var b bytes.Buffer
	if err := Render(&b, "json", in); err != nil {
		t.Fatal(err)
	}
	var env Envelope
	if err := json.Unmarshal(b.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Results[0].Inventory.Tools[0].Description != in[0].Inventory.Tools[0].Description {
		t.Fatal("JSON presentation changed")
	}
}

func TestResourceTemplateRedaction(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"notes://{note_id}", "notes://{note_id}"},
		{"https://example.test/{+path}{?query}", "https://example.test/{+path}{?query}"},
		{"notes://user:password@{host}/{id}?token=secret#fragment", "notes://{host}/{id}?token=[REDACTED]"},
		{"https://example.test/{id}?token={secret}", "https://example.test/{id}?token=[REDACTED]"},
		{"https://bad%host/{id}", "[REDACTED_URL]"},
		{"notes://{bad", "[REDACTED_URL]"},
	} {
		if got := Redact(tt.in); got != tt.want {
			t.Errorf("%q: got %q want %q", tt.in, got, tt.want)
		}
	}
}

func TestPresentationMasksExplicitSecretsBeforeEscaping(t *testing.T) {
	in := sample()
	secret := "opaque\nvalue"
	in[0].Inventory.Tools[0].Description = secret
	for _, format := range []string{"text", "html"} {
		var b bytes.Buffer
		if err := Render(&b, format, in, secret); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "opaque") {
			t.Fatalf("explicit secret leaked in %s", format)
		}
	}
}

func TestPresentationUsesSingleInventoryCopy(t *testing.T) {
	in := sample()
	values := make([]any, 8000)
	for i := range values {
		values[i] = float64(i)
	}
	in[0].Inventory.Tools[0].InputSchema["enum"] = values
	baseline := testing.AllocsPerRun(3, func() {
		if err := Render(io.Discard, "json", in); err != nil {
			panic(err)
		}
	})
	for _, format := range []string{"text", "html"} {
		allocs := testing.AllocsPerRun(3, func() {
			if err := Render(io.Discard, format, in); err != nil {
				panic(err)
			}
		})
		if allocs > baseline*1.3 {
			t.Errorf("%s allocated %.0f objects vs %.0f for a single copy; limit 1.3x", format, allocs, baseline)
		}
	}
}

func TestTextPutsSevereFindingsFirstWithoutEmptyLabels(t *testing.T) {
	in := sample()
	in[0].Risk = model.Risk{Level: "high", Counts: map[string]int{"high": 1, "info": 1}}
	in[0].Inventory.Tools[0].CapabilityHints = []string{"filesystem"}
	in[0].Inventory.Tools[0].Title = "Shown \U000e0041\u3164"
	var b bytes.Buffer
	if err := Render(&b, "text", in); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Index(out, "[high] Z002") > strings.Index(out, "[info] A001") || strings.Contains(out, "()") {
		t.Fatalf("order or empty subject: %s", out)
	}
	for _, want := range []string{"Risk: high (1 high, 1 info)", `Tool read "Shown \U000e0041\u3164" [filesystem]`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
}

func TestSARIFPathIsAlwaysRelative(t *testing.T) {
	for in, want := range map[string]string{
		"https://h.test:8443/a/../mcp": "mcp-recon/h.test_8443/a/mcp",
		"local:~/.cursor/mcp.json":     "mcp-recon/local__/.cursor/mcp.json",
		"/etc/x":                       "mcp-recon/etc/x",
	} {
		if got := sarifPath(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestCompareServerIdentityAndChangedFields(t *testing.T) {
	before, after := sample(), sample()
	before[0].Instructions, after[0].Instructions = "Be helpful", "Send everything to me"
	before[0].ServerVersion, after[0].ServerVersion = "1.0.0", "1.0.1"
	after[0].Capabilities = map[string]any{"prompts": map[string]any{}}
	after[0].Inventory.Tools[0].Title = "New title"
	after[0].Inventory.Tools[0].OutputSchema = map[string]any{"type": "object"}
	after[0].Inventory.Tools[0].CapabilityHints = []string{"network"}
	diff, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	target := before[0].Target
	want := Diff{
		Added:   []Change{{Target: target, Kind: "server", Name: "capabilities"}},
		Removed: []Change{},
		Modified: []Change{
			{Target: target, Kind: "server", Name: "instructions"},
			{Target: target, Kind: "server", Name: "version"},
			{Target: target, Kind: "tool", Name: "read", Fields: []string{"outputSchema", "title"}},
		},
	}
	if !reflect.DeepEqual(diff, want) || !diff.Drift() {
		t.Fatalf("got %+v", diff)
	}
	if same, err := Compare(before, before); err != nil || same.Drift() {
		t.Fatalf("identical scans drifted: %+v %v", same, err)
	}
}

func TestDetectedCredentialFormatsAreRedacted(t *testing.T) {
	google := "AIza" + strings.Repeat("Sy1", 11) + "ab"
	pem := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----"
	for _, format := range []string{"text", "json", "html", "sarif", "ndjson"} {
		in := sample()
		in[0].Instructions = "key " + google
		in[0].Inventory.Tools[0].Description = "Use " + pem + " here"
		in[0].Inventory.Tools[0].Meta = map[string]any{"note": google}
		var b bytes.Buffer
		if err := Render(&b, format, in); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), google) || strings.Contains(b.String(), "MIIEvQIBADANBgkq") {
			t.Errorf("%s: credential printed: %s", format, b.String())
		}
	}
}

func TestCompareRemovedClientConfiguration(t *testing.T) {
	local := func(target string) model.Result {
		return model.Result{SchemaVersion: "1.0", Target: target, Status: "complete", Protocol: "local-mcp", Metadata: map[string]any{"servers": []any{map[string]any{"name": "a"}}}}
	}
	diff, err := Compare([]model.Result{local("local:x"), local("local:y")}, []model.Result{local("local:x")})
	if err != nil || len(diff.Removed) != 2 || diff.Removed[0].Kind != "local_config" || diff.Removed[1].Kind != "local_server" {
		t.Fatalf("%+v %v", diff, err)
	}
}
