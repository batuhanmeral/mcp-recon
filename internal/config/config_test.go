package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestLoadStrictDefaults(t *testing.T) {
	c, e := Load(writeConfig(t, `{"targets":["example.org"],"interval_ms":300}`))
	if e != nil {
		t.Fatal(e)
	}
	if c.TimeoutSeconds != 10 || c.IntervalMS != 300 || c.Authorized || len(c.Paths) != 5 {
		t.Fatalf("bad defaults %+v", c)
	}
	for _, s := range []string{`{"unknown":true}`, `{} {}`, `null`, `[]`, `{"token_env":7}`, strings.Repeat(" ", 1048577)} {
		if _, e := Load(writeConfig(t, s)); e == nil {
			t.Fatalf("accepted invalid config")
		}
	}
	if _, e := Load(filepath.Join(t.TempDir(), "missing")); e == nil {
		t.Fatal("missing file accepted")
	}
}
func TestNormalizeTarget(t *testing.T) {
	for _, tc := range []struct{ in, want string }{{"Example.ORG:443", "https://example.org"}, {"HTTP://LOCALHOST:80/mcp/", "http://localhost/mcp/"}, {"https://[::1]:443", "https://[::1]"}, {"example.org", "https://example.org"}} {
		got, e := NormalizeTarget(tc.in)
		if e != nil || got != tc.want {
			t.Errorf("%q => %q, %v", tc.in, got, e)
		}
	}
	for _, s := range []string{"", "*.example.org", "https://user:password@example.org", "https://example.org?token=secret", "https://example.org#secret", "ftp://example.org", "http://localhost:0", "http://localhost:65536", "http://localhost:", "https://bad host", "https://example.org/../x", "https://example.org/%2e%2e/x", "https://example.org//evil", "https://example.org/%2f%2fevil", "https://example.org\\evil"} {
		if _, e := NormalizeTarget(s); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
func TestValidateScopeAndBounds(t *testing.T) {
	valid := func() Config {
		c := Defaults()
		c.Authorized = true
		c.Targets = []string{"EXAMPLE.ORG:443", "https://example.org"}
		return c
	}
	c := valid()
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	if len(c.Targets) != 1 || c.Targets[0] != "https://example.org" {
		t.Fatalf("not normalized %+v", c.Targets)
	}
	cases := []func(*Config){func(c *Config) { c.Authorized = false }, func(c *Config) { c.Targets = nil }, func(c *Config) { c.Targets = make([]string, 257) }, func(c *Config) { c.IntervalMS = 99 }, func(c *Config) { c.Concurrency = 5 }, func(c *Config) { c.Concurrency = 0 }, func(c *Config) { c.MaxRequests = 101 }, func(c *Config) { c.MaxPages = 0 }, func(c *Config) { c.MaxItems = 5001 }, func(c *Config) { c.MaxBodyBytes = 8388609 }, func(c *Config) { c.TimeoutSeconds = 61 }, func(c *Config) { c.Format = "xml" }, func(c *Config) { c.FailOn = "bad" }, func(c *Config) { c.Mode = "attack" }, func(c *Config) { c.Paths = []string{"/a/../b"} }, func(c *Config) { c.Paths = []string{"/x?secret=1"} }, func(c *Config) { c.Paths = []string{"//example.org"} }, func(c *Config) { c.Paths = []string{"/%2e%2e"} }, func(c *Config) { c.Paths = []string{"/%252e%252e"} }, func(c *Config) { c.Paths = make([]string, 17) }, func(c *Config) { c.AllowedOrigins = []string{"https://other.org"} }, func(c *Config) { c.AllowedOrigins = []string{"https://example.org/path"} }, func(c *Config) { c.TokenEnv = "TOKEN"; c.Targets = []string{"http://localhost"} }}
	for i, change := range cases {
		c := valid()
		change(&c)
		if e := c.Validate(); e == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	c = valid()
	c.AllowedOrigins = []string{"https://EXAMPLE.ORG:443"}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
}
func TestTokenEnvironment(t *testing.T) {
	c := Defaults()
	if v, e := c.Token(); e != nil || v != "" {
		t.Fatal("unexpected token")
	}
	c.TokenEnv = "RECON_TEST_TOKEN"
	t.Setenv(c.TokenEnv, "test-only-sentinel")
	if v, e := c.Token(); v != "test-only-sentinel" || e != nil {
		t.Fatal("token unavailable")
	}
	t.Setenv(c.TokenEnv, "test-only-sentinel\r\nX: injection")
	if _, e := c.Token(); e == nil || strings.Contains(e.Error(), "test-only-sentinel") {
		t.Fatal("unsafe token handling")
	}
	t.Setenv(c.TokenEnv, "")
	if _, e := c.Token(); e == nil {
		t.Fatal("missing token accepted")
	}
}
func TestLocalPassiveAndRedacted(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	body := `{"mcpServers":{"shell":{"command":"/bin/sh","args":["-c","touch ` + marker + `"],"env":{"API_KEY":"fixture-secret-value"}},"node":{"command":"npx","args":["-y","some-mcp"]},"web":{"url":"http://user:fixture-secret-value@0.0.0.0:8000/mcp?token=fixture-secret-value","headers":{"Authorization":"Bearer fixture-secret-value"}}}}`
	inv, e := ParseLocal(writeConfig(t, body))
	if e != nil {
		t.Fatal(e)
	}
	if len(inv.Servers) != 3 || len(inv.Findings) < 5 {
		t.Fatalf("incomplete inventory %+v", inv)
	}
	b, _ := json.Marshal(inv)
	if strings.Contains(string(b), "fixture-secret-value") || strings.Contains(string(b), marker) {
		t.Fatalf("secret or args leaked: %s", b)
	}
	if _, e := os.Stat(marker); !os.IsNotExist(e) {
		t.Fatal("command executed")
	}
	for _, s := range inv.Servers {
		if s.Name == "shell" && (s.Command != "sh" || !s.HasCredentials) {
			t.Fatal("shell metadata wrong")
		}
	}
}
func TestLocalSupportedAndInvalid(t *testing.T) {
	for _, s := range []string{`{"servers":{"x":{"command":"uvx","args":["mcp-server==1.0.0"]}}}`, `{"mcp":{"servers":{"x":{"type":"http","url":"https://example.org/mcp"}}}}`, `{"mcpServers":{}}`} {
		if _, e := ParseLocal(writeConfig(t, s)); e != nil {
			t.Fatal(e)
		}
	}
	for _, s := range []string{`{}`, `{"mcpServers":[]}`, `{"mcpServers":{"x":false}}`, `{"mcpServers":{"x":{}}}`, `{} {}`, `{"mcpServers":null}`} {
		if _, e := ParseLocal(writeConfig(t, s)); e == nil {
			t.Fatalf("unsupported accepted %s", s)
		}
	}
}

func TestRejectNonRegularAndOversizedLocalFiles(t *testing.T) {
	if _, e := ParseLocal(t.TempDir()); e == nil {
		t.Fatal("directory accepted")
	}
	if _, e := ParseLocal(writeConfig(t, strings.Repeat(" ", 1048577))); e == nil {
		t.Fatal("oversized inventory accepted")
	}
	if _, e := Load(t.TempDir()); e == nil {
		t.Fatal("directory accepted")
	}
}
func TestLocalPinnedPackagesAndCredentialReferences(t *testing.T) {
	inv, e := ParseLocal(writeConfig(t, `{"servers":{"n":{"command":"npx","args":["-y","@org/server@1.2.3"]},"u":{"command":"uvx","args":["server==1.2.3"]},"r":{"url":"https://example.org/mcp","headers":{"Authorization":"${env:TOKEN}"}}}}`))
	if e != nil {
		t.Fatal(e)
	}
	if len(inv.Findings) != 0 {
		t.Fatalf("pinned or referenced config flagged: %+v", inv.Findings)
	}
	for _, server := range inv.Servers {
		if server.Name == "r" && !server.HasCredentials {
			t.Fatal("credential reference absent from metadata")
		}
	}
}
func TestLocalCredentialFilePermissions(t *testing.T) {
	p := writeConfig(t, `{"servers":{"n":{"command":"node","env":{"API_KEY":"fixture-secret-value"}}}}`)
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	inv, e := ParseLocal(p)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, f := range inv.Findings {
		if f.ID == "local-readable-credentials" {
			found = true
		}
	}
	if !found {
		t.Fatal("group/world readable credentials not reported")
	}
}
func TestTokenRejectsControlCharacters(t *testing.T) {
	c := Defaults()
	c.TokenEnv = "RECON_TEST_TOKEN"
	t.Setenv(c.TokenEnv, "fixture\ttoken")
	if _, e := c.Token(); e == nil {
		t.Fatal("control character token accepted")
	}
}

func TestLocalURLPathSecretsRedacted(t *testing.T) {
	// Some hosted MCP providers embed a bearer secret as a URL path segment.
	body := `{"mcpServers":{
		"zap":{"url":"https://actions.example.com/mcp/sk-ak-Q7fZp2LmX9wR4tYv8NcB3dKe/sse"},
		"uuid":{"url":"https://mcp.example.dev/server/3f6c2a9e-8b1d-4c7a-9e2f-5d0b7a1c4e83/mcp"},
		"plain":{"url":"https://mcp.example.org/api/v1/mcp-server-filesystem/mcp"}}}`
	inv, e := ParseLocal(writeConfig(t, body))
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(inv)
	for _, secret := range []string{"Q7fZp2LmX9wR4tYv8NcB3dKe", "3f6c2a9e-8b1d-4c7a-9e2f-5d0b7a1c4e83"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("path secret leaked: %s", b)
		}
	}
	flagged := map[string]bool{}
	for _, f := range inv.Findings {
		if f.ID == "local-plaintext-credentials" {
			flagged[f.Subject] = true
		}
	}
	for _, s := range inv.Servers {
		want := s.Name != "plain"
		if s.HasCredentials != want || flagged[s.Name] != want {
			t.Errorf("%s: has_credentials=%t flagged=%t, want %t (url %s)", s.Name, s.HasCredentials, flagged[s.Name], want, s.URL)
		}
		if s.Name == "plain" && s.URL != "https://mcp.example.org/api/v1/mcp-server-filesystem/mcp" {
			t.Errorf("benign path altered: %s", s.URL)
		}
	}
}

func TestInventoryByteBudgetConfig(t *testing.T) {
	for _, n := range []int64{0, -1, 1, 4 << 20, 16 << 20, (16 << 20) + 1} {
		b, _ := json.Marshal(map[string]any{"authorized": true, "targets": []string{"http://127.0.0.1/mcp"}, "max_inventory_bytes": n})
		c, err := Load(writeConfig(t, string(b)))
		valid := n > 0 && n <= 16<<20
		if err != nil {
			t.Errorf("known byte budget field rejected: %v", err)
			continue
		}
		if err = c.Validate(); (err == nil) != valid {
			t.Errorf("budget %d: %v", n, err)
		}
	}
	b, _ := json.Marshal(Defaults())
	var fields map[string]any
	_ = json.Unmarshal(b, &fields)
	if fields["max_inventory_bytes"] != float64(4<<20) {
		t.Fatal("default inventory budget must be 4 MiB")
	}
}
