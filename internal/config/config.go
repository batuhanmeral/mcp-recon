// Package config validates explicit scan scope and reads local client inventories.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const maxConfigBytes = 1 << 20

type Config struct {
	Targets           []string `json:"targets"`
	Authorized        bool     `json:"authorized"`
	AllowedOrigins    []string `json:"allowed_origins"`
	Paths             []string `json:"paths"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	IntervalMS        int      `json:"interval_ms"`
	MaxRequests       int      `json:"max_requests"`
	MaxPages          int      `json:"max_pages"`
	MaxItems          int      `json:"max_items"`
	MaxInventoryBytes int64    `json:"max_inventory_bytes"`
	MaxBodyBytes      int64    `json:"max_body_bytes"`
	Concurrency       int      `json:"concurrency"`
	TokenEnv          string   `json:"token_env"`
	Format            string   `json:"format"`
	FailOn            string   `json:"fail_on"`
	Mode              string   `json:"mode"`
}

func Defaults() Config {
	return Config{TimeoutSeconds: 10, IntervalMS: 250, MaxRequests: 32, MaxPages: 5, MaxItems: 500, MaxBodyBytes: 2 << 20, MaxInventoryBytes: 4 << 20, Concurrency: 2, Paths: []string{"/mcp", "/sse", "/.well-known/agent-card.json", "/.well-known/agent.json", "/openapi.json"}, Format: "text", FailOn: "none", Mode: "scan"}
}

func readJSON(path string) ([]byte, error) {
	stBefore, e := os.Stat(path)
	if e != nil || !stBefore.Mode().IsRegular() {
		return nil, errors.New("configuration must be a readable regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("cannot open configuration file")
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("configuration must be a regular file")
	}
	if st.Size() > maxConfigBytes {
		return nil, errors.New("configuration exceeds 1 MiB limit")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if e != nil {
		return nil, errors.New("cannot read configuration file")
	}
	if len(b) > maxConfigBytes {
		return nil, errors.New("configuration exceeds 1 MiB limit")
	}
	return b, nil
}
func decode(b []byte, dst any, strict bool) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return errors.New("configuration must be a JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if strict {
		d.DisallowUnknownFields()
	}
	if e := d.Decode(dst); e != nil {
		return errors.New("invalid configuration JSON or unsupported field")
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("configuration contains trailing data")
	}
	return nil
}
func Load(path string) (Config, error) {
	c := Defaults()
	b, e := readJSON(path)
	if e != nil {
		return c, e
	}
	e = decode(b, &c, true)
	return c, e
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (c Config) Token() (string, error) {
	if c.TokenEnv == "" {
		return "", nil
	}
	if !envName.MatchString(c.TokenEnv) {
		return "", errors.New("invalid token environment variable name")
	}
	v, ok := os.LookupEnv(c.TokenEnv)
	if !ok || v == "" {
		return "", errors.New("token environment variable is empty or unset")
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", errors.New("token contains forbidden control characters")
	}
	return v, nil
}

func safePath(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "?#\\") {
		return false
	}
	// Repeated escaping must not bypass traversal or authority checks downstream.
	for i := 0; i < 8; i++ {
		if strings.Contains(raw, "//") || strings.ContainsAny(raw, "\\?#") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
			return false
		}
		for _, p := range strings.Split(raw, "/") {
			if p == ".." || p == "." {
				return false
			}
		}
		s, e := url.PathUnescape(raw)
		if e != nil {
			return false
		}
		if s == raw {
			return true
		}
		raw = s
	}
	return false
}
func NormalizeTarget(raw string) (string, error) {
	bad := func() (string, error) {
		return "", errors.New("target must be an exact HTTP(S) URL without credentials, query, fragment, or unsafe path")
	}
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "*\\?#") {
		return bad()
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, e := url.Parse(raw)
	if e != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return bad()
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return bad()
	}
	h := strings.ToLower(u.Hostname())
	if h == "" || strings.Contains(h, "%") {
		return bad()
	}
	if net.ParseIP(h) == nil {
		if len(h) > 253 {
			return bad()
		}
		for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return bad()
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return bad()
				}
			}
		}
	}
	p := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return bad()
	}
	if p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return bad()
		}
		p = strconv.Itoa(n)
	}
	if u.Path != "" && !safePath(u.EscapedPath()) {
		return bad()
	}
	if p == "443" && u.Scheme == "https" || p == "80" && u.Scheme == "http" {
		p = ""
	}
	if strings.Contains(h, ":") {
		u.Host = "[" + h + "]"
	} else {
		u.Host = h
	}
	if p != "" {
		u.Host = net.JoinHostPort(h, p)
	}
	if u.Path == "/" {
		u.Path = ""
		u.RawPath = ""
	}
	return u.String(), nil
}
func (c *Config) Validate() error {
	if !c.Authorized {
		return errors.New("explicit authorization is required")
	}
	if len(c.Targets) == 0 || len(c.Targets) > 256 {
		return errors.New("supply between 1 and 256 explicit targets")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 60 || c.IntervalMS < 100 || c.IntervalMS > 60000 || c.Concurrency < 1 || c.Concurrency > 4 || c.MaxRequests < 1 || c.MaxRequests > 100 || c.MaxPages < 1 || c.MaxPages > 20 || c.MaxItems < 1 || c.MaxItems > 5000 || c.MaxBodyBytes < 1 || c.MaxBodyBytes > 8<<20 || c.MaxInventoryBytes < 1 || c.MaxInventoryBytes > 16<<20 {
		return errors.New("request limits exceed supported low-intensity bounds")
	}
	if !member(c.Mode, "scan", "discover") || !member(c.Format, "text", "json", "ndjson", "sarif", "html") || !member(c.FailOn, "none", "info", "low", "medium", "high", "critical") {
		return errors.New("unsupported mode, format, or severity")
	}
	if len(c.Paths) == 0 || len(c.Paths) > 16 {
		return errors.New("supply between 1 and 16 discovery paths")
	}
	for _, p := range c.Paths {
		if !safePath(p) {
			return errors.New("discovery paths must be safe absolute paths without queries or fragments")
		}
	}
	if c.TokenEnv != "" && !envName.MatchString(c.TokenEnv) {
		return errors.New("invalid token environment variable name")
	}
	allowed := map[string]bool{}
	origins := []string{}
	if len(c.AllowedOrigins) > 256 {
		return errors.New("too many allowed origins")
	}
	for _, a := range c.AllowedOrigins {
		n, e := NormalizeTarget(a)
		if e != nil {
			return errors.New("invalid allowed origin")
		}
		u, _ := url.Parse(n)
		if u.Path != "" {
			return errors.New("allowed origins cannot include paths")
		}
		if !allowed[n] {
			origins = append(origins, n)
			allowed[n] = true
		}
	}
	targets := []string{}
	seen := map[string]bool{}
	for i, t := range c.Targets {
		n, e := NormalizeTarget(t)
		if e != nil {
			return fmt.Errorf("target %d: %w", i+1, e)
		}
		u, _ := url.Parse(n)
		if len(allowed) > 0 && !allowed[u.Scheme+"://"+u.Host] {
			return fmt.Errorf("target %d is outside allowed origins", i+1)
		}
		if c.TokenEnv != "" && u.Scheme != "https" {
			return errors.New("credentialed targets require HTTPS")
		}
		if !seen[n] {
			targets = append(targets, n)
			seen[n] = true
		}
	}
	c.Targets = targets
	c.AllowedOrigins = origins
	return nil
}
func member(v string, opts ...string) bool {
	for _, x := range opts {
		if v == x {
			return true
		}
	}
	return false
}
