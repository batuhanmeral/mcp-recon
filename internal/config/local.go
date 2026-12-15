package config

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

type LocalInventory struct {
	Servers  []LocalServer   `json:"servers"`
	Findings []model.Finding `json:"findings"`
}
type LocalServer struct {
	Name           string `json:"name"`
	URL            string `json:"url,omitempty"`
	Command        string `json:"command,omitempty"`
	Transport      string `json:"transport"`
	HasCredentials bool   `json:"has_credentials"`
}

// ParseLocal passively inspects only the explicitly named file. It never starts a process.
func ParseLocal(path string) (LocalInventory, error) {
	out := LocalInventory{Servers: []LocalServer{}, Findings: []model.Finding{}}
	b, e := readJSON(path)
	if e != nil {
		return out, e
	}
	var root map[string]json.RawMessage
	if e = decode(b, &root, false); e != nil {
		return out, e
	}
	if wrapped, ok := root["mcp"]; ok {
		if e = json.Unmarshal(wrapped, &root); e != nil {
			return out, errors.New("invalid mcp configuration wrapper")
		}
	}
	raw, ok := root["mcpServers"]
	if !ok {
		raw, ok = root["servers"]
	}
	if !ok || string(raw) == "null" {
		return out, errors.New("unsupported local configuration: expected mcpServers or servers")
	}
	var servers map[string]json.RawMessage
	if e = json.Unmarshal(raw, &servers); e != nil {
		return out, errors.New("server inventory must be an object")
	}
	if len(servers) > 500 {
		return out, errors.New("local inventory exceeds 500 servers")
	}
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		var entry struct {
			URL     string         `json:"url"`
			Command string         `json:"command"`
			Args    []string       `json:"args"`
			Env     map[string]any `json:"env"`
			Headers map[string]any `json:"headers"`
			Type    string         `json:"type"`
		}
		if e = json.Unmarshal(servers[name], &entry); e != nil || entry.URL == "" && entry.Command == "" {
			return LocalInventory{}, errors.New("invalid local server entry")
		}
		s := LocalServer{Name: cleanLabel(name), Transport: "stdio"}
		add := func(id, title, severity, evidence, remediation string) {
			out.Findings = append(out.Findings, model.Finding{ID: id, Title: title, Severity: severity, Confidence: "high", Category: "local-configuration", Evidence: evidence, Remediation: remediation, Subject: s.Name})
		}
		credentials := false
		hasReferences := false
		for k, v := range entry.Env {
			if sensitiveKey(k) {
				if text, ok := v.(string); ok && strings.TrimSpace(text) != "" {
					hasReferences = true
				}
				if plainValue(v) {
					credentials = true
				}
			}
		}
		for k, v := range entry.Headers {
			if sensitiveKey(k) {
				if text, ok := v.(string); ok && strings.TrimSpace(text) != "" {
					hasReferences = true
				}
				if plainValue(v) {
					credentials = true
				}
			}
		}
		if entry.Command != "" {
			s.Command = cleanLabel(filepath.Base(strings.ReplaceAll(entry.Command, "\\", "/")))
			cmd := strings.ToLower(strings.TrimSuffix(s.Command, ".exe"))
			if member(cmd, "sh", "bash", "zsh", "fish", "dash", "cmd", "powershell", "pwsh") {
				add("local-shell-launch", "Shell command launch", "medium", "Server configuration starts a command shell.", "Use a direct executable with explicit arguments.")
			}
			if member(cmd, "npx", "uvx") && !pinnedPackage(cmd, entry.Args) {
				add("local-unpinned-package", "Unpinned package execution", "medium", "Package launcher lacks an exact package version.", "Pin the package to an audited exact version.")
			}
			for _, a := range entry.Args {
				if strings.Contains(a, "0.0.0.0") || a == "::" || strings.Contains(a, "[::]") {
					add("local-broad-bind", "Broad network bind", "medium", "Launch arguments specify an all-interface bind.", "Bind to loopback unless remote access is explicitly required.")
					break
				}
			}
			for i, a := range entry.Args {
				if strings.HasPrefix(a, "-") && sensitiveKey(strings.SplitN(a, "=", 2)[0]) {
					if strings.Contains(a, "=") || i+1 < len(entry.Args) {
						credentials = true
					}
				}
			}
		}
		if entry.URL != "" {
			s.Transport = "http"
			if entry.Type == "sse" {
				s.Transport = "sse"
			}
			u, err := url.Parse(entry.URL)
			if err != nil || u.Host == "" || !member(u.Scheme, "http", "https") {
				return LocalInventory{}, errors.New("invalid local server URL")
			}
			if u.User != nil || u.RawQuery != "" {
				credentials = true
			}
			if secretPath(u.Path) {
				credentials = true
				u.Path = "/REDACTED"
				u.RawPath = ""
			}
			u.User = nil
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			u.RawFragment = ""
			n, err := NormalizeTarget(u.String())
			if err != nil {
				return LocalInventory{}, errors.New("unsafe local server URL")
			}
			s.URL = n
			if u.Scheme == "http" {
				add("local-insecure-http", "Unencrypted remote transport", "medium", "Server URL uses HTTP.", "Use HTTPS for remote connections and credentials.")
			}
			if member(u.Hostname(), "0.0.0.0", "::") {
				add("local-broad-bind", "Broad network bind", "medium", "Server URL names an all-interface address.", "Use a specific interface and restrict inbound access.")
			}
		}
		s.HasCredentials = credentials || hasReferences
		if credentials {
			if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0044 != 0 {
				add("local-readable-credentials", "Credentials readable by other users", "medium", "Credential-bearing configuration grants group or world read permission.", "Restrict file permissions to the owning user.")
			}
			add("local-plaintext-credentials", "Plaintext credentials in configuration", "high", "Configuration contains literal credential material or a credential-bearing URL.", "Use environment or secret-provider references; remove credential values from configuration.")
		}
		out.Servers = append(out.Servers, s)
	}
	return out, nil
}
func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
func sensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, p := range []string{"token", "secret", "password", "api_key", "apikey", "api-key", "authorization", "credential", "cookie"} {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}
func plainValue(v any) bool {
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return false
	}
	return !(strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}"))
}

var exactVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$`)

func pinnedPackage(cmd string, args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		sep := "@"
		if cmd == "uvx" {
			sep = "=="
		}
		i := strings.LastIndex(a, sep)
		return i > 0 && exactVersion.MatchString(a[i+len(sep):])
	}
	return false
}

// secretPath reports whether a URL path contains a segment that looks like an
// embedded bearer secret (hosted MCP providers put tokens or UUIDs in paths).
// A segment qualifies when it is long, mixes letters and digits, and has high
// per-character entropy, which keeps ordinary route names such as
// "mcp-server-filesystem" or "v1" out.
func secretPath(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if len(seg) < 20 {
			continue
		}
		letters, digits := false, false
		counts := map[rune]float64{}
		for _, r := range seg {
			letters = letters || unicode.IsLetter(r)
			digits = digits || unicode.IsDigit(r)
			counts[r]++
		}
		entropy := 0.0
		for _, n := range counts {
			p := n / float64(len(seg))
			entropy -= p * math.Log2(p)
		}
		if letters && digits && entropy >= 3.5 {
			return true
		}
	}
	return false
}
