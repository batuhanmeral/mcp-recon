package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/credential"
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
	// Fingerprint changes with the launch definition: full command, arguments,
	// variable names and URL. Credential values are left out, so it cannot be
	// used to guess them.
	Fingerprint string `json:"fingerprint"`
}

// ErrNoServers marks a readable file that defines no MCP servers.
var ErrNoServers = errors.New("unsupported local configuration: expected mcpServers or servers")

// Claude Code keeps conversation state next to its servers in one file, so
// client files may be larger than scanner configurations.
const maxLocalBytes = 32 << 20

// KnownLocalPaths lists the MCP configuration files of common clients for the
// current user and working directory. The files may not exist.
func KnownLocalPaths() []string {
	paths := []string{".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json"}
	if home, err := os.UserHomeDir(); err == nil {
		for _, p := range []string{".claude.json", ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json", ".gemini/settings.json"} {
			paths = append(paths, filepath.Join(home, p))
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		for _, p := range []string{"Claude/claude_desktop_config.json", "Code/User/mcp.json"} {
			paths = append(paths, filepath.Join(dir, p))
		}
	}
	return paths
}

// ParseLocal passively inspects only the named file. It never starts a process.
func ParseLocal(path string) (LocalInventory, error) {
	out := LocalInventory{Servers: []LocalServer{}, Findings: []model.Finding{}}
	b, e := readJSON(path, maxLocalBytes)
	if e != nil {
		return out, e
	}
	groups, e := serverGroups(b)
	if e != nil {
		return out, e
	}
	readable := false
	if st, err := os.Stat(path); err == nil && runtime.GOOS != "windows" {
		readable = st.Mode().Perm()&0044 != 0
	}
	count := 0
	seen := map[string]int{}
	for _, group := range groups {
		names := make([]string, 0, len(group.servers))
		for n := range group.servers {
			names = append(names, n)
		}
		sort.Strings(names)
		if count += len(names); count > 500 {
			return LocalInventory{}, errors.New("local inventory exceeds 500 servers")
		}
		for _, name := range names {
			label := cleanLabel(group.prefix + name)
			if seen[label]++; seen[label] > 1 {
				label = fmt.Sprintf("%s (%d)", label, seen[label])
			}
			server, findings, err := auditServer(label, group.servers[name], readable)
			if err != nil {
				return LocalInventory{}, err
			}
			out.Servers = append(out.Servers, server)
			out.Findings = append(out.Findings, findings...)
		}
	}
	return out, nil
}

type serverGroup struct {
	prefix  string
	servers map[string]json.RawMessage
}

// serverGroups finds server maps at the top level, under a "mcp" wrapper, and
// per project as Claude Code stores them.
func serverGroups(b []byte) ([]serverGroup, error) {
	var root map[string]json.RawMessage
	if e := decode(stripJSONC(b), &root, false); e != nil {
		return nil, e
	}
	if wrapped, ok := root["mcp"]; ok {
		if e := json.Unmarshal(wrapped, &root); e != nil {
			return nil, errors.New("invalid mcp configuration wrapper")
		}
	}
	var groups []serverGroup
	add := func(prefix string, object map[string]json.RawMessage) error {
		raw, ok := object["mcpServers"]
		if !ok {
			raw, ok = object["servers"]
		}
		if !ok || string(raw) == "null" {
			return nil
		}
		group := serverGroup{prefix: prefix}
		if json.Unmarshal(raw, &group.servers) != nil {
			return errors.New("server inventory must be an object")
		}
		groups = append(groups, group)
		return nil
	}
	if e := add("", root); e != nil {
		return nil, e
	}
	var projects map[string]json.RawMessage
	if raw, ok := root["projects"]; ok && json.Unmarshal(raw, &projects) == nil {
		paths := make([]string, 0, len(projects))
		for p := range projects {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			var project map[string]json.RawMessage
			if json.Unmarshal(projects[p], &project) != nil {
				return nil, errors.New("invalid project entry in client configuration")
			}
			if e := add(filepath.Base(p)+"/", project); e != nil {
				return nil, e
			}
		}
	}
	if len(groups) == 0 {
		return nil, ErrNoServers
	}
	return groups, nil
}

// auditServer evaluates one server entry. readable tells whether other users
// can read the file that holds it.
func auditServer(name string, raw json.RawMessage, readable bool) (LocalServer, []model.Finding, error) {
	var entry struct {
		URL       string         `json:"url"`
		HTTPURL   string         `json:"httpUrl"`   // Gemini CLI
		ServerURL string         `json:"serverUrl"` // Windsurf
		Command   string         `json:"command"`
		Args      []string       `json:"args"`
		Env       map[string]any `json:"env"`
		Headers   map[string]any `json:"headers"`
		Type      string         `json:"type"`
	}
	if json.Unmarshal(raw, &entry) != nil {
		return LocalServer{}, nil, errors.New("invalid local server entry")
	}
	for _, alternative := range []string{entry.HTTPURL, entry.ServerURL} {
		if entry.URL == "" {
			entry.URL = alternative
		}
	}
	if entry.URL == "" && entry.Command == "" {
		return LocalServer{}, nil, errors.New("invalid local server entry")
	}
	s := LocalServer{Name: name, Transport: "stdio"}
	var findings []model.Finding
	add := func(id, evidence, remediation string) {
		rule, _ := audit.Lookup(id)
		findings = append(findings, model.Finding{ID: id, Title: rule.Title, Severity: rule.Severity, Confidence: "high", Category: rule.Category, Evidence: evidence, Remediation: remediation, Subject: s.Name})
	}
	literal, referenced := false, false
	note := func(key, value string) {
		switch classify(key, value) {
		case literalCredential:
			literal = true
		case credentialReference:
			referenced = true
		}
	}
	for _, values := range []map[string]any{entry.Env, entry.Headers} {
		for k, v := range values {
			if text, ok := v.(string); ok {
				note(k, text)
			}
		}
	}
	if entry.Command != "" {
		s.Command = cleanLabel(filepath.Base(strings.ReplaceAll(entry.Command, "\\", "/")))
		noteArguments(entry.Args, note)
		cmd, args := launcher(s.Command, entry.Args)
		if member(cmd, "sh", "bash", "zsh", "fish", "dash", "cmd", "powershell", "pwsh") {
			add("LOCAL-SHELL-LAUNCH", "Server configuration starts a command shell.", "Use a direct executable with explicit arguments.")
		}
		if unpinnedPackage(cmd, args) {
			add("LOCAL-UNPINNED-PACKAGE", "A package launcher lacks an exact version, so the next start can run different code.", "Pin the package to an audited exact version.")
		}
		if member(cmd, "docker", "podman") {
			if reason := hostAccess(args); reason != "" {
				add("LOCAL-PRIVILEGED-CONTAINER", "The container gets host-level access: "+reason+".", "Drop the option or mount only the directory the server needs.")
			}
		}
		for _, a := range args {
			if strings.Contains(a, "0.0.0.0") || a == "::" || strings.Contains(a, "[::]") {
				add("LOCAL-BROAD-BIND", "Launch arguments specify an all-interface bind.", "Bind to loopback unless remote access is explicitly required.")
				break
			}
		}
	}
	if entry.URL != "" {
		s.Transport = "http"
		if entry.Type == "sse" {
			s.Transport = "sse"
		}
		if e := auditURL(entry.URL, &s, note, add); e != nil {
			return LocalServer{}, nil, e
		}
	}
	s.Fingerprint = fingerprint(entry.Command, entry.Args, entry.Env, entry.Headers, s.URL)
	s.HasCredentials = literal || referenced
	if literal {
		add("LOCAL-PLAINTEXT-CREDENTIALS", "Configuration contains literal credential material or a credential-bearing URL.", "Use environment or secret-provider references; remove credential values from configuration.")
		if readable {
			add("LOCAL-READABLE-CREDENTIALS", "Credential-bearing configuration grants group or world read permission.", "Restrict file permissions to the owning user.")
		}
	}
	return s, findings, nil
}

// fingerprint hashes the parts of a server entry that decide what runs or which
// address is contacted.
func fingerprint(command string, args []string, env, headers map[string]any, address string) string {
	names := func(m map[string]any) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	data, _ := json.Marshal([]any{command, maskArguments(args), names(env), names(headers), address}) // Strings always encode.
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// urlVariable matches a reference inside a URL; group 1 is its name.
var urlVariable = regexp.MustCompile(`\$\{([^{}:]*(?::[^{}-][^{}]*)?)(?::-[^{}]*)?\}`)

func auditURL(raw string, s *LocalServer, note func(key, value string), add func(id, evidence, remediation string)) error {
	// Parse the URL with variables replaced by plain words, so that everything
	// around them is still checked, and put them back for classification.
	var references, names []string
	prefix := "mcpreconvar"
	for strings.Contains(strings.ToLower(raw), prefix) {
		prefix += "x"
	}
	protected := urlVariable.ReplaceAllStringFunc(raw, func(ref string) string {
		references = append(references, ref)
		names = append(names, "${"+urlVariable.FindStringSubmatch(ref)[1]+"}")
		return fmt.Sprintf("%s%dz", prefix, len(references)-1)
	})
	put := func(text string, values []string) string {
		for i, v := range values {
			text = strings.ReplaceAll(text, fmt.Sprintf("%s%dz", prefix, i), v)
		}
		return text
	}
	classifyValue := note
	note = func(key, value string) { classifyValue(key, put(value, references)) }

	u, err := url.Parse(protected)
	if len(references) > 0 && (err != nil || u.Host == "" || !member(u.Scheme, "http", "https")) {
		// A variable supplies the scheme, host or port. Only the query is left to check.
		if credential.Token(raw) {
			note("token", raw)
		}
		if _, query, ok := strings.Cut(protected, "?"); ok {
			values, _ := url.ParseQuery(query)
			noteQuery(values, note)
		}
		s.URL = "[address set by variables]"
		return nil
	}
	if err != nil || u.Host == "" || !member(u.Scheme, "http", "https") {
		return errors.New("invalid local server URL")
	}
	if u.User != nil {
		// API keys are often sent as the user name with an empty password.
		password, _ := u.User.Password()
		note("password", password)
		if password == "" {
			note("password", u.User.Username())
		}
	}
	noteQuery(u.Query(), note)
	for _, segment := range strings.Split(u.Path, "/") {
		if randomSegment(segment) {
			note("token", segment)
			u.Path = "/REDACTED"
			u.RawPath = ""
		}
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	if s.URL, err = NormalizeTarget(u.String()); err != nil {
		return errors.New("unsafe local server URL")
	}
	s.URL = put(s.URL, names)
	if u.Scheme == "http" && !audit.Loopback(u.Hostname()) {
		add("LOCAL-INSECURE-HTTP", "Server URL uses HTTP.", "Use HTTPS for remote connections and credentials.")
	}
	if member(u.Hostname(), "0.0.0.0", "::") {
		add("LOCAL-BROAD-BIND", "Server URL names an all-interface address.", "Use a specific interface and restrict inbound access.")
	}
	return nil
}

func noteQuery(query url.Values, note func(key, value string)) {
	for key, values := range query {
		for _, value := range values {
			note(key, value)
			if randomSegment(value) {
				note("token", value)
			}
		}
	}
}

func cleanLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "")
	}
	return s
}

type credentialKind int

const (
	notCredential credentialKind = iota
	credentialReference
	literalCredential
)

// reference matches a variable that the client or shell expands. A default
// value, as in ${TOKEN:-abc}, is part of the file and stays visible.
var reference = regexp.MustCompile(`\$\{[^{}]*?(?::-([^{}]*))?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^{}]*\}\}`)
var authScheme = regexp.MustCompile(`(?i)^\s*(?:bearer|basic|token|apikey)\b`)

// location matches a file path. Group 1 is set when the path itself is
// unmistakable; otherwise the key has to name a location, since a base64 secret
// can start with a slash.
var location = regexp.MustCompile(`^(?:~|\.{0,2}/|[A-Za-z]:\\).*?(/\..*|\.(?:pem|key|json|txt|crt|p12))?$`)
var locationKey = regexp.MustCompile(`(?:file|path|dir|credentials)$`)
var number = regexp.MustCompile(`^[0-9]+$`)

// classify decides whether a named value is a literal credential, a reference
// to one, or neither.
func classify(key, value string) credentialKind {
	if credential.Token(value) {
		return literalCredential
	}
	if !sensitiveKey(key) || strings.TrimSpace(value) == "" {
		return notCredential
	}
	lower := strings.ToLower(key)
	if strings.Contains(lower, "tokens") && number.MatchString(value) || member(strings.ToLower(value), "true", "false") {
		return notCredential // MAX_TOKENS=4096, USE_AUTH_TOKEN=true
	}
	if path := location.FindStringSubmatch(value); path != nil {
		if path[1] != "" || locationKey.MatchString(lower) {
			return notCredential // A location, not the secret stored there.
		}
	}
	rest := reference.ReplaceAllString(value, "$1")
	rest = strings.TrimSpace(authScheme.ReplaceAllString(rest, ""))
	if rest == "" {
		if reference.MatchString(value) {
			return credentialReference
		}
		return notCredential
	}
	if credential.Placeholder(rest) {
		return notCredential
	}
	return literalCredential
}

func sensitiveKey(k string) bool {
	k = strings.ReplaceAll(strings.ToLower(strings.TrimLeft(k, "-")), "tokeniz", "")
	for _, p := range []string{"token", "secret", "password", "passwd", "api_key", "apikey", "api-key", "authorization", "credential", "cookie"} {
		if strings.Contains(k, p) {
			return true
		}
	}
	words := strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	for i, w := range words {
		// OPENAI_KEY and X-Key hold secrets; PUBLIC_KEY and KEY_ID do not.
		if member(w, "pat", "pwd") || w == "key" && i == len(words)-1 && !(i > 0 && words[i-1] == "public") {
			return true
		}
	}
	return false
}

var assignmentArgument = regexp.MustCompile(`^(-{0,2}[A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$`)

// noteArguments reports credential candidates in "--token x", "--token=x",
// "KEY=x" and "Header: x" arguments, and known token formats anywhere.
func noteArguments(args []string, note func(key, value string)) {
	for i, a := range args {
		if m := assignmentArgument.FindStringSubmatch(a); m != nil && !strings.HasPrefix(m[2], "//") {
			note(m[1], m[2])
			continue
		}
		note("", a)
		if strings.HasPrefix(a, "-") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			note(a, args[i+1])
		}
	}
}

// maskArguments drops every argument value that noteArguments would classify as
// a literal credential.
func maskArguments(args []string) []string {
	out := append([]string(nil), args...)
	for i, a := range args {
		literal := false
		noteArguments(args[i:i+1], func(key, value string) { literal = literal || classify(key, value) == literalCredential })
		if m := assignmentArgument.FindStringSubmatch(a); literal && m != nil && !strings.HasPrefix(m[2], "//") {
			out[i] = m[1] + "=[credential]"
		} else if literal || i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.HasPrefix(a, "-") && classify(args[i-1], a) == literalCredential {
			out[i] = "[credential]"
		}
	}
	return out
}

// launcher returns the normalized command and its arguments. The documented
// Windows form "cmd /c npx ..." is unwrapped to the program it starts.
func launcher(command string, args []string) (string, []string) {
	name := func(s string) string {
		s = strings.ToLower(filepath.Base(strings.ReplaceAll(s, "\\", "/")))
		for _, ext := range []string{".exe", ".cmd", ".bat"} {
			s = strings.TrimSuffix(s, ext)
		}
		return s
	}
	cmd := name(command)
	if cmd == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") && !strings.ContainsAny(strings.Join(args, " "), "&|<>") {
		if inner := name(args[1]); packageLauncher(inner, args[2:]) != nil {
			return inner, args[2:]
		}
	}
	return cmd, args
}

type launcherSpec struct {
	args        []string
	python      bool
	packageFlag []string // options whose value replaces the positional package
	extraFlag   []string // options whose value is installed in addition
	valueFlag   []string // other options that consume the next argument
	switches    []string // options without a value
}

// packageLauncher recognizes programs that download a package and run it.
func packageLauncher(cmd string, args []string) *launcherSpec {
	npm := launcherSpec{packageFlag: []string{"-p", "--package"}, valueFlag: strings.Fields("--registry --cache --prefix -w --workspace --userconfig --globalconfig --loglevel --script-shell --node-options --shell -c --call"),
		switches: strings.Fields("-y --yes --no -n --no-install -q --quiet -s --silent --verbose --offline --prefer-offline --prefer-online --ignore-existing --ignore-scripts --bun --workspaces")}
	uv := launcherSpec{python: true, packageFlag: []string{"--from"}, extraFlag: []string{"--with"},
		valueFlag: strings.Fields("-p --python -i --index-url --index --default-index --extra-index-url --directory --project --cache-dir --env-file --config-file --with-requirements --with-editable -c --constraints --constraint -b --build-constraints --overrides -f --find-links --index-strategy --keyring-provider --exclude-newer --resolution --prerelease --link-mode --color --python-preference --python-platform --torch-backend --allow-insecure-host -P --upgrade-package --refresh-package --reinstall-package -C --config-setting"),
		switches:  strings.Fields("-q --quiet -v --verbose -n --no-cache -U --upgrade --refresh --reinstall --isolated --offline --native-tls --no-config --no-env-file --no-index --no-build --no-binary --no-progress --no-python-downloads --managed-python --no-managed-python")}
	pipx := launcherSpec{python: true, packageFlag: []string{"--spec"}, extraFlag: []string{"--with"}, valueFlag: strings.Fields("--python -i --index-url --pip-args --backend"),
		switches: strings.Fields("-q --quiet -v --verbose --no-cache --pypackages --system-site-packages --fetch-missing-python")}
	for _, l := range []struct {
		cmd, sub string
		spec     launcherSpec
	}{{"npx", "", npm}, {"bunx", "", npm}, {"pnpx", "", npm}, {"npm", "exec", npm}, {"npm", "x", npm}, {"pnpm", "dlx", npm}, {"yarn", "dlx", npm}, {"bun", "x", npm}, {"uvx", "", uv}, {"uv", "tool run", uv}, {"pipx", "run", pipx}} {
		if cmd != l.cmd {
			continue
		}
		sub := strings.Fields(l.sub)
		if len(args) < len(sub) || strings.Join(args[:len(sub)], " ") != l.sub {
			continue
		}
		l.spec.args = args[len(sub):]
		return &l.spec
	}
	return nil
}

var (
	exactVersion       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$`)
	exactPythonVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:[A-Za-z0-9.+-]*)$`)
	commitPin          = regexp.MustCompile(`[@#][0-9a-fA-F]{40}(?:$|#)`)
)

// unpinnedPackage reports whether any package that the launcher installs lacks
// an exact version. When an unknown option hides which argument is the package,
// the launch counts as unpinned unless both candidates are fixed.
func unpinnedPackage(cmd string, args []string) bool {
	l := packageLauncher(cmd, args)
	if l == nil {
		return false
	}
	var chosen, extra, positional []string
	unknown := false
	for i := 0; i < len(l.args) && len(positional) == 0; i++ {
		a := l.args[i]
		flag, value, inline := strings.Cut(a, "=")
		takesValue := member(flag, l.packageFlag...) || member(flag, l.extraFlag...) || member(flag, l.valueFlag...)
		if takesValue && !inline && i+1 < len(l.args) {
			i++
			value = l.args[i]
		}
		switch {
		case a == "--":
		case !strings.HasPrefix(a, "-"):
			positional = append(positional, a)
			if unknown && i+1 < len(l.args) && !strings.HasPrefix(l.args[i+1], "-") {
				positional = append(positional, l.args[i+1])
			}
		case member(flag, l.packageFlag...):
			chosen = append(chosen, value)
		case member(flag, l.extraFlag...):
			extra = append(extra, strings.Split(value, ",")...)
		case !takesValue && !inline && !member(flag, l.switches...):
			unknown = true
		}
	}
	if len(chosen) == 0 {
		chosen = positional
	}
	if len(chosen) == 0 {
		return true
	}
	for _, spec := range append(chosen, extra...) {
		if !pinned(spec, l.python) {
			return true
		}
	}
	return false
}

func pinned(spec string, python bool) bool {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "~") || strings.HasPrefix(spec, "file:") {
		return true // Local code changes only when the user changes it.
	}
	if strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "github:") {
		return commitPin.MatchString(spec)
	}
	if python {
		if _, version, ok := strings.Cut(spec, "=="); ok {
			return exactPythonVersion.MatchString(version)
		}
	}
	i := strings.LastIndex(spec, "@")
	return i > 0 && exactVersion.MatchString(spec[i+1:])
}

// hostAccess names the first container option that removes isolation from the host.
func hostAccess(args []string) string {
	for i, a := range args {
		flag, value, inline := strings.Cut(a, "=")
		if !inline && i+1 < len(args) {
			value = args[i+1]
		}
		switch flag {
		case "--privileged":
			if !inline || value != "false" {
				return "--privileged"
			}
		case "--pid", "--ipc", "--userns":
			if value == "host" {
				return flag + "=host"
			}
		case "--cap-add":
			if v := strings.TrimPrefix(strings.ToUpper(value), "CAP_"); v == "ALL" || v == "SYS_ADMIN" {
				return "--cap-add=" + v
			}
		case "-v", "--volume":
			if source, _, _ := strings.Cut(value, ":"); source != "" {
				if reason := hostMount(source); reason != "" {
					return reason
				}
			}
		case "--mount":
			for _, option := range strings.Split(value, ",") {
				if k, source, _ := strings.Cut(option, "="); k == "source" || k == "src" {
					if reason := hostMount(source); reason != "" {
						return reason
					}
				}
			}
		}
	}
	return ""
}

func hostMount(source string) string {
	switch {
	case source == "/":
		return "the host root directory is mounted"
	case strings.HasSuffix(source, "/docker.sock") || strings.HasSuffix(source, "/podman.sock"):
		return "the container engine socket is mounted"
	}
	return ""
}

// randomSegment reports whether a URL part looks like an embedded bearer secret
// (hosted MCP providers put tokens or UUIDs in paths). It qualifies when it is
// long, mixes letters and digits, and has high per-character entropy, which
// keeps ordinary names such as "mcp-server-filesystem" or "v1" out.
func randomSegment(s string) bool {
	if len(s) < 20 {
		return false
	}
	letters, digits := false, false
	counts := map[rune]float64{}
	total := 0.0
	for _, r := range s {
		letters = letters || unicode.IsLetter(r)
		digits = digits || unicode.IsDigit(r)
		counts[r]++
		total++
	}
	entropy := 0.0
	for _, n := range counts {
		p := n / total
		entropy -= p * math.Log2(p)
	}
	return letters && digits && entropy >= 3.5
}

// stripJSONC blanks comments and trailing commas, which VS Code and other
// clients accept, and leaves strings and byte offsets alone.
func stripJSONC(b []byte) []byte {
	out := append([]byte(nil), b...)
	blank := func(from, to int) {
		for i := from; i < to; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	comma := -1
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			comma = -1
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			start := i
			for i < len(b) && b[i] != '\n' {
				i++
			}
			blank(start, i)
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return b // Unterminated: let the JSON decoder reject it.
			}
			blank(i, i+2+end+2)
			i += 2 + end + 1
		case c == ',':
			comma = i
		case c == '}' || c == ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		default:
			comma = -1
		}
	}
	return out
}
