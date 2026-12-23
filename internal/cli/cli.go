// Package cli implements the command line without global flags or process exits.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/report"
	"github.com/batuhanmeral/mcp-recon/internal/scanner"
)

const usage = `mcp-recon: see what an MCP server exposes and how it tries to steer the model,
without running any of it.

Usage:
  mcp-recon scan --authorized --target https://host/mcp [options]
  mcp-recon discover --authorized --target https://host [options]
  mcp-recon inspect --file tools.json [--file prompts.json] [--name NAME] [report options]
  mcp-recon local --all | --file client-config.json [--name NAME] [report options]
  mcp-recon diff --before old.json --after new.json [--fail-on-drift] [--format text|json]
  mcp-recon config init
  mcp-recon config validate --config scanner.json
  mcp-recon rules
  mcp-recon version

Commands:
  scan      Inventory and audit live servers over Streamable HTTP
  discover  Identify the protocol only
  inspect   Audit saved list results or a JSON-RPC transcript offline ('-' reads
            standard input). Use it for stdio servers.
  local     Audit MCP client configuration files offline
  diff      Compare two JSON reports: server identity, inventory and findings

Scan options:
  --target URL           Repeatable explicit HTTP(S) endpoint or origin
  --targets-file FILE    One target per line; '-' reads standard input
  --authorized          Required acknowledgement of permission to scan
  --config FILE         Strict JSON configuration; explicit CLI flags override
  --allow-origin URL    Repeatable exact origin allowlist
  --path PATH           Repeatable discovery paths (origin targets only)
  --mode scan|discover  Discovery skips inventory and security analysis
  --token-env NAME      Bearer credential environment variable (HTTPS only)
  --timeout SECONDS     Per-request timeout, 1..60 (default 10)
  --interval MS         Global request spacing, 100..60000 (default 250)
  --concurrency N       Concurrent targets, 1..4 (default 2)
  --max-requests N      Per-target total request budget, 1..100 (default 32)
  --max-pages N         Per-collection page limit, 1..20 (default 5)
  --max-items N         Per-target inventory limit, 1..5000 (default 500)
  --max-inventory-bytes N  Per-target MCP inventory bytes, 1..16777216 (default 4194304)
  --max-body-bytes N    Response limit up to 8388608 (default 2097152)

Report options (scan, discover, inspect, local):
  --format FORMAT       text, json, ndjson, sarif, html (default text)
  --output FILE         Private report file; refuses existing destinations
  --fail-on LEVEL       none, info, low, medium, high, critical (default none)

Safety:
  Only initialization, metadata GET, inventory listing and CORS OPTIONS.
  After MCP HTTP 401: at most 5 same-origin OAuth metadata GETs, without tokens.
  No tools/call, resource reads, prompt execution, local process launches,
  redirects, linked-server crawling, exploit payloads or telemetry.
  MCP metadata trees: at most 4096 nodes and depth 32.
  Origin targets probe configured paths; non-root endpoint paths are exact.
  Legacy SSE, WebSocket and stdio endpoints are not contacted.
  Findings are heuristic. Incomplete results are never clean bills.

Exit codes: 0 success, 1 severity threshold or drift, 2 usage/output error,
            3 incomplete scan, 130 interrupted.
`

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
func fail(w io.Writer, e error) int      { fmt.Fprintln(w, "error:", report.Redact(e.Error())); return 2 }
func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}
func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	command := args[0]
	rest := args[1:]
	if strings.HasPrefix(command, "-") {
		command = "scan"
		rest = args
	}
	switch command {
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		if len(rest) > 0 {
			return fail(stderr, errors.New("version takes no arguments"))
		}
		if _, e := fmt.Fprintln(stdout, "mcp-recon", model.Version); e != nil {
			return fail(stderr, e)
		}
		return 0
	case "rules":
		if len(rest) > 0 {
			return fail(stderr, errors.New("rules takes no arguments"))
		}
		if e := writeJSON(stdout, audit.Rules()); e != nil {
			return fail(stderr, e)
		}
		return 0
	case "config":
		return configCommand(rest, stdout, stderr)
	case "local":
		return localCommand(rest, stdout, stderr)
	case "inspect":
		return inspectCommand(rest, stdin, stdout, stderr)
	case "diff":
		return diffCommand(rest, stdout, stderr)
	case "scan", "discover":
		return scanCommand(ctx, command, rest, stdin, stdout, stderr)
	default:
		return fail(stderr, errors.New("unknown command; run mcp-recon help"))
	}
}
func scanCommand(ctx context.Context, command string, args []string, stdin io.Reader, out, errOut io.Writer) int {
	values := config.Defaults()
	f := flags(command)
	var targets, origins, paths stringList
	var configPath, targetsFile, output string
	f.Var(&targets, "target", "target")
	f.Var(&origins, "allow-origin", "allowed origin")
	f.Var(&paths, "path", "discovery path")
	f.StringVar(&configPath, "config", "", "configuration file")
	f.StringVar(&targetsFile, "targets-file", "", "target file")
	f.StringVar(&output, "output", "", "report file")
	f.BoolVar(&values.Authorized, "authorized", false, "authorization acknowledgement")
	f.StringVar(&values.TokenEnv, "token-env", "", "token environment variable")
	f.StringVar(&values.Format, "format", values.Format, "output format")
	f.StringVar(&values.FailOn, "fail-on", values.FailOn, "severity threshold")
	f.StringVar(&values.Mode, "mode", values.Mode, "scan mode")
	f.IntVar(&values.TimeoutSeconds, "timeout", values.TimeoutSeconds, "timeout seconds")
	f.IntVar(&values.IntervalMS, "interval", values.IntervalMS, "global request interval milliseconds")
	f.IntVar(&values.Concurrency, "concurrency", values.Concurrency, "workers")
	f.IntVar(&values.MaxRequests, "max-requests", values.MaxRequests, "request limit")
	f.IntVar(&values.MaxPages, "max-pages", values.MaxPages, "page limit")
	f.IntVar(&values.MaxItems, "max-items", values.MaxItems, "inventory limit")
	f.Int64Var(&values.MaxInventoryBytes, "max-inventory-bytes", values.MaxInventoryBytes, "inventory byte budget")
	f.Int64Var(&values.MaxBodyBytes, "max-body-bytes", values.MaxBodyBytes, "body byte limit")
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			fmt.Fprint(out, usage)
			return 0
		}
		return fail(errOut, errors.New("invalid scan options; run mcp-recon help"))
	}
	if f.NArg() != 0 {
		return fail(errOut, errors.New("unexpected positional arguments"))
	}
	cfg := config.Defaults()
	if configPath != "" {
		v, e := config.Load(configPath)
		if e != nil {
			return fail(errOut, e)
		}
		cfg = v
	}
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "authorized":
			cfg.Authorized = values.Authorized
		case "target":
			cfg.Targets = targets
		case "allow-origin":
			cfg.AllowedOrigins = origins
		case "path":
			cfg.Paths = paths
		case "token-env":
			cfg.TokenEnv = values.TokenEnv
		case "format":
			cfg.Format = values.Format
		case "fail-on":
			cfg.FailOn = values.FailOn
		case "mode":
			cfg.Mode = values.Mode
		case "timeout":
			cfg.TimeoutSeconds = values.TimeoutSeconds
		case "interval":
			cfg.IntervalMS = values.IntervalMS
		case "concurrency":
			cfg.Concurrency = values.Concurrency
		case "max-requests":
			cfg.MaxRequests = values.MaxRequests
		case "max-pages":
			cfg.MaxPages = values.MaxPages
		case "max-items":
			cfg.MaxItems = values.MaxItems
		case "max-inventory-bytes":
			cfg.MaxInventoryBytes = values.MaxInventoryBytes
		case "max-body-bytes":
			cfg.MaxBodyBytes = values.MaxBodyBytes
		}
	})
	if command == "discover" {
		cfg.Mode = "discover"
	}
	if targetsFile != "" {
		ts, e := readTargets(targetsFile, stdin)
		if e != nil {
			return fail(errOut, e)
		}
		cfg.Targets = append(cfg.Targets, ts...)
	}
	if e := cfg.Validate(); e != nil {
		return fail(errOut, e)
	}
	// Capture the credential once for redaction, in addition to the transport's
	// environment lookup. No credentials are accepted on the command line.
	token, e := cfg.Token()
	if e != nil {
		return fail(errOut, e)
	}
	results, e := scanner.Run(ctx, cfg)
	if e != nil {
		return fail(errOut, e)
	}
	if e := render(out, output, cfg.Format, results, token); e != nil {
		return fail(errOut, e)
	}
	if ctx.Err() != nil {
		return 130
	}
	return exitCode(results, cfg.FailOn)
}
func readTargets(path string, stdin io.Reader) ([]string, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, e := os.Open(path)
		if e != nil {
			return nil, errors.New("cannot open targets file")
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return nil, errors.New("targets file must be regular and at most 1 MiB")
		}
		r = f
	}
	lr := &io.LimitedReader{R: r, N: (1 << 20) + 1}
	s := bufio.NewScanner(lr)
	s.Buffer(make([]byte, 4096), 8192)
	targets := []string{}
	for s.Scan() {
		v := strings.TrimSpace(s.Text())
		if v == "" || strings.HasPrefix(v, "#") {
			continue
		}
		targets = append(targets, v)
		if len(targets) > 256 {
			return nil, errors.New("too many targets")
		}
	}
	if s.Err() != nil || lr.N == 0 {
		return nil, errors.New("targets input exceeds limits or cannot be read")
	}
	if len(targets) == 0 {
		return nil, errors.New("targets input is empty")
	}
	return targets, nil
}
func render(w io.Writer, path, format string, results []model.Result, secrets ...string) error {
	if path != "" {
		return report.WriteFile(path, format, results, secrets...)
	}
	return report.Render(w, format, results, secrets...)
}
func exitCode(results []model.Result, threshold string) int {
	ranks := map[string]int{"none": 99, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	code := 0
	for _, r := range results {
		if r.Status != "complete" {
			return 3
		}
		for _, f := range r.Findings {
			if ranks[f.Severity] >= ranks[threshold] {
				code = 1
			}
		}
	}
	return code
}
func configCommand(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		return fail(errOut, errors.New("config requires init or validate"))
	}
	switch args[0] {
	case "init":
		if len(args) != 1 {
			return fail(errOut, errors.New("config init takes no arguments"))
		}
		cfg := config.Defaults()
		cfg.Targets = []string{}
		if e := writeJSON(out, cfg); e != nil {
			return fail(errOut, e)
		}
		return 0
	case "validate":
		f := flags("config validate")
		var path string
		f.StringVar(&path, "config", "", "configuration file")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || path == "" {
			return fail(errOut, errors.New("config validate requires --config FILE"))
		}
		cfg, e := config.Load(path)
		if e != nil {
			return fail(errOut, e)
		}
		if e = cfg.Validate(); e != nil {
			return fail(errOut, e)
		}
		if _, e = fmt.Fprintln(out, "Configuration valid; no network requests made."); e != nil {
			return fail(errOut, e)
		}
		return 0
	default:
		return fail(errOut, errors.New("unknown config command"))
	}
}
func localCommand(args []string, out, errOut io.Writer) int {
	f := flags("local")
	var files stringList
	var output, name string
	all := false
	format, threshold := "text", "none"
	f.Var(&files, "file", "client config")
	f.BoolVar(&all, "all", false, "known client configs")
	f.StringVar(&name, "name", "", "report target name for a single file")
	f.StringVar(&output, "output", "", "report file")
	f.StringVar(&format, "format", format, "report format")
	f.StringVar(&threshold, "fail-on", threshold, "severity threshold")
	if f.Parse(args) != nil || f.NArg() != 0 || all == (len(files) > 0) || name != "" && len(files) != 1 {
		return fail(errOut, errors.New("local requires either --file FILE or --all, --name only with one file, and valid report options"))
	}
	if !validSeverity(threshold) || !validFormat(format) {
		return fail(errOut, errors.New("unsupported severity or report format"))
	}
	if !all {
		results := []model.Result{}
		for _, path := range files {
			r, e := localResult(path)
			if e != nil {
				return fail(errOut, e)
			}
			if name != "" {
				r.Target = "local:" + name
			}
			results = append(results, r)
		}
		return finish(results, output, format, threshold, out, errOut)
	}
	results := []model.Result{}
	seen := []os.FileInfo{}
	for _, path := range config.KnownLocalPaths() {
		st, e := os.Stat(path)
		if errors.Is(e, os.ErrNotExist) || e == nil && sameFile(seen, st) {
			continue // Absent, or the working directory is the home directory.
		}
		r, e := localResult(path)
		if errors.Is(e, config.ErrNoServers) {
			continue
		}
		if e != nil {
			// One broken file must not hide the others, nor pass as clean.
			r.Status, r.Errors = "incomplete", []string{e.Error()}
			r.Checks = []model.Check{{ID: "local-config", Status: "error", Detail: e.Error()}}
		}
		if st != nil {
			seen = append(seen, st)
		}
		results = append(results, r)
	}
	if len(results) == 0 {
		return fail(errOut, errors.New("no known client configuration defines MCP servers; name one with --file"))
	}
	return finish(results, output, format, threshold, out, errOut)
}
func sameFile(seen []os.FileInfo, st os.FileInfo) bool {
	for _, v := range seen {
		if os.SameFile(v, st) {
			return true
		}
	}
	return false
}
func finish(results []model.Result, output, format, threshold string, out, errOut io.Writer) int {
	if e := render(out, output, format, results); e != nil {
		return fail(errOut, e)
	}
	return exitCode(results, threshold)
}
func localResult(path string) (model.Result, error) {
	start := time.Now()
	label := path
	if home, e := os.UserHomeDir(); e == nil && home != "" {
		if rest, ok := strings.CutPrefix(path, home+string(os.PathSeparator)); ok {
			label = "~/" + rest // Reports are shared; keep the account name out.
		}
	}
	r := model.Result{SchemaVersion: report.SchemaVersion, Target: "local:" + filepath.ToSlash(label), Protocol: "local-mcp", Offline: true, StartedAt: start.UTC()}
	inventory, e := config.ParseLocal(path)
	if e != nil {
		r.Findings, r.Risk = []model.Finding{}, model.Risk{Level: "not-assessed", Counts: map[string]int{}}
		return r, e
	}
	r.Confirmed, r.Status = true, "complete"
	r.Metadata = map[string]any{"servers": inventory.Servers}
	r.Findings = inventory.Findings
	r.Risk = audit.Summarize(r.Findings)
	status := "passed"
	if len(r.Findings) > 0 {
		status = "finding"
	}
	r.Checks = []model.Check{{ID: "local-config", Status: status, Detail: "File inspected passively; no processes launched or remote targets contacted."}, {ID: "runtime", Status: "skipped", Detail: "Runtime behavior was not tested."}}
	r.DurationMS = time.Since(start).Milliseconds()
	return r, nil
}
func inspectCommand(args []string, stdin io.Reader, out, errOut io.Writer) int {
	f := flags("inspect")
	var files stringList
	var output string
	name, format, threshold := "saved-inventory", "text", "none"
	f.Var(&files, "file", "saved listing")
	f.StringVar(&name, "name", name, "report target name")
	f.StringVar(&output, "output", "", "report file")
	f.StringVar(&format, "format", format, "report format")
	f.StringVar(&threshold, "fail-on", threshold, "severity threshold")
	if f.Parse(args) != nil || f.NArg() != 0 || len(files) == 0 || name == "" {
		return fail(errOut, errors.New("inspect requires --file FILE and valid report options"))
	}
	if !validSeverity(threshold) || !validFormat(format) {
		return fail(errOut, errors.New("unsupported severity or report format"))
	}
	documents := make([][]byte, 0, len(files))
	budget := int64(maxInspectBytes)
	for _, path := range files {
		document, e := readInput(path, stdin, budget)
		if e != nil {
			return fail(errOut, e)
		}
		budget -= int64(len(document))
		documents = append(documents, document)
	}
	return finish([]model.Result{scanner.Inspect(name, documents)}, output, format, threshold, out, errOut)
}

const maxInspectBytes = 32 << 20

// readInput reads a regular file, or standard input for "-", up to max bytes.
func readInput(path string, stdin io.Reader, max int64) ([]byte, error) {
	r := stdin
	if path != "-" {
		// Check before opening: opening a named pipe would block.
		if st, e := os.Stat(path); e != nil || !st.Mode().IsRegular() {
			return nil, errors.New("input must be a readable regular file")
		}
		f, e := os.Open(path)
		if e != nil {
			return nil, errors.New("cannot open input file")
		}
		defer f.Close()
		r = f
	}
	data, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil {
		return nil, errors.New("cannot read input")
	}
	if int64(len(data)) > max {
		return nil, errors.New("input exceeds the 32 MiB total limit")
	}
	return data, nil
}
func validSeverity(s string) bool {
	for _, v := range []string{"none", "info", "low", "medium", "high", "critical"} {
		if v == s {
			return true
		}
	}
	return false
}
func validFormat(s string) bool {
	for _, v := range []string{"text", "json", "ndjson", "sarif", "html"} {
		if v == s {
			return true
		}
	}
	return false
}
func diffCommand(args []string, out, errOut io.Writer) int {
	f := flags("diff")
	var before, after string
	format := "text"
	failOnDrift := false
	f.BoolVar(&failOnDrift, "fail-on-drift", false, "exit 1 when anything changed")
	f.StringVar(&before, "before", "", "baseline")
	f.StringVar(&after, "after", "", "current")
	f.StringVar(&format, "format", format, "text or json")
	if f.Parse(args) != nil || f.NArg() != 0 || before == "" || after == "" || (format != "text" && format != "json") {
		return fail(errOut, errors.New("diff requires --before FILE --after FILE and text or json format"))
	}
	b, e := report.Load(before)
	if e != nil {
		return fail(errOut, e)
	}
	a, e := report.Load(after)
	if e != nil {
		return fail(errOut, e)
	}
	d, e := report.Compare(b, a)
	if e != nil {
		return fail(errOut, e)
	}
	if format == "json" {
		if e = writeJSON(out, d); e != nil {
			return fail(errOut, e)
		}
	} else {
		var buf strings.Builder
		fmt.Fprintf(&buf, "Drift: %d added, %d removed, %d modified\n", len(d.Added), len(d.Removed), len(d.Modified))
		for _, entry := range []struct {
			label   string
			changes []report.Change
		}{{"+", d.Added}, {"-", d.Removed}, {"~", d.Modified}} {
			for _, v := range entry.changes {
				fmt.Fprintf(&buf, "%s %s %s %s", entry.label, v.Target, v.Kind, report.Escape(v.Name))
				if len(v.Fields) > 0 {
					fmt.Fprintf(&buf, " (%s)", report.Escape(strings.Join(v.Fields, ", ")))
				}
				buf.WriteByte('\n')
			}
		}
		if _, e = io.WriteString(out, report.Redact(buf.String())); e != nil {
			return fail(errOut, e)
		}
	}
	if failOnDrift && d.Drift() {
		return 1
	}
	return 0
}
