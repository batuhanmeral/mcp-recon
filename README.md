# mcp-recon

`mcp-recon` is a low-intensity, metadata-only security scanner for
[Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers and
related AI agent surfaces (A2A agent cards and OpenAPI descriptors). It
inventories what a server exposes (tools, resources, resource templates and
prompts) and flags risky metadata, transport and configuration patterns. It
also audits local MCP client configuration files offline.

> **Only scan systems you own or are explicitly authorized to test.** Every
> network scan requires an explicit acknowledgement: the `--authorized` flag or
> `"authorized": true` in the configuration file.

## What it does and does not do

It **does**:

- Discover MCP servers over Streamable HTTP (JSON and SSE responses), using
  stateless `server/discover` first and the legacy `initialize` handshake when needed.
- List tools, resources, resource templates and prompts (with pagination and hard limits).
- Fetch A2A agent cards and OpenAPI/Swagger descriptors with a single `GET`.
- After MCP HTTP 401, scan mode permits at most 5 token-free GETs to well-known
  OAuth metadata paths on the same origin, including origin-root paths when the
  authorized target is path-scoped. Appended OIDC paths require the selected issuer
  or an explicit AS metadata target and allow at most 8 issuer-path segments.
- Send one CORS preflight (`OPTIONS`) with an untrusted `Origin`.
- Analyze the collected metadata offline and report findings with a heuristic risk score.

It **never**:

- Calls tools, reads resources, runs prompts or answers server requests (sampling, elicitation).
- Follows redirects, crawls linked servers, uses environment proxies or sends exploit payloads.
- Connects to link-local, multicast, unspecified, reserved (`0.0.0.0/8`,
  `240.0.0.0/4`, `198.18.0.0/15`) or known cloud metadata addresses
  (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::254`).
  IPv4 addresses embedded in IPv6 (IPv4-mapped and -compatible, SIIT, NAT64
  `64:ff9b::/96`, 6to4, Teredo, ISATAP) are checked with the same policy. The
  local-use NAT64 prefix `64:ff9b:1::/48` is blocked outright because its
  embedded IPv4 cannot be decoded unambiguously; scan such targets by IPv4. The target is resolved once, within
  `--timeout`, before any request is counted: a blocked target fails on the
  first attempt with an "address policy" error and spends no request budget. Loopback and private
  ranges (RFC 1918, ULA) are allowed so that internal servers can be scanned, so
  make sure authorized hostnames resolve where you expect.
- Sends credentials over plain HTTP, or accepts credentials on the command line.
- Launches local processes or sends telemetry.

Requests are rate limited (global spacing, per-target request budget, page,
item, body-size and retained MCP inventory byte caps). Incomplete scans exit with code `3` and are never
reported as clean.

## Install

### Release binaries

Download the archive for your platform from the
[releases page](https://github.com/batuhanmeral/mcp-recon/releases) and verify it:

```sh
sha256sum --check --ignore-missing SHA256SUMS   # macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf mcp-recon_<version>_linux_amd64.tar.gz
./mcp-recon_<version>_linux_amd64/mcp-recon version
```

Release archives and `SHA256SUMS` include GitHub build provenance. Authenticate
with `gh auth login`, then verify each downloaded file against the release workflow
and its tag (replace `<archive>` and `vX.Y.Z`; also run for `SHA256SUMS`):

```sh
gh attestation verify <archive> --repo batuhanmeral/mcp-recon \
  --signer-workflow batuhanmeral/mcp-recon/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

Use `sha256sum -c SHA256SUMS` when all archives are present, or the
`--ignore-missing` command above for a single platform.

Builds are available for Linux, macOS and Windows on `amd64` and `arm64`.

### With Go (1.23 or newer)

```sh
go install github.com/batuhanmeral/mcp-recon/cmd/mcp-recon@v1.0.0   # or any release tag
```

### From source

```sh
git clone https://github.com/batuhanmeral/mcp-recon.git
cd mcp-recon
make build        # writes bin/mcp-recon
```

## Usage

```sh
# Scan an MCP endpoint (exact path)
mcp-recon scan --authorized --target https://mcp.example.com/mcp

# Scan an origin: probes the root, then /mcp, /sse, /.well-known/agent-card.json,
# /.well-known/agent.json and /openapi.json until a supported protocol is found
mcp-recon scan --authorized --target https://mcp.example.com

# Authenticated scan: the bearer token is read from an environment variable (HTTPS only)
MCP_TOKEN=... mcp-recon scan --authorized --target https://mcp.example.com/mcp --token-env MCP_TOKEN

# Identify the protocol only, without inventory or analysis
mcp-recon discover --authorized --target https://mcp.example.com

# Audit a local client configuration (Claude Desktop, Cursor, VS Code, ...) offline
mcp-recon local --file ~/.cursor/mcp.json

# Compare two JSON reports to detect inventory drift
mcp-recon scan --authorized --target https://mcp.example.com/mcp --format json --output before.json
mcp-recon diff --before before.json --after after.json
```

Run `mcp-recon help` for every option and its limits.

MCP enumeration has a per-target raw inventory budget of 4 MiB across all
collections and pages (`--max-inventory-bytes`, JSON `max_inventory_bytes`;
range 1–16777216 bytes). Entries are charged before decoding, including fields
that are not retained. Exhausting the budget stops enumeration with an error
check, an `incomplete` result and exit code `3`.

Each schema, annotation or prompt-argument tree is limited to 4096 JSON nodes
(including object keys) and 32 nested containers. Oversized fields are replaced
by an explicit omission marker; enumeration of that collection stops with an
error and `INVENTORY-METADATA-LIMIT` (also `TOOL-SCHEMA-INVALID` for an omitted
input schema). These are fixed safety limits. Reports redact supplied secrets
and generic credential patterns in a single copy of the collected results.

### Commands

| Command | Purpose |
| --- | --- |
| `scan` | Discover, enumerate and analyze one or more targets |
| `discover` | Identify the protocol only (MCP, A2A or OpenAPI) |
| `local` | Passively audit a local MCP client configuration file |
| `diff` | Compare two JSON reports (added, removed, modified inventory) |
| `config init` / `config validate` | Print a default configuration or validate one without network access |
| `rules` | Print the rule catalog as JSON |
| `version` | Print the version |

### Configuration file

Options can be kept in a strict JSON file (unknown fields are rejected).
Command-line flags override file values. See
[`scanner.example.json`](scanner.example.json):

```sh
mcp-recon config init > scanner.json
# edit scanner.json: add "targets" and set "authorized": true
mcp-recon config validate --config scanner.json
mcp-recon scan --config scanner.json
```

`allowed_origins` (`--allow-origin`) restricts every target to an exact origin
allowlist, which is useful when targets come from a file (`--targets-file`).

### Output and exit codes

Formats: `text` (default), `json`, `ndjson`, `sarif` and `html`.
`--output FILE` writes a report with private permissions (`0600` on Unix) and refuses
to overwrite an existing file. Known secret patterns and the supplied token are
redacted from every format.

| Exit code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | A finding reached the `--fail-on` severity |
| `2` | Usage, configuration or output error |
| `3` | At least one target could not be fully scanned |
| `130` | Interrupted |

### CI example (GitHub code scanning)

```yaml
- name: Scan MCP server
  env:
    MCP_TOKEN: ${{ secrets.MCP_TOKEN }}
  run: |
    mcp-recon scan --authorized --target https://mcp.example.com/mcp \
      --token-env MCP_TOKEN --format sarif --output mcp-recon.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@33d7b85da1a04171e211befe2c739303b9a4c066 # v4.39.3
  if: always()
  with:
    sarif_file: mcp-recon.sarif
```

## Rules

Findings are observations and heuristics, not proof of exploitability. The risk
score is a 0 to 100 prioritization index, not CVSS. The risk level is the most
severe finding.

| Rule | Severity | Title |
| --- | --- | --- |
| `A2A-SECURITY-UNDECLARED` | low | A2A card has no declared security requirement |
| `A2A-SKILLS` | info | A2A skill metadata available |
| `AUTH-MISSING-CHALLENGE` | low | Authentication challenge absent on observed 401 |
| `OAUTH-PRM-MISSING` | low | Protected resource metadata not found after HTTP 401 |
| `OAUTH-PRM-INVALID` | low | Invalid protected resource metadata or resource mismatch |
| `OAUTH-AS-METADATA-INVALID` | low | Invalid issuer or insecure authorization/token endpoint metadata |
| `OAUTH-PKCE-S256-MISSING` | medium | Authorization server metadata does not advertise PKCE S256 |
| `CORS-WILDCARD` | low | Wildcard CORS origin |
| `CORS-WILDCARD-CREDENTIALS` | low | Incompatible credentialed wildcard CORS |
| `INVENTORY-DUPLICATE-NAME` | low | Duplicate inventory name |
| `INVENTORY-METADATA-LIMIT` | low | Inventory metadata omitted at safety limit |
| `INVENTORY-INVALID-NAME` | low | Nonportable or invalid inventory name |
| `MCP-ANONYMOUS-INVENTORY` | low | Anonymous MCP inventory exposure |
| `METADATA-SECRET` | medium | Possible credential material in metadata |
| `OPENAPI-OPERATIONS` | info | OpenAPI operation metadata available |
| `OPENAPI-SECURITY-OPTIONAL` | low | OpenAPI operations permit unspecified authentication |
| `RESOURCE-SENSITIVE-URI` | low | Resource URI suggests sensitive data |
| `SERVER-INSTRUCTIONS` | info | Server supplied agent instructions |
| `SESSION-SHORT` | low | Short session identifier observed |
| `TLS-EXPIRED` | medium | Observed TLS certificate expired |
| `TLS-OBSOLETE` | medium | Obsolete TLS version negotiated |
| `TOOL-ANNOTATION-CONFLICT` | low | Read-only annotation conflicts with tool name |
| `TOOL-DYNAMIC-DISPATCH` | medium | Possible dynamic dispatch capability |
| `TOOL-FILESYSTEM` | low | Possible filesystem access capability |
| `TOOL-INSTRUCTION-INJECTION` | medium | Tool metadata contains instruction override indicators |
| `TOOL-NETWORK` | low | Possible outbound network capability |
| `TOOL-SCHEMA-INVALID` | low | Missing or invalid object input schema |
| `TOOL-SCHEMA-UNBOUNDED` | low | Input schema lacks explicit structural bounds |
| `TOOL-SHELL` | medium | Possible command execution capability |
| `TOOL-WRITE` | low | Possible state-changing capability |
| `TRANSPORT-PLAINTEXT` | medium | Unencrypted HTTP transport |

The `local` command adds `local-plaintext-credentials` (high),
`local-readable-credentials`, `local-insecure-http`, `local-shell-launch`,
`local-unpinned-package` and `local-broad-bind` (medium).

## Limitations

- MCP protocol versions `2025-03-26`, `2025-06-18`, `2025-11-25` and stateless
  `2026-07-28` over Streamable HTTP are supported. A modern discovery probe adds
  one request for legacy servers; discovery, fallback, pagination and CORS all
  count against `--max-requests`. Modern requests carry client metadata without
  sessions or initialization notifications. Recognized modern protocol errors
  are reported instead of downgrading. Legacy HTTP+SSE, WebSocket and stdio
  servers are not actively enumerated.
- Capability findings are based on names, descriptions and schemas. Nothing is
  executed, so runtime authorization and input handling are not tested.
- OpenAPI `$ref` path items are not resolved, and referenced URLs are never fetched.

## Development

```sh
make check                      # gofmt, go vet, race-enabled tests and build
make release VERSION=v1.2.3     # reproducible archives and SHA256SUMS in dist/ (GNU tar, zip)
```

Pushing a `vX.Y.Z` tag runs the [release workflow](.github/workflows/release.yml),
which tests, cross-compiles and publishes the archives to GitHub Releases. Tags
with a suffix such as `v1.2.0-rc.1` are published as pre-releases.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
