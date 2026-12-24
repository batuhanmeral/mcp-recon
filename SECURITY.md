# Security Policy

## Supported versions

Security fixes are released for the latest minor version only. Please upgrade
to the most recent release before reporting an issue.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub:
[Security → Report a vulnerability](https://github.com/batuhanmeral/mcp-recon/security/advisories/new).

Include the affected version (`mcp-recon version`), the command and options
used, and the smallest input (server response, configuration or report file)
that reproduces the problem. Remove real credentials and private hostnames.

You can expect an acknowledgement within 7 days. Confirmed issues are fixed in
a new release and credited in the advisory unless you prefer otherwise.

## Scope

`inspect`, `local`, `diff`, `config` and `rules` make no network requests. `scan`
and `discover` make these and no others:

- MCP `server/discover`, or `initialize` with its notification, on the target.
- `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`.
- A `GET` of the target or a configured discovery path, to recognize A2A agent
  cards and OpenAPI documents.
- One CORS preflight (`OPTIONS`) with an untrusted `Origin`.
- After MCP HTTP 401, in scan mode only: at most 5 token-free GETs to well-known
  OAuth metadata paths on the same origin, including origin-root paths when the
  authorized target is path-scoped. Appended OIDC paths require the selected
  issuer or an explicit AS metadata target and allow at most 8 issuer-path segments.

Redirects are not followed and environment proxies are ignored. Credentials are
sent over HTTPS only. Each target is resolved once and pinned before any request.
Link-local, multicast, unspecified and reserved addresses (`0.0.0.0/8`,
`240.0.0.0/4`, `198.18.0.0/15`) and known cloud metadata addresses
(`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::254`) are
refused, also when embedded in IPv6 (mapped, compatible, SIIT, NAT64, 6to4,
Teredo, ISATAP). The local-use NAT64 prefix `64:ff9b:1::/48` is refused outright.
Loopback and private ranges are allowed so that internal servers can be scanned,
so make sure authorized hostnames resolve where you expect.

Examples of issues we treat as vulnerabilities:

- The scanner sends a request outside the authorized target, path or origin
  allowlist, follows a redirect, or connects to a prohibited address.
- The scanner calls a tool, reads a resource, runs a prompt or answers a
  server-initiated request, or starts a process from a client configuration.
- A credential (the `--token-env` value or a secret from a scanned server or
  local configuration) appears in output, reports or error messages.
- A malicious server response, saved listing or client configuration causes a
  crash, unbounded memory or CPU use, or script execution in the HTML report.
- Report files are written with permissions broader than `0600` or overwrite
  existing files.

Out of scope: missed or false-positive findings (please open a regular issue),
and the security of the servers you scan.

## Verifying a release

`SHA256SUMS` covers every archive, and GitHub build provenance ties each file to
the release workflow (replace `<archive>` and `vX.Y.Z`):

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify <archive> --repo batuhanmeral/mcp-recon \
  --signer-workflow batuhanmeral/mcp-recon/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

## Responsible use

`mcp-recon` is intended for systems you own or are explicitly authorized to
assess. The `--authorized` flag records that acknowledgement; it does not grant
permission. You are responsible for complying with applicable laws and the
terms of the systems you scan.
