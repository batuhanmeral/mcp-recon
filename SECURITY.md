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

After MCP HTTP 401, scan mode permits at most 5 token-free GETs to well-known
OAuth metadata paths on the same origin, including origin-root paths when the
authorized target is path-scoped. Appended OIDC paths require the selected issuer
or an explicit AS metadata target and allow at most 8 issuer-path segments.

Examples of issues we treat as vulnerabilities:

- The scanner sends a request outside the authorized target, path or origin
  allowlist, follows a redirect, or connects to a prohibited address.
- The scanner calls a tool, reads a resource, runs a prompt or answers a
  server-initiated request.
- A credential (the `--token-env` value or a secret from a scanned server or
  local configuration) appears in output, reports or error messages.
- A malicious server response causes a crash, unbounded memory or CPU use, or
  script execution in the HTML report.
- Report files are written with permissions broader than `0600` or overwrite
  existing files.

Out of scope: missed or false-positive findings (please open a regular issue),
and the security of the servers you scan.

## Responsible use

`mcp-recon` is intended for systems you own or are explicitly authorized to
assess. The `--authorized` flag records that acknowledgement; it does not grant
permission. You are responsible for complying with applicable laws and the
terms of the systems you scan.
