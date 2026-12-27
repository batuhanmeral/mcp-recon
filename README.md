# mcp-recon

Check an MCP server before you connect it to your AI assistant.

[MCP](https://modelcontextprotocol.io) servers give assistants such as Claude or Cursor new tools, but a malicious one can hide instructions in its tool descriptions. mcp-recon shows what a server offers and warns you about anything that looks unsafe. It never runs a tool or starts a server.

```text
$ mcp-recon inspect --file tools.json
Risk: high (1 high, 1 medium, 1 info)
[high] METADATA-CONCEALMENT: Metadata asks the model to hide something from the user (tool:get_weather)
[medium] METADATA-SENSITIVE-PATH: Metadata refers to a credential or client configuration file (tool:get_weather)
...
```

## Features

- Check the MCP servers set up on your computer, a server on the network or a saved tool list.
- Find hidden instructions, references to credential files, weak authentication and open CORS settings.
- Compare two reports to see what a server changed since the last check.
- Write reports as text, JSON, NDJSON, SARIF or HTML.
- Fail a CI job when a finding reaches the severity you choose.

A clean report does not prove that a server is safe: the checks look for known warning signs, mostly in English text.

## Tech stack

| Category   | Technology                                                                                                |
| ---------- | --------------------------------------------------------------------------------------------------------- |
| Language   | [Go](https://go.dev), standard library only                                                               |
| Protocol   | [Model Context Protocol](https://modelcontextprotocol.io) over HTTP                                       |
| CI reports | [SARIF](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)                                 |
| Tests      | Go test with the race detector, [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) in CI |

## Installation

Requires Go 1.26 or newer, Git and Make.

```sh
git clone https://github.com/batuhanmeral/mcp-recon.git
cd mcp-recon
make build  # creates bin/mcp-recon
```

## Usage

```sh
# Check the MCP servers set up on your computer
bin/mcp-recon local --all

# Check a server on the network (only with permission)
bin/mcp-recon scan --authorized --target https://mcp.example.com/mcp

# Check a saved tool list, for servers that run as a local program
bin/mcp-recon inspect --file tools.json

# Compare two reports saved with --format json
bin/mcp-recon diff --before before.json --after after.json
```

Add `--fail-on high` to return an error for high and critical findings. Run `bin/mcp-recon help` for all options and exit codes.

## Tests

```sh
make check  # format check, vet, tests and build
make test   # tests only
```

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
