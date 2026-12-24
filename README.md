# mcp-recon

Check an MCP server before you connect it to your AI assistant.

[MCP](https://modelcontextprotocol.io) servers give assistants such as Claude or Cursor
new tools, but a malicious one can hide instructions in its tool descriptions.
mcp-recon shows what a server offers and warns you about anything that looks unsafe.
It never runs a tool or starts a server.

## Installation

Download it from the [releases page](https://github.com/batuhanmeral/mcp-recon/releases),
or use Go 1.26 or newer:

```sh
go install github.com/batuhanmeral/mcp-recon/cmd/mcp-recon@v1.0.0
```

## Usage

```sh
# Check the MCP servers set up on your computer
mcp-recon local --all

# Check a server on the network (only with permission)
mcp-recon scan --authorized --target https://mcp.example.com/mcp

# Check a saved tool list, for servers that run as a local program
mcp-recon inspect --file tools.json

# Compare two reports saved with --format json
mcp-recon diff --before before.json --after after.json
```

Run `mcp-recon help` for all options, report formats and exit codes.

A clean report does not prove that a server is safe: the checks look for known warning
signs, mostly in English text.

## Development

`make build` builds the tool and `make check` runs all checks and tests.
To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
