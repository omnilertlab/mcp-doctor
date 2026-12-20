# MCP server mode

mcp-doctor is also an MCP server, so an agent can audit its own setup:

```bash
mcp-doctor serve
```

Add it to any MCP client (pin the version):

```json
{
  "mcpServers": {
    "mcp-doctor": {
      "command": "npx",
      "args": ["-y", "@omnilertlab/mcp-doctor@0.3.1", "serve"]
    }
  }
}
```

Transport is stdio (newline-delimited JSON-RPC, protocol `2024-11-05`).
Logs, if any, go to stderr only.

## Tools

All four tools are read-only (`readOnlyHint: true`); `fix` returns a fixed
copy and never writes files or returns a secret.

### `scan`

Full report with redacted evidence and fixes. Arguments (all optional):
`paths` (config file paths; omit to auto-discover), `config` (inline config
object instead of files), `check_network` (probe remote servers),
`lock_path` (mcp-lock baseline for drift detection).

### `score`

Only the 0-100 score, grade, finding counts, files and server names. Same
arguments as `scan`. Use for a quick health check.

### `fix`

Returns a safely auto-fixed copy of an inline `config` (required), the action
list, manual items, and score before/after. Secrets become `${VAR}`
references; the original secret value is never returned.

### `explain`

Explains one rule id, e.g. `{ "rule": "leaked-secret" }`: why it matters and
how to fix it.

## Listings

Official MCP Registry: `io.github.omnilertlab/mcp-doctor` ·
[Glama](https://glama.ai/mcp/servers/omnilertlab/mcp-doctor) ·
[mcpservers.org](https://mcpservers.org/servers/omnilertlab/mcp-doctor)
