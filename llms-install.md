# mcp-doctor — install guide for AI agents (e.g. Cline)

mcp-doctor is a local, read-only MCP server that scans MCP client configs for
leaked secrets, dangerous permissions, tool poisoning and schema drift.
No account, API key, or environment variables are required. Nothing leaves
the user's machine; secrets in findings are always redacted.

## Install (pinned version)

Add this to the MCP settings (`cline_mcp_settings.json` for Cline):

```json
{
  "mcpServers": {
    "mcp-doctor": {
      "command": "npx",
      "args": ["-y", "@omnilertlab/mcp-doctor@0.3.1", "serve"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Requirements: Node.js >= 18 (for `npx`). The version is pinned on purpose —
a security scanner should not auto-install whatever shipped today.

## Verify

After connecting, the server `mcp-doctor` (version 0.3.1) exposes four tools:

- `scan` — full report: findings with redacted evidence + fixes, score
- `score` — just the 0–100 security score, grade (A–F) and finding counts
- `fix` — safely auto-fixed config copy + action list (read-only)
- `explain` — why a rule matters and how to fix it

Try: call `score` with no arguments (auto-discovers Claude Desktop / Cursor /
VS Code / Windsurf configs), or pass an inline `config` object to `scan`.

Source: https://github.com/omnilertlab/mcp-doctor (MIT)
