# Getting started

## Requirements

Node.js 18 or newer. Zero runtime dependencies. macOS, Windows and Linux are
all supported and covered by CI (ubuntu / windows / macos runners).

## Run it (no install)

```bash
npx @omnilertlab/mcp-doctor@0.3.1
```

Pin the version anywhere reproducibility matters (CI, shared scripts). For a
global install:

```bash
npm install -g @omnilertlab/mcp-doctor
mcp-doctor
```

## First scan

With no arguments, mcp-doctor auto-discovers MCP configs for Claude Desktop,
Cursor, VS Code and Windsurf, plus Claude Code (`~/.claude.json`) and
project-local configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` in
the current directory):

| Client | macOS | Windows | Linux |
|---|---|---|---|
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` | `%APPDATA%\Claude\claude_desktop_config.json` | `~/.config/Claude/claude_desktop_config.json` |
| VS Code | `~/Library/Application Support/Code/User/mcp.json` | `%APPDATA%\Code\User\mcp.json` | `~/.config/Code/User/mcp.json` |
| Cursor | `~/.cursor/mcp.json` | `%USERPROFILE%\.cursor\mcp.json` | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` | `~/.codeium/windsurf/mcp_config.json` |
| Claude Code | `~/.claude.json` | `%USERPROFILE%\.claude.json` | `~/.claude.json` |

Or scan specific files:

```bash
mcp-doctor scan ~/.cursor/mcp.json
mcp-doctor scan path/to/config.json --json
```

You get findings grouped by severity, a fix for each one, and a 0-100 score
(A = 90-100, F = 0-34). Secrets in evidence are always redacted.

## Fix what it finds

```bash
mcp-doctor fix ~/.cursor/mcp.json           # dry-run: shows safe autofixes
mcp-doctor fix ~/.cursor/mcp.json --write   # applies them, keeps a .bak backup
mcp-doctor explain leaked-secret            # why a rule matters + how to fix it
```

Autofix only does mechanical, safe changes (secrets to `${VAR}` references,
sudo/blanket flags removed, broad filesystem paths scoped, http to https, TLS
re-enabled, invisible unicode stripped). Judgement calls are listed as manual.

## Next

- [CLI reference](cli-reference.md) for every command and flag
- [CI usage](ci.md) to gate pull requests on the score
- [Mac app guide](mac-app.md) for continuous watching on macOS
