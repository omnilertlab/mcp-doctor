<div align="center">
<img src="assets/logo.svg" alt="mcp-doctor logo" width="96" height="96">
<h1>mcp-doctor</h1>
<p><strong>The security scanner for Model Context Protocol configurations.</strong><br>
Find leaked secrets, dangerous permissions, tool poisoning and schema drift<br>
in Claude, Cursor, VS Code and Windsurf — before your agent finds them for you.</p>
<p>
<a href="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml"><img src="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT license"></a>
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor"><img src="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor/badges/score.svg" alt="Glama"></a>
</p>
<p>
<a href="#quick-start">Quick start</a> ·
<a href="#demo">Demo</a> ·
<a href="#what-it-checks">Checks</a> ·
<a href="#use-it-as-an-mcp-server">MCP server mode</a> ·
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor">Glama listing</a>
</p>
<p><a href="https://mcp-doctor.omnilert.tech"><strong>🌐 Website: mcp-doctor.omnilert.tech</strong></a></p>
</div>

> **Your MCP config is probably leaking a key and giving an agent root. Find out in 10 seconds.**

MCP servers run with your privileges, and your agent decides when to call them.
One filesystem server pointed at `/`, one shell server, one unpinned `npx -y`
package or one hard-coded API key is all it takes. `mcp-doctor` audits every
MCP config on your machine, explains each risk in plain language, tells you
exactly how to fix it, and scores your setup from 0–100.

| 🔒 Local & private | ⚡ Zero setup | 🧪 18 tests | 📦 Zero dependencies |
|---|---|---|---|
| Nothing leaves your machine; secrets are always redacted | Auto-discovers Claude, Cursor, VS Code & Windsurf configs | CLI + MCP server modes covered end-to-end | Pure TypeScript, Node ≥ 18, MIT licensed |

## Quick start

```bash
git clone https://github.com/omnilertlab/mcp-doctor.git
cd mcp-doctor && npm install && npm run build
node dist/index.js
```

That's it. No config, no account, nothing leaves your machine. (npm package coming soon.)

## Demo

```
$ node dist/index.js examples/bad-config.json

🩺 mcp-doctor — MCP config health check
   files: 1 · servers: 4

🔴 [CRITICAL] filesystem — Filesystem server exposes your whole disk/home directory
     fix: Scope it to one project directory; never /, ~ or your home folder.
🔴 [CRITICAL] shell — OpenAI/Anthropic-style API key hard-coded in env.OPENAI_API_KEY (sk-e••••ef)
     fix: Move it to your OS keychain / a secret manager and rotate the exposed key.
🟠 [HIGH] shell — Runs the MCP server as root via sudo
🟠 [HIGH] shell — This server gives the agent shell/terminal access —
     a prompt injection becomes remote code execution
🟡 [MEDIUM] filesystem — Auto-installs unpinned package
     "@modelcontextprotocol/server-filesystem" on every launch
🟡 [MEDIUM] gone — Command "definitely-not-a-real-binary-xyz" not found — dead server

Security score: 0/100  (grade F)
```

## What it checks

| Check | Examples |
|---|---|
| 🔑 Leaked secrets | `sk-…`, GitHub/AWS/Slack/Google tokens, JWTs, private keys, plain-text secret env vars (always redacted in output) |
| 💥 Dangerous tools | shell/terminal servers, filesystem at `/` or `~`, `sudo`, `curl \| sh`, `rm -rf`, `chmod 777`, `--privileged`, TLS verification off, `--allow-all` |
| 📦 Supply chain | `npx -y <unpinned-package>` auto-installing whatever ships today |
| 💀 Dead servers | missing binaries, missing server scripts, unreachable remote endpoints (`--check-network`) |
| 🧪 Tool poisoning | hidden instructions, prompt injection, secret-exfiltration prompts, tool shadowing, invisible/bidi unicode in tool & server descriptions |
| 🔀 Schema drift | config/tool-surface changes vs an [mcp-lock](https://github.com/omnilertlab/mcp-lock) baseline — the rug-pull detector |

## Usage

```bash
node dist/index.js                       # auto-discover all client configs
node dist/index.js ~/.cursor/mcp.json    # scan one file
node dist/index.js --json                # CI-friendly output
node dist/index.js --check-network       # probe remote servers too
node dist/index.js lock                  # write mcp-lock.json baseline
node dist/index.js --lock mcp-lock.json  # fail on schema drift
```

Exit code is `1` when a finding at/above `--fail-on` (default `high`) exists — drop it in CI
or a pre-commit hook so a dangerous MCP config never lands in your repo.

Supported config shapes: `mcpServers` (Claude/Cursor/Windsurf), `servers` (VS Code),
and nested per-project `.claude.json`.

## Use it as an MCP server

`mcp-doctor` also speaks MCP itself, so your agent can audit its own setup.
Add it to any MCP client (stdio transport):

```json
{
  "mcpServers": {
    "mcp-doctor": {
      "command": "node",
      "args": ["/path/to/mcp-doctor/dist/index.js", "serve"]
    }
  }
}
```

Tools:

| Tool | What it returns |
|---|---|
| `scan` | Full report: findings with redacted evidence + fixes, per-server breakdown, score |
| `score` | Just the 0–100 security score, grade (A–F) and finding counts |

Both accept `paths` (config files; omit to auto-discover Claude Desktop / Cursor /
VS Code / Windsurf), an inline `config` object, `check_network`, and `lock_path`
for mcp-lock schema-drift detection. Read-only; nothing leaves your machine.

Then ask your agent: *"Use mcp-doctor to scan my MCP configs and fix anything critical."*

## Why

MCP servers run with *your* privileges and your agent decides when to call them.
A filesystem server pointed at `/`, a shell server, an unpinned `npx -y` package, or a
hard-coded API key in a config that gets synced to the cloud is all it takes.
Most people have at least one of these. Now you can check.

## Continuous monitoring

`mcp-doctor` is the free, local, one-shot check. If you want drift alerts when a server's
tool surface changes after you approved it, that's
[**mcp-lock Team Guard**](https://github.com/omnilertlab/mcp-lock) — same engine, watching
69+ pinned servers / 730+ tools continuously.

## Development

```bash
npm install
npm test          # build + 18 tests
npm run scan:example
```

Zero runtime dependencies. Node ≥ 18. TypeScript.

## Score guide

| Score | Grade | Meaning |
|---:|:---:|---|
| 90–100 | A | Clean setup — keep it pinned and monitored |
| 75–89 | B | Minor hygiene issues |
| 55–74 | C | Real risks worth fixing this week |
| 35–54 | D | Dangerous permissions or exposed secrets |
| 0–34 | F | Stop and fix before your agent runs again |

## Supported clients

| Client | Auto-discovered |
|---|:---:|
| Claude Desktop | ✅ |
| Cursor | ✅ |
| VS Code | ✅ |
| Windsurf | ✅ |
| Any `mcpServers` / `servers` JSON | ✅ |

## FAQ

**Does it send my config anywhere?** No. Fully local, zero runtime dependencies,
secrets always redacted in output.

**Can my agent run it?** Yes — `serve` mode exposes `scan` and `score` MCP tools,
so an agent can audit its own setup.

**CI?** `--json` plus exit code `1` on findings at/above `--fail-on` (default `high`).

**npm package?** Coming soon; clone-and-run works today.

## Contributing

Issues and PRs welcome — especially new secret patterns, dangerous-command
signatures, and client config locations. Run `npm test` before submitting.

## License

MIT © OmniLertLab. If this caught something scary in your config, a ⭐ helps other
people find it before their agent does something creative.
