<div align="center">
<img src="assets/logo.svg" alt="mcp-doctor logo" width="96" height="96">
<h1>mcp-doctor</h1>
<p><strong>The security scanner for Model Context Protocol configurations.</strong><br>
Find leaked secrets, dangerous permissions, tool poisoning and schema drift<br>
in Claude, Cursor, VS Code and Windsurf — before your agent finds them for you.</p>
<p>
<a href="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml"><img src="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT license"></a>
<a href="https://www.npmjs.com/package/@omnilertlab/mcp-doctor"><img src="https://img.shields.io/npm/v/%40omnilertlab%2Fmcp-doctor.svg" alt="npm"></a>
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor"><img src="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor/badges/score.svg" alt="Glama"></a>
<a href="https://registry.modelcontextprotocol.io/v0.1/servers/io.github.omnilertlab%2Fmcp-doctor/versions/latest"><img src="https://img.shields.io/badge/MCP%20Registry-io.github.omnilertlab%2Fmcp--doctor-blue.svg" alt="Official MCP Registry"></a>
<a href="https://mcpservers.org/servers/omnilertlab/mcp-doctor"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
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
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-omnilertlab-mcp-doctor-b1910885/badge.svg)](https://www.tensorblock.co/mcp/servers/github-omnilertlab-mcp-doctor-b1910885)


> **Your MCP config is probably leaking a key and giving an agent root. Find out in 10 seconds.**

MCP servers run with your privileges, and your agent decides when to call them.
One filesystem server pointed at `/`, one shell server, one unpinned `npx -y`
package or one hard-coded API key is all it takes. `mcp-doctor` audits every
MCP config on your machine, explains each risk in plain language, tells you
exactly how to fix it, and scores your setup from 0–100.

| 🔒 Local & private | ⚡ Zero setup | 🧪 26 tests | 📦 Zero dependencies |
|---|---|---|---|
| Nothing leaves your machine; secrets are always redacted | Auto-discovers Claude, Cursor, VS Code & Windsurf configs | CLI + MCP server modes covered end-to-end | Pure TypeScript, Node ≥ 18, MIT licensed |

## Quick start

```bash
npx @omnilertlab/mcp-doctor
```

That's it. No config, no account, nothing leaves your machine. Prefer a global
install? `npm install -g @omnilertlab/mcp-doctor`, then run `mcp-doctor`.
Pin a version in CI: `npx @omnilertlab/mcp-doctor@0.3.1 --json`.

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
node dist/index.js fix ~/.cursor/mcp.json          # safe autofix, dry-run
node dist/index.js fix ~/.cursor/mcp.json --write  # apply (keeps .bak)
node dist/index.js diff before.json after.json     # score delta ▲/▼
node dist/index.js --format sarif --out results.sarif  # GitHub code scanning
node dist/index.js --format markdown               # PR-comment report
node dist/index.js --format html --out report.html # shareable report
node dist/index.js --format badge                  # score badge SVG for your README
node dist/index.js --format github                 # Actions annotations
node dist/index.js --min-score 80                  # CI gate
node dist/index.js --watch                         # re-scan on every config change
node dist/index.js explain leaked-secret           # why + how to fix a rule
node dist/index.js scan --no-animation             # plain output for scripts/CI (auto-off when piped)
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
      "command": "npx",
      "args": ["-y", "@omnilertlab/mcp-doctor", "serve"]
    }
  }
}
```

From a local clone instead: `"command": "node", "args": ["/path/to/mcp-doctor/dist/index.js", "serve"]`.

Tools:

| Tool | What it returns |
|---|---|
| `scan` | Full report: findings with redacted evidence + fixes, per-server breakdown, score |
| `score` | Just the 0–100 security score, grade (A–F) and finding counts |
| `fix` | Safely auto-fixed config copy + action list + score before/after (read-only, never returns a secret) |
| `explain` | Why a rule matters and exactly how to fix it |

Both accept `paths` (config files; omit to auto-discover Claude Desktop / Cursor /
VS Code / Windsurf), an inline `config` object, `check_network`, and `lock_path`
for mcp-lock schema-drift detection. Read-only; nothing leaves your machine.

Then ask your agent: *"Use mcp-doctor to scan my MCP configs and fix anything critical."*

## Autofix — not just a report

Most scanners tell you what's wrong and leave. `mcp-doctor fix` repairs the
mechanical stuff safely: secrets move out of the file into `${VAR}` references,
`sudo` and blanket-permission flags are removed, a filesystem server pointed at
`/` is scoped to `${workspaceFolder}`, plain-HTTP remotes upgrade to HTTPS, TLS
verification is re-enabled and invisible unicode is stripped. It shows the score
before → after, keeps a `.bak` backup, and never guesses: pinning a package
version stays a manual step, listed for you. Dry-run by default.

On the bundled bad example: **score 0 (F) → 68 (C)** in one command, with the
two remaining manual pins called out.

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
npm test          # build + 26 tests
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

**Can my agent run it?** Yes — `serve` mode exposes `scan`, `score`, `fix`, and
`explain` MCP tools, so an agent can audit its own setup and prepare safe fixes.

**CI?** `--json` plus exit code `1` on findings at/above `--fail-on` (default `high`).

**npm package?** Yes — [`@omnilertlab/mcp-doctor`](https://www.npmjs.com/package/@omnilertlab/mcp-doctor) on npm; `npx @omnilertlab/mcp-doctor` runs it with zero install.

## Contributing

Issues and PRs welcome — especially new secret patterns, dangerous-command
signatures, and client config locations. Run `npm test` before submitting.

## License

MIT © OmniLertLab. If this caught something scary in your config, a ⭐ helps other
people find it before their agent does something creative.
