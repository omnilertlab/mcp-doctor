<p align="center"><img src="assets/banner.svg" alt="mcp-doctor" width="100%"></p>

# 🩺 mcp-doctor

[![CI](https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@omnilertlab/mcp-doctor)](https://www.npmjs.com/package/@omnilertlab/mcp-doctor)
[![downloads](https://img.shields.io/npm/dm/@omnilertlab/mcp-doctor)](https://www.npmjs.com/package/@omnilertlab/mcp-doctor)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](package.json)
[![stars](https://img.shields.io/github/stars/omnilertlab/mcp-doctor?style=social)](https://github.com/omnilertlab/mcp-doctor)

**Your MCP config is probably leaking a key and giving an agent root. Find out in 10 seconds.**

`mcp-doctor` scans your Claude Desktop, Cursor, VS Code and Windsurf MCP configs for
dangerous tools, leaked secrets, dead servers and schema drift — and gives you a security score.

```bash
npx @omnilertlab/mcp-doctor
```

That's it. No config, no account, nothing leaves your machine.

## Demo

```
$ npx @omnilertlab/mcp-doctor examples/bad-config.json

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
npx @omnilertlab/mcp-doctor                       # auto-discover all client configs
npx @omnilertlab/mcp-doctor ~/.cursor/mcp.json    # scan one file
npx @omnilertlab/mcp-doctor --json                # CI-friendly output
npx @omnilertlab/mcp-doctor --check-network       # probe remote servers too
npx @omnilertlab/mcp-doctor lock                  # write mcp-lock.json baseline
npx @omnilertlab/mcp-doctor --lock mcp-lock.json  # fail on schema drift
```

Exit code is `1` when a finding at/above `--fail-on` (default `high`) exists — drop it in CI
or a pre-commit hook so a dangerous MCP config never lands in your repo.

Supported config shapes: `mcpServers` (Claude/Cursor/Windsurf), `servers` (VS Code),
and nested per-project `.claude.json`.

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
npm test          # build + 12 tests
npm run scan:example
```

Zero runtime dependencies. Node ≥ 18. TypeScript.

## License

MIT © OmniLertLab. If this caught something scary in your config, a ⭐ helps other
people find it before their agent does something creative.
