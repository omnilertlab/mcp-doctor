# mcp-doctor documentation

`@omnilertlab/mcp-doctor` is the MCP config security scanner: it audits the
Model Context Protocol configs on your machine for leaked secrets, dangerous
permissions, tool poisoning and schema drift, explains each risk in plain
language, and scores your setup from 0-100. Everything runs locally; secrets
are always redacted in output.

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Install, first scan, auto-discovery on macOS / Windows / Linux |
| [CLI reference](cli-reference.md) | Every command, flag, output format and exit code |
| [MCP server mode](mcp-server.md) | `serve` mode and the `scan` / `score` / `fix` / `explain` tools |
| [CI usage](ci.md) | Gates, SARIF, GitHub annotations, baselines, drift lock |
| [Mac app guide](mac-app.md) | mcp-doctor for Mac: free vs Pro, trial, licence keys |
| [mcp-doctor Verified](verified.md) | The $49 check + fix audit and badge for MCP server authors |
| [Changelog](../CHANGELOG.md) | CLI release history |

Mac app changelog: [omnilertlab/mcp-doctor-mac](https://github.com/omnilertlab/mcp-doctor-mac/blob/main/CHANGELOG.md).
Website: <https://mcp-doctor.omnilert.tech>
