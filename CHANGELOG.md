# Changelog
## Unreleased
- MCP server mode: `mcp-doctor serve` (stdio) with `scan` and `score` tools, so agents can audit their own MCP setup. Registry metadata: `server.json`, `glama.json`, `smithery.yaml`. 18 tests.
- Tool-poisoning / prompt-injection / exfiltration / shadowing / suspicious-unicode checks on tool & server descriptions
- Professional repo scaffolding: CI, release workflow, issue templates, banner
## 0.1.0
- Secret, dangerous-tool, dead-server, unpinned-package and schema-drift (rug-pull) scan + security score + lock baseline. 10 tests.
