# CI usage

The CLI is CI-native today: pinned `npx`, JSON/SARIF output, and exit-code
gates. (An official GitHub Action wrapper is on the roadmap; until it ships,
the snippets below are the supported route - no placeholder action names.)

## Score gate

```yaml
- uses: actions/setup-node@v7
  with:
    node-version: 22
- run: npx @omnilertlab/mcp-doctor@0.3.1 scan .mcp.json --min-score 80 --fail-on high
```

Exit code 1 fails the job when findings reach `--fail-on` (default `high`) or
the score drops below `--min-score`.

## GitHub code scanning (SARIF)

```yaml
- run: npx @omnilertlab/mcp-doctor@0.3.1 scan .mcp.json --format sarif --out mcp-doctor.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcp-doctor.sarif
```

## PR annotations and report

```bash
npx @omnilertlab/mcp-doctor@0.3.1 scan .mcp.json --format github
npx @omnilertlab/mcp-doctor@0.3.1 scan .mcp.json --format markdown --out report.md
```

## Drift and regression baselines

```bash
mcp-doctor lock .mcp.json --out mcp-lock.json        # commit the baseline
mcp-doctor scan .mcp.json --lock mcp-lock.json       # fail on schema drift
mcp-doctor scan .mcp.json --json --out baseline.json
mcp-doctor scan .mcp.json --baseline baseline.json   # score delta vs last run
```

mcp-doctor's own CI runs the full test suite and fixture scans on Ubuntu,
Windows and macOS runners (Node 20 and 22).
