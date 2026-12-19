#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { discoverConfigs } from "./configs.js";
import { formatReport } from "./report.js";
import { buildLock, extractServers, scanFiles } from "./scanner.js";
import { serve } from "./server.js";
const HELP = `mcp-doctor — scan your MCP configs for dangerous tools, leaked secrets,
dead servers and schema drift. One command, security score out.

Usage:
  npx @omnilertlab/mcp-doctor [scan] [config.json ...] [options]
  npx @omnilertlab/mcp-doctor lock [config.json ...] [--out mcp-lock.json]
  npx @omnilertlab/mcp-doctor serve   # MCP server (stdio) with scan + score tools

With no files, auto-discovers Claude Desktop, Cursor, VS Code and Windsurf configs.

Options:
  --json              Machine-readable output (CI-friendly)
  --check-network     Also probe remote (http) servers for reachability
  --lock <file>       Compare against an mcp-lock baseline (schema drift)
  --fail-on <level>   Exit 1 at/above this severity: critical|high|medium|low (default: high)
  --out <file>        lock: where to write the baseline (default: mcp-lock.json)
  -h, --help          This help
  -v, --version       Version
`;
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
async function main(argv) {
    const args = [...argv];
    if (args.includes("-h") || args.includes("--help")) {
        console.log(HELP);
        return 0;
    }
    if (args.includes("-v") || args.includes("--version")) {
        console.log("0.2.0");
        return 0;
    }
    if (args[0] === "serve") {
        serve();
        return await new Promise(() => { });
    }
    const command = args[0] === "lock" ? "lock" : "scan";
    if (args[0] === "lock" || args[0] === "scan")
        args.shift();
    const files = [];
    let json = false, checkNetwork = false, lockFile = null;
    let failOn = "high", out = "mcp-lock.json";
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--json")
            json = true;
        else if (a === "--check-network")
            checkNetwork = true;
        else if (a === "--lock")
            lockFile = args[++i];
        else if (a === "--fail-on")
            failOn = args[++i];
        else if (a === "--out")
            out = args[++i];
        else if (a.startsWith("-")) {
            console.error(`Unknown option: ${a}\n\n${HELP}`);
            return 2;
        }
        else
            files.push(a);
    }
    const targets = files.length ? files : discoverConfigs();
    if (!targets.length) {
        console.error("No MCP configs found. Pass a config path explicitly, e.g.:\n  npx @omnilertlab/mcp-doctor ~/.cursor/mcp.json");
        return 2;
    }
    for (const f of targets) {
        if (!existsSync(f)) {
            console.error(`Config not found: ${f}`);
            return 2;
        }
    }
    if (command === "lock") {
        const merged = {};
        for (const f of targets)
            Object.assign(merged, extractServers(JSON.parse(readFileSync(f, "utf8"))));
        const lock = buildLock(merged);
        writeFileSync(out, JSON.stringify(lock, null, 2) + "\n");
        console.log(`🔒 Baseline for ${Object.keys(lock.servers).length} server(s) written to ${out}`);
        console.log(`   Re-run with --lock ${out} to catch schema drift.`);
        return 0;
    }
    let lock = null;
    if (lockFile) {
        if (!existsSync(lockFile)) {
            console.error(`Lock file not found: ${lockFile}`);
            return 2;
        }
        lock = JSON.parse(readFileSync(lockFile, "utf8"));
    }
    const report = await scanFiles(targets, { checkNetwork, lock });
    console.log(json ? JSON.stringify(report, null, 2) : formatReport(report));
    const worst = report.findings.reduce((m, f) => Math.max(m, RANK[f.severity]), 0);
    return worst >= RANK[failOn] ? 1 : 0;
}
main(process.argv.slice(2)).then((code) => process.exit(code), (err) => { console.error(err); process.exit(2); });
