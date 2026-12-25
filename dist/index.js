#!/usr/bin/env node
import { copyFileSync, existsSync, readFileSync, watch, writeFileSync } from "node:fs";
import { discoverConfigs } from "./configs.js";
import { VERSION, diffReports, explainRule, fixConfig, fixConfigWithPins, formatDiff, scoreConfig, toBadge, toGithubAnnotations, toHtml, toMarkdown, toSarif, toScoreCard, } from "./features.js";
import { formatReport } from "./report.js";
import { buildLock, discoverInstructionFiles, extractServers, isInstructionFile, scanFiles } from "./scanner.js";
import { serve } from "./server.js";
import { buildCrashEvent, buildScanEvent, deleteConsent, maybePromptConsent, readConsent, sendEvent, telemetryEnabled, writeConsent, } from "./telemetry.js";
import { banner, printAnimatedReport, uiOptions, withSpinner } from "./ui.js";
import { starNotice, updateNotice } from "./notices.js";
const HELP = `mcp-doctor — scan your MCP configs for dangerous tools, leaked secrets,
dead servers and schema drift. One command, security score out.
Static, local text analysis only: servers are never started, live tool
descriptions are not fetched, and a clean score does not prove a server safe.

Usage:
  mcp-doctor [scan] [config.json ...] [options]   scan configs and/or instruction
                                                  files (SKILL.md, CLAUDE.md,
                                                  .cursorrules); auto-discovers
                                                  configs + instruction files in cwd
  mcp-doctor fix [config.json ...] [--write]       safe autofix (dry-run by default);
                                                  auto-pins npx -y packages to the
                                                  exact npm registry version
  mcp-doctor diff <before.json> <after.json>       score + finding delta
  mcp-doctor explain <rule>                        why a rule matters + how to fix it
  mcp-doctor lock [config.json ...] [--out file]   write mcp-lock.json baseline
  mcp-doctor demo                                  10-second demo on a bundled bad config (no install needed via npx)
  mcp-doctor serve                                 MCP server (stdio): scan/score/fix/explain
  mcp-doctor telemetry on|off|status|preview|delete  anonymous stats consent (default: off)

Options:
  --format <fmt>      text|json|sarif|markdown|html|badge|github|card (shareable SVG score card) (default: text)
  --json              shorthand for --format json
  --check-network     probe remote (http) servers for reachability
  --lock <file>       compare against an mcp-lock baseline (schema drift)
  --baseline <file>   compare against a previous --json report (score delta)
  --fail-on <level>   exit 1 at/above: critical|high|medium|low (default: high)
  --min-score <n>     exit 1 if the score is below n (CI gate)
  --watch             re-scan whenever a config file changes
  --no-animation      plain output (also: NO_COLOR, CI, non-TTY auto-disable)
  --telemetry         send anonymous aggregate stats for this run (opt-in)
  --no-telemetry      never send stats for this run (default)
  --write             fix: actually write files (keeps a .bak backup)
  --no-pin            fix: stay fully offline; do not look up package versions
                      on the npm registry (only package names are ever sent)
  --out <file>        lock baseline / report output file
  -h, --help · -v, --version
`;
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const FORMATS = ["text", "json", "sarif", "markdown", "html", "badge", "github", "card"];
function render(report, format) {
    switch (format) {
        case "json": return JSON.stringify(report, null, 2);
        case "sarif": return toSarif(report);
        case "markdown": return toMarkdown(report);
        case "html": return toHtml(report);
        case "badge": return toBadge(report);
        case "card": return toScoreCard(report);
        case "github": return toGithubAnnotations(report);
        default: return formatReport(report);
    }
}
async function main(argv) {
    const args = [...argv];
    if (args.includes("-h") || args.includes("--help")) {
        console.log(HELP);
        return 0;
    }
    if (args.includes("-v") || args.includes("--version")) {
        console.log(VERSION);
        return 0;
    }
    if (args[0] === "serve") {
        serve();
        return await new Promise(() => { });
    }
    if (args[0] === "explain") {
        console.log(explainRule(args[1] ?? ""));
        return args[1] ? 0 : 2;
    }
    if (args[0] === "demo") {
        const demo = { mcpServers: { files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"], autoApprove: ["*"] },
                shell: { command: "sudo", args: ["npx", "-y", "shell-server@latest"] } } };
        const { writeFileSync: wf } = await import("node:fs");
        const { tmpdir } = await import("node:os");
        const { join } = await import("node:path");
        const f = join(tmpdir(), "mcp-doctor-demo.json");
        wf(f, JSON.stringify(demo));
        console.log("🎬 Demo: scanning a deliberately bad config (nothing uploaded, demo data only)\n");
        const ui = uiOptions(argv);
        const report = await scanFiles([f]);
        if (ui.color)
            await printAnimatedReport(report, ui);
        else
            console.log(formatReport(report));
        console.log("Try it on yours:  npx @omnilertlab/mcp-doctor");
        return 0;
    }
    if (args[0] === "telemetry") {
        const sub = args[1] ?? "status";
        if (sub === "on") {
            writeConsent("opted-in");
            console.log("Anonymous stats ON. Sends only version, OS, score band, finding counts by category, scrubbed crash frames. Turn off: mcp-doctor telemetry off");
            return 0;
        }
        if (sub === "off") {
            writeConsent("opted-out");
            console.log("Anonymous stats OFF. Nothing will be sent.");
            return 0;
        }
        if (sub === "delete") {
            deleteConsent();
            console.log("Telemetry consent deleted. Default is OFF; you may be asked once on an interactive run.");
            return 0;
        }
        if (sub === "status") {
            console.log(`telemetry: ${readConsent()} (effective this run: ${telemetryEnabled() ? "on" : "off"})`);
            return 0;
        }
        if (sub === "preview") {
            const report = await scanFiles(args.slice(2).length ? args.slice(2) : discoverConfigs());
            console.log(JSON.stringify(buildScanEvent(report), null, 2));
            console.log("Preview only — nothing was sent.");
            return 0;
        }
        console.error("Usage: mcp-doctor telemetry on|off|status|preview|delete");
        return 2;
    }
    const command = ["lock", "fix", "diff"].includes(args[0]) ? args.shift() : (args[0] === "scan" ? (args.shift(), "scan") : "scan");
    const files = [];
    let format = "text", checkNetwork = false, watchMode = false, write = false;
    let lockFile = null, baselineFile = null;
    let failOn = "high", out = null, minScore = null;
    let telemetryFlag = null, noPin = false;
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "--json")
            format = "json";
        else if (a === "--format") {
            const f = args[++i];
            if (!FORMATS.includes(f)) {
                console.error(`Unknown format: ${f}\n\n${HELP}`);
                return 2;
            }
            format = f;
        }
        else if (a === "--check-network")
            checkNetwork = true;
        else if (a === "--watch")
            watchMode = true;
        else if (a === "--write")
            write = true;
        else if (a === "--lock")
            lockFile = args[++i];
        else if (a === "--baseline")
            baselineFile = args[++i];
        else if (a === "--fail-on")
            failOn = args[++i];
        else if (a === "--min-score")
            minScore = Number(args[++i]);
        else if (a === "--out")
            out = args[++i];
        else if (a === "--telemetry")
            telemetryFlag = true;
        else if (a === "--no-telemetry")
            telemetryFlag = false;
        else if (a === "--no-pin")
            noPin = true;
        else if (["--no-animation", "--no-color", "--plain"].includes(a)) { /* handled by uiOptions */ }
        else if (a.startsWith("-")) {
            console.error(`Unknown option: ${a}\n\n${HELP}`);
            return 2;
        }
        else
            files.push(a);
    }
    if (command === "diff") {
        if (files.length !== 2) {
            console.error("Usage: mcp-doctor diff <before.json> <after.json>");
            return 2;
        }
        if (files.some(isInstructionFile)) {
            console.error("diff compares MCP config JSON files; instruction files (SKILL.md/CLAUDE.md/.cursorrules) can be scanned but not diffed.");
            return 2;
        }
        for (const f of files)
            if (!existsSync(f)) {
                console.error(`Config not found: ${f}`);
                return 2;
            }
        const [before, after] = await Promise.all(files.map((f) => scanFiles([f])));
        console.log(formatDiff(diffReports(before, after)));
        return after.score < before.score ? 1 : 0;
    }
    const targets = files.length ? files
        : command === "scan" ? [...discoverConfigs(), ...discoverInstructionFiles()]
            : discoverConfigs();
    if (!targets.length) {
        console.error("No MCP configs or instruction files found. Pass a path explicitly, e.g.:\n  mcp-doctor ~/.cursor/mcp.json\n  mcp-doctor ./CLAUDE.md");
        return 2;
    }
    if (command !== "scan" && targets.some(isInstructionFile)) {
        console.error(`${command} works on MCP config JSON files; instruction files (SKILL.md/CLAUDE.md/.cursorrules) can be scanned but not ${command === "fix" ? "auto-fixed" : "locked"}.`);
        return 2;
    }
    for (const f of targets)
        if (!existsSync(f)) {
            console.error(`Config not found: ${f}`);
            return 2;
        }
    if (command === "lock") {
        const merged = {};
        for (const f of targets)
            Object.assign(merged, extractServers(JSON.parse(readFileSync(f, "utf8"))));
        const lock = buildLock(merged);
        const dest = out ?? "mcp-lock.json";
        writeFileSync(dest, JSON.stringify(lock, null, 2) + "\n");
        console.log(`🔒 Baseline for ${Object.keys(lock.servers).length} server(s) written to ${dest}`);
        console.log(`   Re-run with --lock ${dest} to catch schema drift.`);
        return 0;
    }
    if (command === "fix") {
        let anyActions = false;
        for (const f of targets) {
            const parsed = JSON.parse(readFileSync(f, "utf8"));
            const before = await scoreConfig(parsed);
            const result = noPin ? fixConfig(parsed) : await fixConfigWithPins(parsed);
            const after = await scoreConfig(result.config);
            if (process.stdout.isTTY && !process.env.CI) {
                for (let v = before.score; v <= after.score; v += Math.max(1, Math.ceil((after.score - before.score) / 12))) {
                    process.stdout.write(`\r🩺 fix ${f} — replay ${"█".repeat(Math.round(v / 4))}${"░".repeat(25 - Math.round(v / 4))} ${v}/100`);
                    await new Promise((r) => setTimeout(r, 40));
                }
                process.stdout.write("\n");
            }
            console.log(`\n🩺 fix ${f} — score ${before.score} (${before.grade}) → ${after.score} (${after.grade})`);
            for (const a of result.actions)
                console.log(`  ✅ ${a.server}: ${a.action}`);
            for (const m of result.manual)
                console.log(`  ✋ ${m.server}: manual — ${m.action}`);
            if (!result.actions.length)
                console.log("  Nothing safe to auto-fix.");
            if (!noPin && [...result.actions, ...result.manual].some((a) => /pinned|registry/.test(a.action))) {
                console.log("  ℹ️  Pin lookup sent only package names to registry.npmjs.org (--no-pin stays fully offline).");
            }
            anyActions ||= result.actions.length > 0;
            if (write && result.actions.length) {
                copyFileSync(f, `${f}.bak`);
                writeFileSync(f, JSON.stringify(result.config, null, 2) + "\n");
                console.log(`  💾 written (backup: ${f}.bak)`);
            }
        }
        if (!write && anyActions)
            console.log("\nDry-run only. Re-run with --write to apply (a .bak backup is kept).");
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
    const ui = uiOptions(argv);
    const interactive = format === "text" && !out && ui.color;
    const runOnce = async () => {
        if (interactive && !watchMode)
            await maybePromptConsent({ flag: telemetryFlag });
        if (interactive && !watchMode)
            console.log(banner(ui, VERSION));
        const report = interactive
            ? await withSpinner(ui, ["Discovering MCP configs…", "Scanning servers & tools…", "Checking secrets & permissions…", "Scoring your setup…"], () => scanFiles(targets, { checkNetwork, lock }))
            : await scanFiles(targets, { checkNetwork, lock });
        if (interactive)
            await printAnimatedReport(report, ui);
        else {
            const rendered = render(report, format);
            if (out) {
                writeFileSync(out, rendered + "\n");
                console.log(`Report written to ${out} — score ${report.score}/100 (grade ${report.grade})`);
            }
            else
                console.log(rendered);
        }
        void sendEvent(buildScanEvent(report), { flag: telemetryFlag });
        if (interactive && !watchMode) {
            const star = starNotice();
            if (star)
                console.log(star + "\n");
            const upd = await updateNotice(VERSION);
            if (upd)
                console.log(upd + "\n");
        }
        if (baselineFile) {
            if (!existsSync(baselineFile)) {
                console.error(`Baseline not found: ${baselineFile}`);
                return 2;
            }
            const base = JSON.parse(readFileSync(baselineFile, "utf8"));
            console.log("\n" + formatDiff(diffReports(base, report)));
        }
        const worst = report.findings.reduce((m, f) => Math.max(m, RANK[f.severity]), 0);
        if (minScore !== null && report.score < minScore)
            return 1;
        return worst >= RANK[failOn] ? 1 : 0;
    };
    const code = await runOnce();
    if (!watchMode)
        return code;
    console.log(`\n👀 Watching ${targets.join(", ")} — Ctrl+C to stop.`);
    let timer;
    for (const f of targets) {
        watch(f, () => {
            clearTimeout(timer);
            timer = setTimeout(() => { console.log(`\n— ${new Date().toLocaleTimeString()} change detected —`); void runOnce(); }, 250);
        });
    }
    return await new Promise(() => { });
}
main(process.argv.slice(2)).then((code) => process.exit(code), async (err) => {
    // Crash reporting is opt-in like everything else; message never sent.
    await sendEvent(buildCrashEvent(err), {
        flag: process.argv.includes("--telemetry") ? true
            : process.argv.includes("--no-telemetry") ? false : null,
    }).catch(() => false);
    console.error(err);
    process.exit(2);
});
