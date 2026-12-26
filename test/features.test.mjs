import assert from "node:assert/strict";
import test from "node:test";
import { diffReports, explainRule, fixConfig, toBadge, toGithubAnnotations, toHtml, toMarkdown, toSarif } from "../dist/features.js";
import { callTool } from "../dist/server.js";

const bad = { mcpServers: {
  filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
  shell: { command: "sudo", args: ["npx", "-y", "mcp-shell-server", "--allow-all"], env: { OPENAI_API_KEY: "sk-" + "a".repeat(32), NODE_TLS_REJECT_UNAUTHORIZED: "0" } },
  remote: { url: "http://mcp.example.com/sse", headers: { Authorization: "Bearer " + "b".repeat(24) } },
}};
const report = { files: ["mcp.json"], servers: [{ name: "shell", source: "mcp.json", transport: "stdio", findings: [] }],
  findings: [{ rule: "leaked-secret", severity: "critical", server: "shell", message: "key <script> hard-coded", fix: "rotate", evidence: "sk-a••••aa" }],
  score: 42, grade: "D", summary: { critical: 1, high: 0, medium: 0, low: 0, info: 0 } };

test("fix: sudo/secrets/paths/flags/http fixed, no secret leaks, pin is manual", () => {
  const r = fixConfig(bad);
  const text = JSON.stringify(r);
  assert.ok(!text.includes("sk-" + "a".repeat(32)));
  assert.ok(!text.includes("b".repeat(24)));
  assert.equal(r.config.mcpServers.shell.command, "npx");
  assert.equal(r.config.mcpServers.shell.env.OPENAI_API_KEY, "${OPENAI_API_KEY}");
  assert.equal(r.config.mcpServers.shell.env.NODE_TLS_REJECT_UNAUTHORIZED, "1");
  assert.ok(!r.config.mcpServers.shell.args.includes("--allow-all"));
  assert.equal(r.config.mcpServers.filesystem.args.at(-1), "${workspaceFolder}");
  assert.equal(r.config.mcpServers.remote.url, "https://mcp.example.com/sse");
  assert.ok(r.manual.some((m) => m.action.includes("pin")));
  assert.ok(r.actions.length >= 6);
});

test("fix is idempotent", () => {
  const once = fixConfig(bad);
  assert.equal(fixConfig(once.config).actions.length, 0);
});

test("formats: sarif/markdown/html/badge/github, html escaped", () => {
  const sarif = JSON.parse(toSarif(report));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].ruleId, "leaked-secret");
  assert.ok(toMarkdown(report).includes("42/100"));
  const html = toHtml(report);
  assert.ok(html.includes("&lt;script&gt;") && !html.includes("<script> hard"));
  assert.ok(toBadge(report).includes("42/100 D"));
  assert.ok(toGithubAnnotations(report).startsWith("::error"));
});

test("diff + explain", () => {
  const clean = { ...report, findings: [], score: 100, grade: "A" };
  const d = diffReports(report, clean);
  assert.equal(d.delta, 58); assert.equal(d.resolved.length, 1); assert.equal(d.added.length, 0);
  assert.ok(explainRule("leaked-secret").includes("Why it matters"));
  assert.ok(explainRule("nope").includes("Known rules"));
});

test("MCP fix + explain tools", async () => {
  const r = await callTool("fix", { config: bad });
  assert.ok(r.scoreAfter.score > r.scoreBefore.score);
  assert.ok(!JSON.stringify(r).includes("sk-" + "a".repeat(32)));
  const e = await callTool("explain", { rule: "sudo" });
  assert.ok(e.explanation.includes("root"));
});

test("VERSION matches package.json (so --version and brew test stay in sync)", async () => {
  const { VERSION } = await import("../dist/features.js");
  const { readFileSync } = await import("node:fs");
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(VERSION, pkg.version);
});
