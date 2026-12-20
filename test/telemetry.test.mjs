import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildCrashEvent, buildScanEvent, deleteConsent, maybePromptConsent,
  readConsent, sendEvent, telemetryEnabled, validateEvent, writeConsent,
} from "../dist/telemetry.js";

const tmpEnv = () => ({
  MCP_DOCTOR_TELEMETRY_FILE: join(mkdtempSync(join(tmpdir(), "mcpd-")), "telemetry.json"),
});
const report = {
  files: ["/Users/alice/.cursor/mcp.json"], score: 42, grade: "D",
  servers: [{ name: "prod-finance-mcp", source: "/Users/alice/x", transport: "stdio", findings: [] }],
  findings: [
    { rule: "leaked-secret", severity: "critical", server: "prod-finance-mcp", message: "sk-canary123", fix: "" },
    { rule: "unpinned-package", severity: "medium", server: "prod-finance-mcp", message: "", fix: "" },
    { rule: "unknown-rule", severity: "low", server: "s", message: "", fix: "" },
  ],
  summary: { critical: 1, high: 0, medium: 1, low: 1, info: 0 },
};

test("default off: unset consent sends nothing", async () => {
  const env = tmpEnv();
  assert.equal(readConsent(env), "unset");
  assert.equal(telemetryEnabled({ env }), false);
  let calls = 0;
  const sent = await sendEvent(buildScanEvent(report), {
    env, fetchFn: async () => { calls++; return { ok: true }; },
  });
  assert.equal(sent, false); assert.equal(calls, 0);
});

test("hard-off overrides beat opt-in and flag", () => {
  const env = tmpEnv(); writeConsent("opted-in", env);
  assert.equal(telemetryEnabled({ env }), true);
  assert.equal(telemetryEnabled({ env: { ...env, DO_NOT_TRACK: "1" }, flag: true }), false);
  assert.equal(telemetryEnabled({ env: { ...env, MCP_DOCTOR_TELEMETRY: "0" }, flag: true }), false);
  assert.equal(telemetryEnabled({ env: { ...env, CI: "true" }, flag: true }), false);
  assert.equal(telemetryEnabled({ env, flag: false }), false);
});

test("opt-in sends only allowlisted fields, no canaries", async () => {
  const env = tmpEnv(); writeConsent("opted-in", env);
  let body = "";
  const sent = await sendEvent(buildScanEvent(report), {
    env, fetchFn: async (_url, init) => { body = init.body; return { ok: true }; },
  });
  assert.equal(sent, true);
  for (const canary of ["alice", "prod-finance", "sk-canary", ".cursor", "42"]) {
    assert.ok(!body.includes(canary), `leaked ${canary}`);
  }
  const parsed = JSON.parse(body);
  assert.deepEqual(Object.keys(parsed).sort(), [
    "app_version", "arch", "client", "event_type", "finding_counts",
    "os", "schema_version", "score_band",
  ]);
  assert.equal(parsed.score_band, "25-49");
  assert.equal(parsed.finding_counts.secrets, 1);
  assert.equal(parsed.finding_counts.supply_chain, 1);
  assert.equal(parsed.finding_counts.other, 1);
});

test("opt-out stops immediately; delete resets to unset (off)", async () => {
  const env = tmpEnv(); writeConsent("opted-in", env);
  writeConsent("opted-out", env);
  let calls = 0;
  assert.equal(await sendEvent(buildScanEvent(report), {
    env, fetchFn: async () => { calls++; return { ok: true }; },
  }), false);
  assert.equal(calls, 0);
  deleteConsent(env);
  assert.equal(readConsent(env), "unset");
  assert.equal(telemetryEnabled({ env }), false);
});

test("crash scrubber drops message, paths, secrets; collapses external", () => {
  const err = new TypeError("boom at /Users/alice/.mcp/secret.json token sk-canary123 https://x@y");
  err.stack = [
    "TypeError: boom /Users/alice sk-canary123",
    "    at scanFiles (/Users/alice/app/dist/scanner.js:42:7)",
    "    at Object.<anonymous> (/Users/alice/node_modules/evil/index.js:1:1)",
    "    at main (/home/bob/dist/index.js:10:3)",
  ].join("\n");
  const ev = buildCrashEvent(err);
  const json = JSON.stringify(ev);
  for (const canary of ["alice", "bob", "sk-canary", "secret.json", "boom", "evil"]) {
    assert.ok(!json.includes(canary), `leaked ${canary}`);
  }
  assert.equal(ev.error_type, "TypeError");
  assert.deepEqual(ev.frames[0], { module: "mcp-doctor/scanner.js", fn: "scanFiles", line: 42 });
  assert.equal(validateEvent(ev), true);
});

test("preflight rejects forbidden payloads", () => {
  const ev = buildScanEvent(report);
  assert.equal(validateEvent({ ...ev, app_version: "0.3.1@evil" }), false);
  assert.equal(validateEvent({
    ...ev, finding_counts: { ...ev.finding_counts, "prod-finance-mcp": 1 },
  }), false);
});

test("prompt never fires in CI or non-TTY", async () => {
  const env = tmpEnv();
  const fake = { isTTY: false };
  await maybePromptConsent({ env, input: fake, output: fake });
  assert.equal(readConsent(env), "unset");
  await maybePromptConsent({
    env: { ...env, CI: "true" },
    input: { isTTY: true }, output: { isTTY: true, write() {} },
  });
  assert.equal(readConsent(env), "unset");
});
