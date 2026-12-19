import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import test from "node:test";
import { callTool, handleMessage, TOOLS } from "../dist/server.js";

const bad = { mcpServers: { shell: { command: "sudo", args: ["npx", "-y", "mcp-shell-server"], env: { API_KEY: "sk-testtesttesttest1234" } } } };

test("tools/list exposes scan + score with schemas", async () => {
  const res = await handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.deepEqual(res.result.tools.map((t) => t.name), ["scan", "fix", "explain", "score"]);
  assert.equal(TOOLS[0].inputSchema.type, "object");
});

test("initialize + ping + unknown method", async () => {
  const init = await handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
  assert.equal(init.result.serverInfo.name, "mcp-doctor");
  assert.equal(init.result.protocolVersion, "2024-11-05");
  assert.deepEqual((await handleMessage({ jsonrpc: "2.0", id: 2, method: "ping" })).result, {});
  assert.equal((await handleMessage({ jsonrpc: "2.0", id: 3, method: "nope" })).error.code, -32601);
  assert.equal(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
});

test("scan tool: inline config, secrets redacted", async () => {
  const report = await callTool("scan", { config: bad });
  assert.ok(report.findings.some((f) => f.rule === "leaked-secret"));
  assert.ok(report.score < 100);
  assert.ok(!JSON.stringify(report).includes("sk-testtesttesttest1234"));
});

test("score tool: score/grade/summary only", async () => {
  const s = await callTool("score", { config: { mcpServers: { docs: { url: "https://mcp.example.com/mcp" } } } });
  assert.equal(s.score, 100); assert.equal(s.grade, "A"); assert.deepEqual(s.servers, ["docs"]);
  assert.equal(s.findings, undefined);
});

test("tools/call error is isError, unknown tool rejected", async () => {
  const res = await handleMessage({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "scan", arguments: { paths: ["/nope/mcp.json"] } } });
  assert.equal(res.result.isError, true);
  await assert.rejects(() => callTool("nope", {}), /Unknown tool/);
});

test("serve mode over stdio end-to-end", async () => {
  const child = spawn(process.execPath, ["dist/index.js", "serve"], { stdio: ["pipe", "pipe", "pipe"] });
  let buf = "";
  const lines = [];
  child.stdout.on("data", (d) => { buf += d; const parts = buf.split("\n"); buf = parts.pop(); lines.push(...parts.filter(Boolean)); });
  const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "score", arguments: { config: bad } } });
  const deadline = Date.now() + 5000;
  while (lines.length < 3 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
  child.stdin.end(); child.kill();
  assert.equal(lines.length, 3, lines.join("\n"));
  const msgs = lines.map((l) => JSON.parse(l));
  assert.equal(msgs[0].result.serverInfo.name, "mcp-doctor");
  assert.deepEqual(msgs[1].result.tools.map((t) => t.name), ["scan", "fix", "explain", "score"]);
  const score = JSON.parse(msgs[2].result.content[0].text);
  assert.ok(score.score < 100 && score.summary.critical >= 1);
});
