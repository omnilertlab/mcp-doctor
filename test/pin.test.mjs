import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fixConfigWithPins, resolveLatestVersion } from "../dist/features.js";
import { isPinnedPackage, packageNameOf, parseRunnerPackage } from "../dist/scanner.js";

const okFetch = (version, calls = []) => async (url) => {
  calls.push(String(url));
  return { ok: true, status: 200, json: async () => ({ version }) };
};
const cfg = (args, command = "npx") => ({ mcpServers: { s: { command, args } } });

test("pin: npx -y scoped package pinned to exact registry version", async () => {
  const calls = [];
  const r = await fixConfigWithPins(
    cfg(["-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]),
    { fetchFn: okFetch("2025.1.14", calls) });
  assert.deepEqual(r.config.mcpServers.s.args,
    ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/home/me/project"]);
  assert.ok(r.actions.some((a) => a.action.includes("pinned")));
  assert.deepEqual(r.manual, []);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].includes(encodeURIComponent("@modelcontextprotocol/server-filesystem")));
  assert.ok(calls[0].endsWith("/latest"));
});

test("pin: --package=<pkg> form is pinned in place", async () => {
  const r = await fixConfigWithPins(
    cfg(["-y", "--package=some-mcp-server", "some-mcp-server", "--port", "3000"]),
    { fetchFn: okFetch("1.2.3") });
  assert.deepEqual(r.config.mcpServers.s.args,
    ["-y", "--package=some-mcp-server@1.2.3", "some-mcp-server", "--port", "3000"]);
});

test("pin: @latest tag replaced with the exact version", async () => {
  const r = await fixConfigWithPins(cfg(["-y", "some-mcp-server@latest"]), { fetchFn: okFetch("2.0.1") });
  assert.deepEqual(r.config.mcpServers.s.args, ["-y", "some-mcp-server@2.0.1"]);
});

test("pin: registry failure leaves spec untouched and manual — never guessed", async () => {
  const r = await fixConfigWithPins(cfg(["-y", "some-mcp-server"]), {
    fetchFn: async () => { throw new Error("ECONNREFUSED"); },
  });
  assert.deepEqual(r.config.mcpServers.s.args, ["-y", "some-mcp-server"]);
  assert.ok(!r.actions.some((a) => a.action.includes("pinned")));
  assert.ok(r.manual.some((m) => m.action.includes("registry lookup failed") && m.action.includes("rather than guessing")));
});

test("pin: 404 and malformed registry responses leave spec untouched", async () => {
  const notFound = await fixConfigWithPins(cfg(["-y", "nope-pkg"]), {
    fetchFn: async () => ({ ok: false, status: 404, json: async () => ({}) }),
  });
  assert.deepEqual(notFound.config.mcpServers.s.args, ["-y", "nope-pkg"]);

  const malformed = await fixConfigWithPins(cfg(["-y", "some-pkg"]), {
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ version: "not-a-version" }) }),
  });
  assert.deepEqual(malformed.config.mcpServers.s.args, ["-y", "some-pkg"]);
  assert.ok(malformed.manual.length >= 1);
});

test("pin: already-pinned package triggers no registry lookup", async () => {
  const calls = [];
  const r = await fixConfigWithPins(cfg(["-y", "some-mcp-server@1.2.3"]), { fetchFn: okFetch("9.9.9", calls) });
  assert.deepEqual(r.config.mcpServers.s.args, ["-y", "some-mcp-server@1.2.3"]);
  assert.equal(calls.length, 0);
  assert.deepEqual(r.manual, []);
});

test("pin: uvx (PyPI) specs stay manual, no npm lookup", async () => {
  const calls = [];
  const r = await fixConfigWithPins(cfg(["mcp-server-fetch"], "uvx"), { fetchFn: okFetch("1.0.0", calls) });
  assert.equal(calls.length, 0);
  assert.deepEqual(r.config.mcpServers.s.args, ["mcp-server-fetch"]);
});

test("pin: local path specs are never looked up", async () => {
  const calls = [];
  const r = await fixConfigWithPins(cfg(["-y", "./local-server"]), { fetchFn: okFetch("1.0.0", calls) });
  assert.equal(calls.length, 0);
  assert.deepEqual(r.config.mcpServers.s.args, ["-y", "./local-server"]);
});

test("pin: same package in two servers is looked up once", async () => {
  const calls = [];
  const two = { mcpServers: {
    a: { command: "npx", args: ["-y", "some-mcp-server"] },
    b: { command: "bunx", args: ["--yes", "some-mcp-server"] },
  } };
  const r = await fixConfigWithPins(two, { fetchFn: okFetch("3.1.4", calls) });
  assert.equal(calls.length, 1);
  assert.deepEqual(r.config.mcpServers.a.args, ["-y", "some-mcp-server@3.1.4"]);
  assert.deepEqual(r.config.mcpServers.b.args, ["--yes", "some-mcp-server@3.1.4"]);
});

test("pin: resolveLatestVersion validates names and versions", async () => {
  let called = false;
  const fetchFn = async () => { called = true; return { ok: true, json: async () => ({ version: "1.0.0" }) }; };
  assert.equal(await resolveLatestVersion("../etc/passwd", { fetchFn }), null);
  assert.equal(await resolveLatestVersion("https://evil.example.com/x.tgz", { fetchFn }), null);
  assert.equal(called, false);
  assert.equal(await resolveLatestVersion("@scope/pkg", { fetchFn }), "1.0.0");
});

test("pin: runner-package parsing and pin detection units", () => {
  assert.deepEqual(parseRunnerPackage(["-y", "pkg", "/path"]), { pkg: "pkg", index: 1, autoYes: true, viaFlag: false });
  assert.equal(parseRunnerPackage(["--package=pkg", "cmd"]).pkg, "pkg");
  assert.equal(parseRunnerPackage(["-p", "pkg", "cmd"]).pkg, "pkg");
  assert.equal(parseRunnerPackage(["--registry", "https://r.example.com", "-y", "pkg"]).pkg, "pkg");
  assert.equal(parseRunnerPackage(["-y"]), null);
  assert.ok(isPinnedPackage("@scope/pkg@2025.1.14"));
  assert.ok(isPinnedPackage("pkg==1.2.3"));
  assert.ok(!isPinnedPackage("pkg@latest"));
  assert.ok(!isPinnedPackage("pkg@^1.2.3"));
  assert.ok(!isPinnedPackage("@scope/pkg"));
  assert.equal(packageNameOf("@scope/pkg@latest"), "@scope/pkg");
  assert.equal(packageNameOf("pkg@^1.0.0"), "pkg");
  assert.equal(packageNameOf("pkg==1.0.0"), "pkg");
});

test("pin: other autofixes still apply and pinning is idempotent", async () => {
  const bad = { mcpServers: { s: {
    command: "sudo",
    args: ["npx", "-y", "some-mcp-server", "--allow-all"],
    env: { API_KEY: "sk-" + "a".repeat(32) },
  } } };
  const once = await fixConfigWithPins(bad, { fetchFn: okFetch("1.2.3") });
  assert.equal(once.config.mcpServers.s.command, "npx");
  assert.ok(once.config.mcpServers.s.args.includes("some-mcp-server@1.2.3"));
  assert.ok(!once.config.mcpServers.s.args.includes("--allow-all"));
  assert.equal(once.config.mcpServers.s.env.API_KEY, "${API_KEY}");
  const twice = await fixConfigWithPins(once.config, { fetchFn: okFetch("9.9.9") });
  assert.deepEqual(twice.actions, []);
  assert.deepEqual(twice.config, once.config);
});

test("pin: CLI fix --no-pin --write keeps .bak and stays offline", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-doctor-fix-"));
  const file = join(dir, "mcp.json");
  const original = JSON.stringify({ mcpServers: { s: {
    command: "npx", args: ["-y", "some-mcp-server"],
    env: { API_KEY: "sk-" + "b".repeat(32) },
  } } });
  writeFileSync(file, original);
  const res = spawnSync(process.execPath, ["dist/index.js", "fix", "--no-pin", "--write", file],
    { encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  assert.ok(existsSync(`${file}.bak`), ".bak backup kept");
  assert.equal(readFileSync(`${file}.bak`, "utf8"), original);
  const written = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(written.mcpServers.s.env.API_KEY, "${API_KEY}");
  assert.deepEqual(written.mcpServers.s.args, ["-y", "some-mcp-server"], "no-pin leaves spec unpinned");
});
