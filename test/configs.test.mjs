import assert from "node:assert/strict";
import test from "node:test";
import { knownConfigPaths } from "../dist/configs.js";
import { runnerName, scanServers } from "../dist/scanner.js";
import { fixConfig } from "../dist/features.js";

test("windows discovery: AppData Claude + VS Code, home Cursor/Windsurf/Claude Code", () => {
  const paths = knownConfigPaths("C:\\Users\\me", "win32", { APPDATA: "C:\\Users\\me\\AppData\\Roaming" }, "C:\\work\\proj");
  assert.ok(paths.includes("C:\\Users\\me\\AppData\\Roaming\\Claude\\claude_desktop_config.json"), paths.join("\n"));
  assert.ok(paths.includes("C:\\Users\\me\\AppData\\Roaming\\Code\\User\\mcp.json"));
  assert.ok(paths.includes("C:\\Users\\me\\.cursor\\mcp.json"));
  assert.ok(paths.includes("C:\\Users\\me\\.codeium\\windsurf\\mcp_config.json"));
  assert.ok(paths.includes("C:\\Users\\me\\.claude.json"));
  assert.ok(paths.includes("C:\\work\\proj\\.mcp.json"));
  assert.ok(paths.includes("C:\\work\\proj\\.vscode\\mcp.json"));
  assert.ok(paths.every((p) => !p.includes("/")), "win32 paths must use backslashes");
});

test("windows discovery: APPDATA unset falls back to ~/AppData/Roaming", () => {
  const paths = knownConfigPaths("C:\\Users\\me", "win32", {}, "C:\\work");
  assert.ok(paths.includes("C:\\Users\\me\\AppData\\Roaming\\Claude\\claude_desktop_config.json"), paths.join("\n"));
});

test("linux discovery: ~/.config Claude + VS Code, home Cursor/Windsurf", () => {
  const paths = knownConfigPaths("/home/me", "linux", {}, "/home/me/proj");
  assert.ok(paths.includes("/home/me/.config/Claude/claude_desktop_config.json"), paths.join("\n"));
  assert.ok(paths.includes("/home/me/.config/Code/User/mcp.json"));
  assert.ok(paths.includes("/home/me/.cursor/mcp.json"));
  assert.ok(paths.includes("/home/me/.codeium/windsurf/mcp_config.json"));
  assert.ok(paths.includes("/home/me/proj/.mcp.json"));
});

test("macos discovery: Library/Application Support Claude + VS Code", () => {
  const paths = knownConfigPaths("/Users/me", "darwin", {}, "/Users/me/proj");
  assert.ok(paths.includes("/Users/me/Library/Application Support/Claude/claude_desktop_config.json"), paths.join("\n"));
  assert.ok(paths.includes("/Users/me/Library/Application Support/Code/User/mcp.json"));
});

test("runnerName strips windows paths and executable suffixes", () => {
  assert.equal(runnerName("C:\\Program Files\\nodejs\\npx.cmd"), "npx");
  assert.equal(runnerName("npx.cmd"), "npx");
  assert.equal(runnerName("/usr/local/bin/uvx"), "uvx");
  assert.equal(runnerName("bunx.exe"), "bunx");
});

test("windows npx.cmd unpinned package is flagged; C:\\ filesystem root is critical", async () => {
  const rs = await scanServers({
    filesystem: { command: "C:\\Program Files\\nodejs\\npx.cmd", args: ["-y", "@modelcontextprotocol/server-filesystem", "C:\\"] },
  }, "t", { commandExists: () => true });
  const rules = rs.flatMap((r) => r.findings.map((f) => f.rule));
  assert.ok(rules.includes("unpinned-package"), rules.join(","));
  assert.equal(rs[0].findings.find((f) => f.rule === "filesystem-access").severity, "critical");
});

test("fix: windows runner pin advice + C:/ broad path scoped", () => {
  const result = fixConfig({
    mcpServers: {
      filesystem: { command: "npx.cmd", args: ["-y", "@modelcontextprotocol/server-filesystem", "C:/"] },
    },
  });
  assert.ok(result.manual.some((m) => m.action.includes("pin")), JSON.stringify(result));
  assert.ok(result.config.mcpServers.filesystem.args.includes("${workspaceFolder}"));
});
