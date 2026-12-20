import { existsSync } from "node:fs";
import { homedir, platform } from "node:os";
import { posix, win32 } from "node:path";

/**
 * Well-known MCP config locations for Claude Desktop, Cursor, VS Code, Windsurf.
 *
 * Path joining follows the *target* OS (win32 paths get backslashes even when
 * this runs on Linux CI), and `env`/`cwd` are injectable so every platform's
 * discovery list is unit-testable from any host.
 */
export function knownConfigPaths(
  home = homedir(),
  os = platform(),
  env: Record<string, string | undefined> = process.env,
  cwd = process.cwd(),
): string[] {
  const join = os === "win32" ? win32.join : posix.join;
  const paths: string[] = [];
  if (os === "darwin") {
    paths.push(join(home, "Library/Application Support/Claude/claude_desktop_config.json"));
    paths.push(join(home, "Library/Application Support/Code/User/mcp.json"));
  } else if (os === "win32") {
    const appData = env.APPDATA ?? join(home, "AppData/Roaming");
    paths.push(join(appData, "Claude/claude_desktop_config.json"));
    paths.push(join(appData, "Code/User/mcp.json"));
  } else {
    paths.push(join(home, ".config/Claude/claude_desktop_config.json"));
    paths.push(join(home, ".config/Code/User/mcp.json"));
  }
  paths.push(join(home, ".cursor/mcp.json"));
  paths.push(join(home, ".codeium/windsurf/mcp_config.json"));
  paths.push(join(home, ".claude.json"));
  // Project-local configs in the current directory.
  paths.push(join(cwd, ".mcp.json"));
  paths.push(join(cwd, ".cursor/mcp.json"));
  paths.push(join(cwd, ".vscode/mcp.json"));
  return [...new Set(paths)];
}

export function discoverConfigs(): string[] {
  return knownConfigPaths().filter((p) => existsSync(p));
}
