import { existsSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
/** Well-known MCP config locations for Claude Desktop, Cursor, VS Code, Windsurf. */
export function knownConfigPaths(home = homedir(), os = platform()) {
    const paths = [];
    if (os === "darwin") {
        paths.push(join(home, "Library/Application Support/Claude/claude_desktop_config.json"));
        paths.push(join(home, "Library/Application Support/Code/User/mcp.json"));
    }
    else if (os === "win32") {
        const appData = process.env.APPDATA ?? join(home, "AppData/Roaming");
        paths.push(join(appData, "Claude/claude_desktop_config.json"));
        paths.push(join(appData, "Code/User/mcp.json"));
    }
    else {
        paths.push(join(home, ".config/Claude/claude_desktop_config.json"));
        paths.push(join(home, ".config/Code/User/mcp.json"));
    }
    paths.push(join(home, ".cursor/mcp.json"));
    paths.push(join(home, ".codeium/windsurf/mcp_config.json"));
    paths.push(join(home, ".claude.json"));
    // Project-local configs in the current directory.
    paths.push(join(process.cwd(), ".mcp.json"));
    paths.push(join(process.cwd(), ".cursor/mcp.json"));
    paths.push(join(process.cwd(), ".vscode/mcp.json"));
    return [...new Set(paths)];
}
export function discoverConfigs() {
    return knownConfigPaths().filter((p) => existsSync(p));
}
