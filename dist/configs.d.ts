/**
 * Well-known MCP config locations for Claude Desktop, Cursor, VS Code, Windsurf.
 *
 * Path joining follows the *target* OS (win32 paths get backslashes even when
 * this runs on Linux CI), and `env`/`cwd` are injectable so every platform's
 * discovery list is unit-testable from any host.
 */
export declare function knownConfigPaths(home?: string, os?: NodeJS.Platform, env?: Record<string, string | undefined>, cwd?: string): string[];
export declare function discoverConfigs(): string[];
