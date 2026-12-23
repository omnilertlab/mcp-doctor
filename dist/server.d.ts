export declare const SERVER_INFO: {
    name: string;
    version: string;
};
export declare const PROTOCOL_VERSION = "2024-11-05";
export declare const TOOLS: readonly [{
    readonly name: "scan";
    readonly description: "Static, local scan of MCP client configs (and SKILL.md/CLAUDE.md/.cursorrules instruction files) for leaked secrets, dangerous tools, possible tool poisoning/prompt injection in config-declared description text, cross-server lethal-trifecta risk, dead servers, unpinned packages and schema drift. Servers are never started and live tool descriptions are not fetched, so a clean score does not prove a server is safe. Returns the full report with redacted evidence and fixes.";
    readonly inputSchema: {
        readonly type: "object";
        readonly properties: {
            readonly paths: {
                readonly type: "array";
                readonly items: {
                    readonly type: "string";
                };
                readonly description: "MCP config file paths to scan; SKILL.md / CLAUDE.md / .cursorrules instruction files are also accepted and scanned as text. Omit to auto-discover Claude Desktop, Cursor, VS Code and Windsurf configs.";
            };
            readonly config: {
                readonly type: "object";
                readonly description: "Inline MCP config object (mcpServers/servers shape) to scan instead of files.";
            };
            readonly check_network: {
                readonly type: "boolean";
                readonly description: "Probe remote http servers for reachability.";
            };
            readonly lock_path: {
                readonly type: "string";
                readonly description: "Path to an mcp-lock baseline JSON for schema-drift detection.";
            };
        };
        readonly additionalProperties: false;
    };
    readonly annotations: {
        readonly readOnlyHint: true;
        readonly destructiveHint: false;
        readonly openWorldHint: false;
    };
}, {
    readonly name: "fix";
    readonly description: "Return a safely auto-fixed copy of an MCP config (secrets moved to ${VAR} references, sudo/blanket flags removed, broad filesystem paths scoped, http upgraded to https) plus the action list and score before/after. Read-only and offline: never writes files, never returns a secret, and unpinned packages are reported as manual (the CLI fix command can auto-pin them via the npm registry). Pass config inline.";
    readonly inputSchema: {
        readonly type: "object";
        readonly properties: {
            readonly paths: {
                readonly type: "array";
                readonly items: {
                    readonly type: "string";
                };
                readonly description: "MCP config file paths to scan; SKILL.md / CLAUDE.md / .cursorrules instruction files are also accepted and scanned as text. Omit to auto-discover Claude Desktop, Cursor, VS Code and Windsurf configs.";
            };
            readonly config: {
                readonly type: "object";
                readonly description: "Inline MCP config object (mcpServers/servers shape) to scan instead of files.";
            };
            readonly check_network: {
                readonly type: "boolean";
                readonly description: "Probe remote http servers for reachability.";
            };
            readonly lock_path: {
                readonly type: "string";
                readonly description: "Path to an mcp-lock baseline JSON for schema-drift detection.";
            };
        };
        readonly additionalProperties: false;
    };
    readonly annotations: {
        readonly readOnlyHint: true;
        readonly destructiveHint: false;
        readonly openWorldHint: false;
    };
}, {
    readonly name: "explain";
    readonly description: "Explain one mcp-doctor rule: why it matters and how to fix it. Pass rule id, e.g. leaked-secret.";
    readonly inputSchema: {
        readonly type: "object";
        readonly properties: {
            readonly rule: {
                readonly type: "string";
            };
        };
        readonly required: readonly ["rule"];
        readonly additionalProperties: false;
    };
    readonly annotations: {
        readonly readOnlyHint: true;
        readonly destructiveHint: false;
        readonly openWorldHint: false;
    };
}, {
    readonly name: "score";
    readonly description: "Return only the 0-100 security score, grade (A-F) and finding counts for MCP client configs. Use for a quick health check.";
    readonly inputSchema: {
        readonly type: "object";
        readonly properties: {
            readonly paths: {
                readonly type: "array";
                readonly items: {
                    readonly type: "string";
                };
                readonly description: "MCP config file paths to scan; SKILL.md / CLAUDE.md / .cursorrules instruction files are also accepted and scanned as text. Omit to auto-discover Claude Desktop, Cursor, VS Code and Windsurf configs.";
            };
            readonly config: {
                readonly type: "object";
                readonly description: "Inline MCP config object (mcpServers/servers shape) to scan instead of files.";
            };
            readonly check_network: {
                readonly type: "boolean";
                readonly description: "Probe remote http servers for reachability.";
            };
            readonly lock_path: {
                readonly type: "string";
                readonly description: "Path to an mcp-lock baseline JSON for schema-drift detection.";
            };
        };
        readonly additionalProperties: false;
    };
    readonly annotations: {
        readonly readOnlyHint: true;
        readonly destructiveHint: false;
        readonly openWorldHint: false;
    };
}];
interface ToolArgs {
    paths?: unknown;
    config?: unknown;
    check_network?: unknown;
    lock_path?: unknown;
    rule?: unknown;
}
export declare function callTool(name: string, args?: ToolArgs): Promise<unknown>;
type JsonRpc = {
    jsonrpc?: string;
    id?: string | number | null;
    method?: string;
    params?: Record<string, unknown>;
};
export declare function handleMessage(msg: JsonRpc): Promise<Record<string, unknown> | null>;
/** MCP server over stdio (newline-delimited JSON-RPC). Logs, if any, go to stderr only. */
export declare function serve(): void;
export {};
