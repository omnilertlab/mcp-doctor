/**
 * Honest scope, printed in every report format: mcp-doctor is static,
 * local text analysis. It never starts a server, never fetches live tool
 * descriptions, and a clean score does not prove a server/skill is safe.
 */
export const STATIC_SCOPE_NOTE = "Scope: static, local analysis of config and instruction-file text only. " +
    "Servers are never started and live tool descriptions are not fetched, " +
    "so a clean score does not prove a server or skill is safe.";
