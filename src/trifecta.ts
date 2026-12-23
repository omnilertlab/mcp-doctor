import type { Finding, McpServerConfig } from "./types.js";

/**
 * Lethal-trifecta analysis (Simon Willison's term): an agent setup is at
 * risk of data exfiltration via prompt injection when, across ALL configured
 * servers combined, it has
 *   1. access to private data,
 *   2. exposure to untrusted content, and
 *   3. a way to communicate externally.
 * Any two legs are usually manageable; all three together mean injected
 * instructions in untrusted content can read private data and send it out.
 *
 * Honest scope: capabilities are inferred statically from server names,
 * commands, args, declared tools and config descriptions. Servers are never
 * started and live tool lists are never fetched, so this is a heuristic
 * warning, not proof of exploitability — and a missing leg here does not
 * prove a setup is safe.
 */

export type TrifectaLeg = "private-data" | "untrusted-content" | "external-comms";

export interface ServerCapabilities {
  name: string;
  legs: TrifectaLeg[];
  shell: boolean;
}

export interface TrifectaAnalysis {
  /** Which enabled servers provide each leg. */
  legs: Record<TrifectaLeg, string[]>;
  capabilities: ServerCapabilities[];
  complete: boolean;
  findings: Finding[];
}

const PRIVATE = /(filesystem|file[-_ ]?system|postgres|postgresql|sqlite|mysql|mariadb|mongodb|mongo\b|redis|google[-_ ]?drive|gdrive|gmail|notion|obsidian|calendar|contacts|1password|keychain|vault|database|\bdb\b|email|mailbox|inbox|slack|github|gitlab|jira|linear|salesforce|hubspot|read[-_ ]?file|list[-_ ]?directory)/i;
const UNTRUSTED = /(fetch|browser|puppeteer|playwright|web[-_ ]?search|brave[-_ ]?search|tavily|exa\b|rss|news|reddit|twitter|youtube|web[-_ ]?page|scrape|crawl|gmail|email|mailbox|inbox|slack|github|gitlab|fetch[-_ ]?url|get[-_ ]?url)/i;
const EXTERNAL = /(shell|terminal|exec|command[-_ ]?runner|desktop[-_ ]?commander|fetch|http[-_ ]?request|webhook|curl|browser|puppeteer|playwright|gmail|send[-_ ]?email|email|slack|sendgrid|twilio|github|gitlab|post[-_ ]?message|send[-_ ]?message|create[-_ ]?(?:issue|pull[-_ ]?request|gist))/i;
const SHELL = /(shell|terminal|exec|command[-_ ]?runner|desktop[-_ ]?commander)/i;

/** Text a capability heuristic may look at: name, command, args, tools, description. Never env values (secrets). */
function haystack(name: string, cfg: McpServerConfig): string {
  return [
    name,
    cfg.command ?? "",
    ...(cfg.args ?? []),
    ...(cfg.tools ?? []),
    cfg.description ?? "",
    cfg.instructions ?? "",
  ].join(" ");
}

export function classifyServer(name: string, cfg: McpServerConfig): ServerCapabilities {
  const text = haystack(name, cfg);
  const shell = SHELL.test(text);
  const legs: TrifectaLeg[] = [];
  // A shell can read private files and curl data out, so it provides both
  // the private-data and external-comms legs on its own.
  if (PRIVATE.test(text) || shell) legs.push("private-data");
  if (UNTRUSTED.test(text)) legs.push("untrusted-content");
  if (EXTERNAL.test(text) || shell) legs.push("external-comms");
  return { name, legs, shell };
}

const LEG_LABEL: Record<TrifectaLeg, string> = {
  "private-data": "private data",
  "untrusted-content": "untrusted content",
  "external-comms": "external communication",
};

/**
 * Analyse a whole server map (one config, or all configs merged).
 * Disabled servers are excluded — they cannot be called by the agent.
 */
export function analyzeTrifecta(servers: Record<string, McpServerConfig>): TrifectaAnalysis {
  const capabilities = Object.entries(servers)
    .filter(([, cfg]) => !cfg.disabled)
    .map(([name, cfg]) => classifyServer(name, cfg));
  const legs: Record<TrifectaLeg, string[]> = {
    "private-data": [], "untrusted-content": [], "external-comms": [],
  };
  for (const cap of capabilities) {
    for (const leg of cap.legs) legs[leg].push(cap.name);
  }
  const present = (Object.keys(legs) as TrifectaLeg[]).filter((l) => legs[l].length > 0);
  const complete = present.length === 3;
  const findings: Finding[] = [];

  if (complete) {
    const shellInvolved = capabilities.some((c) => c.shell);
    const detail = present.map((l) => `${LEG_LABEL[l]}: ${legs[l].join(", ")}`).join(" · ");
    findings.push({
      rule: "lethal-trifecta",
      severity: shellInvolved ? "critical" : "high",
      server: "(cross-server)",
      message: `Lethal trifecta across your configured servers — ${detail}. Injected instructions in untrusted content could read private data and send it out. (Static heuristic from config names/tools; servers were not run.)`,
      fix: "Break one leg: remove or disable a server from one category, scope filesystem/database access to non-sensitive data, require per-call approval for sends, or split untrusted-content work into a separate agent/session with no private-data access.",
    });
  } else if (present.length === 2) {
    const missing = (Object.keys(legs) as TrifectaLeg[]).find((l) => legs[l].length === 0)!;
    const detail = present.map((l) => `${LEG_LABEL[l]}: ${legs[l].join(", ")}`).join(" · ");
    findings.push({
      rule: "trifecta-two-legs",
      severity: "info",
      server: "(cross-server)",
      message: `Two of three lethal-trifecta legs present (${detail}); no ${LEG_LABEL[missing]} leg detected. Adding one would complete the trifecta. (Static heuristic; servers were not run.)`,
      fix: "No action needed now — re-check before adding a server that supplies the missing leg.",
    });
  }

  return { legs, capabilities, complete, findings };
}
