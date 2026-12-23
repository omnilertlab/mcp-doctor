import { STATIC_SCOPE_NOTE } from "./types.js";
import type { ScanReport, Severity } from "./types.js";

const ICON: Record<Severity, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "ℹ️ " };
const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function formatReport(report: ScanReport): string {
  const lines: string[] = [];
  lines.push("");
  lines.push("🩺 mcp-doctor — MCP config health check");
  const instructionCount = report.instructionFiles?.length ?? 0;
  lines.push(`   files: ${report.files.length} · servers: ${report.servers.length}${instructionCount ? ` · instruction files: ${instructionCount}` : ""}`);
  lines.push("");
  if (!report.findings.length) {
    lines.push("✅ No findings. Your MCP setup looks clean.");
  }
  for (const sev of ORDER) {
    for (const f of report.findings.filter((x) => x.severity === sev)) {
      lines.push(`${ICON[sev]} [${sev.toUpperCase()}] ${f.server} — ${f.message}${f.evidence ? ` (${f.evidence})` : ""}`);
      lines.push(`     fix: ${f.fix}`);
    }
  }
  lines.push("");
  lines.push(`Security score: ${report.score}/100  (grade ${report.grade})`);
  lines.push(`critical ${report.summary.critical} · high ${report.summary.high} · medium ${report.summary.medium} · low ${report.summary.low}`);
  lines.push("");
  lines.push(STATIC_SCOPE_NOTE);
  lines.push("");
  lines.push("Want this watched continuously — drift alerts when a server's tools change?");
  lines.push("mcp-lock Team Guard: https://github.com/omnilertlab/mcp-lock");
  lines.push("");
  return lines.join("\n");
}
