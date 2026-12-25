// Terminal UX: colors, spinner, progress steps and an animated score.
// Zero dependencies. Animation is opt-out and auto-disabled anywhere it
// would hurt: non-TTY (pipes/CI), NO_COLOR, TERM=dumb, CI, --no-animation.
import { STATIC_SCOPE_NOTE } from "./types.js";
import type { ScanReport, Severity } from "./types.js";

export interface UiOptions { animate: boolean; color: boolean }

export function uiOptions(argv: string[], stream: NodeJS.WriteStream = process.stdout): UiOptions {
  const tty = Boolean(stream.isTTY);
  const noColor = "NO_COLOR" in process.env || process.env.TERM === "dumb" || argv.includes("--no-color");
  const color = tty && !noColor;
  const animate = color && !process.env.CI && !process.env.MCP_DOCTOR_NO_ANIMATION
    && !argv.includes("--no-animation") && !argv.includes("--plain");
  return { animate, color };
}

const ESC = "\x1b[";
export const paint = (on: boolean) => ({
  bold: (s: string) => (on ? `${ESC}1m${s}${ESC}0m` : s),
  dim: (s: string) => (on ? `${ESC}2m${s}${ESC}0m` : s),
  green: (s: string) => (on ? `${ESC}32m${s}${ESC}0m` : s),
  red: (s: string) => (on ? `${ESC}31m${s}${ESC}0m` : s),
  yellow: (s: string) => (on ? `${ESC}33m${s}${ESC}0m` : s),
  cyan: (s: string) => (on ? `${ESC}36m${s}${ESC}0m` : s),
  magenta: (s: string) => (on ? `${ESC}35m${s}${ESC}0m` : s),
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/** Run `work` behind a spinner with staged labels; resolves with its result. */
export async function withSpinner<T>(ui: UiOptions, labels: string[], work: () => Promise<T>): Promise<T> {
  if (!ui.animate) return work();
  const c = paint(ui.color);
  const out = process.stdout;
  out.write(`${ESC}?25l`); // hide cursor
  let i = 0, stage = 0;
  const started = Date.now();
  const tick = () => {
    const label = labels[Math.min(stage, labels.length - 1)];
    out.write(`\r${ESC}2K  ${c.cyan(FRAMES[i++ % FRAMES.length])} ${label}`);
  };
  tick();
  const timer = setInterval(tick, 80);
  const stageTimer = setInterval(() => { stage++; }, 260);
  try {
    const result = await work();
    // Let the animation breathe briefly, never stall a fast scan >~700ms.
    const elapsed = Date.now() - started;
    if (elapsed < 650) await sleep(650 - elapsed);
    return result;
  } finally {
    clearInterval(timer); clearInterval(stageTimer);
    out.write(`\r${ESC}2K${ESC}?25h`);
  }
}

export function banner(ui: UiOptions, version: string): string {
  const c = paint(ui.color);
  return [
    "",
    `  ${c.bold(c.cyan("🩺 mcp-doctor"))} ${c.dim(`v${version}`)}  ${c.dim("— MCP config health check")}`,
    `  ${c.green("─╱╲─╱╲──")} ${c.dim("secrets · dangerous tools · dead servers · schema drift")}`,
    "",
  ].join("\n");
}

const ICON: Record<Severity, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "ℹ️ " };
const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function scoreBar(score: number, ui: UiOptions): string {
  const c = paint(ui.color);
  const width = 28, filled = Math.round((score / 100) * width);
  const bar = "█".repeat(filled) + "░".repeat(width - filled);
  const tint = score >= 80 ? c.green : score >= 50 ? c.yellow : c.red;
  return tint(bar);
}

/** Animated, colored report for interactive terminals. */
export async function printAnimatedReport(report: ScanReport, ui: UiOptions): Promise<void> {
  const c = paint(ui.color);
  const out = process.stdout;
  out.write(`  ${c.dim(`files: ${report.files.length} · servers: ${report.servers.length}`)}\n\n`);
  if (!report.findings.length) out.write(`  ${c.green("✅ No findings. Your MCP setup looks clean.")}\n`);
  for (const sev of ORDER) {
    for (const f of report.findings.filter((x) => x.severity === sev)) {
      const tag = sev === "critical" || sev === "high" ? c.red(`[${sev.toUpperCase()}]`)
        : sev === "medium" ? c.yellow(`[${sev.toUpperCase()}]`) : c.cyan(`[${sev.toUpperCase()}]`);
      out.write(`  ${ICON[sev]} ${tag} ${c.bold(f.server)} — ${f.message}${f.evidence ? c.dim(` (${f.evidence})`) : ""}\n`);
      out.write(`     ${c.dim("fix:")} ${f.fix}\n`);
      if (ui.animate) await sleep(45); // findings cascade in
    }
  }
  out.write("\n");
  // Animated count-up score with bar.
  if (ui.animate) {
    const steps = 24;
    for (let s = 0; s <= steps; s++) {
      const value = Math.round((report.score * s) / steps);
      out.write(`\r${ESC}2K  ${c.bold("Security score")}  ${scoreBar(value, ui)}  ${c.bold(`${value}/100`)}`);
      await sleep(28);
    }
    out.write(`  ${c.bold(`(grade ${report.grade})`)}\n`);
  } else {
    out.write(`  ${c.bold("Security score")}  ${scoreBar(report.score, ui)}  ${c.bold(`${report.score}/100 (grade ${report.grade})`)}\n`);
  }
  const s = report.summary;
  out.write(`  ${c.dim(`critical ${s.critical} · high ${s.high} · medium ${s.medium} · low ${s.low}`)}\n\n`);
  if (report.findings.length) {
    out.write(`  ${c.cyan("→")} Run ${c.bold("mcp-doctor fix")} to auto-repair the safe ones (dry-run first).\n`);
  }
  out.write(`  ${c.dim(STATIC_SCOPE_NOTE)}\n\n`);
  out.write(`  ${c.dim("Want drift alerts when a server's tools change? mcp-lock Team Guard: https://github.com/omnilertlab/mcp-lock")}\n\n`);
}
