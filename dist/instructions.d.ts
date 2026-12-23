import type { Finding } from "./types.js";
/** True for SKILL.md / CLAUDE.md / AGENTS.md / .cursorrules / *.mdc paths. */
export declare function isInstructionFile(path: string): boolean;
/**
 * Instruction files in a project directory: CLAUDE.md, SKILL.md,
 * .cursorrules at the root, plus one level of skills/<name>/SKILL.md and
 * .claude/skills/<name>/SKILL.md, and .cursor/rules/*.mdc.
 */
export declare function discoverInstructionFiles(cwd?: string): string[];
/**
 * Scan one instruction file's text. `source` is the display name used as the
 * finding's server field (usually the file's basename or path).
 * One finding per rule per file, with the first matching line as evidence.
 */
export declare function scanInstructionText(text: string, source: string): Finding[];
/** Read and scan an instruction file from disk. */
export declare function scanInstructionFile(path: string): Finding[];
