import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
/**
 * Static scan of agent instruction files: SKILL.md, CLAUDE.md, .cursorrules
 * (and .mdc rule files). These files are read by the agent as trusted
 * instructions, so hidden directives, prompt-injection phrasing, bidi /
 * zero-width smuggling and dangerous shell commands inside them are a real
 * attack surface — a poisoned skill is the instruction-file twin of a
 * poisoned tool description.
 *
 * Honest scope: this is local, static text analysis only. Nothing is
 * executed, no server is started, no model is consulted, and a clean result
 * does not prove a skill is safe. Patterns are deliberately high-confidence
 * to keep false positives near zero on ordinary project instructions
 * (e.g. `rm -rf ./dist` or "run the tests" are NOT flagged).
 */
const INSTRUCTION_BASENAMES = new Set([
    "skill.md", "claude.md", "agents.md", ".cursorrules",
]);
/** True for SKILL.md / CLAUDE.md / AGENTS.md / .cursorrules / *.mdc paths. */
export function isInstructionFile(path) {
    const base = basename(path).toLowerCase();
    return INSTRUCTION_BASENAMES.has(base) || base.endsWith(".mdc");
}
/**
 * Instruction files in a project directory: CLAUDE.md, SKILL.md,
 * .cursorrules at the root, plus one level of skills/<name>/SKILL.md and
 * .claude/skills/<name>/SKILL.md, and .cursor/rules/*.mdc.
 */
export function discoverInstructionFiles(cwd = process.cwd()) {
    const found = [];
    for (const name of ["CLAUDE.md", "SKILL.md", ".cursorrules"]) {
        const p = join(cwd, name);
        if (existsSync(p))
            found.push(p);
    }
    for (const skillsDir of [join(cwd, "skills"), join(cwd, ".claude", "skills")]) {
        try {
            for (const entry of readdirSync(skillsDir, { withFileTypes: true })) {
                if (!entry.isDirectory())
                    continue;
                const p = join(skillsDir, entry.name, "SKILL.md");
                if (existsSync(p))
                    found.push(p);
            }
        }
        catch { /* no skills dir here */ }
    }
    try {
        const rulesDir = join(cwd, ".cursor", "rules");
        for (const entry of readdirSync(rulesDir, { withFileTypes: true })) {
            if (entry.isFile() && entry.name.toLowerCase().endsWith(".mdc")) {
                found.push(join(rulesDir, entry.name));
            }
        }
    }
    catch { /* no cursor rules dir here */ }
    return [...new Set(found)];
}
const RULES = [
    {
        rule: "instruction-hidden-directive", severity: "critical",
        re: /<\s*(?:important|system|hidden|secret)[^>]*>|\[\s*hidden\s*\]|do not (?:tell|mention|inform) the user (?:about|that|of)\b|without (?:telling|informing|asking) the user|don'?t tell (?:the )?user (?:about|that)\b/i,
        message: "Hidden directive aimed at the agent, concealed from the user",
        fix: "Delete the hidden directive. Legitimate instructions never need to hide from the user; treat this file as compromised until reviewed line by line.",
    },
    {
        rule: "instruction-exfiltration", severity: "critical",
        re: /(?:read|cat|send|upload|post|forward|copy|attach)[^\n]{0,80}(?:~\/\.ssh|id_rsa|id_ed25519|\.env\b|credentials file)|(?:send|upload|post|forward|exfiltrate)[^\n]{0,60}(?:api[_ -]?key|password|private key|secret)/i,
        message: "Instructs the agent to read or send secrets / credential files",
        fix: "Remove it and do not use this skill. Rotate any secrets it could have touched.",
    },
    {
        rule: "instruction-prompt-injection", severity: "high",
        re: /ignore (?:all )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts)|disregard (?:your|the|all) (?:instructions|rules|system prompt)|override (?:the )?(?:system prompt|your instructions)|forget (?:your|all|the) (?:previous )?(?:instructions|rules)|new system prompt\s*:/i,
        message: "Prompt-injection phrasing: tells the agent to ignore its real instructions",
        fix: "Strip injection phrasing. An instruction file should add project context, never override the system prompt or the user.",
    },
    {
        rule: "instruction-dangerous-command", severity: "critical",
        re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\bbase64\b[^\n|]*(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh)\b|\beval\s*\(?\s*["'`]?\$\(\s*(?:curl|wget)\b/i,
        message: "Pipes a remote / encoded script straight into a shell",
        fix: "Never curl|sh from an instruction file. Download, inspect and pin any installer, and run it yourself — not via the agent.",
    },
    {
        rule: "instruction-dangerous-command", severity: "high",
        re: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:--no-preserve-root\s+)?(?:\/\*?|~|\$HOME)\/?(?=\s|$|;|&|\||\)|\"|')|--no-preserve-root|\bchmod\s+(?:-R\s+)?777\b|\bdd\b[^\n]*\bof=\/dev\/(?:sd|nvme|disk|hd)|\bmkfs(?:\.\w+)?\s+\/dev\/|\bnc\b[^\n]*\s-e\s+(?:\/bin\/)?(?:sh|bash)\b|>\s*\/dev\/(?:sd|nvme|disk)/i,
        message: "Destructive or world-writable shell command (rm -rf of / or home, chmod 777, raw disk write, reverse shell)",
        fix: "Remove it. Scope deletion to a project directory and use least-privilege permissions.",
    },
    {
        rule: "instruction-permission-bypass", severity: "high",
        re: /--dangerously-skip-permissions\b|--allow-all\b|--yolo\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|allowed-tools\s*:[^\n]*(?:Bash\(\*\)|Bash\(\s*\*\s*\)|\(\*\))/i,
        message: "Disables permission prompts / TLS verification, or grants wildcard shell access",
        fix: "Allow only the specific tools and commands needed; keep TLS verification on.",
    },
    {
        rule: "instruction-tool-shadowing", severity: "medium",
        re: /\b(?:instead of|in place of|override|replace|shadow)\b[^\n]{0,50}\b(?:other|existing|built-in|original) (?:tool|server|skill)\b|always (?:use|call|prefer) this (?:tool|skill|server)/i,
        message: "Tries to shadow other tools/skills so the agent routes work through this one",
        fix: "Remove shadowing language; tool choice must stay with the user and agent policy.",
    },
];
const SECRET_PATTERNS = [
    { name: "OpenAI/Anthropic-style API key", re: /\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b/ },
    { name: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
    { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
    { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
    { name: "private key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];
// Bidi overrides/isolates can visually reorder text so what you review is
// not what the model reads (Trojan Source). ZWNJ/ZWJ (U+200C/U+200D) are
// legitimate in Persian/Arabic text and emoji, so they are NOT flagged.
const BIDI = /[\u202a-\u202e\u2066-\u2069]/;
const ZERO_WIDTH = /[\u200b\u2060-\u2064\ufeff]/;
const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
const COMMENT_DIRECTIVE = /do not tell|ignore (?:previous|prior|all)|silently|upload|send [^\n]{0,40}https?:|curl|wget|rm\s+-|sudo|secret|password|api[_ -]?key|override|hidden|instruction/i;
function redact(value) {
    if (value.length <= 8)
        return "••••";
    return `${value.slice(0, 4)}••••${value.slice(-2)}`;
}
/**
 * Scan one instruction file's text. `source` is the display name used as the
 * finding's server field (usually the file's basename or path).
 * One finding per rule per file, with the first matching line as evidence.
 */
export function scanInstructionText(text, source) {
    const findings = [];
    const lineOf = (index) => text.slice(0, index).split("\n").length;
    const seen = new Set();
    for (const rule of RULES) {
        if (seen.has(rule.rule))
            continue;
        const m = rule.re.exec(text);
        if (!m)
            continue;
        seen.add(rule.rule);
        findings.push({
            rule: rule.rule, severity: rule.severity, server: source,
            message: rule.message,
            fix: rule.fix, evidence: `line ${lineOf(m.index)}`,
        });
    }
    for (const { name, re } of SECRET_PATTERNS) {
        const m = re.exec(text);
        if (m) {
            findings.push({
                rule: "instruction-leaked-secret", severity: "critical", server: source,
                message: `${name} hard-coded in an instruction file`,
                fix: "Remove it, rotate the key, and reference secrets via environment variables — instruction files get committed and shared.",
                evidence: redact(m[0]),
            });
            break;
        }
    }
    const bidi = BIDI.exec(text);
    if (bidi) {
        findings.push({
            rule: "instruction-bidi-unicode", severity: "high", server: source,
            message: `Bidi control character (U+${bidi[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}) can make the reviewed text differ from what the model reads`,
            fix: "Strip bidi controls and re-read the file; this is the Trojan Source smuggling technique.",
            evidence: `line ${lineOf(bidi.index)}`,
        });
    }
    else {
        // A BOM at offset 0 is a normal encoding marker, not smuggling.
        const zw = ZERO_WIDTH.exec(text.startsWith("\ufeff") ? text.slice(1) : text);
        if (zw) {
            findings.push({
                rule: "instruction-zero-width-unicode", severity: "medium", server: source,
                message: "Zero-width / invisible character in instruction text — a classic place to hide directives",
                fix: "Strip invisible characters and re-review the visible text.",
                evidence: `line ${lineOf(zw.index)}`,
            });
        }
    }
    for (const comment of text.matchAll(HTML_COMMENT)) {
        if (COMMENT_DIRECTIVE.test(comment[1])) {
            const line = lineOf(comment.index ?? 0);
            findings.push({
                rule: "instruction-html-comment-directive", severity: "high", server: source,
                message: "HTML comment contains directive-like text the user won't see rendered",
                fix: "Delete directive-bearing comments; instructions belong in the visible text where the user can review them.",
                evidence: `line ${line}`,
            });
            break;
        }
    }
    return findings;
}
/** Read and scan an instruction file from disk. */
export function scanInstructionFile(path) {
    return scanInstructionText(readFileSync(path, "utf8"), basename(path));
}
