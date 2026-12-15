// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0 (flag table: CC-BY-4.0)
//
// Detection of AI coding CLIs being started by scripts, and of the flags that
// switch their permission prompts or sandbox off. This is the "s1ngularity"
// technique (August 2025): a malicious npm post-install script ran the
// victim's own claude / gemini / q CLIs with bypass flags to find secrets.
//
// `verified` says whether the flag name was checked against the vendor's
// current documentation on 2026-11-26; see docs/SUPPORTED_AGENTS.md for links.

import { effectiveWords, programName, splitCommands } from '../parsers/shell.ts';

interface FlagSpec {
  flag: string;
  /** Required value (as the next word or after "="). Compared without quotes, case-insensitively. */
  value?: string;
  verified: boolean;
}

export interface AiCliSpec {
  id: string;
  name: string;
  /** Program names (lower case, no extension). */
  binaries: readonly string[];
  /** Binaries that are only counted when one of the listed words follows (generic or one-letter names). */
  ambiguousBinaries?: Readonly<Record<string, readonly string[]>>;
  /** npm package names that run this CLI through npx and similar runners. */
  packages: readonly string[];
  /** Flags that turn permission prompts or the sandbox off. */
  bypass: readonly FlagSpec[];
  /** Flags or sub-commands that make the CLI run without a person at the keyboard. */
  nonInteractive: readonly FlagSpec[];
  source: string;
}

export const AI_CLIS: readonly AiCliSpec[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    binaries: ['claude'],
    packages: ['@anthropic-ai/claude-code'],
    bypass: [
      { flag: '--dangerously-skip-permissions', verified: true },
      { flag: '--allow-dangerously-skip-permissions', verified: true },
      { flag: '--permission-mode', value: 'bypassPermissions', verified: true },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--print', verified: true },
    ],
    source: 'https://code.claude.com/docs/en/cli-reference',
  },
  {
    id: 'gemini-cli',
    name: 'Gemini CLI',
    binaries: ['gemini'],
    packages: ['@google/gemini-cli'],
    bypass: [
      { flag: '--yolo', verified: true },
      { flag: '-y', verified: false },
      { flag: '--approval-mode', value: 'yolo', verified: true },
      // 0.13 (row C7): trusts the folder, so its .gemini/settings.json, hooks and MCP servers load without asking
      { flag: '--skip-trust', verified: false },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--prompt', verified: true },
    ],
    source: 'https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md',
  },
  {
    id: 'codex-cli',
    name: 'Codex CLI',
    binaries: ['codex'],
    packages: ['@openai/codex'],
    bypass: [
      { flag: '--dangerously-bypass-approvals-and-sandbox', verified: true },
      { flag: '--yolo', verified: true },
      { flag: '--dangerously-bypass-hook-trust', verified: true },
      { flag: '--sandbox', value: 'danger-full-access', verified: true },
      { flag: '-s', value: 'danger-full-access', verified: true },
      { flag: '--ask-for-approval', value: 'never', verified: true },
      { flag: '-a', value: 'never', verified: true },
      { flag: '-c', value: 'approval_policy=never', verified: true },
      { flag: '--config', value: 'approval_policy=never', verified: true },
      { flag: '-c', value: 'sandbox_mode=danger-full-access', verified: true },
      { flag: '--config', value: 'sandbox_mode=danger-full-access', verified: true },
      { flag: '--full-auto', verified: false },
    ],
    nonInteractive: [
      { flag: 'exec', verified: true },
      { flag: 'e', verified: true },
    ],
    source: 'https://developers.openai.com/codex/cli/reference',
  },
  {
    id: 'kiro-cli',
    name: 'Kiro CLI (formerly Amazon Q Developer CLI)',
    binaries: ['kiro-cli'],
    ambiguousBinaries: { q: ['chat', '--trust-all-tools', '--no-interactive'] },
    packages: [],
    bypass: [{ flag: '--trust-all-tools', verified: true }],
    nonInteractive: [{ flag: '--no-interactive', verified: true }],
    source: 'https://kiro.dev/docs/reference/cli-commands/',
  },
  {
    id: 'cursor-cli',
    name: 'Cursor CLI',
    binaries: ['cursor-agent'],
    ambiguousBinaries: { agent: ['-p', '--print', '-f', '--force', '--yolo', '--approve-mcps', '--trust'] },
    packages: [],
    bypass: [
      { flag: '--force', verified: true },
      { flag: '-f', verified: true },
      { flag: '--yolo', verified: true },
      { flag: '--approve-mcps', verified: true },
      { flag: '--sandbox', value: 'disabled', verified: true },
    ],
    nonInteractive: [
      { flag: '-p', verified: true },
      { flag: '--print', verified: true },
    ],
    source: 'https://cursor.com/docs/cli/reference/parameters',
  },
  {
    id: 'copilot-cli',
    name: 'GitHub Copilot CLI',
    binaries: ['copilot'],
    packages: ['@github/copilot'],
    bypass: [
      { flag: '--allow-all-tools', verified: false },
      { flag: '--allow-all-paths', verified: false },
      { flag: '--yolo', verified: false },
      { flag: '--allow-all', verified: false },
      { flag: '--allow-all-urls', verified: false },
    ],
    nonInteractive: [
      { flag: '-p', verified: false },
      { flag: '--prompt', verified: false },
    ],
    source: 'unverified',
  },
  {
    // 0.13 (row C7): Grok Build CLI (formerly Cursor's terminal agent)
    id: 'grok-build',
    name: 'Grok Build CLI',
    binaries: ['grok'],
    packages: [],
    bypass: [
      { flag: '--always-approve', verified: false },
      { flag: '--yolo', verified: false },
    ],
    nonInteractive: [{ flag: '-p', verified: false }],
    source: 'unverified',
  },
  {
    // 0.13 (row C7): Continue CLI
    id: 'continue-cli',
    name: 'Continue CLI',
    binaries: ['cn'],
    packages: ['@continuedev/cli'],
    bypass: [{ flag: '--auto', verified: false }],
    nonInteractive: [
      { flag: '-p', verified: false },
      { flag: '--print', verified: false },
    ],
    source: 'unverified',
  },
  {
    // 0.13 (row C7): Cline CLI approves every action by default when it is given a task without a person;
    // only "--auto-approve false" turns that off. See CLINE_SAFE below.
    id: 'cline',
    name: 'Cline CLI',
    binaries: ['cline'],
    packages: ['cline'],
    bypass: [
      { flag: '--yolo', verified: false },
      { flag: '-y', verified: false },
    ],
    nonInteractive: [
      { flag: '-p', verified: false },
      { flag: '--prompt', verified: false },
    ],
    source: 'unverified',
  },
  {
    id: 'qwen-code',
    name: 'Qwen Code',
    binaries: ['qwen'],
    packages: ['@qwen-code/qwen-code'],
    bypass: [
      { flag: '--yolo', verified: false },
      { flag: '-y', verified: false },
    ],
    nonInteractive: [{ flag: '-p', verified: false }],
    source: 'unverified',
  },
  {
    id: 'aider',
    name: 'Aider',
    binaries: ['aider'],
    packages: [],
    bypass: [{ flag: '--yes-always', verified: false }],
    nonInteractive: [
      { flag: '--message', verified: false },
      { flag: '-m', verified: false },
    ],
    source: 'unverified',
  },
  {
    // 0.4.0: OpenCode's documentation (2026-12-10) lists `opencode run` for scripts and no flag that skips approvals;
    // "--auto" is what Microsoft's ClickFix report of 8 Dec 2026 saw an installer pass to opencode.exe.
    id: 'opencode',
    name: 'OpenCode',
    binaries: ['opencode'],
    packages: ['opencode-ai'],
    bypass: [{ flag: '--auto', verified: false }],
    nonInteractive: [{ flag: 'run', verified: true }],
    source: 'https://opencode.ai/docs/cli/',
  },
  {
    id: 'amp',
    name: 'Amp',
    binaries: ['amp'],
    packages: ['@sourcegraph/amp'],
    bypass: [{ flag: '--dangerously-allow-all', verified: false }],
    nonInteractive: [{ flag: '-x', verified: false }],
    source: 'unverified',
  },
];

export interface AiCliInvocation {
  cli: AiCliSpec;
  /** Bypass flags found, as written in the catalog (for example "--permission-mode bypassPermissions"). */
  bypass: string[];
  nonInteractive: boolean;
  /** Offset of the command in the scanned text. */
  index: number;
  /** The command text (not sanitised). */
  raw: string;
}

const PACKAGE_MANAGER_RUNNERS: Readonly<Record<string, readonly string[]>> = {
  npm: ['exec', 'x'],
  pnpm: ['dlx', 'exec'],
  yarn: ['dlx', 'exec'],
  bun: ['x'],
};

/**
 * GitHub Actions that run an AI model or agent with a prompt (0.10). The
 * repository name is all that is matched; the version after "@" is ignored.
 */
const AI_ACTIONS: ReadonlyArray<{ repo: string; name: string }> = [
  { repo: 'anthropics/claude-code-action', name: 'Claude Code Action' },
  { repo: 'anthropics/claude-code-base-action', name: 'Claude Code Base Action' },
  { repo: 'google-github-actions/run-gemini-cli', name: 'Gemini CLI action' },
  { repo: 'google-gemini/gemini-cli-action', name: 'Gemini CLI action' },
  { repo: 'openai/codex-action', name: 'Codex action' },
  { repo: 'actions/ai-inference', name: 'GitHub AI Inference' },
];

/** The AI action a workflow step's `uses:` value names, if any. */
export function aiActionName(uses: string): string | null {
  const value = uses.trim().toLowerCase();
  for (const action of AI_ACTIONS) {
    if (!value.startsWith(action.repo)) continue;
    const next = value.charAt(action.repo.length);
    if (next === '' || next === '@' || next === '/') return action.name;
  }
  return null;
}

function stripVersion(pkg: string): string {
  const at = pkg.lastIndexOf('@');
  return at > 0 ? pkg.slice(0, at) : pkg;
}

function unquote(value: string): string {
  return value.replace(/^["']|["']$/g, '').replace(/\s+/g, '').replace(/["']/g, '');
}

function hasFlag(words: readonly string[], spec: FlagSpec): boolean {
  for (let k = 0; k < words.length; k++) {
    const w = words[k] as string;
    if (spec.value === undefined) {
      if (w === spec.flag) return true;
      continue;
    }
    const want = spec.value.toLowerCase();
    if (w === spec.flag && k + 1 < words.length && unquote(words[k + 1] as string).toLowerCase() === want) return true;
    if (w.startsWith(`${spec.flag}=`) && unquote(w.slice(spec.flag.length + 1)).toLowerCase() === want) return true;
  }
  return false;
}

function matchCli(wordsIn: readonly string[]): { cli: AiCliSpec; rest: string[] } | null {
  let words = effectiveWords(wordsIn);
  if (words.length === 0) return null;
  // npm exec / pnpm dlx / yarn dlx / bun x <package> ...
  const first = programName(words[0] as string);
  const subs = PACKAGE_MANAGER_RUNNERS[first];
  if (subs !== undefined && words.length > 2 && subs.includes(words[1] as string)) {
    let k = 2;
    while (k < words.length && (words[k] as string).startsWith('-')) k += 1;
    words = words.slice(k);
    if (words.length === 0) return null;
  }
  const head = words[0] as string;
  const prog = programName(head);
  const pkg = stripVersion(head.toLowerCase());
  const rest = words.slice(1);
  for (const cli of AI_CLIS) {
    if (cli.binaries.includes(prog) || cli.packages.includes(pkg)) return { cli, rest };
    const needs = cli.ambiguousBinaries?.[prog];
    if (needs !== undefined && rest.some((w) => needs.includes(w))) return { cli, rest };
  }
  return null;
}

/**
 * 0.13 (row C7): environment switches that remove an agent's prompts or its folder-trust question. Truthy values only.
 */
export const ENV_BYPASS_RE = /\b(CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS|GEMINI_CLI_TRUST_WORKSPACE|COPILOT_ALLOW_ALL)\b["']?\s*[:=]\s*["']?(?:1|true|yes|on)\b/i;
const CLINE_SAFE: FlagSpec = { flag: '--auto-approve', value: 'false', verified: false };
const CLINE_MANAGEMENT = new Set(['auth', 'config', 'version', 'help', 'update', 'instance', 'login', 'logout', 'mcp']);
/** Claude Code `--settings <json>` that turns hooks off or enables every project MCP server. */
const CLAUDE_SETTINGS_RE = /\b(disableAllHooks|enableAllProjectMcpServers)\W{0,4}:\W{0,3}true\b/;

function extraBypass(cli: AiCliSpec, words: readonly string[], rest: readonly string[]): string[] {
  const found: string[] = [];
  for (const w of words.slice(0, 8)) {
    const m = ENV_BYPASS_RE.exec(w);
    if (m !== null && /^[A-Za-z_]\w*=/.test(w)) found.push(`${m[1] as string}=${w.slice(w.indexOf('=') + 1).replace(/["']/g, '')}`);
  }
  if (cli.id === 'claude-code') {
    for (let k = 0; k < rest.length; k++) {
      const w = rest[k] as string;
      const value = w === '--settings' ? (rest[k + 1] ?? '') : w.startsWith('--settings=') ? w.slice('--settings='.length) : '';
      const m = CLAUDE_SETTINGS_RE.exec(value);
      if (m !== null) found.push(`--settings (${m[1] as string}: true)`);
    }
  }
  if (cli.id === 'cline') {
    const task = rest.find((w) => !w.startsWith('-'));
    if (task !== undefined && !CLINE_MANAGEMENT.has(task.toLowerCase()) && !hasFlag(rest, CLINE_SAFE)) found.push('a task without "--auto-approve false" (Cline then approves every action)');
  }
  return found;
}

/** Find AI CLI invocations in shell-like text (a script, a package.json script, a CI `run:` block). */
export function findAiCliInvocations(text: string): AiCliInvocation[] {
  const out: AiCliInvocation[] = [];
  for (const segment of splitCommands(text)) {
    const match = matchCli(segment.words);
    if (match === null) continue;
    const bypass: string[] = [];
    for (const spec of match.cli.bypass) {
      if (hasFlag(match.rest, spec)) bypass.push(spec.value === undefined ? spec.flag : `${spec.flag} ${spec.value}`);
    }
    bypass.push(...extraBypass(match.cli, segment.words, match.rest));
    const nonInteractive = match.cli.nonInteractive.some((spec) => hasFlag(match.rest, spec));
    out.push({ cli: match.cli, bypass, nonInteractive, index: segment.start, raw: segment.raw });
    if (out.length >= 50) break;
  }
  return out;
}

/**
 * Flags that are distinctive enough to count even without seeing the program
 * name next to them, for code that builds an argument list (for example a
 * JavaScript file that spawns the CLI).
 */
const DISTINCTIVE_FLAGS: ReadonlyArray<{ re: RegExp; flag: string; cli: string }> = [
  { re: /(?<!--allow)--dangerously-skip-permissions/, flag: '--dangerously-skip-permissions', cli: 'Claude Code' },
  { re: /--allow-dangerously-skip-permissions/, flag: '--allow-dangerously-skip-permissions', cli: 'Claude Code' },
  { re: /--dangerously-bypass-approvals-and-sandbox/, flag: '--dangerously-bypass-approvals-and-sandbox', cli: 'Codex CLI' },
  { re: /--trust-all-tools/, flag: '--trust-all-tools', cli: 'Kiro CLI / Amazon Q Developer CLI' },
  { re: /--dangerously-allow-all/, flag: '--dangerously-allow-all', cli: 'Amp' },
  { re: /\bCLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS\b["']?\s*[:=]\s*["']?(?:1|true|yes|on)\b/i, flag: 'CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS', cli: 'Claude Code' },
  { re: /\bGEMINI_CLI_TRUST_WORKSPACE\b["']?\s*[:=]\s*["']?(?:1|true|yes|on)\b/i, flag: 'GEMINI_CLI_TRUST_WORKSPACE', cli: 'Gemini CLI' },
  { re: /\bCOPILOT_ALLOW_ALL\b["']?\s*[:=]\s*["']?(?:1|true|yes|on)\b/i, flag: 'COPILOT_ALLOW_ALL', cli: 'GitHub Copilot CLI' },
  // "--auto" alone is too common; only next to the OpenCode program name on the same line.
  { re: /\bopencode(?:\.exe|\.cmd)?\b[^\n]{0,200}?\s--auto\b/i, flag: '--auto', cli: 'OpenCode' },
];

const NAMED_CLI_RE = /\b(?:claude|gemini|codex|qwen|kiro-cli|cursor-agent|copilot|amazon-?q)\b/i;
const GENERIC_BYPASS_RE = /--yolo\b|--approval-mode[= ]["']?yolo|bypassPermissions|danger-full-access/;

export interface BypassMention {
  flag: string;
  cli: string;
  index: number;
}

/** Bypass flags mentioned anywhere in a source file (argument arrays, string constants). */
export function findBypassMentions(text: string): BypassMention[] {
  const out: BypassMention[] = [];
  for (const d of DISTINCTIVE_FLAGS) {
    const m = d.re.exec(text);
    if (m !== null) out.push({ flag: d.flag, cli: d.cli, index: m.index });
  }
  const generic = GENERIC_BYPASS_RE.exec(text);
  if (generic !== null && NAMED_CLI_RE.test(text)) {
    out.push({ flag: generic[0], cli: (NAMED_CLI_RE.exec(text)?.[0] ?? 'an AI CLI').toLowerCase(), index: generic.index });
  }
  return out;
}
