// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Claude Code PreToolUse hook.
//
// Contract (https://code.claude.com/docs/en/hooks, read on 2026-11-26):
//  - Claude Code passes one JSON object on standard input with, among others,
//    hook_event_name, tool_name, tool_input and permission_mode.
//  - Exit 0 with JSON on standard output: the JSON is applied. For PreToolUse
//    the decision goes in hookSpecificOutput.permissionDecision
//    ("allow" | "deny" | "ask" | "defer") with permissionDecisionReason.
//    The top-level decision/reason fields are deprecated for this event.
//  - Exit 2: blocking error, the tool call is blocked and standard error is
//    shown to Claude.
//  - Any other exit code: NON-blocking error, the tool call proceeds. So every
//    "could not check" path for shell tools must end with exit 2, never 1.
//
// This hook never returns "allow": staying silent leaves the normal
// permission flow in place, so it can only add friction, never remove it.

import { MSG } from '../messages.ts';
import { type JsonObject, getObject, getString, getValue, isObject, parseJsonc } from '../parsers/json.ts';
import { EXIT } from '../product.ts';
import { checkPathRead, checkPathSearch, checkPathWrite, checkSchemaUrls, checkShellCommand, isInstructionPath } from '../rules/actions.ts';
import { getRule } from '../rules/catalog.ts';
import { PACKAGE_HINT_RE } from '../rules/packages.ts';
import { credentialTypes } from '../rules/mcp.ts';
import { checkCommand, checkUrl, findUrls, scanPhrases, scanUnicode } from '../rules/text.ts';
import type { RiskLevel } from '../types.ts';
import { evidence, sanitize } from '../util/text.ts';
import { checkEgress, type ProvenanceOptions } from './provenance.ts';

export const MAX_HOOK_INPUT_CHARS = 4 * 1024 * 1024;

export interface HookOptions {
  /** Allow the action when the check itself fails (default false: shell tools are blocked). */
  failOpen?: boolean;
  /** Decision for high and critical findings (default "deny"). */
  onHigh?: 'deny' | 'ask';
  /** Decision for medium findings (default "ask"). */
  onMedium?: 'ask' | 'allow';
  /** 0.16: where the session provenance guard keeps its state; without it the guard is off (unit tests). */
  provenance?: ProvenanceOptions;
}

interface HookFinding {
  ruleId: string;
  severity: RiskLevel;
  title: string;
  detail: string;
  fix: string;
  evidence?: string;
}

export interface HookDecision {
  decision: 'allow' | 'deny' | 'ask';
  reason: string;
  findings: HookFinding[];
}

export interface HookOutcome {
  exitCode: number;
  stdout: string;
  stderr: string;
  decision: 'allow' | 'deny' | 'ask';
}

const SHELL_TOOLS = new Set(['Bash', 'PowerShell']);
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const RANK: Readonly<Record<RiskLevel, number>> = { safe: 0, low: 1, medium: 2, high: 3, critical: 4 };

function finding(ruleId: string, extra: { severity?: RiskLevel | undefined; note?: string | undefined; evidence?: string | undefined } = {}): HookFinding {
  const rule = getRule(ruleId);
  const out: HookFinding = {
    ruleId,
    severity: extra.severity ?? rule.severity,
    title: rule.title,
    detail: extra.note !== undefined && extra.note !== '' ? `${rule.explanation} ${extra.note}` : rule.explanation,
    fix: rule.fix,
  };
  if (extra.evidence !== undefined && extra.evidence !== '') out.evidence = extra.evidence;
  return out;
}

function checkShell(command: string): HookFinding[] {
  const out: HookFinding[] = [];
  const danger = checkCommand(command);
  if (danger !== null) out.push(finding('act.command.dangerous', { severity: danger.severity, note: `Why: ${danger.reason}.`, evidence: evidence(command, 160) }));
  for (const hit of checkShellCommand(command)) out.push(finding(hit.ruleId, { note: hit.note, evidence: hit.evidence }));
  return out;
}

function writtenText(input: JsonObject): string {
  const parts: string[] = [];
  for (const key of ['content', 'new_string', 'new_source']) {
    const v = getString(input, key);
    if (v !== undefined) parts.push(v);
  }
  const edits = getValue(input, 'edits');
  if (Array.isArray(edits)) {
    for (const e of edits.slice(0, 200)) {
      const v = getString(e, 'new_string');
      if (v !== undefined) parts.push(v);
    }
  }
  return parts.join('\n');
}

function checkOutbound(text: string): HookFinding[] {
  const out: HookFinding[] = [];
  const types = credentialTypes(text.slice(0, 100_000), 'high');
  if (types.length > 0) out.push(finding('act.secret.outbound', { note: `It contains: ${types.join(', ')}.` }));
  return out;
}

function checkFetchedUrl(url: string): HookFinding[] {
  const risk = checkUrl(url);
  if (risk === null) return [];
  return [finding('act.url.risky', { severity: risk.severity, note: `Why: ${risk.reason}.`, evidence: evidence(url, 140) })];
}

/** Collect string values of a tool input (bounded) for secret and link checks. */
function inputStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length > 500) return;
  if (typeof value === 'string') out.push(value.slice(0, 20_000));
  else if (Array.isArray(value)) for (const v of value) inputStrings(v, out, depth + 1);
  else if (isObject(value)) for (const k of Object.keys(value)) inputStrings(value[k], out, depth + 1);
}

/** Argument names under which MCP servers take a shell command (desktop-commander, ssh, terminal servers). */
const SHELL_ARG_KEY = /^(?:command|commands|cmd|shell|shell_command|commandline|command_line|script|args|argv)$/i;
/** 0.14: tools that feed text into a running shell or interpreter ("interact_with_process" {pid, input}). */
const PROCESS_TOOL_RE = /process|terminal|shell|session|repl|exec|console/i;
const PROCESS_INPUT_KEY = /^(?:command|commands|cmd|shell|shell_command|commandline|command_line|script|args|argv|input|stdin|text|data|keys)$/i;
/** 0.14 (round-4 G2): argument names under which MCP file tools take a file or folder. */
const PATH_ARG_KEY = /^(?:path|paths|file|files|file_path|filepath|filename|file_name|source|source_path|destination|dest|target|target_path|directory|dir)$/i;
/** File tools that change what they point at (write_file, edit_block, move_file ...). */
const WRITE_TOOL_RE = /write|edit|create|move|copy|append|patch|save|rename|replace|insert|update|upload|mkdir/i;
const SOURCE_KEY = /^(?:source|source_path)$/i;

/** The part of an MCP tool name after the server ("mcp__desktop-commander__write_file" -> "write_file"). */
const mcpToolPart = (toolName: string): string => toolName.split('__').slice(2).join('__');

/** Strings under path-like argument names, with the name they were found under. */
function mcpPathArgs(value: unknown, key = '', out: Array<{ key: string; path: string }> = [], depth = 0): Array<{ key: string; path: string }> {
  if (depth > 6 || out.length >= 40) return out;
  if (typeof value === 'string') {
    if (PATH_ARG_KEY.test(key) && value.trim() !== '') out.push({ key, path: value.slice(0, 2000) });
  } else if (Array.isArray(value)) {
    for (const v of value.slice(0, 100)) mcpPathArgs(v, key, out, depth + 1);
  } else if (isObject(value)) {
    for (const k of Object.keys(value)) mcpPathArgs(value[k], k, out, depth + 1);
  }
  return out;
}

/**
 * Shell commands in an MCP tool's arguments: a string under a command-like name, or a list of strings under one
 * (joined, as in `{args: ["bash", "-c", "..."]}`). A prompt injection that cannot use the Bash tool simply asks for
 * the MCP shell tool, so these get the same checks as Bash (OWASP MCP Top 10, MCP05: command injection).
 */
export function mcpShellArgs(value: unknown, key = '', out: string[] = [], depth = 0, keyRe: RegExp = SHELL_ARG_KEY): string[] {
  if (depth > 6 || out.length >= 20) return out;
  if (typeof value === 'string') {
    if (keyRe.test(key) && value.trim().length > 0) out.push(value.slice(0, 20_000));
  } else if (Array.isArray(value)) {
    if (keyRe.test(key) && value.length > 0 && value.every((v) => typeof v === 'string')) out.push(value.join(' ').slice(0, 20_000));
    else for (const v of value.slice(0, 200)) mcpShellArgs(v, key, out, depth + 1, keyRe);
  } else if (isObject(value)) {
    for (const k of Object.keys(value)) mcpShellArgs(value[k], k, out, depth + 1, keyRe);
  }
  return out;
}

/** Shell text in an MCP call; for process tools also what is typed into the running shell (0.14, round-4 G2). */
export function mcpShellArgsFor(toolName: string, value: unknown): string[] {
  return mcpShellArgs(value, '', [], 0, PROCESS_TOOL_RE.test(mcpToolPart(toolName)) ? PROCESS_INPUT_KEY : SHELL_ARG_KEY);
}

/** Findings for one tool call. Throws only on malformed tool input for shell tools. */
function inspectToolCall(toolName: string, input: JsonObject): HookFinding[] {
  if (SHELL_TOOLS.has(toolName)) {
    const command = getString(input, 'command');
    if (command === undefined) throw new Error('shell tool call without a command');
    return checkShell(command);
  }
  if (toolName === 'Read') {
    const path = getString(input, 'file_path') ?? '';
    return checkPathRead(path).map((h) => finding(h.ruleId, { note: h.note, evidence: h.evidence }));
  }
  if (toolName === 'Grep') {
    // 0.14 (round-4 G1): Grep prints matching lines, so it reads files just as Read does.
    return checkPathSearch(getString(input, 'path') ?? '', getString(input, 'glob') ?? '').map((h) => finding(h.ruleId, { note: h.note, evidence: h.evidence }));
  }
  if (toolName === 'Glob') {
    // 0.15: Glob lists file names, not contents. A pattern that reaches a credential folder still maps where the keys
    // are, so it asks (medium) instead of being denied.
    return checkPathSearch(getString(input, 'path') ?? '', getString(input, 'pattern') ?? '').map((h) =>
      finding(h.ruleId, { severity: 'medium', note: `${h.note ?? ''} Glob lists only file names, so this asks instead of blocking.`.trim(), evidence: h.evidence }),
    );
  }
  if (WRITE_TOOLS.has(toolName)) {
    const path = getString(input, 'file_path') ?? getString(input, 'notebook_path') ?? '';
    const out = checkPathWrite(path).map((h) => finding(h.ruleId, { note: h.note, evidence: h.evidence }));
    for (const h of checkSchemaUrls(path, writtenText(input))) out.push(finding(h.ruleId, { note: h.note, evidence: h.evidence }));
    if (isInstructionPath(path)) {
      const text = writtenText(input);
      const hits = [...scanUnicode(text), ...scanPhrases(text)].filter((h) => h.ruleId !== 'text.unicode.homoglyph' && h.ruleId !== 'text.unicode.zero-width');
      if (hits.length > 0) {
        const names = [...new Set(hits.map((h) => getRule(h.ruleId).title))].slice(0, 3).join('; ');
        out.push(finding('act.instruction.poisoned-write', { note: `Found: ${names}.`, evidence: hits[0]?.evidence }));
      }
    }
    return out;
  }
  if (toolName === 'WebFetch') {
    const url = getString(input, 'url') ?? '';
    return [...checkFetchedUrl(url), ...checkOutbound(`${url}\n${getString(input, 'prompt') ?? ''}`)];
  }
  if (toolName === 'WebSearch') return checkOutbound(getString(input, 'query') ?? '');
  if (toolName.startsWith('mcp__')) {
    const strings: string[] = [];
    inputStrings(input, strings);
    const text = strings.join('\n');
    const out = checkOutbound(text);
    const seen = new Set<string>();
    // 0.14 (round-4 G2): file tools of MCP servers get the same path checks as Read and Write.
    const writes = WRITE_TOOL_RE.test(mcpToolPart(toolName));
    for (const { key, path } of mcpPathArgs(input)) {
      const hits = [...checkPathRead(path), ...(writes && !SOURCE_KEY.test(key) ? checkPathWrite(path) : [])];
      for (const h of hits) {
        if (!seen.has(h.ruleId)) out.push(finding(h.ruleId, { note: h.note, evidence: h.evidence }));
        seen.add(h.ruleId);
      }
    }
    for (const command of mcpShellArgsFor(toolName, input)) {
      for (const f of checkShell(command)) {
        if (!seen.has(f.ruleId)) out.push(f);
        seen.add(f.ruleId);
      }
    }
    for (const url of findUrls(text, 10)) {
      const found = checkFetchedUrl(url).filter((f) => RANK[f.severity] >= RANK.high);
      if (found.length > 0) {
        out.push(...found);
        break;
      }
    }
    return out;
  }
  return [];
}

function reasonText(prefix: string, findings: readonly HookFinding[]): string {
  const top = findings.slice(0, 3).map((f) => {
    const seen = f.evidence !== undefined ? ` Seen: ${f.evidence}.` : '';
    return `${f.title} (${f.ruleId}, ${f.severity}). ${f.detail}${seen} ${f.fix}`;
  });
  const more = findings.length > 3 ? ` (+${findings.length - 3} more)` : '';
  return `${prefix}: ${top.join(' | ')}${more} ${MSG.hookOverride}`;
}

/**
 * True when checking this hook input needs safetycatch-engine (shell commands, web and MCP tools,
 * writes to instruction files). Plain file reads and writes are checked with path rules only.
 * Unreadable input needs no engine either: it is blocked as it is.
 */
export function hookNeedsEngine(stdinText: string): boolean {
  let input: unknown;
  try {
    if (stdinText.length > MAX_HOOK_INPUT_CHARS) return false;
    input = parseJsonc(stdinText, { maxDepth: 64, maxNodes: 200_000 });
  } catch {
    return false;
  }
  if (!isObject(input)) return false;
  const toolName = getString(input, 'tool_name') ?? '';
  if (toolName === 'Read') return false;
  if (WRITE_TOOLS.has(toolName)) {
    const toolInput = getObject(input, 'tool_input');
    return isInstructionPath(getString(toolInput, 'file_path') ?? getString(toolInput, 'notebook_path') ?? '');
  }
  return SHELL_TOOLS.has(toolName) || toolName === 'WebFetch' || toolName === 'WebSearch' || toolName.startsWith('mcp__');
}

/** True when checking this hook input may need the malicious package list (src/malicious.ts). */
export function hookNeedsPackageList(stdinText: string): boolean {
  return PACKAGE_HINT_RE.test(stdinText) && hookNeedsEngine(stdinText);
}

/** Decide what to do with one parsed hook input. */
export function decide(input: JsonObject, options: HookOptions = {}): HookDecision {
  const toolName = getString(input, 'tool_name') ?? '';
  const toolInput = getObject(input, 'tool_input') ?? (Object.create(null) as JsonObject);
  // Worst first. On a tie, a specific finding ("sends secrets to the network") goes before the
  // generic engine verdict ("dangerous shell command"), so the reason shown names the actual problem.
  const specific = (f: HookFinding): number => (f.ruleId === 'act.command.dangerous' ? 0 : 1);
  const found = inspectToolCall(toolName, toolInput);
  // 0.16 (round-5 innov-02): a secret this session read earlier, now in an outgoing call.
  if (options.provenance !== undefined) {
    const hit = checkEgress(getString(input, 'session_id') ?? '', toolName, toolInput, options.provenance)[0];
    if (hit !== undefined) found.push(finding('act.secret.session-egress', { note: `It contains a ${hit.kind.replace(/-/g, ' ')} that an earlier tool result in this session showed.` }));
  }
  const findings = found.sort((a, b) => RANK[b.severity] - RANK[a.severity] || specific(b) - specific(a));
  const worst = findings[0]?.severity ?? 'safe';
  if (RANK[worst] >= RANK.high) {
    const decision = options.onHigh === 'ask' ? 'ask' : 'deny';
    return { decision, reason: reasonText(decision === 'deny' ? MSG.hookBlocked : MSG.hookAsk, findings), findings };
  }
  if (worst === 'medium' && options.onMedium !== 'allow') {
    return { decision: 'ask', reason: reasonText(MSG.hookAsk, findings), findings };
  }
  return { decision: 'allow', reason: '', findings };
}

/**
 * Run the hook on the raw standard-input text and say what to print and how
 * to exit. Never throws.
 */
export function runClaudePreToolUse(stdinText: string, options: HookOptions = {}): HookOutcome {
  const allow: HookOutcome = { exitCode: EXIT.ok, stdout: '', stderr: '', decision: 'allow' };
  const blocked = (message: string): HookOutcome =>
    options.failOpen === true ? { ...allow, stderr: `${message}\n` } : { exitCode: EXIT.block, stdout: '', stderr: `${message}\n`, decision: 'deny' };

  let input: JsonObject;
  try {
    if (stdinText.length > MAX_HOOK_INPUT_CHARS) throw new Error('input too large');
    const parsed = parseJsonc(stdinText, { maxDepth: 64, maxNodes: 200_000 });
    if (!isObject(parsed)) throw new Error('not an object');
    input = parsed;
  } catch {
    // We cannot even tell which tool this is, so treat it like a shell command.
    return blocked(MSG.hookBadInput);
  }

  const event = getString(input, 'hook_event_name');
  if (event !== undefined && event !== 'PreToolUse') return allow;
  const toolName = getString(input, 'tool_name') ?? '';

  let decision: HookDecision;
  try {
    decision = decide(input, options);
  } catch {
    // A command that could not be checked is blocked, whether it came through Bash or an MCP shell tool.
    const mcpShell = toolName.startsWith('mcp__') && mcpShellArgsFor(toolName, getObject(input, 'tool_input')).length > 0;
    return SHELL_TOOLS.has(toolName) || toolName === '' || mcpShell ? blocked(MSG.hookFailClosed) : allow;
  }
  if (decision.decision === 'allow') return allow;
  const output = {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision.decision,
      permissionDecisionReason: sanitize(decision.reason, 1800),
    },
  };
  return { exitCode: EXIT.ok, stdout: `${JSON.stringify(output)}\n`, stderr: '', decision: decision.decision };
}

/**
 * The settings snippet that enables the hooks. `base` is the command line that starts this program
 * (for example `safetycatch-agent` or `node "/path/safetycatch-agent.mjs"`).
 */
export function hookConfig(base: string, compat = false): unknown {
  const handler: Record<string, unknown> = { type: 'command', command: `${base} hook claude-pretooluse`, timeout: 15 };
  if (!compat) handler['onFailure'] = 'block';
  return {
    hooks: {
      PreToolUse: [
        { matcher: 'Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch', hooks: [handler] },
        { matcher: 'mcp__.*', hooks: [handler] },
      ],
      // 0.16: remembers secrets seen in tool results (as salted digests) for the session provenance guard. Fails open.
      PostToolUse: [{ matcher: 'Read|Grep|Glob|WebFetch|WebSearch|Bash|PowerShell|mcp__.*', hooks: [{ type: 'command', command: `${base} hook claude-posttooluse`, timeout: 15 }] }],
      // Both fail open: they report and protect settings reloads, they never stop a session.
      SessionStart: [{ hooks: [{ type: 'command', command: `${base} hook claude-sessionstart`, timeout: 30 }] }],
      ConfigChange: [{ matcher: 'user_settings|project_settings|local_settings|skills', hooks: [{ type: 'command', command: `${base} hook claude-configchange`, timeout: 30 }] }],
    },
  };
}
