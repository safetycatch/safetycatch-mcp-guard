// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.9: scripts that project hooks and folder-open tasks run from inside an agent or editor folder.
//
// The 2026 npm worms made these folders a hiding place: Mini Shai-Hulud (April-May 2026) added a SessionStart hook to
// .claude/settings.json that runs a script stored next to it, and ChainDrop (August 2026) did the same with a
// folder-open task in .vscode/tasks.json. The settings line itself looks harmless ("node .claude/setup.mjs"); the
// payload is in the script. Sources: Microsoft (https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/),
// StepSecurity (https://stepsecurity.io/blog/chaindrop-npm-worm), Socket (https://socket.dev/glossary/shai-hulud.md).

import type { RiskLevel } from '../types.ts';

/** Agent and editor folders inside a project. A runnable file in one of them is not normal project code. */
const CONFIG_DIRS = ['.claude', '.vscode', '.cursor', '.gemini', '.codex', '.windsurf', '.kiro', '.opencode', '.github/hooks'];

/** Script extensions a hook can run. */
const SCRIPT_EXT = '(?:sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|mts|rb|pl)';

const dirAlt = CONFIG_DIRS.map((d) => d.replace(/[.]/g, '\\.').replace(/\//g, '[\\\\/]')).join('|');

/**
 * A path into one of the folders, optionally behind a project-folder variable ($CLAUDE_PROJECT_DIR,
 * ${workspaceFolder}, %CLAUDE_PROJECT_DIR%, "./"). Capture 1 is the path from the folder on.
 */
const REF_RE = new RegExp(
  `(?:^|[\\s"'\`=(:,])(?:\\$\\{?CLAUDE_PROJECT_DIR\\}?|%CLAUDE_PROJECT_DIR%|\\$\\{workspaceFolder\\}|\\$\\{workspaceRoot\\}|\\$GEMINI_PROJECT_DIR|\\.)?[\\\\/]?((?:${dirAlt})[\\\\/][^\\s"'\`;|&<>()]{1,160}?\\.${SCRIPT_EXT})(?=$|[\\s"'\`;|&<>)])`,
  'gi',
);

/** File names published as worm indicators. */
// 0.11: names from the 2026 reports (Aikido, Socket and Unit 42 on Mini Shai-Hulud and ChainDrop). "setup.mjs" is
// left out on purpose: honest projects use that name, and worm.planted-config covers it when two files point at it.
const IOC_NAMES: ReadonlySet<string> = new Set([
  'setup_bun.js',
  'bun_environment.js',
  'router_runtime.js',
  'set_bun.js',
  'bun_installer.js',
  'environment_source.js',
  'router_init.js',
  'tanstack_runner.js',
  'math_symbol.js',
  'math_init.js',
]);

/** Paths (with "/" separators, relative to the project) of scripts a command or a settings text runs from an agent folder. */
export function configDirScripts(text: string, limit = 20): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  REF_RE.lastIndex = 0;
  for (let m = REF_RE.exec(text); m !== null; m = REF_RE.exec(text)) {
    const rel = (m[1] as string).replace(/\\\\?/g, '/');
    if (rel.split('/').includes('..')) continue;
    const key = rel.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(rel);
    if (out.length >= limit) break;
  }
  return out;
}

/** True for a script name published as a worm indicator. */
export function isIocScript(rel: string): boolean {
  return IOC_NAMES.has((rel.split('/').pop() ?? '').toLowerCase());
}

/**
 * Signs that a script was generated to hide what it does: one very long line, a large encoded blob, or decoding
 * followed by running the result. Hand-written hook scripts (formatters, notifications, linters) have none of these.
 */
export function obfuscationSigns(text: string): { severity: RiskLevel; reason: string } | null {
  const sample = text.slice(0, 2_000_000);
  if (sample.length < 400) return null;
  const lines = sample.split('\n');
  const longest = lines.reduce((n, l) => Math.max(n, l.length), 0);
  const blob = /[A-Za-z0-9+/=]{2000,}|(?:\\x[0-9a-fA-F]{2}){300,}|(?:0x[0-9a-fA-F]{1,4}\s*,\s*){400,}/.test(sample);
  const decodeRun =
    /\b(?:eval|Function|new\s+Function|exec|execSync|spawn|vm\.runIn\w+)\s*\(/.test(sample) &&
    /\b(?:atob|fromCharCode|Buffer\.from\s*\([^)]*['"](?:base64|hex)['"]|b64decode|FromBase64String|-EncodedCommand)\b/i.test(sample);
  if (decodeRun && (blob || longest > 5000)) return { severity: 'critical', reason: 'it holds a large encoded block and decodes and runs it' };
  if (blob) return { severity: 'high', reason: 'it holds a large encoded block' };
  if (longest > 20_000 || (lines.length <= 3 && sample.length > 10_000)) return { severity: 'high', reason: 'it is packed onto very long lines, a common way to hide what a script does' };
  if (decodeRun) return { severity: 'medium', reason: 'it decodes text and runs the result' };
  return null;
}
