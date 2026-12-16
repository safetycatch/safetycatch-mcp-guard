// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Find agent configuration and instruction files. Read-only: files are read
// with a size cap, hashed, and never executed or changed.

import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import type { DiscoveredFile } from '../types.ts';
import { type DirEntry, expandPattern, isDirectory, MAX_FILE_BYTES, readTextCapped, type WalkBudget } from '../util/fs.ts';
import { CODE_SPECS, FILE_SPECS, type FileSpec } from './registry.ts';
import { configDirScripts } from '../rules/hook-scripts.ts';

export interface Locations {
  /** Home folder to scan, or null to skip user-level files. */
  home: string | null;
  /** Project folder to scan, or null to skip project files. */
  project: string | null;
  /**
   * 0.13: machine-wide folder (%ProgramData%, /etc, /Library/Application Support), or null to skip machine-wide files.
   * Off by default when the home folder is given explicitly (tests, SAFETYCATCH_AGENT_HOME), unless set itself.
   */
  system: string | null;
  /** True when the home folder was given explicitly (flag or SAFETYCATCH_AGENT_HOME). Environment overrides are then ignored. */
  homeOverridden: boolean;
  platform: NodeJS.Platform;
  env: Readonly<Record<string, string | undefined>>;
}

export interface LocationOptions {
  home?: string | undefined;
  project?: string | undefined;
  noHome?: boolean | undefined;
  noProject?: boolean | undefined;
  /** 0.13: machine-wide folder to scan instead of the platform default (or SAFETYCATCH_AGENT_SYSTEM). */
  system?: string | undefined;
  noSystem?: boolean | undefined;
  platform?: NodeJS.Platform | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
  cwd?: string | undefined;
}

/** Work out which folders to scan from flags, environment and defaults. */
export function resolveLocations(options: LocationOptions = {}): Locations {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const explicitHome = options.home ?? (env['SAFETYCATCH_AGENT_HOME'] !== undefined && env['SAFETYCATCH_AGENT_HOME'] !== '' ? env['SAFETYCATCH_AGENT_HOME'] : undefined);
  const home = options.noHome === true ? null : resolve(cwd, explicitHome ?? homedir());
  let project: string | null = options.noProject === true ? null : resolve(cwd, options.project ?? cwd);
  // Scanning the home folder "as a project" would mislabel personal files as repository files.
  if (project !== null && options.project === undefined && home !== null && samePath(project, home)) project = null;
  const platform = options.platform ?? process.platform;
  const explicitSystem = options.system ?? (env['SAFETYCATCH_AGENT_SYSTEM'] !== undefined && env['SAFETYCATCH_AGENT_SYSTEM'] !== '' ? env['SAFETYCATCH_AGENT_SYSTEM'] : undefined);
  const system = options.noSystem === true ? null : explicitSystem !== undefined ? resolve(cwd, explicitSystem) : explicitHome !== undefined ? null : defaultSystemDir(platform, env);
  return { home, project, system, homeOverridden: explicitHome !== undefined, platform, env };
}

/** The machine-wide configuration folder of a platform. */
function defaultSystemDir(platform: NodeJS.Platform, env: Readonly<Record<string, string | undefined>>): string | null {
  if (platform === 'win32') {
    const data = env['ProgramData'] ?? env['PROGRAMDATA'];
    return data !== undefined && data !== '' && isAbsolute(data) ? data : 'C:\\ProgramData';
  }
  if (platform === 'darwin') return '/Library/Application Support';
  if (platform === 'linux') return '/etc';
  return null;
}

function samePath(a: string, b: string): boolean {
  const norm = (p: string): string => resolve(p).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? norm(a).toLowerCase() === norm(b).toLowerCase() : norm(a) === norm(b);
}

/** The per-user application data folder for a platform. */
export function appDataDir(loc: Locations): string | null {
  if (loc.home === null) return null;
  if (loc.platform === 'win32') {
    const fromEnv = loc.env['APPDATA'];
    return !loc.homeOverridden && fromEnv !== undefined && fromEnv !== '' ? fromEnv : join(loc.home, 'AppData', 'Roaming');
  }
  if (loc.platform === 'darwin') return join(loc.home, 'Library', 'Application Support');
  const xdg = loc.env['XDG_CONFIG_HOME'];
  return !loc.homeOverridden && xdg !== undefined && xdg !== '' && isAbsolute(xdg) ? xdg : join(loc.home, '.config');
}

function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

/** Path for people: `./x` inside the project, `~/x` inside the home folder, otherwise the absolute path. */
export function displayPath(abs: string, loc: Pick<Locations, 'home' | 'project'>): string {
  for (const [root, prefix] of [
    [loc.project, './'],
    [loc.home, '~/'],
  ] as const) {
    if (root === null) continue;
    const rel = relative(root, abs);
    if (rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)) return prefix + toPosix(rel);
  }
  return toPosix(abs);
}

interface Root {
  dir: string;
  /** Pattern relative to `dir`. */
  pattern: string;
  /** Prefix of the stable key. */
  keyPrefix: string;
  /** Logical path prefix that was replaced by `dir` (for environment overrides). */
  logicalPrefix: string;
}

function rootFor(spec: FileSpec, loc: Locations): Root | null {
  if (spec.base === 'system') {
    if (loc.system === null || spec.platforms?.includes(loc.platform) !== true) return null;
    return { dir: loc.system, pattern: spec.pattern, keyPrefix: 'system:', logicalPrefix: '' };
  }
  if (spec.base === 'project') return loc.project === null ? null : { dir: loc.project, pattern: spec.pattern, keyPrefix: 'project:', logicalPrefix: '' };
  if (spec.base === 'appdata') {
    const dir = appDataDir(loc);
    return dir === null ? null : { dir, pattern: spec.pattern, keyPrefix: 'appdata:', logicalPrefix: '' };
  }
  if (loc.home === null) return null;
  if (!loc.homeOverridden) {
    // Documented overrides: CLAUDE_CONFIG_DIR moves ~/.claude and ~/.claude.json, CODEX_HOME moves ~/.codex.
    const claudeDir = loc.env['CLAUDE_CONFIG_DIR'];
    if (spec.agent === 'claude-code' && claudeDir !== undefined && claudeDir !== '' && isAbsolute(claudeDir)) {
      if (spec.pattern.startsWith('.claude/')) return { dir: claudeDir, pattern: spec.pattern.slice('.claude/'.length), keyPrefix: 'home:', logicalPrefix: '.claude/' };
      if (spec.pattern === '.claude.json') return { dir: claudeDir, pattern: spec.pattern, keyPrefix: 'home:', logicalPrefix: '' };
    }
    const codexHome = loc.env['CODEX_HOME'];
    if (spec.agent === 'codex-cli' && codexHome !== undefined && codexHome !== '' && isAbsolute(codexHome) && spec.pattern.startsWith('.codex/')) {
      return { dir: codexHome, pattern: spec.pattern.slice('.codex/'.length), keyPrefix: 'home:', logicalPrefix: '.codex/' };
    }
    // 0.15: OpenClaw (docs.openclaw.ai/concepts/agent-workspace, read 2026-12-16). OPENCLAW_WORKSPACE_DIR moves the
    // default workspace; OPENCLAW_STATE_DIR moves ~/.openclaw (config, managed skills, and the workspace unless it was
    // moved on its own).
    if (spec.agent === 'openclaw') {
      const workspaceDir = loc.env['OPENCLAW_WORKSPACE_DIR'];
      const stateDir = loc.env['OPENCLAW_STATE_DIR'];
      if (spec.pattern.startsWith('.openclaw/workspace/') && workspaceDir !== undefined && workspaceDir !== '' && isAbsolute(workspaceDir)) {
        return { dir: workspaceDir, pattern: spec.pattern.slice('.openclaw/workspace/'.length), keyPrefix: 'home:', logicalPrefix: '.openclaw/workspace/' };
      }
      if (spec.pattern.startsWith('.openclaw/') && stateDir !== undefined && stateDir !== '' && isAbsolute(stateDir)) {
        return { dir: stateDir, pattern: spec.pattern.slice('.openclaw/'.length), keyPrefix: 'home:', logicalPrefix: '.openclaw/' };
      }
    }
  }
  return { dir: loc.home, pattern: spec.pattern, keyPrefix: 'home:', logicalPrefix: '' };
}

export interface DiscoverOptions {
  /** Also look at project code (package.json, scripts, CI workflows) for AI CLI misuse. Default true. */
  includeCode?: boolean;
}

/** Find and read every known agent file under the given locations. */
export function discover(loc: Locations, options: DiscoverOptions = {}): DiscoveredFile[] {
  const out: DiscoveredFile[] = [];
  const seen = new Set<string>();
  const cache = new Map<string, DirEntry[]>();
  const budgets = new Map<string, WalkBudget>();
  const specs = options.includeCode === false ? FILE_SPECS : [...FILE_SPECS, ...CODE_SPECS];

  for (const spec of specs) {
    const root = rootFor(spec, loc);
    if (root === null || !isDirectory(root.dir)) continue;
    let budget = budgets.get(root.dir);
    if (budget === undefined) {
      budget = { entries: 60_000, cache };
      budgets.set(root.dir, budget);
    }
    for (const rel of expandPattern(root.dir, root.pattern, budget, spec.maxDepth ?? 4)) {
      const abs = join(root.dir, rel);
      const id = process.platform === 'win32' ? abs.toLowerCase() : abs;
      if (seen.has(id)) continue;
      seen.add(id);
      const read = readTextCapped(abs, spec.maxBytes ?? MAX_FILE_BYTES);
      const file: DiscoveredFile = {
        abs,
        display: displayPath(abs, loc),
        key: root.keyPrefix + root.logicalPrefix + rel,
        agent: spec.agent,
        scope: spec.scope,
        kind: spec.kind,
        format: spec.format,
        spec: spec.id,
        volatile: spec.volatile === true,
        verified: spec.verified,
        size: read.size,
        sha256: read.ok ? read.sha256 : '',
        text: read.ok ? read.text : '',
      };
      if (!read.ok) file.problem = read.reason;
      out.push(file);
      if (out.length >= 5000) return out;
    }
  }
  addSkillScripts(out, seen, cache);
  addHookScripts(out, seen, loc);
  addStrayInstructions(out, seen, loc);
  return out;
}

const HOOK_SOURCE_KINDS: ReadonlySet<DiscoveredFile['kind']> = new Set(['settings', 'hooks', 'vscode-tasks']);

/**
 * 0.9: scripts in agent or editor folders that a project's settings, hooks file or folder-open tasks run. The 2026 npm
 * worms kept their payload there, behind a harmless-looking settings line. Read (capped), checked and sealed; never run.
 */
function addHookScripts(out: DiscoveredFile[], seen: Set<string>, loc: Locations): void {
  if (loc.project === null) return;
  const project = loc.project;
  const sources = out.filter((f) => f.scope === 'project' && HOOK_SOURCE_KINDS.has(f.kind) && f.text !== '');
  let added = 0;
  for (const source of sources) {
    for (const rel of configDirScripts(source.text, 20)) {
      if (added >= 40 || out.length >= 5000) return;
      const abs = resolve(project, rel);
      const back = relative(project, abs);
      if (back === '' || back.startsWith('..') || isAbsolute(back)) continue;
      const agent = source.agent === 'project-code' ? 'vscode' : source.agent;
      if (!markSeen(seen, abs)) {
        // already found as ordinary project code (a .sh in the repository): check and seal it as a hook script
        const id = process.platform === 'win32' ? abs.toLowerCase() : abs;
        const known = out.find((f) => (process.platform === 'win32' ? f.abs.toLowerCase() : f.abs) === id);
        if (known !== undefined && known.agent === 'project-code' && (known.kind === 'shell-script' || known.kind === 'script')) {
          known.kind = 'hook-script';
          known.agent = agent;
        }
        continue;
      }
      const read = readTextCapped(abs, MAX_FILE_BYTES);
      if (!read.ok && read.reason === 'unreadable') continue; // missing: the settings finding still names it
      out.push(fileFrom(read, { abs, display: displayPath(abs, loc), key: `project:${toPosix(back)}`, agent, scope: 'project', kind: 'hook-script', format: 'text', spec: 'hook.script', verified: false }));
      added += 1;
    }
  }
}

/** Scripts bundled next to a SKILL.md. Skills tell the agent to run them, so they are checked and sealed too. */
const SKILL_SCRIPT_RE = /\.(?:sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|rb|pl)$/i;
const MAX_SCRIPTS_PER_SKILL = 40;

function addSkillScripts(out: DiscoveredFile[], seen: Set<string>, cache: Map<string, DirEntry[]>): void {
  const skills = out.filter((f) => f.kind === 'skill' && /(?:^|[\\/])SKILL\.md$/i.test(f.abs));
  for (const skill of skills) {
    const dir = dirname(skill.abs);
    const budget: WalkBudget = { entries: 2000, cache };
    let added = 0;
    for (const rel of expandPattern(dir, '**/*', budget, 3)) {
      if (added >= MAX_SCRIPTS_PER_SKILL || out.length >= 5000) return;
      if (!SKILL_SCRIPT_RE.test(rel)) continue;
      const abs = join(dir, rel);
      if (!markSeen(seen, abs)) continue;
      const read = readTextCapped(abs, MAX_FILE_BYTES);
      out.push(fileFrom(read, { abs, display: skill.display.replace(/SKILL\.md$/i, rel), key: skill.key.replace(/SKILL\.md$/i, rel), agent: skill.agent, scope: skill.scope, kind: 'skill-script', format: 'text', spec: 'skill.script', verified: skill.verified }));
      added += 1;
    }
  }
}

/** File names agents load as always-on instructions. */
const INSTRUCTION_NAMES = ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md'];
/** Folders where a web page can drop files without the person noticing. */
const DROP_FOLDERS = ['Downloads', 'Desktop'];

/**
 * Instruction files outside the usual places: in Downloads or on the Desktop (dropped by a web page), and in the
 * folders above the project (Claude Code reads CLAUDE.md in every parent folder; Codex and Gemini CLI read AGENTS.md
 * and GEMINI.md up to the repository root), which steer every project below them.
 */
function addStrayInstructions(out: DiscoveredFile[], seen: Set<string>, loc: Locations): void {
  const add = (abs: string, spec: string, scope: DiscoveredFile['scope'], key: string): void => {
    if (out.length >= 5000 || !markSeen(seen, abs)) return;
    const read = readTextCapped(abs, MAX_FILE_BYTES);
    if (!read.ok && read.reason === 'unreadable') return; // not there (or not a file)
    out.push(fileFrom(read, { abs, display: displayPath(abs, loc), key, agent: 'shared', scope, kind: 'instructions', format: 'markdown', spec, verified: false }));
  };
  if (loc.home !== null) {
    for (const folder of DROP_FOLDERS) for (const name of INSTRUCTION_NAMES) add(join(loc.home, folder, name), 'stray.drop-folder', 'user', `home:${folder}/${name}`);
  }
  if (loc.project !== null) {
    let dir = dirname(loc.project);
    for (let level = 0; level < 12; level += 1) {
      for (const name of INSTRUCTION_NAMES) {
        const abs = join(dir, name);
        add(abs, 'stray.parent-folder', 'project', `parent:${toPosix(relative(loc.project, abs))}`);
      }
      const up = dirname(dir);
      if (up === dir) break;
      dir = up;
    }
  }
}

/** False when the path was already seen in this scan (case-insensitive on Windows). */
function markSeen(seen: Set<string>, abs: string): boolean {
  const id = process.platform === 'win32' ? abs.toLowerCase() : abs;
  if (seen.has(id)) return false;
  seen.add(id);
  return true;
}

function fileFrom(read: ReturnType<typeof readTextCapped>, base: Pick<DiscoveredFile, 'abs' | 'display' | 'key' | 'agent' | 'scope' | 'kind' | 'format' | 'spec' | 'verified'>): DiscoveredFile {
  const file: DiscoveredFile = { ...base, volatile: false, size: read.size, sha256: read.ok ? read.sha256 : '', text: read.ok ? read.text : '' };
  if (!read.ok) file.problem = read.reason;
  return file;
}
