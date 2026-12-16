// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The scan: discover files, parse them with the hardened parsers, run the
// rules, and return findings. Read-only; nothing is executed and no network
// connection is made.

import { accessSync, constants as fsConstants } from 'node:fs';
import { join } from 'node:path';
import { engine } from './engine.ts';
import { maliciousDb } from './malicious.ts';
import { compareLevels, maxLevel } from './levels.ts';
import { discover, displayPath, type LocationOptions, type Locations, resolveLocations } from './agents/discover.ts';
import { splitFrontMatter } from './parsers/frontmatter.ts';
import { type JsonObject, ParseError, getObject, getString, isObject, json5ToJsonc, newObject, parseJsonc, parseJsoncObject } from './parsers/json.ts';
import { MSG } from './messages.ts';
import { parseToml } from './parsers/toml.ts';
import { PRODUCT_NAME, VERSION } from './product.ts';
import { getRule } from './rules/catalog.ts';
import { checkDevcontainer, checkDotenv, checkPackageJson, checkScriptFile, checkVscodeTasks, checkWorkflow, dependencyPackageFiles, hasLifecycleScripts } from './rules/code.ts';
import { GATE_ADVICE, LOCKFILE_MANAGER, PROJECT_GATE_FILES, USER_GATE_FILES, type PackageManager, declaredManager, gateOnByDefault, readGate } from './rules/cooldown.ts';
import { describeMatch, isLockfileName, lockfilePackages, maliciousMatch, type PackageRef } from './rules/packages.ts';
import { type RawFinding, checkProjectServers, checkServer, credentialTypes, extractServers } from './rules/mcp.ts';
import { checkClaudeSettings, checkCodexConfig, checkCursorCliConfig, checkCursorPermissions, checkDevinConfig, checkFrontMatter, checkGeminiSettings, checkGrokConfig, checkHooksFile, checkJetbrainsWorkspace, checkJunieAllowlist, checkOpenclawConfig, checkOpencodeConfig, checkPluginManifest, checkPluginMarketplace, checkVscodeSettings, checkZedSettings } from './rules/settings.ts';
import { type TextKind, checkCommand, scanText, scanUnicode } from './rules/text.ts';
import { configDirScripts, isIocScript, obfuscationSigns } from './rules/hook-scripts.ts';
import type { AgentFinding, DiscoveredFile, McpServer, RiskLevel, ScanResult, ScanSummary } from './types.ts';
import { listDir, readTextCapped } from './util/fs.ts';
import { lineAt, sanitize } from './util/text.ts';

export interface ScanOptions extends LocationOptions {
  /** Check package.json, scripts and CI workflows for AI CLI misuse (default true). */
  includeCode?: boolean | undefined;
  /** Also check lifecycle scripts of installed dependencies in node_modules (default false). */
  deps?: boolean | undefined;
}

/** Turn a rule hit into a finding with the catalog's plain-language text. */
function makeFinding(file: Pick<DiscoveredFile, 'display' | 'agent' | 'scope'>, raw: RawFinding): AgentFinding {
  const rule = getRule(raw.ruleId);
  const finding: AgentFinding = {
    ruleId: rule.id,
    severity: raw.severity ?? rule.severity,
    title: rule.title,
    detail: raw.note !== undefined && raw.note !== '' ? `${rule.explanation} ${raw.note}` : rule.explanation,
    fix: rule.fix,
    file: file.display,
    agent: file.agent,
    scope: file.scope,
  };
  if (raw.line !== undefined) finding.line = raw.line;
  if (raw.subject !== undefined) finding.subject = sanitize(raw.subject, 120);
  if (raw.evidence !== undefined && raw.evidence !== '') finding.evidence = raw.evidence;
  return finding;
}

const TEXT_KINDS: Readonly<Record<string, TextKind>> = { instructions: 'instructions', rules: 'rules', skill: 'skill', command: 'command', 'agent-def': 'agent-def' };

export interface FileAnalysis {
  findings: AgentFinding[];
  servers: McpServer[];
}

const RISKY_UNREADABLE_KINDS: ReadonlySet<string> = new Set(['settings', 'hooks', 'mcp', 'vscode-tasks', 'devcontainer', 'vscode-workspace', 'plugin-marketplace', 'plugin-manifest']);
const RISKY_UNREADABLE_EXTRA_RE = /"initializeCommand"|"create_worktree"|"workspaceOpen"/;

/**
 * 0.13 (row C5): can the current (non-administrator) account change this machine-wide file? Checked only on Linux and
 * macOS, where the access check reflects the real permissions. On Windows Node cannot read the file's access list, so
 * nothing is claimed there.
 */
function writableByUser(abs: string): boolean {
  if (process.platform === 'win32') return false;
  if (typeof process.getuid === 'function' && process.getuid() === 0) return false;
  try {
    accessSync(abs, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}
const RUNS_PROGRAMS_RE = /"(?:hooks|mcpServers|servers|command|commandWindows|folderOpen|runOn)"|\bmcp_servers\b|^\s*command\s*=/m;
const STRING_LITERAL_RE = /"((?:[^"\\\n]|\\.){4,2000})"|'([^'\n]{4,2000})'/g;

/**
 * 0.12.0: a project file that can start programs and could not be read is more than "could not check". One unused,
 * very deeply nested key made a file with a dangerous hook unreadable, and the hook was then reported only as a low
 * "could not check" (third audit). Such a file is high when a size limit stopped the parser or when its text names
 * hooks, servers or commands; critical when a string in it is a dangerous command (found without parsing).
 */
function riskyUnreadable(file: DiscoveredFile, err: unknown): { severity: 'high' | 'critical'; command?: string } | null {
  if (file.scope !== 'project' || !RISKY_UNREADABLE_KINDS.has(file.kind)) return null;
  const limit = err instanceof ParseError && err.limit;
  if (!limit && !RUNS_PROGRAMS_RE.test(file.text) && !RISKY_UNREADABLE_EXTRA_RE.test(file.text)) return null;
  STRING_LITERAL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let checked = 0;
  while ((m = STRING_LITERAL_RE.exec(file.text)) !== null && checked < 500) {
    let s = m[2] ?? m[1] ?? '';
    if (m[1] !== undefined) {
      try {
        s = JSON.parse(`"${m[1]}"`) as string;
      } catch {
        // keep the raw text
      }
    }
    if (!/\s/.test(s)) continue;
    checked++;
    const hit = checkCommand(s);
    if (hit !== null && (hit.severity === 'high' || hit.severity === 'critical')) return { severity: 'critical', command: hit.reason };
  }
  return { severity: 'high' };
}

/** Run every per-file check on one discovered file. */
export function analyzeFile(file: DiscoveredFile): FileAnalysis {
  const raw: RawFinding[] = [];
  const servers: McpServer[] = [];
  const unreadable = (why: string): void => {
    raw.push({ ruleId: 'cfg.unreadable', evidence: sanitize(why, 140) });
  };

  if (file.problem !== undefined) {
    unreadable(file.problem === 'too-large' ? MSG.fileTooLarge(file.size) : file.problem === 'binary' ? MSG.fileNotText : MSG.fileUnreadable);
    return { findings: raw.map((r) => makeFinding(file, r)), servers };
  }

  const textKind = TEXT_KINDS[file.kind];

  if (file.format === 'json' || file.format === 'toml') {
    let doc: JsonObject | null = null;
    try {
      if (file.kind === 'vscode-tasks' && file.format === 'json') {
        // Zed's tasks.json is a list of tasks; VS Code's is an object with "tasks"
        const value = parseJsonc(file.text);
        if (Array.isArray(value)) {
          doc = newObject();
          doc['tasks'] = value;
        } else if (isObject(value)) doc = value;
        else throw new ParseError('Expected an object or a list at the top level', 1);
      } else if (file.agent === 'openclaw') doc = parseJsoncObject(json5ToJsonc(file.text));
      else doc = file.format === 'json' ? parseJsoncObject(file.text) : parseToml(file.text);
    } catch (err) {
      const why = MSG.fileInvalid(file.format.toUpperCase(), err instanceof Error ? err.message : 'parse error');
      const risky = riskyUnreadable(file, err);
      if (risky === null) unreadable(why);
      else raw.push({ ruleId: 'cfg.unreadable', severity: risky.severity, evidence: sanitize(risky.command !== undefined ? `${why}; contains: ${risky.command}` : why, 200), note: MSG.unreadableRisky });
    }
    if (doc !== null) {
      if (file.kind !== 'package-json' && file.kind !== 'vscode-tasks' && file.kind !== 'devcontainer' && file.kind !== 'vscode-workspace') {
        for (const server of extractServers(file, doc)) {
          servers.push(server);
          raw.push(...checkServer(server));
        }
      }
      if (file.kind === 'settings') {
        if (file.spec.endsWith('.permissions')) checkCursorPermissions(file, doc, raw);
        else if (file.spec.startsWith('grok.')) checkGrokConfig(file, doc, raw);
        else if (file.spec.startsWith('devin.')) checkDevinConfig(file, doc, raw);
        else if (file.spec === 'junie.user.allowlist') checkJunieAllowlist(file, doc, raw);
        else if (file.agent === 'zed') checkZedSettings(file, doc, raw);
        else if (file.agent === 'claude-code') checkClaudeSettings(file, doc, raw);
        else if (file.agent === 'gemini-cli') checkGeminiSettings(file, doc, raw);
        else if (file.agent === 'codex-cli') checkCodexConfig(file, doc, raw);
        else if (file.agent === 'vscode') checkVscodeSettings(file, doc, raw);
        else if (file.agent === 'cursor') checkCursorCliConfig(file, doc, raw);
        else if (file.agent === 'opencode') checkOpencodeConfig(file, doc, raw);
        else if (file.agent === 'openclaw') checkOpenclawConfig(file, doc, raw);
      } else if (file.kind === 'hooks') {
        checkHooksFile(file, doc, raw);
      } else if (file.kind === 'package-json') {
        checkPackageJson(file, doc, raw);
      } else if (file.kind === 'vscode-tasks') {
        checkVscodeTasks(file, doc, raw);
      } else if (file.kind === 'devcontainer') {
        checkDevcontainer(file, doc, raw);
      } else if (file.kind === 'vscode-workspace') {
        // 0.15 (row C9): a .code-workspace file's "settings" and "tasks" blocks act like .vscode/settings.json and tasks.json.
        const settings = getObject(doc, 'settings');
        if (settings !== undefined) checkVscodeSettings(file, settings, raw);
        const tasks = getObject(doc, 'tasks');
        if (tasks !== undefined) checkVscodeTasks(file, tasks, raw);
      } else if (file.kind === 'plugin-marketplace') {
        checkPluginMarketplace(file, doc, raw);
      } else if (file.kind === 'plugin-manifest') {
        checkPluginManifest(file, doc, raw);
      } else if (file.kind === 'command' && file.format === 'toml') {
        // Gemini CLI custom command: the prompt is instruction text
        const prompt = getString(doc, 'prompt') ?? '';
        for (const hit of scanText(prompt, { kind: 'command' })) raw.push(toRaw(hit, undefined));
        checkFrontMatter(file, null, prompt, raw);
      }
      // Fallback: secrets anywhere else in a config file (not in the large state file).
      if ((file.kind === 'settings' || file.kind === 'mcp' || file.kind === 'hooks' || file.kind === 'plugin-manifest' || file.kind === 'plugin-marketplace') && !raw.some((r) => r.ruleId === 'secret.plaintext')) {
        const types = credentialTypes(file.text.slice(0, 100_000));
        if (types.length > 0) raw.push({ ruleId: 'secret.plaintext', evidence: `${types.join(', ')} (value hidden)` });
      }
    }
  } else if (textKind !== undefined) {
    const fm = splitFrontMatter(file.text);
    for (const hit of scanText(file.text, { kind: textKind })) raw.push(toRaw(hit, file.text));
    checkFrontMatter(file, fm.data, fm.body, raw);
    if (file.kind === 'agent-def' && fm.data !== null) {
      // sub-agents can bring their own MCP servers
      const inline = getObject(fm.data, 'mcpServers');
      if (inline !== undefined) {
        const holder = Object.create(null) as JsonObject;
        holder['mcpServers'] = inline;
        for (const server of extractServers(file, holder)) {
          servers.push(server);
          raw.push(...checkServer(server));
        }
      }
    }
    const types = credentialTypes(file.text.slice(0, 100_000), 'high');
    if (types.length > 0) raw.push({ ruleId: 'secret.plaintext', evidence: `${types.join(', ')} (value hidden)` });
  } else if (file.kind === 'script' || file.kind === 'shell-script') {
    checkScriptFile(file, raw);
  } else if (file.kind === 'skill-script') {
    checkScriptFile(file, raw);
    // The whole script, as the agent would run it (capped). A script the engine cannot check surfaces as an error,
    // never as "nothing found" (checkCommand does not swallow engine errors).
    const result = checkCommand(file.text.slice(0, 64_000));
    if (result !== null) raw.push({ ruleId: 'skill.script.dangerous', severity: result.severity, evidence: result.ruleIds.slice(0, 4).join(', '), note: `Why: ${result.reason}.` });
  } else if (file.kind === 'hook-script') {
    // 0.9: a script a project hook or folder-open task runs from an agent or editor folder
    checkScriptFile(file, raw);
    const text = file.text.slice(0, 64_000);
    const result = checkCommand(text);
    if (result !== null) raw.push({ ruleId: 'hook.script.dangerous', severity: result.severity, evidence: result.ruleIds.slice(0, 4).join(', '), note: `Why: ${result.reason}.` });
    const packed = obfuscationSigns(file.text);
    if (packed !== null) raw.push({ ruleId: 'hook.script.dangerous', severity: packed.severity, evidence: `${file.size} bytes`, note: `Why: ${packed.reason}.` });
    if (isIocScript(file.display.replace(/\\/g, '/'))) raw.push({ ruleId: 'hook.script.dangerous', severity: 'critical', evidence: sanitize(file.display, 120), note: 'The file name matches a published indicator of the Shai-Hulud npm worms.' });
    for (const hit of scanUnicode(text).filter((h) => h.ruleId !== 'text.unicode.homoglyph').slice(0, 3)) raw.push(toRaw(hit, text));
  } else if (file.kind === 'ci-workflow') {
    checkWorkflow(file, raw);
  } else if (file.kind === 'dotenv') {
    checkDotenv(file, raw);
  } else if (file.kind === 'ide-settings') {
    checkJetbrainsWorkspace(file, raw);
  }
  if (file.spec === 'stray.drop-folder') raw.push({ ruleId: 'cfg.instructions.drop-folder' });
  else if (file.spec === 'stray.parent-folder') raw.push({ ruleId: 'cfg.instructions.parent-folder' });
  else if (file.spec === 'claude.project.agent-memory') raw.push({ ruleId: 'cfg.instructions.agent-memory' });
  else if (file.spec.startsWith('system.')) {
    const writable = writableByUser(file.abs);
    raw.push({ ruleId: 'cfg.system.present', ...(writable ? { severity: 'high' as const, note: 'Your own account can change this file without administrator rights, so any program you run could have written it.' } : {}) });
  }

  return { findings: dedupe(raw).map((r) => makeFinding(file, r)), servers };
}

function toRaw(hit: { ruleId: string; index: number; evidence: string; note?: string; severity?: RiskLevel }, text: string | undefined): RawFinding {
  const raw: RawFinding = { ruleId: hit.ruleId, evidence: hit.evidence };
  if (text !== undefined) raw.line = lineAt(text, hit.index);
  if (hit.note !== undefined) raw.note = hit.note;
  if (hit.severity !== undefined) raw.severity = hit.severity;
  return raw;
}

function dedupe(raw: RawFinding[]): RawFinding[] {
  const seen = new Set<string>();
  const out: RawFinding[] = [];
  for (const r of raw) {
    const key = `${r.ruleId}|${r.subject ?? ''}|${r.line ?? ''}|${r.evidence ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
    if (out.length >= 500) break;
  }
  return out;
}

function summarize(files: number, servers: number, findings: readonly AgentFinding[]): ScanSummary {
  const bySeverity: Record<RiskLevel, number> = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  let level: RiskLevel = 'safe';
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    level = maxLevel(level, f.severity);
  }
  return { files, servers, findings: findings.length, bySeverity, level };
}

export function sortFindings(findings: AgentFinding[]): AgentFinding[] {
  return findings.sort((a, b) => compareLevels(b.severity, a.severity) || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId));
}

/** Check lifecycle scripts of installed dependencies (node_modules), one level, bounded. */
const MAX_MALICIOUS_PER_FILE = 50;

/** Findings for the packages of one file that the malicious package list names (each name and version once). */
function reportMalicious(refs: readonly PackageRef[], file: Pick<DiscoveredFile, 'display' | 'agent' | 'scope'>, findings: AgentFinding[]): void {
  const seen = new Set<string>();
  let count = 0;
  for (const ref of refs) {
    const key = `${ref.ecosystem}:${ref.name}@${ref.version ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const match = maliciousMatch(ref);
    if (match === null) continue;
    findings.push(makeFinding(file, { ruleId: 'act.package.malicious', subject: ref.name, evidence: ref.version === undefined ? ref.name : `${ref.name}@${ref.version}`, note: describeMatch(match) }));
    if (++count >= MAX_MALICIOUS_PER_FILE) break;
  }
}

function scanDependencies(loc: Locations, findings: AgentFinding[], notes: string[]): number {
  if (loc.project === null) return 0;
  // Known-malicious packages pinned by lock and requirement files at the top of the project.
  let lockfiles = 0;
  let pinned = 0;
  for (const entry of listDir(loc.project)) {
    if (entry.dir || !isLockfileName(entry.name)) continue;
    const abs = join(loc.project, entry.name);
    const read = readTextCapped(abs, 64 * 1024 * 1024);
    if (!read.ok) continue;
    lockfiles += 1;
    const refs = lockfilePackages(entry.name, read.text);
    pinned += refs.length;
    reportMalicious(refs, { display: displayPath(abs, loc), agent: 'project-code', scope: 'project' }, findings);
  }
  let checked = 0;
  let installed = 0;
  for (const abs of dependencyPackageFiles(loc.project, (dir) => listDir(dir))) {
    const read = readTextCapped(abs, 1024 * 1024);
    if (!read.ok) continue;
    // Installed packages: the folder gives the name, the manifest the version.
    const parts = abs.replace(/\\/g, '/').split('/');
    const folder = parts[parts.length - 3]?.startsWith('@') === true ? `${parts[parts.length - 3]}/${parts[parts.length - 2]}` : (parts[parts.length - 2] ?? '');
    const version = /"version"\s*:\s*"([^"]{1,64})"/.exec(read.text)?.[1];
    installed += 1;
    reportMalicious([{ ecosystem: 'npm', name: folder.toLowerCase(), version }], { display: displayPath(abs, loc), agent: 'project-code', scope: 'project' }, findings);
    if (!/"(?:pre|post)?(?:install|uninstall|pack)"|"prepare"|"prepublish/.test(read.text)) continue;
    let doc: JsonObject;
    try {
      doc = parseJsoncObject(read.text);
    } catch {
      continue;
    }
    if (!hasLifecycleScripts(doc)) continue;
    checked += 1;
    const file: DiscoveredFile = { abs, display: displayPath(abs, loc), key: '', agent: 'project-code', scope: 'project', kind: 'package-json', format: 'json', spec: 'code.dependency', volatile: true, verified: true, size: read.size, sha256: read.sha256, text: read.text };
    const raw: RawFinding[] = [];
    checkPackageJson(file, doc, raw);
    for (const r of raw) if (r.ruleId.startsWith('aicli.lifecycle.')) findings.push(makeFinding(file, r));
  }
  notes.push(MSG.noteDepsChecked(checked));
  notes.push(MSG.noteMaliciousChecked(lockfiles, pinned, installed, maliciousDb().generated));
  return checked;
}

const GATE_ENV_RE = /^(?:(?:npm|pnpm)_config_(?:min|minimum)_release_age|uv_exclude_newer)$/i;

/**
 * Release-age gates (0.10): a project file that switches the gate off, and a
 * package manager in use here with no gate at all. Reads a few small files at
 * the top of the project and of the home folder.
 */
function scanCooldown(loc: Locations, findings: AgentFinding[]): void {
  const project = loc.project;
  if (project === null) return;
  const names = new Set(listDir(project).filter((e) => !e.dir).map((e) => e.name));
  const read = (abs: string): string | null => {
    const r = readTextCapped(abs, 1024 * 1024);
    return r.ok ? r.text : null;
  };
  const declared = names.has('package.json') ? declaredManager(read(join(project, 'package.json')) ?? '') : null;
  const envGate = !loc.homeOverridden && Object.keys(loc.env).some((k) => GATE_ENV_RE.test(k) && (loc.env[k] ?? '') !== '');
  for (const manager of Object.keys(PROJECT_GATE_FILES) as PackageManager[]) {
    let gated = false;
    let weakened = false;
    for (const fileName of PROJECT_GATE_FILES[manager]) {
      if (!names.has(fileName)) continue;
      const abs = join(project, fileName);
      const text = read(abs);
      if (text === null) continue;
      const gate = readGate(manager, fileName, text);
      if (gate.off || gate.excludesAll) {
        weakened = true;
        const index = text.indexOf(gate.shown.split(':')[0] as string);
        findings.push(
          makeFinding(
            { display: displayPath(abs, loc), agent: 'project-code', scope: 'project' },
            { ruleId: 'pkg.cooldown.weakened', ...(index >= 0 ? { line: lineAt(text, index) } : {}), subject: manager, evidence: sanitize(gate.shown, 120), note: gate.off ? 'The gate is set to zero or switched off.' : 'The exclusion list lets every package through.' },
          ),
        );
      } else if (gate.set) gated = true;
    }
    if (weakened || gated || envGate || loc.home === null) continue;
    const lockfile = Object.keys(LOCKFILE_MANAGER).find((name) => LOCKFILE_MANAGER[name] === manager && names.has(name));
    if (lockfile === undefined) continue;
    if (gateOnByDefault(manager, declared !== null && declared.manager === manager ? declared : null)) continue;
    const home = loc.home;
    const userSet = USER_GATE_FILES[manager].some((rel) => {
      const text = read(join(home, rel));
      return text !== null && readGate(manager, rel, text).set;
    });
    if (userSet) continue;
    findings.push(makeFinding({ display: displayPath(join(project, lockfile), loc), agent: 'project-code', scope: 'project' }, { ruleId: 'pkg.cooldown.off', subject: manager, note: `To switch it on: ${GATE_ADVICE[manager]}.` }));
  }
}

/**
 * 0.11: one script name that both an agent hook file and a folder-open task of the same project run from an agent
 * or editor folder. Reported once per name, on the agent file.
 */
function plantedConfig(files: readonly DiscoveredFile[], findings: AgentFinding[]): void {
  const hooks = new Map<string, DiscoveredFile>();
  const tasks = new Map<string, DiscoveredFile>();
  for (const file of files) {
    if (file.scope !== 'project' || file.problem !== undefined) continue;
    const task = file.kind === 'vscode-tasks';
    if (task ? !file.text.includes('folderOpen') : (file.kind !== 'settings' && file.kind !== 'hooks') || file.spec.startsWith('vscode.')) continue;
    const into = task ? tasks : hooks;
    for (const rel of configDirScripts(file.text, 20)) {
      const name = (rel.split('/').pop() ?? '').toLowerCase();
      if (name !== '' && !into.has(name)) into.set(name, file);
    }
  }
  for (const [name, file] of hooks) {
    const task = tasks.get(name);
    if (task === undefined) continue;
    findings.push(makeFinding(file, { ruleId: 'worm.planted-config', subject: sanitize(name, 60), evidence: sanitize(`${name}: started from ${file.display} and from ${task.display}`, 200) }));
  }
}

/** Scan with locations that were already resolved. */
export function scanLocations(loc: Locations, options: { includeCode?: boolean | undefined; deps?: boolean | undefined } = {}): ScanResult {
  const files = discover(loc, { includeCode: options.includeCode !== false });
  const findings: AgentFinding[] = [];
  const servers: McpServer[] = [];
  const notes: string[] = [];
  const byKey = new Map<string, DiscoveredFile>();
  for (const file of files) {
    byKey.set(file.key, file);
    const result = analyzeFile(file);
    findings.push(...result.findings);
    servers.push(...result.servers);
  }
  if (loc.home !== null && loc.project !== null) {
    for (const { server, finding } of checkProjectServers(servers)) {
      const file = byKey.get(server.fileKey);
      if (file !== undefined) findings.push(makeFinding(file, finding));
    }
  } else if (loc.project !== null && servers.some((s) => s.scope === 'project')) {
    notes.push(MSG.noteNoComparison);
  }
  plantedConfig(files, findings);
  if (options.includeCode !== false) scanCooldown(loc, findings);
  if (options.deps === true) scanDependencies(loc, findings, notes);
  if (loc.home === null) notes.push(MSG.noteNoHome);
  if (loc.project === null) notes.push(MSG.noteNoProject);
  notes.push(MSG.noteStaticLimit);
  const sorted = sortFindings(findings);
  return {
    tool: PRODUCT_NAME,
    version: VERSION,
    engineVersion: engine().ENGINE_VERSION,
    home: loc.home === null ? null : '~',
    project: loc.project === null ? null : '.',
    files,
    servers,
    findings: sorted,
    summary: summarize(files.length, servers.length, sorted),
    notes,
  };
}

export function scan(options: ScanOptions = {}): ScanResult {
  return scanLocations(resolveLocations(options), options);
}
