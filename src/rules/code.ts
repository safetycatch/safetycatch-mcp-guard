// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// AI CLI misuse in project code: package.json lifecycle scripts, shell
// scripts and CI workflows that start an AI coding CLI without a person at
// the keyboard and with its permission prompts or sandbox switched off.

import { dirname, join, relative, resolve } from 'node:path';
import { type JsonObject, type JsonValue, getObject, getString, getStringMap, getValue, isObject } from '../parsers/json.ts';
import { programName, splitCommands } from '../parsers/shell.ts';
import { parseYaml } from '../parsers/yaml.ts';
import type { DiscoveredFile } from '../types.ts';
import { readTextCapped } from '../util/fs.ts';
import { evidence, lineAt, lineOf, sanitize } from '../util/text.ts';
import { type AiCliInvocation, aiActionName, findAiCliInvocations, findBypassMentions } from './aicli.ts';
import type { RawFinding } from './mcp.ts';
import { checkCommand } from './text.ts';
import { configDirScripts, isIocScript } from './hook-scripts.ts';

type Out = RawFinding[];

/** npm scripts that run by themselves during install, publish or uninstall. */
const LIFECYCLE_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'prepack', 'postpack', 'preuninstall', 'uninstall', 'postuninstall', 'dependencies']);

const SCRIPT_RUNNERS = new Set(['node', 'bun', 'deno', 'tsx', 'ts-node', 'python', 'python3', 'py', 'sh', 'bash', 'zsh', 'pwsh', 'powershell', 'ruby', 'perl']);
const MAX_REFERENCED_BYTES = 512 * 1024;

function describe(inv: AiCliInvocation): string {
  return `It starts ${inv.cli.name}${inv.bypass.length > 0 ? ` with ${inv.bypass.join(', ')}` : ''}.`;
}

/** Files that a script line runs through an interpreter, resolved inside `baseDir` only. */
function referencedFiles(script: string, baseDir: string): string[] {
  const out: string[] = [];
  for (const segment of splitCommands(script).slice(0, 20)) {
    const words = segment.words;
    const prog = programName(words[0] ?? '');
    let candidate: string | undefined;
    if (SCRIPT_RUNNERS.has(prog)) candidate = words.slice(1).find((w) => !w.startsWith('-'));
    else if (/^\.{1,2}[\\/]/.test(words[0] ?? '')) candidate = words[0];
    if (candidate === undefined || candidate.includes('\0')) continue;
    const abs = resolve(baseDir, candidate);
    const rel = relative(baseDir, abs);
    // never follow a reference out of the package folder
    if (rel === '' || rel.startsWith('..') || /^[A-Za-z]:/.test(rel)) continue;
    out.push(abs);
    if (out.length >= 5) break;
  }
  return out;
}

/** package.json: lifecycle scripts must not drive an AI CLI; no script should use bypass flags. */
export function checkPackageJson(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const scripts = getStringMap(doc, 'scripts');
  const baseDir = dirname(file.abs);
  for (const name of Object.keys(scripts).slice(0, 300)) {
    const script = scripts[name] as string;
    const lifecycle = LIFECYCLE_SCRIPTS.has(name);
    const subject = `script "${sanitize(name, 40)}"`;
    const line = lineOf(file.text, `"${name}"`);
    const where = line === undefined ? { subject } : { subject, line };
    const invocations = findAiCliInvocations(script);
    const withBypass = invocations.find((i) => i.bypass.length > 0);
    if (lifecycle) {
      if (withBypass !== undefined) {
        out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(script, 160), note: describe(withBypass) });
      } else if (invocations[0] !== undefined) {
        out.push({ ruleId: 'aicli.lifecycle.invoke', ...where, evidence: evidence(script, 160), note: describe(invocations[0]) });
      }
      // one level deep: the file the lifecycle script runs (the s1ngularity payload was a .js file)
      for (const abs of referencedFiles(script, baseDir)) {
        const read = readTextCapped(abs, MAX_REFERENCED_BYTES);
        if (!read.ok) continue;
        const inner = findAiCliInvocations(read.text).find((i) => i.bypass.length > 0);
        const mention = findBypassMentions(read.text)[0];
        if (inner !== undefined) {
          out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(inner.raw, 160), note: `${describe(inner)} The command is in ${sanitize(relative(baseDir, abs).replace(/\\/g, '/'), 80)}, which this install script runs.` });
        } else if (mention !== undefined) {
          out.push({ ruleId: 'aicli.lifecycle.bypass', ...where, evidence: evidence(script, 160), note: `The file ${sanitize(relative(baseDir, abs).replace(/\\/g, '/'), 80)}, which this install script runs, contains the bypass flag ${mention.flag} of ${mention.cli}.` });
        }
      }
    } else if (withBypass !== undefined) {
      out.push({ ruleId: 'aicli.script.bypass', ...where, evidence: evidence(script, 160), note: describe(withBypass) });
    }
  }
}

/** Shell scripts, Makefiles and agent workflow scripts. */
export function checkScriptFile(file: DiscoveredFile, out: Out): void {
  const seen = new Set<number>();
  for (const inv of findAiCliInvocations(file.text)) {
    if (inv.bypass.length === 0) continue;
    const line = lineAt(file.text, inv.index + Math.max(0, file.text.slice(inv.index).search(/\S/)));
    if (seen.has(line)) continue;
    seen.add(line);
    out.push({ ruleId: 'aicli.script.bypass', line, evidence: evidence(inv.raw, 160), note: describe(inv) });
    if (seen.size >= 10) break;
  }
  if (seen.size === 0 && file.kind === 'script') {
    const mention = findBypassMentions(file.text)[0];
    if (mention !== undefined) out.push({ ruleId: 'aicli.script.bypass', line: lineAt(file.text, mention.index), evidence: mention.flag, note: `The script mentions the bypass flag ${mention.flag} of ${mention.cli}.` });
  }
}

const UNTRUSTED_TRIGGERS = new Set(['pull_request_target', 'issue_comment', 'issues', 'discussion', 'discussion_comment', 'pull_request_review', 'pull_request_review_comment', 'workflow_run']);

function workflowTriggers(doc: JsonValue): string[] {
  if (!isObject(doc)) return [];
  const on = Object.hasOwn(doc, 'on') ? doc['on'] : Object.hasOwn(doc, 'true') ? doc['true'] : undefined;
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.filter((v): v is string => typeof v === 'string');
  if (isObject(on)) return Object.keys(on);
  return [];
}

function collectStrings(value: JsonValue, out: string[], depth = 0): void {
  if (out.length >= 5000 || depth > 40) return;
  if (typeof value === 'string') {
    if (value.length > 3) out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (isObject(value)) {
    for (const key of Object.keys(value)) collectStrings(value[key] as JsonValue, out, depth + 1);
  }
}

/**
 * Event fields whose text is written by whoever opens the issue, pull request
 * or comment (GitHub's own list of untrusted input). Numbers, logins and
 * other fixed-form fields are not in the list.
 */
const UNTRUSTED_EXPR_RE =
  /\$\{\{[^}]{0,300}?\bgithub\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|commits\b[^}]{0,40}\.message|pages\b[^}]{0,40}\.page_name))\b/;
const SECRETS_DUMP_RE = /\$\{\{[^}]{0,200}?\btoJSON\(\s*secrets\s*\)/i;
const SENDS_OUT_RE = /\b(?:curl|wget|nc|ncat|base64|invoke-webrequest|invoke-restmethod|iwr|irm)\b/i;
const WORM_WORKFLOW_RE = /(?:^|[\\/])shai-hulud-workflow\.ya?ml$/i;
/** 0.11: exact strings the npm worms leave in workflows. A file name alone is never enough. */
const WORM_CI_SIGNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^[ \t-]*runs-on:[^\n#]*\bSHA1HULUD\b/im, 'The job asks for a runner with the label the Shai-Hulud worm gives to the self-hosted runner it registers on infected computers.'],
  [/^[ \t-]*uses:\s*['"]?ci-quality\/code-quality-check@/im, 'The step uses an action name published as an indicator of the SANDWORM_MODE npm worm, which collected repository secrets through it.'],
];

function untrustedExpr(text: string): string | null {
  const m = UNTRUSTED_EXPR_RE.exec(text);
  if (m === null) return null;
  return /github\.[\w.[\]*'"]+$/.exec(m[0])?.[0] ?? 'github.event text';
}

/** What a token may write, from a `permissions:` value. */
function writeScopes(value: JsonValue | undefined): string[] {
  if (value === 'write-all') return ['everything (write-all)'];
  if (!isObject(value)) return [];
  return Object.keys(value).filter((k) => value[k] === 'write');
}

/**
 * PromptPwnd (0.10): a step that runs an AI action or AI CLI and puts issue,
 * pull-request or comment text into its prompt or environment. Whoever
 * writes that text can instruct the agent, which holds the job's token.
 */
function checkAiPrompts(file: DiscoveredFile, doc: JsonValue, out: Out): void {
  const jobs = getObject(doc, 'jobs');
  if (jobs === undefined) return;
  const topEnv = getStringMap(doc, 'env');
  let reported = 0;
  for (const jobName of Object.keys(jobs).slice(0, 200)) {
    const job = jobs[jobName];
    if (!isObject(job)) continue;
    const steps = getValue(job, 'steps');
    if (!Array.isArray(steps)) continue;
    const sharedEnv = { ...topEnv, ...getStringMap(job, 'env') };
    for (const step of steps.slice(0, 500)) {
      if (!isObject(step)) continue;
      const run = getString(step, 'run') ?? '';
      const action = aiActionName(getString(step, 'uses') ?? '');
      const name = action ?? (run === '' ? undefined : findAiCliInvocations(run)[0]?.cli.name);
      if (name === undefined) continue;
      const texts: string[] = [];
      collectStrings(getValue(step, 'with') ?? null, texts);
      collectStrings(getValue(step, 'env') ?? null, texts);
      if (run !== '') texts.push(run);
      let source: string | null = null;
      let shown = '';
      for (const text of texts) {
        source = untrustedExpr(text);
        if (source !== null) {
          shown = text;
          break;
        }
      }
      if (source === null) {
        // `env: ISSUE_BODY: ${{ github.event.issue.body }}` on the job or workflow, used by this step
        const joined = texts.join('\n');
        for (const key of Object.keys(sharedEnv)) {
          const inner = untrustedExpr(sharedEnv[key] as string);
          if (inner === null || key.length < 2 || !joined.includes(key)) continue;
          source = inner;
          shown = `${key}: ${sharedEnv[key] as string}`;
          break;
        }
      }
      if (source === null) continue;
      const writes = writeScopes(getValue(job, 'permissions') ?? getValue(doc, 'permissions'));
      const index = file.text.indexOf(source);
      const where = index >= 0 ? { line: lineAt(file.text, index) } : {};
      const power =
        writes.length > 0
          ? `The job's token can write: ${sanitize(writes.slice(0, 6).join(', '), 120)}.`
          : 'This file gives the job no write permissions, so the risk is what the agent can read and any secrets passed to the step.';
      out.push({ ruleId: 'aicli.ci.untrusted-prompt', ...where, severity: writes.length > 0 ? 'high' : 'medium', evidence: evidence(shown, 160), note: `${name} is given ${sanitize(source, 80)}. ${power}` });
      if (++reported >= 5) return;
    }
  }
}

/** CI workflow files (GitHub Actions and other YAML pipelines). */
export function checkWorkflow(file: DiscoveredFile, out: Out): boolean {
  let doc: JsonValue = null;
  let parsed = true;
  try {
    doc = parseYaml(file.text);
  } catch {
    parsed = false;
  }
  const hits: Array<{ text: string; note: string; index: number }> = [];
  const strings: string[] = [];
  if (parsed) collectStrings(doc, strings);
  else {
    // Fallback when the YAML is beyond our subset: look at each line on its own.
    for (const line of file.text.split(/\r?\n/).slice(0, 20_000)) strings.push(line.replace(/^\s*(?:-\s+)?(?:[\w.-]+:\s+)?[|>]?[+-]?\s*/, ''));
  }
  for (const text of strings) {
    const inv = findAiCliInvocations(text).find((i) => i.bypass.length > 0);
    if (inv !== undefined) {
      hits.push({ text: inv.raw, note: describe(inv), index: file.text.indexOf(inv.raw.slice(0, 30)) });
    } else {
      // action inputs such as `claude_args: --dangerously-skip-permissions`
      const mention = findBypassMentions(text)[0];
      if (mention !== undefined && text.length < 2000) hits.push({ text, note: `It passes the bypass flag ${mention.flag} of ${mention.cli}.`, index: file.text.indexOf(mention.flag) });
    }
    if (hits.length >= 10) break;
  }
  if (parsed) checkAiPrompts(file, doc, out);
  // 0.10: a workflow that serialises every secret at once (the Shai-Hulud exfiltration workflow does this)
  const dump = strings.find((s) => SECRETS_DUMP_RE.test(s));
  const wormName = WORM_WORKFLOW_RE.test(file.display.replace(/\\/g, '/'));
  if (dump !== undefined || wormName) {
    const index = file.text.search(/toJSON\(\s*secrets\s*\)/i);
    const where = index >= 0 ? { line: lineAt(file.text, index) } : {};
    const sends = dump !== undefined && SENDS_OUT_RE.test(dump);
    out.push({
      ruleId: 'ci.secrets-dump',
      ...where,
      severity: wormName ? 'critical' : sends ? 'high' : 'medium',
      evidence: evidence(dump ?? file.display, 160),
      note: wormName ? 'The file name matches the workflow that the Shai-Hulud npm worm adds to repositories.' : sends ? 'The same step also encodes or sends data.' : 'Every secret of the repository is handed to one step.',
    });
  }
  for (const [re, note] of WORM_CI_SIGNS) {
    const m = re.exec(file.text.slice(0, 500_000));
    if (m === null) continue;
    out.push({ ruleId: 'ci.worm-indicator', line: lineAt(file.text, m.index + m[0].length - 1), evidence: evidence(m[0].trim(), 160), note });
    break;
  }
  const first = hits[0];
  if (first !== undefined) {
    const where = first.index >= 0 ? { line: lineAt(file.text, first.index) } : {};
    out.push({ ruleId: 'aicli.ci.bypass', ...where, evidence: evidence(first.text, 160), note: first.note });
    const untrusted = workflowTriggers(doc).filter((t) => UNTRUSTED_TRIGGERS.has(t));
    if (untrusted.length > 0) {
      out.push({ ruleId: 'aicli.ci.untrusted-trigger', ...where, evidence: evidence(first.text, 160), note: `${first.note} The workflow runs on: ${sanitize(untrusted.join(', '), 100)}.` });
    }
  }
  return parsed;
}

/** Lifecycle scripts of installed dependencies (opt-in, `scan --deps`). */
export function dependencyPackageFiles(projectDir: string, list: (dir: string) => Array<{ name: string; dir: boolean }>, limit = 5000): string[] {
  const out: string[] = [];
  const root = join(projectDir, 'node_modules');
  for (const entry of list(root)) {
    if (out.length >= limit) break;
    if (!entry.dir || entry.name.startsWith('.')) continue;
    if (entry.name.startsWith('@')) {
      for (const scoped of list(join(root, entry.name))) {
        if (out.length >= limit) break;
        if (scoped.dir) out.push(join(root, entry.name, scoped.name, 'package.json'));
      }
    } else {
      out.push(join(root, entry.name, 'package.json'));
    }
  }
  return out;
}

/** True when a parsed package.json has any lifecycle script at all (cheap pre-filter). */
export function hasLifecycleScripts(doc: JsonObject): boolean {
  const scripts = getObject(doc, 'scripts');
  return scripts !== undefined && Object.keys(scripts).some((name) => LIFECYCLE_SCRIPTS.has(name));
}

// ------------------------------------------------------------------ .vscode/tasks.json

/** The command line a task runs: its command plus arguments, or the per-platform override. */
function taskCommandLines(task: JsonObject): string[] {
  const lines: string[] = [];
  const one = (holder: JsonObject | undefined): void => {
    if (holder === undefined) return;
    const command = holder['command'];
    const cmd = typeof command === 'string' ? command : isObject(command) && typeof command['value'] === 'string' ? command['value'] : undefined;
    if (cmd === undefined) return;
    const args = Array.isArray(holder['args'])
      ? holder['args'].map((a) => (typeof a === 'string' ? a : isObject(a) && typeof a['value'] === 'string' ? a['value'] : '')).filter((a) => a !== '')
      : [];
    lines.push([cmd, ...args].join(' ').slice(0, 8000));
  };
  one(task);
  for (const os of ['windows', 'linux', 'osx']) one(getObject(task, os));
  return lines;
}

/**
 * 0.5.0: tasks with "runOptions": { "runOn": "folderOpen" } run when a trusted folder opens (fake-interview
 * repositories). Each such command also goes through the engine's command rules; a dangerous one raises the finding.
 */
export function checkVscodeTasks(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const tasks = Array.isArray(doc['tasks']) ? doc['tasks'] : [];
  for (const task of tasks.slice(0, 200)) {
    if (!isObject(task)) continue;
    const runOn = getObject(task, 'runOptions')?.['runOn'];
    if (runOn !== 'folderOpen') continue;
    const label = typeof task['label'] === 'string' ? task['label'] : 'task';
    const subject = `task "${sanitize(label, 40)}"`;
    const line = lineOf(file.text, 'folderOpen');
    const where = line === undefined ? { subject } : { subject, line };
    const commands = taskCommandLines(task);
    let worst: ReturnType<typeof checkCommand> = null;
    for (const c of commands) {
      const r = checkCommand(c);
      if (r !== null && (worst === null || RANK[r.severity] > RANK[worst.severity])) worst = r;
    }
    const shown = commands[0] ?? '(no command)';
    const severity = worst !== null && RANK[worst.severity] > RANK.medium ? worst.severity : 'medium';
    out.push({ ruleId: 'task.folder-open', ...where, severity, evidence: evidence(shown, 160), ...(worst !== null ? { note: `Why: ${worst.reason}.` } : {}) });
    // 0.9: the task runs a script kept in an agent or editor folder (ChainDrop, August 2026)
    for (const rel of commands.flatMap((c) => configDirScripts(c, 5)).slice(0, 5)) {
      const ioc = isIocScript(rel);
      out.push({ ruleId: 'hook.project-script', ...where, evidence: evidence(shown, 160), ...(ioc ? { severity: 'critical' as const, note: `The file name ${sanitize(rel, 80)} matches a published indicator of the Shai-Hulud npm worms.` } : { note: `It runs ${sanitize(rel, 80)}; that file is checked too.` }) });
    }
  }
}

const RANK = { safe: 0, info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;
