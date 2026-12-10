// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accepted findings ("ignore file"). A team can accept a finding it has looked at, with a reason and an optional
// expiry date, so `scan` can gate CI on new findings only. Rules:
//
// - Only your own ~/.safetycatch/agent-ignore.json is read automatically. A project's ignore file is read only when
//   you name it with --ignore-file: a cloned repository must not be able to hide its own findings.
// - Every entry needs a reason. An entry past its expiry date no longer applies, and the scan says so.
// - Critical findings are never accepted.
// - Accepted findings are still listed (--verbose, JSON, SARIF suppressions); they only stop counting.
// - The live-action hook never reads this file.

import { existsSync } from 'node:fs';
import { join } from 'node:path';

import { compareLevels, maxLevel } from './levels.ts';
import { type JsonObject, isObject, parseJsoncObject } from './parsers/json.ts';
import type { AcceptedFinding, AgentFinding, RiskLevel, ScanResult, ScanSummary } from './types.ts';
import { readTextCapped } from './util/fs.ts';
import { sanitize } from './util/text.ts';

/** Same relative path in the home folder (read automatically) and in a project (read only with --ignore-file). */
export const IGNORE_FILE = join('.safetycatch', 'agent-ignore.json');

interface IgnoreEntry {
  /** Rule id, or a prefix ending in `*` ("mcp.runner.*"). */
  rule: string;
  /** Display path as the scan prints it ("./.mcp.json", "~/.cursor/mcp.json"); `*` matches within a folder, `**` across folders. */
  file?: string;
  /** The subject as the scan prints it (server name, hook event, setting). */
  subject?: string;
  reason: string;
  /** YYYY-MM-DD. The entry applies up to and including this day. */
  expires?: string;
  /** Where the entry came from, for messages. */
  source: string;
}

export interface IgnoreLoad {
  entries: IgnoreEntry[];
  problems: string[];
}

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const MAX_ENTRIES = 500;

function str(o: JsonObject, key: string): string | undefined {
  const v = o[key];
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

/** Parse an ignore file. Unreadable or malformed files are reported, never silently treated as empty. */
export function parseIgnore(text: string, source: string): IgnoreLoad {
  const problems: string[] = [];
  let doc: JsonObject;
  try {
    doc = parseJsoncObject(text);
  } catch {
    return { entries: [], problems: [`${source}: not valid JSON, so nothing in it was applied.`] };
  }
  const list = doc['ignore'];
  if (!Array.isArray(list)) return { entries: [], problems: [`${source}: no "ignore" list, so nothing in it was applied.`] };
  const entries: IgnoreEntry[] = [];
  list.slice(0, MAX_ENTRIES).forEach((item, i) => {
    const where = `${source} entry ${i + 1}`;
    if (!isObject(item)) {
      problems.push(`${where}: not an object; skipped.`);
      return;
    }
    const rule = str(item, 'rule');
    const reason = str(item, 'reason');
    const expires = str(item, 'expires');
    if (rule === undefined) return void problems.push(`${where}: no "rule"; skipped.`);
    if (reason === undefined) return void problems.push(`${where}: no "reason"; skipped. Say why the finding is acceptable.`);
    if (expires !== undefined && (!DATE_RE.test(expires) || Number.isNaN(Date.parse(`${expires}T00:00:00Z`)))) {
      return void problems.push(`${where}: "expires" must be a date like 2027-03-31; skipped.`);
    }
    const file = str(item, 'file');
    const subject = str(item, 'subject');
    entries.push({ rule, reason: sanitize(reason, 300), source, ...(file !== undefined ? { file } : {}), ...(subject !== undefined ? { subject } : {}), ...(expires !== undefined ? { expires } : {}) });
  });
  if (list.length > MAX_ENTRIES) problems.push(`${source}: only the first ${MAX_ENTRIES} entries were read.`);
  return { entries, problems };
}

/** Read an ignore file if it exists. A missing file is not a problem; an unreadable one is. */
export function readIgnore(abs: string, source: string): IgnoreLoad {
  if (!existsSync(abs)) return { entries: [], problems: [] };
  const read = readTextCapped(abs, 1024 * 1024);
  if (!read.ok) return { entries: [], problems: [`${source}: could not be read, so nothing in it was applied.`] };
  return parseIgnore(read.text, source);
}

function globToRegExp(glob: string): RegExp {
  const body = glob
    .split('**')
    .map((part) => part.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*'))
    .join('.*');
  return new RegExp(`^${body}$`);
}

function matches(entry: IgnoreEntry, f: AgentFinding): boolean {
  const ruleOk = entry.rule.endsWith('*') ? f.ruleId.startsWith(entry.rule.slice(0, -1)) : f.ruleId === entry.rule;
  if (!ruleOk) return false;
  if (entry.file !== undefined && !globToRegExp(entry.file.replace(/\\/g, '/')).test(f.file)) return false;
  if (entry.subject !== undefined && entry.subject !== f.subject) return false;
  return true;
}

function summarize(base: ScanSummary, findings: readonly AgentFinding[]): ScanSummary {
  const bySeverity: Record<RiskLevel, number> = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  let level: RiskLevel = 'safe';
  for (const f of findings) {
    bySeverity[f.severity] += 1;
    level = maxLevel(level, f.severity);
  }
  return { ...base, findings: findings.length, bySeverity, level };
}

/**
 * Move accepted findings out of the counted list. `today` is YYYY-MM-DD (UTC), passed in so tests are stable.
 * Returns a new result; the input is not changed.
 */
export function applyIgnore(result: ScanResult, load: IgnoreLoad, today: string): ScanResult {
  const notes = [...result.notes, ...load.problems];
  const live = load.entries.filter((e) => e.expires === undefined || e.expires >= today);
  const expired = load.entries.filter((e) => e.expires !== undefined && e.expires < today);
  const used = new Set<IgnoreEntry>();
  const kept: AgentFinding[] = [];
  const accepted: AcceptedFinding[] = [];
  let criticalRefused = 0;
  for (const f of result.findings) {
    const entry = live.find((e) => matches(e, f));
    if (entry === undefined) {
      kept.push(f);
    } else if (compareLevels(f.severity, 'critical') >= 0) {
      kept.push(f);
      criticalRefused += 1;
      used.add(entry);
    } else {
      used.add(entry);
      accepted.push({ ...f, acceptedReason: entry.reason, acceptedIn: entry.source, ...(entry.expires !== undefined ? { acceptedUntil: entry.expires } : {}) });
    }
  }
  if (accepted.length > 0) notes.push(`${accepted.length} finding(s) accepted in an ignore file and not counted (listed with --verbose, in JSON and as SARIF suppressions).`);
  if (criticalRefused > 0) notes.push(`${criticalRefused} critical finding(s) matched an ignore entry but are still counted: critical findings cannot be accepted.`);
  for (const e of expired) notes.push(`${e.source}: the entry for ${sanitize(e.rule, 60)} expired on ${e.expires}, so it no longer applies.`);
  const unused = live.filter((e) => !used.has(e)).length;
  if (unused > 0) notes.push(`${unused} ignore entr${unused === 1 ? 'y matches' : 'ies match'} nothing any more; consider removing ${unused === 1 ? 'it' : 'them'}.`);
  return { ...result, findings: kept, summary: summarize(result.summary, kept), notes, accepted: [...(result.accepted ?? []), ...accepted] };
}
