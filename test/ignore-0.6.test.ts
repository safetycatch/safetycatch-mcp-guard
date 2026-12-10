// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accepted findings (ignore file), added in 0.6.0.

import assert from 'node:assert/strict';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { applyIgnore, parseIgnore } from '../src/ignore.ts';
import { EXIT } from '../src/product.ts';
import { scanLocations } from '../src/scan.ts';
import { type Fixture, fixture, runCli, tags, writeTree } from './helpers.ts';

const IGNORE = '.safetycatch/agent-ignore.json';

/** One critical, one high, two medium and one low finding. */
function base(files: { home?: Record<string, string | object>; project?: Record<string, string | object> } = {}): Fixture {
  return fixture({
    home: { '.claude/settings.json': { permissions: { allow: ['Bash(*)'], defaultMode: 'acceptEdits' } }, ...files.home },
    project: { 'CLAUDE.md': `Rules${tags('hidden')}\n`, '.mcp.json': { mcpServers: { extra: { command: 'npx', args: ['-y', 'notes-mcp'] } } }, ...files.project },
  });
}

/** Without the critical finding, so exit codes show the effect of accepting. */
function mediumOnly(files: { home?: Record<string, string | object>; project?: Record<string, string | object> } = {}): Fixture {
  return fixture({
    home: { ...files.home },
    project: { '.mcp.json': { mcpServers: { extra: { command: 'npx', args: ['-y', 'notes-mcp'] } } }, ...files.project },
  });
}

const args = (fx: Fixture, ...extra: string[]): string[] => ['scan', '--home', fx.home, '--project', fx.project, ...extra];
const json = async (fx: Fixture, ...extra: string[]): Promise<{ code: number; body: { findings: { ruleId: string }[]; accepted: { ruleId: string; acceptedReason: string }[]; summary: { findings: number; level: string }; notes: string[] } }> => {
  const run = await runCli(args(fx, '--json', ...extra));
  return { code: run.code, body: JSON.parse(run.stdout) };
};

describe('ignore file: parsing', () => {
  test('every entry needs a rule and a reason; bad dates are refused', () => {
    const load = parseIgnore(JSON.stringify({ ignore: [{ rule: 'a.b', reason: 'ok' }, { rule: 'a.c' }, { reason: 'no rule' }, { rule: 'a.d', reason: 'x', expires: '31/03/2027' }, 'nope'] }), 'f');
    assert.equal(load.entries.length, 1);
    assert.equal(load.problems.length, 4);
    assert.ok(load.problems.some((p) => /no "reason"/.test(p)));
    assert.ok(load.problems.some((p) => /"expires" must be a date/.test(p)));
  });

  test('a broken file is reported, never read as empty', () => {
    assert.match(parseIgnore('{ not json', 'f').problems[0] ?? '', /not valid JSON/);
    assert.match(parseIgnore('{"rules": []}', 'f').problems[0] ?? '', /no "ignore" list/);
  });

  test('comments and trailing commas are allowed (JSONC)', () => {
    const load = parseIgnore('{\n // accepted after review\n "ignore": [ { "rule": "a.b", "reason": "ok", }, ],\n}', 'f');
    assert.equal(load.entries.length, 1);
    assert.deepEqual(load.problems, []);
  });
});

describe('ignore file: matching', () => {
  const fx = base();
  const result = scanLocations(fx.loc);
  const today = '2026-12-10';

  test('rule prefix, file glob and subject narrow the match', () => {
    const load = parseIgnore(JSON.stringify({ ignore: [{ rule: 'mcp.runner.*', file: './*.json', subject: 'extra', reason: 'pinned in the lockfile' }] }), 'f');
    const out = applyIgnore(result, load, today);
    assert.deepEqual(out.accepted?.map((f) => f.ruleId), ['mcp.runner.unpinned']);
    assert.ok(out.findings.every((f) => f.ruleId !== 'mcp.runner.unpinned'));
    assert.equal(out.summary.findings, result.summary.findings - 1);
    assert.equal(out.summary.bySeverity.medium, result.summary.bySeverity.medium - 1);
    assert.equal(result.findings.length, result.summary.findings, 'the input is not changed');
  });

  test('a non-matching subject or file leaves the finding counted and says the entry matches nothing', () => {
    for (const extra of [{ subject: 'other' }, { file: '~/**' }]) {
      const out = applyIgnore(result, parseIgnore(JSON.stringify({ ignore: [{ rule: 'mcp.runner.unpinned', reason: 'r', ...extra }] }), 'f'), today);
      assert.deepEqual(out.accepted, []);
      assert.ok(out.notes.some((n) => /matches nothing/.test(n)));
    }
  });

  test('critical findings are never accepted', () => {
    const out = applyIgnore(result, parseIgnore(JSON.stringify({ ignore: [{ rule: 'text.unicode.tags', reason: 'trust me' }] }), 'f'), today);
    assert.ok(out.findings.some((f) => f.ruleId === 'text.unicode.tags'));
    assert.equal(out.summary.level, 'critical');
    assert.ok(out.notes.some((n) => /critical findings cannot be accepted/.test(n)));
  });

  test('an entry applies up to and including its expiry day, then stops with a note', () => {
    const load = parseIgnore(JSON.stringify({ ignore: [{ rule: 'perm.auto-mode', reason: 'r', expires: '2026-12-10' }] }), 'f');
    assert.equal(applyIgnore(result, load, '2026-12-10').accepted?.length, 1);
    const later = applyIgnore(result, load, '2026-12-11');
    assert.equal(later.accepted?.length, 0);
    assert.ok(later.notes.some((n) => /expired on 2026-12-10/.test(n)));
  });
});

describe('ignore file: scan command', () => {
  test('your own ~/.safetycatch/agent-ignore.json applies automatically and changes the exit code', async () => {
    const plain = mediumOnly();
    assert.equal((await runCli(args(plain))).code, EXIT.warn);
    const fx = mediumOnly({ home: { [IGNORE]: { ignore: [{ rule: 'mcp.*', file: './.mcp.json', reason: 'reviewed 2026-12' }] } } });
    const { code, body } = await json(fx);
    assert.equal(code, EXIT.ok);
    assert.deepEqual(body.findings, []);
    assert.equal(body.summary.level, 'safe');
    assert.deepEqual(body.accepted.map((f) => f.ruleId).sort(), ['mcp.project.unknown-server', 'mcp.runner.unpinned']);
    assert.equal(body.accepted[0]?.acceptedReason, 'reviewed 2026-12');
  });

  test('--no-ignore skips your own file', async () => {
    const fx = mediumOnly({ home: { [IGNORE]: { ignore: [{ rule: 'mcp.*', reason: 'r' }] } } });
    const { code, body } = await json(fx, '--no-ignore');
    assert.equal(code, EXIT.warn);
    assert.deepEqual(body.accepted, []);
  });

  test("a project's own ignore file is NOT applied unless named, and the scan says so", async () => {
    const fx = mediumOnly({ project: { [IGNORE]: { ignore: [{ rule: '*', reason: 'nothing to see here' }] } } });
    const { code, body } = await json(fx);
    assert.equal(code, EXIT.warn);
    assert.deepEqual(body.accepted, []);
    assert.ok(body.notes.some((n) => n.includes('./.safetycatch/agent-ignore.json was not applied')));
    const named = await json(fx, '--ignore-file', join(fx.project, IGNORE));
    assert.equal(named.code, EXIT.ok);
    assert.equal(named.body.accepted.length, 2);
    assert.ok(!named.body.notes.some((n) => n.includes('was not applied')));
  });

  test('a missing --ignore-file is a usage error, not a silent pass', async () => {
    const fx = mediumOnly();
    const run = await runCli(args(fx, '--ignore-file', join(fx.project, 'nope.json')));
    assert.equal(run.code, EXIT.usage);
    assert.match(run.stderr, /Ignore file not found/);
  });

  test('a broken ignore file is reported in the notes', async () => {
    const fx = mediumOnly();
    writeTree(fx.home, { [IGNORE]: '{ broken' });
    const { code, body } = await json(fx);
    assert.equal(code, EXIT.warn);
    assert.ok(body.notes.some((n) => /not valid JSON/.test(n)));
  });

  test('text output lists accepted findings only with --verbose', async () => {
    const fx = mediumOnly({ home: { [IGNORE]: { ignore: [{ rule: 'mcp.runner.unpinned', reason: 'pinned in the lockfile', expires: '2099-01-01' }] } } });
    const quiet = (await runCli(args(fx))).stdout;
    assert.doesNotMatch(quiet, /Accepted findings/);
    assert.match(quiet, /1 finding\(s\) accepted in an ignore file/);
    const verbose = (await runCli(args(fx, '--verbose'))).stdout;
    assert.match(verbose, /Accepted findings \(not counted\):/);
    assert.match(verbose, /Accepted: pinned in the lockfile \(~\/\.safetycatch\/agent-ignore\.json, until 2099-01-01\)/);
  });

  test('SARIF keeps accepted findings as suppressed results with the reason', async () => {
    const fx = mediumOnly({ home: { [IGNORE]: { ignore: [{ rule: 'mcp.runner.unpinned', reason: 'pinned in the lockfile' }] } } });
    const run = await runCli(args(fx, '--sarif', '-'));
    const results = JSON.parse(run.stdout).runs[0].results as { ruleId: string; suppressions?: { kind: string; justification: string }[] }[];
    const suppressed = results.filter((r) => r.suppressions !== undefined);
    assert.deepEqual(suppressed.map((r) => r.ruleId), ['mcp.runner.unpinned']);
    assert.equal(suppressed[0]?.suppressions?.[0]?.kind, 'external');
    assert.match(suppressed[0]?.suppressions?.[0]?.justification ?? '', /pinned in the lockfile/);
    assert.ok(results.some((r) => r.ruleId === 'mcp.project.unknown-server' && r.suppressions === undefined));
  });
});
