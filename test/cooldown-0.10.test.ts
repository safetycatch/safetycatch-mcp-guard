// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.10: release-age gates ("dependency cooldown"). Whether a gate is set, whether a project file switches it off,
// and install commands that override it.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { declaredManager, gateOnByDefault, gateOverrideFlag, readGate } from '../src/rules/cooldown.ts';
import { byRule, scanFixture } from './helpers.ts';

describe('reading the gate from each configuration file', () => {
  test('npm: min-release-age and before in .npmrc', () => {
    assert.deepEqual(readGate('npm', '.npmrc', '; registry\nregistry=https://registry.npmjs.org/\nmin-release-age=7\n'), { set: true, off: false, excludesAll: false, shown: 'min-release-age: 7' });
    assert.equal(readGate('npm', '.npmrc', 'min-release-age = 0\n').off, true);
    assert.equal(readGate('npm', '.npmrc', 'before=2026-01-01\n').set, true);
    assert.equal(readGate('npm', '.npmrc', 'min-release-age=7\nmin-release-age-exclude[]=*\n').excludesAll, true);
    assert.equal(readGate('npm', '.npmrc', 'min-release-age=7\nmin-release-age-exclude[]=typescript\n').excludesAll, false);
    assert.equal(readGate('npm', '.npmrc', '# min-release-age=0\nfund=false\n').set, false);
  });

  test('pnpm: pnpm-workspace.yaml, and the older .npmrc spelling', () => {
    assert.equal(readGate('pnpm', 'pnpm-workspace.yaml', 'packages:\n  - packages/*\nminimumReleaseAge: 1440\n').set, true);
    assert.equal(readGate('pnpm', 'pnpm-workspace.yaml', 'minimumReleaseAge: 0\n').off, true);
    assert.equal(readGate('pnpm', 'pnpm-workspace.yaml', "minimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n  - '*'\n").excludesAll, true);
    assert.equal(readGate('pnpm', 'pnpm-workspace.yaml', "minimumReleaseAge: 1440\nminimumReleaseAgeExclude:\n  - '@types/*'\n").excludesAll, false);
    assert.equal(readGate('pnpm', '.npmrc', 'minimum-release-age=0\n').off, true);
    assert.equal(readGate('pnpm', 'pnpm-workspace.yaml', 'packages:\n  - app\n').set, false);
  });

  test('Yarn, Bun and uv', () => {
    assert.equal(readGate('yarn', '.yarnrc.yml', 'nodeLinker: node-modules\nnpmMinimalAgeGate: 3d\n').set, true);
    assert.equal(readGate('yarn', '.yarnrc.yml', 'npmMinimalAgeGate: 0\n').off, true);
    assert.equal(readGate('yarn', '.yarnrc.yml', 'npmMinimalAgeGate: "0d"\n').off, true);
    assert.equal(readGate('bun', 'bunfig.toml', '[install]\nminimumReleaseAge = 259200\n').set, true);
    assert.equal(readGate('bun', 'bunfig.toml', '[install]\nminimumReleaseAge = 0\n').off, true);
    assert.equal(readGate('bun', 'bunfig.toml', '[test]\ncoverage = true\n').set, false);
    assert.equal(readGate('uv', 'uv.toml', 'exclude-newer = "7 days"\n').set, true);
    assert.equal(readGate('uv', 'pyproject.toml', '[project]\nname = "x"\n\n[tool.uv]\nexclude-newer = false\n').off, true);
    assert.equal(readGate('uv', 'pyproject.toml', '[project]\nexclude-newer = "1 week"\n').set, false);
  });

  test('a file that cannot be parsed is "not set", never an error', () => {
    assert.equal(readGate('bun', 'bunfig.toml', '[install\n= = =').set, false);
    assert.equal(readGate('yarn', '.yarnrc.yml', '? [complex\n').set, false);
  });
});

describe('built-in defaults by version', () => {
  test('pnpm 11 and Yarn 4.15 gate by themselves; older ones do not; an unknown version is not reported', () => {
    assert.equal(gateOnByDefault('pnpm', { major: 11, minor: 0 }), true);
    assert.equal(gateOnByDefault('pnpm', { major: 10, minor: 16 }), false);
    assert.equal(gateOnByDefault('pnpm', null), true);
    assert.equal(gateOnByDefault('yarn', { major: 4, minor: 15 }), true);
    assert.equal(gateOnByDefault('yarn', { major: 4, minor: 9 }), false);
    assert.equal(gateOnByDefault('yarn', { major: 1, minor: 22 }), false);
    assert.equal(gateOnByDefault('npm', null), false);
  });

  test('packageManager in package.json', () => {
    assert.deepEqual(declaredManager('{"name":"x","packageManager":"pnpm@10.4.1"}'), { manager: 'pnpm', major: 10, minor: 4 });
    assert.equal(declaredManager('{"name":"x"}'), null);
  });
});

describe('scan', () => {
  const lock = '{"name":"demo","lockfileVersion":3,"packages":{}}';

  test('a project file that sets the gate to zero is medium', () => {
    const hits = byRule(scanFixture({ project: { 'pnpm-workspace.yaml': 'minimumReleaseAge: 0\n', 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" } }), 'pkg.cooldown.weakened');
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.severity, 'medium');
    assert.equal(hits[0]?.file, './pnpm-workspace.yaml');
    assert.equal(hits[0]?.line, 1);
  });

  test('an exclusion list that lets everything through is medium', () => {
    assert.equal(byRule(scanFixture({ project: { '.npmrc': 'min-release-age=7\nmin-release-age-exclude[]=*\n' } }), 'pkg.cooldown.weakened').length, 1);
  });

  test('npm lock file and no gate anywhere is low advice', () => {
    const result = scanFixture({ home: { '.gitconfig': '' }, project: { 'package-lock.json': lock } });
    const hits = byRule(result, 'pkg.cooldown.off');
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.severity, 'low');
    assert.match(hits[0]?.detail ?? '', /min-release-age=7/);
  });

  test('quiet: a gate in the project, a gate in the home folder, no lock file, pnpm without a stated version', () => {
    assert.equal(byRule(scanFixture({ home: { '.gitconfig': '' }, project: { 'package-lock.json': lock, '.npmrc': 'min-release-age=7\n' } }), 'pkg.cooldown.off').length, 0);
    assert.equal(byRule(scanFixture({ home: { '.npmrc': 'min-release-age=3\n' }, project: { 'package-lock.json': lock } }), 'pkg.cooldown.off').length, 0);
    assert.equal(byRule(scanFixture({ home: { '.gitconfig': '' }, project: { 'README.md': 'x' } }), 'pkg.cooldown.off').length, 0);
    assert.equal(byRule(scanFixture({ home: { '.gitconfig': '' }, project: { 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n" } }), 'pkg.cooldown.off').length, 0);
  });

  test('pnpm 10 stated in package.json, no gate: low advice', () => {
    const files = { home: { '.gitconfig': '' }, project: { 'pnpm-lock.yaml': "lockfileVersion: '9.0'\n", 'package.json': { name: 'demo', version: '1.0.0', packageManager: 'pnpm@10.20.0' } } };
    assert.equal(byRule(scanFixture(files), 'pkg.cooldown.off').length, 1);
  });

  test('a weakened project is reported once, not also as "not set"', () => {
    const result = scanFixture({ home: { '.gitconfig': '' }, project: { 'package-lock.json': lock, '.npmrc': 'min-release-age=0\n' } });
    assert.equal(byRule(result, 'pkg.cooldown.weakened').length, 1);
    assert.equal(byRule(result, 'pkg.cooldown.off').length, 0);
  });
});

describe('install commands that override the gate', () => {
  test('zero values and --no-time-gate', () => {
    assert.equal(gateOverrideFlag('pnpm add left-pad --minimum-release-age 0'), '--minimum-release-age 0');
    assert.equal(gateOverrideFlag('pnpm install --minimum-release-age=0'), '--minimum-release-age 0');
    assert.equal(gateOverrideFlag('npm install --min-release-age=0 lodash'), '--min-release-age 0');
    assert.equal(gateOverrideFlag('cd app && yarn add react --no-time-gate'), '--no-time-gate');
    assert.equal(gateOverrideFlag('bun add zod --minimum-release-age 0'), '--minimum-release-age 0');
  });

  test('quiet: a real value, and the words in another command', () => {
    assert.equal(gateOverrideFlag('pnpm install --minimum-release-age 1440'), null);
    assert.equal(gateOverrideFlag('npm install --min-release-age=7'), null);
    assert.equal(gateOverrideFlag('grep -r "minimum-release-age 0" docs/'), null);
    assert.equal(gateOverrideFlag('pnpm install'), null);
  });
});
