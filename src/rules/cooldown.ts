// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Release-age gates ("dependency cooldown", 0.10). A hijacked package version
// is usually found and removed within hours or days, so package managers can
// refuse versions younger than a set age. This file reads whether that gate is
// set, and whether a project file switches it off.
//
// Setting names, files, units and defaults were read in the vendors' own
// documentation on 2026-12-11:
//   npm   .npmrc                min-release-age (days), no default; min-release-age-exclude; "before" is the fixed-date form
//         https://docs.npmjs.com/cli/v12/using-npm/config
//   pnpm  pnpm-workspace.yaml   minimumReleaseAge (minutes), default 0 in pnpm 10, 1440 from pnpm 11; minimumReleaseAgeExclude
//         https://pnpm.io/settings/dependency-resolution
//   Yarn  .yarnrc.yml           npmMinimalAgeGate (duration, a bare number is minutes), default 1d since 4.15; npmPreapprovedPackages
//         https://yarnpkg.com/configuration/yarnrc
//   Bun   bunfig.toml           [install] minimumReleaseAge (seconds or a duration); minimumReleaseAgeExcludes
//         https://bun.com/docs/runtime/bunfig  (the two Bun pages disagree on the default, so "not set" is not reported for Bun)
//   uv    uv.toml, pyproject    exclude-newer (date or duration; false switches it off), no default
//         https://docs.astral.sh/uv/reference/settings/

import { type JsonValue, getObject, getValue, isObject } from '../parsers/json.ts';
import { parseToml } from '../parsers/toml.ts';
import { parseYaml } from '../parsers/yaml.ts';
import { programName, splitCommands } from '../parsers/shell.ts';

export type PackageManager = 'npm' | 'pnpm' | 'yarn' | 'bun' | 'uv';

export interface GateSetting {
  /** The file sets a release-age gate (any value, zero included). */
  set: boolean;
  /** The gate is set to zero or switched off. */
  off: boolean;
  /** The exclusion list lets every package through. */
  excludesAll: boolean;
  /** The setting as written, for the report. */
  shown: string;
}

const NONE: GateSetting = { set: false, off: false, excludesAll: false, shown: '' };

/** Lock file at the top of a project -> the package manager that owns it. */
export const LOCKFILE_MANAGER: Readonly<Record<string, PackageManager>> = {
  'package-lock.json': 'npm',
  'npm-shrinkwrap.json': 'npm',
  'pnpm-lock.yaml': 'pnpm',
  'yarn.lock': 'yarn',
  'bun.lock': 'bun',
  'bun.lockb': 'bun',
  'uv.lock': 'uv',
};

/** Files inside a project that can hold the gate of each manager. */
export const PROJECT_GATE_FILES: Readonly<Record<PackageManager, readonly string[]>> = {
  npm: ['.npmrc'],
  pnpm: ['pnpm-workspace.yaml', '.npmrc'],
  yarn: ['.yarnrc.yml'],
  bun: ['bunfig.toml'],
  uv: ['uv.toml', 'pyproject.toml'],
};

/** Files under the home folder that can hold the person's own gate. */
export const USER_GATE_FILES: Readonly<Record<PackageManager, readonly string[]>> = {
  npm: ['.npmrc'],
  pnpm: ['.config/pnpm/config.yaml', 'AppData/Local/pnpm/config/config.yaml', 'Library/Preferences/pnpm/config.yaml', '.npmrc'],
  yarn: ['.yarnrc.yml'],
  bun: ['.bunfig.toml', '.config/.bunfig.toml'],
  uv: ['.config/uv/uv.toml', 'AppData/Roaming/uv/uv.toml'],
};

const ZERO_RE = /^["']?0+(?:\.0+)?\s*(?:ms|s|m|h|d|w|seconds?|minutes?|hours?|days?|weeks?)?["']?$/i;
const ALL_RE = /^["']?(?:\*{1,2}|@\*\/\*|\*\/\*)["']?$/;

function isZero(value: JsonValue | undefined): boolean {
  if (value === 0 || value === false) return true;
  return typeof value === 'string' && ZERO_RE.test(value.trim());
}

function listsAll(value: JsonValue | undefined): boolean {
  if (typeof value === 'string') return value.split(/[\s,]+/).some((v) => ALL_RE.test(v));
  if (Array.isArray(value)) return value.some((v) => typeof v === 'string' && ALL_RE.test(v.trim()));
  if (isObject(value)) return Object.keys(value).some((k) => ALL_RE.test(k)); // uv: exclude-newer-package = { "*" = false }
  return false;
}

function fromValues(name: string, gate: JsonValue | undefined, excludes: JsonValue | undefined): GateSetting {
  const set = gate !== undefined && gate !== null;
  const excludesAll = listsAll(excludes);
  if (!set && !excludesAll) return NONE;
  const shown = set && (isZero(gate) || !excludesAll) ? `${name}: ${String(gate)}` : `${name} exclusions: *`;
  return { set, off: set && isZero(gate), excludesAll, shown };
}

/** `.npmrc` (ini): `key = value`, `key[] = value`, comments start with ; or #. */
function readNpmrc(text: string, gateKeys: readonly string[], excludeKey: string): GateSetting {
  let gate: string | undefined;
  let gateName = gateKeys[0] as string;
  const excludes: string[] = [];
  for (const raw of text.split(/\r?\n/).slice(0, 5000)) {
    const line = raw.trim();
    if (line === '' || line.startsWith(';') || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim().toLowerCase().replace(/\[\]$/, '');
    const value = line
      .slice(eq + 1)
      .trim()
      .replace(/^["']|["']$/g, '');
    if (gateKeys.includes(key)) {
      gate = value;
      gateName = key;
    } else if (key === excludeKey) excludes.push(value);
  }
  return fromValues(gateName, gate, excludes);
}

/** A top-level `key: value` line, for YAML our subset parser cannot read. */
function yamlLine(text: string, key: string): string | undefined {
  return new RegExp(`^${key}\\s*:\\s*([^#\\r\\n]+)`, 'm').exec(text)?.[1]?.trim();
}

function readYaml(text: string, gateKey: string, excludeKey: string): GateSetting {
  try {
    const doc = parseYaml(text);
    return fromValues(gateKey, getValue(doc, gateKey), getValue(doc, excludeKey));
  } catch {
    return fromValues(gateKey, yamlLine(text, gateKey), undefined);
  }
}

/** `exclude-newer` at the top of uv.toml, or under [tool.uv] in pyproject.toml. */
function readUv(text: string, section: string | null): GateSetting {
  let current: string | null = null;
  for (const raw of text.split(/\r?\n/).slice(0, 20_000)) {
    const line = raw.trim();
    const head = /^\[+\s*([^\]]+?)\s*\]+$/.exec(line);
    if (head !== null) {
      current = head[1] as string;
      continue;
    }
    if (current !== section) continue;
    const m = /^exclude-newer\s*=\s*([^#]+)/.exec(line);
    if (m === null) continue;
    const value = (m[1] as string).trim().replace(/^["']|["']$/g, '');
    return { set: true, off: value === 'false', excludesAll: false, shown: `exclude-newer: ${value}` };
  }
  return NONE;
}

/** What one configuration file says about the release-age gate of `manager`. */
export function readGate(manager: PackageManager, fileName: string, text: string): GateSetting {
  const name = fileName.replace(/\\/g, '/').split('/').pop() ?? fileName;
  if (name === '.npmrc') {
    return manager === 'pnpm' ? readNpmrc(text, ['minimum-release-age'], 'minimum-release-age-exclude') : manager === 'npm' ? readNpmrc(text, ['min-release-age', 'before'], 'min-release-age-exclude') : NONE;
  }
  if (manager === 'pnpm') return readYaml(text, 'minimumReleaseAge', 'minimumReleaseAgeExclude');
  if (manager === 'yarn') return readYaml(text, 'npmMinimalAgeGate', 'npmPreapprovedPackages');
  if (manager === 'bun') {
    try {
      const install = getObject(parseToml(text), 'install');
      return fromValues('minimumReleaseAge', getValue(install, 'minimumReleaseAge'), getValue(install, 'minimumReleaseAgeExcludes'));
    } catch {
      return NONE;
    }
  }
  if (manager === 'uv') return readUv(text, name === 'pyproject.toml' ? 'tool.uv' : null);
  return NONE;
}

/**
 * True when this version of the manager applies a gate by itself. An unknown
 * version counts as current, so nothing is reported that we cannot know.
 */
export function gateOnByDefault(manager: PackageManager, version: { major: number; minor: number } | null): boolean {
  if (manager === 'pnpm') return version === null || version.major >= 11;
  if (manager === 'yarn') return version === null || version.major > 4 || (version.major === 4 && version.minor >= 15);
  if (manager === 'bun') return true; // documented default unclear: never reported as "not set"
  return false;
}

/** `"packageManager": "pnpm@10.4.1"` in package.json. */
export function declaredManager(packageJsonText: string): { manager: string; major: number; minor: number } | null {
  const m = /"packageManager"\s*:\s*"(npm|pnpm|yarn|bun)@(\d{1,4})\.(\d{1,4})/.exec(packageJsonText);
  return m === null ? null : { manager: m[1] as string, major: Number(m[2]), minor: Number(m[3]) };
}

/** How to switch the gate on, per manager. */
export const GATE_ADVICE: Readonly<Record<PackageManager, string>> = {
  npm: 'add "min-release-age=7" to your own ~/.npmrc (npm 11.10 or later)',
  pnpm: 'set "minimumReleaseAge: 1440" in pnpm-workspace.yaml, or update to pnpm 11, which has it by default',
  yarn: 'set "npmMinimalAgeGate: 7d" in .yarnrc.yml (Yarn 4.12 or later; 4.15 has one day by default)',
  bun: 'set "minimumReleaseAge = 604800" under [install] in bunfig.toml',
  uv: 'set exclude-newer = "7 days" in uv.toml or under [tool.uv]',
};

const INSTALLERS = new Set(['npm', 'pnpm', 'pnpx', 'yarn', 'bun', 'bunx', 'npx']);

/** A command-line flag that switches the release-age gate off for one install (the hook asks first). */
export function gateOverrideFlag(command: string): string | null {
  if (!/release-age|time-gate/i.test(command)) return null;
  for (const segment of splitCommands(command)) {
    const words = segment.words;
    if (!words.some((w) => INSTALLERS.has(programName(w)))) continue;
    for (let k = 0; k < words.length; k++) {
      const w = (words[k] as string).toLowerCase();
      if (w === '--no-time-gate') return w;
      const m = /^(--(?:minimum-release-age|min-release-age))(?:=(.*))?$/.exec(w);
      if (m === null) continue;
      const value = m[2] ?? words[k + 1] ?? '';
      if (ZERO_RE.test(value.trim())) return `${m[1] as string} ${value.trim()}`;
    }
  }
  return null;
}
