// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Known-malicious packages: which packages a shell command installs or runs, and whether the
// OpenSSF Malicious Packages list (data/malicious-packages.json, loaded by src/malicious.ts)
// names them. A match is a confirmed report, not a guess, so a match is enough to block.
//
// Only what the command line itself names is checked: an unpinned `npm install chalk` is fine
// even though chalk 5.6.1 was malicious, because the registry no longer serves that version.
// `npm install chalk@5.6.1` is caught. Lockfiles are checked by `scan --deps` (src/scan.ts).

import { maliciousDb, type Ecosystem } from '../malicious.ts';
import { programName, splitCommands } from '../parsers/shell.ts';

export interface PackageRef {
  ecosystem: Ecosystem;
  /** Normalised name: lower case; PyPI names also with runs of - _ . folded to "-". */
  name: string;
  /** Exact version when the command pins one, else undefined. */
  version?: string | undefined;
  /**
   * 0.9: what was asked for when no exact version is pinned: "" for a bare name (the registry picks the latest),
   * else the range text ("^6", ">=2"). Undefined for exact pins and lock files.
   */
  range?: string | undefined;
}

export interface MaliciousMatch extends PackageRef {
  /** True when every version of the name is listed. */
  every: boolean;
  /** 0.9: the install is not pinned and the list names every release from `from` on (no fixed version). */
  openFrom?: string | undefined;
}

/** Cheap pre-filter on any text (raw hook input included): could it name a package install or run? */
export const PACKAGE_HINT_RE = /\b(?:npm|pnpm|pnpx|yarn|bun|bunx|npx|pip[\d.]*|uv|uvx|pipx|poetry|pdm)\b/i;

const normalizePypi = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-');

const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'exec', 'command', 'nice', 'stdbuf', 'setsid', 'timeout', 'call', 'start', 'winpty', '&']);

// Options that take a value as the next word (so that word is not a package).
const NPM_VALUE_OPTS = new Set(['--registry', '--prefix', '-C', '--dir', '--tag', '--workspace', '-w', '--filter', '-F', '--cache', '--userconfig', '--globalconfig', '--omit', '--include', '--before', '--cwd', '--call', '-c', '--node-options', '--shell', '--loglevel', '--reporter', '--config', '--network-concurrency', '--modules-folder', '--cache-folder', '--global-folder', '--mutex', '--registry-url', '--backend', '--cpu', '--os', '--libc']);
const PIP_VALUE_OPTS = new Set(['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '--platform', '--python-version', '--implementation', '--abi', '--src', '--upgrade-strategy', '--progress-bar', '--log', '--proxy', '--retries', '--timeout', '--exists-action', '--trusted-host', '--cert', '--client-cert', '--cache-dir', '--python', '-p', '--with', '--from', '--group', '--optional', '--extra', '--index', '--default-index', '--package', '--spec', '--pip-args', '--python-preference', '--directory', '--project', '--source', '-G', '--only-binary', '--no-binary', '--config-settings', '-C', '--global-option', '--report', '--dry-run-output', '--resolution', '--prerelease', '--exclude-newer', '--keyring-provider', '--link-mode', '--compile-bytecode-level', '--editable-mode']);

/** Positional words after `start` (options and their values skipped). `stopAtFirst` keeps only the first. */
function positionals(words: readonly string[], start: number, valueOpts: ReadonlySet<string>, stopAtFirst = false): string[] {
  const out: string[] = [];
  for (let i = start; i < words.length; i++) {
    const w = words[i] as string;
    if (w === '--') {
      if (!stopAtFirst) out.push(...words.slice(i + 1));
      else if (i + 1 < words.length) out.push(words[i + 1] as string);
      break;
    }
    if (w.startsWith('-')) {
      if (!w.includes('=') && valueOpts.has(w)) i += 1;
      continue;
    }
    out.push(w);
    if (stopAtFirst) break;
  }
  return out;
}

/** Values of `--package x`, `--package=x`, `-p x` (npm exec / npx / pnpm dlx / uvx --from / --with). */
function optionValues(words: readonly string[], names: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as string;
    for (const name of names) {
      if (w === name && i + 1 < words.length) out.push(words[i + 1] as string);
      else if (name.startsWith('--') && w.startsWith(`${name}=`)) out.push(w.slice(name.length + 1));
    }
  }
  return out;
}

const EXACT_NPM_VERSION_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** An npm spec ("name", "name@1.2.3", "@scope/name@^1", "alias@npm:real@1.0.0"); null for paths, URLs, git and tarballs. */
export function parseNpmSpec(specIn: string): PackageRef | null {
  let spec = specIn.trim();
  if (spec.startsWith('npm:')) spec = spec.slice(4);
  // alias@npm:real@version
  const alias = /^(?:@[^/@\s]+\/)?[^/@\s]+@npm:(.+)$/.exec(spec);
  if (alias !== null) spec = alias[1] as string;
  const m = /^((?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*)(?:@(.*))?$/i.exec(spec);
  if (m === null) return null;
  const name = (m[1] as string).toLowerCase();
  if (name.length > 214 || /\.(?:tgz|tar\.gz|tar)$/.test(name)) return null;
  const range = m[2];
  if (range !== undefined && /[:/]/.test(range)) return null; // git, github:, file:, URLs
  const version = range !== undefined && EXACT_NPM_VERSION_RE.test(range) ? range.replace(/^v/, '') : undefined;
  return version !== undefined ? { ecosystem: 'npm', name, version } : { ecosystem: 'npm', name, version, range: range ?? '' };
}

/** A PyPI requirement ("name", "name==1.0", "name[extra]>=1", "name @ url"); null for paths and URLs. */
export function parsePypiSpec(specIn: string): PackageRef | null {
  const spec = specIn.trim();
  if (spec === '' || spec === '.' || /^(?:\.{1,2}[\\/]|[\\/~]|[a-z][a-z0-9+.-]*:\/\/|git\+)/i.test(spec)) return null;
  if (/\.(?:whl|tar\.gz|zip|tgz)$/i.test(spec)) return null;
  const m = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(spec);
  if (m === null) return null;
  const rest = (m[2] as string).trim();
  if (rest.startsWith('@')) return null; // direct URL reference
  const pin = /^===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?$/.exec(rest);
  const ref: PackageRef = { ecosystem: 'pypi', name: normalizePypi(m[1] as string), version: pin?.[1] };
  if (pin === null) ref.range = rest.replace(/\s*;.*$/, '');
  return ref;
}

const NPM_INSTALL_CMDS = new Set(['install', 'i', 'add', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'update', 'up', 'upgrade']);

function npmFamily(prog: string, words: readonly string[]): string[] {
  const sub = (k: number): string => (words[k] ?? '').toLowerCase();
  // runners: the first positional is the package; --package / -p name more
  if (prog === 'npx' || prog === 'pnpx' || prog === 'bunx') {
    return [...optionValues(words, ['--package', '-p']), ...positionals(words, 1, NPM_VALUE_OPTS, true)];
  }
  const first = positionals(words, 1, NPM_VALUE_OPTS, true)[0];
  if (first === undefined) return [];
  const at = words.indexOf(first, 1);
  const cmd = first.toLowerCase();
  if ((prog === 'npm' && (cmd === 'exec' || cmd === 'x')) || ((prog === 'pnpm' || prog === 'yarn') && cmd === 'dlx') || (prog === 'bun' && cmd === 'x')) {
    return [...optionValues(words, ['--package', '-p']), ...positionals(words, at + 1, NPM_VALUE_OPTS, true)];
  }
  if (prog === 'yarn' && cmd === 'global' && sub(at + 1) === 'add') return positionals(words, at + 2, NPM_VALUE_OPTS);
  if (prog === 'pnpm' && cmd === 'create') {
    const name = positionals(words, at + 1, NPM_VALUE_OPTS, true)[0];
    return name === undefined ? [] : [createPackage(name)];
  }
  if ((prog === 'npm' && (cmd === 'create' || cmd === 'init')) || ((prog === 'yarn' || prog === 'bun') && cmd === 'create')) {
    const name = positionals(words, at + 1, NPM_VALUE_OPTS, true)[0];
    return name === undefined ? [] : [createPackage(name)];
  }
  if (NPM_INSTALL_CMDS.has(cmd) || (prog === 'bun' && cmd === 'a')) return positionals(words, at + 1, NPM_VALUE_OPTS);
  return [];
}

/** `npm create foo` runs create-foo; `npm create @scope` runs @scope/create; `@scope/foo` runs @scope/create-foo. */
function createPackage(spec: string): string {
  const m = /^(@[^/@]+)(?:\/([^@]+))?(@.*)?$/.exec(spec);
  if (m !== null) return `${m[1] as string}/create${m[2] === undefined ? '' : `-${m[2]}`}${m[3] ?? ''}`;
  return spec.startsWith('create-') ? spec : `create-${spec}`;
}

function pypiFamily(prog: string, words: readonly string[]): string[] {
  let k = 1;
  let p = prog;
  // python -m pip install / py -m pip / python -m uv pip install
  if (/^(?:python[\d.]*|py|pypy[\d.]*)$/.test(p)) {
    const m = words.indexOf('-m');
    if (m < 0 || m + 1 >= words.length) return [];
    p = programName(words[m + 1] as string);
    k = m + 2;
  }
  const sub = (words[k] ?? '').toLowerCase();
  if (/^pip[\d.]*$/.test(p)) return sub === 'install' || sub === 'download' ? positionals(words, k + 1, PIP_VALUE_OPTS) : [];
  if (p === 'uv') {
    if (sub === 'pip' && (words[k + 1] ?? '').toLowerCase() === 'install') return positionals(words, k + 2, PIP_VALUE_OPTS);
    if (sub === 'add') return positionals(words, k + 1, PIP_VALUE_OPTS);
    if (sub === 'tool' && /^(?:install|run)$/i.test(words[k + 1] ?? '')) {
      return [...optionValues(words, ['--from', '--with']), ...positionals(words, k + 2, PIP_VALUE_OPTS, true)];
    }
    if (sub === 'run') return optionValues(words, ['--with']);
    return [];
  }
  if (p === 'uvx') return [...optionValues(words, ['--from', '--with']), ...positionals(words, 1, PIP_VALUE_OPTS, true)];
  if (p === 'pipx') {
    if (sub === 'install' || sub === 'inject') return positionals(words, k + 1, PIP_VALUE_OPTS).slice(sub === 'inject' ? 1 : 0);
    if (sub === 'run') return [...optionValues(words, ['--spec']), ...positionals(words, k + 1, PIP_VALUE_OPTS, true)];
    return [];
  }
  if ((p === 'poetry' || p === 'pdm') && sub === 'add') return positionals(words, k + 1, PIP_VALUE_OPTS);
  return [];
}

/** Packages a shell command installs or runs, as named on the command line. */
export function packagesInCommand(command: string): PackageRef[] {
  if (!PACKAGE_HINT_RE.test(command)) return [];
  const out: PackageRef[] = [];
  for (const segment of splitCommands(command)) {
    let i = 0;
    while (i < segment.words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(segment.words[i] as string) || WRAPPERS.has(programName(segment.words[i] as string)))) {
      i += 1;
      while (i < segment.words.length && (segment.words[i] as string).startsWith('-')) i += 1;
      if (i < segment.words.length && /^\d+[smhd]?$/.test(segment.words[i] as string)) i += 1;
    }
    const words = segment.words.slice(i);
    if (words.length === 0) continue;
    const prog = programName(words[0] as string);
    if (/^(?:npm|pnpm|pnpx|yarn|bun|bunx|npx)$/.test(prog)) {
      for (const spec of npmFamily(prog, words)) {
        const ref = parseNpmSpec(spec);
        if (ref !== null) out.push(ref);
      }
    } else {
      for (const spec of pypiFamily(prog, words)) {
        const ref = parsePypiSpec(spec);
        if (ref !== null) out.push(ref);
      }
    }
    if (out.length >= 200) break;
  }
  return out;
}

// ------------------------------------------------------------------ matching

/** Compare two dotted versions; numeric parts compare as numbers, and a pre-release sorts before its release. */
export function compareVersions(a: string, b: string): number {
  const split = (v: string): [string[], string] => {
    const plus = v.split('+')[0] as string;
    const dash = plus.indexOf('-');
    return dash < 0 ? [plus.split('.'), ''] : [plus.slice(0, dash).split('.'), plus.slice(dash + 1)];
  };
  const [pa, preA] = split(a);
  const [pb, preB] = split(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '0';
    const y = pb[i] ?? '0';
    if (x === y) continue;
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) return nx < ny ? -1 : 1;
    return x < y ? -1 : 1;
  }
  if (preA === preB) return 0;
  if (preA === '') return 1;
  if (preB === '') return -1;
  return preA < preB ? -1 : 1;
}

/** True when `version` is one of the listed versions or inside one of the listed ranges. */
export function versionListed(version: string, listed: readonly string[]): boolean {
  for (const item of listed) {
    const dots = item.indexOf('..');
    if (dots < 0) {
      if (item === version) return true;
      continue;
    }
    const from = item.slice(0, dots);
    const inclusive = item[dots + 2] === '=';
    const to = item.slice(dots + (inclusive ? 3 : 2));
    if (from !== '0' && compareVersions(version, from) < 0) continue;
    if (to === '') return true;
    const c = compareVersions(version, to);
    if (c < 0 || (inclusive && c === 0)) return true;
  }
  return false;
}

/** Lowest and (exclusive) highest version an npm range can resolve to; undefined when the range is not understood. */
function npmRangeBounds(rangeIn: string): { low: string; high?: string } | undefined {
  const range = rangeIn.trim().toLowerCase();
  if (range === '' || range === '*' || range === 'x' || range === 'latest' || range === 'next') return { low: '0' };
  if (range.includes('||') || /\s-\s/.test(range)) return undefined;
  const m = /^(\^|~|>=|>|<=|<|=)?\s*v?(\d+|x|\*)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-[\w.-]+)?$/.exec(range.split(/\s+/)[0] ?? '');
  if (m === null) return undefined;
  const op = m[1] ?? '';
  const num = (x: string | undefined): number | undefined => (x === undefined || x === 'x' || x === '*' ? undefined : Number(x));
  const [maj, min, pat] = [num(m[2]), num(m[3]), num(m[4])];
  if (maj === undefined) return { low: '0' };
  const low = `${maj}.${min ?? 0}.${pat ?? 0}`;
  if (op === '>' || op === '>=') return { low };
  if (op === '<' || op === '<=') return { low: '0', high: op === '<' ? low : `${maj}.${min ?? 0}.${(pat ?? 0) + 1}` };
  if (op === '~') return { low, high: min === undefined ? `${maj + 1}.0.0` : `${maj}.${min + 1}.0` };
  if (op === '^' || min === undefined || pat === undefined) {
    // caret, and partial versions such as "6" or "6.1" (which mean 6.x and 6.1.x)
    if (op !== '^') return { low, high: min === undefined ? `${maj + 1}.0.0` : `${maj}.${min + 1}.0` };
    if (maj > 0) return { low, high: `${maj + 1}.0.0` };
    if ((min ?? 0) > 0) return { low, high: `0.${(min ?? 0) + 1}.0` };
    return { low, high: `0.0.${(pat ?? 0) + 1}` };
  }
  return undefined;
}

/** Upper bound of a PyPI specifier set ("<3", "<=2.1", "~=2.1", "==2.*"); none means it can reach the latest release. */
function pypiRangeBounds(range: string): { low: string; high?: string } | undefined {
  const lt = /<(=?)\s*(\d+(?:\.\d+)*)/.exec(range);
  if (lt !== null) {
    const v = lt[2] as string;
    return { low: '0', high: lt[1] === '=' ? `${v}.0.0.1` : v };
  }
  const compat = /~=\s*(\d+)(?:\.(\d+))?/.exec(range);
  if (compat !== null) return compat[2] === undefined ? { low: '0' } : { low: '0', high: `${Number(compat[1]) + 1}` };
  const wild = /==\s*(\d+)\.\*/.exec(range);
  if (wild !== null) return { low: '0', high: `${Number(wild[1]) + 1}` };
  return { low: '0' };
}

/**
 * The first open-ended listed range ("from..") an unpinned install could land in, if any. A list entry without a fixed
 * version means every release from `from` on is malicious, so the version the registry serves today may be one of them
 * (ChainDrop, August 2026: the hijacked release was the served "latest" for hours). Ranges that cannot be read count.
 */
function openEndedHit(ref: PackageRef, listed: readonly string[]): string | undefined {
  if (ref.range === undefined) return undefined;
  const bounds = ref.ecosystem === 'npm' ? npmRangeBounds(ref.range) : pypiRangeBounds(ref.range);
  for (const item of listed) {
    const dots = item.indexOf('..');
    if (dots < 0 || item.length !== dots + 2) continue;
    const from = item.slice(0, dots);
    if (bounds === undefined || bounds.high === undefined || compareVersions(from, bounds.high) < 0) return from;
  }
  return undefined;
}

/**
 * The OpenSSF report for a package, if any. Every-version names always match; others when pinned to a listed version,
 * or (0.9) when the install is unpinned and the name has an open-ended listed range.
 */
export function maliciousMatch(ref: PackageRef, db: Pick<ReturnType<typeof maliciousDb>, 'npm' | 'pypi'> = maliciousDb()): MaliciousMatch | null {
  const table = db[ref.ecosystem];
  if (table.isEvery(ref.name)) return { ...ref, every: true };
  const listed = table.listed(ref.name);
  if (listed === undefined) return null;
  if (ref.version !== undefined) return versionListed(ref.version, listed) ? { ...ref, every: false } : null;
  const from = openEndedHit(ref, listed);
  return from === undefined ? null : { ...ref, every: false, openFrom: from };
}

/** A one-line description for a finding. */
export function describeMatch(m: MaliciousMatch): string {
  const eco = m.ecosystem === 'npm' ? 'npm' : 'PyPI';
  if (m.openFrom !== undefined) {
    return `${m.ecosystem === 'npm' ? 'npm' : 'PyPI'} package "${m.name}" has releases from ${m.openFrom} on listed as malicious, with no fixed version, and this install does not pin a version, so it can get one of them. Pin a version older than ${m.openFrom} after checking the list (https://osv.dev/list?ecosystem=${m.ecosystem === 'npm' ? 'npm' : 'PyPI'}&q=${encodeURIComponent(m.name)}).`;
  }
  const which = m.every ? `"${m.name}" (every version)` : `"${m.name}" version ${m.version ?? ''}`;
  return `${eco} package ${which} is a confirmed malicious package in the OpenSSF Malicious Packages list (https://osv.dev/list?ecosystem=${m.ecosystem === 'npm' ? 'npm' : 'PyPI'}&q=${encodeURIComponent(m.name)}).`;
}

// ------------------------------------------------------------------ lockfiles

/** Lock and requirement files read by `scan --deps`, at the top of the project. */
const LOCKFILES: ReadonlySet<string> = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'poetry.lock', 'uv.lock', 'pdm.lock', 'Pipfile.lock']);

/** True for a lock or requirement file name that `lockfilePackages` reads. */
export function isLockfileName(name: string): boolean {
  return LOCKFILES.has(name) || /^requirements[\w.-]*\.txt$/i.test(name);
}

const MAX_LOCK_PACKAGES = 100_000;

function npmRef(name: string, version: string | undefined): PackageRef | null {
  const ref = parseNpmSpec(version === undefined ? name : `${name}@${version}`);
  return ref === null || ref.name !== name.toLowerCase() ? null : ref;
}

/** Name and exact version of every package a lock or requirement file pins. */
export function lockfilePackages(fileName: string, text: string): PackageRef[] {
  const out: PackageRef[] = [];
  const push = (ref: PackageRef | null): void => {
    if (ref !== null && out.length < MAX_LOCK_PACKAGES) out.push(ref);
  };
  if (fileName === 'package-lock.json' || fileName === 'npm-shrinkwrap.json') {
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch {
      return out;
    }
    if (typeof doc !== 'object' || doc === null) return out;
    const packages = (doc as { packages?: unknown }).packages;
    if (typeof packages === 'object' && packages !== null) {
      for (const [key, value] of Object.entries(packages as Record<string, unknown>)) {
        const at = key.lastIndexOf('node_modules/');
        if (at < 0 || typeof value !== 'object' || value === null) continue;
        const entry = value as { name?: unknown; version?: unknown; link?: unknown };
        if (entry.link === true) continue;
        const name = typeof entry.name === 'string' ? entry.name : key.slice(at + 'node_modules/'.length);
        push(npmRef(name, typeof entry.version === 'string' ? entry.version : undefined));
      }
    } else {
      // lockfile v1: nested "dependencies"
      const walk = (deps: unknown, depth: number): void => {
        if (typeof deps !== 'object' || deps === null || depth > 64) return;
        for (const [name, value] of Object.entries(deps as Record<string, unknown>)) {
          if (typeof value !== 'object' || value === null) continue;
          const v = (value as { version?: unknown }).version;
          push(npmRef(name, typeof v === 'string' ? v.replace(/^npm:(?:@?[^@]+)@/, '') : undefined));
          walk((value as { dependencies?: unknown }).dependencies, depth + 1);
        }
      };
      walk((doc as { dependencies?: unknown }).dependencies, 0);
    }
    return out;
  }
  if (fileName === 'pnpm-lock.yaml') {
    // v9: "  '@scope/name@1.2.3':" or "  name@1.2.3(peer@1):"; v5/v6: "  /name/1.2.3:" or "  /name@1.2.3:"
    for (const m of text.matchAll(/^ {2}['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s'"(]+)[@/](\d[^\s'"():]*)/gm)) push(npmRef(m[1] as string, m[2] as string));
    return out;
  }
  if (fileName === 'yarn.lock') {
    let name: string | undefined;
    for (const line of text.split(/\r?\n/)) {
      if (line !== '' && !line.startsWith(' ') && !line.startsWith('#') && line.endsWith(':')) {
        const first = line.slice(0, -1).split(',')[0]?.trim().replace(/^"|"$/g, '') ?? '';
        const m = /^((?:@[^/@]+\/)?[^/@]+)@/.exec(first);
        name = m?.[1];
        continue;
      }
      const v = /^ {2}version:? "?([^"\s]+)"?$/.exec(line);
      if (v !== null && name !== undefined) {
        push(npmRef(name, v[1] as string));
        name = undefined;
      }
    }
    return out;
  }
  if (fileName === 'bun.lock') {
    for (const m of text.matchAll(/\[\s*"((?:@[^"/@]+\/)?[^"/@]+)@(\d[^"]*)"/g)) push(npmRef(m[1] as string, m[2] as string));
    return out;
  }
  if (fileName === 'poetry.lock' || fileName === 'uv.lock' || fileName === 'pdm.lock') {
    for (const m of text.matchAll(/^name\s*=\s*"([^"]+)"\s*\r?\nversion\s*=\s*"([^"]+)"/gm)) push({ ecosystem: 'pypi', name: normalizePypi(m[1] as string), version: m[2] as string });
    return out;
  }
  if (fileName === 'Pipfile.lock') {
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch {
      return out;
    }
    for (const section of ['default', 'develop']) {
      const deps = (doc as Record<string, unknown> | null)?.[section];
      if (typeof deps !== 'object' || deps === null) continue;
      for (const [name, value] of Object.entries(deps as Record<string, unknown>)) {
        const v = typeof value === 'object' && value !== null ? (value as { version?: unknown }).version : undefined;
        push(parsePypiSpec(typeof v === 'string' ? `${name}${v}` : name));
      }
    }
    return out;
  }
  if (isLockfileName(fileName)) {
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.replace(/\s+#.*$/, '').replace(/\s--hash\S*.*$/, '').replace(/\s*\\$/, '').trim();
      if (line === '' || line.startsWith('#') || line.startsWith('-')) continue;
      push(parsePypiSpec(line));
    }
  }
  return out;
}
