// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Makes the release download: release/<name>-<version>.tgz, an npm package
// that installs with one command and needs nothing else. The detection engine
// is bundled into dist/ by the build, so dependencies taken from a sibling
// folder (link:, file:, workspace:) are left out of the package.
//
// Run after the build: node scripts/pack.ts
//
// Before it finishes, it installs the package into a throw-away folder, the
// way a user would (npm install -g), and runs every command it provides with
// --version. A download that does not install or start is never left behind.

import { execFileSync, execSync, type ExecSyncOptionsWithStringEncoding } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildInfo } from './buildinfo.ts';

interface Pkg {
  name: string;
  version: string;
  files?: string[];
  bin?: Record<string, string>;
  dependencies?: Record<string, string>;
  [key: string]: unknown;
}

const root = fileURLToPath(new URL('..', import.meta.url));
const out = path.join(root, 'release');
const stage = path.join(out, 'package');
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as Pkg;
const windows = process.platform === 'win32';

/**
 * Runs a command and returns what it printed. On Windows, npm and the installed
 * commands are .cmd files, which only start through the shell: there the whole
 * line is built here, with double quotes around each part that is not plain
 * (a quoted bare "npm" would make npm.cmd look for itself in the wrong
 * folder). Every part is either fixed text or a path this script made.
 */
function run(command: string, args: readonly string[], cwd: string): string {
  const options: ExecSyncOptionsWithStringEncoding = { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] };
  if (!windows) return execFileSync(command, args, options);
  for (const part of [command, ...args]) if (part.includes('"')) throw new Error(`cannot quote ${part}`);
  const line = [command, ...args].map((part) => (/^[\w.:\\/=-]+$/.test(part) ? part : `"${part}"`));
  return execSync(line.join(' '), options);
}
const npm = (args: readonly string[], cwd: string): string => run('npm', args, cwd);

const bins = Object.entries(pkg.bin ?? {});
if (bins.length === 0) throw new Error('package.json has no "bin": nothing to install');
for (const [, file] of bins) {
  if (!existsSync(path.join(root, file))) throw new Error(`${file} is missing: run the build first`);
}

// 1. A clean copy of what the package ships.
rmSync(out, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });
for (const entry of pkg.files ?? []) {
  const from = path.join(root, entry);
  if (!existsSync(from)) throw new Error(`"${entry}" is listed in "files" but missing`);
  cpSync(from, path.join(stage, entry), { recursive: true });
}

// 1b. Which engine is inside (0.14): refuses to pack when the engine is not the one engine.lock.json names.
const info = buildInfo(root, path.join(root, '..', 'safetycatch-engine'));
writeFileSync(path.join(stage, 'BUILDINFO.json'), `${JSON.stringify(info, null, 2)}\n`);
console.log(`bundling detection engine ${info.engine.version} (${info.engine.commit.slice(0, 12)})`);

// 2. package.json for users: no build scripts, no development tools, no sibling folders.
const KEEP = ['name', 'version', 'description', 'license', 'author', 'type', 'private', 'engines', 'os', 'bin', 'main', 'exports', 'types', 'files', 'keywords'];
const release: Record<string, unknown> = {};
for (const key of KEEP) if (pkg[key] !== undefined) release[key] = pkg[key];
if (Array.isArray(release['files'])) release['files'] = [...(release['files'] as string[]), 'BUILDINFO.json'];
const deps = Object.entries(pkg.dependencies ?? {}).filter(([, spec]) => !/^(link|file|workspace):/.test(spec));
if (deps.length > 0) release['dependencies'] = Object.fromEntries(deps);
writeFileSync(path.join(stage, 'package.json'), `${JSON.stringify(release, null, 2)}\n`);

// 3. Pack.
npm(['pack', '--pack-destination', out, '--loglevel', 'warn'], stage);
const tgz = path.join(out, `${pkg.name}-${pkg.version}.tgz`);
if (!existsSync(tgz)) throw new Error(`npm pack did not write ${path.basename(tgz)}`);
rmSync(stage, { recursive: true, force: true });

// 4. Install it like a user would, into a throw-away folder, and start each command.
const prefix = mkdtempSync(path.join(tmpdir(), `${pkg.name}-install-`));
try {
  npm(['install', '--global', '--prefix', prefix, '--no-audit', '--no-fund', '--loglevel', 'warn', tgz], root);
  for (const [name] of bins) {
    const shim = windows ? path.join(prefix, `${name}.cmd`) : path.join(prefix, 'bin', name);
    if (!existsSync(shim)) throw new Error(`installing did not create the "${name}" command`);
    const said = run(shim, ['--version'], root).trim();
    if (!said.includes(pkg.version)) throw new Error(`"${name} --version" printed "${said}", expected ${pkg.version}`);
    console.log(`installed and started: ${said}`);
  }
} finally {
  rmSync(prefix, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

const sha = createHash('sha256').update(readFileSync(tgz)).digest('hex');
console.log(`release/${path.basename(tgz)}  sha256 ${sha}`);
