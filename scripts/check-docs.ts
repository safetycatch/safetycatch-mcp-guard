// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Documentation consistency check (run by `pnpm run check`, so CI enforces it):  node scripts/check-docs.ts
//
//  1. CHANGELOG.md has a heading for the version in package.json.
//  2. SECURITY.md's "Supported versions" table names the current release line (for 0.x: "0.<minor>.x").
//  3. Repository-relative links in the Markdown files resolve to a file or folder inside this repository. Each tool
//     is its own repository on GitHub, so a link that leaves it ("../safetycatch-engine/") is broken there.
//  4. AGENTS.md exists, and every `pnpm run <name>` / `node --run <name>` it mentions is a script in package.json.
//  5. README.md names the current version wherever it states the release: the "Status:" line, release download
//     addresses (`/releases/download/vX/<name>-X.tgz`), the `gh attestation verify <name>-X.tgz` line and the sample
//     start-up line (`SafetyCatch <Product> X is running`). A patch release must not leave the old number there.
//  6. A path written in backticks that starts with "../" (for example `../docs/CONVENTIONS.md`) must stay inside this
//     repository; on GitHub the suite's documents are linked by URL.
//
// Exits 1 with one line per problem. ASCII only, no dependencies.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const problems: string[] = [];
const read = (path: string): string => readFileSync(join(ROOT, path), 'utf8');

const pkg = JSON.parse(read('package.json')) as { version: string; scripts?: Record<string, string> };
const version = pkg.version;

// 1. CHANGELOG heading
const changelog = existsSync(join(ROOT, 'CHANGELOG.md')) ? read('CHANGELOG.md') : '';
if (!new RegExp(`^## \\[${version.replace(/\./g, '\\.')}\\]`, 'm').test(changelog)) problems.push(`CHANGELOG.md: no "## [${version}]" heading for the version in package.json`);

// 2. SECURITY supported line
const security = existsSync(join(ROOT, 'SECURITY.md')) ? read('SECURITY.md') : '';
const [major, minor] = version.split('.');
const line = major === '0' ? `0.${minor}.x` : `${major}.x`;
const table = /## Supported versions([\s\S]*?)(?:\n## |$)/.exec(security)?.[1] ?? '';
if (!table.includes(line)) problems.push(`SECURITY.md: the "Supported versions" table does not name ${line} (package.json is ${version})`);

// 3. Links
function markdownFiles(dir: string, depth = 0): string[] {
  if (depth > 3) return [];
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name === 'release' || name.startsWith('.')) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (depth === 0 && !['docs', 'src', 'test', 'scripts', 'data', 'helper', 'store', 'bench'].includes(name)) continue;
      out.push(...markdownFiles(full, depth + 1));
    } else if (name.toLowerCase().endsWith('.md')) out.push(full);
  }
  return out;
}
const LINK_RE = /\[[^\]\n]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
for (const file of markdownFiles(ROOT)) {
  const text = readFileSync(file, 'utf8').replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
  for (const m of text.matchAll(LINK_RE)) {
    const target = (m[1] as string).replace(/^<|>$/g, '');
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('#')) continue;
    const path = decodeURIComponent(target.split('#')[0] as string);
    if (path === '') continue;
    const abs = resolve(dirname(file), path);
    const rel = relative(ROOT, abs);
    const where = relative(ROOT, file).split(sep).join('/');
    if (rel.startsWith('..') || resolve(abs) === resolve(ROOT, '..')) problems.push(`${where}: link "${target}" leaves this repository (broken on GitHub; link the other repository by its URL)`);
    else if (!existsSync(abs)) problems.push(`${where}: link "${target}" points to a missing file`);
  }
}

// 4. AGENTS.md
if (!existsSync(join(ROOT, 'AGENTS.md'))) problems.push('AGENTS.md is missing');
else {
  const agents = read('AGENTS.md');
  for (const m of agents.matchAll(/(?:pnpm run|node --run)\s+([a-z][\w:.-]*)/g)) {
    const name = m[1] as string;
    if (pkg.scripts?.[name] === undefined) problems.push(`AGENTS.md: "${m[0]}" names a script that package.json does not have`);
  }
}

// 5. README version references
const readme = existsSync(join(ROOT, 'README.md')) ? read('README.md') : '';
const VERSION_SPOTS: Array<[RegExp, string]> = [
  [/\*\*Status:\*\*\s*(\d+\.\d+\.\d+)/g, 'Status line'],
  [/\/releases\/download\/v(\d+\.\d+\.\d+)\//g, 'release download address (tag)'],
  [/\/releases\/download\/v\d+\.\d+\.\d+\/[a-z0-9-]+?-(\d+\.\d+\.\d+)\.tgz/g, 'release download address (file name)'],
  [/gh attestation verify [a-z0-9-]+?-(\d+\.\d+\.\d+)\.tgz/g, 'attestation command'],
  [/SafetyCatch [A-Z][A-Za-z]+ (\d+\.\d+\.\d+) is running/g, 'sample start-up line'],
];
for (const [re, what] of VERSION_SPOTS) {
  for (const m of readme.matchAll(re)) {
    if (m[1] !== version) problems.push(`README.md: ${what} says ${m[1]}, package.json is ${version}`);
  }
}

// 6. Paths in backticks that leave the repository
for (const file of markdownFiles(ROOT)) {
  const text = readFileSync(file, 'utf8').replace(/```[\s\S]*?```/g, '');
  for (const m of text.matchAll(/`(\.\.\/[^`\s]+)`/g)) {
    const rel = relative(ROOT, resolve(dirname(file), m[1] as string));
    if (rel.startsWith('..')) problems.push(`${relative(ROOT, file).split(sep).join('/')}: path "${m[1]}" leaves this repository (name the suite document by its URL)`);
  }
}

if (problems.length > 0) {
  for (const p of problems) console.error(p);
  console.error(`check-docs: ${problems.length} problem(s)`);
  process.exit(1);
}
console.log(`check-docs: ok (version ${version})`);
