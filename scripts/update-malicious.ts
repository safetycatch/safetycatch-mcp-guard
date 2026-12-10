// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Builds data/malicious-packages.json from the OSV exports, which contain the OpenSSF Malicious Packages
// reports (https://github.com/ossf/malicious-packages, Apache-2.0) as MAL-* entries:
//
//   curl -o npm-all.zip  https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
//   curl -o pypi-all.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
//   node scripts/update-malicious.ts npm-all.zip pypi-all.zip
//
// Only package names, exact versions and report ids are kept: no descriptions, no file contents, no payloads.
// Keep the downloads outside the repository; they are only read.

import { readFileSync, writeFileSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';

interface OsvRange {
  type?: string;
  events?: Array<Record<string, string>>;
}
interface OsvAffected {
  package?: { ecosystem?: string; name?: string };
  ranges?: OsvRange[];
  versions?: string[];
}
interface OsvEntry {
  id?: string;
  withdrawn?: string;
  affected?: OsvAffected[];
}

/** Yields [file name, contents] for each entry whose name passes `want`. Stored and deflated entries only. */
function* zipEntries(zip: Buffer, want: (name: string) => boolean): Generator<[string, Buffer]> {
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 65_557); i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a zip file');
  let count = zip.readUInt16LE(eocd + 10);
  let offset = zip.readUInt32LE(eocd + 16);
  // ZIP64 (more than 65,535 entries or a large file)
  if (count === 0xffff || offset === 0xffffffff) {
    const locator = eocd - 20;
    if (zip.readUInt32LE(locator) !== 0x07064b50) throw new Error('zip64 locator missing');
    const z64 = Number(zip.readBigUInt64LE(locator + 8));
    count = Number(zip.readBigUInt64LE(z64 + 32));
    offset = Number(zip.readBigUInt64LE(z64 + 48));
  }
  for (let n = 0; n < count; n++) {
    if (zip.readUInt32LE(offset) !== 0x02014b50) throw new Error('bad central directory');
    const method = zip.readUInt16LE(offset + 10);
    let compressed = zip.readUInt32LE(offset + 20);
    const nameLen = zip.readUInt16LE(offset + 28);
    const extraLen = zip.readUInt16LE(offset + 30);
    const commentLen = zip.readUInt16LE(offset + 32);
    let local = zip.readUInt32LE(offset + 42);
    const name = zip.toString('utf8', offset + 46, offset + 46 + nameLen);
    if (compressed === 0xffffffff || local === 0xffffffff) {
      // ZIP64 extra field: uncompressed, compressed, local offset (only those that overflowed, in this order).
      let p = offset + 46 + nameLen;
      const end = p + extraLen;
      while (p < end) {
        const id = zip.readUInt16LE(p);
        const size = zip.readUInt16LE(p + 2);
        if (id === 0x0001) {
          let q = p + 4;
          if (zip.readUInt32LE(offset + 24) === 0xffffffff) q += 8;
          if (compressed === 0xffffffff) {
            compressed = Number(zip.readBigUInt64LE(q));
            q += 8;
          }
          if (local === 0xffffffff) local = Number(zip.readBigUInt64LE(q));
        }
        p += 4 + size;
      }
    }
    offset += 46 + nameLen + extraLen + commentLen;
    if (!want(name)) continue;
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const data = zip.subarray(start, start + compressed);
    if (method === 0) yield [name, Buffer.from(data)];
    else if (method === 8) yield [name, inflateRawSync(data)];
  }
}

interface Collected {
  /** Names that are malicious in every version. */
  all: Set<string>;
  /** Other names: exact versions ("1.2.3") and ranges ("1.0.0..1.2.0" = from 1.0.0 up to but not 1.2.0, "..=" includes the end). */
  versions: Map<string, Set<string>>;
  reports: number;
  withdrawn: number;
}

const normalizePypi = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-');

/** Ranges of one affected entry; null means every version. */
function rangesOf(a: OsvAffected): string[] | null {
  const out: string[] = [];
  for (const r of a.ranges ?? []) {
    if (r.type === 'GIT') continue;
    let start: string | undefined;
    for (const e of r.events ?? []) {
      if (e['introduced'] !== undefined) start = e['introduced'];
      else if (start !== undefined && e['fixed'] !== undefined) {
        out.push(`${start}..${e['fixed']}`);
        start = undefined;
      } else if (start !== undefined && e['last_affected'] !== undefined) {
        out.push(`${start}..=${e['last_affected']}`);
        start = undefined;
      } else if (start !== undefined && e['limit'] !== undefined) {
        out.push(`${start}..${e['limit']}`);
        start = undefined;
      }
    }
    if (start === '0') return null;
    if (start !== undefined) out.push(`${start}..`);
  }
  return out;
}

function collect(path: string, ecosystem: 'npm' | 'PyPI'): Collected {
  const out: Collected = { all: new Set(), versions: new Map(), reports: 0, withdrawn: 0 };
  const zip = readFileSync(path);
  for (const [, body] of zipEntries(zip, (name) => name.startsWith('MAL-') && name.endsWith('.json'))) {
    let entry: OsvEntry;
    try {
      entry = JSON.parse(body.toString('utf8')) as OsvEntry;
    } catch {
      continue;
    }
    if (typeof entry.id !== 'string') continue;
    if (entry.withdrawn !== undefined) {
      out.withdrawn += 1;
      continue;
    }
    out.reports += 1;
    for (const a of entry.affected ?? []) {
      if (a.package?.ecosystem !== ecosystem || typeof a.package.name !== 'string' || /[\s,]/.test(a.package.name)) continue;
      const name = ecosystem === 'PyPI' ? normalizePypi(a.package.name) : a.package.name.toLowerCase();
      const ranges = rangesOf(a);
      const listed = (a.versions ?? []).filter((v) => typeof v === 'string' && v.length > 0 && v.length <= 64 && !/[,\t\n]/.test(v));
      // An "introduced: 0" range left open, or an entry with neither ranges nor versions, covers every version.
      if (ranges === null || (ranges.length === 0 && listed.length === 0)) {
        out.all.add(name);
        continue;
      }
      const set = out.versions.get(name) ?? new Set<string>();
      for (const v of listed) set.add(v);
      // Ranges matter only where no explicit list was given (the list is the exact set the report names).
      if (listed.length === 0) for (const r of ranges) set.add(r);
      out.versions.set(name, set);
    }
  }
  // A name that is malicious in every version needs no version list.
  for (const name of out.all) out.versions.delete(name);
  return out;
}

/**
 * Compact form, two texts of lines sorted by name (UTF-16 order, as JavaScript compares strings), so the
 * tool can binary-search them without building an index: "all" holds one name per line (every version),
 * "versions" holds "name\tv1,v2,a..b" lines.
 */
function encode(c: Collected): { all: string; versions: string } {
  const all = [...c.all].sort().join('\n');
  const versions = [...c.versions]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([name, set]) => `${name}\t${[...set].join(',')}`)
    .join('\n');
  return { all, versions };
}

const [npmZip, pypiZip] = process.argv.slice(2);
if (npmZip === undefined || pypiZip === undefined) {
  console.error('usage: node scripts/update-malicious.ts <npm-all.zip> <pypi-all.zip>');
  process.exit(64);
}
const npm = collect(npmZip, 'npm');
const pypi = collect(pypiZip, 'PyPI');
const doc = {
  source: 'OpenSSF Malicious Packages (https://github.com/ossf/malicious-packages) via OSV (https://osv.dev), Apache-2.0',
  generated: new Date().toISOString().slice(0, 10),
  npm: encode(npm),
  pypi: encode(pypi),
};
writeFileSync(new URL('../data/malicious-packages.json', import.meta.url), `${JSON.stringify(doc)}\n`);
for (const [label, c] of [['npm', npm], ['PyPI', pypi]] as const) {
  const ranged = [...c.versions.values()].filter((s) => [...s].some((v) => v.includes('..'))).length;
  console.log(`${label}: ${c.reports} reports (${c.withdrawn} withdrawn), ${c.all.size} names malicious in every version, ${c.versions.size} with listed versions (${ranged} with ranges)`);
}
