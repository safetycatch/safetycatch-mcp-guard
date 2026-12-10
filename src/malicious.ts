// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Lazy access to the known-malicious package list (data/malicious-packages.json, built from the
// OpenSSF Malicious Packages reports by scripts/update-malicious.ts).
//
// The list is about 5.6 MB, so like the engine (src/engine.ts) it is its own chunk of the build
// and is loaded only when needed: the hook loads it only for commands that look like a package
// install or run. `await loadMalicious()` once, then `maliciousDb()` anywhere in synchronous code.
//
// The texts are kept as they are and binary-searched (their lines are sorted by name), so loading
// builds no index: a lookup reads about 18 lines.

export type Ecosystem = 'npm' | 'pypi';

interface MaliciousTable {
  /** True when every version of the name is listed. */
  isEvery: (name: string) => boolean;
  /** The listed versions and ranges ("1.0.0..1.2.0", "1.0.0..=1.1.0", "1.0.0..") of a name, if any. */
  listed: (name: string) => readonly string[] | undefined;
  /** Number of names (counted on each call; for reports and tests). */
  count: () => number;
}

export interface MaliciousDb {
  /** Date the list was built (YYYY-MM-DD), or ''. */
  generated: string;
  npm: MaliciousTable;
  pypi: MaliciousTable;
}

/** The line of `text` (lines sorted by their part before a tab) whose name is `key`. */
function findLine(text: string, key: string): string | undefined {
  let lo = 0;
  let hi = text.length;
  // lo is always the start of a line; every line still to search starts in [lo, hi).
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const start = text.lastIndexOf('\n', mid - 1) + 1;
    let end = text.indexOf('\n', start);
    if (end < 0) end = text.length;
    const line = text.slice(start, end);
    const tab = line.indexOf('\t');
    const name = tab < 0 ? line : line.slice(0, tab);
    if (name === key) return line;
    if (name < key) lo = end + 1;
    else hi = start;
  }
  return undefined;
}

const lineCount = (text: string): number => {
  if (text === '') return 0;
  let n = 1;
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) n += 1;
  return n;
};

function table(raw: unknown): MaliciousTable {
  const holder = typeof raw === 'object' && raw !== null ? (raw as { all?: unknown; versions?: unknown }) : {};
  const all = typeof holder.all === 'string' ? holder.all : '';
  const versions = typeof holder.versions === 'string' ? holder.versions : '';
  return {
    isEvery: (name) => name !== '' && !/[\t\n]/.test(name) && findLine(all, name) !== undefined,
    listed: (name) => {
      if (name === '' || /[\t\n]/.test(name)) return undefined;
      const line = findLine(versions, name);
      return line === undefined ? undefined : line.slice(name.length + 1).split(',');
    },
    count: () => lineCount(all) + lineCount(versions),
  };
}

/** Build the lookup tables from the data file's JSON. Exported for tests. */
export function parseMaliciousData(raw: { generated?: unknown; npm?: unknown; pypi?: unknown }): MaliciousDb {
  return { generated: typeof raw.generated === 'string' ? raw.generated : '', npm: table(raw.npm), pypi: table(raw.pypi) };
}

let loaded: MaliciousDb | undefined;

/** Load the list (once). Call this before any code path that checks packages. */
export async function loadMalicious(): Promise<MaliciousDb> {
  if (loaded === undefined) {
    const mod = (await import('../data/malicious-packages.json', { with: { type: 'json' } })) as { default: { generated?: unknown; npm?: unknown; pypi?: unknown } };
    loaded = parseMaliciousData(mod.default);
  }
  return loaded;
}

/**
 * The loaded list. Throws when `loadMalicious()` was not awaited first: a missing check must
 * surface as an error ("could not check"), never as a silent "safe".
 */
export function maliciousDb(): MaliciousDb {
  if (loaded === undefined) throw new Error('the malicious package list is not loaded; call loadMalicious() first');
  return loaded;
}
