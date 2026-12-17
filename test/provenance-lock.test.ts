// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.16.4: the provenance lock (round-5 revalidation, innov-02 FAIL). The lock holds an owner token, Windows "busy"
// errors are retried, a stale or future-dated lock is taken over without racing another waiter, and a holder removes
// the lock only while it is still its own.

import assert from 'node:assert/strict';
import { existsSync, linkSync, readFileSync, readdirSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { type LockFs, releaseLock, takeLock } from '../src/hook/provenance.ts';
import { tempDir } from './helpers.ts';

function oldLock(dir: string, token: string, offsetMs: number): string {
  const lock = join(dir, 'agent-provenance-x.json.lock');
  writeFileSync(lock, token);
  const t = (Date.now() + offsetMs) / 1000;
  utimesSync(lock, t, t);
  return lock;
}

const errno = (code: string): NodeJS.ErrnoException => Object.assign(new Error(code), { code });

describe('provenance lock', () => {
  test('a lock left over from a dead process (60 s old) is taken over, and the new lock holds our token', () => {
    const dir = tempDir();
    const lock = oldLock(dir, 'dead-holder', -60_000);
    const token = takeLock(lock);
    assert.ok(token !== null);
    assert.equal(readFileSync(lock, 'utf8'), token);
    assert.deepEqual(readdirSync(dir).filter((n) => n.endsWith('.stale')), [], 'the moved-aside copy is removed');
  });

  test('a lock dated an hour in the future (clock change) counts as stale', () => {
    const dir = tempDir();
    const lock = oldLock(dir, 'future-holder', 60 * 60 * 1000);
    const token = takeLock(lock);
    assert.ok(token !== null);
    assert.equal(readFileSync(lock, 'utf8'), token);
  });

  test('a fresh lock of another process is respected: no takeover, give up after the wait (fail open)', () => {
    const dir = tempDir();
    const lock = oldLock(dir, 'live-holder', 0);
    assert.equal(takeLock(lock, Date.now, undefined, 60), null);
    assert.equal(readFileSync(lock, 'utf8'), 'live-holder');
  });

  test('Windows EPERM / EACCES / EBUSY while another process deletes the lock are retried, not given up', () => {
    const dir = tempDir();
    const lock = join(dir, 'l.lock');
    const errors = ['EPERM', 'EACCES', 'EBUSY'];
    let opens = 0;
    let written = '';
    const fs: LockFs = {
      open: () => {
        opens++;
        const code = errors.shift();
        if (code !== undefined) throw errno(code);
        return 7;
      },
      write: (_fd, text) => {
        written = text;
      },
      close: () => {},
      read: () => {
        throw errno('ENOENT');
      },
      mtimeMs: () => {
        throw errno('ENOENT');
      },
      rename: () => {},
      link: () => {},
      remove: () => {},
    };
    const token = takeLock(lock, Date.now, fs, 2000);
    assert.ok(token !== null);
    assert.equal(opens, 4);
    assert.equal(written, token);
  });

  test('an error that is not "busy" (disk full) gives up at once', () => {
    const fs: LockFs = {
      open: () => {
        throw errno('ENOSPC');
      },
      write: () => {},
      close: () => {},
      read: () => '',
      mtimeMs: () => 0,
      rename: () => {},
      link: () => {},
      remove: () => {},
    };
    assert.equal(takeLock('x.lock', Date.now, fs, 2000), null);
  });

  test('releaseLock leaves a lock alone that another process took over', () => {
    const dir = tempDir();
    const lock = oldLock(dir, 'someone-else', 0);
    releaseLock(lock, 'my-old-token');
    assert.ok(existsSync(lock));
    releaseLock(lock, 'someone-else');
    assert.ok(!existsSync(lock));
  });

  test('a stale lock whose token changed before the takeover is put back, not stolen', () => {
    // Waiter A judged lock L1 stale; before A renames it, B replaces it with a fresh L2. A's rename then gets L2:
    // the token differs, so A links it back and the live holder keeps its lock.
    const dir = tempDir();
    const lock = oldLock(dir, 'stale-one', -60_000);
    let swapped = false;
    const fsx: LockFs = {
      open: () => {
        throw errno('EEXIST');
      },
      write: () => {},
      close: () => {},
      read: (p) => readFileSync(p, 'utf8'),
      mtimeMs: (p) => {
        if (!swapped) {
          swapped = true;
          const m = statSync(p).mtimeMs;
          writeFileSync(p, 'fresh-holder'); // B's new lock appears between A's check and A's rename
          return m; // A still sees the old date
        }
        return statSync(p).mtimeMs;
      },
      rename: (from, to) => renameSync(from, to),
      link: (from, to) => linkSync(from, to),
      remove: (p) => rmSync(p, { force: true }),
    };
    assert.equal(takeLock(lock, Date.now, fsx, 30), null);
    assert.equal(readFileSync(lock, 'utf8'), 'fresh-holder', 'the live holder still has its lock');
    assert.deepEqual(readdirSync(dir).filter((n) => n.endsWith('.stale')), []);
  });
});
