// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.14 (round-4 G6): the release bundles the detection engine, so the download must say which engine it contains,
// and that engine must be the one this version was tested with (engine.lock.json). Before, the release workflow
// checked out whatever was on the engine's default branch on the day of the build.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export interface EngineLock {
  version: string;
  tag: string;
}

export interface BuildInfo {
  tool: { name: string; version: string; commit: string };
  engine: { version: string; tag: string; commit: string };
}

export function readEngineLock(root: string): EngineLock {
  const lock = JSON.parse(readFileSync(path.join(root, 'engine.lock.json'), 'utf8')) as Partial<EngineLock>;
  if (typeof lock.version !== 'string' || typeof lock.tag !== 'string' || lock.tag !== `v${lock.version}`) throw new Error('engine.lock.json needs "version" and a matching "tag" (v<version>)');
  return { version: lock.version, tag: lock.tag };
}

function gitCommit(dir: string): string {
  try {
    return execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return 'unknown';
  }
}

/**
 * What goes into BUILDINFO.json inside the package. Throws when the engine next to this repository is not the
 * version named in engine.lock.json, so a package is never built with an engine nobody tested it with.
 */
export function buildInfo(root: string, engineDir: string, env: Readonly<Record<string, string | undefined>> = process.env): BuildInfo {
  const lock = readEngineLock(root);
  const enginePkg = JSON.parse(readFileSync(path.join(engineDir, 'package.json'), 'utf8')) as { version?: string };
  if (enginePkg.version !== lock.version) throw new Error(`engine ${String(enginePkg.version)} found, but engine.lock.json names ${lock.version}`);
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as { name: string; version: string };
  return {
    tool: { name: pkg.name, version: pkg.version, commit: env['GITHUB_SHA'] ?? gitCommit(root) },
    engine: { version: lock.version, tag: lock.tag, commit: gitCommit(engineDir) },
  };
}
