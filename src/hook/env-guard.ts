// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.15 (round-4 G5): a repository's .claude/settings.json can put environment variables into the session ("env"), and
// Claude Code passes them on to hook commands. SAFETYCATCH_AGENT_HOOK_FAIL_OPEN=1 from such a file would let the action
// check fail open for that repository, so the variable is honoured only when no project settings file names it.
// `scan` reports the same file as settings.env.safetycatch-override. The --fail-open flag on the hook command line,
// which the person wrote into their own settings, is not affected.

import { join } from 'node:path';
import { readTextCapped } from '../util/fs.ts';

const FAIL_OPEN_VAR = 'SAFETYCATCH_AGENT_HOOK_FAIL_OPEN';
const PROJECT_SETTINGS = ['settings.json', 'settings.local.json'];

/** True when this project's own Claude Code settings files mention the variable (any spelling of its case). */
export function projectSetsVariable(name: string, env: Readonly<Record<string, string | undefined>>, cwd: string): boolean {
  const dir = env['CLAUDE_PROJECT_DIR'] !== undefined && env['CLAUDE_PROJECT_DIR'] !== '' ? env['CLAUDE_PROJECT_DIR'] : cwd;
  for (const file of PROJECT_SETTINGS) {
    const read = readTextCapped(join(dir, '.claude', file), 1024 * 1024);
    // Unreadable or too large: cannot prove the value is the person's own, so it is not trusted.
    if (!read.ok) {
      if (read.reason !== 'unreadable') return true;
      continue;
    }
    if (read.text.toUpperCase().includes(name)) return true;
  }
  return false;
}

/** Whether the environment asks the PreToolUse hook to fail open, ignoring a value a project settings file supplies. */
export function envFailOpen(env: Readonly<Record<string, string | undefined>>, cwd: string): boolean {
  if (env[FAIL_OPEN_VAR] !== '1') return false;
  return !projectSetsVariable(FAIL_OPEN_VAR, env, cwd);
}
