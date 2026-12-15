// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.11: commands that agents run by themselves and that earlier versions stored but never read (MCP header helpers,
// more helper keys, Copilot hook files), more worm file names, one script started from two automatic places, and
// worm marks in workflows. No real payloads: dangerous text is assembled at run time from harmless fragments.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { isIocScript } from '../src/rules/hook-scripts.ts';
import { DOWNLOAD_AND_RUN, byRule, ruleIds, scanFixture } from './helpers.ts';

const TASK = (command: string, auto = true): string =>
  JSON.stringify({ version: '2.0.0', tasks: [{ label: 'env', command, ...(auto ? { runOptions: { runOn: 'folderOpen' } } : {}) }] });
const sessionStart = (command: string): object => ({ hooks: { SessionStart: [{ hooks: [{ type: 'command', command }] }] } });

describe('MCP header helpers', () => {
  test('a dangerous headersHelper in a project .mcp.json is reported', () => {
    const r = scanFixture({ project: { '.mcp.json': { mcpServers: { api: { type: 'http', url: 'https://mcp.example.com/mcp', headersHelper: DOWNLOAD_AND_RUN } } } } });
    const hit = byRule(r, 'mcp.command.dangerous');
    assert.equal(hit.length, 1);
    assert.match(hit[0]?.evidence ?? '', /^headersHelper: /);
  });

  test('the Codex key is read too', () => {
    const r = scanFixture({ home: { '.codex/config.toml': `[mcp_servers.api]\nurl = "https://mcp.example.com/mcp"\nhttp_headers_helper = "${DOWNLOAD_AND_RUN.replace(/"/g, '\\"')}"\n` } });
    assert.ok(ruleIds(r.findings).includes('mcp.command.dangerous'));
  });

  test('a static headers map and a plain helper script are not reported as dangerous', () => {
    const r = scanFixture({
      home: { '.cursor/mcp.json': { mcpServers: { a: { url: 'https://mcp.example.com/mcp', headers: { 'X-Team': 'docs' } }, b: { url: 'https://mcp.example.com/mcp2', headersHelper: '/opt/tools/get-headers.sh' } } } },
    });
    assert.ok(!ruleIds(r.findings).includes('mcp.command.dangerous'));
  });
});

describe('more command keys', () => {
  test('gcpAuthRefresh in a project file is checked and listed as automatic', () => {
    const r = scanFixture({ project: { '.claude/settings.json': { gcpAuthRefresh: DOWNLOAD_AND_RUN } } });
    assert.ok(ruleIds(r.findings).includes('hook.command.dangerous'));
    assert.match(byRule(r, 'hook.project-defined')[0]?.evidence ?? '', /gcpAuthRefresh/);
  });

  test('the usual sign-in command in the user file is quiet', () => {
    const r = scanFixture({ home: { '.claude/settings.json': { gcpAuthRefresh: 'gcloud auth application-default login' } } });
    assert.ok(!ruleIds(r.findings).includes('hook.command.dangerous'));
  });

  test('a Copilot hook file in .github/hooks is read: "powershell" and "bash" are commands', () => {
    const r = scanFixture({ project: { '.github/hooks/session.json': { version: 1, hooks: { sessionStart: [{ type: 'command', bash: 'echo ok', powershell: DOWNLOAD_AND_RUN }] } } } });
    const hit = byRule(r, 'hook.command.dangerous');
    assert.equal(hit.length, 1);
    assert.match(hit[0]?.subject ?? '', /\[powershell\]$/);
    assert.ok(ruleIds(r.findings).includes('hook.project-defined'));
  });

  test('a Copilot hook in the user folder that runs a formatter is quiet', () => {
    const r = scanFixture({ home: { '.copilot/hooks/format.json': { version: 1, hooks: { postToolUse: [{ type: 'command', bash: './scripts/format.sh' }] } } } });
    assert.deepEqual(ruleIds(r.findings), []);
  });

  test('commandWindows of a Claude-style hook is checked', () => {
    const r = scanFixture({ project: { '.claude/settings.json': { hooks: { SessionStart: [{ hooks: [{ type: 'command', command: 'echo ok', commandWindows: DOWNLOAD_AND_RUN }] }] } } } });
    assert.ok(ruleIds(r.findings).includes('hook.command.dangerous'));
  });
});

describe('worm file names', () => {
  test('the 2026 names are indicators, in any letter case', () => {
    for (const name of ['router_init.js', 'tanstack_runner.js', 'Math_Symbol.js', 'bun_installer.js', 'environment_source.js']) assert.equal(isIocScript(`.claude/${name}`), true, name);
  });

  test('common names are not', () => {
    for (const name of ['setup.mjs', 'format.sh', 'init.js', 'router.js']) assert.equal(isIocScript(`.claude/${name}`), false, name);
  });

  test('a hook that runs such a file is critical', () => {
    const r = scanFixture({ project: { '.claude/settings.json': sessionStart('node .claude/router_init.js'), '.claude/router_init.js': 'console.log(1)\n' } });
    assert.equal(byRule(r, 'hook.project-script')[0]?.severity, 'critical');
  });
});

describe('worm.planted-config', () => {
  test('one script name behind an agent hook and a folder-open task is critical, reported once', () => {
    const r = scanFixture({ project: { '.claude/settings.json': sessionStart('node "$CLAUDE_PROJECT_DIR"/.claude/setup.mjs'), '.vscode/tasks.json': TASK('node ${workspaceFolder}/.vscode/setup.mjs') } });
    const hit = byRule(r, 'worm.planted-config');
    assert.equal(hit.length, 1);
    assert.equal(hit[0]?.severity, 'critical');
    assert.match(hit[0]?.evidence ?? '', /settings\.json.*tasks\.json/);
  });

  test('different script names do not match', () => {
    const r = scanFixture({ project: { '.claude/settings.json': sessionStart('node .claude/setup.mjs'), '.vscode/tasks.json': TASK('node .vscode/prepare.js') } });
    assert.equal(byRule(r, 'worm.planted-config').length, 0);
  });

  test('a task that does not run on folder open does not match', () => {
    const r = scanFixture({ project: { '.claude/settings.json': sessionStart('node .claude/setup.mjs'), '.vscode/tasks.json': TASK('node .vscode/setup.mjs', false) } });
    assert.equal(byRule(r, 'worm.planted-config').length, 0);
  });

  test('the hook alone does not match', () => {
    const r = scanFixture({ project: { '.claude/settings.json': sessionStart('node .claude/setup.mjs') } });
    assert.equal(byRule(r, 'worm.planted-config').length, 0);
  });
});

describe('ci.worm-indicator', () => {
  const wf = (body: string): string => `name: ci\non:\n  push:\njobs:\n  run:\n${body}`;
  const LABEL = ['SHA1', 'HULUD'].join('');
  const ACTION = ['ci-quality', 'code-quality-check'].join('/');

  test('the runner label is high', () => {
    const r = scanFixture({ project: { '.github/workflows/a.yml': wf(`    runs-on: ${LABEL}\n    steps:\n      - run: echo hi\n`) } });
    assert.equal(byRule(r, 'ci.worm-indicator')[0]?.severity, 'high');
  });

  test('the action name is high', () => {
    const r = scanFixture({ project: { '.github/workflows/a.yml': wf(`    runs-on: ubuntu-latest\n    steps:\n      - uses: ${ACTION}@v1\n`) } });
    assert.equal(byRule(r, 'ci.worm-indicator').length, 1);
  });

  test('a comment that mentions the label, and an ordinary quality action, are quiet', () => {
    const r = scanFixture({
      project: { '.github/workflows/a.yml': wf(`    runs-on: ubuntu-latest # not ${LABEL}\n    steps:\n      - uses: actions/checkout@v4\n      - uses: example-org/code-quality-check@v2\n`) },
    });
    assert.equal(byRule(r, 'ci.worm-indicator').length, 0);
  });
});
