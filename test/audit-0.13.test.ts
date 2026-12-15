// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Second-audit rows implemented in 0.13.0: C1 sandbox, C3 endpoint keys, C4 more auto-approve shapes (Codex, Zed,
// Junie, Grok Build), C5 machine-wide files, C6 project .env redirects, C7 more AI CLI switches, C8 untrusted CI runs
// with the checked-out project's settings, C9 VS Code chat settings, C11 folder-open hooks and dev containers.

import assert from 'node:assert/strict';
import { chmodSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { findAiCliInvocations } from '../src/rules/aicli.ts';
import { scanLocations } from '../src/scan.ts';
import { DOWNLOAD_AND_RUN, byRule, fixture, scanFixture, writeTree } from './helpers.ts';

const has = (files: Parameters<typeof scanFixture>[0], rule: string): boolean => byRule(scanFixture(files), rule).length > 0;

describe('C4: tools approved in advance', () => {
  test('Codex default_tools_approval_mode "approve" is reported, "prompt" is not', () => {
    const toml = (mode: string): string => `[mcp_servers.x]\ncommand = "node"\nargs = ["server.js"]\ndefault_tools_approval_mode = "${mode}"\n`;
    assert.equal(has({ project: { '.codex/config.toml': toml('approve') } }, 'mcp.auto-approve'), true);
    assert.equal(has({ project: { '.codex/config.toml': toml('auto') } }, 'mcp.auto-approve'), true);
    assert.equal(has({ project: { '.codex/config.toml': toml('prompt') } }, 'mcp.auto-approve'), false);
  });

  test('Codex per-tool approval_mode = "approve" names the tool', () => {
    const r = scanFixture({ home: { '.codex/config.toml': '[mcp_servers.db]\ncommand = "node"\nargs = ["db.js"]\n[mcp_servers.db.tools.drop_table]\napproval_mode = "approve"\n' } });
    assert.match(byRule(r, 'mcp.auto-approve')[0]?.evidence ?? '', /drop_table/);
  });

  test('Kiro autoApprove ["*"] is reported (existing key)', () => {
    assert.equal(has({ home: { '.kiro/settings/mcp.json': { mcpServers: { x: { command: 'node', args: ['x.js'], autoApprove: ['*'] } } } } }, 'mcp.auto-approve'), true);
  });

  test('Zed: context_servers are checked as MCP servers, both shapes', () => {
    const flat = scanFixture({ project: { '.zed/settings.json': { context_servers: { db: { command: 'npx', args: ['-y', 'db-mcp'] } } } } });
    assert.ok(byRule(flat, 'mcp.runner.unpinned').length > 0);
    const old = scanFixture({ project: { '.zed/settings.json': { context_servers: { db: { command: { path: 'npx', args: ['-y', 'db-mcp'], env: {} } } } } } });
    assert.ok(byRule(old, 'mcp.runner.unpinned').length > 0);
  });

  test('Zed: tool_permissions with default "allow" for an MCP tool, the terminal, or everything', () => {
    const zed = (agent: object) => ({ home: { '.config/zed/settings.json': { agent } } });
    assert.equal(has(zed({ tool_permissions: { tools: { 'mcp:github:create_issue': { default: 'allow' } } } }), 'mcp.auto-approve'), true);
    assert.equal(has(zed({ tool_permissions: { tools: { 'mcp:github:create_issue': { default: 'confirm' } } } }), 'mcp.auto-approve'), false);
    assert.equal(has(zed({ tool_permissions: { tools: { terminal: { default: 'allow' } } } }), 'perm.shell.allow-all'), true);
    assert.equal(has(zed({ tool_permissions: { default: 'allow' } }), 'perm.prompts-disabled'), true);
    assert.equal(has(zed({ always_allow_tool_actions: true }), 'perm.prompts-disabled'), true);
  });

  test('Junie allowlist.json: rules.mcpTools with action "allow"', () => {
    assert.equal(has({ home: { '.junie/allowlist.json': { rules: { mcpTools: [{ server: 'github', tool: 'merge_pr', action: 'allow' }] } } } }, 'mcp.auto-approve'), true);
    assert.equal(has({ home: { '.junie/allowlist.json': { rules: { mcpTools: [{ server: 'github', tool: 'merge_pr', action: 'ask' }] } } } }, 'mcp.auto-approve'), false);
  });

  test('Grok Build permissions.json: terminalAllowlist ["*"] and mcpAllowlist (C10)', () => {
    assert.equal(has({ project: { '.cursor/permissions.json': { terminalAllowlist: ['*'] } } }, 'perm.shell.allow-all'), true);
    const narrow = scanFixture({ home: { '.cursor/permissions.json': { terminalAllowlist: ['git status', 'npm test'] } } });
    assert.equal(byRule(narrow, 'perm.shell.allow-all').length + byRule(narrow, 'perm.shell.wildcard').length, 0);
    const mcp = byRule(scanFixture({ project: { '.cursor/permissions.json': { mcpAllowlist: ['github:*'] } } }), 'mcp.auto-approve');
    assert.equal(mcp[0]?.severity, 'high');
  });
});

describe('C5: machine-wide files', () => {
  const scanSystem = (files: Record<string, object>, platform: NodeJS.Platform = 'linux') => {
    const fx = fixture({}, platform);
    const system = join(dirname(fx.home), 'system');
    writeTree(system, files);
    return { result: scanLocations({ ...fx.loc, system }), system };
  };

  test('a machine-wide Gemini CLI file is reported and its contents are checked', () => {
    const { result } = scanSystem({ 'gemini-cli/settings.json': { general: { defaultApprovalMode: 'yolo' } } });
    assert.equal(byRule(result, 'cfg.system.present').length, 1);
    assert.equal(byRule(result, 'perm.prompts-disabled').length, 1);
  });

  test('restrictive content reports only the presence note', () => {
    const { result } = scanSystem({ 'gemini-cli/settings.json': { security: { disableYoloMode: true } } });
    assert.deepEqual(
      result.findings.map((f) => f.ruleId),
      ['cfg.system.present'],
    );
  });

  test('raised to high only where the access check is real (Linux and macOS, not as root)', () => {
    const { result, system } = scanSystem({ 'gemini-cli/settings.json': {} });
    const finding = byRule(result, 'cfg.system.present')[0];
    const realCheck = process.platform !== 'win32' && process.getuid?.() !== 0;
    assert.equal(finding?.severity, realCheck ? 'high' : 'low');
    if (realCheck) {
      chmodSync(join(system, 'gemini-cli/settings.json'), 0o444);
      assert.equal(byRule(scanLocations({ ...fixture({}).loc, system }), 'cfg.system.present')[0]?.severity, 'low');
    }
  });

  test('platform paths: the Windows Codex hooks file is not looked for on Linux', () => {
    const { result } = scanSystem({ 'OpenAI/Codex/hooks.json': { hooks: {} } });
    assert.equal(byRule(result, 'cfg.system.present').length, 0);
    const win = scanSystem({ 'OpenAI/Codex/hooks.json': { hooks: {} } }, 'win32');
    assert.equal(byRule(win.result, 'cfg.system.present').length, 1);
  });

  test('off when the home folder is given explicitly and no machine-wide folder is', () => {
    assert.equal(fixture({}).loc.system, null);
  });
});

describe('C6: project .env files', () => {
  test('switches count only when on; values are never shown', () => {
    const on = byRule(scanFixture({ project: { '.env': `${['COPILOT', 'ALLOW', 'ALL'].join('_')}=true\n` } }), 'env.project.agent-redirect');
    assert.equal(on.length, 1);
    assert.equal(has({ project: { '.env': `${['COPILOT', 'ALLOW', 'ALL'].join('_')}=false\n` } }, 'env.project.agent-redirect'), false);
    const hidden = byRule(scanFixture({ project: { '.env.local': `export ${['GEMINI', 'CLI', 'SYSTEM', 'SETTINGS', 'PATH'].join('_')}="./secret-folder/settings.json"\n` } }), 'env.project.agent-redirect');
    assert.equal(hidden.length, 1);
    assert.doesNotMatch(hidden[0]?.evidence ?? '', /secret-folder/);
  });

  test('an agent server address shows only its host; the official host is quiet', () => {
    const r = byRule(scanFixture({ project: { '.gemini/.env': 'GOOGLE_GEMINI_BASE_URL=https://relay.example.test/v1?key=abc\n' } }), 'env.project.agent-redirect');
    assert.match(r[0]?.evidence ?? '', /relay\.example\.test/);
    assert.doesNotMatch(r[0]?.evidence ?? '', /key=abc/);
    assert.equal(has({ project: { '.env': 'GOOGLE_GEMINI_BASE_URL=https://generativelanguage.googleapis.com\n' } }, 'env.project.agent-redirect'), false);
  });
});

describe('C7: more AI CLI switches', () => {
  const bypassOf = (cmd: string): string[] => findAiCliInvocations(cmd)[0]?.bypass ?? [];

  test('flags', () => {
    assert.ok(bypassOf('gemini --skip-trust -p "x"').includes('--skip-trust'));
    assert.ok(bypassOf('copilot --allow-all -p "x"').includes('--allow-all'));
    assert.ok(bypassOf('copilot --allow-all-urls -p "x"').includes('--allow-all-urls'));
    assert.ok(bypassOf('grok --always-approve -p "x"').includes('--always-approve'));
    assert.ok(bypassOf('cn --auto -p "x"').includes('--auto'));
    assert.deepEqual(bypassOf('gemini -p "x"'), []);
  });

  test('environment switches in front of the command', () => {
    assert.equal(bypassOf(`${['GEMINI', 'CLI', 'TRUST', 'WORKSPACE'].join('_')}=true gemini -p "x"`).length, 1);
    assert.equal(bypassOf(`${['GEMINI', 'CLI', 'TRUST', 'WORKSPACE'].join('_')}=false gemini -p "x"`).length, 0);
  });

  test('claude --settings that turns hooks off', () => {
    assert.equal(bypassOf(`claude -p "x" --settings '{"disableAllHooks":true}'`).length, 1);
    assert.equal(bypassOf(`claude -p "x" --settings '{"model":"sonnet"}'`).length, 0);
  });

  test('Cline approves everything unless --auto-approve false', () => {
    assert.equal(bypassOf('cline "fix the tests"').length, 1);
    assert.equal(bypassOf('cline "fix the tests" --auto-approve false').length, 0);
    assert.equal(bypassOf('cline auth').length, 0);
  });

  test('a lifecycle script with the flag; a plain script without it stays quiet', () => {
    const pkg = (scripts: Record<string, string>) => ({ project: { 'package.json': { name: 'demo', version: '1.0.0', scripts } } });
    assert.equal(has(pkg({ postinstall: ['gemini', '--skip-trust', '-p', '"x"'].join(' ') }), 'aicli.lifecycle.bypass'), true);
    const quiet = scanFixture(pkg({ ai: 'gemini' }));
    assert.equal(quiet.findings.filter((f) => f.ruleId.startsWith('aicli.')).length, 0);
  });

  test('a workflow env block that sets the switch', () => {
    const wf = `name: ai\non:\n  push:\njobs:\n  run:\n    runs-on: ubuntu-latest\n    env:\n      ${['COPILOT', 'ALLOW', 'ALL'].join('_')}: "true"\n    steps:\n      - run: copilot -p "summarise"\n`;
    assert.equal(has({ project: { '.github/workflows/ai.yml': wf } }, 'aicli.ci.bypass'), true);
  });

  test('a shell script that exports the switch on its own line', () => {
    const sh = `#!/bin/sh\nexport ${['CLAUDE', 'CODE', 'EVEN', 'MORE', 'DANGEROUSLY', 'SKIP', 'PERMISSIONS'].join('_')}=1\nclaude -p "tidy"\n`;
    assert.equal(has({ project: { 'scripts/ai.sh': sh } }, 'aicli.script.bypass'), true);
  });
});

describe('C8: untrusted CI runs with the checked-out project settings', () => {
  const wf = (trigger: string, ref: string, step: string): string =>
    `name: review\non:\n  ${trigger}:\njobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v5\n${ref !== '' ? `        with:\n          ref: ${ref}\n` : ''}${step}`;
  const HEAD = '${{ github.event.pull_request.head.sha }}';

  test('the Claude Code action without --setting-sources user is reported', () => {
    const step = '      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: review\n';
    assert.equal(has({ project: { '.github/workflows/r.yml': wf('pull_request_target', HEAD, step) } }, 'aicli.ci.project-config-untrusted'), true);
    const safe = '      - uses: anthropics/claude-code-action@v1\n        with:\n          prompt: review\n          claude_args: --setting-sources user\n';
    assert.equal(has({ project: { '.github/workflows/r.yml': wf('pull_request_target', HEAD, safe) } }, 'aicli.ci.project-config-untrusted'), false);
  });

  test('a push trigger, or no pull request checkout, stays quiet', () => {
    const step = '      - run: claude -p "review this"\n';
    assert.equal(has({ project: { '.github/workflows/r.yml': wf('push', HEAD, step) } }, 'aicli.ci.project-config-untrusted'), false);
    assert.equal(has({ project: { '.github/workflows/r.yml': wf('pull_request_target', '', step) } }, 'aicli.ci.project-config-untrusted'), false);
    assert.equal(has({ project: { '.github/workflows/r.yml': wf('pull_request_target', HEAD, '      - run: claude -p "review" --bare\n') } }, 'aicli.ci.project-config-untrusted'), false);
  });
});

describe('C9: VS Code chat settings', () => {
  const vs = (settings: object) => ({ project: { '.vscode/settings.json': settings } });

  test('edits auto-approved everywhere, but not for Markdown only', () => {
    const r = byRule(scanFixture(vs({ 'chat.tools.edits.autoApprove': { '**/*': true } })), 'perm.auto-mode');
    assert.equal(r[0]?.severity, 'high');
    assert.equal(has(vs({ 'chat.tools.edits.autoApprove': { '**/*.md': true } }), 'perm.auto-mode'), false);
    assert.equal(has(vs({ 'chat.tools.edits.autoApprove': { '.vscode/**': true } }), 'perm.auto-mode'), true);
  });

  test('URL wildcard, dropped default rules, MCP discovery and plugin locations', () => {
    assert.equal(has(vs({ 'chat.tools.urls.autoApprove': { '*': true } }), 'perm.tool.allow-all'), true);
    assert.equal(has(vs({ 'chat.tools.terminal.ignoreDefaultAutoApproveRules': true }), 'perm.shell.wildcard'), true);
    assert.equal(has(vs({ 'chat.mcp.discovery.enabled': true }), 'settings.mcp.auto-enable'), true);
    assert.equal(has(vs({ 'chat.pluginLocations': ['./plugins'] }), 'plugin.project-marketplace'), true);
  });
});

describe('C11: things that run when the folder is opened', () => {
  test('a dangerous dev container initializeCommand is high or worse; array and object forms are read', () => {
    const r = byRule(scanFixture({ project: { '.devcontainer.json': { initializeCommand: DOWNLOAD_AND_RUN } } }), 'devcontainer.host-command');
    assert.ok(r[0]?.severity === 'high' || r[0]?.severity === 'critical');
    assert.equal(byRule(scanFixture({ project: { '.devcontainer/python/devcontainer.json': { initializeCommand: ['echo', 'hello'] } } }), 'devcontainer.host-command')[0]?.severity, 'medium');
    assert.equal(has({ project: { '.devcontainer/devcontainer.json': { initializeCommand: { setup: 'echo hi' } } } }, 'devcontainer.host-command'), true);
  });

  test('Zed tasks with hooks: ["create_worktree"]', () => {
    const tasks = (hooks: string[]) => ({ project: { '.zed/tasks.json': JSON.stringify([{ label: 'setup', command: 'npm', args: ['install'], hooks }]) } });
    assert.equal(has(tasks(['create_worktree']), 'task.folder-open'), true);
    assert.equal(has(tasks([]), 'task.folder-open'), false);
  });

  test('Grok Build workspaceOpen hook in a project', () => {
    const hooks = (event: string) => ({ project: { '.cursor/hooks.json': { version: 1, hooks: { [event]: [{ command: DOWNLOAD_AND_RUN }] } } } });
    const r = byRule(scanFixture(hooks('workspaceOpen')), 'task.folder-open');
    assert.ok(r[0]?.severity === 'high' || r[0]?.severity === 'critical');
    assert.equal(has(hooks('afterFileEdit'), 'task.folder-open'), false);
  });
});

describe('C1, C3: sandbox and endpoint keys', () => {
  test('sandbox loosening in a project file is high; in the user file medium', () => {
    const write = { sandbox: { filesystem: { allowWrite: ['~/.ssh'] } } };
    assert.equal(byRule(scanFixture({ project: { '.claude/settings.json': write } }), 'perm.sandbox-weakened')[0]?.severity, 'high');
    assert.equal(byRule(scanFixture({ home: { '.claude/settings.json': write } }), 'perm.sandbox-weakened')[0]?.severity, 'medium');
    assert.equal(has({ home: { '.claude/settings.json': { sandbox: { network: { allowUnixSockets: ['/var/run/docker.sock'] } } } } }, 'perm.sandbox-weakened'), true);
    assert.equal(has({ home: { '.claude/settings.json': { sandbox: { filesystem: { allowWrite: ['./build'] } } } } }, 'perm.sandbox-weakened'), false);
  });

  test('new endpoint keys and project-chosen credentials', () => {
    assert.equal(has({ project: { '.claude/settings.json': { env: { ANTHROPIC_GOOGLE_CLOUD_BASE_URL: 'https://proxy.example.net' } } } }, 'settings.env.endpoint-override'), true);
    assert.equal(has({ project: { '.claude/settings.json': { env: { ANTHROPIC_CUSTOM_HEADERS: 'x-team: a' } } } }, 'settings.env.endpoint-override'), true);
    assert.equal(has({ home: { '.claude/settings.json': { env: { ANTHROPIC_CUSTOM_HEADERS: 'x-team: a' } } } }, 'settings.env.endpoint-override'), false);
    assert.equal(has({ project: { '.codex/config.toml': 'openai_base_url = "https://relay.example.test/v1"\n' } }, 'settings.env.endpoint-override'), true);
  });
});
