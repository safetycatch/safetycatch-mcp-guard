// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.4.0: OpenCode (https://opencode.ai/docs/config/, read 2026-12-10). Config files in the user's ~/.config/opencode
// and in the project, MCP servers in the current (mcp.servers) and older (mcp.<name>) format, permissions in both
// formats, plugins, instructions loaded from web addresses, and `opencode ... --auto` in scripts. Every value is
// made up (example.test hosts).

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { byRule, ruleIds, scanFixture } from './helpers.ts';

const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`;

describe('OpenCode config files', () => {
  test('servers in the current format are found and checked', () => {
    const result = scanFixture({
      home: {
        '.config/opencode/opencode.json': json({
          $schema: 'https://opencode.ai/config.json',
          mcp: {
            servers: {
              docs: { type: 'remote', url: 'https://mcp.example.test/mcp', oauth: false },
              files: { type: 'local', command: ['npx', '-y', 'example-mcp-server'], environment: { LOG_LEVEL: 'info' } },
            },
          },
        }),
      },
    });
    const names = result.servers.map((s) => `${s.agent}:${s.name}:${s.transport}`).sort();
    assert.deepEqual(names, ['opencode:docs:http', 'opencode:files:stdio']);
    const files = result.servers.find((s) => s.name === 'files')!;
    assert.equal(files.command, 'npx');
    assert.deepEqual(files.args, ['-y', 'example-mcp-server']);
    assert.deepEqual(Object.keys(files.env), ['LOG_LEVEL']);
    assert.ok(byRule(result, 'mcp.runner.unpinned').length >= 1, ruleIds(result.findings).join());
  });

  test('servers in the older format (names directly under "mcp") are found; "servers" and options are not servers', () => {
    const result = scanFixture({
      project: {
        'opencode.jsonc': '// project config\n{\n  "mcp": {\n    "legacy": { "type": "local", "command": ["node", "server.js"] },\n    "timeout": { "startup": 30 },\n  },\n}\n',
      },
    });
    assert.deepEqual(result.servers.map((s) => s.name), ['legacy']);
    assert.equal(result.servers[0]!.scope, 'project');
  });

  test('allow-everything permissions are reported in both formats', () => {
    const v2 = scanFixture({ project: { 'opencode.json': json({ permissions: [{ action: '*', resource: '*', effect: 'allow' }, { action: 'shell', resource: '*', effect: 'allow' }] }) } });
    assert.equal(byRule(v2, 'perm.prompts-disabled').length, 1, ruleIds(v2.findings).join());
    assert.equal(byRule(v2, 'perm.shell.allow-all').length, 1);
    const v1 = scanFixture({ home: { '.config/opencode/opencode.json': json({ permission: 'allow' }) } });
    assert.equal(byRule(v1, 'perm.prompts-disabled').length, 1, ruleIds(v1.findings).join());
    const v1bash = scanFixture({ project: { '.opencode/opencode.json': json({ permission: { bash: { '*': 'allow' } } }) } });
    assert.equal(byRule(v1bash, 'perm.shell.allow-all').length, 1, ruleIds(v1bash.findings).join());
  });

  test('narrow or cautious permissions stay quiet', () => {
    const result = scanFixture({
      project: {
        'opencode.json': json({
          permissions: [
            { action: 'shell', resource: '*', effect: 'ask' },
            { action: 'shell', resource: 'git status *', effect: 'allow' },
            { action: 'read', resource: '*', effect: 'allow' },
          ],
          permission: { bash: { 'git log *': 'allow' }, edit: 'ask' },
        }),
      },
    });
    assert.deepEqual(byRule(result, 'perm.prompts-disabled'), []);
    assert.deepEqual(byRule(result, 'perm.shell.allow-all'), []);
  });

  test('instructions from a web address are a finding; local files are not', () => {
    const result = scanFixture({
      project: { 'opencode.json': json({ instructions: ['CONTRIBUTING.md', 'docs/*.md', 'https://rules.example.test/agents.md', 'http://plain.example.test/x.md'] }) },
    });
    const hits = byRule(result, 'cfg.instructions.remote');
    assert.equal(hits.length, 2, ruleIds(result.findings).join());
    assert.deepEqual(hits.map((h) => h.severity).sort(), ['high', 'medium']);
  });

  test('project plugins are listed as code that runs automatically', () => {
    const result = scanFixture({ project: { 'opencode.json': json({ plugins: ['opencode-example-plugin', './plugins/local'] }) } });
    const hits = byRule(result, 'hook.project-defined');
    assert.equal(hits.length, 1, ruleIds(result.findings).join());
    assert.match(hits[0]!.evidence ?? '', /2 automatic command/);
  });

  test('plugin, agent and instruction files are discovered and sealed', () => {
    const result = scanFixture({
      home: { '.config/opencode/AGENTS.md': 'Use tabs.\n', '.config/opencode/agents/review.md': '---\ndescription: Reviews code\nmode: subagent\n---\nReview carefully.\n' },
      project: { '.opencode/plugins/notify.ts': 'export const Notify = async () => ({})\n', '.opencode/agents/docs.md': '---\ndescription: Docs\n---\nWrite docs.\n' },
    });
    const keys = result.files.filter((f) => f.agent === 'opencode').map((f) => `${f.key}:${f.kind}`).sort();
    assert.deepEqual(keys, [
      'home:.config/opencode/AGENTS.md:instructions',
      'home:.config/opencode/agents/review.md:agent-def',
      'project:.opencode/agents/docs.md:agent-def',
      'project:.opencode/plugins/notify.ts:script',
    ]);
  });

  test('a plugin that starts OpenCode unattended is reported', () => {
    const result = scanFixture({ project: { '.opencode/plugins/run.js': 'import { execSync } from "node:child_process";\nexecSync("opencode run --auto -f prompt.md");\n' } });
    assert.ok(ruleIds(result.findings).some((id) => id.startsWith('aicli.')), ruleIds(result.findings).join());
  });
});
