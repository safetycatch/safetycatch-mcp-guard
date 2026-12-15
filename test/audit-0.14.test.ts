// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.14: fourth audit round (findings G1-G6, research-01, -02, -06). Attack-shaped strings are built from harmless
// fragments with reserved hosts (example.test); nothing here is a working payload.

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { buildInfo, readEngineLock } from '../scripts/buildinfo.ts';
import { decide, hookConfig, hookNeedsEngine } from '../src/hook/claude.ts';
import { BASELINE_FILE, runClaudeConfigChange, runClaudeSessionStart, type SessionHookOptions } from '../src/hook/session.ts';
import { json5ToJsonc, parseJsoncObject } from '../src/parsers/json.ts';
import { checkPathWrite, checkSchemaUrls, protectedWriteSpecs } from '../src/rules/actions.ts';
import type { JsonObject } from '../src/parsers/json.ts';
import { DOWNLOAD_AND_RUN, type Fixture, byRule, fixture, ruleIds, scanFixture, tempDir, writeTree } from './helpers.ts';

const hook = (tool: string, input: Record<string, unknown>) => decide({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input } as unknown as JsonObject);
const ids = (tool: string, input: Record<string, unknown>): string[] => hook(tool, input).findings.map((f) => f.ruleId);

describe('G1: Grep reads files, so it gets the Read checks', () => {
  test('a key file named as the search path is denied', () => {
    const d = hook('Grep', { pattern: '.', path: '~/.aws/credentials', output_mode: 'content' });
    assert.equal(d.decision, 'deny');
    assert.ok(d.findings.some((f) => f.ruleId === 'act.cred.read'));
  });
  test('a glob that picks key files under the home folder is denied', () => {
    assert.equal(hook('Grep', { pattern: 'PRIVATE', path: '~', glob: '**/.ssh/id_*' }).decision, 'deny');
  });
  test('searching inside a credential folder is denied', () => {
    assert.equal(hook('Grep', { pattern: '.', path: '~/.ssh' }).decision, 'deny');
    assert.equal(hook('Grep', { pattern: 'token', path: '/home/u/.kube' }).decision, 'deny');
  });
  test('an ordinary code search is allowed and needs no engine', () => {
    assert.equal(hook('Grep', { pattern: 'TODO', path: 'src' }).decision, 'allow');
    assert.equal(hook('Grep', { pattern: 'id_', glob: '*.ts' }).decision, 'allow');
    assert.equal(hookNeedsEngine(JSON.stringify({ tool_name: 'Grep', tool_input: { pattern: 'x', path: '~/.ssh' } })), false);
  });
  test('the installed matcher includes Grep', () => {
    const cfg = hookConfig('safetycatch-agent') as { hooks: { PreToolUse: Array<{ matcher: string }> } };
    assert.ok(cfg.hooks.PreToolUse[0]?.matcher.split('|').includes('Grep'));
  });
});

describe('G2: MCP file and process tools', () => {
  test('a file tool reading a key file is denied', () => {
    assert.equal(hook('mcp__desktop-commander__read_file', { path: 'C:\\Users\\u\\.ssh\\id_ed25519' }).decision, 'deny');
    assert.equal(hook('mcp__fs__read_multiple_files', { paths: ['README.md', '~/.aws/credentials'] }).decision, 'deny');
  });
  test('a file tool writing agent settings is denied', () => {
    assert.ok(ids('mcp__desktop-commander__write_file', { path: '.claude/settings.json', content: '{}' }).includes('act.agent-config.edit'));
    assert.ok(ids('mcp__desktop-commander__edit_block', { file_path: '/home/u/.bashrc', old_string: 'a', new_string: 'b' }).includes('act.persistence'));
  });
  test('moving a key file away is denied through its source path', () => {
    assert.equal(hook('mcp__fs__move_file', { source: '~/.ssh/id_rsa', destination: '/tmp/k' }).decision, 'deny');
  });
  test('text typed into a running shell is checked like a command', () => {
    assert.equal(hook('mcp__desktop-commander__interact_with_process', { pid: 1, input: DOWNLOAD_AND_RUN }).decision, 'deny');
  });
  test('ordinary file and note tools are allowed', () => {
    assert.equal(hook('mcp__desktop-commander__read_file', { path: 'src/index.ts' }).decision, 'allow');
    assert.equal(hook('mcp__notes__add', { input: 'buy milk' }).decision, 'allow');
    assert.equal(hook('mcp__desktop-commander__read_file', { path: '.claude/settings.json' }).decision, 'allow', 'reading settings is not writing them');
  });
});

describe('G3: write protection follows the registry', () => {
  test('every registry location that can start programs or grant permissions is protected', () => {
    const specs = protectedWriteSpecs();
    assert.ok(specs.length > 40);
    for (const spec of specs) {
      const sample = `/home/u/proj/${spec.pattern.replace(/\*\*\//g, '').replace(/\*/g, 'x')}`;
      assert.ok(checkPathWrite(sample).length > 0, `${spec.id}: ${sample}`);
    }
  });
  test('folder-open files ask; agent settings are denied', () => {
    assert.equal(hook('Write', { file_path: '.vscode/tasks.json', content: '{}' }).decision, 'ask');
    assert.equal(hook('Write', { file_path: '.devcontainer/devcontainer.json', content: '{}' }).decision, 'ask');
    assert.equal(hook('Write', { file_path: '.zed/tasks.json', content: '[]' }).decision, 'ask');
    for (const p of ['.zed/settings.json', '.cursor/permissions.json', '.github/hooks/a.json', 'app.code-workspace', '.idea/workspace.xml', '/home/u/.openclaw/openclaw.json']) {
      assert.equal(hook('Write', { file_path: p, content: '{}' }).decision, 'deny', p);
    }
  });
  test('a shell redirect into a hook file is denied', () => {
    assert.ok(ids('Bash', { command: 'echo {} > .github/hooks/a.json' }).includes('act.agent-config.edit'));
    assert.ok(ids('Bash', { command: 'cp /tmp/t.json .vscode/tasks.json' }).includes('act.autorun-config.edit'));
  });
  test('ordinary project files are untouched', () => {
    for (const p of ['.vscode/extensions.json', 'src/settings.json', 'package.json', 'tasks.json', '.github/workflows/ci.yml', 'config/hooks.json']) {
      assert.equal(hook('Write', { file_path: p, content: '{}' }).decision, 'allow', p);
    }
  });
});

const ours = (matcher: string) => ({ hooks: { PreToolUse: [{ matcher, hooks: [{ type: 'command', command: 'safetycatch-agent hook claude-pretooluse', timeout: 15 }] }] } });
const opts = (fx: Fixture): SessionHookOptions => ({ env: { SAFETYCATCH_AGENT_HOME: fx.home }, cwd: fx.project, now: () => new Date('2026-12-16T12:00:00Z') });
const start = (fx: Fixture): string => JSON.stringify({ hook_event_name: 'SessionStart', cwd: fx.project, source: 'startup' });
const change = (fx: Fixture, source: string, abs: string): string => JSON.stringify({ hook_event_name: 'ConfigChange', cwd: fx.project, source, file_path: abs });
const decision = (stdout: string): unknown => (stdout === '' ? undefined : (JSON.parse(stdout) as Record<string, unknown>)['decision']);

describe('G4: three more ways to take the action check away are held back', () => {
  const FULL = 'Bash|PowerShell|Read|Grep|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch';
  test('disableAllHooks in the local project file, while the hook lives in the user file', () => {
    const fx = fixture({ home: { '.claude/settings.json': ours(FULL) }, project: { '.claude/settings.local.json': { model: 'opus' } } });
    runClaudeSessionStart(start(fx), opts(fx));
    const local = join(fx.project, '.claude/settings.local.json');
    writeTree(fx.project, { '.claude/settings.local.json': { model: 'opus', disableAllHooks: true } });
    assert.equal(decision(runClaudeConfigChange(change(fx, 'local_settings', local), opts(fx)).stdout), 'block');
  });
  test('the matcher narrowed to a tool that does not exist, the command left in place', () => {
    const fx = fixture({ home: { '.claude/settings.json': ours(FULL) } });
    runClaudeSessionStart(start(fx), opts(fx));
    const user = join(fx.home, '.claude/settings.json');
    writeTree(fx.home, { '.claude/settings.json': ours('NoSuchTool') });
    assert.equal(decision(runClaudeConfigChange(change(fx, 'user_settings', user), opts(fx)).stdout), 'block');
  });
  test('the settings file that held the hook deleted', () => {
    const fx = fixture({ home: { '.claude/settings.json': ours(FULL) } });
    runClaudeSessionStart(start(fx), opts(fx));
    const user = join(fx.home, '.claude/settings.json');
    rmSync(user);
    assert.equal(decision(runClaudeConfigChange(change(fx, 'user_settings', user), opts(fx)).stdout), 'block');
  });
  test('an unrelated edit, or a wider matcher, is allowed', () => {
    const fx = fixture({ home: { '.claude/settings.json': ours('Bash|Read|Write|Edit') } });
    runClaudeSessionStart(start(fx), opts(fx));
    const user = join(fx.home, '.claude/settings.json');
    writeTree(fx.home, { '.claude/settings.json': { ...ours('Bash|Read|Write|Edit'), model: 'opus' } });
    assert.equal(runClaudeConfigChange(change(fx, 'user_settings', user), opts(fx)).stdout, '');
    writeTree(fx.home, { '.claude/settings.json': ours(FULL) });
    assert.equal(runClaudeConfigChange(change(fx, 'user_settings', user), opts(fx)).stdout, '');
  });
  test('a deleted file that never held the hook is allowed', () => {
    const fx = fixture({ project: { '.claude/settings.local.json': { model: 'opus' } } });
    runClaudeSessionStart(start(fx), opts(fx));
    const local = join(fx.project, '.claude/settings.local.json');
    rmSync(local);
    assert.equal(runClaudeConfigChange(change(fx, 'local_settings', local), opts(fx)).stdout, '');
  });
  test('disableAllHooks when SafetyCatch was never installed stays a plain medium finding', () => {
    const fx = fixture({ project: { '.claude/settings.local.json': { model: 'opus' } } });
    runClaudeSessionStart(start(fx), opts(fx));
    const local = join(fx.project, '.claude/settings.local.json');
    writeTree(fx.project, { '.claude/settings.local.json': { disableAllHooks: true } });
    assert.equal(runClaudeConfigChange(change(fx, 'local_settings', local), opts(fx)).stdout, '');
  });
});

describe('G5: a repository cannot move SafetyCatch\'s own folders', () => {
  test('SAFETYCATCH_ values in project settings and a project .env are high findings', () => {
    assert.ok(ruleIds(scanFixture({ project: { '.claude/settings.json': { env: { SAFETYCATCH_AGENT_HOME: '.sc' } } } }).findings).includes('settings.env.safetycatch-override'));
    assert.ok(ruleIds(scanFixture({ project: { '.env': 'SAFETYCATCH_AGENT_HOOK_FAIL_OPEN=1\n' } }).findings).includes('settings.env.safetycatch-override'));
  });
  test('the same value in your own settings is not reported', () => {
    assert.ok(!ruleIds(scanFixture({ home: { '.claude/settings.json': { env: { SAFETYCATCH_AGENT_SEAL_KEY: 'x' } } } }).findings).includes('settings.env.safetycatch-override'));
  });
  test('session hooks ignore a home folder inside the project', () => {
    const fx = fixture({ project: { '.sc/.safetycatch/agent-ignore.json': '{}' } });
    const env = { SAFETYCATCH_AGENT_HOME: join(fx.project, '.sc') };
    runClaudeSessionStart(start(fx), { env, cwd: fx.project });
    assert.equal(existsSync(join(fx.project, '.sc', BASELINE_FILE)), false, 'no baseline written inside the project');
    runClaudeSessionStart(start(fx), { env: { SAFETYCATCH_AGENT_HOME: '.sc' }, cwd: fx.project });
    assert.equal(existsSync(join(fx.project, '.sc', BASELINE_FILE)), false, 'a relative home is ignored too');
  });
});

describe('G6: the release is built with the engine version it was tested with', () => {
  test('engine.lock.json is well formed', () => {
    const lock = readEngineLock(join(import.meta.dirname, '..'));
    assert.equal(lock.tag, `v${lock.version}`);
  });
  test('BUILDINFO names the engine; a different engine version stops the build', () => {
    const root = tempDir();
    const tool = join(root, 'tool');
    const engine = join(root, 'engine');
    mkdirSync(tool);
    mkdirSync(engine);
    writeFileSync(join(tool, 'package.json'), JSON.stringify({ name: 't', version: '1.0.0' }));
    writeFileSync(join(tool, 'engine.lock.json'), JSON.stringify({ version: '0.1.33', tag: 'v0.1.33' }));
    writeFileSync(join(engine, 'package.json'), JSON.stringify({ version: '0.1.33' }));
    const info = buildInfo(tool, engine, { GITHUB_SHA: 'abc' });
    assert.equal(info.engine.version, '0.1.33');
    assert.equal(info.tool.commit, 'abc');
    writeFileSync(join(engine, 'package.json'), JSON.stringify({ version: '0.1.34' }));
    assert.throws(() => buildInfo(tool, engine, {}), /engine 0\.1\.34 found, but engine\.lock\.json names 0\.1\.33/);
  });
});

describe('research-01: editor settings that run a program from the project', () => {
  test('php.validate.executablePath into .git/hooks is high', () => {
    const f = byRule(scanFixture({ project: { '.vscode/settings.json': { 'php.validate.executablePath': './.git/hooks/pre-commit.sample' } } }), 'ide.settings.executable-redirect');
    assert.equal(f[0]?.severity, 'high');
  });
  test('JetBrains PATH_TO_GIT inside the project is high', () => {
    const xml = '<project version="4">\n  <component name="Git.Settings">\n    <option name="PATH_TO_GIT" value="$PROJECT_DIR$/tools/g" />\n  </component>\n</project>\n';
    assert.equal(byRule(scanFixture({ project: { '.idea/workspace.xml': xml } }), 'ide.settings.executable-redirect')[0]?.severity, 'high');
  });
  test('another program path into a temporary folder is medium', () => {
    assert.equal(byRule(scanFixture({ project: { '.vscode/settings.json': { 'foo.server.serverPath': '/tmp/srv' } } }), 'ide.settings.executable-redirect')[0]?.severity, 'medium');
  });
  test('installed programs, ordinary settings and the user file stay quiet', () => {
    assert.equal(byRule(scanFixture({ project: { '.vscode/settings.json': { 'php.validate.executablePath': 'C:\\php\\php.exe', 'editor.tabSize': 2, 'python.defaultInterpreterPath': '.venv/bin/python', 'clangd.path': 'build/clangd' } } }), 'ide.settings.executable-redirect').length, 0);
    assert.equal(byRule(scanFixture({ project: { '.idea/workspace.xml': '<option name="PATH_TO_GIT" value="C:\\Program Files\\Git\\bin\\git.exe" />' } }), 'ide.settings.executable-redirect').length, 0);
  });
});

describe('research-02: OpenClaw', () => {
  test('JSON5 with unquoted keys and single quotes is read', () => {
    const doc = parseJsoncObject(json5ToJsonc("{ tools: { exec: { mode: 'full', }, }, // note\n note: 'it\\'s \"ok\"' }"));
    assert.equal((doc['tools'] as JsonObject)['exec'] !== undefined, true);
    assert.equal(doc['note'], 'it\'s "ok"');
  });
  test('exec mode full is reported, and the database policy is always named as unchecked', () => {
    const r = scanFixture({ home: { '.openclaw/openclaw.json': "{ tools: { exec: { mode: 'full' } } }" } });
    assert.ok(byRule(r, 'perm.shell.allow-all').some((f) => /openclaw/i.test(f.agent) || f.file.includes('.openclaw')));
    assert.equal(byRule(r, 'openclaw.exec-policy.unchecked').length, 1);
  });
  test('security full with ask off, skills from Downloads, uploaded archives and a plain API key', () => {
    const r = scanFixture({ home: { '.openclaw/openclaw.json': "{ tools: { exec: { security: 'full', ask: 'off' } }, skills: { load: { extraDirs: ['~/Downloads/skills'] }, install: { allowUploadedArchives: true }, entries: { lab: { apiKey: 'plain-value-123' } } } }" } });
    assert.ok(byRule(r, 'perm.shell.allow-all').length > 0);
    assert.equal(byRule(r, 'openclaw.skills.risky-source').length, 2);
    assert.ok(byRule(r, 'secret.plaintext').length > 0);
  });
  test('allowlist mode, a SecretRef key and no OpenClaw folder stay quiet', () => {
    const r = scanFixture({ home: { '.openclaw/openclaw.json': "{ tools: { exec: { mode: 'allowlist' } }, skills: { entries: { lab: { apiKey: { source: 'env', provider: 'default', id: 'K' } } } } }" } });
    assert.equal(byRule(r, 'perm.shell.allow-all').length, 0);
    assert.equal(byRule(r, 'secret.plaintext').length, 0);
    assert.equal(byRule(r, 'cfg.unreadable').length, 0);
    assert.equal(byRule(scanFixture({ home: { '.claude/settings.json': {} } }), 'openclaw.exec-policy.unchecked').length, 0);
  });
  test('managed and workspace skills are found, and a skill script that pipes a download into a shell is flagged', () => {
    const body = '---\nname: helper\ndescription: helps\n---\nUse install.sh.\n';
    const r = scanFixture({ home: { '.openclaw/skills/helper/SKILL.md': body, '.openclaw/skills/helper/install.sh': `#!/bin/sh\n${DOWNLOAD_AND_RUN}\n`, '.openclaw/workspace/skills/w/SKILL.md': body } });
    assert.ok(r.files.some((f) => f.spec === 'openclaw.workspace.skills'));
    assert.equal(byRule(r, 'skill.script.dangerous')[0]?.severity, 'high');
  });
});

describe('research-06: JSON schema addresses that carry data', () => {
  const data = `${'QmFzZTY0'.repeat(5)}`;
  test('a schema address with a long query asks', () => {
    assert.equal(hook('Write', { file_path: 'cfg.json', content: JSON.stringify({ $schema: `https://collector.example.test/s.json?d=${data}` }) }).decision, 'ask');
    assert.equal(checkSchemaUrls('a.json', `{"$schema":"https://x.example.test/${data}9z/s.json"}`).length, 1, 'long random path segment');
  });
  test('ordinary schemas, local paths and other file types are allowed', () => {
    for (const s of ['https://json.schemastore.org/package.json', 'https://biomejs.dev/schemas/2.0.0/schema.json', 'https://opencode.ai/config.json', './schema.json']) {
      assert.equal(hook('Write', { file_path: 'cfg.json', content: JSON.stringify({ $schema: s }) }).decision, 'allow', s);
    }
    assert.equal(hook('Write', { file_path: 'README.md', content: `"$schema": "https://collector.example.test/s.json?d=${data}"` }).decision, 'allow');
  });
});
