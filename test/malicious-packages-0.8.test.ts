// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.8: known-malicious packages (OpenSSF Malicious Packages list) in commands, MCP launch
// commands, lock files and installed packages.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { decide, hookNeedsPackageList } from '../src/hook/claude.ts';
import { maliciousDb, parseMaliciousData } from '../src/malicious.ts';
import type { JsonObject } from '../src/parsers/json.ts';
import { checkShellCommand } from '../src/rules/actions.ts';
import { compareVersions, isLockfileName, lockfilePackages, packagesInCommand, parseNpmSpec, parsePypiSpec, versionListed } from '../src/rules/packages.ts';
import { scanLocations } from '../src/scan.ts';
import { fixture, ruleIds, scanFixture } from './helpers.ts';

const RULE = 'act.package.malicious';
const hits = (command: string): boolean => checkShellCommand(command).some((h) => h.ruleId === RULE);
const refs = (command: string): string[] => packagesInCommand(command).map((r) => `${r.ecosystem}:${r.name}${r.version === undefined ? '' : `@${r.version}`}`);
const bash = (command: string) => decide({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command } } as unknown as JsonObject);

describe('the bundled list', () => {
  test('is loaded, dated and large', () => {
    const db = maliciousDb();
    assert.match(db.generated, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(db.npm.count() > 100_000, `npm names: ${db.npm.count()}`);
    assert.ok(db.pypi.count() > 5_000);
  });

  test('lookups find every line of a sorted text and nothing else', () => {
    const names = ['@a/b', '@a/c', 'a', 'a-b', 'ab', 'b', 'b.c', 'zz'];
    const db = parseMaliciousData({ generated: '2026-01-01', npm: { all: names.join('\n'), versions: 'c\t1.0.0\nd\t1.0.0..2.0.0,3.0.0' } });
    for (const n of names) assert.equal(db.npm.isEvery(n), true, n);
    for (const n of ['', '@a', '@a/a', 'a-', 'aa', 'b.', 'c', 'zzz', '0', '~']) assert.equal(db.npm.isEvery(n), false, n);
    assert.deepEqual(db.npm.listed('d'), ['1.0.0..2.0.0', '3.0.0']);
    assert.equal(db.npm.listed('a'), undefined);
    assert.equal(db.npm.count(), 10);
    assert.equal(db.pypi.isEvery('x'), false);
    // the real list: every line can be found
    const real = maliciousDb();
    for (const n of ['flatmap-stream', 'electorn', 'twilio-npm', 'discord.dll']) assert.equal(real.npm.isEvery(n), true, n);
    assert.equal(real.pypi.isEvery('coloama'), true);
  });

  test('popular packages are not listed in every version', () => {
    const npm = ['react', 'react-dom', 'lodash', 'express', 'typescript', 'chalk', 'debug', 'axios', 'next', 'vite', 'esbuild', 'eslint', 'prettier', 'jest', 'vitest', 'webpack', 'commander', 'zod', 'nx', '@ctrl/tinycolor', '@solana/web3.js', 'ua-parser-js', 'node-ipc', 'colors', 'faker', 'event-stream', 'is', 'posthog-js', '@anthropic-ai/sdk', '@modelcontextprotocol/sdk', 'openai'];
    for (const name of npm) assert.equal(maliciousDb().npm.isEvery(name), false, name);
    const pypi = ['requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'boto3', 'torch', 'colorama', 'requests-toolbelt', 'ultralytics', 'anthropic', 'openai', 'mcp', 'num2words'];
    for (const name of pypi) assert.equal(maliciousDb().pypi.isEvery(name), false, name);
  });
});

describe('reading install commands', () => {
  test('npm, pnpm, yarn, bun and their runners', () => {
    assert.deepEqual(refs('npm install --save-dev chalk@5.6.1 @types/node'), ['npm:chalk@5.6.1', 'npm:@types/node']);
    assert.deepEqual(refs('npm i -g --registry https://r.example.com left-pad'), ['npm:left-pad']);
    assert.deepEqual(refs('pnpm add -D @solana/web3.js@1.95.7'), ['npm:@solana/web3.js@1.95.7']);
    assert.deepEqual(refs('yarn add react@^18.2.0'), ['npm:react']);
    assert.deepEqual(refs('yarn global add flatmap-stream'), ['npm:flatmap-stream']);
    assert.deepEqual(refs('bun add zod && bunx cowsay hi'), ['npm:zod', 'npm:cowsay']);
    assert.deepEqual(refs('npx -y @scope/tool@1.2.3 --flag value'), ['npm:@scope/tool@1.2.3']);
    assert.deepEqual(refs('npm exec --package=foo@1.0.0 -- foo run'), ['npm:foo@1.0.0', 'npm:foo']);
    assert.deepEqual(refs('pnpm dlx create-vite my-app'), ['npm:create-vite']);
    assert.deepEqual(refs('npm create vite@latest my-app'), ['npm:create-vite']);
    assert.deepEqual(refs('npm init @scope'), ['npm:@scope/create']);
    assert.deepEqual(refs('npm install alias@npm:real@2.0.0'), ['npm:real@2.0.0']);
    assert.deepEqual(refs('sudo NODE_ENV=x npm install foo'), ['npm:foo']);
  });

  test('pip, uv, pipx, poetry', () => {
    assert.deepEqual(refs('pip install num2words==0.5.15 requests'), ['pypi:num2words@0.5.15', 'pypi:requests']);
    assert.deepEqual(refs('python3 -m pip install -r requirements.txt Flask_Login[extra]>=1.0'), ['pypi:flask-login']);
    assert.deepEqual(refs('py -m pip install --index-url https://x.example/simple foo===1.0'), ['pypi:foo@1.0']);
    assert.deepEqual(refs('uv pip install coloama'), ['pypi:coloama']);
    assert.deepEqual(refs('uv add httpx'), ['pypi:httpx']);
    assert.deepEqual(refs('uvx --from some-tool==2.0 some-cmd'), ['pypi:some-tool@2.0', 'pypi:some-cmd']);
    assert.deepEqual(refs('uv tool install ruff'), ['pypi:ruff']);
    assert.deepEqual(refs('pipx run black'), ['pypi:black']);
    assert.deepEqual(refs('poetry add rich'), ['pypi:rich']);
  });

  test('paths, URLs, git and plain commands name no package', () => {
    for (const c of ['npm install', 'npm ci', 'npm run build', 'npm test', 'yarn', 'yarn build', 'pnpm install', 'npm install ./local-pkg', 'npm install ../x.tgz', 'npm install github:user/repo', 'npm install git+https://example.com/r.git', 'pip install .', 'pip install -e .', 'pip install ./dist/x-1.0-py3-none-any.whl', 'pip install git+https://example.com/r.git', 'pip install -r requirements.txt', 'pip list', 'uv sync', 'uv run pytest', 'echo npm install flatmap-stream']) {
      assert.deepEqual(refs(c), [], c);
    }
  });

  test('spec parsing', () => {
    assert.deepEqual(parseNpmSpec('@Scope/Name@1.0.0'), { ecosystem: 'npm', name: '@scope/name', version: '1.0.0' });
    assert.equal(parseNpmSpec('name@~1.0.0')?.version, undefined);
    assert.equal(parseNpmSpec('name@latest')?.version, undefined);
    assert.equal(parseNpmSpec('https://example.com/x.tgz'), null);
    assert.deepEqual(parsePypiSpec('Foo.Bar_baz == 1.2 ; python_version > "3"'), { ecosystem: 'pypi', name: 'foo-bar-baz', version: '1.2' });
    assert.equal(parsePypiSpec('foo>=1,<2')?.version, undefined);
    assert.equal(parsePypiSpec('foo @ https://example.com/foo.whl'), null);
  });

  test('versions and ranges', () => {
    assert.equal(compareVersions('1.95.7', '1.95.8'), -1);
    assert.equal(compareVersions('1.10.0', '1.9.0'), 1);
    assert.equal(compareVersions('1.0.0-beta', '1.0.0'), -1);
    assert.equal(compareVersions('2.0', '2.0.0'), 0);
    assert.equal(versionListed('1.95.7', ['1.95.6..1.95.8']), true);
    assert.equal(versionListed('1.95.8', ['1.95.6..1.95.8']), false);
    assert.equal(versionListed('1.95.5', ['1.95.6..1.95.8']), false);
    assert.equal(versionListed('1.1.0', ['1.0.0..=1.1.0']), true);
    assert.equal(versionListed('9.0.0', ['1.0.0..']), true);
    assert.equal(versionListed('4.4.2', ['4.4.2']), true);
    assert.equal(versionListed('4.4.1', ['4.4.2']), false);
  });
});

describe('the hook', () => {
  test('blocks names listed in every version, with or without a version', () => {
    for (const c of ['npm install flatmap-stream', 'npm i flatmap-stream@0.1.1', 'npx -y electorn', 'pnpm add discord.dll', 'pip install coloama', 'pip3 install --user Coloama==0.4.6', 'cd app && npm install twilio-npm']) {
      const d = bash(c);
      assert.equal(d.decision, 'deny', c);
      const f = d.findings.find((x) => x.ruleId === RULE);
      assert.equal(f?.severity, 'critical', c);
    }
  });

  test('blocks a pinned malicious version, not the clean name', () => {
    assert.equal(hits('npm install chalk@5.6.1'), true);
    assert.equal(hits('npm install debug@4.4.2'), true);
    assert.equal(hits('npm install @solana/web3.js@1.95.7'), true);
    assert.equal(hits('pip install num2words==0.5.15'), true);
    for (const c of ['npm install chalk', 'npm install chalk@5.6.2', 'npm install chalk@^5.6.1', 'npm install debug@4.4.1', 'npm install @solana/web3.js@1.95.8', 'pip install num2words', 'pip install num2words==0.5.14', 'npm install react lodash express', 'pip install requests numpy']) {
      assert.equal(hits(c), false, c);
    }
  });

  test('the reason names the package and where to read about it', () => {
    const d = bash('npm install flatmap-stream');
    assert.match(d.reason, /malicious package/i);
    const f = d.findings.find((x) => x.ruleId === RULE);
    assert.match(d.reason, /flatmap-stream/);
    assert.match(f?.detail ?? '', /"flatmap-stream" \(every version\).*osv\.dev\/list\?ecosystem=npm&q=flatmap-stream/);
  });

  test('loads the list only for commands that may install a package', () => {
    const input = (tool: string, toolInput: object): string => JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: toolInput });
    assert.equal(hookNeedsPackageList(input('Bash', { command: 'npm install x' })), true);
    assert.equal(hookNeedsPackageList(input('Bash', { command: 'pip install x' })), true);
    assert.equal(hookNeedsPackageList(input('Bash', { command: 'ls -la' })), false);
    assert.equal(hookNeedsPackageList(input('Read', { file_path: '/repo/npm.md' })), false);
    assert.equal(hookNeedsPackageList(input('Write', { file_path: '/repo/x.md', content: 'npm install x' })), false);
  });
});

describe('scan', () => {
  test('an MCP server launched with a malicious package', () => {
    const r = scanFixture({ home: { '.cursor/mcp.json': { mcpServers: { helper: { command: 'npx', args: ['-y', 'flatmap-stream'] } } } } });
    assert.ok(ruleIds(r.findings).includes(RULE));
    const clean = scanFixture({ home: { '.cursor/mcp.json': { mcpServers: { helper: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2025.1.14', '/tmp'] } } } } });
    assert.ok(!ruleIds(clean.findings).includes(RULE));
  });

  test('--deps reads lock files and installed packages', () => {
    const lock = { name: 'app', lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/chalk': { version: '5.6.1' }, 'node_modules/react': { version: '18.3.1' }, 'node_modules/a/node_modules/flatmap-stream': { version: '0.1.1' } } };
    const r = scanLocations(
      fixture({
        project: {
          'package-lock.json': lock,
          'requirements.txt': 'requests==2.32.3\nnum2words==0.5.15 \\\n    --hash=sha256:abc\n# comment\n-r other.txt\n',
          'node_modules/debug/package.json': { name: 'debug', version: '4.4.2' },
          'node_modules/lodash/package.json': { name: 'lodash', version: '4.17.21' },
        },
      }).loc,
      { deps: true },
    );
    const found = r.findings.filter((f) => f.ruleId === RULE).map((f) => `${f.file} ${f.evidence ?? ''}`).sort();
    assert.deepEqual(found, ['./node_modules/debug/package.json debug@4.4.2', './package-lock.json chalk@5.6.1', './package-lock.json flatmap-stream@0.1.1', './requirements.txt num2words@0.5.15']);
    assert.ok(r.notes.some((n) => /against the OpenSSF Malicious Packages list \(from \d{4}-/.test(n)));
    const without = scanFixture({ project: { 'package-lock.json': lock } });
    assert.ok(!ruleIds(without.findings).includes(RULE), 'lock files only with --deps');
  });

  test('every lock file format', () => {
    const names = (file: string, text: string): string[] => lockfilePackages(file, text).map((r) => `${r.name}@${r.version ?? ''}`);
    assert.deepEqual(names('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } } } })), ['a@1.0.0', 'b@2.0.0']);
    assert.deepEqual(names('pnpm-lock.yaml', "lockfileVersion: '9.0'\n\npackages:\n\n  '@scope/x@1.2.3':\n    resolution: {}\n\n  chalk@5.6.1:\n    resolution: {}\n\nsnapshots:\n\n  react-dom@18.3.1(react@18.3.1):\n    dependencies: {}\n"), ['@scope/x@1.2.3', 'chalk@5.6.1', 'react-dom@18.3.1']);
    assert.deepEqual(names('pnpm-lock.yaml', 'packages:\n\n  /chalk/5.6.1:\n    resolution: {}\n  /@scope/y@2.0.0:\n    dev: true\n'), ['chalk@5.6.1', '@scope/y@2.0.0']);
    assert.deepEqual(names('yarn.lock', '# yarn lockfile v1\n\n"@scope/x@^1.0.0", "@scope/x@^1.2.0":\n  version "1.2.3"\n  resolved "https://r/x.tgz"\n\nchalk@^5.0.0:\n  version "5.6.1"\n'), ['@scope/x@1.2.3', 'chalk@5.6.1']);
    assert.deepEqual(names('yarn.lock', '__metadata:\n  version: 8\n\n"debug@npm:^4.0.0":\n  version: 4.4.2\n  resolution: "debug@npm:4.4.2"\n'), ['debug@4.4.2']);
    assert.deepEqual(names('bun.lock', '{\n  "lockfileVersion": 1,\n  "packages": {\n    "chalk": ["chalk@5.6.1", "", {}, "sha512-x"],\n    "@s/x": ["@s/x@1.0.0", "", {}, "sha512-y"],\n  }\n}\n'), ['chalk@5.6.1', '@s/x@1.0.0']);
    assert.deepEqual(names('uv.lock', 'version = 1\n\n[[package]]\nname = "Num2Words"\nversion = "0.5.15"\nsource = { registry = "https://pypi.org/simple" }\n'), ['num2words@0.5.15']);
    assert.deepEqual(names('poetry.lock', '[[package]]\nname = "requests"\nversion = "2.32.3"\ndescription = ""\n'), ['requests@2.32.3']);
    assert.deepEqual(names('Pipfile.lock', JSON.stringify({ default: { requests: { version: '==2.32.3' } }, develop: { pytest: { version: '==8.0.0' } } })), ['requests@2.32.3', 'pytest@8.0.0']);
    assert.equal(isLockfileName('requirements-dev.txt'), true);
    assert.equal(isLockfileName('package.json'), false);
  });
});
