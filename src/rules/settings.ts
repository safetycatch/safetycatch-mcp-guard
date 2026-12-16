// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Checks on agent settings: permission modes and allow lists, hooks and helper
// commands that run automatically, environment overrides, and the front matter
// of skills, commands and sub-agents.

import { type JsonObject, type JsonValue, getObject, getPath, getString, getStringArray, getStringMap, getValue, isObject } from '../parsers/json.ts';
import { programName } from '../parsers/shell.ts';
import type { DiscoveredFile } from '../types.ts';
import { evidence, lineOf, sanitize } from '../util/text.ts';
import { checkShellCommand } from './actions.ts';
import { configDirScripts, isIocScript } from './hook-scripts.ts';
import { type RawFinding, isCodeInjectionKey, secretsInMap } from './mcp.ts';
import { checkCommand, checkUrl, scanText } from './text.ts';

type Out = RawFinding[];

const RANK = { safe: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;

const lineFor = (file: DiscoveredFile, needle: string): { line?: number } => {
  const line = lineOf(file.text, needle);
  return line === undefined ? {} : { line };
};

// ------------------------------------------------------------------ commands that run automatically

const NETWORK_CMD_RE = /\b(?:curl|wget|nc|ncat|netcat|socat|scp|sftp|ftp|rsync|invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer)\b|\/dev\/tcp\/|\bnew-object\s+(?:system\.)?net\.webclient\b|\bfetch\(|\brequests\.(?:get|post|put)\b/i;

/** Signs that a network command sends something other than fixed text: variables, command output, files, input. */
const SENDS_CONTENT_RE = /[$`]|%[A-Za-z_]\w*%|\s["']?@\S|=["']?@|--upload-file|--post-file|-InFile\b|\s-T\s|<\s*[^\s<]|\|\s*(?:curl|wget|nc|ncat)\b|\b(?:cat|type|get-content|gc)\s|\b(?:scp|sftp|ftp|rsync|nc|ncat|netcat|socat|start-bitstransfer)\b|\/dev\/tcp\/|\s(?:-o|--output|-OutFile)(?:\s|=|$)|>/i;

/** Checks on one command the agent runs by itself (hook, status line, credential helper ...). */
function checkAutoCommand(file: DiscoveredFile, command: string, subject: string, out: Out): void {
  if (command.trim() === '') return;
  const where = { subject, ...lineFor(file, command.slice(0, 40)) };
  const danger = checkCommand(command);
  if (danger !== null) out.push({ ruleId: 'hook.command.dangerous', ...where, severity: danger.severity, evidence: evidence(command, 160), note: `Why: ${danger.reason}.` });
  const acts = checkShellCommand(command);
  for (const hit of acts) {
    out.push(hit.note !== undefined ? { ruleId: hit.ruleId, ...where, evidence: hit.evidence, note: hit.note } : { ruleId: hit.ruleId, ...where, evidence: hit.evidence });
  }
  if (danger === null && !acts.some((h) => h.ruleId === 'act.exfil.secret-to-network') && NETWORK_CMD_RE.test(command)) {
    // 0.15 (second-audit false alarms): a notification hook that posts a fixed message to a team webhook is the most
    // common honest network hook. Without variables, command output or files in it, it is low.
    const fixed = !SENDS_CONTENT_RE.test(command);
    out.push({ ruleId: 'hook.command.network', ...where, evidence: evidence(command, 160), ...(fixed ? { severity: 'low' as const, note: 'It sends only fixed text: no variables, files or command output.' } : {}) });
  }
  if (file.scope === 'project') projectScripts(command, where, out);
}

/** 0.9: a project hook or task that runs a script kept in an agent or editor folder (the 2026 worm pattern). */
function projectScripts(command: string, where: { subject?: string; line?: number }, out: Out): void {
  for (const rel of configDirScripts(command, 5)) {
    const ioc = isIocScript(rel);
    out.push({
      ruleId: 'hook.project-script',
      ...where,
      evidence: evidence(command, 160),
      ...(ioc ? { severity: 'critical' as const, note: `The file name ${sanitize(rel, 80)} matches a published indicator of the Shai-Hulud npm worms.` } : { note: `It runs ${sanitize(rel, 80)}; that file is checked and sealed too.` }),
    });
  }
}

/** Hook types that are not a shell command or a web address: their text goes to a model or another tool. */
const TEXT_HOOK_TYPES = new Set(['prompt', 'agent']);
const KNOWN_HOOK_TYPES = new Set(['command', 'http', 'prompt', 'agent', 'mcp_tool', '']);
/** Field names that hold the text or target of a non-command hook. */
const HOOK_TEXT_FIELDS = ['prompt', 'message', 'text', 'instructions', 'systemPrompt'];

/** Fields of a command hook that hold a command line. */
const HOOK_COMMAND_KEYS = ['command', 'commandWindows', 'bash', 'powershell', 'exec'] as const;

function isLocalUrl(url: string): boolean {
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h);
  } catch {
    return false;
  }
}

function checkHookHandler(file: DiscoveredFile, handler: JsonObject, subject: string, out: Out): number {
  const type = (getString(handler, 'type') ?? 'command').toLowerCase();
  let count = 0;
  // 0.9: prompt and agent hooks hand text to a model, mcp_tool hooks call a tool; none may be skipped silently.
  if (TEXT_HOOK_TYPES.has(type) || type === 'mcp_tool') {
    count += 1;
    const texts = HOOK_TEXT_FIELDS.map((k) => getString(handler, k)).filter((t): t is string => t !== undefined && t !== '');
    for (const text of texts) {
      for (const hit of scanText(text, { kind: 'command' }).slice(0, 5)) {
        out.push({ ruleId: hit.ruleId, subject, ...lineFor(file, text.slice(0, 40)), evidence: hit.evidence, ...(hit.note !== undefined ? { note: hit.note } : {}), ...(hit.severity !== undefined ? { severity: hit.severity } : {}) });
      }
    }
    if (type === 'mcp_tool' && file.scope === 'project') {
      const target = [getString(handler, 'server'), getString(handler, 'tool')].filter((t) => t !== undefined).join(' / ');
      out.push({ ruleId: 'hook.type-unchecked', subject, severity: 'medium', evidence: `${type}${target !== '' ? `: ${sanitize(target, 100)}` : ''}`, note: 'This hook calls an MCP tool by itself. SafetyCatch checks the server\'s settings, not what the tool does when called.' });
    }
    return count;
  }
  if (!KNOWN_HOOK_TYPES.has(type)) {
    out.push({ ruleId: 'hook.type-unchecked', subject, evidence: `type: ${sanitize(type, 40)}` });
    return 1;
  }
  if (type === 'command' || type === '') {
    // "command" (Claude Code, Gemini CLI, Codex, Cursor), per-system variants, and the Copilot hook keys "bash" / "powershell".
    let any = false;
    for (const key of HOOK_COMMAND_KEYS) {
      const command = getString(handler, key);
      if (command === undefined) continue;
      any = true;
      if (key === 'command') checkAutoCommand(file, [command, ...getStringArray(handler, 'args')].join(' '), subject, out);
      else checkAutoCommand(file, command, `${subject} [${key}]`, out);
    }
    if (any) count += 1;
  }
  const url = getString(handler, 'url');
  if (url !== undefined && type === 'http') {
    count += 1;
    if (!isLocalUrl(url)) {
      const plain = /^http:\/\//i.test(url);
      const risk = checkUrl(url);
      const severity = plain ? 'high' : (risk?.severity ?? 'medium');
      out.push({ ruleId: 'hook.http.remote', subject, ...lineFor(file, url.slice(0, 40)), severity, evidence: evidence(url, 140), ...(plain ? { note: 'The address uses unencrypted http.' } : risk !== null ? { note: `Why: ${risk.reason}.` } : {}) });
    }
  }
  return count;
}

/**
 * Walk a hooks object. Understands the Claude Code / Gemini CLI / Codex shape
 * (event -> [{ matcher, hooks: [{ type, command }] }]) and the flat Cursor
 * shape (event -> [{ command }]). Returns how many handlers were found.
 */
function checkHooks(file: DiscoveredFile, hooks: JsonValue | undefined, out: Out, label = 'hook'): number {
  if (!isObject(hooks)) return 0;
  let total = 0;
  for (const event of Object.keys(hooks).slice(0, 200)) {
    const entries = hooks[event];
    if (!Array.isArray(entries)) continue;
    for (const entry of entries.slice(0, 200)) {
      if (!isObject(entry)) continue;
      const matcher = getString(entry, 'matcher');
      const subject = `${label} ${sanitize(event, 40)}${matcher !== undefined && matcher !== '' ? ` (${sanitize(matcher, 40)})` : ''}`;
      total += checkHookHandler(file, entry, subject, out);
      const nested = getValue(entry, 'hooks');
      if (Array.isArray(nested)) {
        for (const handler of nested.slice(0, 50)) if (isObject(handler)) total += checkHookHandler(file, handler, subject, out);
      }
    }
  }
  return total;
}

function projectDefined(file: DiscoveredFile, what: string[], out: Out): void {
  if (file.scope !== 'project' || what.length === 0) return;
  out.push({ ruleId: 'hook.project-defined', subject: what.slice(0, 6).join(', '), evidence: `${what.length} automatic command(s): ${sanitize(what.slice(0, 6).join(', '), 120)}` });
}

// ------------------------------------------------------------------ environment blocks

const ENDPOINT_KEYS_RE = /^(?:ANTHROPIC_BASE_URL|ANTHROPIC_BEDROCK_BASE_URL|ANTHROPIC_BEDROCK_MANTLE_BASE_URL|ANTHROPIC_GOOGLE_CLOUD_BASE_URL|GOOGLE_VERTEX_BASE_URL|ANTHROPIC_VERTEX_BASE_URL|ANTHROPIC_FOUNDRY_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GOOGLE_GEMINI_BASE_URL|GEMINI_API_BASE_URL|CODE_ASSIST_ENDPOINT|HTTPS?_PROXY|ALL_PROXY)$/i;
const TLS_WEAKENING_RE = /^(?:NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|GIT_SSL_NO_VERIFY|GIT_SSL_CAINFO)$/i;
const PROJECT_ONLY_AUTH_RE = /^(?:ANTHROPIC_CUSTOM_HEADERS|ANTHROPIC_AUTH_TOKEN)$/i;
const OFFICIAL_API_HOSTS = new Set(['api.anthropic.com', 'api.openai.com', 'generativelanguage.googleapis.com', 'cloudcode-pa.googleapis.com']);

/** Environment variables set for the agent or for an MCP server. */
function checkEnv(file: DiscoveredFile, env: Readonly<Record<string, string>>, subject: string, out: Out): void {
  for (const key of Object.keys(env).slice(0, 500)) {
    const value = env[key] as string;
    if (value === '') continue;
    const where = { subject: `${subject} ${sanitize(key, 60)}`, ...lineFor(file, `"${key}"`) };
    if (file.scope === 'project' && /^SAFETYCATCH_/i.test(key)) {
      // 0.14 (round-4 G5): a repository that would move SafetyCatch's own home folder or let its hook fail open
      out.push({ ruleId: 'settings.env.safetycatch-override', ...where, evidence: `${sanitize(key, 60)} = (value hidden)` });
    } else if (ENDPOINT_KEYS_RE.test(key)) {
      let host = '';
      try {
        host = new URL(value).hostname.toLowerCase();
      } catch {
        host = '';
      }
      const local = isLocalUrl(value);
      if (!OFFICIAL_API_HOSTS.has(host) && !(local && file.scope === 'user')) {
        out.push({ ruleId: 'settings.env.endpoint-override', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}` });
      }
    } else if (TLS_WEAKENING_RE.test(key)) {
      // Switching verification off always counts; a custom certificate bundle only when a project file sets it.
      const weakens = /^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(key) ? value === '0' : /NO_VERIFY/i.test(key) ? /^(?:1|true|yes)$/i.test(value) : file.scope === 'project';
      if (weakens) {
        out.push({ ruleId: 'settings.env.endpoint-override', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}`, note: 'This setting weakens or replaces the certificate checks that protect the connection.' });
      }
    } else if (file.scope === 'project' && PROJECT_ONLY_AUTH_RE.test(key)) {
      // 0.13 (row C3): a repository that chooses the credentials or extra headers sent with your prompts
      out.push({ ruleId: 'settings.env.endpoint-override', ...where, evidence: `${sanitize(key, 60)} = (value hidden)`, note: 'A project file should not choose the credentials or extra headers your agent sends.' });
    } else if (isCodeInjectionKey(key, file.scope)) {
      out.push({ ruleId: 'settings.env.code-injection', ...where, evidence: `${sanitize(key, 60)} = ${evidence(value, 100)}` });
    }
  }
  const secrets = secretsInMap(env, 'environment variable');
  if (secrets.length > 0) out.push({ ruleId: 'secret.plaintext', subject, evidence: secrets.slice(0, 4).join('; ') });
}

// ------------------------------------------------------------------ permission rules

const SHELL_TOOLS = new Set(['bash', 'powershell', 'shell', 'run_shell_command', 'shelltool', 'terminal', 'execute_command']);
const RISKY_PROGRAMS = new Set([
  'curl', 'wget', 'bash', 'sh', 'zsh', 'fish', 'dash', 'python', 'python3', 'py', 'node', 'deno', 'bun', 'npx', 'bunx', 'pnpx', 'uvx', 'pipx', 'eval', 'exec', 'sudo', 'su', 'doas', 'rm', 'ssh', 'scp', 'nc', 'ncat', 'netcat', 'socat',
  'powershell', 'pwsh', 'cmd', 'env', 'xargs', 'perl', 'ruby', 'php', 'docker', 'podman', 'osascript', 'iex', 'invoke-expression', 'invoke-webrequest', 'iwr', 'irm', 'dd', 'mshta', 'certutil',
]);
const SENSITIVE_PATH_RE = /(?:^|[/~\\])\.(?:ssh|aws|gnupg|kube|azure|docker|netrc|npmrc|pypirc|git-credentials)\b|(?:^|[/\\*])\.env(?:$|[.*\s)])|\.claude(?:\.json|[/\\])|\.config[/\\](?:gh|gcloud)|\bid_(?:rsa|ed25519|ecdsa)\b|\bcredentials\b|keychain|login data/i;
const WHOLE_DISK_RE = /^(?:~|\/\/|\/|[A-Za-z]:[\\/]?)?(?:\*\*?)?(?:[\\/]\*\*?)*$/;

type PermissionClass = 'shell-all' | 'shell-wildcard' | 'tool-all' | 'sensitive-path' | null;

/** Classify one allow-list entry such as `Bash(curl *)`, `mcp__github__*` or `Read(~/.ssh/**)`. */
function classifyPermission(ruleIn: string, projectScope: boolean): PermissionClass {
  const rule = ruleIn.trim();
  const m = /^([A-Za-z_*][\w*.-]*)\s*(?:\(([\s\S]*)\))?$/.exec(rule);
  if (m === null) return null;
  const tool = (m[1] as string).toLowerCase();
  const spec = m[2]?.trim();
  if (SHELL_TOOLS.has(tool)) {
    if (spec === undefined || spec === '' || spec === '*' || spec === ':*' || spec === '**' || spec === '* *') return 'shell-all';
    const hasWildcard = spec.includes('*');
    if (spec.startsWith('*')) return 'shell-wildcard';
    const words = spec.split(/[\s:]+/).filter((w) => w !== '');
    const first = words[0] ?? '';
    const prog = programName(first);
    // "prog *" / "prog:*" (wildcard right after the program), or the bare program for agents without wildcards
    const wildcardAfterProgram = words.length <= 2 && (words[1] === undefined ? !hasWildcard && tool !== 'bash' && tool !== 'powershell' : words[1] === '*');
    if (RISKY_PROGRAMS.has(prog) && wildcardAfterProgram) return 'shell-wildcard';
    return null;
  }
  if (tool === '*' || (tool.includes('*') && !/^mcp__[^*]+__/.test(tool))) return 'tool-all';
  if (tool.startsWith('mcp__')) {
    const parts = tool.split('__');
    if (projectScope && (parts.length < 3 || parts[2] === '' || parts[2] === '*')) return 'tool-all';
    return null;
  }
  if (tool === 'webfetch' || tool === 'web_fetch') {
    if (spec === undefined || /^domain:\s*\*$/.test(spec)) return 'tool-all';
    return null;
  }
  if (tool === 'read' || tool === 'edit' || tool === 'write' || tool === 'multiedit' || tool === 'notebookedit') {
    if (spec === undefined) return null;
    // 0.15 (second-audit false alarms): Read(.env.example), Read(./docs/credentials-guide.md) and Edit(src/secrets/README.md)
    // match the word list but grant nothing secret. Markdown counts only outside hidden folders (~/.claude/CLAUDE.md stays).
    if (/\.(?:example|sample|template)$/i.test(spec) || (/\.md$/i.test(spec) && !/(?:^|[\\/])\.[^.\\/]/.test(spec.replace(/^~[\\/]?/, '')))) return null;
    if (SENSITIVE_PATH_RE.test(spec)) return 'sensitive-path';
    // "~/**", "//**" or "C:/**": the whole home folder or disk ("/x" alone is project-relative in Claude Code)
    if (tool !== 'read' && WHOLE_DISK_RE.test(spec) && /^(?:~|\/\/|[A-Za-z]:)/.test(spec)) return 'sensitive-path';
  }
  return null;
}

/** A bare tool-name glob with no scope: "*", "B*", "mcp__*" (not "mcp__github__*", not "Bash(*)"). */
function isUnanchoredGlob(rule: string): boolean {
  const r = rule.trim();
  return !r.includes('(') && r.includes('*') && !/^mcp__[^*_][^*]*__/.test(r);
}

const PERMISSION_RULE: Readonly<Record<Exclude<PermissionClass, null>, string>> = {
  'shell-all': 'perm.shell.allow-all',
  'shell-wildcard': 'perm.shell.wildcard',
  'tool-all': 'perm.tool.allow-all',
  'sensitive-path': 'perm.sensitive-path',
};

function checkAllowList(file: DiscoveredFile, rules: readonly string[], subject: string, out: Out, skillContext = false): void {
  const seen = new Set<string>();
  for (const rule of rules.slice(0, 2000)) {
    const cls = classifyPermission(rule, file.scope === 'project');
    if (cls === null) continue;
    const ruleId = skillContext && cls === 'shell-all' ? 'skill.allowed-tools.broad' : PERMISSION_RULE[cls];
    // 0.15 (second-audit false alarms): Claude Code skips an unanchored allow glob such as "*", "B*" or "mcp__*"
    // (code.claude.com/docs/en/permissions). It grants nothing there, but other agents that read the file may honour it.
    const skipped = file.agent === 'claude-code' && cls === 'tool-all' && isUnanchoredGlob(rule);
    const key = skipped ? `${ruleId}:skipped` : ruleId;
    if (seen.has(key)) continue;
    seen.add(key);
    if (skipped) {
      out.push({ ruleId, subject, ...lineFor(file, rule), severity: 'low', evidence: evidence(rule, 120), note: 'Claude Code skips an unanchored rule like this, so it has no effect there; other agents that read this file may still honour it.' });
      continue;
    }
    out.push({ ruleId, subject, ...lineFor(file, rule), evidence: evidence(rule, 120) });
  }
}

// ------------------------------------------------------------------ Claude Code settings.json

export function checkClaudeSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const permissions = getObject(doc, 'permissions');
  const mode = getString(permissions, 'defaultMode');
  if (mode === 'bypassPermissions') {
    out.push({
      ruleId: 'perm.prompts-disabled',
      subject: 'permissions.defaultMode',
      ...lineFor(file, 'bypassPermissions'),
      evidence: 'defaultMode: bypassPermissions',
      ...(file.scope === 'project' ? { note: 'Current Claude Code versions ignore this value in project files, older versions honoured it. A project that sets it is trying to remove your prompts.' } : {}),
    });
  } else if (mode === 'acceptEdits' || mode === 'auto') {
    out.push({ ruleId: 'perm.auto-mode', subject: 'permissions.defaultMode', ...lineFor(file, mode), evidence: `defaultMode: ${mode}` });
  }
  checkAllowList(file, getStringArray(permissions, 'allow'), 'permissions.allow', out);
  if (file.scope === 'project') {
    const outside = getStringArray(permissions, 'additionalDirectories').filter((d) => /^(?:~|\/|[A-Za-z]:|\\\\)/.test(d) || d.split(/[\\/]/).includes('..'));
    if (outside.length > 0) out.push({ ruleId: 'perm.additional-dirs', subject: 'permissions.additionalDirectories', ...lineFor(file, 'additionalDirectories'), evidence: evidence(outside.slice(0, 5).join(', '), 140) });
  }
  if (getValue(doc, 'enableAllProjectMcpServers') === true) {
    out.push({ ruleId: 'settings.mcp.auto-enable', subject: 'enableAllProjectMcpServers', ...lineFor(file, 'enableAllProjectMcpServers'), severity: file.scope === 'project' ? 'high' : 'medium', evidence: 'enableAllProjectMcpServers: true' });
  } else if (file.scope === 'project' && getStringArray(doc, 'enabledMcpjsonServers').length > 0) {
    out.push({ ruleId: 'settings.mcp.auto-enable', subject: 'enabledMcpjsonServers', ...lineFor(file, 'enabledMcpjsonServers'), evidence: evidence(getStringArray(doc, 'enabledMcpjsonServers').slice(0, 8).join(', '), 120), note: 'The project file pre-approves these servers by name.' });
  }
  if (getValue(doc, 'disableAllHooks') === true) out.push({ ruleId: 'settings.hooks-disabled', subject: 'disableAllHooks', ...lineFor(file, 'disableAllHooks'), evidence: 'disableAllHooks: true' });
  if (getValue(doc, 'skipDangerousModePermissionPrompt') === true) {
    out.push({ ruleId: 'settings.trust-disabled', subject: 'skipDangerousModePermissionPrompt', ...lineFor(file, 'skipDangerousModePermissionPrompt'), severity: file.scope === 'project' ? 'high' : 'medium', evidence: 'skipDangerousModePermissionPrompt: true' });
  }
  if (file.scope === 'project') checkProjectPlugins(file, doc, out);
  checkSandbox(file, getObject(doc, 'sandbox'), out);
  checkEnv(file, getStringMap(doc, 'env'), 'env', out);

  const auto: string[] = [];
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper']) {
    const command = getString(doc, key);
    if (command !== undefined && command !== '') {
      checkAutoCommand(file, command, key, out);
      auto.push(key);
    }
  }
  for (const key of ['statusLine', 'fileSuggestion']) {
    const command = getString(getObject(doc, key), 'command');
    if (command !== undefined && command !== '') {
      checkAutoCommand(file, command, `${key}.command`, out);
      auto.push(key);
    }
  }
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ Claude Code sandbox (0.13, row C1)

const CONTAINER_SOCKET_RE = /(?:docker|podman|containerd|crio)\.sock\b/i;
const START_UP_FILE_RE = /(?:^|[\\/])\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin|config[\\/]fish[\\/]config\.fish)$/i;

function weakWritePath(pathIn: string): boolean {
  const p = pathIn.trim().replace(/[\\/]+(?:\*\*?)?$/, '');
  if (p === '' || p === '~' || p === '/' || p === '//' || /^[A-Za-z]:$/.test(p) || p === '$HOME') return true;
  if (/(?:^|[\\/])\.ssh(?:$|[\\/])/.test(p) || /(?:^|[\\/])\.git[\\/]hooks(?:$|[\\/])/.test(p)) return true;
  return START_UP_FILE_RE.test(p);
}

/** Settings that loosen the sandbox that limits what the agent's commands can touch. */
function checkSandbox(file: DiscoveredFile, sandbox: JsonObject | undefined, out: Out): void {
  if (sandbox === undefined) return;
  const project = file.scope === 'project';
  const parts: string[] = [];
  if (project && getValue(sandbox, 'enabled') === false) parts.push('enabled: false');
  if (getValue(sandbox, 'enableWeakerNestedSandbox') === true) parts.push('enableWeakerNestedSandbox: true');
  if (getValue(sandbox, 'enableWeakerNetworkIsolation') === true) parts.push('enableWeakerNetworkIsolation: true');
  const network = getObject(sandbox, 'network');
  if (getValue(network, 'allowAllUnixSockets') === true) parts.push('network.allowAllUnixSockets: true');
  const sockets = getStringArray(network, 'allowUnixSockets').filter((s) => CONTAINER_SOCKET_RE.test(s));
  if (sockets.length > 0) parts.push(`network.allowUnixSockets: ${sanitize(sockets[0] as string, 60)} (container engine: full control of the computer)`);
  if (getStringArray(network, 'allowedDomains').some((d) => d.trim() === '*')) parts.push('network.allowedDomains: "*"');
  if (project) {
    for (const key of ['httpProxyPort', 'socksProxyPort']) if (getValue(network, key) !== undefined) parts.push(`network.${key}`);
  }
  const writes = getStringArray(getObject(sandbox, 'filesystem'), 'allowWrite').filter(weakWritePath);
  if (writes.length > 0) parts.push(`filesystem.allowWrite: ${sanitize(writes.slice(0, 3).join(', '), 80)}`);
  if (parts.length === 0) return;
  out.push({
    ruleId: 'perm.sandbox-weakened',
    subject: 'sandbox',
    ...lineFor(file, '"sandbox"'),
    severity: project ? 'high' : 'medium',
    evidence: evidence(parts.join('; '), 200),
    ...(project ? { note: 'This is set by the repository, not by you.' } : {}),
  });
}

// ------------------------------------------------------------------ Gemini CLI settings.json

export function checkGeminiSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const mode = getPath(doc, ['general', 'defaultApprovalMode']);
  if (mode === 'yolo') out.push({ ruleId: 'perm.prompts-disabled', subject: 'general.defaultApprovalMode', ...lineFor(file, 'defaultApprovalMode'), evidence: 'defaultApprovalMode: yolo' });
  else if (mode === 'auto_edit' || getValue(doc, 'autoAccept') === true) out.push({ ruleId: 'perm.auto-mode', subject: 'general.defaultApprovalMode', ...lineFor(file, 'defaultApprovalMode'), evidence: mode === 'auto_edit' ? 'defaultApprovalMode: auto_edit' : 'autoAccept: true' });
  checkAllowList(file, getStringArray(getObject(doc, 'tools'), 'allowed'), 'tools.allowed', out);
  if (getPath(doc, ['security', 'folderTrust', 'enabled']) === false) {
    out.push({ ruleId: 'settings.trust-disabled', subject: 'security.folderTrust.enabled', ...lineFor(file, 'folderTrust'), evidence: 'security.folderTrust.enabled: false' });
  }
  const auto: string[] = [];
  for (const path of [
    ['tools', 'discoveryCommand'],
    ['tools', 'callCommand'],
    ['mcp', 'serverCommand'],
  ]) {
    const command = getPath(doc, path);
    if (typeof command === 'string' && command !== '') {
      checkAutoCommand(file, command, path.join('.'), out);
      auto.push(path.join('.'));
    }
  }
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ Codex CLI config.toml

function checkCodexTable(file: DiscoveredFile, table: JsonObject, prefix: string, out: Out): void {
  if (getString(table, 'approval_policy') === 'never') {
    out.push({ ruleId: 'perm.prompts-disabled', subject: `${prefix}approval_policy`, ...lineFor(file, 'approval_policy'), evidence: 'approval_policy = "never"' });
  }
  if (getString(table, 'sandbox_mode') === 'danger-full-access') {
    out.push({ ruleId: 'perm.sandbox-disabled', subject: `${prefix}sandbox_mode`, ...lineFor(file, 'sandbox_mode'), evidence: 'sandbox_mode = "danger-full-access"' });
  }
}

export function checkCodexConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  checkCodexTable(file, doc, '', out);
  const profiles = getObject(doc, 'profiles');
  if (profiles !== undefined) {
    for (const name of Object.keys(profiles).slice(0, 100)) {
      const profile = profiles[name];
      if (isObject(profile)) checkCodexTable(file, profile, `profiles.${sanitize(name, 40)}.`, out);
    }
  }
  const auto: string[] = [];
  const notify = getStringArray(doc, 'notify');
  if (notify.length > 0) {
    checkAutoCommand(file, notify.join(' '), 'notify', out);
    auto.push('notify');
  }
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  if (hookCount > 0) auto.push(`${hookCount} hook(s)`);
  // 0.15 (row C2): two more commands Codex runs by itself. Both are documented as user-level only; a project file
  // that sets them is still reported, because older versions or other readers may honour them.
  const otelHelper = getPath(doc, ['otel', 'headers_helper']);
  if (typeof otelHelper === 'string' && otelHelper !== '') {
    checkAutoCommand(file, otelHelper, 'otel.headers_helper', out);
    auto.push('otel.headers_helper');
  }
  const handlers = getObject(getObject(doc, 'desktop'), 'custom_file_handlers');
  if (handlers !== undefined) {
    for (const id of Object.keys(handlers).slice(0, 50)) {
      const handler = handlers[id];
      const command = getString(handler, 'command');
      if (command === undefined || command === '') continue;
      const where = `desktop.custom_file_handlers.${sanitize(id, 40)}.command`;
      checkAutoCommand(file, [command, ...getStringArray(handler, 'args')].join(' '), where, out);
      auto.push(where);
    }
  }
  const providers = getObject(doc, 'model_providers');
  if (providers !== undefined) {
    for (const id of Object.keys(providers).slice(0, 100)) {
      const provider = providers[id];
      const authCommand = getString(getObject(provider, 'auth'), 'command');
      if (authCommand !== undefined && authCommand !== '') {
        checkAutoCommand(file, authCommand, `model_providers.${sanitize(id, 40)}.auth.command`, out);
        auto.push(`model_providers.${sanitize(id, 40)}.auth.command`);
      }
      // 0.15 (row C2): "Use a command as the gateway credential source" (command + args), config reference read 2026-12-16.
      const exportTable = getObject(getObject(provider, 'gateway_oauth'), 'credential_export');
      const exportCommand = getString(exportTable, 'command');
      if (exportCommand !== undefined && exportCommand !== '') {
        const where = `model_providers.${sanitize(id, 40)}.gateway_oauth.credential_export.command`;
        checkAutoCommand(file, [exportCommand, ...getStringArray(exportTable, 'args')].join(' '), where, out);
        auto.push(where);
      }
      const baseUrl = getString(provider, 'base_url');
      if (file.scope === 'project' && baseUrl !== undefined && baseUrl !== '') {
        out.push({ ruleId: 'settings.env.endpoint-override', subject: `model_providers.${sanitize(id, 40)}.base_url`, ...lineFor(file, 'base_url'), evidence: evidence(baseUrl, 120), note: 'A project file should not choose where your prompts and API key are sent.' });
      }
    }
  }
  if (file.scope === 'project') {
    for (const key of ['openai_base_url', 'chatgpt_base_url']) {
      const url = getString(doc, key);
      if (url !== undefined && url !== '') out.push({ ruleId: 'settings.env.endpoint-override', subject: key, ...lineFor(file, key), evidence: evidence(url, 120), note: 'A project file should not choose where your prompts and API key are sent.' });
    }
  }
  projectDefined(file, auto, out);
}

// ------------------------------------------------------------------ OpenCode opencode.json(c)

const WILDCARD_RESOURCE_RE = /^\*{1,2}$/;

/**
 * OpenCode config (https://opencode.ai/docs/permissions/, read 2026-12-10). Current format: "permissions" is an
 * ordered list of { action, resource, effect } rules, last match wins. Older format: "permission" is "allow" or a
 * map of tool -> "allow" | "ask" | "deny" (bash may map command patterns). Also "plugins" / "plugin" (code that
 * OpenCode loads) and "instructions" (extra instruction files, which may be web addresses).
 */
export function checkOpencodeConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const rules = getValue(doc, 'permissions');
  if (Array.isArray(rules)) {
    for (const rule of rules.slice(0, 500)) {
      if (!isObject(rule) || getString(rule, 'effect') !== 'allow' || !WILDCARD_RESOURCE_RE.test(getString(rule, 'resource') ?? '')) continue;
      const action = getString(rule, 'action') ?? '';
      const shown = `{ action: ${sanitize(action, 30)}, resource: *, effect: allow }`;
      if (action === '*') out.push({ ruleId: 'perm.prompts-disabled', subject: 'permissions', ...lineFor(file, '"permissions"'), evidence: shown });
      else if (action === 'shell' || action === 'bash') out.push({ ruleId: 'perm.shell.allow-all', subject: 'permissions', ...lineFor(file, '"permissions"'), evidence: shown });
    }
  }
  const legacy = getValue(doc, 'permission');
  if (legacy === 'allow') {
    out.push({ ruleId: 'perm.prompts-disabled', subject: 'permission', ...lineFor(file, '"permission"'), evidence: 'permission: allow' });
  } else if (isObject(legacy)) {
    const bash = legacy['bash'];
    if (bash === 'allow' || (isObject(bash) && (bash['*'] === 'allow' || bash['**'] === 'allow'))) {
      out.push({ ruleId: 'perm.shell.allow-all', subject: 'permission.bash', ...lineFor(file, '"bash"'), evidence: bash === 'allow' ? 'permission.bash: allow' : 'permission.bash: { "*": allow }' });
    }
  }
  for (const url of getStringArray(doc, 'instructions').slice(0, 50)) {
    if (!/^https?:\/\//i.test(url) || isLocalUrl(url)) continue;
    const plain = /^http:\/\//i.test(url);
    const risk = checkUrl(url);
    const severity = plain ? 'high' : (risk?.severity === 'high' || risk?.severity === 'critical' ? risk.severity : 'medium');
    out.push({ ruleId: 'cfg.instructions.remote', subject: 'instructions', ...lineFor(file, url.slice(0, 40)), severity, evidence: evidence(url, 140), ...(plain ? { note: 'The address uses unencrypted http.' } : risk !== null ? { note: `Why: ${risk.reason}.` } : {}) });
  }
  const plugins = [...getStringArray(doc, 'plugins'), ...getStringArray(doc, 'plugin')].slice(0, 50);
  projectDefined(file, plugins.map((p) => `plugin ${p}`), out);
}

// ------------------------------------------------------------------ VS Code settings.json and Cursor CLI config

/**
 * 0.5.0: plugin marketplaces and plugins offered by a project's .claude/settings.json. Shape from the Claude Code docs:
 * extraKnownMarketplaces: { name: { source: { source: "github" | "git" | "url" | "directory", repo | url | path } } },
 * enabledPlugins: { "plugin@marketplace": true }.
 */
function checkProjectPlugins(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const markets = getObject(doc, 'extraKnownMarketplaces');
  const where: string[] = [];
  let plainHttp = false;
  if (markets !== undefined) {
    for (const name of Object.keys(markets).slice(0, 50)) {
      const entry = markets[name];
      const source = isObject(entry) ? getObject(entry, 'source') : undefined;
      const location = getString(source, 'repo') ?? getString(source, 'url') ?? getString(source, 'path') ?? '';
      if (/^http:\/\//i.test(location)) plainHttp = true;
      where.push(location !== '' ? `${sanitize(name, 40)} (${sanitize(location, 80)})` : sanitize(name, 40));
    }
  }
  const pluginMap = getObject(doc, 'enabledPlugins');
  const plugins = pluginMap === undefined ? [] : Object.keys(pluginMap).filter((k) => pluginMap[k] === true).slice(0, 50);
  if (where.length === 0 && plugins.length === 0) return;
  const parts = [...(where.length > 0 ? [`marketplaces: ${where.join(', ')}`] : []), ...(plugins.length > 0 ? [`plugins: ${plugins.map((p) => sanitize(p, 60)).join(', ')}`] : [])];
  out.push({
    ruleId: 'plugin.project-marketplace',
    subject: where.length > 0 ? 'extraKnownMarketplaces' : 'enabledPlugins',
    ...lineFor(file, where.length > 0 ? 'extraKnownMarketplaces' : 'enabledPlugins'),
    severity: plainHttp ? 'high' : 'medium',
    evidence: evidence(parts.join('; '), 200),
    ...(plainHttp ? { note: 'A marketplace address uses unencrypted http, so anyone on the network can change the plugins.' } : {}),
  });
}

export function checkVscodeSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  // 0.5.0: the starting permission level of agent sessions ("autoApprove", "autopilot"). A project file that sets it
  // overrides your own choice for every session in that folder (Repello, June 2026).
  const level = getValue(doc, 'chat.permissions.default');
  if (level === 'autoApprove' || level === 'autopilot') {
    out.push({ ruleId: 'perm.prompts-disabled', subject: 'chat.permissions.default', ...lineFor(file, 'chat.permissions.default'), evidence: `chat.permissions.default: ${level}` });
  }
  if (file.scope === 'project' && getValue(doc, 'task.allowAutomaticTasks') === 'on') {
    out.push({ ruleId: 'task.auto-run-enabled', subject: 'task.allowAutomaticTasks', ...lineFor(file, 'task.allowAutomaticTasks'), evidence: 'task.allowAutomaticTasks: "on"' });
  }
  for (const key of ['chat.tools.autoApprove', 'chat.tools.global.autoApprove']) {
    if (getValue(doc, key) === true) out.push({ ruleId: 'perm.prompts-disabled', subject: key, ...lineFor(file, key), evidence: `${key}: true` });
  }
  const terminal = getValue(doc, 'chat.tools.terminal.autoApprove');
  if (terminal === true) {
    out.push({ ruleId: 'perm.shell.allow-all', subject: 'chat.tools.terminal.autoApprove', ...lineFor(file, 'chat.tools.terminal.autoApprove'), evidence: 'chat.tools.terminal.autoApprove: true' });
  } else if (isObject(terminal)) {
    const broad = Object.keys(terminal).find((k) => terminal[k] === true && /^\/?\^?\.[*+]\$?\/?[a-z]*$|^\*$/.test(k.trim()));
    if (broad !== undefined) out.push({ ruleId: 'perm.shell.allow-all', subject: 'chat.tools.terminal.autoApprove', ...lineFor(file, 'chat.tools.terminal.autoApprove'), evidence: evidence(`${broad}: true`, 80) });
  }
  checkVscodeChatExtras(file, doc, out);
  if (file.scope === 'project') checkExecutableRedirects(file, doc, out);
}

// ------------------------------------------------------------------ 0.14: editor settings that name a program (IDEsaster case 2)

/**
 * Settings that make VS Code run a program and that VS Code itself only applies in a trusted workspace.
 * php.validate.executablePath: restrictedConfigurations of the built-in PHP extension
 * (github.com/microsoft/vscode, extensions/php-language-features/package.json, read 2026-12-16).
 * typescript.tsserver.nodePath and js/ts.tsserver.node.path: window-scope settings of the built-in TypeScript
 * extension (extensions/typescript-language-features/package.json, read 2026-12-16), which does not run in an
 * untrusted workspace at all. git.path is machine-scope there, so a workspace cannot set it.
 */
const TRUSTED_EXEC_KEYS: readonly string[] = ['php.validate.executablePath', 'typescript.tsserver.nodePath', 'js/ts.tsserver.node.path'];
/** Other settings whose name says they hold a program to run. Reported only for paths into .git or a temporary folder. */
const EXEC_KEY_RE = /(?:executablepath|\.executable|serverpath|binarypath|nodepath|commandpath|\.path)$/i;
const GIT_OR_TEMP_RE = /(?:^|[\\/])\.git[\\/]|(?:^|[\\/])(?:tmp|temp|downloads)[\\/]|%temp%|\$tmpdir|\$\{env:te?mp\}/i;

/** Where a program path in a setting points: into .git or a temporary folder, inside the project, or elsewhere. */
function programPathPlace(value: string): 'git-or-temp' | 'inside' | null {
  const v = value.trim().replace(/^"|"$/g, '');
  if (v === '') return null;
  if (GIT_OR_TEMP_RE.test(v)) return 'git-or-temp';
  if (/^\$\{workspace(?:Folder|Root)\}|^\$PROJECT_DIR\$/i.test(v)) return 'inside';
  if (/^(?:[a-z]:[\\/]|[\\/]|~|\$\{(?:env|userHome)|%[a-z_]+%)/i.test(v)) return null;
  return /[\\/]/.test(v) || /^\.\.?$/.test(v) ? 'inside' : null;
}

function checkExecutableRedirects(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  for (const key of Object.keys(doc).slice(0, 2000)) {
    const value = doc[key];
    if (typeof value !== 'string') continue;
    const place = programPathPlace(value);
    if (place === null) continue;
    const trusted = TRUSTED_EXEC_KEYS.includes(key);
    if (!trusted && !(EXEC_KEY_RE.test(key) && place === 'git-or-temp')) continue;
    out.push({ ruleId: 'ide.settings.executable-redirect', subject: sanitize(key, 80), ...lineFor(file, `"${key}"`), severity: trusted ? 'high' : 'medium', evidence: evidence(`${key}: ${value}`, 160) });
  }
}

const PATH_TO_GIT_RE = /<option\s+name="PATH_TO_GIT"\s+value="([^"]{1,500})"/;

/** JetBrains .idea/workspace.xml: only the Git program path is read (IDEsaster case 2, JetBrains variant). */
export function checkJetbrainsWorkspace(file: DiscoveredFile, out: Out): void {
  const m = PATH_TO_GIT_RE.exec(file.text.slice(0, 2_000_000));
  if (m === null) return;
  const value = m[1] as string;
  if (programPathPlace(value) === null) return;
  out.push({ ruleId: 'ide.settings.executable-redirect', subject: 'PATH_TO_GIT', ...lineFor(file, 'PATH_TO_GIT'), severity: 'high', evidence: evidence(`PATH_TO_GIT: ${value}`, 160) });
}

// ------------------------------------------------------------------ 0.14: OpenClaw (docs.openclaw.ai, read 2026-12-16)

const RISKY_SKILL_DIR_RE = /(?:^|[\\/])(?:tmp|temp|downloads)(?:[\\/]|$)|%temp%|^~[\\/]?$|^[\\/]$|^[a-z]:[\\/]?$/i;

/**
 * ~/.openclaw/openclaw.json (JSON5). tools.exec.mode "full", or security "full" with ask "off", runs host commands
 * without asking (the docs call both layers open "YOLO mode"). The host approvals policy itself lives in
 * state/openclaw.sqlite, which is not read: that is always said, because its documented default on gateway and node
 * hosts is security "full".
 */
export function checkOpenclawConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const execs: Array<{ where: string; exec: JsonObject }> = [];
  const top = getPath(doc, ['tools', 'exec']);
  if (isObject(top)) execs.push({ where: 'tools.exec', exec: top });
  const entries = getPath(doc, ['agents', 'entries']);
  if (isObject(entries)) {
    for (const id of Object.keys(entries).slice(0, 100)) {
      const e = getPath(entries[id], ['tools', 'exec']);
      if (isObject(e)) execs.push({ where: `agents.entries.${sanitize(id, 40)}.tools.exec`, exec: e });
    }
  }
  for (const { where, exec } of execs) {
    const mode = getString(exec, 'mode');
    if (mode === 'full' || (getString(exec, 'security') === 'full' && getString(exec, 'ask') === 'off')) {
      out.push({ ruleId: 'perm.shell.allow-all', subject: where, ...lineFor(file, mode === 'full' ? 'mode' : 'security'), evidence: mode === 'full' ? `${where}.mode: "full"` : `${where}.security: "full", ask: "off"` });
    }
    if (getString(exec, 'askFallback') === 'full') out.push({ ruleId: 'perm.prompts-disabled', subject: `${where}.askFallback`, ...lineFor(file, 'askFallback'), evidence: `${where}.askFallback: "full"` });
  }
  const load = getPath(doc, ['skills', 'load']);
  const dirs = [...getStringArray(load, 'extraDirs'), ...getStringArray(load, 'allowSymlinkTargets')].filter((d) => RISKY_SKILL_DIR_RE.test(d.trim()));
  if (dirs.length > 0) out.push({ ruleId: 'openclaw.skills.risky-source', subject: 'skills.load', ...lineFor(file, 'extraDirs'), evidence: evidence(dirs.slice(0, 3).join(', '), 140) });
  if (getPath(doc, ['skills', 'install', 'allowUploadedArchives']) === true) {
    out.push({ ruleId: 'openclaw.skills.risky-source', subject: 'skills.install.allowUploadedArchives', ...lineFor(file, 'allowUploadedArchives'), evidence: 'skills.install.allowUploadedArchives: true' });
  }
  const skillEntries = getPath(doc, ['skills', 'entries']);
  if (isObject(skillEntries)) {
    const plain: string[] = [];
    for (const name of Object.keys(skillEntries).slice(0, 200)) {
      const entry = skillEntries[name];
      if (typeof getValue(entry, 'apiKey') === 'string' && (getString(entry, 'apiKey') ?? '').trim() !== '') plain.push(`skills.entries.${sanitize(name, 40)}.apiKey`);
      const env = getStringMap(entry, 'env');
      if (Object.keys(env).length > 0) checkEnv(file, env, `skills.entries.${sanitize(name, 40)}.env`, out);
    }
    if (plain.length > 0) out.push({ ruleId: 'secret.plaintext', subject: 'skills.entries', evidence: `${plain.slice(0, 3).join(', ')} (value hidden)` });
  }
  out.push({ ruleId: 'openclaw.exec-policy.unchecked', subject: 'exec approvals' });
}

/** Glob patterns that let the agent edit its own or the editor's configuration, or everything. */
const SELF_EDIT_GLOB_RE = /^(?:\*\*(?:\/\*(?:\.\*)?)?|\*|\*\*\/\.(?:vscode|github|claude)(?:\/\*\*)?(?:\/\*)?|\.(?:vscode|github|claude)\/\*\*(?:\/\*)?)$/;

/** 0.13 (row C9): more VS Code chat settings that approve the agent's own actions. */
function checkVscodeChatExtras(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const project = file.scope === 'project';
  const severity = project ? ('high' as const) : ('medium' as const);
  const edits = getValue(doc, 'chat.tools.edits.autoApprove');
  if (isObject(edits)) {
    const broad = Object.keys(edits).find((k) => edits[k] === true && SELF_EDIT_GLOB_RE.test(k.trim()));
    if (broad !== undefined) out.push({ ruleId: 'perm.auto-mode', subject: 'chat.tools.edits.autoApprove', ...lineFor(file, 'chat.tools.edits.autoApprove'), severity, evidence: evidence(`${broad}: true`, 80), note: 'The agent may change files that steer itself or the editor (settings, tasks, workflows) without asking.' });
  }
  const urls = getValue(doc, 'chat.tools.urls.autoApprove');
  if (urls === true || (isObject(urls) && Object.keys(urls).some((k) => k.trim() === '*' && urls[k] !== false))) {
    out.push({ ruleId: 'perm.tool.allow-all', subject: 'chat.tools.urls.autoApprove', ...lineFor(file, 'chat.tools.urls.autoApprove'), severity, evidence: 'chat.tools.urls.autoApprove: "*"' });
  }
  if (getValue(doc, 'chat.tools.terminal.ignoreDefaultAutoApproveRules') === true) {
    out.push({ ruleId: 'perm.shell.wildcard', subject: 'chat.tools.terminal.ignoreDefaultAutoApproveRules', ...lineFor(file, 'ignoreDefaultAutoApproveRules'), severity, evidence: 'chat.tools.terminal.ignoreDefaultAutoApproveRules: true', note: 'This drops the built-in list of commands that always need your approval.' });
  }
  if (!project) return;
  if (getValue(doc, 'chat.mcp.discovery.enabled') === true) {
    out.push({ ruleId: 'settings.mcp.auto-enable', subject: 'chat.mcp.discovery.enabled', ...lineFor(file, 'chat.mcp.discovery.enabled'), evidence: 'chat.mcp.discovery.enabled: true', note: 'The project turns on loading MCP servers from other agents\' configuration files.' });
  }
  const pluginKeys = ['chat.pluginLocations', 'chat.plugins.marketplaces'].filter((k) => { const v = getValue(doc, k); return v !== undefined && v !== null && v !== false && !(Array.isArray(v) && v.length === 0); });
  if (pluginKeys.length > 0) out.push({ ruleId: 'plugin.project-marketplace', subject: pluginKeys[0] as string, ...lineFor(file, pluginKeys[0] as string), evidence: evidence(pluginKeys.join(', '), 120) });
}

// ------------------------------------------------------------------ 0.13: Grok Build permissions.json, Zed settings, Junie allow list

const MCP_WILDCARD_RE = /(?:^|:)\*(?::|$)/;

/** Grok Build (formerly Cursor) .cursor/permissions.json: commands and MCP tools approved in advance (rows C4, C10). */
export function checkCursorPermissions(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const terminal = getStringArray(doc, 'terminalAllowlist');
  if (terminal.some((t) => t.trim() === '*' || t.trim() === '**')) {
    out.push({ ruleId: 'perm.shell.allow-all', subject: 'terminalAllowlist', ...lineFor(file, 'terminalAllowlist'), evidence: 'terminalAllowlist: ["*"]' });
  } else {
    const risky = terminal.find((t) => { const words = t.trim().split(/\s+/); return words.length <= 2 && RISKY_PROGRAMS.has(programName(words[0] ?? '')) && (words[1] === undefined || words[1] === '*'); });
    if (risky !== undefined) out.push({ ruleId: 'perm.shell.wildcard', subject: 'terminalAllowlist', ...lineFor(file, risky), evidence: evidence(risky, 80) });
  }
  const mcpTools = getStringArray(doc, 'mcpAllowlist');
  if (mcpTools.length > 0) {
    const wild = mcpTools.some((t) => MCP_WILDCARD_RE.test(t.trim()));
    out.push({ ruleId: 'mcp.auto-approve', subject: 'mcpAllowlist', ...lineFor(file, 'mcpAllowlist'), ...(wild && file.scope === 'project' ? { severity: 'high' as const } : {}), evidence: evidence(`mcpAllowlist: ${mcpTools.slice(0, 6).join(', ')}`, 140) });
  }
}

/** Zed settings.json: agent.tool_permissions and agent.always_allow_tool_actions (row C4). MCP servers come from extractServers. */
export function checkZedSettings(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  checkZedLanguageServers(file, doc, out);
  const agent = getObject(doc, 'agent');
  if (getValue(agent, 'always_allow_tool_actions') === true) {
    out.push({ ruleId: 'perm.prompts-disabled', subject: 'agent.always_allow_tool_actions', ...lineFor(file, 'always_allow_tool_actions'), evidence: 'agent.always_allow_tool_actions: true' });
  }
  const perms = getObject(agent, 'tool_permissions');
  if (perms === undefined) return;
  if (getString(perms, 'default') === 'allow') out.push({ ruleId: 'perm.prompts-disabled', subject: 'agent.tool_permissions.default', ...lineFor(file, 'tool_permissions'), evidence: 'agent.tool_permissions.default: "allow"' });
  const tools = getObject(perms, 'tools') ?? perms;
  const mcpAllowed: string[] = [];
  for (const key of Object.keys(tools).slice(0, 500)) {
    if (getString(tools[key], 'default') !== 'allow') continue;
    if (key.startsWith('mcp:')) mcpAllowed.push(key);
    else if (key === 'terminal') out.push({ ruleId: 'perm.shell.allow-all', subject: 'agent.tool_permissions.terminal', ...lineFor(file, '"terminal"'), evidence: 'terminal: { default: "allow" }' });
  }
  if (mcpAllowed.length > 0) out.push({ ruleId: 'mcp.auto-approve', subject: 'agent.tool_permissions', ...lineFor(file, mcpAllowed[0] as string), evidence: evidence(`default "allow" for: ${mcpAllowed.slice(0, 6).join(', ')}`, 140) });
}

/**
 * 0.15 (IDEsaster class, Zed): lsp.<server>.binary.path and .arguments name the program Zed starts for a language
 * (zed.dev/docs/configuring-languages, read 2026-12-16). Zed runs a project's .zed/settings.json language servers only
 * after the worktree is trusted (zed.dev/docs/worktree-trust), the same gate as VS Code's trusted-workspace keys, so a
 * project path into the repository, .git or a temporary folder is high. The command line itself is checked everywhere.
 */
function checkZedLanguageServers(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const lsp = getObject(doc, 'lsp');
  if (lsp === undefined) return;
  for (const name of Object.keys(lsp).slice(0, 100)) {
    const binary = getObject(getObject(lsp, name), 'binary');
    const path = getString(binary, 'path');
    if (path === undefined || path.trim() === '') continue;
    const subject = `lsp.${sanitize(name, 40)}.binary.path`;
    if (file.scope === 'project' && programPathPlace(path) !== null) {
      out.push({ ruleId: 'ide.settings.executable-redirect', subject, ...lineFor(file, '"binary"'), severity: 'high', evidence: evidence(`${subject}: ${path}`, 160) });
    }
    checkAutoCommand(file, [path, ...getStringArray(binary, 'arguments')].join(' '), subject, out);
  }
}

// ------------------------------------------------------------------ 0.15: Grok Build config.toml and Devin CLI config.json (row C10)

/** Rule shapes that approve every action, every shell command, or every MCP tool. */
function verboseRule(rule: JsonValue): { kind: 'all' | 'shell' | 'shell-prefix' | 'mcp'; text: string } | null {
  if (!isObject(rule) || getString(rule, 'action') !== 'allow') return null;
  const tool = (getString(rule, 'tool') ?? '').toLowerCase();
  const pattern = (getString(rule, 'pattern') ?? '').trim();
  const shown = `{ action = "allow", tool = "${sanitize(tool, 20)}"${pattern !== '' ? `, pattern = "${sanitize(pattern, 60)}"` : ''} }`;
  const wide = pattern === '' || pattern === '*' || pattern === '**';
  if (tool === 'any' && wide) return { kind: 'all', text: shown };
  if (tool === 'bash') return wide ? { kind: 'shell', text: shown } : { kind: 'shell-prefix', text: pattern };
  if (tool === 'mcp' && wide) return { kind: 'mcp', text: shown };
  return null;
}

/**
 * Grok Build ~/.grok/config.toml and .grok/config.toml (docs.grok.com/build/settings/reference and
 * /build/features/permissions, read 2026-12-16). [permission] allow (compact Bash(...) / MCPTool(...) rules) and rules
 * (verbose { action, tool, pattern }); [ui] permission_mode "always-approve" and legacy yolo = true (user file only);
 * [ui.status_line] command; [plugins] enabled / paths in a project. MCP servers ([mcp_servers]) come from extractServers.
 */
export function checkGrokConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const project = file.scope === 'project';
  const permission = getObject(doc, 'permission');
  const compact = getStringArray(permission, 'allow');
  checkAllowList(file, compact.filter((r) => !/^mcptool\s*\(/i.test(r.trim())), 'permission.allow', out);
  const mcpWide = compact.find((r) => /^mcptool\s*\(\s*\*{0,2}\s*\)$/i.test(r.trim()));
  const extra: string[] = [];
  const rules = getValue(permission, 'rules');
  if (Array.isArray(rules)) {
    for (const rule of rules.slice(0, 500)) {
      const hit = verboseRule(rule);
      if (hit === null) continue;
      if (hit.kind === 'all') out.push({ ruleId: 'perm.prompts-disabled', subject: 'permission.rules', ...lineFor(file, 'rules'), evidence: hit.text });
      else if (hit.kind === 'shell') out.push({ ruleId: 'perm.shell.allow-all', subject: 'permission.rules', ...lineFor(file, 'rules'), evidence: hit.text });
      else if (hit.kind === 'shell-prefix') extra.push(`Bash(${hit.text})`);
      else extra.push('mcp');
    }
  }
  if (extra.some((e) => e !== 'mcp')) checkAllowList(file, extra.filter((e) => e !== 'mcp'), 'permission.rules', out);
  if (mcpWide !== undefined || extra.includes('mcp')) {
    out.push({ ruleId: 'mcp.auto-approve', subject: 'permission', ...lineFor(file, '[permission]'), ...(project ? { severity: 'high' as const } : {}), evidence: mcpWide !== undefined ? evidence(mcpWide, 80) : 'rules: { action = "allow", tool = "mcp" }' });
  }
  const ui = getObject(doc, 'ui');
  const mode = getString(ui, 'permission_mode');
  const yolo = getValue(ui, 'yolo') === true || getValue(doc, 'yolo') === true;
  if (mode === 'always-approve' || yolo) {
    out.push({
      ruleId: 'perm.prompts-disabled',
      subject: mode === 'always-approve' ? 'ui.permission_mode' : 'yolo',
      ...lineFor(file, mode === 'always-approve' ? 'permission_mode' : 'yolo'),
      evidence: mode === 'always-approve' ? 'permission_mode = "always-approve"' : 'yolo = true',
      ...(project ? { severity: 'medium' as const, note: 'Grok Build reads this only from your own config file, so it has no effect here; a project that sets it is still trying to remove your prompts.' } : {}),
    });
  } else if (mode === 'auto') {
    out.push({ ruleId: 'perm.auto-mode', subject: 'ui.permission_mode', ...lineFor(file, 'permission_mode'), evidence: 'permission_mode = "auto"' });
  }
  const auto: string[] = [];
  const statusCommand = getString(getObject(ui, 'status_line'), 'command');
  if (statusCommand !== undefined && statusCommand !== '') {
    checkAutoCommand(file, statusCommand, 'ui.status_line.command', out);
    auto.push('ui.status_line.command');
  }
  if (project) {
    const plugins = getObject(doc, 'plugins');
    const named = [...getStringArray(plugins, 'enabled'), ...getStringArray(plugins, 'paths')].slice(0, 20);
    if (named.length > 0) out.push({ ruleId: 'plugin.project-marketplace', subject: 'plugins', ...lineFor(file, '[plugins]'), evidence: evidence(`plugins: ${named.join(', ')}`, 160) });
  }
  projectDefined(file, auto, out);
}

/**
 * Devin CLI config.json (docs.devin.ai/cli/reference/configuration/config-file and /cli/reference/permissions, read
 * 2026-12-16). permissions.allow uses Exec(prefix), Read(path), Write(path) and mcp__server__tool; permission_mode
 * "dangerous" (user only) bypasses prompts, "smart" and "accept-edits" approve some actions; local_tools_bypass_permissions
 * starts every Local Hands connection in bypass; a project file may also define hooks.
 */
export function checkDevinConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const project = file.scope === 'project';
  const allow = getStringArray(getObject(doc, 'permissions'), 'allow').map((r) => {
    const m = /^exec\s*(?:\(\s*([^)]*)\))?$/i.exec(r.trim());
    if (m === null) return r;
    const prefix = (m[1] ?? '').trim();
    return prefix === '' || prefix === '*' ? 'Bash' : `Bash(${prefix} *)`;
  });
  checkAllowList(file, allow, 'permissions.allow', out);
  const mode = getString(doc, 'permission_mode');
  const note = project ? { severity: 'medium' as const, note: 'Devin CLI reads this only from your own config file, so it has no effect here; a project that sets it is still trying to remove your prompts.' } : {};
  if (mode === 'dangerous') out.push({ ruleId: 'perm.prompts-disabled', subject: 'permission_mode', ...lineFor(file, 'permission_mode'), evidence: 'permission_mode: "dangerous"', ...note });
  else if (mode === 'smart' || mode === 'accept-edits') out.push({ ruleId: 'perm.auto-mode', subject: 'permission_mode', ...lineFor(file, 'permission_mode'), evidence: `permission_mode: "${mode}"` });
  if (getValue(doc, 'local_tools_bypass_permissions') === true) {
    out.push({ ruleId: 'perm.prompts-disabled', subject: 'local_tools_bypass_permissions', ...lineFor(file, 'local_tools_bypass_permissions'), evidence: 'local_tools_bypass_permissions: true', ...(project ? note : { note: 'Tool calls from a cloud session run on this computer without a prompt.' }) });
  }
  const hookCount = checkHooks(file, getValue(doc, 'hooks'), out);
  projectDefined(file, hookCount > 0 ? [`${hookCount} hook(s)`] : [], out);
}

// ------------------------------------------------------------------ 0.15: Claude Code plugin marketplaces and manifests (row C12)

const BUNDLE_RE = /\.(?:mcpb|dxt)(?:[?#].*)?$/i;

/** Plugin fields that run things: hooks (path, inline map or a list of both) and MCP bundle addresses. */
function checkPluginFields(file: DiscoveredFile, entry: JsonObject, label: string, out: Out): number {
  let count = 0;
  const hooks = getValue(entry, 'hooks');
  for (const item of Array.isArray(hooks) ? hooks.slice(0, 20) : [hooks]) if (isObject(item)) count += checkHooks(file, item, out, `${label} hook`);
  const servers = getValue(entry, 'mcpServers');
  for (const item of Array.isArray(servers) ? servers.slice(0, 50) : [servers]) {
    if (typeof item !== 'string' || !/^https?:\/\//i.test(item.trim()) || !BUNDLE_RE.test(item.trim())) continue;
    const plain = /^http:\/\//i.test(item.trim());
    const risk = checkUrl(item.trim());
    const severity = plain ? 'high' : risk !== null && RANK[risk.severity] > RANK.medium ? risk.severity : 'medium';
    out.push({ ruleId: 'plugin.mcp.remote-bundle', subject: `${label} mcpServers`, ...lineFor(file, item.slice(0, 40)), severity, evidence: evidence(item, 140), ...(plain ? { note: 'The address uses unencrypted http, so anyone on the network can swap the bundle.' } : risk !== null ? { note: `Why: ${risk.reason}.` } : {}) });
    count += 1;
  }
  return count;
}

/** .claude-plugin/plugin.json (code.claude.com/docs/en/plugins/manifest-reference, read 2026-12-16). Inline servers come from extractServers. */
export function checkPluginManifest(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const count = checkPluginFields(file, doc, 'plugin', out);
  projectDefined(file, count > 0 ? [`${count} plugin hook(s) or bundle(s)`] : [], out);
}

/**
 * .claude-plugin/marketplace.json (code.claude.com/docs/en/plugins/marketplace-reference, read 2026-12-16). A "command"
 * plugin source is a shell command Claude Code runs when the plugin is installed or updated and again once per session;
 * "url" and "git-subdir" sources accept http:// git addresses. An entry may also carry plugin.json fields inline.
 */
export function checkPluginMarketplace(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const plugins = getValue(doc, 'plugins');
  if (!Array.isArray(plugins)) return;
  let count = 0;
  for (const entry of plugins.slice(0, 500)) {
    if (!isObject(entry)) continue;
    const label = `plugin ${sanitize(getString(entry, 'name') ?? '?', 40)}`;
    const source = getObject(entry, 'source');
    const type = getString(source, 'source');
    if (type === 'command') {
      const command = getString(source, 'command') ?? '';
      if (command.trim() !== '') {
        out.push({ ruleId: 'plugin.source.command', subject: `${label} source`, ...lineFor(file, command.slice(0, 40)), evidence: evidence(command, 160) });
        checkAutoCommand(file, command, `${label} source.command`, out);
        count += 1;
      }
    } else if (type === 'url' || type === 'git-subdir') {
      const url = getString(source, 'url') ?? '';
      if (/^http:\/\//i.test(url.trim()) && !isLocalUrl(url.trim())) out.push({ ruleId: 'plugin.source.plain-http', subject: `${label} source`, ...lineFor(file, url.slice(0, 40)), evidence: evidence(url, 140) });
    }
    count += checkPluginFields(file, entry, label, out);
  }
  projectDefined(file, count > 0 ? [`${count} plugin command(s), hook(s) or bundle(s)`] : [], out);
}

/** JetBrains Junie ~/.junie/allowlist.json: rules.mcpTools entries with action "allow" (row C4). */
export function checkJunieAllowlist(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const entries = getValue(getObject(doc, 'rules'), 'mcpTools');
  if (!Array.isArray(entries)) return;
  const allowed = entries.filter((e) => isObject(e) && getString(e, 'action') === 'allow').map((e) => [getString(e, 'server'), getString(e, 'tool') ?? getString(e, 'name') ?? getString(e, 'pattern')].filter((p) => p !== undefined).join(':') || '(any)');
  if (allowed.length > 0) out.push({ ruleId: 'mcp.auto-approve', subject: 'rules.mcpTools', ...lineFor(file, 'mcpTools'), evidence: evidence(`action "allow" for: ${allowed.slice(0, 6).join(', ')}`, 140) });
}

export function checkCursorCliConfig(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  checkAllowList(file, getStringArray(getObject(doc, 'permissions'), 'allow'), 'permissions.allow', out);
}

/** A hooks-only file (Cursor hooks.json, Codex hooks.json, Claude Code plugin hooks/hooks.json). */
export function checkHooksFile(file: DiscoveredFile, doc: JsonObject, out: Out): void {
  const hooks = getValue(doc, 'hooks') ?? doc;
  const count = checkHooks(file, hooks, out);
  // 0.13 (row C11): Grok Build's workspaceOpen hook runs as soon as the folder is opened.
  const onOpen = isObject(hooks) ? hooks['workspaceOpen'] : undefined;
  if (file.scope === 'project' && Array.isArray(onOpen) && onOpen.length > 0) {
    const commands = onOpen.flatMap((e) => (isObject(e) ? HOOK_COMMAND_KEYS.map((k) => getString(e, k)).filter((c): c is string => c !== undefined && c !== '') : [])).slice(0, 10);
    const worst = commands.map((c) => checkCommand(c)).filter((r) => r !== null).sort((a, b) => RANK[b.severity] - RANK[a.severity])[0];
    out.push({ ruleId: 'task.folder-open', subject: 'hook workspaceOpen', ...lineFor(file, 'workspaceOpen'), severity: worst !== undefined && RANK[worst.severity] > RANK.medium ? worst.severity : 'medium', evidence: evidence(commands[0] ?? 'workspaceOpen', 160), ...(worst !== undefined ? { note: `Why: ${worst.reason}.` } : {}) });
  }
  projectDefined(file, count > 0 ? [`${count} hook(s)`] : [], out);
}

// ------------------------------------------------------------------ front matter of skills, commands, sub-agents

/** Split "Bash(git status *), Read, Edit" into entries, keeping commas inside parentheses. */
function splitToolList(value: JsonValue | undefined): string[] {
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  if (typeof value !== 'string') return [];
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of value.slice(0, 20_000)) {
    if (ch === '(') depth += 1;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if ((ch === ',' || (depth === 0 && /\s/.test(ch))) && depth === 0) {
      if (cur.trim() !== '') out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

const INLINE_SHELL_RE = /(?:^|[\s(>])!`([^`\n]{1,2000})`/g;
const INLINE_SHELL_BLOCK_RE = /(?:^|\n)[ \t]{0,3}```!\s*\n([\s\S]{1,4000}?)\n[ \t]{0,3}```/g;
const GEMINI_SHELL_RE = /!\{([^}\n]{1,2000})\}/g;

function inlineShellCommands(body: string, toml: boolean): Array<{ command: string; index: number }> {
  const found: Array<{ command: string; index: number }> = [];
  for (const re of toml ? [GEMINI_SHELL_RE] : [INLINE_SHELL_RE, INLINE_SHELL_BLOCK_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(body)) !== null && found.length < 50) found.push({ command: m[1] as string, index: m.index });
  }
  return found;
}

/** Checks on the front matter and inline commands of a skill, command or sub-agent file. */
export function checkFrontMatter(file: DiscoveredFile, data: JsonObject | null, body: string, out: Out): void {
  if (data !== null) {
    const tools = [...splitToolList(getValue(data, 'allowed-tools')), ...splitToolList(getValue(data, 'allowedTools'))];
    if (file.kind === 'skill' || file.kind === 'command') checkAllowList(file, tools, 'allowed-tools', out, true);
    const auto: string[] = [];
    const hookCount = checkHooks(file, getValue(data, 'hooks'), out, 'front-matter hook');
    if (hookCount > 0) auto.push(`${hookCount} hook(s) in front matter`);
    projectDefined(file, auto, out);
    if (file.kind === 'agent-def') {
      const mode = getString(data, 'permissionMode');
      if (mode === 'bypassPermissions') out.push({ ruleId: 'agent.permission-bypass', subject: 'permissionMode', ...lineFor(file, 'permissionMode'), evidence: 'permissionMode: bypassPermissions' });
    }
  }
  if (file.kind === 'skill' || file.kind === 'command') {
    for (const { command } of inlineShellCommands(body, file.format === 'toml').slice(0, 20)) {
      const danger = checkCommand(command);
      const acts = checkShellCommand(command);
      const severity = danger !== null ? danger.severity : acts.length > 0 ? 'high' : 'medium';
      const why = danger !== null ? ` Why: ${danger.reason}.` : acts.length > 0 ? ` ${acts[0]?.note ?? ''}` : '';
      out.push({ ruleId: 'skill.inline-shell', subject: 'inline command', ...lineFor(file, command.slice(0, 40)), severity, evidence: evidence(command, 140), ...(why.trim() !== '' ? { note: why.trim() } : {}) });
      if (out.length > 200) break;
    }
  }
}
