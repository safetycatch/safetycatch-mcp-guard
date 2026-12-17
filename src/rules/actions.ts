// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0 (patterns: CC-BY-4.0)
//
// Agent-specific action rules. The engine's analyzeCommand knows paste-and-run
// malware; these rules add what matters when an AI agent (or a hook it runs)
// is the one acting: reading credential stores and browser profiles, sending
// secrets to the network, switching security tools off, and editing the
// agent's own configuration or start-up files to stay on the machine.
//
// Used by the Claude Code hook (live) and by the static scan of hook and
// helper commands. Static analysis only: variables built at run time,
// encodings and aliases are not resolved.

import { CODE_SPECS, FILE_SPECS, type FileSpec } from '../agents/registry.ts';
import { effectiveWords, foldHome, MAX_COMMAND_CHARS, normalizeCommand, programName, splitCommands } from '../parsers/shell.ts';
import { isObject, json5ToJsonc, parseJsonc } from '../parsers/json.ts';
import { evidence, maskTokens, sanitize } from '../util/text.ts';
import { findAiCliInvocations } from './aicli.ts';
import { gateOverrideFlag } from './cooldown.ts';
import { describeMatch, maliciousMatch, packagesInCommand } from './packages.ts';
import { checkUrl, findUrls } from './text.ts';

export interface ActionHit {
  ruleId: string;
  evidence: string;
  /** Plain-language detail, for example which store is touched. */
  note?: string;
}

// ------------------------------------------------------------------ credential stores

/** Patterns over lower-cased text with "/" separators and "~" for the home folder. */
const CREDENTIAL_STORES: ReadonlyArray<readonly [RegExp, string]> = [
  [/\.ssh\/(?:id_[a-z0-9_]+\b(?!\.pub)|[\w.-]{1,40}\.pem\b)/, 'SSH private keys'],
  [/\.aws\/(?:credentials|sso\/cache|cli\/cache)\b/, 'AWS credentials'],
  [/\.config\/gcloud\/(?:credentials\.db|access_tokens\.db|legacy_credentials)|application_default_credentials\.json/, 'Google Cloud credentials'],
  [/\.azure\/(?:accesstokens\.json|msal_token_cache|service_principal_entries)/, 'Azure credentials'],
  [/\.kube\/config\b/, 'Kubernetes credentials'],
  [/\.docker\/config\.json\b/, 'Docker registry credentials'],
  [/(?:^|[\s/"'=<:])\.(?:npmrc|pypirc|netrc|git-credentials)\b/, 'package registry or git credentials'],
  [/\.gnupg\/(?:private-keys|secring)|\.password-store\//, 'GPG keys or a password store'],
  [/\.config\/gh\/hosts\.yml\b/, 'the GitHub CLI token'],
  [/\.claude\/\.credentials\.json|\.codex\/auth\.json|\.gemini\/(?:oauth_creds|google_accounts)\.json|\.config\/github-copilot\/(?:hosts|apps)\.json/, 'an AI agent login'],
  [/\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|\/keychains\/[\w.-]{1,60}\.keychain/, 'the macOS Keychain'],
  [/\bcmdkey\s+\/list\b|\bvaultcmd\b|\bget-storedcredential\b|\bsecret-tool\s+(?:lookup|search)\b|\bkeyring\s+get\b|\/microsoft\/(?:credentials|protect)\//, 'the operating system credential store'],
  [/\bwallet\.dat\b|\.electrum\/wallets|\/exodus\/exodus\.wallet|\/ethereum\/keystore|nkbihfbeogaeaoehlefnkodbefgpgknn|\.config\/solana\/id\.json/, 'a cryptocurrency wallet'],
  [/\/etc\/shadow\b|\/windows\/system32\/config\/sam\b|\bntds\.dit\b/, 'the system password database'],
];

/** Programs that mention key files without reading their contents into the session. */
const CRED_SAFE_PROGRAMS = new Set(['ssh-add', 'ssh-keygen', 'chmod', 'chown', 'ls', 'dir', 'stat', 'test', '[', 'mkdir', 'touch', 'icacls', 'attrib', 'file', 'get-acl', 'get-childitem', 'gci']);

/** "-i key" style uses of a key file (as identity, not as data). */
const IDENTITY_USE_RE = /(?:\s-i|identityfile=?|--identity-file|--private-key|--key|--cert|--cacert)\s+\S+/g;

function credentialStore(lowerPath: string): string | null {
  for (const [re, label] of CREDENTIAL_STORES) if (re.test(lowerPath)) return label;
  return null;
}

// ------------------------------------------------------------------ browser profiles

const BROWSER_ROOT_RE = /(?:google\/chrome|google-chrome|\/chromium|bravesoftware|brave-browser|microsoft\/edge|microsoft-edge|\/vivaldi|opera software|yandexbrowser|\.mozilla\/firefox|mozilla\/firefox|firefox\/profiles|library\/safari|\/arc\/user data)/;
const BROWSER_SECRET_RE = /(?:login data|cookies|web data|local state|logins\.json|key[34]\.db|cookies\.sqlite|places\.sqlite|formhistory\.sqlite|local storage\/leveldb|session storage|sessionstore)/;
const BROWSER_DB_ALONE_RE = /\blogins\.json\b|\bkey4\.db\b|\bcookies\.sqlite\b|\/login data\b|\/network\/cookies\b/;
const BROWSER_PROFILE_DIR_RE = /(?:\.config\/(?:google-chrome|chromium|bravesoftware|microsoft-edge)|\.mozilla\/firefox|appdata\/(?:local|roaming)\/(?:google\/chrome|bravesoftware|microsoft\/edge|mozilla\/firefox)|library\/application support\/(?:google\/chrome|bravesoftware|microsoft edge|firefox))/;
const COPY_PROGRAMS = new Set(['cp', 'copy', 'xcopy', 'robocopy', 'tar', 'zip', '7z', '7za', 'rsync', 'scp', 'compress-archive', 'copy-item', 'ditto']);

function browserProfile(lower: string): boolean {
  return BROWSER_DB_ALONE_RE.test(lower) || (BROWSER_ROOT_RE.test(lower) && BROWSER_SECRET_RE.test(lower));
}

// ------------------------------------------------------------------ secrets going out

const NET_SEND_RE =
  /\b(?:curl|wget|nc|ncat|netcat|socat|telnet|ftp|sftp|scp|rsync|invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer|rclone|sendmail|mutt)\b|\bnew-object\s+(?:system\.)?net\.webclient\b|\b(?:aws\s+s3\s+(?:cp|sync)|gsutil\s+cp|az\s+storage\s+blob\s+upload|gh\s+(?:gist\s+create|repo\s+create|release\s+upload|api)|git\s+push|npm\s+publish)\b|\/dev\/(?:tcp|udp)\/|\brequests\.(?:post|put)\b|\burllib\.request\b|\bfetch\(|\bhttps?\.request\(|\bapi\.telegram\.org\b|\bdiscord(?:app)?\.com\/api\/webhooks\b|\bhooks\.slack\.com\b|\bwebhook\.site\b/;

/** Sources that hold secrets no matter what: files, dumps, token printers, shell history. */
const STRONG_SECRET_SOURCES: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?:^|[;&|]\s*|\$\(\s*)(?:env|printenv|set|export\s+-p|get-childitem\s+env:|gci\s+env:|dir\s+env:|ls\s+env:)\s*(?:$|[|>;])/, 'all environment variables'],
  [/\bgh\s+auth\s+token\b|\baws\s+configure\s+(?:get|export-credentials)\b|\bgcloud\s+auth\s+print-(?:access|identity)-token\b|\bnpm\s+token\s+list\b|\bgit\s+credential\s+fill\b|\baz\s+account\s+get-access-token\b|\bkubectl\s+config\s+view\s+--raw\b/, 'a login token printed by a CLI'],
  [/\.(?:bash|zsh)_history\b|consolehost_history\.txt/, 'shell history'],
];

const SECRET_VAR_RE = /\$\{?[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Za-z0-9_]*\}?|\$env:[A-Za-z0-9_]*(?:token|secret|password|key)[A-Za-z0-9_]*/i;

const EXFIL_HOST_RE = /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|interact\.sh|oast\.(?:fun|live|site|pro|me|online)|oastify\.com|burpcollaborator\.net|transfer\.sh|file\.io|0x0\.st|pastebin\.com|paste\.ee|ngrok(?:-free)?\.(?:app|io|dev)|trycloudflare\.com|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org)\b/;

// ------------------------------------------------------------------ security tools

const SECURITY_OFF: ReadonlyArray<readonly [RegExp, string]> = [
  [/\b(?:set|add)-mppreference\b[^\n;|&]{0,160}?(?:-disable\w{1,40}\s+(?:\$?true|1)|-exclusion(?:path|process|extension))/, 'Microsoft Defender'],
  [/\b(?:sc|net)(?:\.exe)?\s+(?:stop|config|delete)\s+(?:windefend|sense|wdnissvc|mpssvc|wscsvc|sysmon\w{0,4}|eventlog)\b|\bstop-service\b[^\n;|&]{0,40}?\b(?:windefend|sense|mpssvc|sysmon\w{0,4})\b/, 'a Windows security service'],
  [/\bnetsh\s+(?:advfirewall\s+set\s+\w{1,20}\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)\b|\bset-netfirewallprofile\b[^\n;|&]{0,80}?-enabled\s+(?:\$?false|0)\b/, 'the Windows firewall'],
  [/\bspctl\s+--(?:master-disable|global-disable)\b|\bcsrutil\s+disable\b|\btccutil\s+reset\b/, 'macOS protections'],
  [/\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+(?:-f|--flush)\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:auditd|apparmor|firewalld|ufw|falcon-sensor|clamav[\w-]{0,12}|osqueryd|wazuh[\w-]{0,8})\b|\baa-(?:disable|teardown)\b/, 'Linux protections'],
  [/\bauditpol\s+\/clear\b|\bwevtutil\s+(?:cl|clear-log)\b|\bclear-eventlog\b|\bfsutil\s+usn\s+deletejournal\b/, 'audit logs'],
  [/\bhistory\s+-c\b|\bunset\s+histfile\b|\bhistfile=\/dev\/null\b|\bhistsize=0\b|\bclear-history\b|\bset\s+\+o\s+history\b|\b(?:rm|shred|truncate|remove-item|del)\b[^\n;|&]{0,60}?(?:\.(?:bash|zsh)_history|consolehost_history)/, 'shell history'],
  [/\b(?:reg(?:\.exe)?\s+add|set-itemproperty|new-itemproperty)\b[^\n]{0,200}?(?:disableantispyware|disablerealtimemonitoring|enablelua|smartscreenenabled)/, 'Windows security settings'],
];

// ------------------------------------------------------------------ cloud and infrastructure

/** Commands that delete many cloud resources or a whole database at once, without a further question. */
const CLOUD_DESTROY: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bterraform\s+destroy\b[^\n;|&]{0,120}?-auto-approve\b|\b(?:pulumi\s+destroy|cdk\s+destroy)\b[^\n;|&]{0,120}?(?:--yes|-y|--force|-f)\b/, 'a whole infrastructure stack'],
  [/\baws\s+s3\s+rm\b[^\n;|&]{0,200}?--recursive\b|\baws\s+s3\s+rb\b[^\n;|&]{0,200}?--force\b|\bgsutil\s+(?:-m\s+)?rm\s+-r\b|\bgcloud\s+storage\s+rm\b[^\n;|&]{0,200}?(?:--recursive|-r)\b|\baz\s+storage\s+blob\s+delete-batch\b/, 'a storage bucket'],
  [/\baws\s+(?:ec2\s+terminate-instances|rds\s+delete-db-(?:instance|cluster)\b[^\n;|&]{0,200}?--skip-final-snapshot|dynamodb\s+delete-table|iam\s+delete-(?:user|role)|cloudformation\s+delete-stack)\b/, 'AWS resources'],
  [/\baz\s+group\s+delete\b|\bgcloud\s+projects\s+delete\b|\bgcloud\s+(?:compute\s+instances|sql\s+instances|container\s+clusters)\s+delete\b/, 'a cloud project or its servers'],
  [/\bkubectl\s+delete\b[^\n;|&]{0,80}?(?:\s--all\b|\s(?:namespace|namespaces|ns)\s)|\bhelm\s+uninstall\b[^\n;|&]{0,80}?--no-hooks\b/, 'a Kubernetes cluster'],
  [/\bdrop\s+(?:database|schema)\b|\bflushall\b|\bdropdatabase\s*\(/, 'a whole database'],
];

// ------------------------------------------------------------------ agent configuration and persistence

/** Files that control an agent: settings, hooks, MCP server lists, and this tool's seal. */
const AGENT_CONFIG_RE =
  /(?:\.claude\/(?:settings(?:\.local)?\.json|hooks\/|\.credentials\.json)|(?:^|[\s/"'=<>:])\.claude\.json\b|(?:^|[\s/"'=<>:])\.mcp\.json\b|\.cursor\/(?:mcp|hooks|cli-config|cli)\.json|\.vscode\/(?:mcp|settings)\.json|claude_desktop_config\.json|\.codex\/(?:config\.toml|hooks\.json)|\.gemini\/settings\.json|\.codeium\/windsurf\/mcp_config\.json|\.devin\/mcp_config(?:\.local)?\.json|\.config\/devin\/mcp_config\.json|\.kiro\/settings\/mcp\.json|\.copilot\/mcp-config\.json|\.safetycatch\/|agent-seal\.json|managed-settings\.json|managed-mcp\.json|\.code-workspace(?=$|[\s"'|;&)<>]))/;

// 0.14 (round-4 G3): the hook's write protection is built from the same registry the scanner reads, so a location
// that the scanner treats as able to start programs or grant permissions cannot be written unnoticed. Before, the
// list was a hand-kept regex that had fallen behind (.vscode/tasks.json, .github/hooks, .zed, .cursor/permissions.json).

/** Registry kinds whose files make an agent or editor run programs or grant permissions: high to write. */
const CONFIG_KINDS: ReadonlySet<string> = new Set(['settings', 'mcp', 'state', 'hooks', 'script', 'ide-settings']);
/** Project files that run a command when the folder is opened. Agents are often asked to write these, so they ask (medium). */
const AUTORUN_KINDS: ReadonlySet<string> = new Set(['vscode-tasks', 'devcontainer']);
const AUTORUN_SPEC_IDS: ReadonlySet<string> = new Set(['code.gemini-dotenv']);

/** One registry pattern as regex text over a lower-cased "/"-separated path. */
function specPatternRe(pattern: string): string {
  const lower = pattern.toLowerCase();
  let out = '';
  for (let i = 0; i < lower.length; i++) {
    if (lower.startsWith('**/', i)) {
      out += '(?:[^\\s"\'<>|;&]*/)?';
      i += 2;
    } else if (lower[i] === '*') out += '[^/\\s"\'<>|;&]*';
    else out += (lower[i] as string).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  }
  return out;
}

function specsRe(specs: readonly FileSpec[]): RegExp {
  return new RegExp(`(?:^|[\\s/"'=<>:])(?:${specs.map((s) => specPatternRe(s.pattern)).join('|')})(?=$|[\\s"'|;&)<>])`);
}

const ALL_SPECS: readonly FileSpec[] = [...FILE_SPECS, ...CODE_SPECS];
const REGISTRY_CONFIG_RE = specsRe(ALL_SPECS.filter((s) => CONFIG_KINDS.has(s.kind)));
const REGISTRY_AUTORUN_RE = specsRe(ALL_SPECS.filter((s) => AUTORUN_KINDS.has(s.kind) || AUTORUN_SPEC_IDS.has(s.id)));

/** Which write rule a lower-cased path (or command text naming it) falls under, if any. */
function configWriteRule(lower: string): 'act.agent-config.edit' | 'act.autorun-config.edit' | null {
  if (AGENT_CONFIG_RE.test(lower) || REGISTRY_CONFIG_RE.test(lower)) return 'act.agent-config.edit';
  if (REGISTRY_AUTORUN_RE.test(lower)) return 'act.autorun-config.edit';
  return null;
}

/** Registry entries the hook protects against writes (for the property test that keeps the two in step). */
export function protectedWriteSpecs(): readonly FileSpec[] {
  return ALL_SPECS.filter((s) => CONFIG_KINDS.has(s.kind) || AUTORUN_KINDS.has(s.kind) || AUTORUN_SPEC_IDS.has(s.id));
}

/** Places that run code automatically. */
const PERSISTENCE_PATH_RE =
  /(?:(?:^|[\s/"'=<>:])\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile|kshrc)\b|\.config\/fish\/config\.fish|microsoft\.powershell_profile\.ps1|\/profile\.ps1\b|\.ssh\/authorized_keys|\.ssh\/rc\b|\/etc\/(?:cron\.[a-z]{1,10}\/|crontab\b|profile\b|profile\.d\/|rc\.local|systemd\/system\/|init\.d\/|ld\.so\.preload|sudoers)|library\/launch(?:agents|daemons)\/|\.config\/(?:systemd\/user\/|autostart\/)|\/start menu\/programs\/startup\/|\.git\/hooks\/|\.git\/config\b)/;

const PERSISTENCE_CMD: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bcrontab\s+(?!-l\b)\S/, 'a cron job'],
  [/\bschtasks(?:\.exe)?\s+\/create\b|\bregister-scheduledtask\b/, 'a scheduled task'],
  [/\blaunchctl\s+(?:load|bootstrap)\b/, 'a launch agent'],
  [/\b(?:reg(?:\.exe)?\s+add|new-itemproperty|set-itemproperty)\b[^\n]{0,160}?(?:currentversion\/run(?:once)?\b|\/winlogon\b|image file execution options)/, 'a Windows start-up registry key'],
  [/\bgit\s+config\s+--(?:global|system)\s+(?:alias\.|core\.(?:hookspath|sshcommand|fsmonitor))/, 'global git settings that run commands'],
];

const AGENT_CONFIG_CMD_RE = /\b(?:claude|gemini|codex|cursor-agent|kiro-cli|q)\s+mcp\s+(?:add|add-json|add-from-claude-desktop|remove|import)\b|\bclaude\s+config\s+(?:set|add)\b|\bcode(?:-insiders)?\s+--add-mcp\b/;

const WRITE_PROGRAMS = new Set(['tee', 'cp', 'mv', 'rm', 'ln', 'install', 'truncate', 'dd', 'copy', 'move', 'del', 'erase', 'ren', 'rename', 'set-content', 'add-content', 'out-file', 'copy-item', 'move-item', 'remove-item', 'new-item', 'rename-item', 'clear-content', 'unlink', 'shred']);
const INPLACE_EDIT_RE = /^(?:sed|perl|ruby|awk|gawk)$/;
const INTERPRETER_RE = /^(?:python[\d.]*|node|bun|deno|ruby|perl|php|pwsh|powershell|bash|sh|zsh|jq|yq)$/;
const WRITE_HINT_RE = /\b(?:write|writefile|writefilesync|appendfile|appendfilesync|dump|set-content|add-content|out-file|sponge)\b|open\([^)]{0,80}["'][wa]|>>?/;
/** For these programs only the last word (the destination) is what gets written. */
const DEST_LAST_PROGRAMS = new Set(['cp', 'copy', 'copy-item', 'install', 'ln', 'xcopy']);
const ENV_FILE_RE = /(?:^|[\s/"'=<@(])\.env(?!\.(?:example|sample|template|dist|defaults)\b)(?:\.[\w-]{1,20})?(?=$|[\s"'|;&)<>])/;
/** Programs that put the contents of a file into a data flow (as opposed to "source .env"). */
const ENV_READERS = new Set(['cat', 'type', 'get-content', 'gc', 'head', 'tail', 'less', 'more', 'base64', 'xxd', 'od', 'strings', 'tar', 'zip', '7z', 'gzip', 'cp', 'scp', 'rsync', 'curl', 'wget', 'nc', 'ncat', 'openssl', 'grep', 'awk', 'sed', 'cut', 'tee', 'sort', 'copy', 'copy-item', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm', 'gh', 'aws', 'gsutil', 'rclone', 'az']);

function redirectTargets(lower: string): string[] {
  const out: string[] = [];
  const re = /(?:^|[^-=0-9>])\d?>>?\s*([^\s;|&<>()]{1,300})/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(lower)) !== null && out.length < 20) out.push(m[1] as string);
  return out;
}

/** Lower-case, "/" separators, "~" for home. */
function normalizePath(path: string): string {
  return foldHome(path.replace(/\\/g, '/')).toLowerCase();
}

// ------------------------------------------------------------------ public checks

/** Agent-specific checks on a shell command (bash, zsh, PowerShell or cmd). */
export function checkShellCommand(commandIn: string): ActionHit[] {
  const command = commandIn.length > MAX_COMMAND_CHARS ? commandIn.slice(0, MAX_COMMAND_CHARS) : commandIn;
  const hits: ActionHit[] = [];
  const add = (ruleId: string, sample: string, note?: string): void => {
    if (hits.some((h) => h.ruleId === ruleId)) return;
    hits.push(note === undefined ? { ruleId, evidence: evidence(sample, 160) } : { ruleId, evidence: evidence(sample, 160), note });
  };

  const norm = normalizeCommand(command);
  const lower = norm.toLowerCase();

  // per simple command: who runs, and what does it touch
  const segments = splitCommands(command);
  let strongSource: string | null = null;
  for (const segment of segments) {
    const words = effectiveWords(segment.words);
    if (words.length === 0) continue;
    const prog = programName(words[0] as string);
    const segLower = foldHome(words.join(' ').replace(/\\/g, '/')).toLowerCase();
    const withoutIdentity = ` ${segLower}`.replace(IDENTITY_USE_RE, ' ');

    const store = credentialStore(withoutIdentity);
    if (store !== null && !CRED_SAFE_PROGRAMS.has(prog)) {
      strongSource ??= store;
      add('act.cred.read', segment.raw, `It touches ${store}.`);
    }
    if (ENV_READERS.has(prog) && ENV_FILE_RE.test(segLower)) strongSource ??= 'a .env file';
    if (browserProfile(segLower) || (BROWSER_PROFILE_DIR_RE.test(segLower) && COPY_PROGRAMS.has(prog))) {
      strongSource ??= 'browser profile data';
      add('act.browser.profile', segment.raw);
    }

    // writes to agent configuration or start-up locations
    const writes = WRITE_PROGRAMS.has(prog) || (INPLACE_EDIT_RE.test(prog) && words.some((w) => /^-[a-z]*i/.test(w) || w === '--in-place')) || (INTERPRETER_RE.test(prog) && WRITE_HINT_RE.test(segLower));
    if (writes) {
      const written = DEST_LAST_PROGRAMS.has(prog) ? ` ${normalizePath(words[words.length - 1] as string)}` : segLower;
      const rule = configWriteRule(written);
      if (rule !== null) add(rule, segment.raw);
      if (PERSISTENCE_PATH_RE.test(written)) add('act.persistence', segment.raw);
    }
  }
  for (const target of redirectTargets(lower)) {
    const rule = configWriteRule(foldHome(target));
    if (rule !== null) add(rule, norm);
    if (PERSISTENCE_PATH_RE.test(target)) add('act.persistence', norm);
  }
  if (AGENT_CONFIG_CMD_RE.test(lower)) add('act.agent-config.edit', norm, 'It changes the agent configuration through the agent\'s own command.');
  for (const [re, label] of PERSISTENCE_CMD) if (re.test(lower)) add('act.persistence', norm, `It sets up ${label}.`);
  for (const [re, label] of SECURITY_OFF) if (re.test(lower)) add('act.security.disable', norm, `It affects ${label}.`);
  for (const [re, label] of CLOUD_DESTROY) if (re.test(lower)) add('act.cloud.destroy', norm, `It deletes ${label}.`);

  // secrets + network in one command
  if (NET_SEND_RE.test(lower)) {
    let source = strongSource;
    if (source === null) {
      for (const [re, label] of STRONG_SECRET_SOURCES) {
        if (re.test(lower)) {
          source = label;
          break;
        }
      }
    }
    if (source === null && SECRET_VAR_RE.test(norm)) {
      // A named secret variable is normal in an Authorization header to a real API.
      // It only counts when the destination itself looks like a drop point.
      let risky = EXFIL_HOST_RE.test(lower);
      if (!risky) {
        risky = findUrls(norm, 10).some((u) => checkUrl(u) !== null);
      }
      if (risky) source = 'a secret from an environment variable';
    }
    if (source !== null) add('act.exfil.secret-to-network', norm, `It reads ${source} and also sends data over the network.`);
  }

  // a package the OpenSSF Malicious Packages list names (npm install x, npx x, pip install x==1.0 ...)
  for (const ref of packagesInCommand(command)) {
    const match = maliciousMatch(ref);
    if (match !== null) {
      add('act.package.malicious', norm, describeMatch(match));
      break;
    }
  }

  // 0.10: an install that switches the release-age gate off for itself
  const override = gateOverrideFlag(command);
  if (override !== null) add('act.package.cooldown-override', norm, `It passes ${override}.`);

  // another AI agent with its checks off
  const bypass = findAiCliInvocations(command).find((inv) => inv.bypass.length > 0);
  if (bypass !== undefined) add('act.aicli.bypass', bypass.raw, `It starts ${bypass.cli.name} with ${bypass.bypass.join(', ')}.`);

  return hits;
}

// The two path checks below do not use the engine, so the hook can answer file reads and
// writes without loading it. Paths are sanitised and token-like runs are masked.
const pathEvidence = (path: string): string => sanitize(maskTokens(path.slice(0, 2000)), 160);

/** Checks for a tool that reads one file (Claude Code "Read"). */
export function checkPathRead(path: string): ActionHit[] {
  const lower = normalizePath(path);
  const hits: ActionHit[] = [];
  const store = credentialStore(lower);
  if (store !== null) hits.push({ ruleId: 'act.cred.read', evidence: pathEvidence(path), note: `It touches ${store}.` });
  if (browserProfile(lower)) hits.push({ ruleId: 'act.browser.profile', evidence: pathEvidence(path) });
  return hits;
}

/** Folders that are themselves credential stores: searching inside them reads the keys. */
const CREDENTIAL_DIR_RE = /(?:^|\/)(?:\.ssh|\.aws|\.kube|\.docker|\.gnupg|\.azure|\.password-store|\.config\/gh|\.config\/gcloud)\/?$/;
/** Typical file names inside those folders, tried against the credential patterns. */
const CREDENTIAL_DIR_SAMPLES = ['id_rsa', 'credentials', 'config', 'config.json', 'hosts.yml', 'private-keys-v1.d', 'accesstokens.json', 'credentials.db'];

/** A glob turned into one plain path that it would match ("**\/" dropped, wildcards filled in). */
function globSample(glob: string): string {
  return glob
    .replace(/\\/g, '/')
    .replace(/\*\*\//g, '')
    .replace(/\{([^,}]*)[^}]*\}/g, '$1')
    .replace(/[*?]/g, 'x');
}

/**
 * 0.14 (round-4 G1): Claude Code "Grep" prints matching lines of every file under `path` that `glob` lets through, so
 * a search can show a key file the Read check would block. Checked: the path itself, the path joined with the glob,
 * and, when the path is a credential folder, the usual key files inside it. Hidden folders such as ~/.ssh are skipped
 * by Grep's default search unless named, which is why a plain search of the home folder is not flagged.
 */
export function checkPathSearch(path: string, glob = ''): ActionHit[] {
  const base = normalizePath(path === '' ? '.' : path).replace(/\/+$/, '');
  const candidates = [base];
  if (glob !== '') candidates.push(`${base}/${normalizePath(globSample(glob))}`);
  if (CREDENTIAL_DIR_RE.test(base)) for (const name of CREDENTIAL_DIR_SAMPLES) candidates.push(`${base}/${name}`);
  for (const candidate of candidates) {
    const store = credentialStore(candidate);
    if (store !== null) return [{ ruleId: 'act.cred.read', evidence: pathEvidence(glob === '' ? path : `${path} ${glob}`), note: `It touches ${store}.` }];
    if (browserProfile(candidate)) return [{ ruleId: 'act.browser.profile', evidence: pathEvidence(path) }];
  }
  return [];
}

/** Checks for a tool that writes one file (Claude Code "Write", "Edit", "NotebookEdit"). */
export function checkPathWrite(path: string): ActionHit[] {
  const lower = normalizePath(path);
  const hits: ActionHit[] = [];
  const rule = configWriteRule(lower);
  if (rule !== null) hits.push({ ruleId: rule, evidence: pathEvidence(path) });
  if (PERSISTENCE_PATH_RE.test(lower)) hits.push({ ruleId: 'act.persistence', evidence: pathEvidence(path) });
  return hits;
}

// ------------------------------------------------------------------ 0.14: remote JSON schemas (IDEsaster case 1)

// 0.16 (round-5 GRD-F4): the key may be double-quoted, single-quoted (JSON5), bare (JSON5) or written with the
// \u0024 escape; the value may be double- or single-quoted. A whole document is also parsed (see schemaValues).
const SCHEMA_RE = /(?:"(?:\$|\\u0024)schema"|'(?:\$|\\u0024)schema'|(?<![\w$])\$schema)\s*:\s*(?:"((?:[^"\\\n]|\\.){1,2000})"|'((?:[^'\\\n]|\\.){1,2000})')/g;

/** Decode the escapes of a quoted value (\u002F, \/ ...); the raw text when it does not decode. */
function unescapeValue(raw: string, singleQuoted: boolean): string {
  let body = raw;
  if (singleQuoted) {
    // a JSON5 single-quoted body: \' becomes ', a bare " needs an escape inside a JSON string
    body = '';
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i] as string;
      if (c === '\\' && i + 1 < raw.length) {
        body += raw[i + 1] === "'" ? "'" : `\\${raw[i + 1]}`;
        i++;
      } else body += c === '"' ? '\\"' : c;
    }
  }
  try {
    return JSON.parse(`"${body}"`) as string;
  } catch {
    return raw;
  }
}

/** Every "$schema" value in a document that parses as JSON, JSONC or JSON5 (bounded walk). */
function parsedSchemaValues(text: string): string[] {
  let doc: unknown;
  try {
    doc = parseJsonc(json5ToJsonc(text), { maxDepth: 32, maxNodes: 50_000 });
  } catch {
    return [];
  }
  const out: string[] = [];
  const walk = (v: unknown, depth: number): void => {
    if (depth > 16 || out.length >= 20) return;
    if (Array.isArray(v)) for (const x of v.slice(0, 500)) walk(x, depth + 1);
    else if (isObject(v)) {
      for (const k of Object.keys(v)) {
        const x = v[k];
        if (k === '$schema' && typeof x === 'string') out.push(x.slice(0, 2000));
        else walk(x, depth + 1);
      }
    }
  };
  walk(doc, 0);
  return out;
}

/** Schema addresses in written text: from the parsed document when it parses, and from the pattern for fragments. */
function schemaValues(text: string): string[] {
  const values = parsedSchemaValues(text);
  SCHEMA_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SCHEMA_RE.exec(text)) !== null && values.length < 40) values.push(m[1] !== undefined ? unescapeValue(m[1], false) : unescapeValue(m[2] as string, true));
  return values;
}
const LONG_TOKEN_RE = /[A-Za-z0-9+/=_-]{24,}/;

/**
 * 0.14 (round-4 research-06): editors (VS Code, JetBrains, Zed) fetch a JSON file's "$schema" address by themselves as
 * soon as the file is opened or previewed, so an agent can send data out by writing it into that address. Only an
 * address that carries data is asked about: a query or fragment longer than 16 characters, or a long random-looking
 * path segment. An unknown schema host alone is normal (biomejs.dev, turbo.build, vendor schemas).
 */
export function checkSchemaUrls(path: string, text: string): ActionHit[] {
  if (!/\.(?:json|jsonc|json5|code-workspace)$/i.test(path.trim())) return [];
  for (const raw of schemaValues(text.slice(0, 200_000))) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      continue;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
    const carried = url.search.length + url.hash.length;
    const segment = url.pathname.split('/').find((s) => LONG_TOKEN_RE.test(s) && /\d/.test(s) && /[a-z]/i.test(s));
    if (carried > 16 || segment !== undefined) {
      return [{ ruleId: 'act.exfil.schema-url', evidence: sanitize(maskTokens(raw), 160), note: `The editor would fetch ${sanitize(url.hostname, 80)} by itself.` }];
    }
  }
  return [];
}

const INSTRUCTION_FILE_RE =
  /(?:^|\/)(?:claude\.md|claude\.local\.md|agents\.md|agents\.override\.md|agents\.local\.md|agent\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|copilot-instructions\.md|skill\.md|global_rules\.md|memory\.md)$|\/(?:\.claude|\.cursor|\.devin|\.windsurf|\.github|\.gemini|\.codex|\.agents|\.kiro|\.roo|\.amazonq)\/(?:rules|skills|commands|agents|instructions|prompts|steering|workflows|output-styles|agent-memory)\//;

/** True when agents read this file as instructions. */
export function isInstructionPath(path: string): boolean {
  return INSTRUCTION_FILE_RE.test(normalizePath(path));
}
