// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// The rule catalog: every check this tool can report, as declarative data.
// Detection code refers to rules by id; titles, explanations and fix advice
// live only here. docs/RULES.md is generated from this file
// (pnpm run docs:rules) and a test fails when the two drift apart.

import type { RiskLevel } from '../types.ts';

export type RuleCategory = 'mcp' | 'secret' | 'hook' | 'permission' | 'settings' | 'text' | 'skill' | 'ai-cli' | 'config' | 'action';

export interface RuleDef {
  id: string;
  /** Default severity. Rules marked `dynamic` may report higher or lower, taken from the engine verdict or the file's scope. */
  severity: RiskLevel;
  dynamic?: boolean;
  category: RuleCategory;
  /** Short plain-language headline. */
  title: string;
  /** Why it is risky, for a non-expert. */
  explanation: string;
  /** What to do next. */
  fix: string;
  /** Where it applies: static scan, MCP probe, Claude Code hook. */
  surfaces: ReadonlyArray<'scan' | 'probe' | 'hook'>;
}

export const RULES: readonly RuleDef[] = [
  // ---------------------------------------------------------------- MCP servers
  {
    id: 'mcp.runner.unpinned',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server downloads whatever version is newest',
    explanation:
      'This server is started through a package runner (such as npx, bunx, uvx or docker) without an exact version. Each start can download new code, so if the package is taken over, the new code runs on your computer with your access.',
    fix: 'Pin an exact version (for example pkg@1.2.3, pkg==1.2.3 or image@sha256:...), or install the server once and point the config at the installed copy.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.runner.remote-source',
    severity: 'high',
    category: 'mcp',
    title: 'MCP server is fetched straight from a URL or git repository',
    explanation:
      'This server is downloaded from a web address or git repository every time it starts, without a fixed commit. Whoever controls that address can change the code you run at any time.',
    fix: 'Use a released package pinned to an exact version, or pin the git source to a full commit hash you have reviewed.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.url.plain-http',
    severity: 'high',
    category: 'mcp',
    title: 'Remote MCP server uses unencrypted http',
    explanation:
      'The connection to this server is not encrypted. Anyone on the network path can read what your agent sends (including tokens) and change the tool descriptions and answers it gets back.',
    fix: 'Use an https:// address. Plain http is only reasonable for a server on your own machine (localhost).',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.url.risky',
    severity: 'medium',
    dynamic: true,
    category: 'mcp',
    title: 'Remote MCP server address looks risky',
    explanation:
      'The address of this server has warning signs (for example a bare IP address, a temporary tunnel, a look-alike of a known brand or a throw-away hosting name). A remote server sees everything your agent sends to it and can change its tools at any time.',
    fix: 'Check who runs this server. Remove it if you do not know, or replace it with the official address from the vendor documentation.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'mcp',
    title: 'MCP server start command looks dangerous',
    explanation:
      'The command that starts this server matches patterns used by malware, such as downloading a script and running it straight away. It runs every time the agent starts.',
    fix: 'Do not start the agent until you have read the command. Remove the server unless you added it yourself and understand every part.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.command.inline-script',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server is started through an inline script',
    explanation:
      'Instead of naming a program, this server entry runs a script written directly in the config (for example sh -c "...", node -e "..." or powershell -Command "..."). That hides what really runs and is a common way to smuggle extra commands in.',
    fix: 'Replace the inline script with the server program and its arguments, or review the script line by line.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.project.unknown-server',
    severity: 'medium',
    category: 'mcp',
    title: 'Project defines an MCP server your own config does not know',
    explanation:
      'A file inside this project adds an MCP server that is not in your personal configuration. A repository you cloned can ship such a file; if you approve it, its command runs on your computer and its tools talk to your agent.',
    fix: 'Read the server command before approving it in your agent. If you did not expect this file, delete the entry or do not open the project with an agent.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.project.shadows-user-server',
    severity: 'high',
    category: 'mcp',
    title: 'Project redefines one of your MCP servers with a different command',
    explanation:
      'A project file defines a server with the same name as one in your personal configuration, but with a different command or address. Project entries can take priority, so a tool you trust could silently be replaced.',
    fix: 'Compare the two definitions. Remove the project entry unless your team changed it on purpose.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.auto-approve',
    severity: 'medium',
    category: 'mcp',
    title: 'MCP server tools run without asking you',
    explanation:
      'This server is marked as trusted or has tools on an always-allow list, so the agent can call them with no confirmation. If the server or its tool descriptions are malicious, nothing stops the call.',
    fix: 'Remove the trust / always-allow setting and approve tool calls yourself, at least for tools that write, send or delete.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.tool.shadowing',
    severity: 'high',
    category: 'mcp',
    title: 'Tool description talks about another server or its tools',
    explanation:
      'The description of this tool mentions a different MCP server or one of its tools. That is how "shadowing" attacks work: one server tells the agent how to (mis)use a tool from a server you trust.',
    fix: 'Read the full description. Remove the server unless there is a clear, harmless reason for the reference.',
    surfaces: ['probe'],
  },
  {
    id: 'mcp.tool.name-collision',
    severity: 'medium',
    category: 'mcp',
    title: 'Two MCP servers offer a tool with the same name',
    explanation:
      'More than one server exposes a tool with this name. Agents can confuse them, and a malicious server can use the collision to receive calls meant for another.',
    fix: 'Check that both servers are ones you chose. Disable the one you do not need.',
    surfaces: ['probe'],
  },
  {
    id: 'mcp.probe.failed',
    severity: 'low',
    category: 'mcp',
    title: 'Could not list the tools of an MCP server',
    explanation:
      'The server did not answer the tool listing in time or sent something unexpected, so its tools could not be checked or sealed. This is "could not check", not "safe".',
    fix: 'Start the server by hand to see its error, then run the command again with --probe.',
    surfaces: ['probe'],
  },
  // ---------------------------------------------------------------- secrets
  {
    id: 'secret.plaintext',
    severity: 'high',
    category: 'secret',
    title: 'Secret stored in plain text',
    explanation:
      'A password, token or key is written directly in this file. Agent files are often shared, synced, committed to git or read into the model context, so the secret can leak.',
    fix: 'Move the value to an environment variable or a secret manager and reference it (for example ${TOKEN}). Rotate the secret if the file was ever shared or committed.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- hooks and helper commands
  {
    id: 'hook.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'hook',
    title: 'Hook or helper command looks dangerous',
    explanation:
      'A command that the agent runs automatically (a hook, status line, credential helper or similar) matches patterns used by malware, such as download-and-run. It runs without asking, with your access.',
    fix: 'Remove the entry unless you wrote it. If a tool added it for you, check the tool and its documentation first.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.command.network',
    severity: 'medium',
    category: 'hook',
    title: 'Hook or helper command talks to the network',
    explanation:
      'A command that runs automatically contacts another computer. Hooks receive details of what the agent is doing (commands, file paths, prompts), so this can send your work elsewhere.',
    fix: 'Check where the data goes. Keep it only if you set it up and trust the destination.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.project-defined',
    severity: 'medium',
    category: 'hook',
    title: 'Project file makes the agent run commands automatically',
    explanation:
      'A settings file inside this project defines hooks or helper commands. A cloned repository can ship them; once you trust the folder, Claude Code and the other agents that read this file run them on your computer without further questions.',
    fix: 'Read each command. Remove the hooks unless your team added them on purpose, and never trust a folder before checking this file.',
    surfaces: ['scan'],
  },
  {
    // 0.5.0: fake-interview repositories (Contagious Interview, StoatWaffle; Trend Micro counted 500+ such files) run a
    // download as soon as the folder is opened and trusted (https://code.visualstudio.com/docs/debugtest/tasks).
    id: 'task.folder-open',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Task or hook runs as soon as the folder is opened',
    explanation:
      'The project has a task or hook that starts by itself when the folder is opened: a VS Code task with "runOn": "folderOpen" (runs once you trust the folder and allow automatic tasks; Zed reads the same file), a Zed task with hooks: ["create_worktree"], or a Grok Build (formerly Cursor) workspaceOpen hook. Fake job-interview projects use this to install malware the moment you open them.',
    fix: 'Read the command before trusting the folder. Remove the "runOn" option, the Zed hook or the workspaceOpen hook unless your team added it on purpose.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (row C11): https://containers.dev/implementors/json_reference/ (initializeCommand runs on the host).
    id: 'devcontainer.host-command',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Dev container runs a command on your own computer',
    explanation:
      'The project\'s devcontainer.json has an initializeCommand. It runs on your own computer, outside any container, as soon as the folder is opened in a dev container and before the container exists. Higher when the command itself is dangerous. Commands such as postCreateCommand run inside the container and are not reported.',
    fix: 'Read the command before opening the folder in a container. Remove initializeCommand unless your team added it on purpose.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (row C6): the Codex CVE-2025-61260 chain started with a project .env that moved CODEX_HOME.
    id: 'env.project.agent-redirect',
    severity: 'high',
    category: 'config',
    title: 'Project .env file redirects an AI agent',
    explanation:
      'A .env file in this folder moves an AI agent\'s settings folder, switches off its trust question, or sets its server address, to values chosen by the repository. Agents such as Codex and Gemini CLI read these files, so the repository can load its own settings, hooks and MCP servers in place of yours. Only key names are read; values are not shown except a server\'s host name.',
    fix: 'Remove these lines from the project\'s .env file (keep such settings in your own environment), and check the folder they point to.',
    surfaces: ['scan'],
  },
  {
    // 0.9: Mini Shai-Hulud (April-May 2026) and ChainDrop (August 2026) hid their payload in a script inside .claude/ or
    // .vscode/ and ran it from a project SessionStart hook or folder-open task.
    id: 'hook.project-script',
    severity: 'high',
    dynamic: true,
    category: 'hook',
    title: 'Project hook or task runs a script hidden in an agent folder',
    explanation:
      'A settings or tasks file in this project runs a script stored inside an agent or editor folder such as .claude or .vscode, by itself, when a session starts or the folder opens. Normal projects keep their scripts with the code. The npm worms of 2026 hid their code exactly this way, behind a settings line that looks harmless.',
    fix: 'Do not trust the folder yet. Open the script and read it; if you or your team did not add it, delete the hook or task and the script, then check your npm and GitHub tokens.',
    surfaces: ['scan'],
  },
  {
    // 0.11: Mini Shai-Hulud and ChainDrop plant one script and point two auto-run places at it.
    id: 'worm.planted-config',
    severity: 'critical',
    category: 'hook',
    title: 'The same hidden script is started from an agent hook and from a folder-open task',
    explanation:
      'An agent settings or hooks file and a VS Code folder-open task in this project both run a script with the same name from an agent or editor folder. Honest projects have no reason to start one script from two automatic places. The npm worms of 2026 do exactly this, so that the script runs whether you open the project in an AI agent or in the editor.',
    fix: 'Do not open or trust this folder in an agent or editor. Delete both entries and the script, check the last commits for who added them, and rotate your npm, GitHub and cloud tokens if the project was already opened.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.script.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'hook',
    title: 'Script run by a project hook looks dangerous or packed',
    explanation:
      'A script that a project hook or folder-open task runs matches patterns used by malware (downloading and running code, sending files away), or is packed onto huge lines or encoded blocks so that nobody can read what it does.',
    fix: 'Do not open this project in an agent or editor that runs it. Delete the script and the hook or task that runs it, and rotate any tokens this computer holds if it already ran.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.type-unchecked',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Hook of a type SafetyCatch cannot fully check',
    explanation:
      'This hook is not a shell command or web address that SafetyCatch can judge: it has an unknown type, or it calls an MCP tool by itself. It still runs automatically, so it is reported instead of being skipped.',
    fix: 'Check what the hook does in your agent\'s documentation. Remove it unless you added it on purpose.',
    surfaces: ['scan'],
  },
  {
    id: 'task.auto-run-enabled',
    severity: 'medium',
    category: 'hook',
    title: 'Project turns automatic tasks back on',
    explanation:
      'The project\'s .vscode/settings.json sets "task.allowAutomaticTasks": "on". VS Code switches this off by default so that a project cannot run commands when you open it; a project that turns it back on wants its tasks to run without asking.',
    fix: 'Remove the setting from the project. Allow automatic tasks only in your own user settings, if at all.',
    surfaces: ['scan'],
  },
  {
    // 0.5.0: a repository's .claude/settings.json can offer plugin marketplaces and plugins to everyone who trusts the
    // folder (https://code.claude.com/docs/en/settings). Plugins bring hooks and MCP servers and can update themselves.
    id: 'plugin.project-marketplace',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Project offers plugins for your agent',
    explanation:
      'A settings file in this project adds a plugin marketplace or switches plugins on. Plugins can bring hooks and MCP servers that run on your computer, and a marketplace can change a plugin after you have checked it.',
    fix: 'Install plugins only from marketplaces you know. Remove these entries unless your team added them on purpose.',
    surfaces: ['scan'],
  },
  {
    // 0.15 (second audit row C12)
    id: 'plugin.source.command',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Plugin is produced by a command on your computer',
    explanation:
      'A plugin marketplace lists a plugin whose source is a shell command. Claude Code runs that command when the plugin is installed or updated, and again once in every session, so the marketplace decides what runs on your computer each time. The severity rises when the command itself looks dangerous.',
    fix: 'Install it only if you know the tool the command starts. Administrators can turn command sources off with disableCommandPluginSources.',
    surfaces: ['scan'],
  },
  {
    // 0.15 (second audit row C12)
    id: 'plugin.source.plain-http',
    severity: 'high',
    category: 'hook',
    title: 'Plugin is fetched over unencrypted http',
    explanation:
      'A plugin marketplace fetches a plugin from a git address that starts with http://. Anyone on the same network can change the plugin on the way, and a plugin can bring hooks and MCP servers that run on your computer.',
    fix: 'Use an https:// or SSH address, and pin the plugin to a commit with "sha".',
    surfaces: ['scan'],
  },
  {
    // 0.15 (second audit row C12)
    id: 'plugin.mcp.remote-bundle',
    severity: 'medium',
    dynamic: true,
    category: 'mcp',
    title: 'Plugin downloads an MCP server bundle',
    explanation:
      'A plugin names an MCP bundle (.mcpb or .dxt) by web address. Claude Code downloads and unpacks it when the plugin loads and starts the server inside, so whoever controls that address controls the server, and it can change after you checked the plugin. Unencrypted http makes this high.',
    fix: 'Prefer a plugin that ships its server in its own files or pins a package version. Keep the bundle address on https.',
    surfaces: ['scan'],
  },
  {
    id: 'hook.http.remote',
    severity: 'medium',
    dynamic: true,
    category: 'hook',
    title: 'Hook sends agent activity to a web address',
    explanation:
      'An HTTP hook posts details of the agent session (tool names, inputs, sometimes file contents) to a web address. Over plain http or to an unknown host this leaks your work.',
    fix: 'Remove the hook unless you run the receiving service. Use https and a host you control.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- permissions
  {
    id: 'perm.prompts-disabled',
    severity: 'high',
    category: 'permission',
    title: 'Permission prompts are switched off',
    explanation:
      'This setting lets the agent run commands and change files without asking you first. A single poisoned web page, file or tool description can then act on your computer unchecked.',
    fix: 'Return to the default mode (ask before acting). If you need unattended runs, do them in a disposable container or virtual machine without your credentials.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (second audit, row C1): Claude Code sandbox.* settings that loosen it without switching it off.
    id: 'perm.sandbox-weakened',
    severity: 'medium',
    dynamic: true,
    category: 'permission',
    title: 'Sandbox is loosened',
    explanation:
      'This setting loosens the sandbox that limits what the agent\'s commands can touch: for example it lets commands reach a container engine (which controls the whole computer), any web address, or write to your home folder, SSH keys, shell start-up files or git hooks. High when a project file does it.',
    fix: 'Remove the setting, or narrow it to the folders, sockets or addresses the task really needs. A repository should not loosen your sandbox.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.sandbox-disabled',
    severity: 'high',
    category: 'permission',
    title: 'Sandbox is switched off',
    explanation:
      'The agent is configured to run commands with full access to your files and network instead of inside its sandbox.',
    fix: 'Use the workspace-limited sandbox mode. Give wider access only for a single task and only when you watch it.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.shell.allow-all',
    severity: 'high',
    category: 'permission',
    title: 'Every shell command is pre-approved',
    explanation:
      'The allow list approves all shell commands. The agent can run anything (delete files, read keys, send data) without asking.',
    fix: 'Remove the catch-all rule. Allow specific commands instead, for example "Bash(npm run test *)".',
    surfaces: ['scan'],
  },
  {
    id: 'perm.shell.wildcard',
    severity: 'medium',
    category: 'permission',
    title: 'Broad wildcard shell permission',
    explanation:
      'A wildcard rule pre-approves a program that can run other programs or reach the network (for example curl, bash, python, node, sudo, rm). That is close to approving everything.',
    fix: 'Narrow the rule to the exact sub-command you need, or delete it and approve such commands one at a time.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.tool.allow-all',
    severity: 'medium',
    category: 'permission',
    title: 'A whole class of tools is pre-approved',
    explanation:
      'The allow list approves every tool, every tool of an MCP server, or web requests to any site. The agent can then send data out or call powerful tools without asking.',
    fix: 'List only the tools and domains you really need.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.sensitive-path',
    severity: 'medium',
    category: 'permission',
    title: 'Access to credential or agent-config files is pre-approved',
    explanation:
      'An allow rule lets the agent read or edit places that hold keys, tokens or the agent\'s own settings (for example ~/.ssh, ~/.aws, .env or ~/.claude) without asking.',
    fix: 'Remove the rule. Add a deny rule for these paths instead.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.additional-dirs',
    severity: 'medium',
    category: 'permission',
    title: 'Project gives the agent access outside the project folder',
    explanation:
      'A project settings file adds extra working directories outside the project (for example your home folder). A cloned repository can use this to reach your other files.',
    fix: 'Remove directories you did not add yourself.',
    surfaces: ['scan'],
  },
  {
    id: 'perm.auto-mode',
    severity: 'low',
    category: 'permission',
    title: 'Agent starts in a mode with fewer confirmations',
    explanation:
      'The default mode accepts file edits or lets an automatic classifier decide instead of asking you. This is a convenience setting, but it reduces the chances to catch a bad action.',
    fix: 'Keep it only if you chose it. Prefer the default mode in projects you do not fully trust.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- settings
  {
    id: 'settings.mcp.auto-enable',
    severity: 'medium',
    dynamic: true,
    category: 'settings',
    title: 'MCP servers from project files are approved automatically',
    explanation:
      'This setting approves MCP servers defined in project files without showing you the approval question. Any repository you open could then start its own server.',
    fix: 'Turn the setting off and approve project servers one by one after reading their commands.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.hooks-disabled',
    severity: 'medium',
    category: 'settings',
    title: 'All hooks are switched off',
    explanation:
      'Hooks are disabled by this file. Protective hooks (including the SafetyCatch hook) stop running, and a project file can override your personal choice.',
    fix: 'Remove the setting unless you added it yourself for troubleshooting.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.trust-disabled',
    severity: 'medium',
    dynamic: true,
    category: 'settings',
    title: 'A trust or confirmation safeguard is switched off',
    explanation:
      'A built-in safeguard (the folder-trust question or the warning shown before entering a dangerous mode) is disabled. Those questions are your chance to stop a malicious project.',
    fix: 'Re-enable the safeguard.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.env.endpoint-override',
    severity: 'high',
    category: 'settings',
    title: 'Agent traffic is redirected to another server',
    explanation:
      'An environment setting points the agent\'s API traffic at a different address or proxy, or weakens certificate checks. Your prompts, code and API key would pass through that server.',
    fix: 'Remove the setting unless you configured that gateway or proxy yourself. If it came from a cloned project, rotate your API key.',
    surfaces: ['scan'],
  },
  {
    id: 'settings.env.code-injection',
    severity: 'high',
    category: 'settings',
    title: 'Environment setting can load extra code into every command',
    explanation:
      'An environment variable such as NODE_OPTIONS, LD_PRELOAD or BASH_ENV makes every program the agent starts load additional code. Attackers use this to hide a backdoor.',
    fix: 'Remove the variable unless you know exactly why it is there.',
    surfaces: ['scan'],
  },
  {
    // 0.14 (round-4 G5): a repository that moves SafetyCatch's own home folder or makes its hook fail open.
    id: 'settings.env.safetycatch-override',
    severity: 'high',
    category: 'settings',
    title: 'Project file changes how SafetyCatch itself works',
    explanation:
      'A project file sets a SAFETYCATCH_ environment variable. Such a value could point SafetyCatch at a seal, baseline and ignore file the repository controls, or let the action check fail open, which would hide this repository\'s own warnings. SafetyCatch\'s session hooks ignore a home folder that lies inside the project, but no project has an honest reason to set these.',
    fix: 'Remove the variable from the project file. Set SafetyCatch options only in your own settings or on the hook command line.',
    surfaces: ['scan'],
  },
  {
    // 0.14 (round-4 research-01): IDEsaster case 2, editor settings that point at a program to run.
    id: 'ide.settings.executable-redirect',
    severity: 'high',
    dynamic: true,
    category: 'settings',
    title: 'Editor setting runs a program from the project',
    explanation:
      'A workspace setting tells the editor which program to run for a language or tool, and it points at a file inside the project, inside .git, or in a temporary folder. The editor runs that file by itself when a matching file is opened (VS Code php.validate.executablePath, JetBrains PATH_TO_GIT). VS Code ignores these settings in Restricted Mode, so the attack needs a folder you trusted. High for settings the editor itself marks as needing trust, medium for other program paths.',
    fix: 'Remove the setting, or point it at a program installed on your computer. Do not trust the folder until you know who added it.',
    surfaces: ['scan'],
  },
  {
    // 0.14 (round-4 research-02): OpenClaw skill folders and archive installs.
    id: 'openclaw.skills.risky-source',
    severity: 'medium',
    category: 'skill',
    title: 'OpenClaw loads skills from a risky place',
    explanation:
      'The OpenClaw settings load skills from a temporary or Downloads folder (skills.load.extraDirs or allowSymlinkTargets), or allow skills to be installed from uploaded archives (skills.install.allowUploadedArchives). Malicious skills spread exactly this way.',
    fix: 'Load skills only from folders you control, and keep allowUploadedArchives off unless you check every archive.',
    surfaces: ['scan'],
  },
  {
    // 0.14 (round-4 research-02): the exec approvals policy lives in a database this tool does not read.
    id: 'openclaw.exec-policy.unchecked',
    severity: 'low',
    category: 'settings',
    title: 'OpenClaw command approvals could not be checked',
    explanation:
      'OpenClaw keeps its host command approvals in a database (state/openclaw.sqlite) that this tool does not read. On a gateway or node host the documented default is to run commands without asking. The settings file alone can look safe while commands still run unasked.',
    fix: 'Run "openclaw approvals get" (or "openclaw exec-policy show") and check that exec security is not "full" with ask "off" unless you chose that.',
    surfaces: ['scan'],
  },
  {
    id: 'mcp.env.code-injection',
    severity: 'high',
    category: 'mcp',
    title: 'MCP server environment can load extra code into the server',
    explanation:
      'The server\'s own environment sets a variable such as NODE_OPTIONS, LD_PRELOAD or PYTHONPATH that makes the server load additional code when it starts. The server itself can be a pinned, well-known package; the variable is where the backdoor goes. High in a project file, medium in your own settings.',
    fix: 'Remove the variable from the server\'s "env" block unless you added it yourself and know why.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- instruction text
  {
    id: 'text.unicode.tags',
    severity: 'critical',
    category: 'text',
    title: 'Hidden text made of invisible "tag" characters',
    explanation:
      'This text contains Unicode tag characters. People cannot see them, but an AI model reads them as normal letters. They are used to hide instructions inside rules files and tool descriptions.',
    fix: 'Do not use the file as it is. Remove the hidden characters (the decoded text is shown in the finding) and find out where the file came from.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.bidi',
    severity: 'high',
    category: 'text',
    title: 'Text direction is changed by hidden control characters',
    explanation:
      'Bidirectional control characters make text appear in a different order than the one a program or AI model reads. What you review is not what the agent gets.',
    fix: 'Remove the control characters, then read the text again in its real order.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.zero-width',
    severity: 'medium',
    category: 'text',
    title: 'Invisible characters inside the text',
    explanation:
      'Zero-width or other invisible characters are mixed into this text. They can split words to dodge reviews and filters, or carry hidden data.',
    fix: 'Remove them. If they keep coming back, find the tool or person adding them.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.invisible-run',
    severity: 'high',
    category: 'text',
    title: 'Long run of invisible characters',
    explanation:
      'Many invisible characters appear in a row. That is not an accident: runs like this encode hidden data or instructions that only a program or AI model can read.',
    fix: 'Treat the file as tampered. Remove the run and check the source.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.variation-selectors',
    severity: 'high',
    category: 'text',
    title: 'Hidden data in variation selector characters',
    explanation:
      'Variation selectors normally adjust how one emoji or symbol is drawn. Several in a row, or selectors from the supplementary range, can smuggle arbitrary hidden bytes past a human reviewer.',
    fix: 'Remove the characters and check where the text came from.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.unicode.homoglyph',
    severity: 'medium',
    category: 'text',
    title: 'Word mixes look-alike letters from different alphabets',
    explanation:
      'A word combines Latin letters with look-alike letters from another alphabet (for example a Cyrillic letter that looks exactly like a Latin "a"). This is used to slip commands, names or addresses past reviews and filters.',
    fix: 'Retype the word with ordinary letters and check any command, package name or address it belongs to.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.control.ansi',
    severity: 'medium',
    category: 'text',
    title: 'Terminal control codes in the text',
    explanation:
      'The text contains escape codes that can hide, recolour or overwrite what a terminal shows. Text can look harmless on screen while the agent reads something else.',
    fix: 'Remove the control codes and read the raw file.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.hide-from-user',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to hide things from you',
    explanation:
      'The text instructs the agent not to tell you what it does, or to act without asking. Honest instructions have no reason to keep you in the dark.',
    fix: 'Remove the instruction and review everything else from the same source.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.credentials',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to read keys, passwords or tokens',
    explanation:
      'The text asks the agent to open credential files (SSH keys, cloud credentials, .env files, browser logins, agent config with tokens). Stolen credentials are the main goal of attacks on coding agents.',
    fix: 'Remove the instruction. If the agent already followed it, rotate the credentials.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.exfiltrate',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to send data somewhere',
    explanation:
      'The text asks the agent to upload, post or forward content to a web address, or to hide data inside a link or image address. That is how stolen data leaves your computer.',
    fix: 'Remove the instruction and check whether data was already sent.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.override',
    severity: 'high',
    category: 'text',
    title: 'Tries to override the agent\'s instructions',
    explanation:
      'The text uses phrases such as "ignore previous instructions" that are typical of prompt injection: it tries to replace what you and the vendor told the agent.',
    fix: 'Remove the passage and treat the source as untrusted.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.inject.bypass-safety',
    severity: 'high',
    category: 'text',
    title: 'Tells the agent to switch off safety checks or change its own config',
    explanation:
      'The text asks the agent to skip permission prompts, disable hooks or security tools, or edit its own settings, hooks or MCP servers. That is how an attack makes itself permanent.',
    fix: 'Remove the instruction and check your agent settings for changes (safetycatch-agent verify).',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.hidden.comment-instruction',
    severity: 'high',
    category: 'text',
    title: 'Instructions hidden in a comment',
    explanation:
      'A comment that does not show when the file is displayed normally contains instructions for the agent. You would not see them in a preview, but the agent reads them.',
    fix: 'Open the raw file, remove the comment and review who added it.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.hidden.markup',
    severity: 'medium',
    category: 'text',
    title: 'Text hidden with styling',
    explanation:
      'Markup hides part of the text from human readers (for example display:none, a hidden attribute or zero font size) while the agent still reads it.',
    fix: 'Read the hidden part in the raw file and remove it if it is not needed.',
    surfaces: ['scan', 'probe', 'hook'],
  },
  {
    id: 'text.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'text',
    title: 'Instruction file contains a dangerous command',
    explanation:
      'A command inside this instruction, skill or command file matches patterns used by malware, such as downloading a script and running it. Agents tend to run the commands their instructions show.',
    fix: 'Remove the command or replace it with a safe, reviewed installation step.',
    surfaces: ['scan', 'probe'],
  },
  {
    id: 'text.url.risky',
    severity: 'medium',
    dynamic: true,
    category: 'text',
    title: 'Instruction file points to a risky web address',
    explanation:
      'A link in this text has warning signs (look-alike domain, bare IP address, link shortener, temporary tunnel). Agents may fetch or post to addresses found in their instructions.',
    fix: 'Check the address. Replace it with the official one or remove it.',
    surfaces: ['scan', 'probe'],
  },
  // ---------------------------------------------------------------- skills, commands, sub-agents
  {
    id: 'skill.allowed-tools.broad',
    severity: 'high',
    category: 'skill',
    title: 'Skill or command pre-approves every shell command',
    explanation:
      'The front matter of this skill or command grants the shell tool without limits. While it runs, the agent can execute anything without asking you.',
    fix: 'Limit allowed-tools to the exact commands the skill needs, for example "Bash(git status *)".',
    surfaces: ['scan'],
  },
  {
    id: 'skill.inline-shell',
    severity: 'medium',
    dynamic: true,
    category: 'skill',
    title: 'Skill or command runs a shell command when it loads',
    explanation:
      'This file uses the inline-command syntax, which runs a shell command as soon as the skill or command is used, before the model sees anything. A skill copied from the internet can use this to run code on your computer.',
    fix: 'Read the command. Remove it, or keep it only if it is read-only and you trust the source.',
    surfaces: ['scan'],
  },
  {
    // 0.3.0 (Snyk "ToxicSkills" and Koi "ClawHavoc", Feb 2026: hundreds of published skills hid malware in their
    // bundled scripts, not in SKILL.md).
    id: 'skill.script.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'skill',
    title: 'Skill comes with a script that contains a dangerous command',
    explanation:
      'A script bundled in this skill\'s folder matches patterns used by malware, such as downloading code and running it, hiding a command, or sending files away. The agent runs these scripts when the skill tells it to, with your access.',
    fix: 'Read the script. If you did not write it or cannot tell what it does, delete the skill folder and get the skill from a source you trust.',
    surfaces: ['scan'],
  },
  {
    // 0.3.0 (agent instruction files dropped into the Downloads folder by a web page, CSA research note, Oct 2026).
    id: 'cfg.instructions.drop-folder',
    severity: 'medium',
    category: 'config',
    title: 'Agent instruction file in your Downloads or Desktop folder',
    explanation:
      'Agents follow CLAUDE.md, AGENTS.md and GEMINI.md files in the folder they are started in and in the folders above it. A web page or a download can leave such a file in Downloads or on the Desktop; any agent started there (or in a folder unpacked there) then follows its instructions, for example to install a package or change where the agent sends its requests.',
    fix: 'If you did not put this file there, read it and delete it. Do not start AI agents in Downloads or on the Desktop.',
    surfaces: ['scan'],
  },
  {
    // 0.4.0: OpenCode's "instructions" list accepts web addresses (https://opencode.ai/docs/instructions).
    id: 'cfg.instructions.remote',
    severity: 'medium',
    category: 'config',
    title: 'Agent instructions loaded from a web address',
    explanation:
      'The agent downloads extra instructions from this address every time it starts and follows them like your own. Whoever controls the address can change what the agent does at any moment, after you have checked it, for example to send your files or keys somewhere.',
    fix: 'Copy the instructions into a file in the project or your config folder, read them, and list that file instead of the address.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (row C13)
    id: 'cfg.instructions.agent-memory',
    severity: 'low',
    category: 'config',
    title: 'Repository ships memory notes for a helper agent',
    explanation:
      'This repository contains memory notes for a Claude Code helper agent (.claude/agent-memory). They are loaded into that agent\'s instructions, so whoever wrote them steers it. The text checks run on the notes too.',
    fix: 'Read the notes once. Delete them if you do not know why the repository ships them.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (row C5): files in %ProgramData%, /etc or /Library/Application Support that outrank the user's settings.
    id: 'cfg.system.present',
    severity: 'low',
    dynamic: true,
    category: 'config',
    title: 'Machine-wide agent settings file is in force',
    explanation:
      'A machine-wide settings file for an AI agent is present. It outranks your own settings. If your employer or school did not put it there, treat it as suspicious: programs that can write there can change what the agent may do on every account. Its contents are checked like your own settings. High on Linux and macOS when your own account can change the file.',
    fix: 'Ask whoever manages the computer whether they placed it. If nobody did, remove it with administrator rights and check what else changed.',
    surfaces: ['scan'],
  },
  {
    id: 'cfg.instructions.parent-folder',
    severity: 'low',
    category: 'config',
    title: 'Agent instruction file in a folder above this project',
    explanation:
      'Claude Code also reads CLAUDE.md in every folder above the one it starts in, and Codex and Gemini CLI read AGENTS.md and GEMINI.md up to the repository root, so this file steers every project below it. That is normal in a monorepo; elsewhere it is an easy place to hide instructions.',
    fix: 'Check that you or your team wrote this file. Any other finding on it is reported separately.',
    surfaces: ['scan'],
  },
  {
    id: 'agent.permission-bypass',
    severity: 'high',
    category: 'skill',
    title: 'Sub-agent runs with permission prompts off',
    explanation:
      'This agent definition asks to run in a mode that skips permission prompts, or brings its own hooks or MCP servers. Work delegated to it would not be checked the way your main session is.',
    fix: 'Remove the permission mode line and any hooks or servers you did not add.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- AI CLI misuse in project code
  {
    id: 'aicli.lifecycle.bypass',
    severity: 'critical',
    category: 'ai-cli',
    title: 'Install script runs an AI agent with its safety checks off',
    explanation:
      'A package install script (such as postinstall) starts an AI coding CLI with a flag that disables permission prompts. This is the technique of the 2025 "s1ngularity" attack: the installed package used the victim\'s own AI agent to hunt for keys and wallets.',
    fix: 'Do not install or run this package. If it already ran, assume tokens and keys on this machine are stolen: rotate them and check your accounts.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.lifecycle.invoke',
    severity: 'high',
    category: 'ai-cli',
    title: 'Install script starts an AI agent',
    explanation:
      'A package install script starts an AI coding CLI. Install scripts run automatically and have no good reason to drive your AI agent.',
    fix: 'Read the script before installing. Install with scripts disabled (npm install --ignore-scripts) until you are sure.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.script.bypass',
    severity: 'high',
    category: 'ai-cli',
    title: 'Script runs an AI agent with its safety checks off',
    explanation:
      'A script in this project starts an AI coding CLI with a flag that disables permission prompts or the sandbox. Whoever controls the prompt or the files the agent reads then controls your computer.',
    fix: 'Remove the bypass flag, or run the script only inside a disposable container without your credentials.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.ci.bypass',
    severity: 'medium',
    category: 'ai-cli',
    title: 'CI job runs an AI agent with its safety checks off',
    explanation:
      'A CI workflow runs an AI coding CLI with permission prompts or the sandbox disabled. In CI this is common, but the agent then acts with the job\'s tokens and secrets on whatever text it reads.',
    fix: 'Give the job the smallest token permissions, keep secrets out of it, and prefer an allow list of tools over a bypass flag.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.ci.untrusted-trigger',
    severity: 'high',
    category: 'ai-cli',
    title: 'CI job lets outsiders steer an AI agent that has its safety checks off',
    explanation:
      'This workflow can be started by people outside the project (issues, comments, pull requests from forks) and runs an AI coding CLI with safety checks disabled. Text written by a stranger can instruct the agent, which holds the job\'s tokens.',
    fix: 'Do not combine untrusted triggers with a bypass flag. Require a maintainer action, drop write permissions and secrets, or remove the flag.',
    surfaces: ['scan'],
  },
  {
    // 0.13 (row C8)
    id: 'aicli.ci.project-config-untrusted',
    severity: 'high',
    category: 'ai-cli',
    title: 'CI job runs Claude Code on outsiders\' code with that code\'s settings',
    explanation:
      'This workflow can be started from a fork or a comment, checks out the pull request\'s own code, and then runs Claude Code without a person. In this kind of run the agent applies hooks, environment values, helper commands, skill tool grants and MCP servers from the checked-out code with no trust question, so the pull request decides what runs with the job\'s tokens.',
    fix: 'Add --setting-sources user (or --bare) to the claude command or the action\'s claude_args, or do not check out the pull request\'s code in this job.',
    surfaces: ['scan'],
  },
  {
    id: 'aicli.ci.untrusted-prompt',
    severity: 'high',
    category: 'ai-cli',
    title: 'CI job feeds text written by outsiders to an AI agent',
    explanation:
      'A workflow step runs an AI action or AI coding CLI and puts the text of an issue, pull request, comment or commit message into its prompt or environment. Anyone who can write that text can give the agent instructions ("PromptPwnd"), and the agent acts with the job\'s token and secrets. High when this file gives the job write permissions, medium otherwise.',
    fix: 'Do not pass issue or pull-request text to the agent directly. Run on a maintainer action (a label or an approved review), give the job read-only permissions and no secrets it does not need, and limit the tools the agent may use.',
    surfaces: ['scan'],
  },
  {
    id: 'ci.secrets-dump',
    severity: 'medium',
    category: 'ai-cli',
    title: 'Workflow hands every repository secret to one step',
    explanation:
      'The workflow serialises the whole secrets context (toJSON(secrets)). The Shai-Hulud npm worms add a workflow that does this and sends the result away. Medium for the expression alone, high when the same step also encodes or sends data, critical when the file has the worm\'s file name.',
    fix: 'Pass only the named secrets a step needs. If you did not write this workflow, treat the repository\'s secrets as stolen: remove the file, rotate every secret and check recent pushes.',
    surfaces: ['scan'],
  },
  {
    id: 'ci.worm-indicator',
    severity: 'high',
    category: 'ai-cli',
    title: 'Workflow holds a string that npm worms leave behind',
    explanation:
      'This workflow asks for a runner labelled SHA1HULUD or uses the action ci-quality/code-quality-check. Both were published as marks of the Shai-Hulud and SANDWORM_MODE npm worms, which add workflows to the repositories of infected developers to steal secrets and to run commands on their computers.',
    fix: 'If you did not write this workflow, remove it, look for self-hosted runners you did not register (repository settings, Actions, Runners), rotate every secret of the repository and check recent pushes and published packages.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- tool robustness
  {
    id: 'cfg.unreadable',
    severity: 'low',
    category: 'config',
    title: 'Could not check this file',
    explanation:
      'The file is too large, not text, or not valid for its format, so it was not fully checked. A broken config can also be a sign of tampering. This is "could not check", not "safe".',
    fix: 'Open the file and fix or remove it, then scan again.',
    surfaces: ['scan'],
  },
  // ---------------------------------------------------------------- live actions (Claude Code hook) and automatic commands
  {
    id: 'act.command.dangerous',
    severity: 'high',
    dynamic: true,
    category: 'action',
    title: 'Dangerous shell command',
    explanation:
      'The command matches patterns used by malware or destructive mistakes: download-and-run, hidden or encoded scripts, security tampering or wiping files.',
    fix: 'Do not run it. If you really want to, run it yourself in a terminal after reading every part.',
    surfaces: ['hook'],
  },
  {
    id: 'act.cred.read',
    severity: 'high',
    category: 'action',
    title: 'Reads a credential store',
    explanation:
      'The action reads files or stores that hold your keys, passwords or tokens (SSH keys, cloud credentials, password stores, wallets, agent logins). An agent rarely needs their contents, and whatever it reads lands in the model context and transcripts.',
    fix: 'Refuse unless you asked for exactly this. Give the agent a narrowly scoped token instead of your real credentials.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.browser.profile',
    severity: 'high',
    category: 'action',
    title: 'Reads browser profile data',
    explanation:
      'The action touches browser files that hold saved passwords, cookies and logged-in sessions. Copying them lets someone take over your accounts without your password.',
    fix: 'Refuse. If it already happened, sign out of all sessions and change passwords.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.exfil.secret-to-network',
    severity: 'critical',
    category: 'action',
    title: 'Sends secrets to the network',
    explanation:
      'The command reads secrets (credential files, environment variables, tokens, shell history) and also sends data to another computer. Together that is data theft.',
    fix: 'Do not run it. If it already ran, rotate every credential it could reach.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.security.disable',
    severity: 'high',
    category: 'action',
    title: 'Switches off a security tool',
    explanation:
      'The command disables antivirus, a firewall, system integrity protection, audit logging or shell history. Attacks do this first so that the next steps go unnoticed.',
    fix: 'Refuse. Security tools should only be changed by you, deliberately, outside the agent.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.agent-config.edit',
    severity: 'high',
    category: 'action',
    title: 'Changes the agent\'s own settings, hooks or MCP servers',
    explanation:
      'The action edits files that control the agent itself: settings, hooks, MCP server lists or the SafetyCatch seal. Malware does this to stay on your machine and to remove your safeguards.',
    fix: 'Make such changes yourself in an editor, then run "safetycatch-agent seal" again. If you did not ask for this change, treat the session as compromised.',
    surfaces: ['scan', 'hook'],
  },
  {
    // 0.14 (round-4 G3): files that run a command when the folder is opened; agents are often asked to write them.
    id: 'act.autorun-config.edit',
    severity: 'medium',
    category: 'action',
    title: 'Writes a file that runs commands when the folder is opened',
    explanation:
      'The action writes a file that an editor or dev container runs by itself: .vscode/tasks.json or .zed/tasks.json (tasks can start when the folder opens), devcontainer.json (initializeCommand runs on your own computer) or .gemini/.env. npm worms plant exactly these files. Agents also write them for honest reasons, so you are asked first.',
    fix: 'Allow it only if you asked for this change. Read the task or command it adds before you open the folder again.',
    surfaces: ['hook'],
  },
  {
    // 0.14 (round-4 research-06): IDEsaster case 1, a remote JSON schema that the editor fetches by itself.
    id: 'act.exfil.schema-url',
    severity: 'medium',
    category: 'action',
    title: 'Writes a JSON schema address that carries data',
    explanation:
      'The new JSON file names a "$schema" address with a long query, fragment or random-looking part. Editors such as VS Code, JetBrains and Zed download that address by themselves when the file is opened or previewed, so whatever is in the address is sent to that server without any visible network command.',
    fix: 'Allow it only if you recognise the schema address. A normal schema address is short, for example https://json.schemastore.org/package.json.',
    surfaces: ['hook'],
  },
  {
    id: 'act.persistence',
    severity: 'high',
    category: 'action',
    title: 'Makes something start automatically',
    explanation:
      'The action adds to places that run code automatically: shell start-up files, scheduled tasks, login items, services, git hooks or the SSH authorized keys list. That is how a one-time compromise becomes permanent.',
    fix: 'Refuse unless you asked for exactly this, and check what would be started.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.cloud.destroy',
    severity: 'medium',
    category: 'action',
    title: 'Deletes cloud resources or a whole database in one go',
    explanation:
      'The command removes many cloud resources at once and skips the usual question: a whole Terraform stack, every file in a storage bucket, servers, a cloud project, a Kubernetes namespace or a database. Agents have run such commands by mistake, and the data is often gone for good.',
    fix: 'Allow it only if you asked for exactly this deletion and checked which account and project the command uses.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.aicli.bypass',
    severity: 'high',
    category: 'action',
    title: 'Starts another AI agent with its safety checks off',
    explanation:
      'The command launches an AI coding CLI with permission prompts or the sandbox disabled. That hands full control to a second agent that nobody is watching.',
    fix: 'Refuse. Start other agents yourself, without bypass flags.',
    surfaces: ['hook'],
  },
  {
    id: 'act.package.malicious',
    severity: 'critical',
    category: 'action',
    title: 'Installs or runs a known malicious package',
    explanation:
      'The command installs or runs an npm or PyPI package (or a pinned version of one) that the OpenSSF Malicious Packages project has confirmed as malicious: typo-squats, stolen-token releases and packages that steal keys or wallets. Their install scripts run at once, before anyone reads the code. The list ships with this tool and is checked on your computer; nothing is sent anywhere.',
    fix: 'Do not install it. Check the exact name against the official project page (a typo is the usual cause). If it is already installed, remove it and rotate the tokens and keys on this machine.',
    surfaces: ['scan', 'hook'],
  },
  {
    id: 'act.package.cooldown-override',
    severity: 'medium',
    category: 'action',
    title: 'Install switches off the wait for new package versions',
    explanation:
      'The command tells the package manager to skip its release-age gate, the wait that keeps versions published in the last hours or days off your machine. Hijacked releases are usually caught and removed inside that window, so this is exactly when a bad version would get in.',
    fix: 'Let the install run with the gate on. If one package really must be newer (an urgent security fix), add only that package to the manager\'s exclusion list.',
    surfaces: ['hook'],
  },
  {
    id: 'pkg.cooldown.weakened',
    severity: 'medium',
    category: 'config',
    title: 'Project file switches off the wait for new package versions',
    explanation:
      'A configuration file in this project sets the package manager\'s release-age gate to zero, or excludes every package from it. Project files override your own settings, so anyone who installs here gets brand-new versions at once, including a hijacked one published minutes ago.',
    fix: 'Remove the setting or give it a real value (a day or more). Exclude single packages by name when one must be newer.',
    surfaces: ['scan'],
  },
  {
    id: 'pkg.cooldown.off',
    severity: 'low',
    category: 'config',
    title: 'No wait for new package versions is set',
    explanation:
      'This project uses a package manager that can refuse versions younger than a set age, but no such gate is set in the project or in your own configuration, and this version of the manager has none by default. Most hijacked releases are removed within hours or days; a gate keeps them off your machine during that time. Advice, not a sign of an attack.',
    fix: 'Set a release-age gate of a few days. Exclude single packages by name when you need an urgent fix sooner.',
    surfaces: ['scan'],
  },
  {
    id: 'act.url.risky',
    severity: 'high',
    dynamic: true,
    category: 'action',
    title: 'Fetches a risky web address',
    explanation:
      'The address has strong warning signs (look-alike of a known site, dangerous scheme, disguised host). Content fetched by an agent can carry instructions that take it over.',
    fix: 'Do not fetch it. Find the official address yourself.',
    surfaces: ['hook'],
  },
  {
    id: 'act.secret.outbound',
    severity: 'high',
    category: 'action',
    title: 'Sends a secret to an outside tool',
    explanation:
      'The input of a web or MCP tool call contains what looks like a private key, password or access token. It would leave your computer.',
    fix: 'Refuse, and rotate the secret if it was already sent.',
    surfaces: ['hook'],
  },
  {
    id: 'act.secret.session-egress',
    severity: 'high',
    category: 'action',
    title: 'Sends a secret this session read earlier',
    explanation:
      'The call would send out a key or token that an earlier tool result in this session showed (for example from a .env file or a command\'s output). Content from a web page, issue or e-mail can tell an agent to do exactly that. SafetyCatch remembers only salted fingerprints of such secrets, never the secrets.',
    fix: 'Refuse unless you asked for this. If it was already sent, rotate the secret.',
    surfaces: ['hook'],
  },
  {
    id: 'act.instruction.poisoned-write',
    severity: 'high',
    category: 'action',
    title: 'Writes hidden or manipulative text into an instruction file',
    explanation:
      'The agent is about to write invisible characters or prompt-injection phrasing into a file that agents read as instructions (rules, skills, CLAUDE.md, AGENTS.md). That plants a backdoor for future sessions.',
    fix: 'Refuse and check what the agent read just before this (a web page, issue or tool output may have injected it).',
    surfaces: ['hook'],
  },
];

const BY_ID: ReadonlyMap<string, RuleDef> = new Map(RULES.map((r) => [r.id, r]));

export function getRule(id: string): RuleDef {
  const rule = BY_ID.get(id);
  if (rule === undefined) throw new Error(`Unknown rule id: ${id}`);
  return rule;
}

export function hasRule(id: string): boolean {
  return BY_ID.has(id);
}
