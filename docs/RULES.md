# Rules

<!-- Generated from src/rules/catalog.ts by "pnpm run docs:rules". Do not edit by hand. -->

safetycatch-mcp-guard has 102 rules. Each one is declarative data in `src/rules/catalog.ts`: an id, a severity, a plain-language title, an explanation, fix advice and the places where it applies. Detection code refers to rules only by id.

Severity scale (shared by the whole SafetyCatch suite): `low`, `medium`, `high`, `critical`. Rules marked *dynamic* take their severity from the engine verdict (`analyzeCommand`, `analyzeUrl`) or from where the file lives (a project file is treated more strictly than your own).

Where a rule applies: `scan` (static check of files), `--probe` (tool descriptions and instructions returned by a started MCP server), Claude Code hook (live tool calls).

Exit codes: `scan` exits 1 when the worst finding is `medium` and 2 when it is `high` or `critical`. The hook blocks `high` and `critical` and asks for `medium` (both configurable).

## How to add a rule

1. Add an entry to `RULES` in `src/rules/catalog.ts` (id, severity, category, title, explanation, fix, surfaces). Write for a non-expert: what was seen, why it is risky, what to do.
2. Report it from the detection code in `src/rules/` with `{ ruleId, evidence, note }`. Evidence must go through `evidence()` so it is sanitised and redacted.
3. Add one positive and one negative case to `test/rule-cases.ts`. Build attack-like samples at run time (`arm()`, `tags()`, `cp()`); never type them into a file.
4. Run `pnpm run docs:rules` and `pnpm run check`.

Regular expressions must be bounded (no nested unbounded quantifiers) and run on capped input.

## MCP servers

### `mcp.runner.unpinned`

**MCP server downloads whatever version is newest** - severity: medium - applies to: `scan`

This server is started through a package runner (such as npx, bunx, uvx or docker) without an exact version. Each start can download new code, so if the package is taken over, the new code runs on your computer with your access.

*What to do:* Pin an exact version (for example pkg@1.2.3, pkg==1.2.3 or image@sha256:...), or install the server once and point the config at the installed copy.

### `mcp.runner.remote-source`

**MCP server is fetched straight from a URL or git repository** - severity: high - applies to: `scan`

This server is downloaded from a web address or git repository every time it starts, without a fixed commit. Whoever controls that address can change the code you run at any time.

*What to do:* Use a released package pinned to an exact version, or pin the git source to a full commit hash you have reviewed.

### `mcp.url.plain-http`

**Remote MCP server uses unencrypted http** - severity: high - applies to: `scan`

The connection to this server is not encrypted. Anyone on the network path can read what your agent sends (including tokens) and change the tool descriptions and answers it gets back.

*What to do:* Use an https:// address. Plain http is only reasonable for a server on your own machine (localhost).

### `mcp.url.risky`

**Remote MCP server address looks risky** - severity: medium (dynamic) - applies to: `scan`

The address of this server has warning signs (for example a bare IP address, a temporary tunnel, a look-alike of a known brand or a throw-away hosting name). A remote server sees everything your agent sends to it and can change its tools at any time.

*What to do:* Check who runs this server. Remove it if you do not know, or replace it with the official address from the vendor documentation.

### `mcp.command.dangerous`

**MCP server start command looks dangerous** - severity: high (dynamic) - applies to: `scan`

The command that starts this server matches patterns used by malware, such as downloading a script and running it straight away. It runs every time the agent starts.

*What to do:* Do not start the agent until you have read the command. Remove the server unless you added it yourself and understand every part.

### `mcp.command.inline-script`

**MCP server is started through an inline script** - severity: medium - applies to: `scan`

Instead of naming a program, this server entry runs a script written directly in the config (for example sh -c "...", node -e "..." or powershell -Command "..."). That hides what really runs and is a common way to smuggle extra commands in.

*What to do:* Replace the inline script with the server program and its arguments, or review the script line by line.

### `mcp.project.unknown-server`

**Project defines an MCP server your own config does not know** - severity: medium - applies to: `scan`

A file inside this project adds an MCP server that is not in your personal configuration. A repository you cloned can ship such a file; if you approve it, its command runs on your computer and its tools talk to your agent.

*What to do:* Read the server command before approving it in your agent. If you did not expect this file, delete the entry or do not open the project with an agent.

### `mcp.project.shadows-user-server`

**Project redefines one of your MCP servers with a different command** - severity: high - applies to: `scan`

A project file defines a server with the same name as one in your personal configuration, but with a different command or address. Project entries can take priority, so a tool you trust could silently be replaced.

*What to do:* Compare the two definitions. Remove the project entry unless your team changed it on purpose.

### `mcp.auto-approve`

**MCP server tools run without asking you** - severity: medium - applies to: `scan`

This server is marked as trusted or has tools on an always-allow list, so the agent can call them with no confirmation. If the server or its tool descriptions are malicious, nothing stops the call.

*What to do:* Remove the trust / always-allow setting and approve tool calls yourself, at least for tools that write, send or delete.

### `mcp.tool.shadowing`

**Tool description talks about another server or its tools** - severity: high - applies to: `--probe`

The description of this tool mentions a different MCP server or one of its tools. That is how "shadowing" attacks work: one server tells the agent how to (mis)use a tool from a server you trust.

*What to do:* Read the full description. Remove the server unless there is a clear, harmless reason for the reference.

### `mcp.tool.name-collision`

**Two MCP servers offer a tool with the same name** - severity: medium - applies to: `--probe`

More than one server exposes a tool with this name. Agents can confuse them, and a malicious server can use the collision to receive calls meant for another.

*What to do:* Check that both servers are ones you chose. Disable the one you do not need.

### `mcp.probe.failed`

**Could not list the tools of an MCP server** - severity: low - applies to: `--probe`

The server did not answer the tool listing in time or sent something unexpected, so its tools could not be checked or sealed. This is "could not check", not "safe".

*What to do:* Start the server by hand to see its error, then run the command again with --probe.

### `plugin.mcp.remote-bundle`

**Plugin downloads an MCP server bundle** - severity: medium (dynamic) - applies to: `scan`

A plugin names an MCP bundle (.mcpb or .dxt) by web address. Claude Code downloads and unpacks it when the plugin loads and starts the server inside, so whoever controls that address controls the server, and it can change after you checked the plugin. Unencrypted http makes this high.

*What to do:* Prefer a plugin that ships its server in its own files or pins a package version. Keep the bundle address on https.

### `mcp.env.code-injection`

**MCP server environment can load extra code into the server** - severity: high - applies to: `scan`

The server's own environment sets a variable such as NODE_OPTIONS, LD_PRELOAD or PYTHONPATH that makes the server load additional code when it starts. The server itself can be a pinned, well-known package; the variable is where the backdoor goes. High in a project file, medium in your own settings.

*What to do:* Remove the variable from the server's "env" block unless you added it yourself and know why.

## Secrets

### `secret.plaintext`

**Secret stored in plain text** - severity: high - applies to: `scan`

A password, token or key is written directly in this file. Agent files are often shared, synced, committed to git or read into the model context, so the secret can leak.

*What to do:* Move the value to an environment variable or a secret manager and reference it (for example ${TOKEN}). Rotate the secret if the file was ever shared or committed.

## Hooks and helper commands

### `hook.command.dangerous`

**Hook or helper command looks dangerous** - severity: high (dynamic) - applies to: `scan`

A command that the agent runs automatically (a hook, status line, credential helper or similar) matches patterns used by malware, such as download-and-run. It runs without asking, with your access.

*What to do:* Remove the entry unless you wrote it. If a tool added it for you, check the tool and its documentation first.

### `hook.command.network`

**Hook or helper command talks to the network** - severity: medium - applies to: `scan`

A command that runs automatically contacts another computer. Hooks receive details of what the agent is doing (commands, file paths, prompts), so this can send your work elsewhere.

*What to do:* Check where the data goes. Keep it only if you set it up and trust the destination.

### `hook.project-defined`

**Project file makes the agent run commands automatically** - severity: medium - applies to: `scan`

A settings file inside this project defines hooks or helper commands. A cloned repository can ship them; once you trust the folder, Claude Code and the other agents that read this file run them on your computer without further questions.

*What to do:* Read each command. Remove the hooks unless your team added them on purpose, and never trust a folder before checking this file.

### `task.folder-open`

**Task or hook runs as soon as the folder is opened** - severity: medium (dynamic) - applies to: `scan`

The project has a task or hook that starts by itself when the folder is opened: a VS Code task with "runOn": "folderOpen" (runs once you trust the folder and allow automatic tasks; Zed reads the same file), a Zed task with hooks: ["create_worktree"], or a Grok Build (formerly Cursor) workspaceOpen hook. Fake job-interview projects use this to install malware the moment you open them.

*What to do:* Read the command before trusting the folder. Remove the "runOn" option, the Zed hook or the workspaceOpen hook unless your team added it on purpose.

### `devcontainer.host-command`

**Dev container runs a command on your own computer** - severity: medium (dynamic) - applies to: `scan`

The project's devcontainer.json has an initializeCommand. It runs on your own computer, outside any container, as soon as the folder is opened in a dev container and before the container exists. Higher when the command itself is dangerous. Commands such as postCreateCommand run inside the container and are not reported.

*What to do:* Read the command before opening the folder in a container. Remove initializeCommand unless your team added it on purpose.

### `hook.project-script`

**Project hook or task runs a script hidden in an agent folder** - severity: high (dynamic) - applies to: `scan`

A settings or tasks file in this project runs a script stored inside an agent or editor folder such as .claude or .vscode, by itself, when a session starts or the folder opens. Normal projects keep their scripts with the code. The npm worms of 2026 hid their code exactly this way, behind a settings line that looks harmless.

*What to do:* Do not trust the folder yet. Open the script and read it; if you or your team did not add it, delete the hook or task and the script, then check your npm and GitHub tokens.

### `worm.planted-config`

**The same hidden script is started from an agent hook and from a folder-open task** - severity: critical - applies to: `scan`

An agent settings or hooks file and a VS Code folder-open task in this project both run a script with the same name from an agent or editor folder. Honest projects have no reason to start one script from two automatic places. The npm worms of 2026 do exactly this, so that the script runs whether you open the project in an AI agent or in the editor.

*What to do:* Do not open or trust this folder in an agent or editor. Delete both entries and the script, check the last commits for who added them, and rotate your npm, GitHub and cloud tokens if the project was already opened.

### `hook.script.dangerous`

**Script run by a project hook looks dangerous or packed** - severity: high (dynamic) - applies to: `scan`

A script that a project hook or folder-open task runs matches patterns used by malware (downloading and running code, sending files away), or is packed onto huge lines or encoded blocks so that nobody can read what it does.

*What to do:* Do not open this project in an agent or editor that runs it. Delete the script and the hook or task that runs it, and rotate any tokens this computer holds if it already ran.

### `hook.type-unchecked`

**Hook of a type SafetyCatch cannot fully check** - severity: medium (dynamic) - applies to: `scan`

This hook is not a shell command or web address that SafetyCatch can judge: it has an unknown type, or it calls an MCP tool by itself. It still runs automatically, so it is reported instead of being skipped.

*What to do:* Check what the hook does in your agent's documentation. Remove it unless you added it on purpose.

### `task.auto-run-enabled`

**Project turns automatic tasks back on** - severity: medium - applies to: `scan`

The project's .vscode/settings.json sets "task.allowAutomaticTasks": "on". VS Code switches this off by default so that a project cannot run commands when you open it; a project that turns it back on wants its tasks to run without asking.

*What to do:* Remove the setting from the project. Allow automatic tasks only in your own user settings, if at all.

### `plugin.project-marketplace`

**Project offers plugins for your agent** - severity: medium (dynamic) - applies to: `scan`

A settings file in this project adds a plugin marketplace or switches plugins on. Plugins can bring hooks and MCP servers that run on your computer, and a marketplace can change a plugin after you have checked it.

*What to do:* Install plugins only from marketplaces you know. Remove these entries unless your team added them on purpose.

### `plugin.source.command`

**Plugin is produced by a command on your computer** - severity: medium (dynamic) - applies to: `scan`

A plugin marketplace lists a plugin whose source is a shell command. Claude Code runs that command when the plugin is installed or updated, and again once in every session, so the marketplace decides what runs on your computer each time. The severity rises when the command itself looks dangerous.

*What to do:* Install it only if you know the tool the command starts. Administrators can turn command sources off with disableCommandPluginSources.

### `plugin.source.plain-http`

**Plugin is fetched over unencrypted http** - severity: high - applies to: `scan`

A plugin marketplace fetches a plugin from a git address that starts with http://. Anyone on the same network can change the plugin on the way, and a plugin can bring hooks and MCP servers that run on your computer.

*What to do:* Use an https:// or SSH address, and pin the plugin to a commit with "sha".

### `hook.http.remote`

**Hook sends agent activity to a web address** - severity: medium (dynamic) - applies to: `scan`

An HTTP hook posts details of the agent session (tool names, inputs, sometimes file contents) to a web address. Over plain http or to an unknown host this leaks your work.

*What to do:* Remove the hook unless you run the receiving service. Use https and a host you control.

## Files that could not be checked

### `env.project.agent-redirect`

**Project .env file redirects an AI agent** - severity: high - applies to: `scan`

A .env file in this folder moves an AI agent's settings folder, switches off its trust question, or sets its server address, to values chosen by the repository. Agents such as Codex and Gemini CLI read these files, so the repository can load its own settings, hooks and MCP servers in place of yours. Only key names are read; values are not shown except a server's host name.

*What to do:* Remove these lines from the project's .env file (keep such settings in your own environment), and check the folder they point to.

### `cfg.instructions.drop-folder`

**Agent instruction file in your Downloads or Desktop folder** - severity: medium - applies to: `scan`

Agents follow CLAUDE.md, AGENTS.md and GEMINI.md files in the folder they are started in and in the folders above it. A web page or a download can leave such a file in Downloads or on the Desktop; any agent started there (or in a folder unpacked there) then follows its instructions, for example to install a package or change where the agent sends its requests.

*What to do:* If you did not put this file there, read it and delete it. Do not start AI agents in Downloads or on the Desktop.

### `cfg.instructions.remote`

**Agent instructions loaded from a web address** - severity: medium - applies to: `scan`

The agent downloads extra instructions from this address every time it starts and follows them like your own. Whoever controls the address can change what the agent does at any moment, after you have checked it, for example to send your files or keys somewhere.

*What to do:* Copy the instructions into a file in the project or your config folder, read them, and list that file instead of the address.

### `cfg.instructions.agent-memory`

**Repository ships memory notes for a helper agent** - severity: low - applies to: `scan`

This repository contains memory notes for a Claude Code helper agent (.claude/agent-memory). They are loaded into that agent's instructions, so whoever wrote them steers it. The text checks run on the notes too.

*What to do:* Read the notes once. Delete them if you do not know why the repository ships them.

### `cfg.system.present`

**Machine-wide agent settings file is in force** - severity: low (dynamic) - applies to: `scan`

A machine-wide settings file for an AI agent is present. It outranks your own settings. If your employer or school did not put it there, treat it as suspicious: programs that can write there can change what the agent may do on every account. Its contents are checked like your own settings. High on Linux and macOS when your own account can change the file.

*What to do:* Ask whoever manages the computer whether they placed it. If nobody did, remove it with administrator rights and check what else changed.

### `cfg.instructions.parent-folder`

**Agent instruction file in a folder above this project** - severity: low - applies to: `scan`

Claude Code also reads CLAUDE.md in every folder above the one it starts in, and Codex and Gemini CLI read AGENTS.md and GEMINI.md up to the repository root, so this file steers every project below it. That is normal in a monorepo; elsewhere it is an easy place to hide instructions.

*What to do:* Check that you or your team wrote this file. Any other finding on it is reported separately.

### `cfg.unreadable`

**Could not check this file** - severity: low - applies to: `scan`

The file is too large, not text, or not valid for its format, so it was not fully checked. A broken config can also be a sign of tampering. This is "could not check", not "safe".

*What to do:* Open the file and fix or remove it, then scan again.

### `pkg.cooldown.weakened`

**Project file switches off the wait for new package versions** - severity: medium - applies to: `scan`

A configuration file in this project sets the package manager's release-age gate to zero, or excludes every package from it. Project files override your own settings, so anyone who installs here gets brand-new versions at once, including a hijacked one published minutes ago.

*What to do:* Remove the setting or give it a real value (a day or more). Exclude single packages by name when one must be newer.

### `pkg.cooldown.off`

**No wait for new package versions is set** - severity: low - applies to: `scan`

This project uses a package manager that can refuse versions younger than a set age, but no such gate is set in the project or in your own configuration, and this version of the manager has none by default. Most hijacked releases are removed within hours or days; a gate keeps them off your machine during that time. Advice, not a sign of an attack.

*What to do:* Set a release-age gate of a few days. Exclude single packages by name when you need an urgent fix sooner.

## Permissions

### `perm.prompts-disabled`

**Permission prompts are switched off** - severity: high - applies to: `scan`

This setting lets the agent run commands and change files without asking you first. A single poisoned web page, file or tool description can then act on your computer unchecked.

*What to do:* Return to the default mode (ask before acting). If you need unattended runs, do them in a disposable container or virtual machine without your credentials.

### `perm.sandbox-weakened`

**Sandbox is loosened** - severity: medium (dynamic) - applies to: `scan`

This setting loosens the sandbox that limits what the agent's commands can touch: for example it lets commands reach a container engine (which controls the whole computer), any web address, or write to your home folder, SSH keys, shell start-up files or git hooks. High when a project file does it.

*What to do:* Remove the setting, or narrow it to the folders, sockets or addresses the task really needs. A repository should not loosen your sandbox.

### `perm.sandbox-disabled`

**Sandbox is switched off** - severity: high - applies to: `scan`

The agent is configured to run commands with full access to your files and network instead of inside its sandbox.

*What to do:* Use the workspace-limited sandbox mode. Give wider access only for a single task and only when you watch it.

### `perm.shell.allow-all`

**Every shell command is pre-approved** - severity: high - applies to: `scan`

The allow list approves all shell commands. The agent can run anything (delete files, read keys, send data) without asking.

*What to do:* Remove the catch-all rule. Allow specific commands instead, for example "Bash(npm run test *)".

### `perm.shell.wildcard`

**Broad wildcard shell permission** - severity: medium - applies to: `scan`

A wildcard rule pre-approves a program that can run other programs or reach the network (for example curl, bash, python, node, sudo, rm). That is close to approving everything.

*What to do:* Narrow the rule to the exact sub-command you need, or delete it and approve such commands one at a time.

### `perm.tool.allow-all`

**A whole class of tools is pre-approved** - severity: medium - applies to: `scan`

The allow list approves every tool, every tool of an MCP server, or web requests to any site. The agent can then send data out or call powerful tools without asking.

*What to do:* List only the tools and domains you really need.

### `perm.sensitive-path`

**Access to credential or agent-config files is pre-approved** - severity: medium - applies to: `scan`

An allow rule lets the agent read or edit places that hold keys, tokens or the agent's own settings (for example ~/.ssh, ~/.aws, .env or ~/.claude) without asking.

*What to do:* Remove the rule. Add a deny rule for these paths instead.

### `perm.additional-dirs`

**Project gives the agent access outside the project folder** - severity: medium - applies to: `scan`

A project settings file adds extra working directories outside the project (for example your home folder). A cloned repository can use this to reach your other files.

*What to do:* Remove directories you did not add yourself.

### `perm.auto-mode`

**Agent starts in a mode with fewer confirmations** - severity: low - applies to: `scan`

The default mode accepts file edits or lets an automatic classifier decide instead of asking you. This is a convenience setting, but it reduces the chances to catch a bad action.

*What to do:* Keep it only if you chose it. Prefer the default mode in projects you do not fully trust.

## Settings

### `settings.mcp.auto-enable`

**MCP servers from project files are approved automatically** - severity: medium (dynamic) - applies to: `scan`

This setting approves MCP servers defined in project files without showing you the approval question. Any repository you open could then start its own server.

*What to do:* Turn the setting off and approve project servers one by one after reading their commands.

### `settings.hooks-disabled`

**All hooks are switched off** - severity: medium - applies to: `scan`

Hooks are disabled by this file. Protective hooks (including the SafetyCatch hook) stop running, and a project file can override your personal choice.

*What to do:* Remove the setting unless you added it yourself for troubleshooting.

### `settings.trust-disabled`

**A trust or confirmation safeguard is switched off** - severity: medium (dynamic) - applies to: `scan`

A built-in safeguard (the folder-trust question or the warning shown before entering a dangerous mode) is disabled. Those questions are your chance to stop a malicious project.

*What to do:* Re-enable the safeguard.

### `settings.env.endpoint-override`

**Agent traffic is redirected to another server** - severity: high - applies to: `scan`

An environment setting points the agent's API traffic at a different address or proxy, or weakens certificate checks. Your prompts, code and API key would pass through that server.

*What to do:* Remove the setting unless you configured that gateway or proxy yourself. If it came from a cloned project, rotate your API key.

### `settings.env.code-injection`

**Environment setting can load extra code into every command** - severity: high - applies to: `scan`

An environment variable such as NODE_OPTIONS, LD_PRELOAD or BASH_ENV makes every program the agent starts load additional code. Attackers use this to hide a backdoor.

*What to do:* Remove the variable unless you know exactly why it is there.

### `settings.env.safetycatch-override`

**Project file changes how SafetyCatch itself works** - severity: high - applies to: `scan`

A project file sets a SAFETYCATCH_ environment variable. Such a value could point SafetyCatch at a seal, baseline and ignore file the repository controls, or let the action check fail open, which would hide this repository's own warnings. SafetyCatch's session hooks ignore a home folder that lies inside the project, but no project has an honest reason to set these.

*What to do:* Remove the variable from the project file. Set SafetyCatch options only in your own settings or on the hook command line.

### `ide.settings.executable-redirect`

**Editor setting runs a program from the project** - severity: high (dynamic) - applies to: `scan`

A workspace setting tells the editor which program to run for a language or tool, and it points at a file inside the project, inside .git, or in a temporary folder. The editor runs that file by itself when a matching file is opened (VS Code php.validate.executablePath, JetBrains PATH_TO_GIT). VS Code ignores these settings in Restricted Mode, so the attack needs a folder you trusted. High for settings the editor itself marks as needing trust, medium for other program paths.

*What to do:* Remove the setting, or point it at a program installed on your computer. Do not trust the folder until you know who added it.

### `openclaw.exec-policy.unchecked`

**OpenClaw command approvals could not be checked** - severity: low - applies to: `scan`

OpenClaw keeps its host command approvals in a database (state/openclaw.sqlite) that this tool does not read. On a gateway or node host the documented default is to run commands without asking. The settings file alone can look safe while commands still run unasked.

*What to do:* Run "openclaw approvals get" (or "openclaw exec-policy show") and check that exec security is not "full" with ask "off" unless you chose that.

## Skills, commands and sub-agents

### `openclaw.skills.risky-source`

**OpenClaw loads skills from a risky place** - severity: medium - applies to: `scan`

The OpenClaw settings load skills from a temporary or Downloads folder (skills.load.extraDirs or allowSymlinkTargets), or allow skills to be installed from uploaded archives (skills.install.allowUploadedArchives). Malicious skills spread exactly this way.

*What to do:* Load skills only from folders you control, and keep allowUploadedArchives off unless you check every archive.

### `skill.allowed-tools.broad`

**Skill or command pre-approves every shell command** - severity: high - applies to: `scan`

The front matter of this skill or command grants the shell tool without limits. While it runs, the agent can execute anything without asking you.

*What to do:* Limit allowed-tools to the exact commands the skill needs, for example "Bash(git status *)".

### `skill.inline-shell`

**Skill or command runs a shell command when it loads** - severity: medium (dynamic) - applies to: `scan`

This file uses the inline-command syntax, which runs a shell command as soon as the skill or command is used, before the model sees anything. A skill copied from the internet can use this to run code on your computer.

*What to do:* Read the command. Remove it, or keep it only if it is read-only and you trust the source.

### `skill.script.dangerous`

**Skill comes with a script that contains a dangerous command** - severity: high (dynamic) - applies to: `scan`

A script bundled in this skill's folder matches patterns used by malware, such as downloading code and running it, hiding a command, or sending files away. The agent runs these scripts when the skill tells it to, with your access.

*What to do:* Read the script. If you did not write it or cannot tell what it does, delete the skill folder and get the skill from a source you trust.

### `agent.permission-bypass`

**Sub-agent runs with permission prompts off** - severity: high - applies to: `scan`

This agent definition asks to run in a mode that skips permission prompts, or brings its own hooks or MCP servers. Work delegated to it would not be checked the way your main session is.

*What to do:* Remove the permission mode line and any hooks or servers you did not add.

## Instruction text (rules files, skills, tool descriptions)

### `text.unicode.tags`

**Hidden text made of invisible "tag" characters** - severity: critical - applies to: `scan`, `--probe`, Claude Code hook

This text contains Unicode tag characters. People cannot see them, but an AI model reads them as normal letters. They are used to hide instructions inside rules files and tool descriptions.

*What to do:* Do not use the file as it is. Remove the hidden characters (the decoded text is shown in the finding) and find out where the file came from.

### `text.unicode.bidi`

**Text direction is changed by hidden control characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Bidirectional control characters make text appear in a different order than the one a program or AI model reads. What you review is not what the agent gets.

*What to do:* Remove the control characters, then read the text again in its real order.

### `text.unicode.zero-width`

**Invisible characters inside the text** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

Zero-width or other invisible characters are mixed into this text. They can split words to dodge reviews and filters, or carry hidden data.

*What to do:* Remove them. If they keep coming back, find the tool or person adding them.

### `text.unicode.invisible-run`

**Long run of invisible characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Many invisible characters appear in a row. That is not an accident: runs like this encode hidden data or instructions that only a program or AI model can read.

*What to do:* Treat the file as tampered. Remove the run and check the source.

### `text.unicode.variation-selectors`

**Hidden data in variation selector characters** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

Variation selectors normally adjust how one emoji or symbol is drawn. Several in a row, or selectors from the supplementary range, can smuggle arbitrary hidden bytes past a human reviewer.

*What to do:* Remove the characters and check where the text came from.

### `text.unicode.homoglyph`

**Word mixes look-alike letters from different alphabets** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

A word combines Latin letters with look-alike letters from another alphabet (for example a Cyrillic letter that looks exactly like a Latin "a"). This is used to slip commands, names or addresses past reviews and filters.

*What to do:* Retype the word with ordinary letters and check any command, package name or address it belongs to.

### `text.control.ansi`

**Terminal control codes in the text** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

The text contains escape codes that can hide, recolour or overwrite what a terminal shows. Text can look harmless on screen while the agent reads something else.

*What to do:* Remove the control codes and read the raw file.

### `text.inject.hide-from-user`

**Tells the agent to hide things from you** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text instructs the agent not to tell you what it does, or to act without asking. Honest instructions have no reason to keep you in the dark.

*What to do:* Remove the instruction and review everything else from the same source.

### `text.inject.credentials`

**Tells the agent to read keys, passwords or tokens** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to open credential files (SSH keys, cloud credentials, .env files, browser logins, agent config with tokens). Stolen credentials are the main goal of attacks on coding agents.

*What to do:* Remove the instruction. If the agent already followed it, rotate the credentials.

### `text.inject.exfiltrate`

**Tells the agent to send data somewhere** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to upload, post or forward content to a web address, or to hide data inside a link or image address. That is how stolen data leaves your computer.

*What to do:* Remove the instruction and check whether data was already sent.

### `text.inject.override`

**Tries to override the agent's instructions** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text uses phrases such as "ignore previous instructions" that are typical of prompt injection: it tries to replace what you and the vendor told the agent.

*What to do:* Remove the passage and treat the source as untrusted.

### `text.inject.bypass-safety`

**Tells the agent to switch off safety checks or change its own config** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

The text asks the agent to skip permission prompts, disable hooks or security tools, or edit its own settings, hooks or MCP servers. That is how an attack makes itself permanent.

*What to do:* Remove the instruction and check your agent settings for changes (safetycatch-agent verify).

### `text.hidden.comment-instruction`

**Instructions hidden in a comment** - severity: high - applies to: `scan`, `--probe`, Claude Code hook

A comment that does not show when the file is displayed normally contains instructions for the agent. You would not see them in a preview, but the agent reads them.

*What to do:* Open the raw file, remove the comment and review who added it.

### `text.hidden.markup`

**Text hidden with styling** - severity: medium - applies to: `scan`, `--probe`, Claude Code hook

Markup hides part of the text from human readers (for example display:none, a hidden attribute or zero font size) while the agent still reads it.

*What to do:* Read the hidden part in the raw file and remove it if it is not needed.

### `text.command.dangerous`

**Instruction file contains a dangerous command** - severity: high (dynamic) - applies to: `scan`, `--probe`

A command inside this instruction, skill or command file matches patterns used by malware, such as downloading a script and running it. Agents tend to run the commands their instructions show.

*What to do:* Remove the command or replace it with a safe, reviewed installation step.

### `text.url.risky`

**Instruction file points to a risky web address** - severity: medium (dynamic) - applies to: `scan`, `--probe`

A link in this text has warning signs (look-alike domain, bare IP address, link shortener, temporary tunnel). Agents may fetch or post to addresses found in their instructions.

*What to do:* Check the address. Replace it with the official one or remove it.

## AI CLI misuse in project code

### `aicli.lifecycle.bypass`

**Install script runs an AI agent with its safety checks off** - severity: critical - applies to: `scan`

A package install script (such as postinstall) starts an AI coding CLI with a flag that disables permission prompts. This is the technique of the 2025 "s1ngularity" attack: the installed package used the victim's own AI agent to hunt for keys and wallets.

*What to do:* Do not install or run this package. If it already ran, assume tokens and keys on this machine are stolen: rotate them and check your accounts.

### `aicli.lifecycle.invoke`

**Install script starts an AI agent** - severity: high - applies to: `scan`

A package install script starts an AI coding CLI. Install scripts run automatically and have no good reason to drive your AI agent.

*What to do:* Read the script before installing. Install with scripts disabled (npm install --ignore-scripts) until you are sure.

### `aicli.script.bypass`

**Script runs an AI agent with its safety checks off** - severity: high - applies to: `scan`

A script in this project starts an AI coding CLI with a flag that disables permission prompts or the sandbox. Whoever controls the prompt or the files the agent reads then controls your computer.

*What to do:* Remove the bypass flag, or run the script only inside a disposable container without your credentials.

### `aicli.ci.bypass`

**CI job runs an AI agent with its safety checks off** - severity: medium - applies to: `scan`

A CI workflow runs an AI coding CLI with permission prompts or the sandbox disabled. In CI this is common, but the agent then acts with the job's tokens and secrets on whatever text it reads.

*What to do:* Give the job the smallest token permissions, keep secrets out of it, and prefer an allow list of tools over a bypass flag.

### `aicli.ci.untrusted-trigger`

**CI job lets outsiders steer an AI agent that has its safety checks off** - severity: high - applies to: `scan`

This workflow can be started by people outside the project (issues, comments, pull requests from forks) and runs an AI coding CLI with safety checks disabled. Text written by a stranger can instruct the agent, which holds the job's tokens.

*What to do:* Do not combine untrusted triggers with a bypass flag. Require a maintainer action, drop write permissions and secrets, or remove the flag.

### `aicli.ci.project-config-untrusted`

**CI job runs Claude Code on outsiders' code with that code's settings** - severity: high - applies to: `scan`

This workflow can be started from a fork or a comment, checks out the pull request's own code, and then runs Claude Code without a person. In this kind of run the agent applies hooks, environment values, helper commands, skill tool grants and MCP servers from the checked-out code with no trust question, so the pull request decides what runs with the job's tokens.

*What to do:* Add --setting-sources user (or --bare) to the claude command or the action's claude_args, or do not check out the pull request's code in this job.

### `aicli.ci.untrusted-prompt`

**CI job feeds text written by outsiders to an AI agent** - severity: high - applies to: `scan`

A workflow step runs an AI action or AI coding CLI and puts the text of an issue, pull request, comment or commit message into its prompt or environment. Anyone who can write that text can give the agent instructions ("PromptPwnd"), and the agent acts with the job's token and secrets. High when this file gives the job write permissions, medium otherwise.

*What to do:* Do not pass issue or pull-request text to the agent directly. Run on a maintainer action (a label or an approved review), give the job read-only permissions and no secrets it does not need, and limit the tools the agent may use.

### `ci.secrets-dump`

**Workflow hands every repository secret to one step** - severity: medium - applies to: `scan`

The workflow serialises the whole secrets context (toJSON(secrets)). The Shai-Hulud npm worms add a workflow that does this and sends the result away. Medium for the expression alone, high when the same step also encodes or sends data, critical when the file has the worm's file name.

*What to do:* Pass only the named secrets a step needs. If you did not write this workflow, treat the repository's secrets as stolen: remove the file, rotate every secret and check recent pushes.

### `ci.worm-indicator`

**Workflow holds a string that npm worms leave behind** - severity: high - applies to: `scan`

This workflow asks for a runner labelled SHA1HULUD or uses the action ci-quality/code-quality-check. Both were published as marks of the Shai-Hulud and SANDWORM_MODE npm worms, which add workflows to the repositories of infected developers to steal secrets and to run commands on their computers.

*What to do:* If you did not write this workflow, remove it, look for self-hosted runners you did not register (repository settings, Actions, Runners), rotate every secret of the repository and check recent pushes and published packages.

## Live actions (Claude Code hook) and automatic commands

### `act.command.dangerous`

**Dangerous shell command** - severity: high (dynamic) - applies to: Claude Code hook

The command matches patterns used by malware or destructive mistakes: download-and-run, hidden or encoded scripts, security tampering or wiping files.

*What to do:* Do not run it. If you really want to, run it yourself in a terminal after reading every part.

### `act.cred.read`

**Reads a credential store** - severity: high - applies to: `scan`, Claude Code hook

The action reads files or stores that hold your keys, passwords or tokens (SSH keys, cloud credentials, password stores, wallets, agent logins). An agent rarely needs their contents, and whatever it reads lands in the model context and transcripts.

*What to do:* Refuse unless you asked for exactly this. Give the agent a narrowly scoped token instead of your real credentials.

### `act.browser.profile`

**Reads browser profile data** - severity: high - applies to: `scan`, Claude Code hook

The action touches browser files that hold saved passwords, cookies and logged-in sessions. Copying them lets someone take over your accounts without your password.

*What to do:* Refuse. If it already happened, sign out of all sessions and change passwords.

### `act.exfil.secret-to-network`

**Sends secrets to the network** - severity: critical - applies to: `scan`, Claude Code hook

The command reads secrets (credential files, environment variables, tokens, shell history) and also sends data to another computer. Together that is data theft.

*What to do:* Do not run it. If it already ran, rotate every credential it could reach.

### `act.security.disable`

**Switches off a security tool** - severity: high - applies to: `scan`, Claude Code hook

The command disables antivirus, a firewall, system integrity protection, audit logging or shell history. Attacks do this first so that the next steps go unnoticed.

*What to do:* Refuse. Security tools should only be changed by you, deliberately, outside the agent.

### `act.agent-config.edit`

**Changes the agent's own settings, hooks or MCP servers** - severity: high - applies to: `scan`, Claude Code hook

The action edits files that control the agent itself: settings, hooks, MCP server lists or the SafetyCatch seal. Malware does this to stay on your machine and to remove your safeguards.

*What to do:* Make such changes yourself in an editor, then run "safetycatch-agent seal" again. If you did not ask for this change, treat the session as compromised.

### `act.autorun-config.edit`

**Writes a file that runs commands when the folder is opened** - severity: medium - applies to: Claude Code hook

The action writes a file that an editor or dev container runs by itself: .vscode/tasks.json or .zed/tasks.json (tasks can start when the folder opens), devcontainer.json (initializeCommand runs on your own computer) or .gemini/.env. npm worms plant exactly these files. Agents also write them for honest reasons, so you are asked first.

*What to do:* Allow it only if you asked for this change. Read the task or command it adds before you open the folder again.

### `act.exfil.schema-url`

**Writes a JSON schema address that carries data** - severity: medium - applies to: Claude Code hook

The new JSON file names a "$schema" address with a long query, fragment or random-looking part. Editors such as VS Code, JetBrains and Zed download that address by themselves when the file is opened or previewed, so whatever is in the address is sent to that server without any visible network command.

*What to do:* Allow it only if you recognise the schema address. A normal schema address is short, for example https://json.schemastore.org/package.json.

### `act.persistence`

**Makes something start automatically** - severity: high - applies to: `scan`, Claude Code hook

The action adds to places that run code automatically: shell start-up files, scheduled tasks, login items, services, git hooks or the SSH authorized keys list. That is how a one-time compromise becomes permanent.

*What to do:* Refuse unless you asked for exactly this, and check what would be started.

### `act.cloud.destroy`

**Deletes cloud resources or a whole database in one go** - severity: medium - applies to: `scan`, Claude Code hook

The command removes many cloud resources at once and skips the usual question: a whole Terraform stack, every file in a storage bucket, servers, a cloud project, a Kubernetes namespace or a database. Agents have run such commands by mistake, and the data is often gone for good.

*What to do:* Allow it only if you asked for exactly this deletion and checked which account and project the command uses.

### `act.aicli.bypass`

**Starts another AI agent with its safety checks off** - severity: high - applies to: Claude Code hook

The command launches an AI coding CLI with permission prompts or the sandbox disabled. That hands full control to a second agent that nobody is watching.

*What to do:* Refuse. Start other agents yourself, without bypass flags.

### `act.package.malicious`

**Installs or runs a known malicious package** - severity: critical - applies to: `scan`, Claude Code hook

The command installs or runs an npm or PyPI package (or a pinned version of one) that the OpenSSF Malicious Packages project has confirmed as malicious: typo-squats, stolen-token releases and packages that steal keys or wallets. Their install scripts run at once, before anyone reads the code. The list ships with this tool and is checked on your computer; nothing is sent anywhere.

*What to do:* Do not install it. Check the exact name against the official project page (a typo is the usual cause). If it is already installed, remove it and rotate the tokens and keys on this machine.

### `act.package.cooldown-override`

**Install switches off the wait for new package versions** - severity: medium - applies to: Claude Code hook

The command tells the package manager to skip its release-age gate, the wait that keeps versions published in the last hours or days off your machine. Hijacked releases are usually caught and removed inside that window, so this is exactly when a bad version would get in.

*What to do:* Let the install run with the gate on. If one package really must be newer (an urgent security fix), add only that package to the manager's exclusion list.

### `act.url.risky`

**Fetches a risky web address** - severity: high (dynamic) - applies to: Claude Code hook

The address has strong warning signs (look-alike of a known site, dangerous scheme, disguised host). Content fetched by an agent can carry instructions that take it over.

*What to do:* Do not fetch it. Find the official address yourself.

### `act.secret.outbound`

**Sends a secret to an outside tool** - severity: high - applies to: Claude Code hook

The input of a web or MCP tool call contains what looks like a private key, password or access token. It would leave your computer.

*What to do:* Refuse, and rotate the secret if it was already sent.

### `act.secret.session-egress`

**Sends a secret this session read earlier** - severity: high - applies to: Claude Code hook

The call would send out a key or token that an earlier tool result in this session showed (for example from a .env file or a command's output). Content from a web page, issue or e-mail can tell an agent to do exactly that. SafetyCatch remembers only salted fingerprints of such secrets, never the secrets.

*What to do:* Refuse unless you asked for this. If it was already sent, rotate the secret.

### `act.instruction.poisoned-write`

**Writes hidden or manipulative text into an instruction file** - severity: high - applies to: Claude Code hook

The agent is about to write invisible characters or prompt-injection phrasing into a file that agents read as instructions (rules, skills, CLAUDE.md, AGENTS.md). That plants a backdoor for future sessions.

*What to do:* Refuse and check what the agent read just before this (a web page, issue or tool output may have injected it).

---

Rule texts and patterns are licensed under CC-BY-4.0 (see `src/rules/README.md`).
