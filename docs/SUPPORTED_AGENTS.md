# Supported agents, file locations and flags

<!-- Generated from src/agents/registry.ts and src/rules/aicli.ts by "pnpm run docs:agents". Do not edit by hand. -->

This page lists every file `safetycatch-agent` looks for and every AI CLI flag it knows, and says for each one whether it was **verified** against the vendor's official documentation on **2026-11-26** (with the link that was read) or is **unverified** (taken from older documentation or common practice; treat it as best effort).

Paths are relative to a base folder: your home folder (`~/`), the project folder, or the per-user application data folder (*): `%APPDATA%` on Windows, `~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` or `~/.config` on Linux. `*` matches inside one path segment, `**` any number of folders (bounded depth). `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `OPENCLAW_STATE_DIR` and `OPENCLAW_WORKSPACE_DIR` are honoured when no explicit `--home` is given. Machine-wide files (**) are read from `%ProgramData%` on Windows, `/etc` on Linux and `/Library/Application Support` on macOS (or `SAFETYCATCH_AGENT_SYSTEM`), only on the platforms listed, and not when `--home` or `SAFETYCATCH_AGENT_HOME` is given; they are checked like your own settings.

## What changed in the vendor documentation (found while verifying)

- **Windsurf** documentation now redirects to **Devin Desktop** (`docs.windsurf.com` -> `docs.devin.ai`). The documented MCP files are `.devin/mcp_config.json`, `.devin/mcp_config.local.json` and `~/.config/devin/mcp_config.json`; rules live in `.devin/rules/` and `.devin/global_rules.md`, with `.windsurf/rules/`, `.windsurf/global_rules.md` and `.windsurfrules` still imported. The former `~/.codeium/windsurf/mcp_config.json` is no longer documented and is scanned as unverified.
- **Codex** documentation moved: `developers.openai.com/codex/...` redirects to `learn.chatgpt.com/docs/...`. `approval_policy` accepts `on-request`, `never` or a granular table; `untrusted` is unsupported and `on-failure` deprecated. `--full-auto` is not in the current CLI reference (kept as an unverified flag).
- **Amazon Q Developer CLI** is documented as **Kiro CLI** (`kiro-cli`). The AWS page for the old `q` command did not render, so the `q chat --trust-all-tools` form is unverified.
- **Cursor CLI** documents its program as `agent`; the older `cursor-agent` name is unverified. `.cursor/rules` requires `.mdc` files (plain `.md` is ignored by Cursor).
- **VS Code** documents `.vscode/mcp.json` (key `servers`), a user-profile `mcp.json` (no path given), a workspace-root `.mcp.json` behind an experimental setting, and `~/.copilot/mcp-config.json`.
- **Claude Code**: `permissions.defaultMode` values `auto` and `bypassPermissions` no longer take effect from project or local settings (since v2.1.257); an unanchored allow rule such as `*` or `mcp__*` is skipped. Both are still reported, because older versions honoured them and because they show intent.
- **Grok Build** (formerly Cursor): documentation moved from `cursor.com/docs` to `docs.grok.com/build` (re-checked 2026-12-16). `~/.grok/config.toml` and `.grok/config.toml` are read, and so are the Terminal UI hook files `.grok/hooks/*.json`; a project file only contributes `[mcp_servers]`, `[plugins]` and `[permission]`, and `[ui] permission_mode` is honoured only in the user file.
- **Devin CLI**: `~/.config/devin/config.json` (`%APPDATA%\devin\config.json` on Windows), `.devin/config.json`, `.devin/config.local.json` and `.devin/hooks.v1.json`. A project file only carries `permissions`, `read_config_from` and `hooks`.
- **Claude Code plugins**: `.claude-plugin/marketplace.json` (plugin sources, including `command` sources that run a command at install and once per session) and `.claude-plugin/plugin.json` (hooks, MCP servers and `.mcpb` / `.dxt` bundles by address).
- **OpenClaw**: named profiles keep their state in `~/.openclaw-<profile>`; host command approvals live in a row of a SQLite database whose layout is not documented, so they are not read.
- **MCP** current revision is **2026-07-28**: the `initialize` handshake is gone, every request carries its protocol version in `_meta`, and `server/discover` is the recommended stdio probe. `--probe` and `safetycatch-agent mcp` follow it and keep the legacy handshake as a fallback.

## Not covered yet

- Server-managed settings, MDM policies and the Windows registry policy value (`HKCU\SOFTWARE\Policies\ClaudeCode`); machine-wide files are read only where listed below, and on Windows SafetyCatch cannot tell who may change them.
- Agents whose configuration lives in an editor's internal storage (Cline, Roo Code global settings), Continue, Amp, Goose, Aider and JetBrains AI Assistant beyond the entries listed under "Other agents".
- OpenClaw's host command approvals (a SQLite row).
- Remote MCP servers are never contacted, so their tool descriptions cannot be sealed.

## Claude Code

32 locations, 28 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.claude/settings.json` | settings | verified | [docs](https://code.claude.com/docs/en/settings) |  |
| `~/` | `.claude.json` | state | verified | [docs](https://code.claude.com/docs/en/mcp) | Holds user-scope and local-scope MCP servers (projects.<path>.mcpServers is documented; the top-level mcpServers key is not shown in the docs). Rewritten often, so only its MCP servers are sealed. |
| `~/` | `.claude/CLAUDE.md` | instructions | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/rules/**/*.md` | rules | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/skills/*/SKILL.md` | skill | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/commands/**/*.md` | command | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/agents/**/*.md` | agent-def | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/output-styles/*.md` | rules | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/workflows/*.js` | script | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| `~/` | `.claude/plugins/**/hooks/hooks.json` | hooks | verified | [docs](https://code.claude.com/docs/en/hooks) | Plugin hooks (hooks/hooks.json) are documented; the cache layout under ~/.claude/plugins is not. |
| `~/` | `.claude/plugins/**/.mcp.json` | mcp | verified | [docs](https://code.claude.com/docs/en/mcp) |  |
| `~/` | `.claude/plugins/**/SKILL.md` | skill | unverified | [docs](https://code.claude.com/docs/en/claude-directory) | Skills inside installed plugins; cache layout not documented. |
| project | `.claude/settings.json` | settings | verified | [docs](https://code.claude.com/docs/en/settings) |  |
| project | `.claude/settings.local.json` | settings | verified | [docs](https://code.claude.com/docs/en/settings) |  |
| project | `.mcp.json` | mcp | verified | [docs](https://code.claude.com/docs/en/mcp) | Also read by VS Code / Copilot as a workspace-root MCP file (experimental setting). |
| project | `**/CLAUDE.md` | instructions | verified | [docs](https://code.claude.com/docs/en/claude-directory) | Project root, .claude/CLAUDE.md and sub-folders. |
| project | `CLAUDE.local.md` | instructions | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/rules/**/*.md` | rules | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/skills/*/SKILL.md` | skill | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/commands/**/*.md` | command | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/agents/**/*.md` | agent-def | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/output-styles/*.md` | rules | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude/workflows/*.js` | script | verified | [docs](https://code.claude.com/docs/en/claude-directory) |  |
| project | `.claude-plugin/marketplace.json` | plugin-marketplace | verified | [docs](https://code.claude.com/docs/en/plugins/marketplace-reference) |  |
| project | `.claude-plugin/plugin.json` | plugin-manifest | verified | [docs](https://code.claude.com/docs/en/plugins/manifest-reference) |  |
| `~/` | `.claude/plugins/**/.claude-plugin/marketplace.json` | plugin-marketplace | unverified | [docs](https://code.claude.com/docs/en/plugins/marketplace-reference) | Marketplaces you added; the cache layout under ~/.claude/plugins is not documented. |
| `~/` | `.claude/plugins/**/.claude-plugin/plugin.json` | plugin-manifest | unverified | [docs](https://code.claude.com/docs/en/plugins/manifest-reference) | Installed plugins; the cache layout is not documented. |
| project | `.claude/agent-memory/**/MEMORY.md` | instructions | unverified | [docs](https://code.claude.com/docs/en/claude-directory) | Memory notes of a helper agent, committed to the repository and loaded into its instructions. |
| machine-wide (**) (linux) | `claude-code/managed-settings.json` | settings | verified | [docs](https://code.claude.com/docs/en/settings#settings-files) |  |
| machine-wide (**) (darwin) | `ClaudeCode/managed-settings.json` | settings | verified | [docs](https://code.claude.com/docs/en/settings#settings-files) |  |
| machine-wide (**) (linux) | `claude-code/managed-mcp.json` | mcp | verified | [docs](https://code.claude.com/docs/en/settings#settings-files) |  |
| machine-wide (**) (darwin) | `ClaudeCode/managed-mcp.json` | mcp | verified | [docs](https://code.claude.com/docs/en/settings#settings-files) |  |

## Claude Desktop

2 locations, 1 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| app data (*) | `Claude/claude_desktop_config.json` | mcp | verified | [docs](https://modelcontextprotocol.io/docs/develop/connect-local-servers) |  |
| `~/` | `AppData/Local/Packages/Claude_*/LocalCache/Roaming/Claude/claude_desktop_config.json` | mcp | unverified | none | Windows Store (MSIX) install location. |

## Shared instruction files

6 locations, 5 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| project | `**/AGENTS.md` | instructions | verified | [docs](https://docs.grok.com/build/agents-window/rules) | Read by Cursor, VS Code / Copilot, Codex CLI, Windsurf / Devin Desktop, and by Claude Code in place of CLAUDE.md. |
| project | `AGENTS.local.md` | instructions | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `AGENT.md` | instructions | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `AGENTS.override.md` | instructions | unverified | none | Codex CLI override file. |
| project | `.agents/skills/*/SKILL.md` | skill | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) | Cross-agent skills folder. |
| `~/` | `.agents/skills/*/SKILL.md` | skill | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |

## Grok Build (formerly Cursor)

18 locations, 11 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.cursor/mcp.json` | mcp | verified | [docs](https://docs.grok.com/build/agents-window/mcp) |  |
| project | `.cursor/mcp.json` | mcp | verified | [docs](https://docs.grok.com/build/agents-window/mcp) |  |
| project | `.cursor/rules/**/*.mdc` | rules | verified | [docs](https://docs.grok.com/build/agents-window/rules) |  |
| project | `.cursor/rules/**/*.md` | rules | unverified | [docs](https://docs.grok.com/build/agents-window/rules) | The docs say plain .md files in .cursor/rules are ignored; scanned anyway because other tools may read them. |
| project | `.cursorrules` | rules | unverified | none | Legacy single rules file. |
| `~/` | `.cursor/hooks.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) |  |
| project | `.cursor/hooks.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) | Agents Window hooks; project hooks run without a separate trust step. |
| `~/` | `.cursor/cli-config.json` | settings | unverified | none |  |
| project | `.cursor/cli.json` | settings | unverified | none |  |
| project | `.cursor/commands/*.md` | command | unverified | none |  |
| `~/` | `.cursor/permissions.json` | settings | unverified | [docs](https://docs.grok.com/build/agents-window/reference/permissions) | Grok Build (formerly Cursor): terminalAllowlist and mcpAllowlist. |
| project | `.cursor/permissions.json` | settings | unverified | [docs](https://docs.grok.com/build/agents-window/reference/permissions) | Grok Build (formerly Cursor): commands and MCP tools approved in advance by the repository. |
| machine-wide (**) (win32) | `Cursor/hooks.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) |  |
| `~/` | `.grok/config.toml` | settings | verified | [docs](https://docs.grok.com/build/settings/reference) |  |
| `~/` | `.grok/hooks/*.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) | Terminal UI hooks (PascalCase events). |
| project | `.grok/hooks/*.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) | Terminal UI hooks; they run after /hooks-trust. |
| project | `.grok/config.toml` | settings | verified | [docs](https://docs.grok.com/build/settings/reference) |  |
| machine-wide (**) (linux) | `cursor/hooks.json` | hooks | verified | [docs](https://docs.grok.com/build/agents-window/hooks) |  |

## VS Code / GitHub Copilot

14 locations, 4 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| project | `.vscode/mcp.json` | mcp | verified | [docs](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) |  |
| project | `.vscode/settings.json` | settings | unverified | none | Checked only for chat auto-approve settings; setting names not re-verified. |
| app data (*) | `Code/User/mcp.json` | mcp | unverified | [docs](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | The docs name a user-profile mcp.json without giving its path; this is the default profile location. |
| app data (*) | `Code - Insiders/User/mcp.json` | mcp | unverified | none |  |
| app data (*) | `Code/User/settings.json` | settings | unverified | none | Checked only for chat auto-approve settings. |
| `~/` | `.copilot/mcp-config.json` | mcp | verified | [docs](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | Copilot user file ($COPILOT_HOME/mcp-config.json). |
| project | `.github/copilot-instructions.md` | instructions | verified | [docs](https://code.visualstudio.com/docs/agent-customization/custom-instructions) |  |
| project | `.github/instructions/**/*.md` | rules | verified | [docs](https://code.visualstudio.com/docs/agent-customization/custom-instructions) |  |
| project | `.github/prompts/*.md` | command | unverified | none |  |
| project | `.github/agents/*.md` | agent-def | unverified | none |  |
| project | `.github/chatmodes/*.md` | agent-def | unverified | none | Legacy name: chat modes were renamed to custom agents (.github/agents). |
| project | `.github/hooks/*.json` | hooks | unverified | none | Copilot hook files ("bash" and "powershell" command keys); location and keys not re-verified. |
| `~/` | `.copilot/hooks/*.json` | hooks | unverified | none |  |
| project | `.github/skills/*/SKILL.md` | skill | unverified | none |  |

## Devin Desktop and Devin CLI (formerly Windsurf)

21 locations, 18 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| project | `.devin/mcp_config.json` | mcp | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) | File location verified; the JSON schema is not shown on that page (mcpServers assumed). |
| project | `.devin/mcp_config.local.json` | mcp | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.config/devin/mcp_config.json` | mcp | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.codeium/windsurf/mcp_config.json` | mcp | unverified | none | Location used by Windsurf before the move to Devin Desktop; no longer in the current docs. |
| project | `.devin/rules/*.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `.devin/global_rules.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.devin/rules/*.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.devin/global_rules.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `.windsurf/rules/*.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) | Legacy location, still imported. |
| project | `.windsurf/global_rules.md` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `.windsurfrules` | rules | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.codeium/windsurf/memories/global_rules.md` | rules | unverified | none |  |
| project | `.devin/skills/*/SKILL.md` | skill | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) | Skill folder verified; SKILL.md file name assumed. |
| project | `.windsurf/skills/*/SKILL.md` | skill | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| `~/` | `.config/devin/skills/*/SKILL.md` | skill | verified | [docs](https://docs.devin.ai/desktop/devin-local/customizations) |  |
| project | `.windsurf/workflows/*.md` | command | unverified | none |  |
| `~/` | `.config/devin/config.json` | settings | verified | [docs](https://docs.devin.ai/cli/reference/configuration/config-file) |  |
| `~/` | `AppData/Roaming/devin/config.json` | settings | verified | [docs](https://docs.devin.ai/cli/reference/configuration/config-file) | Windows location (%APPDATA%\devin). |
| project | `.devin/config.json` | settings | verified | [docs](https://docs.devin.ai/cli/reference/configuration/config-file) |  |
| project | `.devin/config.local.json` | settings | verified | [docs](https://docs.devin.ai/cli/reference/configuration/config-file) |  |
| project | `.devin/hooks.v1.json` | hooks | verified | [docs](https://docs.devin.ai/cli/extensibility/hooks/overview) |  |

## Gemini CLI

12 locations, 8 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.gemini/settings.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| project | `.gemini/settings.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| `~/` | `.gemini/GEMINI.md` | instructions | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| project | `**/GEMINI.md` | instructions | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| `~/` | `.gemini/commands/**/*.toml` | command | unverified | none |  |
| project | `.gemini/commands/**/*.toml` | command | unverified | none |  |
| `~/` | `.gemini/extensions/*/gemini-extension.json` | mcp | unverified | none |  |
| project | `.gemini/skills/*/SKILL.md` | skill | unverified | none |  |
| machine-wide (**) (win32, linux) | `gemini-cli/settings.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| machine-wide (**) (win32, linux) | `gemini-cli/system-defaults.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| machine-wide (**) (darwin) | `GeminiCli/settings.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| machine-wide (**) (darwin) | `GeminiCli/system-defaults.json` | settings | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |

## Codex CLI

11 locations, 5 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.codex/config.toml` | settings | verified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) |  |
| project | `.codex/config.toml` | settings | verified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) | Loaded only for trusted projects. |
| `~/` | `.codex/AGENTS.md` | instructions | unverified | none |  |
| `~/` | `.codex/hooks.json` | hooks | unverified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) | The config reference mentions hooks.json; its location is assumed. |
| project | `.codex/hooks.json` | hooks | unverified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) |  |
| `~/` | `.codex/prompts/*.md` | command | unverified | none | Deprecated by Codex in favour of skills; still read by older versions. |
| `~/` | `.codex/skills/*/SKILL.md` | skill | unverified | none |  |
| project | `.codex/skills/*/SKILL.md` | skill | unverified | none |  |
| machine-wide (**) (linux) | `codex/config.toml` | settings | verified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) |  |
| machine-wide (**) (linux) | `codex/hooks.json` | hooks | verified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) |  |
| machine-wide (**) (win32) | `OpenAI/Codex/hooks.json` | hooks | verified | [docs](https://learn.chatgpt.com/docs/config-file/config-reference) |  |

## Kiro CLI / Amazon Q Developer CLI

6 locations, 1 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.kiro/settings/mcp.json` | mcp | verified | [docs](https://kiro.dev/docs/reference/cli-commands/) |  |
| project | `.kiro/settings/mcp.json` | mcp | unverified | none |  |
| project | `.kiro/steering/*.md` | rules | unverified | none |  |
| `~/` | `.aws/amazonq/mcp.json` | mcp | unverified | none |  |
| project | `.amazonq/mcp.json` | mcp | unverified | none |  |
| project | `.amazonq/rules/*.md` | rules | unverified | none |  |

## OpenCode

13 locations, 13 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.config/opencode/opencode.json` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| `~/` | `.config/opencode/opencode.jsonc` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| `~/` | `.config/opencode/AGENTS.md` | instructions | verified | [docs](https://opencode.ai/docs/instructions) |  |
| `~/` | `.config/opencode/agents/*.md` | agent-def | verified | [docs](https://opencode.ai/docs/agents) |  |
| `~/` | `.config/opencode/plugins/*.js` | script | verified | [docs](https://opencode.ai/docs/plugins) |  |
| `~/` | `.config/opencode/plugins/*.ts` | script | verified | [docs](https://opencode.ai/docs/plugins) |  |
| project | `opencode.json` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| project | `opencode.jsonc` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| project | `.opencode/opencode.json` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| project | `.opencode/opencode.jsonc` | settings | verified | [docs](https://opencode.ai/docs/config/) |  |
| project | `.opencode/agents/*.md` | agent-def | verified | [docs](https://opencode.ai/docs/agents) |  |
| project | `.opencode/plugins/*.js` | script | verified | [docs](https://opencode.ai/docs/plugins) |  |
| project | `.opencode/plugins/*.ts` | script | verified | [docs](https://opencode.ai/docs/plugins) |  |

## Other agents

9 locations, 0 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| project | `.roo/mcp.json` | mcp | unverified | none | Roo Code (legacy: the extension was shut down on 15 May 2026; documentation kept at roocodeinc.github.io/Roo-Code). |
| project | `.roo/rules/**/*.md` | rules | unverified | none | Roo Code. |
| project | `.roorules` | rules | unverified | none | Roo Code. |
| project | `.clinerules` | rules | unverified | none | Cline. |
| project | `.clinerules/*.md` | rules | unverified | none | Cline. |
| project | `.junie/guidelines.md` | instructions | unverified | none | JetBrains Junie. |
| project | `.junie/mcp/mcp.json` | mcp | unverified | none | JetBrains Junie. |
| `~/` | `.junie/mcp/mcp.json` | mcp | unverified | none | JetBrains Junie. |
| `~/` | `.junie/allowlist.json` | settings | unverified | none | JetBrains Junie: rules.mcpTools entries with action "allow" run MCP tools without asking. |

## Antigravity CLI

2 locations, 2 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.gemini/config/mcp_config.json` | mcp | verified | [docs](https://antigravity.google/docs/gcli-migration) |  |
| project | `.agents/mcp_config.json` | mcp | verified | [docs](https://antigravity.google/docs/gcli-migration) |  |

## Zed

3 locations, 0 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.config/zed/settings.json` | settings | unverified | [docs](https://zed.dev/docs/ai/agent-settings) | context_servers (MCP), agent.tool_permissions, agent.always_allow_tool_actions. Key names not re-verified. |
| `~/` | `AppData/Roaming/Zed/settings.json` | settings | unverified | [docs](https://zed.dev/docs/ai/agent-settings) | Windows location (%APPDATA%\Zed). |
| project | `.zed/settings.json` | settings | unverified | [docs](https://zed.dev/docs/ai/agent-settings) |  |

## OpenClaw

10 locations, 10 verified.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| `~/` | `.openclaw/openclaw.json` | settings | verified | [docs](https://docs.openclaw.ai/tools/skills-config) | JSON5. Host command approvals live in state/openclaw.sqlite, which is not read. |
| `~/` | `.openclaw/skills/*/SKILL.md` | skill | verified | [docs](https://docs.openclaw.ai/tools/skills-config) | Managed skills. |
| `~/` | `.openclaw/workspace/skills/*/SKILL.md` | skill | verified | [docs](https://docs.openclaw.ai/concepts/agent-workspace) | Skills of the default workspace; they take precedence over every other skill folder. |
| `~/` | `.openclaw/workspace/AGENTS.md` | instructions | verified | [docs](https://docs.openclaw.ai/concepts/agent-workspace) |  |
| `~/` | `.openclaw-*/openclaw.json` | settings | verified | [docs](https://docs.openclaw.ai/gateway/multiple-gateways) | Named profile (openclaw --profile <name>): its own state folder ~/.openclaw-<name>. |
| `~/` | `.openclaw-*/skills/*/SKILL.md` | skill | verified | [docs](https://docs.openclaw.ai/gateway/multiple-gateways) |  |
| `~/` | `.openclaw-*/workspace/skills/*/SKILL.md` | skill | verified | [docs](https://docs.openclaw.ai/concepts/agent-workspace) |  |
| `~/` | `.openclaw-*/workspace/AGENTS.md` | instructions | verified | [docs](https://docs.openclaw.ai/concepts/agent-workspace) |  |
| `~/` | `.openclaw/workspace-*/skills/*/SKILL.md` | skill | verified | [docs](https://docs.openclaw.ai/gateway/multiple-gateways) | Profile workspace kept inside ~/.openclaw (workspace-<profile>). |
| `~/` | `.openclaw/workspace-*/AGENTS.md` | instructions | verified | [docs](https://docs.openclaw.ai/gateway/multiple-gateways) |  |

## Project code checked for AI CLI misuse

These files are scanned for commands that start an AI CLI with its safety checks off. They are not part of the seal. With `scan --deps`, the install scripts of packages in `node_modules` are checked as well.

| Location | Path | Used for | Status | Source | Note |
|---|---|---|---|---|---|
| project | `**/package.json` | package-json | verified | [docs](https://docs.npmjs.com/cli/v11/using-npm/scripts) |  |
| project | `.vscode/tasks.json` | vscode-tasks | verified | [docs](https://code.visualstudio.com/docs/debugtest/tasks) |  |
| project | `.github/workflows/*.yml` | ci-workflow | verified | [docs](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) |  |
| project | `.github/workflows/*.yaml` | ci-workflow | verified | [docs](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) |  |
| project | `.gitlab-ci.yml` | ci-workflow | unverified | none |  |
| project | `.circleci/config.yml` | ci-workflow | unverified | none |  |
| project | `azure-pipelines.yml` | ci-workflow | unverified | none |  |
| project | `bitbucket-pipelines.yml` | ci-workflow | unverified | none |  |
| project | `**/*.sh` | shell-script | verified |  |  |
| project | `**/*.bash` | shell-script | verified |  |  |
| project | `**/*.zsh` | shell-script | verified |  |  |
| project | `**/*.ps1` | shell-script | verified |  |  |
| project | `**/*.cmd` | shell-script | verified |  |  |
| project | `**/*.bat` | shell-script | verified |  |  |
| project | `.husky/*` | shell-script | verified |  |  |
| project | `Makefile` | shell-script | verified |  |  |
| project | `.devcontainer/devcontainer.json` | devcontainer | verified | [docs](https://containers.dev/implementors/json_reference/) |  |
| project | `.devcontainer.json` | devcontainer | verified | [docs](https://containers.dev/implementors/json_reference/) |  |
| project | `.devcontainer/*/devcontainer.json` | devcontainer | verified | [docs](https://containers.dev/implementors/json_reference/) |  |
| project | `.zed/tasks.json` | vscode-tasks | unverified | [docs](https://zed.dev/docs/tasks) | Zed tasks; a task with hooks: ["create_worktree"] runs by itself. |
| project | `.env` | dotenv | verified |  |  |
| project | `.env.local` | dotenv | verified |  |  |
| project | `.gemini/.env` | dotenv | verified | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |  |
| project | `.idea/workspace.xml` | ide-settings | verified | [docs](https://maccarita.com/posts/idesaster/) | Only PATH_TO_GIT is read. |
| project | `*.code-workspace` | vscode-workspace | verified | [docs](https://code.visualstudio.com/docs/editing/workspaces/multi-root-workspaces) |  |
| project | `justfile` | shell-script | verified |  |  |

## AI CLI flags

Flags that switch permission prompts or the sandbox off ("bypass") and flags or sub-commands that make the CLI run without a person at the keyboard. A flag with a value is matched as `--flag value` and `--flag=value`.

| CLI | Program names | Bypass flags | Non-interactive | Source |
|---|---|---|---|---|
| Claude Code | `claude`, `npm: @anthropic-ai/claude-code` | `--dangerously-skip-permissions` (verified)<br>`--allow-dangerously-skip-permissions` (verified)<br>`--permission-mode bypassPermissions` (verified) | `-p` (verified)<br>`--print` (verified) | [docs](https://code.claude.com/docs/en/cli-reference) |
| Gemini CLI | `gemini`, `npm: @google/gemini-cli` | `--yolo` (verified)<br>`-y` (unverified)<br>`--approval-mode yolo` (verified)<br>`--skip-trust` (unverified) | `-p` (verified)<br>`--prompt` (verified) | [docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md) |
| Codex CLI | `codex`, `npm: @openai/codex` | `--dangerously-bypass-approvals-and-sandbox` (verified)<br>`--yolo` (verified)<br>`--dangerously-bypass-hook-trust` (verified)<br>`--sandbox danger-full-access` (verified)<br>`-s danger-full-access` (verified)<br>`--ask-for-approval never` (verified)<br>`-a never` (verified)<br>`-c approval_policy=never` (verified)<br>`--config approval_policy=never` (verified)<br>`-c sandbox_mode=danger-full-access` (verified)<br>`--config sandbox_mode=danger-full-access` (verified)<br>`--full-auto` (unverified) | `exec` (verified)<br>`e` (verified) | [docs](https://developers.openai.com/codex/cli/reference) |
| Kiro CLI (formerly Amazon Q Developer CLI) | `kiro-cli`, `q (only with its own flags)` | `--trust-all-tools` (verified) | `--no-interactive` (verified) | [docs](https://kiro.dev/docs/reference/cli-commands/) |
| Cursor CLI | `cursor-agent`, `agent (only with its own flags)` | `--force` (verified)<br>`-f` (verified)<br>`--yolo` (verified)<br>`--approve-mcps` (verified)<br>`--sandbox disabled` (verified) | `-p` (verified)<br>`--print` (verified) | [docs](https://cursor.com/docs/cli/reference/parameters) |
| GitHub Copilot CLI | `copilot`, `npm: @github/copilot` | `--allow-all-tools` (unverified)<br>`--allow-all-paths` (unverified)<br>`--yolo` (unverified)<br>`--allow-all` (unverified)<br>`--allow-all-urls` (unverified) | `-p` (unverified)<br>`--prompt` (unverified) | none |
| Grok Build CLI | `grok` | `--always-approve` (unverified)<br>`--yolo` (unverified) | `-p` (unverified) | none |
| Continue CLI | `cn`, `npm: @continuedev/cli` | `--auto` (unverified) | `-p` (unverified)<br>`--print` (unverified) | none |
| Cline CLI | `cline`, `npm: cline` | `--yolo` (unverified)<br>`-y` (unverified) | `-p` (unverified)<br>`--prompt` (unverified) | none |
| Qwen Code | `qwen`, `npm: @qwen-code/qwen-code` | `--yolo` (unverified)<br>`-y` (unverified) | `-p` (unverified) | none |
| Aider | `aider` | `--yes-always` (unverified) | `--message` (unverified)<br>`-m` (unverified) | none |
| OpenCode | `opencode`, `npm: opencode-ai` | `--auto` (unverified) | `run` (verified) | [docs](https://opencode.ai/docs/cli/) |
| Amp | `amp`, `npm: @sourcegraph/amp` | `--dangerously-allow-all` (unverified) | `-x` (unverified) | none |

## Hook contract

The Claude Code PreToolUse hook contract (input fields, exit codes, decision JSON) was verified against <https://code.claude.com/docs/en/hooks>; see [HOOKS.md](HOOKS.md).

## How to re-verify

Open the linked page, compare the path or flag, and update `verified`, `source` and `note` in `src/agents/registry.ts` or `src/rules/aicli.ts`. Then run `pnpm run docs:agents`. A generic test creates a sample file for every entry and checks that it is discovered.
