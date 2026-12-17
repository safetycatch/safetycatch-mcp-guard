# The Claude Code hook

`safetycatch-agent hook claude-pretooluse` is a [Claude Code](https://code.claude.com/docs/en/hooks) **PreToolUse** hook. Claude Code starts it before a tool runs, hands it the tool call as JSON on standard input, and obeys its answer. The hook blocks high-risk actions with a plain-language reason and asks you to confirm medium-risk ones.

Hook coverage is **Claude Code only** for now (see [ROADMAP.md](../ROADMAP.md) for other agents).

## Install

1. Build the tool (`pnpm run build`) or install it so that `safetycatch-agent` is on your `PATH`.
2. Print the settings snippet:

   ```bash
   safetycatch-agent hook print-config            # or: node dist/safetycatch-agent.mjs hook print-config
   ```

3. Merge the printed `hooks` block into `~/.claude/settings.json` (all projects) or `.claude/settings.json` (one project) **yourself**. `safetycatch-agent` never writes to your settings.
4. Run `safetycatch-agent seal` afterwards so that `safetycatch-agent verify` notices if the hook is later removed.

The snippet looks like this (the command is the path of the script that printed it):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-pretooluse", "timeout": 15, "onFailure": "block" }]
      },
      {
        "matcher": "mcp__.*",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-pretooluse", "timeout": 15, "onFailure": "block" }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Grep|Glob|WebFetch|WebSearch|Bash|PowerShell|mcp__.*",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-posttooluse", "timeout": 15 }]
      }
    ],
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-sessionstart", "timeout": 30 }] }
    ],
    "ConfigChange": [
      {
        "matcher": "user_settings|project_settings|local_settings|skills",
        "hooks": [{ "type": "command", "command": "node \"/path/to/dist/safetycatch-agent.mjs\" hook claude-configchange", "timeout": 30 }]
      }
    ]
  }
}
```

The `PostToolUse` (0.16.0), `SessionStart` and `ConfigChange` (0.7.0) entries are optional; leave them out if you only want the action checks. After an upgrade, print the snippet again and replace your `hooks` block: matchers and hooks change between versions. They are described [below](#session-start-and-settings-changes).

`"onFailure": "block"` is documented for hooks that time out: by default a timed-out PreToolUse hook does **not** block the call, with this field it does. If your Claude Code version reports the field as unknown, use `safetycatch-agent hook print-config --compat`, which leaves it out. The hook itself needs no help for its own errors: it exits with code 2, which always blocks.

## What it checks

| Tool | Check | Result |
|---|---|---|
| `Bash`, `PowerShell` | `analyzeCommand` from safetycatch-engine (download-and-run, hidden or encoded scripts, security tampering, destructive commands), plus agent-specific rules: reading credential stores or browser profiles, sending secrets to the network, switching security tools off, editing agent settings / hooks / MCP lists, adding start-up entries, starting another AI CLI with its checks off, installing or running a package on the OpenSSF Malicious Packages list (`npm install`, `npx`, `pip install`, `uvx` and the pnpm, yarn, bun, uv, pipx, poetry and pdm forms) | blocked when high or critical |
| `Read` | credential stores and browser profile files | blocked |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | agent settings, hooks, MCP server lists, the SafetyCatch seal, shell profiles, `authorized_keys`, git hooks, launch agents; and hidden Unicode or prompt-injection phrasing written into instruction files (`CLAUDE.md`, `AGENTS.md`, rules, skills) | blocked |
| `WebFetch` | `analyzeUrl` on the address; secrets in the address or prompt | blocked when high, asked when medium |
| `WebSearch` | secrets in the query | blocked |
| `WebFetch`, `WebSearch`, `mcp__*`, network shell commands (with the PostToolUse hook) | a secret that an earlier tool result in this session showed | blocked |
| `mcp__*` | secrets in the tool input; look-alike addresses in the input; shell commands under command-like argument names (`command`, `cmd`, `shell_command`, `commandline`, `script`, `args`) get the same checks as `Bash` | blocked (high), asked (medium) |
| anything else | nothing | allowed |

Rule ids, explanations and fix advice are in [RULES.md](RULES.md) (category "Live actions").

Decisions: **critical / high -> deny**, **medium -> ask**, **low or nothing -> no output**. The hook never returns `allow`: when it has nothing to say it stays silent, so your normal permission prompts stay in charge. It can only add friction, never remove it.

Options: `--on-high ask` (ask instead of block), `--on-medium allow`, `--fail-open` (or `SAFETYCATCH_AGENT_HOOK_FAIL_OPEN=1`).

## The contract we follow

Read from the official hooks reference, <https://code.claude.com/docs/en/hooks>, on 2026-11-26.

**Input (standard input, one JSON object).** Common fields: `session_id`, `transcript_path`, `cwd`, `permission_mode` (`default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`), `hook_event_name`. For PreToolUse also `tool_name`, `tool_input`, `tool_use_id`. Tool inputs we read: `Bash` and `PowerShell`: `command`; `Read`: `file_path`; `Write`: `file_path`, `content`; `Edit`: `file_path`, `old_string`, `new_string`; `WebFetch`: `url`, `prompt`; `WebSearch`: `query`. MCP tools are named `mcp__<server>__<tool>`.

**Exit codes.**

- `0`: success; JSON on standard output is applied.
- `2`: blocking error; for PreToolUse the tool call is blocked and standard error is shown to Claude.
- any other code: a *non-blocking* error; the tool call **proceeds**.

Because "any other code" lets the call through, every failure path of this hook for shell tools ends with exit code 2, never 1 or 70.

**Decision output.** For PreToolUse the decision goes into `hookSpecificOutput`:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "SafetyCatch blocked this action: ..."
  }
}
```

`permissionDecision` is `allow`, `deny`, `ask` or `defer`. With `deny` the reason is shown to Claude; with `ask` it is shown to you in the prompt. When several hooks disagree the order is `deny` > `defer` > `ask` > `allow`. The top-level `decision` / `reason` fields are deprecated for this event and are not used here.

**Registration.** `hooks` -> event name -> list of `{ matcher, hooks: [{ type: "command", command, timeout, ... }] }`. A matcher made only of letters, digits, `_`, `-`, spaces, `,` and `|` is an exact list (`Edit|Write`); anything else is an unanchored regular expression (`mcp__.*`). `timeout` is in seconds (default 600 for command hooks). A hook that times out does not block by default; `"onFailure": "block"` changes that. Hooks can live in `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, managed settings, plugin `hooks/hooks.json`, and skill or sub-agent front matter.

**Not confirmed from the documentation** (the page is long and was read in parts): how a JSON `deny` interacts with `bypassPermissions` mode. The permissions page does state that a hook exiting with code 2 stops the call before permission rules are evaluated.

## Failing closed

| Situation | Result |
|---|---|
| input is not valid JSON, is empty or is larger than 4 MB | exit 2, reason on standard error |
| a `Bash` / `PowerShell` call without a `command` string | exit 2 |
| an internal error while checking a shell command | exit 2 |
| a mistyped option on the hook command line | exit 2 |
| an internal error while checking a non-shell tool | allowed (exit 0) |
| any of the above with `--fail-open` | allowed (exit 0), message on standard error |

"Could not check" is never reported as "safe": the message says that the check failed and how to change the behaviour.

## Secrets that leave in a later call (PostToolUse, 0.16.0)

`hook claude-posttooluse` runs after `Read`, `Grep`, `Glob`, `WebFetch`, `WebSearch`, `Bash`, `PowerShell` and MCP tools. It uses the PostToolUse input of the [Claude Code hooks reference](https://code.claude.com/docs/en/hooks) (searched 2026-12-17): `session_id`, `tool_name`, `tool_input` and `tool_response`.

- For **local** tools (Read, Grep, shell commands, MCP tools that are not web, search, issue, mail or chat tools) it runs the engine's `scanSecrets` on the result and keeps a salted HMAC-SHA-256 fingerprint of each secret found at medium or above. Personal data is skipped.
- For **outside** content (WebFetch, WebSearch, `curl`/`wget` downloads, MCP tools named like fetch, browse, search, issue, mail, slack ...) it only notes that the session has taken some in.
- The **PreToolUse** hook then fingerprints the tokens of every outgoing call (WebFetch address and prompt, WebSearch query, any MCP tool's arguments, shell commands that reach the network) in plain and URL-decoded form, plus any secret `scanSecrets` finds in them. A match denies the call: `act.secret.session-egress`.
- When a session has both read a secret and taken in outside content, Claude gets one note (`additionalContext`). It does not ask you on every outgoing call: measured on synthetic sessions, that would have asked in 14% of benign ones.

State: `~/.safetycatch/agent-provenance-<hash of session id>.json` (mode 0600), salt plus fingerprints, no values, forgotten after 24 hours idle. Every error fails open. Since 0.16.2 parallel hooks update this file under a lock and replace it in one step; since 0.16.4 the lock carries an owner token, Windows "busy" errors are retried, and a lock left by a killed hook (older than 2 seconds or dated in the future) is taken over without racing another waiter. In tests with up to 16 processes at once, under CPU load and with a left-over lock, no secret was lost; a hook that cannot get the lock within 3 seconds still remembers nothing for that call (fail open). Limits: verbatim only (encoded, split or reversed secrets are missed); secrets the engine does not recognise are not remembered; `password=` values and whole connection strings are remembered too, and only the whole connection string is matched; a shell command counts as outgoing only when it names a network tool (curl, wget, ssh, nc, git push ...) or an `http(s)://` address, so a script that sends data by itself is not caught; only the first 100,000 characters of a result are scanned; a process per tool call (see Speed). Not verified against a live session.

## Session start and settings changes

Two more hooks (0.7.0), built on the formats in the [Claude Code hooks reference](https://code.claude.com/docs/en/hooks) (read 2026-12-10). Both **fail open**: an error of ours never stops a session or a settings reload.

**`hook claude-configchange`** runs when `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json` or a skill file changes while a session is open. This is how an agent that was talked into it (or a script it ran) could give itself new hooks, permissions or skills mid-session. The hook runs the same checks as `scan` on the changed file. If the change **brought in** a high or critical finding (`--block-at critical`: only critical), it answers `"decision": "block"`, and Claude Code keeps using the settings it had. Findings the file already had when the session started do not block, so an old setting you chose on purpose does not stop every later edit.

What to know:

- **Claude Code shows nothing when a reload is blocked**: the reference says a blocked change "surfaces no message to you or to Claude" and only writes a debug-log line. So the block is written to `~/.safetycatch/agent-blocked-reloads.json`, and the next session start tells you.
- **The file on disk is not changed.** The next session loads it. To get rid of the change, undo it on disk (`safetycatch-agent scan` shows what is wrong).
- A change that **removes the SafetyCatch action check** (`hook claude-pretooluse`) from a settings file that had it at session start is held back too (`safetycatch.hook-removed`).
- Managed policy files cannot be blocked (Claude Code ignores the decision); the hook leaves them alone.
- The findings each file had at session start are kept in `~/.safetycatch/agent-session-baseline.json` (rule ids and subjects only). Without it (no SessionStart hook), every high finding in a changed file counts as new.

**`hook claude-sessionstart`** runs when a session starts, resumes or is cleared (not after compaction). It never blocks. When there is something to say, it shows you a message (`systemMessage`) and gives Claude a short note (`additionalContext`) about:

- settings reloads that were blocked in an earlier session;
- agent files that changed since your seal (`safetycatch-agent seal`, user or project), or a seal that fails its integrity check;
- high and critical findings in this project's agent files (your own `~/.safetycatch/agent-ignore.json` applies). The note asks Claude to treat those files with suspicion and to tell you before acting on them.

When there is nothing to report, it prints nothing.

## Speed

The hook is a new Node.js process per tool call. To keep that cheap the engine is loaded only when it is needed: reading and editing ordinary files is answered from path rules alone. Measured on the (loaded) development machine on 2026-11-26, where an empty `node -e ""` took about 0.3 to 0.4 s: file tools about 0.5 s, shell commands about 1.6 s. Most of the shell figure is the import of safetycatch-engine, which compiles its Unicode-aware phrase rules when it loads; this is reported to the engine project (see ROADMAP).

The PostToolUse hook (0.16.0) is one more process after each matched tool call. Measured with the built tool on 2026-12-17 on the same loaded machine (7 runs each, median): about 0.28 s after a `Read` whose result held a token, 0.25 to 0.29 s for the PreToolUse hook on `Read` and `WebFetch`. It runs after the tool, so it delays the next step, not the tool itself. Leave the PostToolUse entry out if that cost matters more to you than the protection.

The malicious package list (0.8.0, a 5.4 MB chunk) is loaded only for commands that mention a package manager. It is searched in place, without building an index: on 2026-12-10 an `npm install` command took about 0.2 s in total, 20 to 30 ms more than `ls`.

## Limits

- **Static.** The command text is analysed, not executed: variables built at run time, encodings the engine does not decode, aliases and scripts written to disk and run later are not seen.
- **Only the tools in the matcher.** Sub-agents, plugins and MCP servers that act outside Claude Code's tools are not covered.
- **The hook can be removed.** Anything that can edit your settings can delete the hook. The hook blocks the agent from doing so through `Write`, `Edit` and common shell forms, and `safetycatch-agent verify` / `safetycatch-agent watch` report a changed settings file, but this is detection, not prevention. With the ConfigChange hook installed, a mid-session change that takes `hook claude-pretooluse` out of a settings file that had it at session start is held back like a dangerous change (`safetycatch.hook-removed`) and reported at the next start. Since 0.14.0 the same applies to deleting such a file (if Claude Code reports the deletion, which is not documented), to narrowing the hook's matcher so that `Bash`, `PowerShell`, `Read`, `Write`, `Edit` or MCP tools are no longer covered, and to `disableAllHooks` in any settings file while the hook is registered elsewhere. The edited file still takes effect in the next session.
- **Search and MCP tools.** `Grep` searches that reach credential folders are treated like reading them (since 0.14.0); `Glob` patterns that reach them ask instead (since 0.15.0), because Glob only lists names. MCP tools' path arguments and process tools' input are checked by argument name, so a server that uses unusual argument names is not covered.
- **Hooks do not run everywhere.** `disableAllHooks`, `--bare` and safe mode switch user hooks off; a project file that sets `disableAllHooks` is reported by `safetycatch-agent scan` (`settings.hooks-disabled`).
- **Time of check versus time of use.** The command that is checked is the command Claude Code runs, but files it refers to can change between the check and the run.
- **English patterns.** Prompt-injection phrasing in other languages is not recognised yet.

## Trying it by hand

Put a hook input into a file and pipe it in (do not pass commands as arguments):

```bash
printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pnpm test"}}' > in.json
node dist/safetycatch-agent.mjs hook claude-pretooluse < in.json; echo "exit: $?"
```

No output and exit code 0 means "nothing to add". A blocked call prints the JSON shown above.
