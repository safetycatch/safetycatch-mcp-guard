// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0

import type { RiskLevel } from 'safetycatch-engine';

export type { RiskLevel };

export type AgentId =
  | 'claude-code'
  | 'claude-desktop'
  | 'cursor'
  | 'vscode'
  | 'windsurf'
  | 'gemini-cli'
  | 'codex-cli'
  | 'kiro-cli'
  | 'opencode'
  | 'openclaw'
  | 'antigravity'
  | 'zed'
  | 'other'
  | 'shared'
  | 'project-code';

export type Scope = 'user' | 'project';

/** What a discovered file is used for. Decides which checks run on it. */
export type FileKind =
  | 'settings' // agent settings (permissions, hooks, env, embedded MCP servers)
  | 'mcp' // a file whose main job is to define MCP servers
  | 'state' // large, frequently rewritten state file that also holds MCP servers
  | 'hooks' // a hooks-only file
  | 'instructions' // always-on instruction file (CLAUDE.md, AGENTS.md, GEMINI.md ...)
  | 'rules' // rule files
  | 'skill'
  | 'command' // custom command / prompt file
  | 'agent-def' // sub-agent or custom agent definition
  | 'script' // script run by the agent runtime (workflows)
  | 'package-json'
  | 'shell-script'
  | 'skill-script' // a script bundled in a skill folder
  | 'hook-script' // 0.9: a script in an agent or editor folder that a project hook or folder-open task runs
  | 'ci-workflow'
  | 'vscode-tasks' // .vscode/tasks.json and .zed/tasks.json (tasks that can run when the folder opens)
  | 'devcontainer' // 0.13: devcontainer.json (initializeCommand runs on the host before the container exists)
  | 'dotenv' // 0.13: project .env files, read for key names only (values are never kept or shown, except an endpoint's host)
  | 'ide-settings' // 0.14: editor project files that name programs to run (JetBrains .idea/workspace.xml; only PATH_TO_GIT is read)
  | 'vscode-workspace' // 0.15: *.code-workspace (settings and tasks blocks, read like .vscode/settings.json and tasks.json)
  | 'plugin-marketplace' // 0.15: Claude Code .claude-plugin/marketplace.json (plugin sources, inline plugin fields)
  | 'plugin-manifest'; // 0.15: Claude Code .claude-plugin/plugin.json (hooks, MCP servers and MCP bundles)

export type FileFormat = 'json' | 'toml' | 'yaml' | 'markdown' | 'text';

export interface DiscoveredFile {
  /** Absolute path on disk. Never printed; use `display`. */
  abs: string;
  /** Path for people: `~/...` for the home folder, `./...` for the project. */
  display: string;
  /** Stable key used in the seal: `home:<rel>` or `project:<rel>`. */
  key: string;
  agent: AgentId;
  scope: Scope;
  kind: FileKind;
  format: FileFormat;
  /** Id of the registry entry that matched. */
  spec: string;
  /** True for files that change constantly; they are not hashed into the seal. */
  volatile: boolean;
  /** True when the location and format were checked against official documentation. */
  verified: boolean;
  size: number;
  /** SHA-256 of the raw bytes (hex). Empty when the file could not be read. */
  sha256: string;
  /** Decoded text. Empty when unreadable. */
  text: string;
  /** Why the file could not be read or was only partly read. */
  problem?: 'too-large' | 'unreadable' | 'binary';
}

export type Transport = 'stdio' | 'http' | 'sse' | 'ws' | 'unknown';

/** One MCP server definition, normalised across agent formats. */
export interface McpServer {
  name: string;
  agent: AgentId;
  scope: Scope;
  /** Display path of the file that defines it. */
  file: string;
  fileKey: string;
  /** Extra context, for example the project path inside ~/.claude.json. */
  context?: string;
  transport: Transport;
  command: string;
  args: string[];
  env: Record<string, string>;
  cwd: string;
  url: string;
  headers: Record<string, string>;
  /** Other options that matter for security (trust flags, auto-approve lists ...). */
  options: Record<string, string>;
  disabled: boolean;
  /** 1-based line in the file where the server name appears, when found. */
  line?: number;
}

export interface ToolRecord {
  /** SHA-256 of the tool description. */
  description: string;
  /** SHA-256 of the canonical input schema. */
  schema: string;
}

export interface ProbeRecord {
  status: 'ok' | 'failed';
  era?: 'modern' | 'legacy';
  protocolVersion?: string;
  /** SHA-256 of the server's `instructions` text (empty string when none). */
  instructions?: string;
  tools?: Record<string, ToolRecord>;
  error?: string;
}

export interface AgentFinding {
  ruleId: string;
  severity: RiskLevel;
  title: string;
  /** What we saw and why it matters, in plain language. */
  detail: string;
  /** What to do next. */
  fix: string;
  /** Display path of the file. */
  file: string;
  agent: AgentId;
  scope: Scope;
  line?: number;
  /** The thing inside the file: an MCP server name, hook event, script name ... */
  subject?: string;
  /** Sanitised, redacted excerpt. Never a secret. */
  evidence?: string;
}

export interface ScanSummary {
  files: number;
  servers: number;
  findings: number;
  bySeverity: Record<RiskLevel, number>;
  level: RiskLevel;
}

export interface ScanResult {
  tool: string;
  version: string;
  engineVersion: string;
  home: string | null;
  project: string | null;
  files: DiscoveredFile[];
  servers: McpServer[];
  findings: AgentFinding[];
  summary: ScanSummary;
  /** Things the scan could not do; shown so "no findings" is never read as "safe". */
  notes: string[];
  /** Findings accepted in an ignore file: listed, but not counted in the summary. */
  accepted?: AcceptedFinding[];
}

/** A finding someone accepted in an ignore file, with their reason. */
export interface AcceptedFinding extends AgentFinding {
  acceptedReason: string;
  acceptedUntil?: string;
  acceptedIn: string;
}
