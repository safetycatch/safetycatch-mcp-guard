# Instructions for coding agents: safetycatch-mcp-guard (`safetycatch-agent`)

This file is for AI coding agents and the people who direct them. CONTRIBUTING.md has the full contributor guide; this page lists the rules that most often go wrong. They apply to every task in this repository.

## Commands

```bash
pnpm install --frozen-lockfile        # the engine must sit next to this folder and be built (see CONTRIBUTING.md)
pnpm run check                        # docs check, typecheck, all tests, build: must pass
node --test --test-concurrency=2 "test/**/*.test.ts"   # tests only, gentle on low-memory machines
pnpm run knip                         # unused files, exports, dependencies (CI runs it)
pnpm run check:ascii                  # src, test and scripts must stay ASCII
pnpm run docs                         # regenerate docs/RULES.md and docs/SUPPORTED_AGENTS.md after catalog or registry changes
pnpm run release:pack                 # builds and installs the release package into a temp folder
pnpm run bench:provenance            # synthetic check of the session provenance guard
```

Never run a bare `node --test` without the test glob.

## Rules for every change

- Read the files you change and the code that calls them first. `docs/ARCHITECTURE.md` gives the map; `THREAT_MODEL.md` says what must stay true.
- Never write a working attack payload, real credential or real victim data to disk, not even in a test. Build attack shapes from harmless fragments (see the test helpers) and use reserved hosts such as `example.test`.
- Never weaken or delete a test to make a change pass. A test that encodes the old, wrong behaviour may be changed only with a CHANGELOG line that says why.
- A check that fails must never look like "safe": report "could not check" (or fail closed where the code already does).
- No network use and no telemetry in the product. No new runtime dependency without a reason in the CHANGELOG; no native binaries.
- Plain language in everything a person reads (warnings, README, CHANGELOG).
- Every user-visible change gets a CHANGELOG entry, updated README/docs where they describe the behaviour, and tests. When it adds or changes a requirement, update the matching `AGT-` requirement in the suite's SRS (https://github.com/safetycatch/safetycatch/tree/main/docs) or say in the pull request that it needs one.
- Commits: follow CONTRIBUTING.md. Do not tag, publish or release unless the maintainer asked for it.

## Specific to this repository

- Rules are data in `src/rules/catalog.ts`; every rule needs a positive and a negative case in `test/rule-cases.ts`, and `docs/RULES.md` is generated (a test fails when it is stale).
- Agent file locations live in `src/agents/registry.ts` with a `verified` flag. Mark a location verified only after reading the vendor's own documentation or source, and cite it in the CHANGELOG.
- The hook must never return "allow" and must fail closed for shell tools (exit 2). Session hooks and the PostToolUse hook fail open.
- Never write to a person's agent settings; `hook print-config` only prints.
- The engine is pinned for releases in `engine.lock.json`; do not change the engine from here.
