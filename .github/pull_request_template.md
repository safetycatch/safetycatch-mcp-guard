## What this changes

<!-- One or two sentences, and the issue it closes if there is one ("Closes #12"). -->

## How it was checked

- [ ] `pnpm run check` passes (types, tests and build)
- [ ] New behaviour has a test; detection changes include examples that must and must not warn
- [ ] Test data is defanged (`example.com`, `*.invalid`, `203.0.113.0/24`); no real payloads, personal data or secrets
- [ ] CHANGELOG.md has a line under "Unreleased" for anything a user would notice
- [ ] No new network requests, telemetry or permissions (or the reason is explained below)
