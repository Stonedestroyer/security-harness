# Security checklist

Copy this into your onboarding ticket and tick items off. `python harness.py doctor` checks the
items marked 🤖 automatically.

## Day 1: your machine & accounts
- [ ] Full-disk encryption on (BitLocker / FileVault / LUKS); screen locks automatically after ≤5 min.
- [ ] OS, browser, and IDE set to auto-update.
- [ ] Password manager installed; every work account has a unique generated password.
- [ ] MFA on GitHub, email, cloud consoles, the package registry, and Claude/Anthropic. Use passkeys or a security key where you can; avoid SMS.
- [ ] SSH key with a passphrase (`ssh-keygen -t ed25519`), or GitHub CLI auth. No passwordless keys copied between machines.
- [ ] 🤖 `git config --global user.email` set to your work address.
- [ ] Commit signing set up (SSH or GPG): [docs/secrets.md](docs/secrets.md#signing-commits).
- [ ] Read [roles.md](roles.md) and know who your incident contact is.

## Day 1: Claude Code
- [ ] Read [docs/claude-code.md](docs/claude-code.md).
- [ ] 🤖 Never run with `--dangerously-skip-permissions` / `bypassPermissions` on your own machine. Only inside a disposable container or VM with no secrets.
- [ ] 🤖 No broad allow rules (`Bash`, `Bash(*)`, `Write`) in `~/.claude/settings.json`.
- [ ] Check `/permissions` and `/hooks` in a harness project: you should see the deny rules and both hooks.
- [ ] Only approved MCP servers / plugins / skills (ask the Claude tooling owner). 🤖 `enableAllProjectMcpServers` is off.
- [ ] Never paste secrets, customer data, or production logs into a prompt.
- [ ] Know that anything Claude *reads* (web pages, issues, READMEs, dependency code) can carry hidden instructions (prompt injection).

## Every repository
- [ ] 🤖 Harness hooks installed: `python harness.py install-hooks`.
- [ ] 🤖 `.gitignore` covers `.env`, keys, and credential files; 🤖 none are already tracked.
- [ ] `.env.example` with placeholders is committed; real `.env` is not.
- [ ] 🤖 Lockfile committed for every manifest (`package-lock.json`, `uv.lock`, `poetry.lock`, pinned `requirements.txt`).
- [ ] 🤖 CI security workflow + Dependabot configured.
- [ ] Branch protection on `main`: PR review required, status checks required, no force-push.
- [ ] GitHub secret scanning + push protection enabled (Settings → Code security).
- [ ] `CODEOWNERS` covers `.claude/`, `.github/`, `.githooks/`, `tools/`.

## Every time you add or update a dependency
- [ ] `python harness.py check-package npm|pypi <name>`: exists, not brand new, not a look-alike, not deprecated.
- [ ] Check it's the real project: repo link, maintainers, weekly downloads, recent activity.
- [ ] Do you actually need it? A 10-line helper beats a new dependency.
- [ ] Pin the exact version and commit the lockfile diff.
- [ ] `python harness.py audit` passes; no new High/Critical findings.
- [ ] Install scripts: npm with `ignore-scripts=true` ([templates/npmrc.recommended](templates/npmrc.recommended)).

## Every pull request
- [ ] 🤖 `python harness.py secrets --staged` clean (the pre-commit hook does this).
- [ ] You read and understand every line, **especially lines Claude wrote**: [review checklist](docs/claude-code.md#reviewing-ai-generated-code).
- [ ] Inputs validated; queries parameterized; output encoded; authz checked on every endpoint.
- [ ] No secrets, tokens, or personal data in code, tests, logs, or screenshots.
- [ ] Changes to security controls (`.claude/`, hooks, CI) explained in the PR description.
- [ ] CI is green. Don't merge with `security` failing.

## Weekly / monthly
- [ ] Weekly: triage Dependabot PRs and the scheduled `security` workflow (dependency steward).
- [ ] Monthly: `python harness.py audit` on each repo you own; remove unused dependencies.
- [ ] Quarterly: rotate long-lived keys; review who has access to repos, cloud, and registries.

## If something goes wrong
- [ ] Secret leaked, odd package installed, or Claude ran something unexpected → follow [docs/incident-response.md](docs/incident-response.md). **Rotate first, investigate second, tell someone immediately.**
