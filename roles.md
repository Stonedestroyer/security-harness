# Roles & responsibilities

Who owns which part of security for a project that uses this harness. In small teams one
person holds several roles; what matters is that **every row has a named owner**.
Fill in the table for your team and keep it current. Onboarding isn't finished until a newcomer knows who to ask.

| Role | Owner | Backup |
|---|---|---|
| Security lead | _name_ | _name_ |
| Dependency steward | _name_ | _name_ |
| Claude / AI tooling owner | _name_ | _name_ |
| Code reviewers (CODEOWNERS) | _team_ | |
| Incident commander (on-call) | _rotation_ | |
| Newcomer buddy | _per hire_ | |

---

## Newcomer (you, first 90 days)
- Work through [CHECKLIST.md](CHECKLIST.md); run `python harness.py doctor` until it shows no failures.
- Never commit secrets, never bypass hooks (`--no-verify`), never run Claude Code with permission checks disabled.
- Treat every AI-suggested package, command and snippet as unreviewed code from a stranger.
- **Report early.** If you leaked a key or ran something suspicious, tell the incident commander right away. Fast reporting is never punished; hiding a mistake is.
- **Can approve:** nothing security-sensitive alone. Ask your buddy.

## Newcomer buddy
- Pairs on the first Claude Code session and the first dependency upgrade.
- Reviews the newcomer's first PRs with the review checklist in [docs/claude-code.md](docs/claude-code.md#reviewing-ai-generated-code).
- Signs off the onboarding checklist.

## Developer
- Keeps the harness active in their repos: hooks installed, `.claude/settings.json` unchanged.
- Adds dependencies only after `python harness.py check-package`; commits lockfiles.
- Fixes `audit` findings in code they own; writes the security notes in PR descriptions.
- **Can approve:** routine PRs; Claude permission prompts for commands they understand.

## Code reviewer
- Reviews AI-generated code with the same rigour as human code. "Claude wrote it" is not a review.
- Must approve any change to: `.claude/`, `.githooks/`, `.github/workflows/`, `tools/*_guard.py`, auth, crypto, or new dependencies.
- Rejects PRs that weaken a control without a written reason and the security lead's OK.

## Dependency steward
- Triages Dependabot PRs and the weekly CI audit, every week.
- SLA to patch or mitigate: **Critical 48h · High 7 days · Medium 30 days · Low next cycle**.
- Removes or replaces deprecated and abandoned packages flagged by `harness audit`.
- Approves non-default package registries and new direct dependencies with install scripts.

## Claude / AI tooling owner
- Owns `.claude/settings.json`, hook scripts, `CLAUDE.md`, and the list of approved MCP servers, plugins and skills.
- Reviews proposed new MCP servers (source, permissions, maintainer) before anyone enables them.
- Pushes org-wide **managed settings** (e.g. `disableBypassPermissionsMode`) for company machines.
- Updates the guard rules when a false positive blocks real work, or a new risky pattern shows up.

## Security lead
- Owns this harness, the checklist, and the exceptions register (who accepted which risk, until when).
- Approves exceptions to any rule here, in writing and with an expiry date.
- Runs a short review each quarter: rotate long-lived keys, check access lists, update the docs.

## Incident commander
- Runs [docs/incident-response.md](docs/incident-response.md): contain → rotate → investigate → communicate.
- Has the authority to revoke credentials and freeze deploys without waiting for approval.
- Writes a blameless post-incident note within 5 working days.

---

### Who approves what (quick reference)

| Action | Needs approval from |
|---|---|
| New direct dependency | Developer + code reviewer (`check-package` output in PR) |
| Dependency from a non-default registry / git URL | Dependency steward |
| Change to `.claude/`, hooks, CI, guard rules | Code reviewer + Claude tooling owner |
| Enabling a new MCP server / plugin | Claude tooling owner |
| Ignoring a High/Critical vulnerability | Security lead (exception with expiry) |
| Force-push to a shared branch, publishing a package | Code reviewer + repo owner |
| Rotating a leaked secret | Nobody. Do it immediately, then tell the incident commander |
