# Security Harness

A starter kit for people new to security work. It turns the basic rules into **guardrails that run
on their own**, so you're protected while you're still learning them.

| Risk | What the harness does |
|---|---|
| **AI assistant (Claude Code) does something unsafe** | Project settings + hooks block secret-file reads, `curl \| sh`, `--no-verify`, TLS-disabling, destructive deletes. A human must approve pushes, publishing, and infrastructure changes. |
| **Hallucinated or typosquatted packages** ("slopsquatting") | Every `npm/pip/uv/poetry/npx/uvx install` Claude runs is checked against the registry first. Packages that don't exist are blocked. Brand-new, deprecated, or look-alike packages need human approval. |
| **Outdated / vulnerable dependencies** | `harness audit` checks lockfiles against [OSV.dev](https://osv.dev) and flags outdated, deprecated and abandoned packages. It runs in CI on every PR and weekly, with Dependabot set up. |
| **Leaked secrets** | Secret scanner runs on every commit, on every file Claude writes, and in CI. |
| **Not knowing what "good" looks like** | [CHECKLIST.md](CHECKLIST.md), [roles.md](roles.md), and guides in [docs/](docs/). |

No third-party dependencies. Python 3.9+ standard library only (3.11+ to read `poetry.lock`/`uv.lock`),
so the harness itself has nothing to go out of date. Works on Windows, macOS and Linux.

## Quick start

```sh
git clone <this repo> && cd security-harness
python harness.py install-hooks     # secret scan on every commit
python harness.py doctor            # check your machine + repo against the checklist
python harness.py audit             # vulnerable / outdated dependencies
python -m unittest discover -s tests
```

Open the folder with `claude` and the guardrails in `.claude/settings.json` load automatically.
Run `/hooks` and `/permissions` inside Claude Code to see them.

## Commands

| Command | Purpose |
|---|---|
| `python harness.py doctor` | Setup check: hooks, `.gitignore`, committed credential files, risky Claude settings (user + project), lockfiles, CI. |
| `python harness.py audit [PATH] [--fail-on high] [--json] [--prod-only]` | Known CVEs (direct + transitive), outdated/deprecated/abandoned direct deps, missing lockfiles, unpinned requirements. Exit `1` = vulns ≥ threshold, `3` = lookups failed. |
| `python harness.py check-package npm|pypi NAME...` | Vet a package **before** adding it: does it exist, how old is it, is it deprecated, is it a look-alike? |
| `python harness.py secrets [--staged|--all|FILES]` | Scan for API keys, private keys, tokens, credentialed URLs, and high-entropy passwords. |
| `python harness.py install-hooks` | Point git at `.githooks/` (pre-commit secret scan + dependency audit). |

Supported lockfiles: `package-lock.json`, `npm-shrinkwrap.json`, `requirements*.txt` (pinned), `poetry.lock`, `uv.lock`.
`yarn.lock`, `pnpm-lock.yaml`, `bun.lock` and `Pipfile.lock` are detected and reported, with a pointer to the right tool
(`osv-scanner` covers all of them).

## Adopting it in your own project

Copy these into the project root:

```
.claude/settings.json   .claude/hooks/   CLAUDE.md (merge with yours)
tools/   harness.py   .githooks/   .gitignore (merge)
.github/workflows/security.yml   templates/dependabot.yml -> .github/dependabot.yml
```

Then run `python harness.py install-hooks && python harness.py doctor`. Fill in [roles.md](roles.md).

## Layout

```
harness.py                 CLI entry point
tools/
  audit.py                 dependency audit (OSV + registries)
  lockfiles.py             manifest / lockfile discovery and parsing
  registry.py              npm, PyPI, OSV.dev clients (HTTPS, no credentials)
  package_guard.py         pre-install vetting (slopsquatting / typosquatting)
  command_guard.py         rules for risky shell commands & secret paths
  secret_scan.py           secret detection
  doctor.py                setup checker
.claude/settings.json      Claude Code permissions + hook wiring
.claude/hooks/             PreToolUse guard, PostToolUse secret scan
CLAUDE.md                  standing security instructions for Claude
.githooks/pre-commit       commit-time checks
.github/                   CI workflow + Dependabot
templates/                 dependabot.yml, .npmrc, .env.example for your projects
docs/                      guides (Claude Code, dependencies, secrets, incident response)
CHECKLIST.md  roles.md  SECURITY.md
tests/                     offline unit tests
```

## Limits (read this)

Guardrails reduce risk; they don't remove it. The hook rules are pattern-based, so someone determined
(or a prompt-injected model) can phrase a command they don't catch. That's why the
permission prompts still matter and why you still need to **read what you approve**. The secret scanner
catches common formats only: also enable GitHub secret scanning + push protection, and consider
[gitleaks](https://github.com/gitleaks/gitleaks). See [docs/claude-code.md](docs/claude-code.md#what-the-harness-cannot-do).
