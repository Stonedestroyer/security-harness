# Dependency hygiene: avoiding outdated and malicious packages

Most of the code you ship, you didn't write. Every dependency is code from strangers that runs with
your app's permissions, and on `npm install`/`pip install` it can run on **your machine** too.

## The four ways dependencies hurt you

1. **Known vulnerabilities**: an old version has a published CVE. *Fix: keep up to date; audit.*
2. **Malicious packages**: typosquats (`reqeusts`), slopsquats (names AI tools hallucinate), or a
   hijacked maintainer account publishing a bad version. *Fix: vet before adding; wait a few days before taking new releases; lockfiles.*
3. **Abandoned packages**: no fixes will ever come. *Fix: replace them before they become a problem.*
4. **Dependency confusion**: a public package with your internal package's name. *Fix: scoped names, a single private registry, no `--extra-index-url`.*

## Workflow

```sh
python harness.py check-package npm some-lib      # before adding
npm install --save-exact some-lib                 # or: uv add some-lib / poetry add some-lib
python harness.py audit                           # after any change
git add package.json package-lock.json            # lockfile goes in the same commit
```

### Reading `harness audit`

- **Known vulnerabilities**: covers direct *and* transitive packages. Upgrade to the listed fixed
  version. If it's transitive, upgrade the direct parent, or use `overrides` (npm) / a constraint (pip).
  `UNKNOWN` severity is treated as High by `--fail-on`: an unclassified issue isn't the same as a harmless one.
- **Outdated**: `major` updates need reading the changelog; `minor`/`patch` should usually be taken quickly.
- **Deprecated / no release in 2y+**: plan a replacement.
- **NOT FOUND**: typo, private package, or removed from the registry (which is sometimes a sign of malware).
- **Warnings**: no lockfile or unpinned requirements mean the audit *can't* check you. Fix these first.

### Patch SLAs (see [roles.md](../roles.md))

Critical 48h · High 7 days · Medium 30 days · Low next cycle. If you can't meet one, record an
exception with the security lead and give it an expiry date.

## Vetting a package (2 minutes)

- `check-package` passes (exists, older than 30 days, not deprecated, not a look-alike).
- The registry page links to a real source repo, and the repo links back.
- Healthy signals: many downloads, several maintainers, recent releases, issues get answered.
- Look for an `install`/`postinstall` script in `package.json`. Ask why it needs one.
- Small transitive footprint (`npm ls`, `pip show`). A tiny helper shouldn't pull in 50 packages.
- Could you write it yourself in 20 lines? Then do that.

## Defensive settings

- **npm**: [templates/npmrc.recommended](../templates/npmrc.recommended) (`ignore-scripts`, `save-exact`).
  Use `npm ci` in CI so the lockfile is authoritative.
- **pnpm**: `minimumReleaseAge` delays installing brand-new versions; pnpm 10 doesn't run dependency
  build scripts unless you allow them.
- **uv**: `exclude-newer` gives a similar cooldown; `uv lock` + `uv sync --locked` in CI.
- **pip**: `pip-compile --generate-hashes` / `uv pip compile --generate-hashes`, then
  `pip install --require-hashes -r requirements.txt`.
- **Dependabot**: [templates/dependabot.yml](../templates/dependabot.yml) groups minor/patch updates and sets a `cooldown`.
- **GitHub Actions**: pin actions to a full commit SHA (see `.github/workflows/security.yml`).

## Going further

- [`osv-scanner`](https://github.com/google/osv-scanner): broader lockfile support (yarn, pnpm, Go, Rust, Maven…).
- `npm audit`, [`pip-audit`](https://github.com/pypa/pip-audit): ecosystem-native audits.
- [OpenSSF Scorecard](https://scorecard.dev): project health signals for a dependency.
- Software Bill of Materials (SBOM): `npm sbom`, `cyclonedx-py`. Know what you ship.
