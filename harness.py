#!/usr/bin/env python3
"""Security harness CLI.

  python harness.py doctor                    check this machine/repo against the checklist
  python harness.py audit [PATH]              vulnerable, outdated, deprecated & abandoned deps
  python harness.py secrets [--staged|--all]  scan for hard-coded credentials
  python harness.py check-package npm NAME    vet a package BEFORE installing it
  python harness.py install-hooks             enable the git pre-commit hook
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

if sys.version_info < (3, 9):
    sys.exit("security-harness needs Python 3.9 or newer.")

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from tools import audit, package_guard, secret_scan  # noqa: E402
from tools.doctor import Doctor  # noqa: E402
from tools.registry import NPM, PYPI  # noqa: E402


def cmd_doctor(args: argparse.Namespace) -> int:
    return Doctor(Path(args.path).resolve()).run()


def cmd_audit(args: argparse.Namespace) -> int:
    report = audit.run_audit(Path(args.path), check_outdated=not args.no_outdated, include_dev=not args.prod_only)
    if args.json:
        print(report.to_json())
    else:
        audit.print_report(report)
    code = audit.exit_code(report, args.fail_on)
    if not args.json:
        verdict = {0: "PASS", 1: f"FAIL (vulnerabilities at or above '{args.fail_on}')", 3: "INCOMPLETE (lookups failed)"}[code]
        print(f"Result: {verdict}")
    return code


def cmd_secrets(args: argparse.Namespace) -> int:
    cwd = Path(args.path).resolve()
    if args.staged:
        paths, staged = secret_scan.staged_files(cwd), True
    elif args.all:
        paths, staged = secret_scan.tracked_files(cwd), False
    else:
        paths, staged = args.files or secret_scan.tracked_files(cwd), False
    hits, bad_names = secret_scan.scan_paths(paths, cwd, staged=staged)
    for name in bad_names:
        print(f"{name}: credential-type file should not be committed (add it to .gitignore)")
    for hit in hits:
        print(hit)
    if hits or bad_names:
        print(
            f"\n{len(hits) + len(bad_names)} potential secret(s) found. Remove them and use environment variables "
            "or a secret manager.\nIf a real secret was ever committed or pushed, ROTATE IT - deleting it is not "
            "enough (docs/incident-response.md).\nFalse positive? Add `secret-scan: allow` to that line.",
            file=sys.stderr,
        )
        return 1
    print(f"No secrets found in {len(paths)} file(s).")
    return 0


def cmd_check_package(args: argparse.Namespace) -> int:
    eco = {"npm": NPM, "pypi": PYPI, "pip": PYPI}[args.ecosystem.lower()]
    worst = 0
    for name in args.names:
        verdict = package_guard.check_package(package_guard.PackageRequest(eco, name.lower(), name))
        label = {"allow": "OK  ", "ask": "WARN", "deny": "BLOCK"}[verdict.decision]
        print(f"[{label}] {eco}:{name}")
        for reason in verdict.reasons:
            print(f"        {reason}")
        worst = max(worst, {"allow": 0, "ask": 1, "deny": 2}[verdict.decision])
    return worst


def cmd_install_hooks(args: argparse.Namespace) -> int:
    try:
        subprocess.run(["git", "config", "core.hooksPath", ".githooks"], cwd=ROOT, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"Could not configure git hooks: {exc}", file=sys.stderr)
        return 1
    hook = ROOT / ".githooks" / "pre-commit"
    try:
        hook.chmod(hook.stat().st_mode | 0o111)
    except OSError:
        pass
    print("Git hooks enabled: secrets are scanned on every commit.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="check machine/repo setup")
    p.add_argument("path", nargs="?", default=".")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("audit", help="audit dependencies")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical", "none"],
                   help="exit 1 if a vulnerability at/above this severity exists (default: high)")
    p.add_argument("--no-outdated", action="store_true", help="skip outdated/deprecated checks (faster)")
    p.add_argument("--prod-only", action="store_true", help="ignore npm devDependencies")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("secrets", help="scan for hard-coded secrets")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--staged", action="store_true", help="scan files staged for commit")
    g.add_argument("--all", action="store_true", help="scan all tracked files (default)")
    p.add_argument("files", nargs="*")
    p.add_argument("--path", default=".")
    p.set_defaults(func=cmd_secrets)

    p = sub.add_parser("check-package", help="vet packages before installing")
    p.add_argument("ecosystem", choices=["npm", "pypi", "pip"])
    p.add_argument("names", nargs="+")
    p.set_defaults(func=cmd_check_package)

    p = sub.add_parser("install-hooks", help="enable the git pre-commit hook")
    p.set_defaults(func=cmd_install_hooks)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
