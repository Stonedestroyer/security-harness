"""`harness doctor`: checks a machine + repository against the onboarding checklist."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

from .lockfiles import discover
from .secret_scan import is_sensitive_filename, tracked_files

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"


class Doctor:
    def __init__(self, root: Path):
        self.root = root
        self.results: list[tuple[str, str, str]] = []

    def add(self, status: str, title: str, detail: str = "") -> None:
        self.results.append((status, title, detail))

    def git(self, *args: str) -> str:
        try:
            return subprocess.run(["git", *args], cwd=self.root, capture_output=True, text=True, check=True).stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return ""

    # ------------------------------------------------------------------ checks
    def check_python(self) -> None:
        v = sys.version_info
        if v >= (3, 11):
            self.add(OK, f"Python {v.major}.{v.minor}")
        else:
            self.add(WARN, f"Python {v.major}.{v.minor}", "3.11+ needed to read poetry.lock / uv.lock")

    def check_git(self) -> None:
        if not shutil.which("git"):
            self.add(FAIL, "git not installed")
            return
        if self.git("rev-parse", "--is-inside-work-tree") != "true":
            self.add(WARN, "Not inside a git repository", "Run `git init` - hooks and secret scanning need git.")
            return
        hooks = self.git("config", "--get", "core.hooksPath")
        if hooks.replace("\\", "/").rstrip("/") == ".githooks":
            self.add(OK, "Git hooks installed (core.hooksPath=.githooks)")
        else:
            self.add(FAIL, "Git hooks not installed", "Run `python harness.py install-hooks`.")
        if not self.git("config", "--get", "user.email"):
            self.add(WARN, "git user.email not set", "Commits should be attributable: git config --global user.email you@company.com")
        if self.git("config", "--get", "commit.gpgsign") == "true":
            self.add(OK, "Commit signing enabled")
        else:
            self.add(INFO, "Commit signing not enabled", "Recommended: see docs/secrets.md#signing-commits")

    def check_gitignore(self) -> None:
        gi = self.root / ".gitignore"
        text = gi.read_text(encoding="utf-8", errors="replace") if gi.exists() else ""
        missing = [p for p in (".env", "*.pem", "*.key") if p not in text]
        if missing:
            self.add(FAIL, ".gitignore does not cover secret files", f"Add: {', '.join(missing)}")
        else:
            self.add(OK, ".gitignore covers .env / keys")

    def check_tracked_secrets(self) -> None:
        try:
            files = tracked_files(self.root)
        except Exception:  # noqa: BLE001
            return
        bad = [f for f in files if is_sensitive_filename(f)]
        if bad:
            self.add(FAIL, "Credential-looking files are committed", ", ".join(bad[:10]) +
                     " - remove them, rotate the secrets, and see docs/incident-response.md")
        else:
            self.add(OK, "No credential files tracked by git")

    def check_claude(self) -> None:
        settings = self.root / ".claude" / "settings.json"
        if not settings.exists():
            self.add(FAIL, "No .claude/settings.json", "Copy it from the security-harness repo.")
        else:
            try:
                data = json.loads(settings.read_text(encoding="utf-8"))
                perms = data.get("permissions", {})
                if perms.get("deny") and data.get("hooks", {}).get("PreToolUse"):
                    self.add(OK, "Claude Code project guardrails present (deny rules + hooks)")
                else:
                    self.add(WARN, "Claude Code settings lack deny rules or hooks")
            except ValueError as exc:
                self.add(FAIL, ".claude/settings.json is invalid JSON", str(exc))

        for path, scope in ((self.root / ".claude" / "settings.local.json", "local"),
                            (Path.home() / ".claude" / "settings.json", "user")):
            if not path.exists():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                self.add(WARN, f"{scope} Claude settings unreadable", str(path))
                continue
            perms = data.get("permissions", {})
            if perms.get("defaultMode") == "bypassPermissions" or data.get("skipDangerousModePermissionPrompt"):
                self.add(FAIL, f"{scope} Claude settings bypass permissions", f"{path}: remove bypassPermissions")
            allow = perms.get("allow", [])
            broad = [a for a in allow if a in {"Bash", "Bash(*)", "Bash(*:*)", "Write", "Edit", "WebFetch", "mcp__*"}]
            if broad:
                self.add(WARN, f"{scope} Claude settings allow broad tools without prompting", f"{path}: {broad}")
            if data.get("enableAllProjectMcpServers"):
                self.add(WARN, f"{scope} settings auto-enable all project MCP servers", "Approve MCP servers one by one.")

        mcp = self.root / ".mcp.json"
        if mcp.exists():
            try:
                servers = list(json.loads(mcp.read_text(encoding="utf-8")).get("mcpServers", {}))
                self.add(INFO, f"Project defines MCP servers: {', '.join(servers) or 'none'}",
                         "Review each one's source and permissions (docs/claude-code.md#mcp-servers).")
            except ValueError:
                self.add(WARN, ".mcp.json is invalid JSON")

    def check_dependencies(self) -> None:
        found = discover(self.root)
        if not found.files and not found.warnings:
            self.add(INFO, "No dependency manifests found")
            return
        self.add(OK if not found.warnings else WARN,
                 f"Dependency files: {', '.join(found.files) or 'manifests only'}",
                 "\n".join(found.warnings))
        for tool, hint in (("npm", "npm outdated / npm audit"), ("osv-scanner", "broader lockfile support"),
                           ("gitleaks", "deeper secret scanning, incl. git history")):
            if shutil.which(tool):
                self.add(OK, f"{tool} available")
            elif tool != "npm":
                self.add(INFO, f"{tool} not installed", f"Optional: {hint}")

    def check_ci(self) -> None:
        wf = self.root / ".github" / "workflows"
        if wf.exists() and any(wf.glob("*.y*ml")):
            self.add(OK, "CI workflows present")
        else:
            self.add(WARN, "No CI workflows", "Copy .github/workflows/security.yml so checks run on every PR.")
        if (self.root / ".github" / "dependabot.yml").exists():
            self.add(OK, "Dependabot configured")
        else:
            self.add(WARN, "Dependabot not configured", "See templates/dependabot.yml")

    def run(self) -> int:
        checks: list[Callable[[], None]] = [
            self.check_python, self.check_git, self.check_gitignore, self.check_tracked_secrets,
            self.check_claude, self.check_dependencies, self.check_ci,
        ]
        for check in checks:
            try:
                check()
            except Exception as exc:  # noqa: BLE001
                self.add(WARN, f"{check.__name__} errored", str(exc))
        for status, title, detail in self.results:
            print(f"[{status:<4}] {title}")
            for line in filter(None, detail.splitlines()):
                print(f"         {line}")
        fails = sum(1 for s, *_ in self.results if s == FAIL)
        warns = sum(1 for s, *_ in self.results if s == WARN)
        print(f"\n{fails} failure(s), {warns} warning(s). See CHECKLIST.md for the full list.")
        return 1 if fails else 0
