"""Rules for what an AI agent may run or touch without a human looking first.

Hooks can only *tighten* permissions: a rule here returns "deny" (blocked, the
reason is shown to Claude) or "ask" (a human must approve). Anything else falls
through to Claude Code's normal permission system.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from .secret_scan import SAFE_FILENAMES


@dataclass
class Rule:
    decision: str  # "deny" | "ask"
    pattern: re.Pattern[str]
    reason: str


def _r(decision: str, pattern: str, reason: str) -> Rule:
    return Rule(decision, re.compile(pattern, re.I | re.S), reason)


SECRET_PATH = (
    # `.env` only at a path boundary, so `process.env.FOO` / `os.environ` don't trip it
    r"(?:(?:(?<=[\s/\\'\"=:])|(?<![\s\S]))\.env(?!\.(?:example|sample|template)\b)(?:\.[\w.-]+)?\b|\.ssh[/\\]|id_(?:rsa|dsa|ecdsa|ed25519)\b|"
    r"\.aws[/\\]credentials|\.aws[/\\]config|\.config[/\\]gcloud|\.azure[/\\]|\.kube[/\\]config|"
    r"\.docker[/\\]config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.pgpass|"
    r"[\w.-]+\.(?:pem|key|p12|pfx|jks|keystore)\b|\.gnupg[/\\]|credentials\.json|"
    r"service[-_]?account[\w.-]*\.json|\.tfstate\b|secrets?\.(?:ya?ml|json|toml)\b)"
)
READERS = r"(?:cat|less|more|head|tail|bat|type|nl|od|xxd|hexdump|strings|grep|rg|ag|awk|sed|cut|sort|base64|gc|get-content|select-string|copy|cp|scp|rsync|curl|wget|nc|openssl|gpg|python[0-9.]*|node|ruby|perl)"

BASH_RULES: list[Rule] = [
    # --- destructive
    _r("deny", r"\brm\s+(?:-[a-z]*\s+)*-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\s+(?:--\s+)?(?:/|~|\$HOME|\*|\.)(?:\s|/?\*?$|/\s)",
       "Recursive force-delete of /, ~, $HOME, . or * is blocked. Delete specific paths instead."),
    _r("deny", r"\b(?:mkfs(?:\.\w+)?|diskpart|format\s+[a-z]:)\b|\bdd\b[^|;&\n]*\bof=/dev/(?!null\b)",
       "Disk formatting / raw device writes are blocked."),
    _r("deny", r":\(\)\s*\{\s*:\|:&\s*\};:", "Fork bomb."),
    _r("deny", r"\b(?:chmod|icacls)\b[^|;&\n]*(?:-R\s+)?(?:777|a\+rwx|everyone:\(?f)", "World-writable permissions are blocked."),
    _r("deny", r"\bRemove-Item\b[^|;&\n]*-Recurse[^|;&\n]*(?:\s[A-Z]:\\\s*$|\s~\s*$|\s\$HOME)", "Recursive delete of a drive/home directory is blocked."),

    # --- remote code execution straight from the internet
    _r("deny", r"\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby)\b",
       "Piping a download straight into a shell/interpreter runs unreviewed code. Download, inspect, then run."),
    _r("deny", r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b.*\|\s*(?:iex|invoke-expression)\b|\biex\s*\(.*(?:downloadstring|iwr|irm)",
       "Download-and-execute (iwr | iex) is blocked. Download, inspect, then run."),
    _r("deny", r"\b(?:bash|sh|zsh)\s+(?:-c\s+)?[\"']?\$\((?:curl|wget)", "Executing a downloaded script inline is blocked."),

    # --- bypassing safety controls
    _r("deny", r"\bgit\b[^|;&\n]*\s--no-verify\b|\bgit\b[^|;&\n]*\scommit\b[^|;&\n]*\s-n\b",
       "Skipping git hooks (--no-verify) bypasses the secret scanner. Fix the finding instead."),
    _r("deny", r"\bgit\s+config\b[^|;&\n]*\bcore\.hooksPath\b(?!\s+\.githooks\b)", "Changing core.hooksPath would disable the harness git hooks."),
    _r("deny", r"\bgit\s+config\b[^|;&\n]*\bhttp\.sslVerify\s+false|\bnpm\s+config\s+set\s+strict-ssl\s+false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|PYTHONHTTPSVERIFY\s*=\s*0|--insecure\b|\bcurl\b[^|;&\n]*\s-k\b",
       "Disabling TLS certificate verification is blocked."),
    _r("ask", r"--trusted-host\b|--index-url\b|--extra-index-url\b|\bnpm\s+config\s+set\s+registry\b|--registry[= ]",
       "Installing from a non-default package index - confirm the source is trusted (dependency confusion risk)."),
    _r("ask", r"--dangerously-skip-permissions|bypassPermissions", "Disabling Claude Code permission checks needs explicit human approval."),

    # --- secrets
    _r("deny", rf"\b{READERS}\b[^|;&\n]*{SECRET_PATH}",
       "Reading or copying credential files is blocked so secrets never enter the AI context or logs."),
    _r("deny", rf"(?:<|\bsource\b|^\s*\.\s)\s*\S*{SECRET_PATH}", "Reading credential files is blocked."),
    _r("ask", r"^\s*(?:printenv|env|set|export\s+-p|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:)\s*$|\b(?:printenv|env)\s*\|",
       "Dumping all environment variables can expose secrets in the transcript."),
    _r("deny", r"\becho\b[^|;&\n]*\$\{?\w*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)\w*\}?",
       "Printing secret environment variables is blocked."),

    # --- data exfiltration / publishing / irreversible remote actions
    _r("ask", r"\bcurl\b[^|;&\n]*(?:\s-d\s*@|\s--data(?:-binary|-raw|-urlencode)?[= ]\s*@|\s-F\s*\S*=@|\s-T\s|\s--upload-file\b)",
       "Uploading a local file to a remote server - confirm the destination and contents."),
    _r("ask", r"\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bpoetry\s+publish\b|\buv\s+publish\b|\bgem\s+push\b|\bcargo\s+publish\b|\bdocker\s+push\b",
       "Publishing a package/image is irreversible - a human must approve."),
    _r("ask", r"\bgit\s+push\b[^|;&\n]*(?:\s--force\b|\s-f\b|\s--force-with-lease\b|\s\+\w)", "Force-pushing rewrites shared history."),
    _r("ask", r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--\s+\.|restore\s+\.)", "This discards uncommitted work."),
    _r("ask", r"\bgh\s+(?:repo\s+(?:delete|edit\s+--visibility)|secret\s+|release\s+delete|api\s+[^|;&\n]*-X\s*(?:DELETE|PUT|PATCH))",
       "This changes repository settings/secrets on GitHub."),
    _r("ask", r"\b(?:terraform|tofu)\s+(?:apply|destroy)\b|\bkubectl\s+(?:delete|apply)\b|\baws\b[^|;&\n]*\s(?:delete|terminate|rm|put-bucket-policy)",
       "Infrastructure-changing command - a human must approve."),
    _r("ask", r"\bsudo\b|\brunas\b|Start-Process[^|;&\n]*-Verb\s+RunAs", "Elevated privileges requested."),
    _r("ask", r"\bnpm\b[^|;&\n]*\s--unsafe-perm\b|\bnpm\s+config\s+set\s+ignore-scripts\s+false",
       "Re-enabling unrestricted install scripts lets packages run arbitrary code on install."),
]

PROTECTED_CONFIG = re.compile(
    r"(^|[/\\])(\.claude[/\\](settings(\.local)?\.json|hooks[/\\])|\.githooks[/\\]|\.github[/\\]workflows[/\\]|"
    r"\.github[/\\]dependabot\.ya?ml|CODEOWNERS$|tools[/\\](command_guard|package_guard|secret_scan)\.py$)",
    re.I,
)
SECRET_FILE = re.compile(rf"(^|[/\\]){SECRET_PATH}", re.I)


def check_bash(command: str) -> Optional[tuple[str, str]]:
    """Return (decision, reason) for the most severe matching rule, or None."""
    worst: Optional[tuple[str, str]] = None
    for rule in BASH_RULES:
        if rule.pattern.search(command):
            if rule.decision == "deny":
                return rule.decision, rule.reason
            worst = worst or (rule.decision, rule.reason)
    return worst


def check_path(tool: str, path: str) -> Optional[tuple[str, str]]:
    norm = path.replace("\\", "/")
    if SECRET_FILE.search(norm) and not SAFE_FILENAMES.search(norm):
        if tool in {"Read", "NotebookRead", "Grep"}:
            return "deny", f"{path} looks like a credentials file. Its contents must not enter the AI context; ask the human to check it."
        return "ask", f"{path} looks like a credentials file. A human should edit secrets directly."
    if tool in {"Edit", "MultiEdit", "Write", "NotebookEdit"} and PROTECTED_CONFIG.search(norm):
        return "ask", f"{path} is a security control (permissions, hooks, CI, or guard rules). A human must approve changes to it."
    return None
