"""Lightweight secret scanner for commits, files written by Claude, and CI.

It is a safety net, not a replacement for a dedicated scanner such as gitleaks
or GitHub secret scanning -- enable those too (see docs/secrets.md).

Suppress a confirmed false positive by adding `secret-scan: allow` to the line.
"""

from __future__ import annotations

import math
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

ALLOW_MARKER = "secret-scan: allow"
MAX_BYTES = 1_000_000

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/]+")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI token", re.compile(r"\bpypi-AgE[A-Za-z0-9_\-]{50,}")),
    ("Credentials in URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^/\s:@'\"]{6,}@[^\s'\"]+", re.I)),
]

# key = "value" where the key looks sensitive and the value looks random
GENERIC = re.compile(
    r"""(?ix)
    \b(?P<key>[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth)[a-z0-9_.-]*)
    \s*[:=]\s*
    (?P<q>["'])(?P<value>[^"'\s]{12,})(?P=q)
    """
)
PLACEHOLDER = re.compile(
    r"(example|sample|dummy|placeholder|changeme|change_me|your[_-]|<|>|\$\{|\{\{|xxxx|\*\*\*|redacted|test|fake|todo|env\(|getenv|process\.env)",
    re.I,
)

SENSITIVE_FILENAMES = re.compile(
    r"(^|/)(\.env(\.[^/]*)?|id_rsa|id_dsa|id_ecdsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*\.jks|"
    r"\.npmrc|\.pypirc|\.netrc|credentials(\.json)?|service[-_]account.*\.json|.*\.tfstate)$",
    re.I,
)
SAFE_FILENAMES = re.compile(r"\.(example|sample|template|dist|defaults?)$|(^|/)\.env\.(example|sample|template)$", re.I)


@dataclass
class Hit:
    path: str
    line: int
    kind: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.kind}: {self.excerpt}"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(secret: str) -> str:
    return secret[:4] + "..." + f"[{len(secret)} chars]" if len(secret) > 8 else "[redacted]"


def scan_text(text: str, path: str = "<text>") -> list[Hit]:
    hits: list[Hit] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARKER in line:
            continue
        found = False
        for kind, pattern in PATTERNS:
            m = pattern.search(line)
            if m and kind == "Credentials in URL":
                password = re.match(r"[^:]+://[^:]+:([^@]+)@", m.group(0))
                pw = password.group(1) if password else ""
                if PLACEHOLDER.search(pw) or re.fullmatch(r"[A-Z_]+|\$\w+|%\w+%|password|pass|secret", pw, re.I):
                    m = None
            if m:
                hits.append(Hit(path, lineno, kind, redact(m.group(0))))
                found = True
                break
        if found:
            continue
        m = GENERIC.search(line)
        if m:
            value = m.group("value")
            if not PLACEHOLDER.search(value) and entropy(value) >= 3.5:
                hits.append(Hit(path, lineno, f"Possible hard-coded secret ({m.group('key')})", redact(value)))
    return hits


def is_sensitive_filename(path: str) -> bool:
    path = path.replace("\\", "/")
    return bool(SENSITIVE_FILENAMES.search(path)) and not SAFE_FILENAMES.search(path)


def _decode(data: bytes) -> Optional[str]:
    if len(data) > MAX_BYTES or b"\x00" in data[:8192]:
        return None  # binary or huge
    return data.decode("utf-8", errors="replace")


def scan_file(path: Path, display: Optional[str] = None) -> list[Hit]:
    try:
        text = _decode(path.read_bytes())
    except OSError:
        return []
    return scan_text(text, display or str(path)) if text is not None else []


def _git(args: list[str], cwd: Path) -> bytes:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True).stdout


def scan_paths(paths: Iterable[str], cwd: Path, staged: bool = False) -> tuple[list[Hit], list[str]]:
    hits: list[Hit] = []
    bad_names: list[str] = []
    for p in paths:
        if is_sensitive_filename(p):
            bad_names.append(p)
        if staged:
            try:
                text = _decode(_git(["show", f":{p}"], cwd))
            except subprocess.CalledProcessError:
                continue
            if text is not None:
                hits += scan_text(text, p)
        else:
            full = cwd / p
            if full.is_file():
                hits += scan_file(full, p)
    return hits, bad_names


def staged_files(cwd: Path) -> list[str]:
    out = _git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], cwd)
    return [p for p in out.decode().split("\0") if p]


def tracked_files(cwd: Path) -> list[str]:
    out = _git(["ls-files", "-z"], cwd)
    return [p for p in out.decode().split("\0") if p]
