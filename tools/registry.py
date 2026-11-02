"""Clients for public package registries and the OSV.dev vulnerability database.

Only HTTPS GET/POST to well-known public endpoints; no credentials are ever sent.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from . import __version__

USER_AGENT = f"security-harness/{__version__} (+https://osv.dev)"
DEFAULT_TIMEOUT = 10

NPM = "npm"
PYPI = "PyPI"


class RegistryError(RuntimeError):
    """Network or protocol failure talking to a registry (not 'package missing')."""


def _request(url: str, payload: Any = None, timeout: float = DEFAULT_TIMEOUT) -> Optional[Any]:
    """Return decoded JSON, None on HTTP 404, raise RegistryError otherwise."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            **({"Content-Type": "application/json"} if data else {}),
        },
        method="POST" if data else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https only)
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise RegistryError(f"{url}: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise RegistryError(f"{url}: {exc}") from exc


def _parse_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_pypi(name: str) -> str:
    """PEP 503 normalisation: 'Foo_Bar.baz' -> 'foo-bar-baz'."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class PackageInfo:
    ecosystem: str
    name: str
    exists: bool
    latest: Optional[str] = None
    created: Optional[datetime] = None
    latest_released: Optional[datetime] = None
    deprecated: Optional[str] = None
    version_count: int = 0
    notes: list[str] = field(default_factory=list)

    def age_days(self, now: Optional[datetime] = None) -> Optional[int]:
        if not self.created:
            return None
        return ((now or datetime.now(timezone.utc)) - self.created).days

    def days_since_release(self, now: Optional[datetime] = None) -> Optional[int]:
        if not self.latest_released:
            return None
        return ((now or datetime.now(timezone.utc)) - self.latest_released).days


def npm_info(name: str, timeout: float = DEFAULT_TIMEOUT) -> PackageInfo:
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    data = _request(url, timeout=timeout)
    if data is None or "versions" not in data:
        return PackageInfo(NPM, name, exists=False)
    times = data.get("time", {})
    latest = data.get("dist-tags", {}).get("latest")
    manifest = data["versions"].get(latest, {}) if latest else {}
    info = PackageInfo(
        NPM,
        name,
        exists=True,
        latest=latest,
        created=_parse_time(times.get("created")),
        latest_released=_parse_time(times.get(latest)) if latest else None,
        deprecated=manifest.get("deprecated") or None,
        version_count=len(data["versions"]),
    )
    if not data["versions"]:
        info.notes.append("package has no published versions (possibly unpublished)")
    return info


def pypi_info(name: str, timeout: float = DEFAULT_TIMEOUT) -> PackageInfo:
    url = f"https://pypi.org/pypi/{urllib.parse.quote(normalize_pypi(name))}/json"
    data = _request(url, timeout=timeout)
    if data is None:
        return PackageInfo(PYPI, name, exists=False)
    info_block = data.get("info", {})
    releases = data.get("releases", {})
    uploads = [
        _parse_time(f.get("upload_time_iso_8601"))
        for files in releases.values()
        for f in files
    ]
    uploads = [u for u in uploads if u]
    latest_files = data.get("urls", [])
    latest_time = max(
        (t for t in (_parse_time(f.get("upload_time_iso_8601")) for f in latest_files) if t),
        default=None,
    )
    info = PackageInfo(
        PYPI,
        name,
        exists=True,
        latest=info_block.get("version"),
        created=min(uploads) if uploads else None,
        latest_released=latest_time,
        version_count=len(releases),
    )
    if any("Development Status :: 7 - Inactive" in c for c in info_block.get("classifiers") or []):
        info.deprecated = "marked 'Development Status :: 7 - Inactive' by its maintainers"
    if latest_files and all(f.get("yanked") for f in latest_files):
        info.notes.append(f"latest release {info.latest} is yanked")
    return info


def package_info(ecosystem: str, name: str, timeout: float = DEFAULT_TIMEOUT) -> PackageInfo:
    if ecosystem == NPM:
        return npm_info(name, timeout)
    if ecosystem == PYPI:
        return pypi_info(name, timeout)
    raise ValueError(f"unsupported ecosystem: {ecosystem}")


# --------------------------------------------------------------------------- OSV

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
OSV_BATCH_LIMIT = 1000

SEVERITY_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def osv_query_batch(
    packages: Iterable[tuple[str, str, str]], timeout: float = 30
) -> list[list[str]]:
    """packages: (ecosystem, name, version). Returns vuln IDs per package, same order."""
    items = list(packages)
    results: list[list[str]] = []
    for start in range(0, len(items), OSV_BATCH_LIMIT):
        chunk = items[start : start + OSV_BATCH_LIMIT]
        payload = {
            "queries": [
                {"package": {"ecosystem": eco, "name": name}, "version": version}
                for eco, name, version in chunk
            ]
        }
        data = _request(OSV_BATCH_URL, payload=payload, timeout=timeout) or {}
        batch = data.get("results", [])
        if len(batch) != len(chunk):
            raise RegistryError("OSV returned an unexpected number of results")
        for entry in batch:
            results.append([v["id"] for v in entry.get("vulns", []) or []])
    return results


def osv_vuln(vuln_id: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    return _request(OSV_VULN_URL + urllib.parse.quote(vuln_id), timeout=timeout) or {"id": vuln_id}


def osv_severity(vuln: dict) -> str:
    """Best-effort qualitative severity (GitHub advisories expose one in database_specific)."""
    candidates = [vuln.get("database_specific", {}).get("severity")]
    for affected in vuln.get("affected", []):
        candidates.append((affected.get("ecosystem_specific") or {}).get("severity"))
        candidates.append((affected.get("database_specific") or {}).get("severity"))
    for sev in candidates:
        if isinstance(sev, str):
            sev = sev.upper()
            sev = "MEDIUM" if sev == "MODERATE" else sev
            if sev in SEVERITY_ORDER:
                return sev
    return "UNKNOWN"


def osv_fixed_versions(vuln: dict, ecosystem: str, name: str) -> list[str]:
    fixed: list[str] = []
    want = normalize_pypi(name) if ecosystem == PYPI else name
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        got = pkg.get("name", "")
        got = normalize_pypi(got) if ecosystem == PYPI else got
        if pkg.get("ecosystem") != ecosystem or got != want:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed and rng.get("type") != "GIT":
                    fixed.append(event["fixed"])
    return fixed
