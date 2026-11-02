"""Dependency audit: known vulnerabilities (OSV.dev) + outdated / abandoned / deprecated packages."""

from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from . import registry, versions
from .lockfiles import Dependency, discover

STALE_DAYS = 2 * 365


@dataclass
class Finding:
    ecosystem: str
    name: str
    version: Optional[str]
    source: str
    direct: bool
    vulns: list[dict] = field(default_factory=list)
    latest: Optional[str] = None
    drift: Optional[str] = None
    deprecated: Optional[str] = None
    stale_days: Optional[int] = None
    missing: bool = False

    @property
    def worst_severity(self) -> str:
        return max((v["severity"] for v in self.vulns), key=registry.SEVERITY_ORDER.get, default="UNKNOWN")


@dataclass
class Report:
    root: str
    files: list[str]
    warnings: list[str]
    scanned: int
    findings: list[Finding]
    errors: list[str]

    def vulnerable(self) -> list[Finding]:
        return [f for f in self.findings if f.vulns]

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)


def _vuln_summary(vuln: dict, dep: Dependency) -> dict:
    aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
    return {
        "id": vuln.get("id"),
        "cve": aliases[0] if aliases else None,
        "severity": registry.osv_severity(vuln),
        "summary": (vuln.get("summary") or vuln.get("details", "")[:120]).strip(),
        "fixed": registry.osv_fixed_versions(vuln, dep.ecosystem, dep.name),
        "url": f"https://osv.dev/vulnerability/{vuln.get('id')}",
    }


def run_audit(root: Path, check_outdated: bool = True, include_dev: bool = True) -> Report:
    found = discover(root)
    deps = [d for d in found.unique() if include_dev or not d.dev]
    errors: list[str] = []
    findings: dict[tuple, Finding] = {}

    def finding(dep: Dependency) -> Finding:
        key = dep.key
        if key not in findings:
            findings[key] = Finding(dep.ecosystem, dep.name, dep.version, dep.source, dep.direct)
        return findings[key]

    # 1. Vulnerabilities for every exactly-pinned package (direct + transitive)
    pinned = [d for d in deps if d.version]
    if pinned:
        try:
            ids_per_dep = registry.osv_query_batch((d.ecosystem, d.name, d.version) for d in pinned)
            all_ids = sorted({i for ids in ids_per_dep for i in ids})
            with ThreadPoolExecutor(max_workers=8) as pool:
                details = dict(zip(all_ids, pool.map(_safe_vuln, all_ids)))
            for dep, ids in zip(pinned, ids_per_dep):
                if ids:
                    finding(dep).vulns = _dedupe([_vuln_summary(details[i], dep) for i in ids])
        except registry.RegistryError as exc:
            errors.append(f"vulnerability lookup failed: {exc}")

    # 2. Outdated / deprecated / abandoned checks for direct dependencies only
    if check_outdated:
        direct = {(d.ecosystem, d.name): d for d in deps if d.direct}

        def lookup(dep: Dependency):
            try:
                return dep, registry.package_info(dep.ecosystem, dep.name), None
            except registry.RegistryError as exc:
                return dep, None, str(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            for dep, info, err in pool.map(lookup, direct.values()):
                if err:
                    errors.append(f"{dep.name}: {err}")
                    continue
                if not info.exists:
                    finding(dep).missing = True
                    continue
                f = None
                if dep.version and info.latest and not versions.is_prerelease(info.latest):
                    level = versions.drift(dep.version, info.latest)
                    if level != "up-to-date":
                        f = finding(dep)
                        f.latest, f.drift = info.latest, level
                if info.deprecated:
                    f = f or finding(dep)
                    f.deprecated = info.deprecated
                since = info.days_since_release()
                if since is not None and since > STALE_DAYS:
                    f = f or finding(dep)
                    f.stale_days = since
                if f and not f.latest:
                    f.latest = info.latest

    return Report(
        root=str(root),
        files=found.files,
        warnings=found.warnings,
        scanned=len(deps),
        findings=sorted(
            findings.values(),
            key=lambda f: (-registry.SEVERITY_ORDER[f.worst_severity] - (10 if f.vulns else 0), f.name),
        ),
        errors=errors,
    )


def _dedupe(vulns: list[dict]) -> list[dict]:
    """Several databases publish the same CVE (GHSA + PYSEC); keep the best-described copy."""
    rank = lambda v: (v["severity"] == "UNKNOWN", not v["id"].startswith("GHSA"), v["id"])  # noqa: E731
    out, seen = [], set()
    for v in sorted(vulns, key=rank):
        if v["cve"] and v["cve"] in seen:
            continue
        seen.add(v["cve"])
        out.append(v)
    return sorted(out, key=lambda v: (-registry.SEVERITY_ORDER[v["severity"]], v["id"]))


def _safe_vuln(vuln_id: str) -> dict:
    try:
        return registry.osv_vuln(vuln_id)
    except registry.RegistryError:
        return {"id": vuln_id}


# --------------------------------------------------------------------------- output

def print_report(report: Report, out=sys.stdout) -> None:
    w = lambda s="": print(s, file=out)  # noqa: E731
    w(f"Dependency audit of {report.root}")
    w(f"  lockfiles/manifests: {', '.join(report.files) or 'none found'}")
    w(f"  packages checked:    {report.scanned}")
    w()

    vulnerable = report.vulnerable()
    w(f"== Known vulnerabilities ({len(vulnerable)} package(s)) ==")
    if not vulnerable:
        w("  none found")
    for f in vulnerable:
        kind = "direct" if f.direct else "transitive"
        w(f"  [{f.worst_severity}] {f.ecosystem}:{f.name}@{f.version}  ({kind}, {f.source})")
        for v in f.vulns:
            fix = f"fix: upgrade to {', '.join(v['fixed'])}" if v["fixed"] else "no fixed version published"
            label = v["id"] + (f" / {v['cve']}" if v["cve"] else "")
            w(f"      - {label} [{v['severity']}] {v['summary']}")
            w(f"        {fix} - {v['url']}")
    w()

    problems = [f for f in report.findings if f.drift or f.deprecated or f.stale_days or f.missing]
    w(f"== Outdated / unmaintained direct dependencies ({len(problems)}) ==")
    if not problems:
        w("  none found")
    for f in problems:
        bits = []
        if f.missing:
            bits.append("NOT FOUND on registry (typo, private package, or removed?)")
        if f.drift:
            bits.append(f"{f.drift} update available: {f.version} -> {f.latest}")
        if f.deprecated:
            bits.append(f"DEPRECATED: {f.deprecated}")
        if f.stale_days:
            bits.append(f"no release in {f.stale_days // 365}y+ (possibly abandoned)")
        w(f"  {f.ecosystem}:{f.name}  " + "; ".join(bits))
    w()

    if report.warnings:
        w("== Warnings ==")
        for msg in report.warnings:
            w(f"  ! {msg}")
        w()
    if report.errors:
        w("== Errors (results may be incomplete) ==")
        for msg in report.errors[:20]:
            w(f"  x {msg}")
        w()


def exit_code(report: Report, fail_on: str) -> int:
    """0 = ok, 1 = vulnerabilities at/above threshold, 3 = lookup errors (can't vouch for result)."""
    if fail_on != "none":
        threshold = registry.SEVERITY_ORDER[fail_on.upper()]
        for f in report.vulnerable():
            # UNKNOWN severity is treated as HIGH: unclassified is not the same as harmless.
            sev = registry.SEVERITY_ORDER[f.worst_severity] or registry.SEVERITY_ORDER["HIGH"]
            if sev >= threshold:
                return 1
    if report.errors and any("vulnerability lookup failed" in e for e in report.errors):
        return 3
    return 0
