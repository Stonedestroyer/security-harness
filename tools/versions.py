"""Small, dependency-free version helpers.

This is intentionally approximate: it is used to *describe* how far behind a
dependency is ("2 majors behind"), never to decide whether a vulnerability
applies -- OSV.dev does that matching for us with the ecosystem's real rules.
"""

from __future__ import annotations

import re

_NUM = re.compile(r"\d+")


def numeric_parts(version: str) -> tuple[int, ...]:
    """'v1.2.3-beta.1' -> (1, 2, 3). Pre-release suffixes are ignored."""
    core = re.split(r"[-+]", version.lstrip("vV=^~ "), maxsplit=1)[0]
    parts = tuple(int(p) for p in _NUM.findall(core))
    return parts or (0,)


def is_prerelease(version: str) -> bool:
    return bool(re.search(r"(a|b|rc|alpha|beta|dev|pre|canary|next)\.?\d*", version.lower()))


def compare(a: str, b: str) -> int:
    pa, pb = numeric_parts(a), numeric_parts(b)
    width = max(len(pa), len(pb))
    pa += (0,) * (width - len(pa))
    pb += (0,) * (width - len(pb))
    return (pa > pb) - (pa < pb)


def drift(current: str, latest: str) -> str:
    """Classify how far `current` is behind `latest`: up-to-date | patch | minor | major."""
    if compare(current, latest) >= 0:
        return "up-to-date"
    c, l = numeric_parts(current) + (0, 0), numeric_parts(latest) + (0, 0)
    # 0.x packages treat the minor number as "major" (semver convention).
    if c[0] != l[0] or (c[0] == 0 and c[1] != l[1]):
        return "major"
    if c[1] != l[1]:
        return "minor"
    return "patch"
