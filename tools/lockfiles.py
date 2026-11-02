"""Discover dependencies from manifests and lockfiles.

Supported (exact versions -> vulnerability scanning):
  npm   package-lock.json / npm-shrinkwrap.json (v1, v2, v3)
  PyPI  requirements*.txt (pinned with ==), poetry.lock, uv.lock

Detected but only partially supported (reported as warnings so nobody assumes
they were scanned): yarn.lock, pnpm-lock.yaml, bun.lock(b), Pipfile.lock,
package.json without a lockfile, unpinned requirements.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from .registry import NPM, PYPI, normalize_pypi

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - depends on interpreter
    tomllib = None  # type: ignore[assignment]

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".nox",
    "dist", "build", ".next", ".cache", "site-packages", ".mypy_cache", ".pytest_cache",
}

UNSUPPORTED_LOCKFILES = {
    "yarn.lock": "run `yarn npm audit` (Berry) / `yarn audit` (v1), or `osv-scanner`",
    "pnpm-lock.yaml": "run `pnpm audit`, or `osv-scanner`",
    "bun.lock": "run `osv-scanner` (bun has no built-in audit)",
    "bun.lockb": "run `osv-scanner` (bun has no built-in audit)",
    "Pipfile.lock": "run `pipenv check` / `pip-audit`, or `osv-scanner`",
}


@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: Optional[str]  # None = range/unpinned, can't be checked precisely
    source: str  # file it came from, relative to the scan root
    direct: bool = False
    dev: bool = False

    @property
    def key(self) -> tuple[str, str, Optional[str]]:
        return (self.ecosystem, self.name, self.version)


@dataclass
class Discovery:
    dependencies: list[Dependency] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    def unique(self) -> list[Dependency]:
        """De-duplicate by (ecosystem, name, version), preferring direct entries."""
        seen: dict[tuple, Dependency] = {}
        for dep in self.dependencies:
            current = seen.get(dep.key)
            if current is None or (dep.direct and not current.direct):
                seen[dep.key] = dep
        return list(seen.values())


def walk(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".venv")]
        for name in filenames:
            yield Path(dirpath) / name


# --------------------------------------------------------------------------- npm

def _npm_name_from_path(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def parse_package_lock(text: str, source: str) -> list[Dependency]:
    data = json.loads(text)
    deps: list[Dependency] = []
    packages = data.get("packages")
    if packages:  # lockfileVersion 2 / 3
        root = packages.get("", {})
        direct = set(root.get("dependencies", {})) | set(root.get("optionalDependencies", {}))
        direct_dev = set(root.get("devDependencies", {}))
        for path, meta in packages.items():
            if not path or meta.get("link") or "node_modules/" not in path:
                continue
            name = meta.get("name") or _npm_name_from_path(path)
            version = meta.get("version")
            if not version:
                continue
            top_level = path == f"node_modules/{name}"
            deps.append(
                Dependency(
                    NPM, name, version, source,
                    direct=top_level and (name in direct or name in direct_dev),
                    dev=bool(meta.get("dev")),
                )
            )
        return deps

    # lockfileVersion 1: nested "dependencies"
    def recurse(tree: dict) -> None:
        for name, meta in tree.items():
            version = meta.get("version", "")
            if version and not re.match(r"^(file|git|link|https?):", version):
                deps.append(Dependency(NPM, name, version, source, direct=False, dev=bool(meta.get("dev"))))
            recurse(meta.get("dependencies", {}))

    recurse(data.get("dependencies", {}))
    return deps


def package_json_direct(text: str) -> dict[str, tuple[str, bool]]:
    """name -> (declared range, is_dev)."""
    data = json.loads(text)
    out: dict[str, tuple[str, bool]] = {}
    for section, is_dev in (("dependencies", False), ("optionalDependencies", False),
                            ("peerDependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(section) or {}).items():
            out.setdefault(name, (str(spec), is_dev))
    return out


# --------------------------------------------------------------------------- Python

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text: str, source: str) -> tuple[list[Dependency], list[str]]:
    deps: list[Dependency] = []
    unpinned: list[str] = []
    # join backslash continuations (used with --hash)
    text = re.sub(r"\\\r?\n", " ", text)
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:", ".", "/")):
            continue
        line = line.split(";", 1)[0].strip()  # environment markers
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = normalize_pypi(m.group(1)), m.group(3).split("--", 1)[0].strip()
        pinned = re.fullmatch(r"===?\s*([^\s,*]+)", spec)
        if pinned:
            deps.append(Dependency(PYPI, name, pinned.group(1), source, direct=True))
        else:
            deps.append(Dependency(PYPI, name, None, source, direct=True))
            unpinned.append(name)
    return deps, unpinned


def _pep508_name(spec: str) -> Optional[str]:
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    return normalize_pypi(m.group(1)) if m else None


def pyproject_direct(text: str) -> set[str]:
    if tomllib is None:
        return set()
    data = tomllib.loads(text)
    names: set[str] = set()
    project = data.get("project", {})
    for spec in project.get("dependencies", []):
        if (n := _pep508_name(spec)):
            names.add(n)
    for group in (project.get("optional-dependencies") or {}).values():
        names.update(n for n in map(_pep508_name, group) if n)
    for group in (data.get("dependency-groups") or {}).values():
        names.update(n for n in map(_pep508_name, (g for g in group if isinstance(g, str))) if n)
    poetry = data.get("tool", {}).get("poetry", {})
    for section in [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})] + [
        g.get("dependencies", {}) for g in (poetry.get("group") or {}).values()
    ]:
        names.update(normalize_pypi(k) for k in section if k.lower() != "python")
    return names


def parse_toml_lock(text: str, source: str, direct: set[str]) -> list[Dependency]:
    if tomllib is None:
        raise RuntimeError("Python 3.11+ is required to read TOML lockfiles")
    data = tomllib.loads(text)
    deps: list[Dependency] = []
    for pkg in data.get("package", []):
        src = pkg.get("source") or {}
        if isinstance(src, dict) and ({"virtual", "editable", "path", "directory"} & set(src)):
            continue  # the project itself / local path deps
        if isinstance(src, dict) and src.get("type") in {"directory", "file", "git"}:
            continue
        name, version = normalize_pypi(pkg.get("name", "")), pkg.get("version")
        if name and version:
            deps.append(Dependency(PYPI, name, version, source, direct=name in direct))
    return deps


# --------------------------------------------------------------------------- discovery

def discover(root: Path) -> Discovery:
    root = root.resolve()
    result = Discovery()
    by_dir: dict[Path, set[str]] = {}
    for path in walk(root):
        by_dir.setdefault(path.parent, set()).add(path.name)

    for directory, names in sorted(by_dir.items()):
        rel = lambda n: str((directory / n).relative_to(root)).replace("\\", "/")  # noqa: E731

        def read(n: str) -> str:
            return (directory / n).read_text(encoding="utf-8", errors="replace")

        # ---- npm
        npm_lock = next((n for n in ("npm-shrinkwrap.json", "package-lock.json") if n in names), None)
        if npm_lock:
            try:
                result.dependencies += parse_package_lock(read(npm_lock), rel(npm_lock))
                result.files.append(rel(npm_lock))
            except (ValueError, KeyError) as exc:
                result.warnings.append(f"{rel(npm_lock)}: could not parse ({exc})")
        for lock, advice in UNSUPPORTED_LOCKFILES.items():
            if lock in names:
                result.warnings.append(f"{rel(lock)}: not parsed by this harness - {advice}")
        if "package.json" in names and not npm_lock and not names & {"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}:
            try:
                declared = package_json_direct(read("package.json"))
            except ValueError as exc:
                result.warnings.append(f"{rel('package.json')}: invalid JSON ({exc})")
                declared = {}
            if declared:
                result.warnings.append(
                    f"{rel('package.json')}: no lockfile - installs are not reproducible and versions "
                    "can't be checked for vulnerabilities. Run `npm install` and commit package-lock.json."
                )
                result.dependencies += [
                    Dependency(NPM, n, None, rel("package.json"), direct=True, dev=d)
                    for n, (_, d) in declared.items()
                ]

        # ---- Python
        direct_py: set[str] = set()
        if "pyproject.toml" in names:
            try:
                direct_py = pyproject_direct(read("pyproject.toml"))
            except Exception as exc:  # noqa: BLE001 - malformed TOML should only warn
                result.warnings.append(f"{rel('pyproject.toml')}: could not parse ({exc})")
        for lock in ("poetry.lock", "uv.lock"):
            if lock in names:
                try:
                    result.dependencies += parse_toml_lock(read(lock), rel(lock), direct_py)
                    result.files.append(rel(lock))
                except Exception as exc:  # noqa: BLE001
                    result.warnings.append(f"{rel(lock)}: could not parse ({exc})")
        for n in sorted(names):
            if re.fullmatch(r"(.*[-_.])?requirements([-_.].*)?\.txt", n):
                deps, unpinned = parse_requirements(read(n), rel(n))
                result.dependencies += deps
                result.files.append(rel(n))
                if unpinned:
                    shown = ", ".join(unpinned[:8]) + (" ..." if len(unpinned) > 8 else "")
                    result.warnings.append(
                        f"{rel(n)}: {len(unpinned)} unpinned requirement(s) ({shown}) - pin with == "
                        "(e.g. `pip-compile` or `uv pip compile`) so builds are reproducible and auditable."
                    )
        if "pyproject.toml" in names and direct_py and not names & {"poetry.lock", "uv.lock", "pdm.lock"} \
                and not any("requirements" in n for n in names):
            result.warnings.append(
                f"{rel('pyproject.toml')}: dependencies declared but no lockfile found (uv.lock / poetry.lock)."
            )
    return result
