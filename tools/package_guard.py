"""Vet packages *before* they are installed.

Defends against:
  * slopsquatting  - an AI assistant invents a plausible package name; attackers
                     register those names and wait.
  * typosquatting  - 'reqeusts', 'lodahs', 'python-dateutils' ...
  * brand-new / deprecated packages that deserve a human look first.
"""

from __future__ import annotations

import re
import shlex
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

from . import registry
from .registry import NPM, PYPI, normalize_pypi

NEW_PACKAGE_DAYS = 30
FEW_VERSIONS = 2

# A compact list of very popular packages, used only for "did you mean?" typo checks.
POPULAR = {
    NPM: {
        "react", "react-dom", "next", "vue", "angular", "svelte", "express", "koa", "fastify",
        "lodash", "underscore", "axios", "node-fetch", "request", "chalk", "commander", "yargs",
        "debug", "dotenv", "moment", "dayjs", "date-fns", "uuid", "typescript", "eslint",
        "prettier", "jest", "mocha", "vitest", "webpack", "vite", "rollup", "esbuild", "babel",
        "nodemon", "cors", "body-parser", "jsonwebtoken", "bcrypt", "bcryptjs", "mongoose",
        "mongodb", "mysql", "mysql2", "pg", "redis", "ioredis", "sequelize", "prisma", "zod",
        "socket.io", "ws", "rxjs", "tslib", "classnames", "styled-components", "tailwindcss",
        "postcss", "autoprefixer", "sass", "jquery", "bootstrap", "electron", "puppeteer",
        "playwright", "cheerio", "colors", "glob", "rimraf", "mkdirp", "fs-extra", "semver",
        "minimist", "inquirer", "ora", "cross-env", "concurrently", "husky", "lint-staged",
        "graphql", "apollo-server", "openai", "@anthropic-ai/sdk", "passport", "helmet",
        "multer", "sharp", "nanoid", "immer", "redux", "zustand", "swr", "formik", "yup",
    },
    PYPI: {
        "requests", "urllib3", "numpy", "pandas", "scipy", "matplotlib", "seaborn", "flask",
        "django", "fastapi", "uvicorn", "gunicorn", "pydantic", "sqlalchemy", "psycopg2",
        "psycopg2-binary", "pymysql", "redis", "celery", "boto3", "botocore", "pyyaml",
        "python-dateutil", "pytz", "six", "setuptools", "wheel", "pip", "attrs", "click",
        "jinja2", "markupsafe", "werkzeug", "cryptography", "pyjwt", "bcrypt", "paramiko",
        "beautifulsoup4", "lxml", "selenium", "scrapy", "pillow", "opencv-python", "torch",
        "tensorflow", "keras", "scikit-learn", "transformers", "openai", "anthropic",
        "httpx", "aiohttp", "pytest", "black", "ruff", "flake8", "mypy", "pylint", "tqdm",
        "rich", "typer", "python-dotenv", "colorama", "certifi", "idna", "charset-normalizer",
        "docker", "kubernetes", "pyopenssl", "jsonschema", "toml", "tomli", "packaging",
        "virtualenv", "poetry", "uv", "langchain", "streamlit", "gradio", "dash", "plotly",
    },
}


@dataclass
class PackageRequest:
    ecosystem: str
    name: str
    spec: str  # what was typed, e.g. 'lodash@4' or 'requests==2.31'


@dataclass
class Verdict:
    decision: str  # "allow" | "ask" | "deny"
    reasons: list[str] = field(default_factory=list)

    @property
    def message(self) -> str:
        return "\n".join(f"- {r}" for r in self.reasons)


# --------------------------------------------------------------------------- parsing

_SPLIT = re.compile(r"&&|\|\||;|\||\n|`|\$\(")

NPM_INSTALL_VERBS = {"install", "i", "add", "isntall", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal"}
NPM_EXEC = {("npx",), ("bunx",), ("pnpx",), ("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("bun", "x")}

# pip options that consume the next argument
PIP_VALUE_OPTS = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
    "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
    "--python", "-p", "--platform", "--python-version", "--implementation", "--abi",
    "--trusted-host", "--cache-dir", "--src", "--upgrade-strategy", "--group", "--extra",
    "--index", "--default-index", "--with", "--from",
}
NPM_VALUE_OPTS = {"--registry", "--prefix", "-w", "--workspace", "--filter", "--tag", "-C", "--cwd", "-p", "--package"}


def _tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _strip_prefixes(tokens: list[str]) -> list[str]:
    """Drop env assignments and wrappers: `FOO=1 sudo -E npm i x` -> `npm i x`."""
    while tokens and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]) or tokens[0] in {"sudo", "env", "time", "nohup", "command", "exec"}):
        tokens = tokens[1:]
        while tokens and tokens[0].startswith("-") and len(tokens) > 1:
            tokens = tokens[1:]
    if tokens:
        tokens[0] = re.split(r"[\\/]", tokens[0])[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    return tokens


def _positional(args: list[str], value_opts: set[str]) -> list[str]:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in value_opts:
                skip = True
            continue
        out.append(a)
    return out


def _npm_name(spec: str) -> Optional[str]:
    if re.match(r"^(file:|link:|git\+|git:|github:|gitlab:|bitbucket:|https?:|npm:|workspace:|\.|/|~|[A-Za-z]:\\)", spec):
        return None
    if spec.startswith("@"):
        m = re.match(r"^(@[^/@\s]+/[^@\s]+)", spec)
        return m.group(1).lower() if m else None
    if "/" in spec or spec.endswith((".tgz", ".tar.gz")):
        return None  # github shorthand user/repo or tarball
    name = spec.split("@", 1)[0]
    return name.lower() if re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name, re.I) else None


def _pypi_name(spec: str) -> Optional[str]:
    if re.match(r"^(git\+|https?:|file:|\.|/|~|[A-Za-z]:\\)", spec) or spec.endswith((".whl", ".tar.gz", ".zip")) or "/" in spec:
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    return normalize_pypi(m.group(1)) if m else None


def parse_install_command(command: str) -> list[PackageRequest]:
    """Find every package a shell command would download from npm or PyPI."""
    requests: list[PackageRequest] = []
    for segment in _SPLIT.split(command):
        t = _strip_prefixes(_tokens(segment.strip()))
        if not t:
            continue
        head = t[0]

        # ---- JavaScript
        exec_prefix = next((p for p in NPM_EXEC if tuple(t[: len(p)]) == p), None)
        if exec_prefix:
            pos = _positional(t[len(exec_prefix):], NPM_VALUE_OPTS)
            # npx -p pkg cmd  -> package is the -p value
            pkgs = [t[i + 1] for i, a in enumerate(t[:-1]) if a in {"-p", "--package"}] or pos[:1]
            requests += [PackageRequest(NPM, n, s) for s in pkgs if (n := _npm_name(s))]
            continue
        if head in {"npm", "pnpm", "yarn", "bun", "cnpm"} and len(t) > 1:
            verb = t[1]
            if verb in NPM_INSTALL_VERBS or (head == "yarn" and verb == "global" and len(t) > 2 and t[2] == "add"):
                rest = t[3:] if verb == "global" else t[2:]
                requests += [PackageRequest(NPM, n, s) for s in _positional(rest, NPM_VALUE_OPTS) if (n := _npm_name(s))]
            continue

        # ---- Python
        if head in {"python", "python3", "py"} and len(t) > 2 and t[1] == "-m" and t[2] in {"pip", "pip3"}:
            t = ["pip"] + t[3:]
            head = "pip"
        if head in {"uv"} and len(t) > 2 and t[1] == "pip":
            t = ["pip"] + t[2:]
            head = "pip"
        args: Optional[list[str]] = None
        if head in {"pip", "pip3"} and len(t) > 1 and t[1] in {"install", "download"}:
            args = t[2:]
        elif head in {"uv", "poetry", "pdm", "rye", "hatch"} and len(t) > 1 and t[1] == "add":
            args = t[2:]
        elif head in {"pipx"} and len(t) > 1 and t[1] in {"install", "run", "inject"}:
            args = t[2:] if t[1] != "inject" else t[3:]
        elif head in {"uvx"}:
            args = _positional(t[1:], PIP_VALUE_OPTS)[:1]
            from_vals = [t[i + 1] for i, a in enumerate(t[:-1]) if a in {"--from", "--with"}]
            args += from_vals
        elif head == "uv" and len(t) > 2 and t[1] == "tool" and t[2] in {"install", "run"}:
            args = _positional(t[3:], PIP_VALUE_OPTS)[:1]
        if args is not None:
            specs = args if head == "uvx" else _positional(args, PIP_VALUE_OPTS)
            requests += [PackageRequest(PYPI, n, s) for s in specs if (n := _pypi_name(s))]

    # de-duplicate, keep order
    seen, unique = set(), []
    for r in requests:
        if (r.ecosystem, r.name) not in seen:
            seen.add((r.ecosystem, r.name))
            unique.append(r)
    return unique


# --------------------------------------------------------------------------- checks

def levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(ecosystem: str, name: str) -> Optional[str]:
    popular = POPULAR.get(ecosystem, set())
    if name in popular or len(name) < 4:
        return None
    squash = lambda s: re.sub(r"[-_.]", "", s)  # noqa: E731
    for known in sorted(popular):
        if squash(known) == squash(name) and known != name:
            return known
        if levenshtein(name, known) == 1:
            return known
        if name in {known + "s", known + "-js", known + "js", "python-" + known, "py" + known, known + "-python"}:
            return known
    return None


def check_package(req: PackageRequest, timeout: float = 8) -> Verdict:
    reasons: list[str] = []
    decision = "allow"
    similar = lookalike(req.ecosystem, req.name)
    try:
        info = registry.package_info(req.ecosystem, req.name, timeout=timeout)
    except registry.RegistryError as exc:
        return Verdict("ask", [f"{req.ecosystem}:{req.name} - could not verify against the registry ({exc}). Check it manually."])

    if not info.exists:
        hint = f" Did you mean '{similar}'?" if similar else ""
        return Verdict(
            "deny",
            [f"{req.ecosystem}:{req.name} does not exist on the public registry. This is a classic AI "
             f"'hallucinated package' - if someone registers the name later it becomes malware.{hint} "
             "If it is a private/internal package, install it from your private registry explicitly."],
        )
    if similar:
        decision = "ask"
        reasons.append(f"{req.ecosystem}:{req.name} looks like the popular package '{similar}' (possible typosquat).")
    age = info.age_days()
    if age is not None and age < NEW_PACKAGE_DAYS:
        decision = "ask"
        reasons.append(f"{req.ecosystem}:{req.name} was first published {age} day(s) ago. New packages are a common malware vector.")
    elif info.version_count <= FEW_VERSIONS and (age is None or age < 365):
        decision = "ask"
        reasons.append(f"{req.ecosystem}:{req.name} has only {info.version_count} release(s). Confirm it is the package you intend.")
    if info.deprecated:
        decision = "ask"
        reasons.append(f"{req.ecosystem}:{req.name} is deprecated: {info.deprecated}")
    reasons += [f"{req.ecosystem}:{req.name}: {n}" for n in info.notes]
    if info.notes:
        decision = "ask"
    return Verdict(decision, reasons)


def check_command(command: str, timeout: float = 8) -> tuple[Verdict, list[PackageRequest]]:
    reqs = parse_install_command(command)
    if not reqs:
        return Verdict("allow"), reqs
    with ThreadPoolExecutor(max_workers=min(8, len(reqs))) as pool:
        verdicts = list(pool.map(lambda r: check_package(r, timeout), reqs[:20]))
    rank = {"allow": 0, "ask": 1, "deny": 2}
    worst = max((v.decision for v in verdicts), key=rank.get)
    reasons = [r for v in verdicts for r in v.reasons]
    if len(reqs) > 20:
        worst = max(worst, "ask", key=rank.get)
        reasons.append(f"{len(reqs)} packages in one command; only the first 20 were vetted.")
    return Verdict(worst, reasons), reqs
