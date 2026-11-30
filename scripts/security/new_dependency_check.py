#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Verify every dependency this project declares is a REAL, established distribution.

THE GAP THIS CLOSES. ``pip-audit`` answers "does this pinned version have a known CVE". It cannot
answer "is this package the one I meant, or a name a model invented". A freshly registered
hallucinated name has no advisory, so it audits clean, resolves through ``uv lock``, hashes into
``requirements.lock`` and installs under ``--require-hashes`` — every DEP-1 control passes it. The only
thing standing in the way today is that ``uv lock`` cannot resolve a name PyPI does not serve, which is
a resolver side effect rather than a control, and is exactly the case slopsquatting is built to defeat.

WHY IT MATTERS HERE SPECIFICALLY. This project's dependencies are chosen by an AI. Spracklen et al.
(USENIX Security 2025) measured 19.7% hallucinated package references across 2.23M suggestions, with
58% of invented names recurring across runs — i.e. predictable, therefore registrable. A 2026
frontier-model replication found the rate compressed to ~4.6-6.1% but identified 127 names that five
independent models invent IDENTICALLY. ``docs/Secure_AI_Development_Standards.md`` already names this
the "highest-priority deferred gate" and records that verify-before-add "is today enforced only by the
human remembering". CLAUDE.md section 5 states the rule in prose, and prose is what a session
rationalizes past at 2am.

WHAT IT SWEEPS: by default the root ``pyproject.toml`` and every ``packaging/*/pyproject.toml``, each
with a ``hatch.toml`` beside it merged over ``[tool.hatch]`` the way hatchling merges it, and a
``uv.toml`` beside it swept as uv settings (``scan_uv_toml``). The tables read in each file are
listed once, in ``declared_distributions``. The PEP 735 groups were added
2026-07-29 with the hash-pinned CI toolchain (ADR 0034 section 3): those names are not shipped in the
wheel, but they are resolved into ``uv.lock`` and installed into the runner that executes the BLOCKING
security gates, which makes a squatted scanner name a sharper target than a runtime dependency rather
than a softer one. The build-time tables and the packaging files were added by BACKLOG #5641.

REFUSED RATHER THAN VETTED (each a finding, never a silent skip; ``unnameable_entries``): a declared
entry the gate cannot name (a bare URL, a path, a non-string, a table or list of the wrong TOML
type); a direct reference (``name @ url``), whose bytes come from the URL rather than from the PyPI
project the name would be vetted against; ``[project].dynamic`` naming the dependency lists, which a
build plugin fills from a file this gate never opens; an in-tree build backend (``backend-path``) or
an in-tree hatch ``custom`` build or metadata hook, any of which can return requirements from code;
a hatch ``custom`` build target (``[tool.hatch.build.targets.custom]``), whose in-tree builder runs
when that target is built (this repo's PEP 517 builds consult only the wheel and sdist targets, so
this one is refused as a precaution); a non-empty source or index key in ``[tool.uv]`` or
``[tool.uv.pip]``, which sends a vetted name somewhere other than pypi.org; a non-empty
``allow-insecure-host`` in either, which under ``[tool.uv]`` lets uv fetch from that host without
verifying TLS, so the bytes need not be what pypi.org serves (uv 0.13.1 rejects the key under
``[tool.uv.pip]`` as unknown; it is refused there too, so a uv that reads it there cannot open the
hole); and a ``[tool.uv].workspace``, whose members this gate does not sweep. A swept ``uv.toml``
is refused on the same keys, at its top level and under its ``[pip]`` table.

EXEMPT FROM THE AGE FLOOR ONLY: this repository's own distributions (``FIRST_PARTY``), by exact PEP
503 name, wherever declared. Every other check still runs on them; the comment above ``FIRST_PARTY``
gives the reason. Nothing is skipped outright except a reviewed ``ALLOWLIST`` entry.

NOT SWEPT, at least: npm manifests (``ide/package.json``, ``ci/npm-tools/package.json``); tools a
workflow or script installs by command line (a ``pipx install`` or ``uv tool install``); hatch
environment tables; any requirements file; a ``uv.toml`` anywhere but beside a swept pyproject (in
a parent directory, or the user-level or system-level one) and uv's ``UV_*`` environment variables;
a ``setup.py``, whose ``setup_requires`` runs under a setuptools backend. An invented name supplied
by any of these passes this gate. For npm, ``npm audit`` answers known advisories, the npm
counterpart of pip-audit, and so shares its blindness to a freshly registered name. The npm boundary is pinned by a named test in
``tests/test_new_dependency_check.py``.

WHAT IT CHECKS, per declared distribution:
  * EXISTS         -- PyPI serves a project page for the name at all.
  * HAS RELEASES   -- at least one release with files. A registered-but-empty placeholder is the shape
                      a squatter parks on a predicted name.
  * ESTABLISHED    -- its FIRST release is older than ``--min-age-days``. Every real dependency here is
                      years old, so this is quiet in practice and fires precisely on a name registered
                      to catch a hallucination.
  * CANONICAL      -- the name PyPI considers canonical normalizes to the declared name, so a spec
                      that is being served under some OTHER project's canonical name (an alias or a
                      redirect) is flagged rather than silently accepted.

WHAT THIS CANNOT CATCH -- stated plainly, because a supply-chain control that overstates its reach is
worse than a modest one. This gate answers "is this name a real, established, self-consistent
distribution". It cannot answer "is it the one you MEANT". The live counter-example is in this very
tree: ``pyproject.toml`` warns that "py_webauthn"/"py-webauthn" resolve to AS207960's project while the
intended distribution is exactly "webauthn". Verified 2026-07-29 -- ``py-webauthn`` exists, publishes,
is years old, and PyPI serves it under precisely that canonical name, so EVERY check above passes it.
It is simply a different maintainer's WebAuthn library.

So the taxonomy is: this gate covers the invented name, the parked name, the freshly registered name
and the aliased name. The plausible-but-wrong name -- a real package that is not your intended one --
is covered only by human verify-before-add (CLAUDE.md section 5) plus the dated vet note beside each
dependency in ``pyproject.toml``. ``tests/test_new_dependency_check.py`` pins that blind spot with a
named test rather than leaving it to be discovered, following the precedent in
``tests/test_gate_liveness.py``, which documents its own reconciliation sum's blindness instead of
hiding it.

FAIL-CLOSED. A network error, a rate limit or an unparsable response that is still failing once the
transient retries below are spent is a FAILURE (exit 2), never a pass. A supply-chain gate that
degrades to green when it cannot see is the failure mode this repo has already catalogued three times
(docs/CI.md, "Gate liveness"): a check that reports success while measuring nothing. For the same
reason the summary prints the number of distributions actually EXAMINED, and exits non-zero if that
number is zero.

TRANSIENT RETRY (BACKLOG #3089). The sweep makes one PyPI request per declared distribution, in
sequence, inside a REQUIRED job, so a single TLS handshake timeout used to evict a clean pull request
from the merge queue. A request that fails TRANSIENTLY gets up to ``_ATTEMPTS`` attempts in total
(two retries), with exponential backoff of about 1s then 2s plus up to 0.5s of jitter. Transient is
an allowlist, and ``_is_transient`` is the one place it is written down: at least a connect, TLS
handshake or read timeout, a reset or refused connection, an unreachable network or host, a temporary
DNS failure, a body cut short with IncompleteRead, and an HTTP 429 or 5xx. Everything else fails at
once, and in particular a DEFINITIVE answer is never retried: a 404 still means "no such project" on
the first reply, and a 4xx other than 429, any TLS error other than a timeout (a certificate failure
above all), a proxy refusal, and a body that is not UTF-8 JSON naming an object keep their meaning.
When the retries are spent the last error propagates and the run exits 2 exactly as before; a retry
never turns an unreachable PyPI into a pass.

EXIT CODES. 0: every distribution examined passed and nothing was refused. 2, "could not see", at
least: the default sweep found no ``packaging/*/pyproject.toml``; a pyproject, or the ``hatch.toml``
or ``uv.toml`` beside it, could not be read or parsed; the default sweep's root runtime tables yielded no name; a PyPI request
failed (a transient failure once the retries are spent, any other failure, such as a certificate
error, a 4xx other than 404 or 429, or a proxy refusal, at once) or got an unreadable reply, which
includes a JSON object of a shape ``vet`` does not expect (an ``info``, canonical name,
``releases``, file list, file or upload time of the wrong JSON type, or a ``releases`` that is
absent or null); and zero distributions were examined with nothing
refused. argparse also exits 2 on a bad command line, by raising SystemExit rather than through
``main``'s return. 1: a refusal or a failed check, when none of the exit-2 cases above occurred:
beside one of them the run exits 2, and a refusal or failed check found before it is not always
printed. An exception ``main`` does not catch would still end the run with Python's traceback exit,
also 1; that would be a gap in FAIL-CLOSED above, not a vetting result.

Worst case added time. The whole run gets at most ``_RUN_RETRY_BUDGET`` (6) retries, and none starts
once the sweep has been running ``_RETRY_WINDOW_S`` (120s). So retries add at most those 120s plus
the duration of the last retried attempt and its backoff (at most 2.5s). One attempt has no hard
ceiling of its own -- urlopen's 20s timeout applies per socket operation and per resolved address --
which was equally true of every request before this change.

USAGE
    python scripts/security/new_dependency_check.py                 # root + packaging/*/pyproject.toml
    python scripts/security/new_dependency_check.py --min-age-days 180
    python scripts/security/new_dependency_check.py --pyproject path/to/pyproject.toml  # repeatable
"""

from __future__ import annotations

import argparse
import errno
import functools
import http.client
import json
import random
import re
import socket
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]

# A distribution registered less recently than this is treated as established. 90 days is chosen
# against the attack, not arbitrarily: slopsquatting requires the attacker to register a PREDICTED
# name and wait for a victim, so the window between registration and first use is what this closes. It
# is also comfortably below the age of every dependency in this tree, so it costs nothing today.
DEFAULT_MIN_AGE_DAYS = 90

_PYPI_JSON = "https://pypi.org/pypi/{name}/json"

# PEP 508 name grammar. Anything outside this never reaches a URL.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")

# Reviewed exceptions: distribution -> reason. Deliberately a code constant rather than a file, so
# adding one shows up in a diff with its justification attached.
ALLOWLIST: dict[str, str] = {}

# This repository's OWN distributions -> why each is exempt from the AGE FLOOR, and from nothing else.
# A packaging/*/pyproject.toml declares its siblings by name (the harness wheel requires messagefoundry
# and messagefoundry-toolkit), and a sibling's first upload is recent by construction, so the floor
# would red the gate on a release this project cut itself. Every other check still runs on these
# names, wherever they are declared: PyPI must serve the project, under this canonical name, with
# release files. So a sibling name nobody has uploaded fails as "does not exist", which is the point:
# an install from PyPI would take whoever registers it first. Matched by exact PEP 503 name, so a
# near-miss of one of these is vetted like any other name, age floor included.
_FIRST_PARTY_REASON = (
    "built and uploaded by this repository, so a recent first upload is expected; existence, "
    "canonical name and release files are still checked"
)
FIRST_PARTY: dict[str, str] = {
    "messagefoundry": f"the engine, from the root pyproject.toml; {_FIRST_PARTY_REASON}",
    "messagefoundry-toolkit": f"packaging/messagefoundry-toolkit; {_FIRST_PARTY_REASON}",
    "messagefoundry-webconsole": f"packaging/messagefoundry-webconsole; {_FIRST_PARTY_REASON}",
    "messagefoundry-harness": f"packaging/messagefoundry-harness; {_FIRST_PARTY_REASON}",
}


def normalize(name: str) -> str:
    """PEP 503 normalization -- the identity PyPI actually compares names under."""
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_name(spec: str) -> str | None:
    """The distribution name from a PEP 508 requirement string, or None if there isn't one.

    ``"pynetdicom>=3.0.4,<4"`` -> ``pynetdicom``; ``"fhir.resources>=7.1.0"`` -> ``fhir.resources``.
    Extras and environment markers are stripped: only the name is being vetted. The name must end at
    a PEP 508 boundary (the end, whitespace, ``(``, a version operator or ``@``), so a bare URL or a
    path is None rather than vetted as its first word: ``"https://..."`` is not the name ``https``.
    """
    text = spec.strip()
    if not text or text.startswith("#"):
        return None
    text = text.split(";", 1)[0]  # environment marker
    text = text.split("[", 1)[0]  # extras
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?=$|[\s(<>=!~@])", text)
    return match.group(1) if match else None


@dataclass(frozen=True)
class Finding:
    distribution: str
    problem: str
    detail: str


# The [tool.uv] keys holding PEP 508 requirement lists. dev-dependencies adds packages uv installs; a
# constraint or override does not add a package, it constrains or replaces one already in the graph.
# They are vetted anyway: an override's name and spec are what uv then installs for that package, and
# vetting a constraint costs one request.
_UV_REQUIREMENT_LISTS = (
    "dev-dependencies",
    "constraint-dependencies",
    "override-dependencies",
    "build-constraint-dependencies",
)
# The [tool.uv] keys that change where a distribution is fetched from. Any non-empty one is refused.
_UV_SOURCE_KEYS = ("sources", "index", "index-url", "extra-index-url", "find-links")


class _Scan:
    """What one sweep of one file fills: the names it can vet, and the entries it refuses."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.declared: dict[str, str] = {}
        self.bad: list[Finding] = []

    def refuse(self, where: str, problem: str, detail: str) -> None:
        self.bad.append(Finding(f"{self.source} {where}", problem, detail))

    def add(self, where: str, spec: str) -> None:
        name = requirement_name(spec)
        if name is None:
            self.refuse(
                where,
                "unnameable entry",
                f"{spec!r} is not a PEP 508 requirement this gate can name, so the distribution it "
                "brings in would enter unvetted. Declare it by its PyPI name.",
            )
        elif "@" in spec.split(";", 1)[0]:
            # `name @ url`: the name is vettable, the bytes are not -- uv installs whatever the URL
            # serves. Vetting the PyPI project of that name would pass an attacker's wheel.
            self.refuse(
                where,
                "direct reference",
                f"{spec!r} installs from a URL or path, not from the PyPI project of that name, so "
                "vetting the name says nothing about what is installed. Declare it by its PyPI name.",
            )
        else:
            self.declared.setdefault(normalize(name), spec)

    def table(self, container: dict[str, object], key: str, where: str) -> dict[str, object]:
        value = container.get(key, {})
        if isinstance(value, dict):
            return value
        self.refuse(
            where,
            "not a table",
            f"expected a TOML table here, found a {type(value).__name__}. Whatever it declares "
            "cannot be vetted; write it in the shape the tool that reads it expects.",
        )
        return {}

    def requirements(
        self,
        value: object,
        where: str,
        *,
        include_groups: bool = False,
        requirement_tables: bool = False,
    ) -> None:
        if not isinstance(value, list):
            self.refuse(
                where,
                "not a list",
                f"expected a list of requirement strings, found a {type(value).__name__}. It is "
                "not read entry by entry, so nothing it names is vetted; make it a list.",
            )
            return
        for index, entry in enumerate(value):
            if isinstance(entry, str):
                self.add(f"{where}[{index}]", entry)
            elif (
                include_groups
                and isinstance(entry, dict)
                and set(entry) == {"include-group"}
                and isinstance(entry["include-group"], str)
            ):
                continue
            elif (
                # uv's `{ requirement = "...", match-runtime = true }` form names its distribution.
                requirement_tables
                and isinstance(entry, dict)
                and isinstance(entry.get("requirement"), str)
            ):
                self.add(f"{where}[{index}].requirement", entry["requirement"])
            else:
                self.refuse(
                    f"{where}[{index}]",
                    "unnameable entry",
                    f"a {type(entry).__name__} where a requirement string belongs names no "
                    "distribution this gate can vet; declare it as a PEP 508 string.",
                )

    def uv_settings(self, uv: dict[str, object], base: str, pip_base: str) -> None:
        """One uv settings table and its ``pip`` sub-table.

        ``base`` labels the table (``[tool.uv]`` in a pyproject, empty for a ``uv.toml``'s top level)
        and ``pip_base`` its pip table. ``extra-build-dependencies``, ``dependency-metadata``, the
        source keys and ``allow-insecure-host`` are read in both tables; the requirement lists and
        ``workspace`` in the top one only.
        """

        def at(prefix: str, key: str) -> str:
            return f"{prefix}.{key}" if prefix else key

        for key in _UV_REQUIREMENT_LISTS:
            self.requirements(uv.get(key, []), at(base, key))
        uv_pip = self.table(uv, "pip", pip_base)
        for where, settings in ((base, uv), (pip_base, uv_pip)):
            extra_where = at(where, "extra-build-dependencies")
            for package, value in self.table(
                settings, "extra-build-dependencies", extra_where
            ).items():
                self.requirements(value, f"{extra_where}.{package}", requirement_tables=True)
            metadata_where = at(where, "dependency-metadata")
            metadata = settings.get("dependency-metadata", [])
            if not isinstance(metadata, list):
                self.refuse(
                    metadata_where,
                    "not a list",
                    "dependency-metadata must be an array of tables, one [[...]] per entry.",
                )
                metadata = []
            for index, entry in enumerate(metadata):
                place = f"{metadata_where}[{index}]"
                if isinstance(entry, dict):
                    self.requirements(entry.get("requires-dist", []), f"{place}.requires-dist")
                else:
                    self.refuse(
                        place, "not a table", "a dependency-metadata entry must be a table."
                    )
            # Where uv fetches FROM. The gate vets a name against pypi.org, so a source or an index
            # that sends the name anywhere else makes that verdict about a different artifact.
            for key in _UV_SOURCE_KEYS:
                if settings.get(key):
                    self.refuse(
                        at(where, key),
                        "non-PyPI source",
                        "this redirects where uv fetches a distribution from, and this gate vets "
                        "names against pypi.org only, so what it passes is not what would be "
                        "installed.",
                    )
            # uv 0.13.1 reads this under [tool.uv] only and rejects it under [tool.uv.pip]; refusing
            # it in both costs nothing and holds if a later uv reads it there.
            if settings.get("allow-insecure-host"):
                self.refuse(
                    at(where, "allow-insecure-host"),
                    "insecure host",
                    "this lets uv fetch from a host without verifying TLS, so the bytes installed "
                    "need not be what pypi.org serves for the name this gate vetted. Remove it, and "
                    "fix the host's certificate chain or trust store instead.",
                )
        if uv.get("workspace"):
            self.refuse(
                at(base, "workspace"),
                "uv workspace",
                "a workspace member's pyproject is resolved into uv.lock, and this gate sweeps only "
                "the root and packaging/*/pyproject.toml, so a member's dependencies would go "
                "unvetted.",
            )


def scan_uv_toml(text: str, *, source: str = "uv.toml") -> tuple[dict[str, str], list[Finding]]:
    """A ``uv.toml``: the settings ``[tool.uv]`` holds, at its top level, with ``[pip]`` below it.

    uv reads a ``uv.toml`` in the project directory in preference to ``[tool.uv]``, so a source, an
    index or a requirement list there reaches ``uv lock`` without appearing in any pyproject. Every
    key ``[tool.uv]`` is swept for is swept here too, including any uv rejects in a ``uv.toml``,
    which can only add findings.
    """
    found = _Scan(source)
    found.uv_settings(tomllib.loads(text), "", "[pip]")
    return found.declared, found.bad


def scan(
    pyproject_text: str,
    *,
    source: str = "pyproject.toml",
    hatch_toml_text: str | None = None,
    hatch_source: str | None = None,
) -> tuple[dict[str, str], list[Finding]]:
    """One pass over a pyproject: (``declared_distributions``, ``unnameable_entries``) for it.

    ``hatch_toml_text`` is a ``hatch.toml`` beside the pyproject. hatchling loads it and merges its
    top-level tables over ``[tool.hatch]`` with a shallow ``dict.update``, so this does the same: a
    ``build`` table there REPLACES ``[tool.hatch.build]`` rather than adding to it.

    The findings are what used to be dropped in silence (BACKLOG #5641): a string that names no
    distribution, a non-string entry, and a table or list of the wrong TOML type, which a plain
    iteration would walk character by character. The one non-string entry skipped without a finding
    is PEP 735's ``{include-group = "<group>"}``: it names another group in this same file, whose
    members are swept in their own right. Each finding names ``source`` and the entry's place in it,
    or, for a hatch table the hatch.toml supplied, ``hatch_source`` (by default the hatch.toml
    beside ``source``) and the table's place there. The pyproject's findings come first, then the
    hatch.toml's.
    """
    if hatch_source is None:
        # String surgery rather than Path: it keeps the caller's separators, and a source with no
        # final name (empty, ".", a root) still gets a label instead of a ValueError.
        head = source[: max(source.rfind("/"), source.rfind("\\")) + 1]
        hatch_source = f"{head}hatch.toml"
    declared: dict[str, str] = {}
    bad: list[Finding] = []
    for part in _scan_parts(
        pyproject_text, source=source, hatch_toml_text=hatch_toml_text, hatch_source=hatch_source
    ):
        for name, spec in part.declared.items():
            declared.setdefault(name, spec)
        bad.extend(part.bad)
    return declared, bad


def _scan_parts(
    pyproject_text: str, *, source: str, hatch_toml_text: str | None, hatch_source: str
) -> tuple[_Scan, _Scan]:
    """``scan``'s pass, kept apart by file: the pyproject's part, then the hatch.toml's.

    A hatch table the hatch.toml supplied is labelled as the hatch.toml spells it (``[build]``, not
    ``[tool.hatch.build]``) under ``hatch_source``, so a refusal names the file that holds it and
    ``main`` reports a name declared there as declared there.
    """
    found = _Scan(source)
    hatch_file = _Scan(hatch_source)
    refuse, table, requirements = found.refuse, found.table, found.requirements

    data = tomllib.loads(pyproject_text)
    build_system = table(data, "build-system", "[build-system]")
    requirements(build_system.get("requires", []), "[build-system].requires")
    if "backend-path" in build_system:
        refuse(
            "[build-system].backend-path",
            "in-tree build backend",
            "an in-tree backend can return build requirements from code this gate never reads. "
            "Use a published backend named in [build-system].requires.",
        )
    project = table(data, "project", "[project]")
    requirements(project.get("dependencies", []), "[project].dependencies")
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list):
        refuse("[project].dynamic", "not a list", "[project].dynamic must be a list of keys.")
        dynamic = []
    for key in ("dependencies", "optional-dependencies"):
        if key in dynamic:
            refuse(
                "[project].dynamic",
                "dynamic dependencies",
                f"{key!r} is dynamic, so a build plugin supplies the list from a file this gate "
                "never opens. Declare the requirements statically in [project].",
            )
    extras = table(project, "optional-dependencies", "[project.optional-dependencies]")
    for extra, value in extras.items():
        requirements(value, f"[project.optional-dependencies].{extra}")
    for group, value in table(data, "dependency-groups", "[dependency-groups]").items():
        requirements(value, f"[dependency-groups].{group}", include_groups=True)
    tool = table(data, "tool", "[tool]")
    found.uv_settings(table(tool, "uv", "[tool.uv]"), "[tool.uv]", "[tool.uv.pip]")
    hatch = dict(table(tool, "hatch", "[tool.hatch]"))
    # Below, each hatch table is read through the scan of the file that supplied it (``part``), so
    # the pyproject-bound shorthands go: a bare refuse() there would mislabel a hatch.toml entry.
    del refuse, table, requirements
    from_hatch_toml = tomllib.loads(hatch_toml_text) if hatch_toml_text is not None else {}
    hatch.update(from_hatch_toml)

    def part(key: str) -> tuple[_Scan, str]:
        """The file a top-level hatch table came from, and the label prefix it has there."""
        return (hatch_file, "") if key in from_hatch_toml else (found, "tool.hatch.")

    meta, p = part("metadata")
    metadata_hooks = meta.table(
        meta.table(hatch, "metadata", f"[{p}metadata]"), "hooks", f"[{p}metadata.hooks]"
    )
    if "custom" in metadata_hooks:
        meta.refuse(
            f"[{p}metadata.hooks].custom",
            "in-tree metadata hook",
            "an in-tree hatch metadata hook can rewrite the declared dependencies from code this "
            "gate never reads. Declare the requirements statically in [project].",
        )
    build, p = part("build")
    hatch_build = build.table(hatch, "build", f"[{p}build]")
    build.requirements(hatch_build.get("dependencies", []), f"[{p}build].dependencies")
    hooks = [(f"[{p}build.hooks]", build.table(hatch_build, "hooks", f"[{p}build.hooks]"))]
    for target, config in build.table(hatch_build, "targets", f"[{p}build.targets]").items():
        where = f"[{p}build.targets.{target}]"
        if not isinstance(config, dict):
            build.refuse(where, "not a table", "a hatch build target must be a table.")
            continue
        # The `custom` target's builder is a class loaded from the tree when that target is built;
        # like the custom hook, it can return build requirements from code this gate never reads.
        # This repo's PEP 517 builds consult only the wheel and sdist targets, so it is a precaution.
        if target == "custom":
            build.refuse(
                where,
                "in-tree build target",
                "a hatch custom build target loads a builder from the tree when that target is "
                "built, and it can return build requirements from code this gate never reads. Use "
                "a published builder plugin.",
            )
        build.requirements(config.get("dependencies", []), f"{where}.dependencies")
        hooks.append((f"{where}.hooks", build.table(config, "hooks", f"{where}.hooks")))
    for prefix, hook_table in hooks:
        for hook, config in hook_table.items():
            if isinstance(config, dict):
                build.requirements(config.get("dependencies", []), f"{prefix}.{hook}.dependencies")
                # Only the `custom` hook loads code from the tree; its dependencies() method can
                # return requirements. A built-in hook's `path`, such as the version hook's, names a
                # file it writes, not code it runs.
                if hook == "custom":
                    build.refuse(
                        f"{prefix}.{hook}",
                        "in-tree build hook",
                        "an in-tree hatch hook can return build requirements from code this gate "
                        "never reads. Use a published hook plugin named in [build-system].requires.",
                    )
            else:
                build.refuse(
                    f"{prefix}.{hook}", "not a table", "a hatch build hook must be a table."
                )
    return found, hatch_file


def declared_distributions(pyproject_text: str) -> dict[str, str]:
    """Every distribution this project declares, by PEP 503 name -> the first spec declaring it.

    Keyed by ``normalize(name)``, so ``PyYAML`` in one table and ``pyyaml`` in another are ONE
    distribution: one fetch, one count. Covers every table below, because a name this gate does not
    read is a name that enters the tree unvetted:

    * ``[build-system].requires`` -- the build backend, run by PEP 517 build isolation inside the
      release build jobs. release.yml's ``release`` job, which builds the engine and toolkit wheels,
      holds ``id-token: write``; the web console and harness build jobs do not.
    * ``[project].dependencies`` -- the runtime closure.
    * every ``[project.optional-dependencies]`` extra -- exactly where a niche, plausible-sounding,
      hallucination-prone name lands.
    * every PEP 735 ``[dependency-groups]`` group -- the CI toolchain (ADR 0034 section 3). These are
      not published wheel metadata, but they ARE resolved into ``uv.lock``, hash-exported to
      ``ci/locks/*.lock``, and installed into the runner that executes the blocking security gates. A
      slopsquatted scanner name is if anything a SHARPER target than a runtime dependency: it runs with
      the job's token before any of these controls report.
    * the ``[tool.uv]`` requirement lists (``dev-dependencies``, ``constraint-dependencies``,
      ``override-dependencies``, ``build-constraint-dependencies``) and every
      ``extra-build-dependencies`` list and each ``dependency-metadata`` entry's ``requires-dist``,
      in both ``[tool.uv]`` and ``[tool.uv.pip]``: uv fetches what they name. A ``uv.toml`` beside
      the pyproject is swept for the same keys by ``scan_uv_toml``.
    * hatch ``[tool.hatch.build]``, build-target and build-hook ``dependencies``: the backend asks
      PEP 517 isolation to install them in the same release build jobs. Read in hatchling 1.33.0,
      the pinned backend: ``BuilderConfig.dependencies`` in ``hatchling/builders/config.py`` returns
      the target's ``dependencies`` and ``self.build_config.get("dependencies", [])``, the
      ``[tool.hatch.build]`` list, and then each build hook's ``config.get("dependencies", [])``.

    An entry it cannot name is not here; ``unnameable_entries`` reports it, and ``main`` reads both
    from one pass, ``_scan_parts``, the pass ``scan`` merges.
    """
    return scan(pyproject_text)[0]


def unnameable_entries(pyproject_text: str, *, source: str = "pyproject.toml") -> list[Finding]:
    """Every declared entry ``declared_distributions`` cannot name, as a Finding naming where it sits.

    Before BACKLOG #5641 such an entry was skipped in silence, so a bare URL, a local path or a
    mistyped table declared a dependency nothing vetted.
    """
    return scan(pyproject_text, source=source)[1]


PyPIFetch = Callable[[str], dict | None]
"""Fetch the PyPI JSON payload for a name. Returns None for "no such project" (404).

Anything else -- a timeout, a 5xx, a rate limit, malformed JSON -- must RAISE. Returning None on a
transport error would turn every dependency into a "does not exist" failure, and swallowing it would
turn the gate green while blind; neither is acceptable, so the contract is explicit.
"""


def _first_release_date(payload: dict) -> datetime | None:
    """The earliest upload time across all releases, or None if no release has files.

    Earliest across ALL releases, not the current version's: a squatter who registers a name and later
    publishes a version would otherwise look established, and a legitimate project's newest release
    says nothing about how long the NAME has existed.
    """
    earliest: datetime | None = None
    releases = payload.get("releases")
    # An absent or null `releases` says nothing about release history, so it is a reply of the
    # wrong shape, never the "no release history" refusal (BACKLOG #5641). An empty object is
    # the real "publishes no files" answer.
    if releases is None:
        raise UnreadableReply("PyPI's reply holds no 'releases' object")
    if not isinstance(releases, dict):
        raise UnreadableReply(f"PyPI's 'releases' is a JSON {type(releases).__name__}")
    for files in releases.values():
        if not isinstance(files, list | None):
            raise UnreadableReply(f"a PyPI release's file list is a JSON {type(files).__name__}")
        for file_info in files or []:
            if not isinstance(file_info, dict):
                raise UnreadableReply(f"a PyPI release file is a JSON {type(file_info).__name__}")
            raw = file_info.get("upload_time_iso_8601") or file_info.get("upload_time")
            if not raw:
                continue
            if not isinstance(raw, str):
                raise UnreadableReply(f"a PyPI upload time is a JSON {type(raw).__name__}")
            try:
                # fromisoformat parses a trailing "Z" natively on 3.11+, so no pre-substitution is
                # needed; the project floor is 3.14. PyPI serves both `upload_time_iso_8601`
                # (Z-suffixed, UTC) and the naive `upload_time`, which is why tzinfo is normalized
                # below rather than assumed.
                stamp = datetime.fromisoformat(raw)
            except ValueError:
                continue
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=UTC)
            if earliest is None or stamp < earliest:
                earliest = stamp
    return earliest


def vet(
    declared: dict[str, str],
    fetch: PyPIFetch,
    *,
    now: datetime,
    min_age_days: int = DEFAULT_MIN_AGE_DAYS,
    allowlist: dict[str, str] | None = None,
) -> tuple[list[Finding], int]:
    """Vet every declared distribution. Returns (findings, number examined).

    The count is returned rather than inferred so the caller can prove the sweep was not empty --
    "zero findings" and "nothing was checked" are indistinguishable from the exit code alone. An
    allowlisted name is skipped and not counted. A FIRST_PARTY name is vetted and counted, and is
    exempt from the age floor alone.
    """
    allowed = allowlist if allowlist is not None else ALLOWLIST
    skipped = {normalize(k) for k in allowed}
    own = {normalize(k) for k in FIRST_PARTY}
    findings: list[Finding] = []
    examined = 0

    for name in sorted(declared, key=normalize):
        if normalize(name) in skipped:
            continue
        examined += 1

        if not _SAFE_NAME.match(name):
            findings.append(
                Finding(
                    name, "malformed name", f"{name!r} is not a valid PEP 508 distribution name"
                )
            )
            continue

        payload = fetch(name)
        if payload is None:
            findings.append(
                Finding(
                    name,
                    "does not exist on PyPI",
                    "no project is published under this name. This is the signature of a hallucinated "
                    "or mistyped dependency -- verify the INTENDED name before changing anything.",
                )
            )
            continue

        # A reply of a shape this does not expect is "could not see", like an undecodable body, and
        # not a traceback, which would exit 1, the code for a vetting failure.
        if not isinstance(payload, dict):
            raise UnreadableReply(f"PyPI's reply for {name!r} is a JSON {type(payload).__name__}")
        info = payload.get("info")
        if info is None:
            info = {}
        if not isinstance(info, dict):
            raise UnreadableReply(f"PyPI's 'info' for {name!r} is a JSON {type(info).__name__}")
        raw_canonical = info.get("name")
        if raw_canonical is not None and not isinstance(raw_canonical, str):
            raise UnreadableReply(
                f"PyPI's canonical name for {name!r} is a JSON {type(raw_canonical).__name__}"
            )
        canonical = raw_canonical or ""
        if canonical and normalize(canonical) != normalize(name):
            findings.append(
                Finding(
                    name,
                    "resolves to a different project",
                    f"PyPI serves this name under the canonical name {canonical!r}. An alias or "
                    "redirect landing on another project is worth a deliberate look -- confirm which "
                    "distribution you actually meant. (Note this does NOT catch a real package that "
                    "is simply the wrong one: see the module docstring's limitations.)",
                )
            )
            continue

        try:
            first = _first_release_date(payload)
        except UnreadableReply as exc:
            raise UnreadableReply(f"{exc}, in the reply for {name!r}") from None
        if first is None:
            findings.append(
                Finding(
                    name,
                    "no release history",
                    "the name is registered but publishes no files. A registered-but-empty project is "
                    "what a squatter parks on a predicted name.",
                )
            )
            continue

        age_days = (now - first).days
        if age_days < min_age_days and normalize(name) not in own:
            findings.append(
                Finding(
                    name,
                    "freshly registered",
                    f"first release {first.date().isoformat()} ({age_days}d ago) is younger than the "
                    f"{min_age_days}d floor. A brand-new distribution appearing as a dependency is the "
                    "slopsquat shape; if it is genuinely new and genuinely intended, add it to "
                    "ALLOWLIST with a reason.",
                )
            )

    return findings, examined


# Retry policy for TRANSIENT network failures only (BACKLOG #3089); the module docstring states the
# worst case. Attempts are per request; the budget and the window are per run, so a PyPI that is flaky
# on every name fails closed within about two minutes rather than retrying every request.
_ATTEMPTS = 3
_BACKOFF_BASE_S = 1.0
_BACKOFF_JITTER_S = 0.5
_RUN_RETRY_BUDGET = 6
_RETRY_WINDOW_S = 120.0
_PYPI_HOST = urllib.parse.urlsplit(_PYPI_JSON).hostname


@dataclass
class RetryBudget:
    """Retries left for the whole run, and the moment after which none may start.

    Required by ``_http_fetch`` rather than defaulted, so a caller cannot silently get a fresh budget
    per request and lose the per-run cap. The defaults are read when the budget is made, not when the
    module loads.
    """

    remaining: int = field(default_factory=lambda: _RUN_RETRY_BUDGET)
    window_ends: float = field(default_factory=lambda: time.monotonic() + _RETRY_WINDOW_S)

    def spend(self) -> bool:
        """Take one retry if any is left and the window is open; False means fail now."""
        if self.remaining <= 0 or time.monotonic() >= self.window_ends:
            return False
        self.remaining -= 1
        return True


class UnreadableReply(ValueError):
    """PyPI answered, but not with UTF-8 JSON naming an object. Definitive: never retried.

    Its message names the failure class only, never the body, which can be large and arbitrary.
    """


# Plain-OSError errnos that mean the link, not the answer. Matched only on an exception whose type is
# exactly OSError (how socket reports these), so an ssl error's own small error numbers cannot collide.
_TRANSIENT_ERRNOS = frozenset(
    {
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ENOTCONN,  # "Transport endpoint is not connected", the BACKLOG #3089 pip-audit log
        errno.EADDRNOTAVAIL,  # an unusable IPv6 address tried last on an IPv4-only runner
        errno.ETIMEDOUT,
        errno.ECONNABORTED,
    }
)


def _is_transient(exc: BaseException) -> bool:
    """The transient ALLOWLIST: True only for a failure that is the link, not the answer.

    The module docstring summarizes this; the code is the record. HTTPError is checked first because it
    subclasses URLError, and a 404 never reaches here. Anything not matched below -- a certificate or
    other TLS error that is not a timeout, a proxy refusal (a bare OSError with no errno), an
    UnreadableReply -- is definitive and fails at once.
    """
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code == 429 or 500 <= exc.code <= 599
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    # TimeoutError: the 2026-10-20 evictions logged URLError(TimeoutError) from a TLS handshake.
    # ConnectionError: reset, refused, aborted, and http.client.RemoteDisconnected.
    if isinstance(reason, TimeoutError | ConnectionError | http.client.IncompleteRead):
        return True
    if isinstance(reason, socket.gaierror):
        return reason.errno == socket.EAI_AGAIN
    return type(reason) is OSError and reason.errno in _TRANSIENT_ERRNOS


def _describe(exc: BaseException) -> str:
    """The exception class (and the wrapped reason's class or HTTP status), never a payload."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTPError {exc.code}"
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        return f"URLError({type(exc.reason).__name__})"
    return type(exc).__name__


def _http_fetch(
    name: str,
    *,
    budget: RetryBudget,
    timeout: float = 20.0,
    sleep: Callable[[float], None] | None = None,
) -> dict | None:
    """Fetch PyPI's JSON for ``name``, retrying TRANSIENT failures only.

    None means 404. A definitive error raises at once; a transient one raises once ``_ATTEMPTS`` or the
    run's ``budget`` is spent. Either way the caller fails closed -- nothing here returns a payload it
    did not receive.
    """
    attempt = 1
    while True:
        try:
            return _fetch_once(name, timeout=timeout)
        except (OSError, http.client.HTTPException) as exc:
            if attempt >= _ATTEMPTS or not _is_transient(exc):
                raise
            # Checked separately and last, because spend() consumes a retry: a definitive error or a
            # final attempt must not draw down the run's budget.
            if not budget.spend():
                raise
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()  # release the 429/5xx response's socket now, not at garbage collection
            # Jitter only de-synchronises retries; it guards nothing, so a non-crypto PRNG is right.
            jitter = random.uniform(0, _BACKOFF_JITTER_S)  # nosec B311
            delay = _BACKOFF_BASE_S * 2 ** (attempt - 1) + jitter
            print(
                f"::warning::PyPI request for {name!r} to {_PYPI_HOST} failed transiently on attempt "
                f"{attempt} of {_ATTEMPTS} ({_describe(exc)}); retrying in {delay:.1f}s "
                f"({budget.remaining} retries left this run).",
                file=sys.stderr,
            )
            (sleep or time.sleep)(delay)
            attempt += 1


def _fetch_once(name: str, *, timeout: float) -> dict | None:
    """One request for PyPI's JSON for ``name``. None means 404; every other error raises."""
    url = _PYPI_JSON.format(name=urllib.parse.quote(name, safe=""))
    # bandit owns this one. Older urllib call sites here carry a ruff `S310` suppression alongside the
    # nosec, but flake8-bandit's `S` family is not in pyproject's ruff extend-select, so that half is
    # inert -- and ruff's own RUF100 strips it on sight. Only the nosec is load-bearing.
    #
    # Why it is safe: the scheme is the module-level https://pypi.org literal and the only interpolated
    # part is a percent-encoded path segment whose value already passed _SAFE_NAME above. B310's
    # non-http(s)-scheme concern therefore cannot arise -- no scheme, host, or path traversal is
    # reachable from a dependency name.
    request = urllib.request.Request(  # nosec B310 — fixed https://pypi.org literal
        url,
        headers={"Accept": "application/json", "User-Agent": "messagefoundry-dep-vet"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            raw = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            exc.close()
            return None
        raise
    try:
        payload = json.loads(raw.decode("utf-8"))
    except ValueError as exc:  # UnicodeDecodeError or JSONDecodeError; both carry the whole body
        raise UnreadableReply(
            f"PyPI's reply for {name!r} is not UTF-8 JSON ({type(exc).__name__})"
        ) from None
    if not isinstance(payload, dict):
        raise UnreadableReply(f"PyPI's reply for {name!r} is a JSON {type(payload).__name__}")
    return payload


def _annotation(line: str) -> str:
    """``line`` safe as ONE GitHub workflow command: a raw newline in a TOML key would start another.

    The escapes are the ones the runner itself decodes in a command's message.
    """
    escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    # ASCII only, so a non-ASCII TOML key cannot raise UnicodeEncodeError on a cp1252 console.
    return escaped.encode("ascii", "backslashreplace").decode("ascii")


def _print_finding(finding: Finding) -> None:
    print(
        _annotation(f"::error::{finding.distribution}: {finding.problem} -- {finding.detail}"),
        file=sys.stderr,
    )


def _runtime_names(pyproject_text: str) -> set[str]:
    """The PEP 503 names in ``[project].dependencies`` and ``[project.optional-dependencies]``."""
    project = tomllib.loads(pyproject_text).get("project")
    if not isinstance(project, dict):
        return set()
    core = project.get("dependencies", [])
    specs: list[object] = list(core) if isinstance(core, list) else []
    extras = project.get("optional-dependencies", {})
    for value in extras.values() if isinstance(extras, dict) else []:
        if isinstance(value, list):
            specs.extend(value)
    return {
        normalize(name)
        for spec in specs
        if isinstance(spec, str) and (name := requirement_name(spec)) is not None
    }


def default_pyprojects(root: Path) -> list[Path]:
    """The files the gate sweeps when none is named: the root pyproject, then every packaging one."""
    return [root / "pyproject.toml", *sorted((root / "packaging").glob("*/pyproject.toml"))]


def _same_file_key(path: Path) -> Path:
    """The key two spellings of one file share: its resolved path, or the spelling itself where
    resolving fails, so the read below reports that failure rather than this."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--pyproject",
        type=Path,
        action="append",
        help="a pyproject.toml to sweep; repeatable. Default: the root one and packaging/*/.",
    )
    parser.add_argument("--min-age-days", type=int, default=DEFAULT_MIN_AGE_DAYS)
    args = parser.parse_args(argv)

    # De-duplicated by the resolved file AND the directory it was named from, in order, keeping the
    # first spelling, so a --pyproject repeated or reached by two spellings is swept and reported
    # once (BACKLOG #5641). The directory is part of the key because the hatch.toml and uv.toml
    # swept beside a file are read from it: a link to one pyproject from another directory still
    # has that directory's siblings swept, at the cost of the file's refused entries (not its
    # registry findings, which are keyed by name) being reported twice.
    by_file: dict[tuple[Path, Path], Path] = {}
    for candidate in args.pyproject or default_pyprojects(_ROOT):
        key = (_same_file_key(candidate), _same_file_key(candidate.parent))
        by_file.setdefault(key, candidate)
    files: list[Path] = list(by_file.values())
    if not args.pyproject and len(files) == 1:
        print(
            _annotation(
                f"::error::found no packaging/*/pyproject.toml under {_ROOT}. The default sweep "
                "reads every one, so finding none means the tree moved under the gate. This is a "
                "broken gate, not a clean sweep."
            ),
            file=sys.stderr,
        )
        return 2
    declared: dict[str, str] = {}
    declared_in: dict[str, Path] = {}
    unnameable: list[Finding] = []
    root_runtime: set[str] = set()
    # Two --pyproject files in one directory share its uv.toml and hatch.toml; each is reported once,
    # not twice. A hatch.toml is still merged into each pyproject's scan, since it replaces that
    # pyproject's own hatch tables; only its part, which depends on the hatch.toml alone, is dropped.
    seen_uv_toml: set[Path] = set()
    seen_hatch_toml: set[Path] = set()
    for index, path in enumerate(files):
        # A file that cannot be read or parsed is "could not see" (2), never "failed vetting" (1),
        # which is what a traceback would exit with.
        hatch_toml = path.parent / "hatch.toml"
        # A uv.toml beside each swept pyproject; the root one is what `uv lock` reads.
        uv_toml = path.parent / "uv.toml"
        reading = path
        swept: list[tuple[Path, tuple[dict[str, str], list[Finding]]]] = []
        try:
            text = path.read_text(encoding="utf-8")
            reading = hatch_toml
            hatch_text = hatch_toml.read_text(encoding="utf-8") if hatch_toml.is_file() else None
            if hatch_text is not None:
                tomllib.loads(hatch_text)  # parsed here too, so a syntax error names this file
            reading = path
            own, from_hatch = _scan_parts(
                text, source=str(path), hatch_toml_text=hatch_text, hatch_source=str(hatch_toml)
            )
            swept.append((path, (own.declared, own.bad)))
            if hatch_text is not None and _same_file_key(hatch_toml) not in seen_hatch_toml:
                seen_hatch_toml.add(_same_file_key(hatch_toml))
                swept.append((hatch_toml, (from_hatch.declared, from_hatch.bad)))
            if not args.pyproject and index == 0:
                root_runtime = _runtime_names(text)
            reading = uv_toml
            if uv_toml.is_file() and _same_file_key(uv_toml) not in seen_uv_toml:
                seen_uv_toml.add(_same_file_key(uv_toml))
                uv_text = uv_toml.read_text(encoding="utf-8")
                swept.append((uv_toml, scan_uv_toml(uv_text, source=str(uv_toml))))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            # The refusals from the files already read are named too, so one run reports both,
            # including the pyproject read just before a uv.toml beside it failed.
            for finding in [*unnameable, *(f for _, (_, found) in swept for f in found)]:
                _print_finding(finding)
            print(
                _annotation(
                    f"::error::could not read {reading} ({type(exc).__name__}: {exc}). This is a "
                    "broken gate, not a clean sweep."
                ),
                file=sys.stderr,
            )
            return 2
        for where, (names, problems) in swept:
            for name, spec in names.items():
                declared.setdefault(name, spec)
                declared_in.setdefault(name, where)
            unnameable.extend(problems)
    # Named before PyPI is asked anything, so an unreachable PyPI cannot hide them.
    for finding in unnameable:
        _print_finding(finding)
    # Liveness that a build-time name cannot satisfy: every file declares hatchling in
    # [build-system].requires, so a global count stays above zero even if the root's runtime tables
    # stopped being read. Their own count must be non-zero.
    if not args.pyproject and not root_runtime - {normalize(k) for k in ALLOWLIST}:
        print(
            _annotation(
                f"::error::{files[0]} yielded no name from [project].dependencies or "
                "[project.optional-dependencies]. The engine's runtime closure cannot be empty, so "
                "the schema moved under the parser. This is a broken gate, not a clean sweep."
            ),
            file=sys.stderr,
        )
        return 2
    # FAIL CLOSED on both branches below. Passing here would mean "PyPI was unreachable (or answered
    # nonsense), so every dependency is fine". Either one escaping as a traceback would exit 1, the
    # code that means "a dependency failed vetting", rather than 2, "could not see".
    try:
        findings, examined = vet(
            declared,
            functools.partial(_http_fetch, budget=RetryBudget()),
            now=datetime.now(UTC),
            min_age_days=args.min_age_days,
        )
    except UnreadableReply as exc:
        print(
            f"::error::dependency vetting got an unreadable reply from PyPI ({exc}). Treating this as "
            "a FAILURE: a supply-chain gate that goes green while blind is worse than no gate.",
            file=sys.stderr,
        )
        return 2
    # OSError covers URLError, HTTPError and every timeout; HTTPException covers IncompleteRead, which
    # is not an OSError.
    except (OSError, http.client.HTTPException) as exc:
        print(
            f"::error::dependency vetting could not reach PyPI ({exc!r}). Treating this as a FAILURE: "
            "a supply-chain gate that goes green while blind is worse than no gate.",
            file=sys.stderr,
        )
        return 2

    # Liveness receipt: report the number EXAMINED, not the number of problems. "0 findings" and "the
    # parser stopped seeing dependencies" produce the same exit code otherwise.
    sources = ", ".join(str(path) for path in files)
    print(_annotation(f"new_dependency_check: examined {examined} distributions from {sources}"))
    for finding in findings:
        name = finding.distribution
        if name in declared:
            name = f"{name} (declared as {declared[name]!r} in {declared_in[name]})"
        _print_finding(Finding(name, finding.problem, finding.detail))
    findings = unnameable + findings
    # Zero examined WITH a refusal is a definitive answer about the declarations (1), not a parser
    # that stopped seeing them (2).
    if examined == 0 and not unnameable:
        print(
            "::error::examined ZERO distributions. pyproject.toml parsed but yielded no dependency "
            "names -- the schema moved under the parser. This is a broken gate, not a clean sweep.",
            file=sys.stderr,
        )
        return 2

    if findings:
        print(
            f"\n{len(findings)} finding(s): a declared entry refused, or a distribution that failed "
            "vetting. Verify the INTENDED distribution (real, reputable, exact name) and declare it "
            "by its PyPI name before touching pyproject.toml, then re-lock (CLAUDE.md section 5).",
            file=sys.stderr,
        )
        return 1

    print(
        f"new_dependency_check: all {examined} distributions exist, publish, and are established."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
