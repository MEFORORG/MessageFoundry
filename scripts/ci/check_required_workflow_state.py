#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Every REQUIRED status check must belong to a workflow GitHub will actually run.

THE DEFECT THIS EXISTS FOR — measured, on a sibling repo, 2026-07-30. The private vault repo
(``MEFORORG/MessageFoundry-vault``) had 10 required contexts whose workflows were all
``disabled_manually``. A disabled workflow never dispatches, so those contexts never reported: NO pull
request could ever merge, and every merge there had silently been riding admin bypass. It sat like
that long enough for nobody to notice, because the symptom presents to a human as *"CI is stuck"* —
not as *"branch protection is misconfigured"*.

WHY THE EXISTING GUARD CANNOT SEE IT. ``tests/test_required_contexts.py`` resolves each required
context against the job names in ``.github/workflows/``. A ``disabled_manually`` workflow keeps its
file and its job name on disk, so that check passes cheerfully while the context can never report. The
property it measures — "a job with this name exists in YAML" — is true in both the healthy case and the
broken one. That is the same defect shape as a CI monitor polling for "nothing pending": sound about
the thing it looks at, blind to the thing that can fail. Workflow ``state`` is server-side and
invisible to any file-based test, which is why this lives in a scheduled job rather than in pytest.

WHY SCHEDULED AND NOT PER-PR. A workflow disabled *after* the last pull request is invisible to any
per-PR check — there is no PR to run it on. The failure arrives while the repository is idle, which is
exactly when nobody is looking. A daily sweep is the only shape that catches it.

SCOPE. This checks REACHABILITY (can the context ever report?), not outcome. Whether a check passes is
CI's job; whether it is capable of running at all is this one's.

USAGE
    python scripts/ci/check_required_workflow_state.py                  # uses gh's auth
    python scripts/ci/check_required_workflow_state.py --repo owner/name
    python scripts/ci/check_required_workflow_state.py --states-json states.json   # offline/testing
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import unicodedata
from collections.abc import Collection
from pathlib import Path
from typing import NamedTuple

_ROOT = Path(__file__).resolve().parents[2]

# Reuse the SAME resolver the doc-drift tests use, rather than re-deriving context -> workflow here.
# A second implementation of that mapping is exactly the drift this repo keeps writing parity tests to
# catch (ruff/bandit scan scope, the required-set prose). One resolver, two callers.
sys.path.insert(0, str(_ROOT))

# Run as a script, an import failure would exit 1, the findings code, so it exits 2 here. The script
# imports yaml first: without it the resolver falls back to pytest's importorskip, whose Skipped is a
# BaseException. Imported by a test module, the failure propagates, so that skip still works there.
try:
    if __name__ == "__main__":
        import yaml as _yaml_before_resolver  # noqa: F401

    from scripts.ci.required_contexts import gh_api
    from tests._workflow_contexts import (
        reportable_contexts,
        required_contexts,
        resolve,
    )
except ImportError as exc:
    if __name__ != "__main__":
        raise
    print(
        f"::error::could not import a dependency ({exc!r}). Treating as a FAILURE.",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc

# isort: split
# After the resolver, which owns the handling of an absent PyYAML.
import yaml  # noqa: E402

#: GitHub reports a runnable workflow as ``active``. Everything else -- ``disabled_manually``,
#: ``disabled_inactivity`` (60 days idle on a fork/scheduled-only repo), ``disabled_fork`` -- means it
#: will not dispatch, so a required context it owns can never report.
_RUNNABLE = "active"

#: One path segment, ASCII only. The literal ``.github`` below is the only leading dot allowed.
_SEGMENT = r"[A-Za-z0-9_][A-Za-z0-9._-]*"

#: Every path this script accepts. Group 1 is set only for a file directly in ``.github/workflows``.
_WORKFLOW_PATH = re.compile(
    rf"\.github/workflows/(?:({_SEGMENT})|{_SEGMENT}(?:/{_SEGMENT})+)"
    rf"|dynamic/{_SEGMENT}(?:/{_SEGMENT})+"
)

#: What reading the local contexts file and workflow YAML can raise. The resolver asserts a mapping
#: and then indexes into the parse, so a wrongly shaped file surfaces as an assertion, attribute or
#: type error. RuntimeError covers RecursionError from deeply nested YAML.
_LOCAL_READ_ERRORS = (
    OSError,
    ValueError,
    RuntimeError,
    yaml.YAMLError,
    AssertionError,
    AttributeError,
    TypeError,
)


def _workflow_entries(payload: object) -> list[object]:
    """The workflow entries in any payload shape this script accepts, or ``RuntimeError``.

    THREE SHAPES: one API page (``{"workflows": [...]}``), the LIST OF PAGES that ``--slurp`` emits, and
    a saved bare list of workflows. A list is told apart by whether its entries carry ``workflows``, and
    a list mixing the two is refused rather than guessed at. An error object on any page lands here too,
    so one bad page cannot pass as a short list.
    """
    if isinstance(payload, dict):
        pages: list[object] = [payload]
    elif not isinstance(payload, list):
        raise RuntimeError(f"workflow payload is a {type(payload).__name__}, not an object or list")
    elif not any(isinstance(entry, dict) and "workflows" in entry for entry in payload):
        return payload  # bare workflows; _workflow_state refuses a bad one
    else:
        pages = payload

    entries: list[object] = []
    for page in pages:
        block = page.get("workflows") if isinstance(page, dict) else None
        if not isinstance(block, list):
            raise RuntimeError("a workflow page has no `workflows` array")
        entries.extend(block)
    return entries


def _workflow_state(entry: object) -> tuple[str, str]:
    """``(path, state)`` of one entry, or ``RuntimeError``.

    A missing field must not default to ``""``, and a padded one must not pass through: either would
    report a malformed payload as a disabled or absent workflow, exit 1, which is the findings code.
    Raised instead, it is an entry fault: the run exits 2, and no file it may stand for is read.
    """
    if not isinstance(entry, dict):
        raise RuntimeError("a workflow entry is not an object")
    path, state = entry.get("path"), entry.get("state")
    # Two isinstance checks rather than one all(): mypy narrows these and not a generator.
    if not (isinstance(path, str) and isinstance(state, str)) or not all(
        value and value == value.strip() for value in (path, state)
    ):
        raise RuntimeError("a workflow entry lacks a usable `path` or `state`")
    return path, state


def _direct_workflow_file(path: str) -> str | None:
    """The filename of an allowlisted direct path, ``None`` for a well-formed other, else raises.

    An ALLOWLIST on the raw path, because a list of bad spellings cannot be complete: a backslash, a
    case change, ``%2e``, or a trailing NUL or zero-width space each once passed as an ignorable
    entry, which would hide a disabled workflow. The well-formed others are a file nested under
    ``.github/workflows`` and a ``dynamic/`` entry, each at least two segments deep. Anything else
    raises ``RuntimeError``.
    """
    match = _WORKFLOW_PATH.fullmatch(path)
    if match is None:
        raise RuntimeError(f"workflow path {path!r} is not canonical")
    return match[1]


class _Reach(NamedTuple):
    """Which direct workflow files a fault may stand for, matched on ``_skeleton``.

    ``exact`` matches a file whose skeleton equals this one. Otherwise the file's skeleton need
    only begin it, up to a separator or a wildcard, so a suffix still matches. A ``?`` in it
    matches any one letter or digit. A fault that may stand for any file carries no reach at all,
    so no value of this type can mean "any" by accident.
    """

    skeleton: str
    exact: bool


#: The reach of a fault that can stand for no direct workflow file: no file's skeleton is empty.
_NOWHERE = _Reach("", exact=True)

#: The one prefix under which a refused path is compared by name rather than standing for any file.
_DIRECT_PREFIX = ".github/workflows/"

#: What may encode another character: a backslash, a percent sign, or an ``&`` or ``=`` escape.
_ESCAPE = re.compile(r"[\\%]|[&=][#A-Za-z0-9]")


def _skeleton(text: str) -> str:
    """``text`` folded for comparison: letters and digits, with ``|`` between their runs.

    Case is folded, and each letter or digit outside ASCII becomes ``?``, so a lookalike becomes a
    wildcard rather than passing for another file. Control, format and combining characters are
    dropped, being invisible. Every other run of characters becomes one ``|``, and none is kept at
    either end, so padding and leading dots vanish.
    """
    out: list[str] = []
    for ch in text.casefold():
        if ch.isalnum():
            out.append(ch if ch.isascii() else "?")
        elif unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in ("Mn", "Me"):
            continue
        elif out and out[-1] != "|":
            out.append("|")
    return "".join(out).strip("|")


def _path_reach(path: str) -> _Reach | None:
    """The reach of an entry fault whose path is this string; ``None`` where it may be any file.

    A path ``_direct_workflow_file`` accepts names its own file exactly, or none if it is nested or
    under ``dynamic/``. A refused one is compared by name only where it is ``.github/workflows/``
    plus segments that each keep a letter or digit and hold no escape. Its first segment may then
    be any file whose skeleton begins it, so padding, case, a lookalike letter and a suffix such as
    ``@main`` or ``@refs/heads/main`` still match, and ``nightly ci.yml`` does not match ``ci.yml``.
    Anything else, an empty or dot-only segment included, may be a spelling of any file.
    """
    try:
        name = _direct_workflow_file(path)
    except RuntimeError as exc:
        _entry_fault_only(exc)
    else:
        return _NOWHERE if name is None else _Reach(_skeleton(name), exact=True)
    rest = path.removeprefix(_DIRECT_PREFIX)
    if rest == path or _ESCAPE.search(rest):
        return None
    segments = [_skeleton(part) for part in rest.split("/")]
    if not all(segments):
        return None
    # A direct file's name is the first segment, so later ones may be a suffix such as @refs/x.
    return _Reach(segments[0], exact=False)


def _may_name(reach: _Reach | None, name: str) -> bool:
    """Whether a fault of this reach may stand for the direct workflow file ``name``."""
    if reach is None:
        return True
    have, want = reach.skeleton, _skeleton(name)
    if len(have) < len(want) or (reach.exact and len(have) != len(want)):
        return False
    # zip stops at the end of ``want``, which ``have`` is at least as long as.
    if not all(
        got == wanted or (got == "?" and wanted != "|")
        for got, wanted in zip(have, want)  # noqa: B905
    ):
        return False
    return len(have) == len(want) or have[len(want)] in "|?"


class _Fault(NamedTuple):
    """An entry that could not be read safely, and which file it may stand for."""

    error: RuntimeError
    #: ``None`` where it may stand for any file.
    reach: _Reach | None


class _Read(NamedTuple):
    """What ``_workflow_states`` read: every candidate state per file, and the entry faults."""

    #: ``{filename: [state, ...]}`` of the direct workflow files, each distinct state once, in order.
    records: dict[str, list[str]]
    #: Each entry fault, in payload order. A page shift's repeat of one is held once.
    faults: list[_Fault]


def _entry_fault_only(exc: RuntimeError) -> None:
    """Re-raise a ``RuntimeError`` subclass: a RecursionError or the like is a broken read."""
    if type(exc) is not RuntimeError:
        raise exc


def _malformed_reach(entry: object) -> _Reach | None:
    """The reach of a malformed entry: by its path where it has a string one, else any file."""
    path = entry.get("path") if isinstance(entry, dict) else None
    return _path_reach(path) if isinstance(path, str) else None


def _workflow_states(
    repo: str | None, states_json: Path | None, required: Collection[str]
) -> _Read:
    """Every state each direct workflow file is listed with, and the entry faults found reading them.

    An ENTRY FAULT is an entry that cannot be read safely: a malformed one, a path
    ``_direct_workflow_file`` refuses (even one directly in ``.github/workflows``), or a repeat that
    disagrees on a required file. Faults are COLLECTED rather than raised, so that one stray
    workflow cannot stop the sweep (BACKLOG #5869), and the caller exits 2 on any of them. Each
    carries the file it may stand for, which ``_report`` then cannot call read. A conflicting
    non-required file is no fault: nothing reads it. Raises at least ``RuntimeError`` on a payload
    of the wrong shape or a failed ``gh`` read, and ``ValueError`` or ``OSError`` on an unreadable
    ``--states-json`` file.

    Keyed on the FILENAME rather than the display name: the display name is what ``workflow_run``
    matches on, but a required context resolves to a FILE, and two workflows may legitimately share a
    display name (this repo has two called "CodeQL"). ``required`` names the files a required context
    resolves to, the only ones whose conflicting repeat is a fault.
    """
    if states_json is not None:
        payload = json.loads(states_json.read_text(encoding="utf-8"))
    else:
        # --slurp because --paginate alone concatenates one JSON document per page, which does not
        # parse. gh requests 100 per page here, so that would start at more than 100 workflows.
        route = f"repos/{repo or '{owner}/{repo}'}/actions/workflows"
        payload = gh_api(["--paginate", "--slurp", route])
    records: dict[str, list[str]] = {}
    faults: dict[str, _Fault] = {}
    for entry in _workflow_entries(payload):
        try:
            path, state = _workflow_state(entry)
        except RuntimeError as exc:
            _entry_fault_only(exc)
            # The message names no entry, so the entry joins the key: two different ones count twice.
            faults.setdefault(f"{exc!r} {entry!r}", _Fault(exc, _malformed_reach(entry)))
            continue
        try:
            name = _direct_workflow_file(path)
        except RuntimeError as exc:
            _entry_fault_only(exc)
            # The message names the path, so a page shift's repeat with another state prints once.
            faults.setdefault(repr(exc), _Fault(exc, _path_reach(path)))
            continue
        if name is None:
            continue
        listed = records.setdefault(name, [])
        if state not in listed:
            listed.append(state)
        if len(listed) > 1 and name in required:
            conflict = RuntimeError(f"workflow {name} is listed with conflicting states")
            # Every state it is listed with is a candidate already, so it stands for no other file.
            faults.setdefault(repr(conflict), _Fault(conflict, _NOWHERE))
    return _Read(records, list(faults.values()))


def _print_unread(exc: BaseException) -> None:
    """The one wording for a workflow state that could not be read: an abort or an entry fault."""
    print(
        f"::error::could not read workflow state ({exc!r}). Treating as a FAILURE.",
        file=sys.stderr,
    )


def _classify(read: _Read, workflow: str) -> list[str] | None:
    """The states ``workflow`` was READ with, ``[]`` where absent, or ``None`` where not checked.

    A file is read when no fault may stand for it and its records agree on whether it can run.
    """
    listed = read.records.get(workflow, [])
    if any(_may_name(fault.reach, workflow) for fault in read.faults):
        return None
    if _RUNNABLE in listed and len(listed) > 1:
        return None
    return listed


def _report(contexts: list[str], resolved: dict[str, tuple[str, str] | None], read: _Read) -> int:
    """Classify each required file once, print, and return the exit code.

    A file read is absent with no state, active with only ``active``, and a finding with only other
    states. One not checked is never called absent, active or disabled. Findings print first, then
    the faults, then the files not checked, because GitHub caps a step's error annotations: with no
    finding, the first annotation is a fault.
    """
    unreachable: list[str] = []
    unresolved: list[str] = []
    #: ``{workflow: [context, ...]}``, one annotation per file rather than per context.
    unchecked: dict[str, list[str]] = {}
    verdicts: dict[str, list[str] | None] = {}
    checked = 0
    for ctx in contexts:
        where = resolved[ctx]
        if where is None:
            unresolved.append(ctx)
            continue
        workflow = where[0]
        if workflow not in verdicts:
            verdicts[workflow] = _classify(read, workflow)
        listed = verdicts[workflow]
        if listed is None:
            unchecked.setdefault(workflow, []).append(ctx)
            continue
        if not listed:
            unresolved.append(f"{ctx} (workflow {workflow} not present on the server)")
            continue
        checked += 1
        if _RUNNABLE not in listed:
            # !r because the value is server data, and a raw newline would start a new `::` command.
            states = " or ".join(map(repr, listed))
            unreachable.append(f"{ctx}  ->  {workflow}  [state={states}]")

    # Liveness receipt: report what was EXAMINED. "no unreachable contexts" and "nothing was checked"
    # are otherwise indistinguishable from the exit code.
    print(f"required-workflow-state: checked {checked} of {len(contexts)} required contexts")

    for item in unresolved:
        print(
            f"::error::required context resolves to no runnable workflow: {item}",
            file=sys.stderr,
        )

    if unreachable:
        # THE VAULT SHAPE, called out by name. When EVERY required context is unreachable, no pull
        # request can merge at all, and the only visible symptom is that PRs hang — which reads as
        # flakiness, not misconfiguration. Say the diagnosis out loud so nobody spends a day on it.
        if len(unreachable) == len(contexts):
            print(
                "::error::EVERY required context belongs to a non-active workflow. NO pull request can "
                "merge — each required check will hang as 'Expected — waiting for status to be "
                "reported' forever. This presents as 'CI is stuck'; it is branch protection pointing at "
                "workflows GitHub will not run. Measured in this exact state on the vault repo "
                "(2026-07-30), where every merge had silently been riding admin bypass.",
                file=sys.stderr,
            )
        for item in unreachable:
            print(f"::error::{item}", file=sys.stderr)
        print(
            "\nRe-enable the workflow (`gh workflow enable <file>`), or remove the context from branch "
            "protection AND .github/required-contexts.txt — deliberately, in a reviewed diff.",
            file=sys.stderr,
        )

    for fault in read.faults:
        _print_unread(fault.error)
    for workflow, names in unchecked.items():
        print(
            "::error::required contexts not checked, because a workflow entry fault may hide the "
            f"state of workflow {workflow}: {'; '.join(names)}",
            file=sys.stderr,
        )

    if read.faults:
        return 2
    if unresolved or unreachable:
        return 1
    print(f"required-workflow-state: all {checked} required contexts belong to active workflows.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument(
        "--states-json", type=Path, default=None, help="a saved API payload (testing)"
    )
    args = parser.parse_args(argv)

    try:
        contexts = required_contexts()
        resolved = {ctx: resolve(ctx) for ctx in contexts}
        # A missing or empty directory globs to nothing and raises nothing.
        if not reportable_contexts():
            raise RuntimeError("no workflow jobs found in the local .github/workflows")
    except _LOCAL_READ_ERRORS as exc:
        # Exit 1 is the findings code, and an uncaught exception would exit 1 too.
        print(
            f"::error::could not read the required contexts or workflow files ({exc!r}). Treating "
            "as a FAILURE.",
            file=sys.stderr,
        )
        return 2
    if not contexts:
        print(
            "::error::.github/required-contexts.txt parsed to ZERO contexts — the format changed under "
            "the parser. That is a broken check, not a clean sweep.",
            file=sys.stderr,
        )
        return 2

    try:
        required = {where[0] for where in resolved.values() if where is not None}
        read = _workflow_states(args.repo, args.states_json, required)
    except (RuntimeError, ValueError, subprocess.SubprocessError, OSError) as exc:
        # FAIL CLOSED. "We could not read workflow state" must never read as "every workflow is fine" —
        # that is the same blindness this script exists to catch, one level up. ValueError covers both
        # JSONDecodeError and UnicodeDecodeError; RuntimeError covers RecursionError from deep JSON.
        _print_unread(exc)
        return 2
    # Only where no fault may stand for a direct file is "zero" a reading rather than a guess.
    if not read.records and all(fault.reach == _NOWHERE for fault in read.faults):
        print(
            "::error::the API returned ZERO workflows in .github/workflows — refusing to report "
            "success.",
            file=sys.stderr,
        )
        for fault in read.faults:
            _print_unread(fault.error)
        return 2

    return _report(contexts, resolved, read)


if __name__ == "__main__":
    raise SystemExit(main())
