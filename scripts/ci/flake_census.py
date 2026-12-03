#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Count which tests redden ``ci.yml`` runs on ``main`` and in the merge queue (BACKLOG #4773).

#4773 asks for the merge-queue flake RATE to be measured before any one test is fixed, and its
2026-11-25 re-score records that no instrument counted it. This script counts red runs and lists
leads; it does NOT measure #4773's merge-queue flake rate. It only REPORTS: it never edits
``tests/timing_quarantine.txt``, a label, or anything remote.

WHAT IT READS. The ``CI`` workflow (``ci.yml``) runs created in the window (default 7 days,
``--since``) on three events: ``push`` to ``main``, ``schedule`` and ``merge_group``. Each event is
queried separately, because the runs API caps a ``created`` query at 1000 results.

FOR EACH FAILED RUN, each job whose conclusion is ``failure`` that is not a roll-up
(``report_ci_red._ROLLUP_JOBS``; ``CI gate`` mirrors only the jobs it needs, and names no test) and
not advisory (:data:`_ADVISORY_JOBS`, which cannot fail a run) is checked for a readable log, which
is searched for the ``FAILED <node id>`` and ``ERROR <node id>`` lines of pytest's short test summary
(a collection error's node id is its file), and for xdist's unindented ``crashed while running
'<node id>'`` line. ``FAILED``/``ERROR`` lines outside the summary block are not read. Some logs
may not be read; see EXIT and KNOWN LIMITS. The log is the job's own record, so a failure is tied to the job that ran it.
``ci.yml`` also uploads junit artifacts, but their names carry the CI test shard and runner, not the
job name, so tying one to a job would take a name heuristic; and a step killed by its timeout writes
no junit at all.

THE HEADER gives counts for some of what the census could not see: job logs it could not read, red
runs where a check that sets INCOMPLETE failed (an INCOMPLETE verdict, exit 3; see EXIT), logs where
pytest reported failures that the parser could not read (format drift), and pytest steps that ended with no summary. The cause of a
missing summary is not known: a kill, a hang, a crash, an early stop, or a format change (a new
banner or log prefix looks the same), so it is counted apart from drift but does not rule drift out.

A FAILED JOB WITH NO TEST ID IS KEPT, NOT DROPPED. It is keyed by its first failing step, for
example a step-margin watchdog or an IDE build, and a job whose log could not be read says so. Such a
row is never counted as untouched, because it was never attributed. A cancelled leg in a red run is
read too, though why it was cancelled is not known (see :func:`blamed_jobs`). If no other job is
blamed, a red run can be keyed by a failed roll-up. A red run whose jobs list is empty leaves no row and makes the census INCOMPLETE.

THE ATTRIBUTION RULE, printed with every report. A failure is TOUCHED when the failing test's own
file is among the files the run's change touched, and UNTOUCHED otherwise. Code the test covers is
not considered. A node id's file matches a changed path that equals it or ends in ``/<file>``,
because the web console suite runs with its own rootdir and reports ``tests/...`` ids for files under
``packaging/messagefoundry-webconsole/``. The run's change is:

  * ``push`` and ``schedule``: the files of the run's head commit (for a push to ``main``, the merged
    squash commit). A ``schedule`` run changes nothing, so it reads untouched unless its head commit
    touched the file.
  * ``merge_group``: the files of ``<base>...<head>`` from the compare API, where ``<base>`` is the
    branch named in the ``gh-readonly-queue/<base>/pr-<N>-<sha>`` ref. That covers the queued pull
    request and any queued ahead of it that have not landed. It is read at query time against the
    base's CURRENT tip, so a pull request queued ahead that has since landed is not counted.

  Where the change's file list could not be read, came back empty, or came back at the API's
  300-file page limit, the failure is counted as touched, so those cases never read untouched. So
  is a failure whose merge-queue ref does not parse, or whose file list has a malformed entry.
  Among red runs whose logs named a test, the header counts those whose file list was treated as
  unknown. Other gaps can still make a failure read untouched; see KNOWN LIMITS.

A CANDIDATE is a test that failed UNTOUCHED on at least two distinct changes in the window. A change
is a pull request where one can be read (the queue ref, or the ``(#<n>)`` squash suffix of a
``push`` or ``schedule`` run's head commit), else the head commit. Being a candidate is a lead to
read, NOT a way into the quarantine. Only the rules in ``tests/timing_quarantine.txt`` (*THE
SELECTION RULE*) decide what may enter. This census is wider: it also counts runs on ``main`` and
other time windows, so being a candidate does not show that a test meets them. A test those rules
do not already admit needs a new owner ruling, which this script cannot give.

KNOWN LIMITS. At least these can still misread:

  * The queue builds groups speculatively, so a pull request that breaks a test without touching its
    file also fails the groups queued behind it; those count as distinct untouched changes and can
    make a deterministic regression read as a candidate. Read a candidate's ``changes`` and
    ``first_seen`` before trusting it.
  * A run that failed and was re-run to green reads as succeeded: the runs API reports only the
    latest attempt, and earlier attempts are not read.
  * Nothing checks that a candidate also PASSED between its failures, so a deterministic break no
    change under test caused (a runner image, an expired fixture) reads like a flake.
  * A ``push`` that lands several commits is attributed to its head commit's files only.
  * A failing test whose captured stdout holds a nested pytest run's summary block, or an
    unindented xdist crash line, can still be misread: pytest prints captured stdout unindented.
  * Inside the summary block, a line of a multi-line failure message that starts with ``=`` ends
    the block, so later failures in it are missed; and a message line shaped like a summary entry
    (``FAILED <file>.py::...``) adds a false one.
  * The steps that run pytest with ``-rs`` (in ci.yml at least the SQL Server store-principal
    privilege preflight and the two SQL Server certificate pin tests) print a summary of skips only, with no ``FAILED`` or ``ERROR`` entries, so their failures give no
    test ids and read as ``[no test id]`` rows.
  * Steps that run pytest under another name, such as the SQL Server and Postgres store suites
    (``Run the ... suite``), do not end in ``(pytest)``, so the drift WARNING and the summary-less
    NOTE, which judge only a step whose name ends that way, never count them.
  * A web console test can appear under two ids, the xdist crash line's rootdir-relative
    ``tests/...`` and the summary's ``packaging/messagefoundry-webconsole/tests/...``, so one
    failure can make two rows and two candidates.
  * Once one id has been read from a job's log, a summary line the parser lost, or another later
    failure in the same job, raises no warning: drift is flagged only for a log that yields none.
  * Unfinished runs are not counted, and failures in cancelled runs are not read.
  * The census does not read the advisory job that runs quarantined tests. So having no rows, or
    only old ones, never shows that a quarantined test is fixed or meets THE EXIT RULE.
  * The ``quar`` column is read from THIS checkout's ``tests/timing_quarantine.txt``, even with
    ``--repo``, so it may differ from that repository's ``main``.
  * If GitHub caps ``total_count`` for a large window, runs past the cap can go unnoticed rather
    than read as TRUNCATED. Not measured.
  * A cancelled job whose log could not be read is keyed ``(job cancelled)`` only, not
    ``(log unreadable)``.
  * Jobs are not read if their conclusion is neither ``failure`` nor ``cancelled``, or if they are
    advisory. Roll-ups are read only if they failed and no other job is blamed. A run can therefore
    have no row.
  * An unread log from a cancelled job does not always set INCOMPLETE. A cancelled job with no
    usable id adds no WARNING.
  * The jobs check compares the number of items read with the first page's total, so repeated jobs
    or a total that changes can hide a missing job. A repeated job can also raise the unread-log and
    pytest counts.
  * A log with only whitespace or a byte-order mark counts as read. A malformed run can be skipped
    without being counted.
  * The check for an empty window covers all three events together, and cancelled runs count. So
    one event can have no runs, or the window can have no runs that passed or failed, without
    setting INCOMPLETE.

THE RATE is the red-run rate (JSON ``red_run_rate``), ``failed / (succeeded + failed)``, over the
succeeded and failed runs it counted on all three events, real regressions included. It is NOT a flake rate, and
not #4773's merge-queue flake rate; the rows are leads, not a measurement. The per-event totals the
header prints include cancelled and other runs. The ``untouched`` and ``fails`` columns count RUNS,
each test at most once per run. A cancelled run is counted and printed but not in the
denominator: a merge-queue ejection cancels its siblings, so a cancelled run is not a pass or a fail
of its own. Any other conclusion is printed as ``other`` and is not read for failures.

USAGE
    python scripts/ci/flake_census.py                     # last 7 days, gh's auth and current repo
    python scripts/ci/flake_census.py --since 3d --repo owner/name
    python scripts/ci/flake_census.py --since 2026-11-25 --json

EXIT
    The report is LEADS ONLY, and says so in a printed notice and the JSON ``notice`` field: it can
    miss failures or blame the wrong change. Exit 0 and ``incomplete_check_failed: false`` mean
    only that no check that sets INCOMPLETE failed. They do NOT show that every failed job or
    failure was read; see KNOWN LIMITS.

    0  the report was produced, and no check that sets INCOMPLETE failed. WARNING and NOTE counts
       (``logs_unread``, ``pytest_unparsed``, ``pytest_unreported`` and ``change_unread`` in the
       JSON) can still show gaps; see KNOWN LIMITS
    3  the report was produced but is INCOMPLETE: a check that sets INCOMPLETE failed. Neither
       output always gives the run or the exact cause
    2  the script stopped with no report. Causes include a failed query for runs or jobs (a jobs
       list shorter than its first page's total counts as failed), an unreadable quarantine list,
       or an option or value that is not valid, such as a bad --since value
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Protocol

_REPO_ROOT = Path(__file__).resolve().parents[2]
_QUARANTINE_READER = _REPO_ROOT / "tests" / "_timing_quarantine.py"
_QUARANTINE_FILE = _REPO_ROOT / "tests" / "timing_quarantine.txt"


def _load(name: str, path: Path) -> ModuleType:
    """Import a module by path, without putting its directory on ``sys.path``.

    Raises whatever the module's own import raises.
    """
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up in sys.modules while the module is still executing.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ``scripts/`` is not a package, so the sibling reader is imported by path, as
# clear_stale_ci_red.py does. Its red and roll-up rules are reused, so the two cannot disagree.
_REPORT = _load("report_ci_red", Path(__file__).resolve().parent / "report_ci_red.py")
_RED: str = _REPORT._RED
_is_rollup: Callable[[str], bool] = _REPORT._is_rollup
#: A step that runs pytest, by report_ci_red's suffix rule rather than a list of names.
_PYTEST_STEP_SUFFIX: str = _REPORT._WORK_STEP_SUFFIX

#: The workflow file this census reads, and the events it counts.
WORKFLOW = "ci.yml"
EVENTS: tuple[str, ...] = ("push", "schedule", "merge_group")
#: ``push`` runs are counted only on this branch; a push elsewhere is not a merge.
PUSH_BRANCH = "main"
#: The runs API returns at most this many results for one ``created`` query.
API_RESULT_CAP = 1000
PAGE = 100
#: The commits and compare APIs list at most this many files on their first page. A list this long
#: may be cut off, so it is not trusted to say a file was NOT touched.
FILES_PAGE_CAP = 300
#: A ``gh api`` call that fails with a gateway error is retried at most this many times.
GH_RETRIES = 3
#: gh's stderr for a gateway error GitHub may clear on a retry, for example ``(HTTP 502)``.
_TRANSIENT = re.compile(r"\bHTTP 50[234]\b")

#: Jobs that cannot fail a run: ci.yml's ``timing-quarantine`` job is ``continue-on-error``, so its
#: failure says nothing about why the run went red. Matched on the name up to its matrix suffix.
_ADVISORY_JOBS: frozenset[str] = frozenset({"timing quarantine"})
_CANCELLED = "cancelled"

ATTRIBUTION_RULE = (
    "touched = the failing test's own file is in the run's change (push/schedule: the head "
    "commit's files; merge_group: <base>...<head>, read now); covered code is not considered; "
    "where the change is unknown (causes include a file list unavailable, empty, malformed or "
    "possibly cut off, or merge-queue ref not parsed), failures with a test id all read touched"
)
#: Printed in the text report and carried in the JSON, so no output reads as proof.
NOTICE = (
    "Leads only. This report can miss failures or blame the wrong change. Check each candidate's "
    "run logs before acting. Exit 0 and `incomplete_check_failed: false` mean only that no check "
    "that sets INCOMPLETE failed. They don't "
    "show that every failed job or failure was read. Being a candidate does not let a test into the "
    "quarantine: only the rules in tests/timing_quarantine.txt decide that. The census does not "
    "read the advisory job that runs quarantined tests, so no rows, or only old ones, never show "
    "that a quarantined test is fixed or meets THE EXIT RULE."
)
#: What the ``quar`` column (JSON ``quarantined``) reads: a rule line in the text report, and the
#: JSON ``quar_rule``.
QUAR_RULE = (
    "quar (JSON: quarantined) = listed in THIS checkout's tests/timing_quarantine.txt, even with "
    "--repo; it may differ from that repository's main"
)
#: What the ``untouched`` and ``fails`` columns (JSON ``untouched`` and ``failures``) count: a rule
#: line in the text report, and the JSON ``count_rule``.
COUNT_RULE = "untouched, and fails (JSON: failures), count RUNS, each test at most once per run"
CANDIDATE_RULE = (
    "candidate = failed untouched on >= 2 distinct changes in the window (a change is a PR where "
    "one can be read, else a head commit)"
)

#: pytest's short summary lines, and xdist's line for a worker that died mid-test. Each log line is
#: prefixed with a timestamp by Actions, and may carry ANSI colour codes.
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_TIMESTAMP = re.compile(r"\A\d{4}-\d\d-\d\dT[0-9:.]+Z ")
_SUMMARY_START = "short test summary info"
#: A summary line. The node id is ``<file>.py::<test>``, or the bare ``<file>.py`` pytest prints for
#: a collection error (``ERROR tests/test_x.py - ImportError: ...``). A parameter id may itself hold
#: `` - `` (``test_x[a - b]``), so the node is read first as a name with no space or ``[`` and an
#: optional ``[...]`` that ends right before `` - `` or the line's end; only a line that shape does
#: not fit (a cut-off id, a name with a space) falls back to stopping at the first `` - ``.
_SUMMARY_LINE = re.compile(
    r"\A(?:FAILED|ERROR) (?P<node>\S+\.py(?:::[^\s\[]+(?:\[.*?\](?= - |\Z))?)?)"
    r"(?: - (?P<msg>.*))?\Z"
)
_SUMMARY_LINE_LOOSE = re.compile(
    r"\A(?:FAILED|ERROR) (?P<node>\S+\.py(?:::.+?)?)(?: - (?P<msg>.*))?\Z"
)
#: The signature recorded for a node id read from xdist's crash line, which carries no message.
CRASH_SIGNATURE = "xdist worker crashed while running it"
#: A summary-block line SHAPED like a failure entry: the parser's positive floor (see
#: :class:`ParsedLog`).
_SUMMARY_SHAPED = re.compile(r"\A(?:FAILED|ERROR)\b")
#: What closes the summary block: a ``=`` rule, any pytest stats line (``-q`` prints it bare, as
#: ``1 failed, 2 passed in 1.6s`` or ``2 warnings, 1 error in 3s``; the ``in <n>s`` tail is required
#: so a crash message's own text does not close the block), ``no tests ran in``, or the Actions
#: runner's own ``##[...]`` markers at the end of the step.
_SUMMARY_END = re.compile(
    r"\A(?:=|##\[|no tests ran in [0-9.]+s"
    r"|\d+ (?:failed|passed|errors?|skipped|deselected|warnings?|xfailed|xpassed|rerun)\b"
    r".* in [0-9.]+s\b)"
)
#: xdist's own line. Matched only on an UNINDENTED line, so a copy quoted in a traceback, which
#: pytest indents, is not read. Captured stdout is printed as it was written, so an unindented copy
#: there is still read (see KNOWN LIMITS).
_CRASHED = re.compile(
    r"\A(?:\[gw\d+\] [^']*)?worker 'gw\d+' crashed while running '(?P<node>\S+\.py::[^']+)'"
)
_SQUASH_SUBJECT = re.compile(r"\(#(?P<pr>\d+)\)\s*\Z")
_MERGE_QUEUE_BASE = re.compile(r"\Agh-readonly-queue/(?P<base>.+)/pr-(?P<pr>\d+)-[0-9a-f]+\Z")


@dataclass(frozen=True)
class ParsedLog:
    """What one job log said.

    ``reported`` is True when a short-summary block held a ``FAILED``/``ERROR`` entry. A banner
    alone does not count: a ``-rs`` step prints one listing only ``SKIPPED`` lines. A failed pytest
    step whose log reported and yet yielded no id is the parser's positive floor tripping (the format
    moved). Why one never reported is not known: a kill, a hang, a crash, an early stop (a conftest
    import error, an internal error), or a format change that hid the banner or entries from the
    parser, which looks the same.
    """

    ids: tuple[str, ...]
    reported: bool
    #: ``(node id, message)`` for each id that carried one: the text after `` - `` on its first
    #: summary line, or :data:`CRASH_SIGNATURE`. It is log text, so untrusted; print it escaped.
    signatures: tuple[tuple[str, str], ...] = ()


def parse_log(log: str) -> ParsedLog:
    """The failing node ids in a job log, in first-seen order, each once, and whether it reported.

    ``FAILED``/``ERROR`` lines count only inside pytest's short test summary block, which runs from
    a line that is its ``short test summary info`` banner to :data:`_SUMMARY_END`. Every line is
    read unindented: pytest prints the banner, the summary and xdist's crash line at column 0, and
    indents what it quotes. Once per job, because ``scripts/ci/retry-native-crash.sh`` can run the
    suite twice in one step and a test that failed in both passes is still one failure of that job.
    """
    seen: dict[str, None] = {}
    signatures: dict[str, str] = {}
    in_summary = reported = False
    for raw in log.splitlines():
        line = _TIMESTAMP.sub("", _ANSI.sub("", raw)).rstrip()
        # The banner is a rule line of its own; a line that merely mentions it is not one.
        if line.startswith("=") and _SUMMARY_START in line:
            in_summary = True
            continue
        if in_summary and _SUMMARY_END.match(line):
            in_summary = False
        if in_summary and _SUMMARY_SHAPED.match(line):
            reported = True
        summary = (
            (_SUMMARY_LINE.match(line) or _SUMMARY_LINE_LOOSE.match(line)) if in_summary else None
        )
        found = summary or _CRASHED.match(line)
        if found:
            node = normalise_node(found.group("node").strip())
            seen.setdefault(node, None)
            message = (summary.group("msg") or "").strip() if summary else CRASH_SIGNATURE
            if message:
                signatures.setdefault(node, message)
    return ParsedLog(tuple(seen), reported, tuple(signatures.items()))


def parse_failed_ids(log: str) -> list[str]:
    """:func:`parse_log`'s node ids alone, as a list."""
    return list(parse_log(log).ids)


def group_key(node_id: str) -> tuple[str, str]:
    """``(node id without parameter suffix, the suffix)``; the suffix is ``""`` when there is none."""
    base, bracket, rest = node_id.partition("[")
    return base, (bracket + rest if bracket else "")


def normalise_node(node_id: str) -> str:
    """``node_id`` with backslashes in its FILE part turned to ``/``; the rest is left alone.

    pytest on Windows can print ``tests\\test_x.py::t``, and the changed-file list always uses
    ``/``, so without this the two forms neither group together nor match a touched file.
    """
    path, sep, rest = node_id.partition("::")
    return path.replace("\\", "/") + sep + rest


def file_of(node_id: str) -> str:
    return normalise_node(node_id).split("::", 1)[0]


def touches(changed: frozenset[str], node_id: str) -> bool:
    """True when a changed path is the node's file, or ends in ``/<file>`` (see the docstring)."""
    name = file_of(node_id)
    return name in changed or any(path.endswith("/" + name) for path in changed)


@dataclass(frozen=True)
class Failure:
    """One failing test, or one failed job no test explains, in one run."""

    key: str
    param: str
    event: str
    change: str
    job: str
    created_at: str
    touched: bool
    has_test_id: bool
    #: The run, so a row counts each test at most once per run.
    run_id: int = 0


def _queue_ref(run: Mapping[str, object]) -> re.Match[str] | None:
    """The parsed ``gh-readonly-queue/<base>/pr-<N>-<sha>`` ref, for a ``merge_group`` run only."""
    if str(run.get("event") or "") != "merge_group":
        return None
    return _MERGE_QUEUE_BASE.match(str(run.get("head_branch") or ""))


def _bare(job: Mapping[str, object]) -> str:
    return str(job.get("name") or "").split(" (", 1)[0].strip().lower()


def blamed_jobs(jobs: Iterable[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """The jobs a red run's failures are read from.

    The failed and the cancelled legs that are neither a roll-up nor advisory. A cancelled leg is
    included, but why it was cancelled is not known: ``fail-fast: false`` rules out one cause, a
    sibling's failure, and leaves others, such as a job-level timeout. Where there are none, the
    failed roll-up.
    """
    jobs = list(jobs)

    def conclusion(job: Mapping[str, object]) -> str:
        return str(job.get("conclusion") or "").lower()

    legs = [
        j
        for j in jobs
        if conclusion(j) in (_RED, _CANCELLED)
        and not _is_rollup(str(j.get("name") or ""))
        and _bare(j) not in _ADVISORY_JOBS
    ]
    return legs or [
        j for j in jobs if conclusion(j) == _RED and _is_rollup(str(j.get("name") or ""))
    ]


def change_of(run: Mapping[str, object]) -> str:
    """The distinct-change unit a run counts under.

    ``PR <n>`` for a ``merge_group`` run (from its queue ref) and for a ``push`` or ``schedule`` run
    whose head commit's subject ends in GitHub's squash suffix ``(#<n>)``, so a pull request's queue
    run, its merged commit's run and a nightly at that commit count as ONE change. Otherwise a short
    head SHA.
    """
    queued = _queue_ref(run)
    if queued:
        return f"PR {queued.group('pr')}"
    head = run.get("head_commit")
    message = str(head.get("message") or "") if isinstance(head, dict) else ""
    squash = _SQUASH_SUBJECT.search(message.partition("\n")[0])
    if squash:
        return f"PR {squash.group('pr')}"
    return str(run.get("head_sha") or "")[:10] or f"run {run.get('id')}"


#: An annotation GitHub leaves on a job whose hosted runner stopped answering, matched lower-case.
_LOST_RUNNER = "lost communication with the server"


def _blamed_step(job: Mapping[str, object]) -> tuple[str, bool] | None:
    """``(name, stopped)`` of the job's first failed or cancelled step, ``stopped`` False; else of
    its first step with no conclusion at all, ``stopped`` True: the job ended before that step
    finished. None where no step is either."""
    raw = job.get("steps")
    steps = [s for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []

    def name(step: Mapping[str, object]) -> str:
        return str(step.get("name") or "") or "(unnamed step)"

    for step in steps:
        if str(step.get("conclusion") or "").lower() in (_RED, _CANCELLED):
            return name(step), False
    for step in steps:
        if not step.get("conclusion"):
            return name(step), True
    return None


def stopped(job: Mapping[str, object]) -> bool:
    """True when the job ended before a step finished, so its annotations may name why."""
    found = _blamed_step(job)
    return found is not None and found[1]


def stop_cause(job: Mapping[str, object], annotations: Sequence[str] | None) -> str:
    """Why a job stopped, only as the API states it: an annotation saying its hosted runner lost
    communication with the server, or the job's conclusion ``timed_out`` or ``cancelled``. Else
    ``cause not recorded``, or ``cause unread`` where ``annotations`` is None (not read)."""
    if any(_LOST_RUNNER in text.lower() for text in annotations or ()):
        return "the hosted runner lost communication with the server"
    conclusion = str(job.get("conclusion") or "").lower()
    if conclusion == "timed_out":
        return "job timed out"
    if conclusion == _CANCELLED:
        return "job cancelled"
    return "cause unread" if annotations is None else "cause not recorded"


def first_failed_step(job: Mapping[str, object], annotations: Sequence[str] | None = None) -> str:
    """The name of the job's first failed or cancelled step. Where no step says so but a step has
    no conclusion at all, the job stopped before that step finished, and the step is named as that
    with the cause :func:`stop_cause` reads from the job and its ``annotations``."""
    found = _blamed_step(job)
    if found is None:
        return "(no failed step recorded)"
    name, ended = found
    return f"job stopped before {name} ({stop_cause(job, annotations)})" if ended else name


def no_test_id_key(
    job: Mapping[str, object],
    ids: Sequence[str] | None,
    annotations: Sequence[str] | None = None,
) -> str:
    """The row key of a blamed job whose log named no test: its first failed step, marked
    ``(job cancelled)`` (a stopped job's cause already says so), or else ``(log unreadable)`` when
    ``ids`` is None."""
    step = first_failed_step(job, annotations)
    if str(job.get("conclusion") or "").lower() == _CANCELLED:
        if not stopped(job):
            step += " (job cancelled)"
    elif ids is None:
        step += " (log unreadable)"
    return f"[no test id] {step}"


#: :func:`pytest_verdict`'s two answers.
UNPARSED = "unparsed"
UNREPORTED = "unreported"


def pytest_verdict(job: Mapping[str, object], parsed: ParsedLog) -> str | None:
    """For a read log that named no test, from a job whose first failed step runs pytest:
    :data:`UNPARSED` when its summary reported failures the parser could not read (format drift),
    :data:`UNREPORTED` when it held no summary at all; else None.

    Only a failed pytest step is judged: another step's failure has no summary to read, and an
    earlier passing step's summary says nothing about it.
    """
    step = _blamed_step(job)
    if parsed.ids or step is None or not step[0].endswith(_PYTEST_STEP_SUFFIX):
        return None
    return UNPARSED if parsed.reported else UNREPORTED


def failures_for_run(
    run: Mapping[str, object],
    jobs: Iterable[Mapping[str, object]],
    ids_by_job: Mapping[int, list[str] | None],
    changed: frozenset[str] | None,
    annotations_by_job: Mapping[int, Sequence[str] | None] | None = None,
) -> list[Failure]:
    """The failure records built from this run's blamed jobs and parsed ids: one per (job, node id),
    or one per job with no test id, keyed with the annotations read for a stopped job (see
    :func:`stop_cause`).

    These are records, not counts: :func:`aggregate` counts each key at most once per run, so a
    test that failed in two jobs or under two parameters of one run is one failed run. ``ids_by_job``
    maps a job id to the node ids its log named, or to ``None`` when the log could not be read or
    was empty. ``changed`` is the file set to compare with, or ``None`` when the change is unknown;
    then every failure with a test id counts as touched (see the module docstring). When no log
    named a test, ``run_census`` does not read the change and passes an empty set.
    """
    change = change_of(run)
    event = str(run.get("event") or "")
    created = str(run.get("created_at") or "")
    raw_run = run.get("id")
    run_id = raw_run if isinstance(raw_run, int) else 0

    def failure(job: str, key: str, param: str, touched: bool, has_id: bool) -> Failure:
        return Failure(key, param, event, change, job, created, touched, has_id, run_id)

    found: list[Failure] = []
    for job in blamed_jobs(jobs):
        name = str(job.get("name") or "")
        raw_id = job.get("id")
        ids: list[str] | None = None
        notes: Sequence[str] | None = None
        if isinstance(raw_id, int):
            ids, notes = ids_by_job.get(raw_id), (annotations_by_job or {}).get(raw_id)
        if not ids:
            found.append(failure(name, no_test_id_key(job, ids, notes), "", False, False))
            continue
        for node in ids:
            key, param = group_key(node)
            touched = changed is None or touches(changed, node)
            found.append(failure(name, key, param, touched, True))
    return found


@dataclass
class Row:
    """The window's failures for one key. ``failures`` and ``untouched`` count RUNS."""

    key: str
    runs: set[int] = field(default_factory=set)
    untouched_runs: set[int] = field(default_factory=set)
    changes: set[str] = field(default_factory=set)
    untouched_changes: set[str] = field(default_factory=set)
    legs: set[str] = field(default_factory=set)
    events: set[str] = field(default_factory=set)
    params: set[str] = field(default_factory=set)
    first_seen: str = ""
    last_seen: str = ""
    has_test_id: bool = True
    quarantined: bool = False

    @property
    def failures(self) -> int:
        """Red runs in which this key failed, each counted once."""
        return len(self.runs)

    @property
    def untouched(self) -> int:
        """Red runs in which this key failed untouched, each counted once."""
        return len(self.untouched_runs)

    @property
    def candidate(self) -> bool:
        return self.has_test_id and len(self.untouched_changes) >= 2

    def as_json(self) -> dict[str, object]:
        return {
            "key": self.key,
            "failures": self.failures,
            "untouched": self.untouched,
            "distinct_changes": len(self.changes),
            "distinct_untouched_changes": len(self.untouched_changes),
            "changes": sorted(self.changes),
            "legs": sorted(self.legs),
            "events": sorted(self.events),
            "param_sample": sorted(self.params)[:5],
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "has_test_id": self.has_test_id,
            "quarantined": self.quarantined,
            "candidate": self.candidate,
        }


def aggregate(failures: Iterable[Failure], quarantined: frozenset[str]) -> list[Row]:
    """One row per key, sorted by untouched runs, then failed runs, then key."""
    rows: dict[str, Row] = {}
    for f in failures:
        row = rows.setdefault(f.key, Row(key=f.key, has_test_id=f.has_test_id))
        row.runs.add(f.run_id)
        row.changes.add(f.change)
        # A row with no test id was never attributed, so it is never counted as untouched.
        if f.has_test_id and not f.touched:
            row.untouched_runs.add(f.run_id)
            row.untouched_changes.add(f.change)
        row.legs.add(f.job)
        row.events.add(f.event)
        if f.param:
            row.params.add(f.param)
        if f.created_at:
            row.first_seen = min(row.first_seen or f.created_at, f.created_at)
            row.last_seen = max(row.last_seen, f.created_at)
    for row in rows.values():
        row.quarantined = row.key in quarantined
    return sorted(rows.values(), key=lambda r: (-r.untouched, -r.failures, r.key))


@dataclass
class Counts:
    """Run counts for the header, per event and overall."""

    total: dict[str, int] = field(default_factory=dict)
    failed: dict[str, int] = field(default_factory=dict)
    succeeded: dict[str, int] = field(default_factory=dict)
    cancelled: dict[str, int] = field(default_factory=dict)
    #: Any other conclusion (``timed_out``, ``startup_failure``, ...): counted, shown, not in the
    #: rate, and not read for failures.
    other: dict[str, int] = field(default_factory=dict)
    #: Red runs that named a test but whose change is unknown (causes include a file list
    #: unavailable, empty, malformed or possibly cut off, or merge-queue ref not parsed), so their
    #: failures with a test id all read touched.
    change_unread: int = 0
    #: Logs that showed pytest reporting failures yet yielded no id: the parser's positive floor.
    pytest_unparsed: int = 0
    #: Failed or cancelled ``(pytest)`` steps whose log never reported. The cause is not known: a
    #: kill, a hang, a crash, an early stop, or a format change the parser cannot see.
    pytest_unreported: int = 0
    #: Job logs that could not be read or were empty.
    logs_unread: int = 0
    #: Red runs where a check that sets INCOMPLETE failed. Zero does not show that every red run
    #: was fully read. Causes include a blamed FAILED job's log that could not be read or was
    #: empty, no log read from any blamed job (even if none was tried), an empty jobs list, or a
    #: run or blamed FAILED job with no usable id.
    runs_unread: int = 0

    def add(self, run: Mapping[str, object]) -> None:
        event = str(run.get("event") or "")
        conclusion = str(run.get("conclusion") or "").lower()
        self.total[event] = self.total.get(event, 0) + 1
        bucket = {_RED: self.failed, "success": self.succeeded, _CANCELLED: self.cancelled}
        target = bucket.get(conclusion, self.other)
        target[event] = target.get(event, 0) + 1

    @property
    def rate(self) -> float | None:
        failed = sum(self.failed.values())
        decided = failed + sum(self.succeeded.values())
        return failed / decided if decided else None


def counted(run: Mapping[str, object]) -> bool:
    """True for a run this census counts: a completed CI run on one of :data:`EVENTS`."""
    event = str(run.get("event") or "")
    if event not in EVENTS or str(run.get("status") or "") != "completed":
        return False
    return event != "push" or str(run.get("head_branch") or "") == PUSH_BRANCH


def load_quarantine() -> frozenset[str]:
    """The quarantined node ids, through the tests' own reader where it imports.

    That reader imports pytest. Only where pytest itself is absent does this fall back to the
    documented format, one node id per non-comment line followed by a reason, so a stdlib-only run
    still reads it; any other failure of the reader propagates rather than switching parsers.
    """
    try:
        module = _load("_timing_quarantine", _QUARANTINE_READER)
    except ModuleNotFoundError as exc:
        if exc.name != "pytest":
            raise
        sys.modules.pop("_timing_quarantine", None)
        return fallback_quarantine_ids(_QUARANTINE_FILE.read_text(encoding="utf-8"))
    ids: frozenset[str] = module.node_ids()
    return ids


def fallback_quarantine_ids(text: str) -> frozenset[str]:
    """The node ids in the quarantine file's text: each non-blank, non-comment line's first word.

    A second, LOOSER reader of tests/timing_quarantine.txt, used only where pytest is absent and
    only for this report. It does not check the format strictly: it skips at least the node-id
    shape, reason, ``#<row>``, duplicate, BOM and NUL checks that
    ``tests/_timing_quarantine.entries_from`` makes. It has no effect on which tests CI runs.
    """
    return frozenset(
        line.split()[0]
        for line in (raw.strip() for raw in text.lstrip("\ufeff").splitlines())
        if line and not line.startswith("#")
    )


class Source(Protocol):
    """What the census needs from GitHub. The live one is :class:`Gh`; tests supply a fake."""

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]: ...
    def jobs(self, run_id: int) -> list[dict[str, object]]: ...
    def log(self, job_id: int) -> str | None: ...
    def annotations(self, job_id: int) -> list[str] | None: ...
    def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None: ...


def files_of(payload: object) -> tuple[Mapping[str, object], ...] | None:
    """The ``files`` entries of a commits or compare reply, or None where they cannot say a file
    was NOT touched: empty (a compare whose head has since landed on the base reads ``behind`` with
    no files), at the page cap, or with an entry that lacks a filename."""
    files = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(files, list) or not files or len(files) >= FILES_PAGE_CAP:
        return None
    # A malformed entry might be the touched file: the whole list is then unknown.
    if not all(
        isinstance(f, dict) and isinstance(f.get("filename"), str) and f["filename"] for f in files
    ):
        return None
    return tuple(files)


def _page(payload: object, key: str, path: str) -> tuple[list[dict[str, object]], int]:
    """One page of a list reply from ``path``: its ``key`` list and its whole-number total_count.

    A reply that is not an object, lacks either, or holds an item that is not an object RAISES
    rather than reading as a short or empty page: "no runs", or a dropped job, from a malformed
    reply could give exit 0. A valid empty list is an empty page.
    """
    if not isinstance(payload, dict):
        raise RuntimeError(f"malformed {key} reply from {path}: not an object")
    batch, total = payload.get(key), payload.get("total_count")
    if not isinstance(batch, list) or not isinstance(total, int) or isinstance(total, bool):
        raise RuntimeError(
            f"malformed {key} reply from {path}: no {key} list or whole-number total_count"
        )
    if not all(isinstance(item, dict) for item in batch):
        raise RuntimeError(f"malformed {key} reply from {path}: an item is not an object")
    return list(batch), total


class Gh:
    """The live source, through the ``gh`` CLI and its auth."""

    def __init__(self, repo: str | None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.slug = repo or ":owner/:repo"
        self._sleep = sleep
        # Runs share head commits (a schedule run and the push before it, a re-run), so one
        # commit or compare payload is fetched once per census.
        self._files: dict[str, tuple[Mapping[str, object], ...] | None] = {}

    def _run_gh(self, cmd: list[str]) -> subprocess.CompletedProcess[str]:
        """Run ``cmd``, retrying up to :data:`GH_RETRIES` times on a gateway error.

        Only a reply whose stderr names HTTP 502, 503 or 504 is retried, after 1, 2, 4... seconds;
        any other failure, and the last attempt's, is returned as it came.
        """
        attempt = 0
        while True:
            # Fixed argv, no shell. UTF-8 is explicit because the locale codec on Windows is
            # cp1252, which garbles step names that carry an em dash and raises on some bytes.
            out = subprocess.run(  # noqa: S603  # nosec B603
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180
            )
            if out.returncode == 0 or attempt == GH_RETRIES or not _TRANSIENT.search(out.stderr):
                return out
            self._sleep(float(2**attempt))
            attempt += 1

    def _call(self, path: str, *, raw: bool = False, args: Sequence[str] = ()) -> object:
        cmd = ["gh", "api", path, *args]
        if raw:
            # A job log carries ANSI colour codes, which gh refuses to print without this flag.
            cmd.insert(2, "--allow-escape-sequences")
        out = self._run_gh(cmd)
        if out.returncode != 0:
            raise RuntimeError(
                f"gh api {path} failed ({out.returncode}): {out.stderr.strip()[:300]}"
            )
        return out.stdout if raw else json.loads(out.stdout)

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
        found: dict[object, dict[str, object]] = {}
        total = 0
        branch = f"&branch={PUSH_BRANCH}" if event == "push" else ""
        for page in range(1, API_RESULT_CAP // PAGE + 1):
            path = (
                f"repos/{self.slug}/actions/workflows/{WORKFLOW}/runs?event={event}{branch}"
                f"&created=%3E%3D{since}&per_page={PAGE}&page={page}"
            )
            runs, count = _page(self._call(path), "workflow_runs", path)
            if page == 1:
                # The first page's count: a run created while later pages are read raises the
                # count, but it sits on page one, already read, so a later count would read as
                # truncation that narrowing --since cannot clear.
                total = count
            # Keyed by id: the list is newest-first and keeps growing while it is paged, so a run
            # can come back on two pages. The later read is the newer state (in_progress on page
            # one can be completed by page two), so it replaces the earlier one.
            for run in runs:
                found[run.get("id")] = run
            if len(runs) < PAGE or len(found) >= total:
                break
        return list(found.values()), total

    def jobs(self, run_id: int, attempt: int | None = None) -> list[dict[str, object]]:
        """The jobs of the run's latest attempt, or of attempt ``attempt``."""
        found: list[dict[str, object]] = []
        first_total = 0
        base = f"repos/{self.slug}/actions/runs/{run_id}"
        if attempt is not None:
            base += f"/attempts/{attempt}"
        for page in range(1, API_RESULT_CAP // PAGE + 1):
            path = f"{base}/jobs?per_page={PAGE}&page={page}"
            jobs, total = _page(self._call(path), "jobs", path)
            if page == 1:
                first_total = total
            found += jobs
            if len(jobs) < PAGE or len(found) >= total:
                break
        # A list cut short could drop the failed leg without setting INCOMPLETE: fail the query.
        if len(found) < first_total:
            raise RuntimeError(
                f"jobs of run {run_id}: read {len(found)} of the {first_total} the first page named"
            )
        return found

    def log(self, job_id: int) -> str | None:
        try:
            text = self._call(f"repos/{self.slug}/actions/jobs/{job_id}/logs", raw=True)
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            # An expired, deleted or oversized log. The job is still reported, keyed by its step.
            print(f"flake census: job {job_id} log unreadable ({exc})", file=sys.stderr)
            return None
        return text if isinstance(text, str) else None

    def annotations(self, job_id: int) -> list[str] | None:
        """The title and message of each annotation on the job's check run, or None (unread)."""
        path = f"repos/{self.slug}/check-runs/{job_id}/annotations?per_page={PAGE}"
        try:
            items = self._call(path)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"flake census: job {job_id} annotations unreadable ({exc})", file=sys.stderr)
            return None
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            return None
        return [f"{i.get('title') or ''} {i.get('message') or ''}".strip() for i in items]

    def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None:
        head = str(run.get("head_sha") or "")
        if not head:
            return None
        queued = _queue_ref(run)
        if queued:
            path = f"repos/{self.slug}/compare/{queued.group('base')}...{head}"
        elif str(run.get("event") or "") == "merge_group":
            # A queue run whose ref does not parse has no known base: unknown, never the head
            # commit alone, which could make a test the queued change touched read untouched.
            return None
        else:
            path = f"repos/{self.slug}/commits/{head}"
        entries = self.file_entries(path)
        return None if entries is None else frozenset(str(e["filename"]) for e in entries)

    def file_entries(self, path: str) -> tuple[Mapping[str, object], ...] | None:
        """The ``files`` entries of the commits or compare reply at ``path``, read once per path,
        or None where they cannot say a file was NOT touched (see :func:`files_of`) or the read
        failed: the two are one None here, and the None is cached."""
        if path not in self._files:
            self._files[path] = self._read_entries(path)
        return self._files[path]

    def _read_entries(self, path: str) -> tuple[Mapping[str, object], ...] | None:
        try:
            payload = self._call(path)
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"flake census: change unreadable at {path} ({exc})", file=sys.stderr)
            return None
        return files_of(payload)


@dataclass
class Census:
    since: str
    counts: Counts
    rows: list[Row]
    truncated: dict[str, tuple[int, int]]

    @property
    def incomplete_check_failed(self) -> bool:
        """True when a check that sets INCOMPLETE failed. False does not mean that every failed job
        or failure was read."""
        return bool(self.counts.runs_unread) or bool(self.truncated) or not self.counts.total

    def as_json(self) -> dict[str, object]:
        return {
            "workflow": WORKFLOW,
            "since": self.since,
            "attribution_rule": ATTRIBUTION_RULE,
            "candidate_rule": CANDIDATE_RULE,
            "runs": {
                "total": self.counts.total,
                "failed": self.counts.failed,
                "succeeded": self.counts.succeeded,
                "cancelled": self.counts.cancelled,
                "other": self.counts.other,
                "red_run_rate": self.counts.rate,
                "change_unread": self.counts.change_unread,
                "pytest_unparsed": self.counts.pytest_unparsed,
                "pytest_unreported": self.counts.pytest_unreported,
                "logs_unread": self.counts.logs_unread,
                "runs_unread": self.counts.runs_unread,
            },
            "notice": NOTICE,
            "incomplete_check_failed": self.incomplete_check_failed,
            "quar_rule": QUAR_RULE,
            "count_rule": COUNT_RULE,
            "truncated": {k: {"kept": a, "total": b} for k, (a, b) in self.truncated.items()},
            "rows": [r.as_json() for r in self.rows],
        }


def run_census(source: Source, since: str, quarantined: frozenset[str]) -> Census:
    counts = Counts()
    failures: list[Failure] = []
    truncated: dict[str, tuple[int, int]] = {}
    for event in EVENTS:
        runs, total = source.runs(event, since)
        if total > len(runs):
            truncated[event] = (len(runs), total)
        for run in runs:
            if not counted(run):
                continue
            counts.add(run)
            raw_id = run.get("id")
            if str(run.get("conclusion") or "").lower() != _RED:
                continue
            if not isinstance(raw_id, int):
                counts.runs_unread += 1
                continue
            jobs: Sequence[Mapping[str, object]] = source.jobs(raw_id)
            ids_by_job: dict[int, list[str] | None] = {}
            failed_unread = False
            blamed = blamed_jobs(jobs)
            for job in blamed:
                job_id = job.get("id")
                is_failed = str(job.get("conclusion") or "").lower() == _RED
                if not isinstance(job_id, int):
                    failed_unread = failed_unread or is_failed
                    continue
                log = source.log(job_id)
                # An empty log is as unread as a missing one: nothing in it was looked at.
                if not log:
                    counts.logs_unread += 1
                    ids_by_job[job_id] = None
                    failed_unread = failed_unread or is_failed
                    continue
                parsed = parse_log(log)
                ids_by_job[job_id] = list(parsed.ids)
                verdict = pytest_verdict(job, parsed)
                if verdict == UNPARSED:
                    counts.pytest_unparsed += 1
                elif verdict == UNREPORTED:
                    counts.pytest_unreported += 1
            # Counted when a blamed failed job had no usable id, or its log could not be read or
            # was empty, or when no entry in ``ids_by_job`` came from a log that was read. Having
            # no entries also counts.
            if failed_unread or all(ids is None for ids in ids_by_job.values()):
                counts.runs_unread += 1
            # The change is read only when some log named a test: nothing else consults it.
            changed: frozenset[str] | None = frozenset()
            if any(ids_by_job.values()):
                changed = source.changed_files(run)
                if changed is None:
                    counts.change_unread += 1
            # A stopped job's annotations name its row key's cause, and only a job whose log named
            # no test is keyed by its step, so only those are read.
            notes_by_job = {
                job_id: source.annotations(job_id)
                for job in blamed
                if isinstance(job_id := job.get("id"), int)
                and stopped(job)
                and not ids_by_job.get(job_id)
            }
            failures += failures_for_run(run, jobs, ids_by_job, changed, notes_by_job)
    return Census(since, counts, aggregate(failures, quarantined), truncated)


def render(census: Census, limit: int) -> str:
    c = census.counts
    rate = "n/a" if c.rate is None else f"{c.rate:.1%}"
    per_event = ", ".join(f"{e} {c.failed.get(e, 0)}/{c.total.get(e, 0)}" for e in EVENTS)
    lines = [
        f"flake census: {WORKFLOW} since {census.since}; runs {sum(c.total.values())} "
        f"(failed {sum(c.failed.values())}, succeeded {sum(c.succeeded.values())}, "
        f"cancelled {sum(c.cancelled.values())}, other {sum(c.other.values())}); "
        f"failed/total by event (totals include cancelled and other runs): {per_event}; "
        f"red-run rate {rate} of succeeded+failed, all events, regressions included (not "
        "#4773's merge-queue flake rate)",
        f"NOTICE: {NOTICE}",
        f"rule: {ATTRIBUTION_RULE}",
        f"rule: {CANDIDATE_RULE}",
        f"rule: {QUAR_RULE}",
        f"rule: {COUNT_RULE}",
    ]
    if census.incomplete_check_failed:
        empty = "; no completed runs were counted" if not c.total else ""
        lines.append(
            f"INCOMPLETE: {c.runs_unread} red run(s) where a check that sets INCOMPLETE failed "
            "(causes include an unread or empty log, an empty jobs list or an id that cannot be "
            f"used) and {len(census.truncated)} event "
            f"query(ies) are marked TRUNCATED{empty}; the rows below may not cover the whole window, and "
            "a zero below does not show a clean window"
        )
    if c.logs_unread:
        lines.append(
            f"WARNING: {c.logs_unread} job log(s) could not be read, or were empty (stderr may "
            "give the reason)"
        )
    if c.pytest_unparsed:
        lines.append(
            f"WARNING: {c.pytest_unparsed} job log(s) showed pytest reporting failures but named "
            "no test; the log format may have moved past the parser"
        )
    if c.pytest_unreported:
        lines.append(
            f"NOTE: {c.pytest_unreported} failed or cancelled pytest step(s) ended without "
            "summarising a failure; the cause is not known (at least a cancellation, a kill, a "
            "hang, a crash, an early stop such as a conftest import error, or a log format "
            "change); they appear in [no test id] rows, which several steps can share"
        )
    if c.change_unread:
        lines.append(
            f"WARNING: {c.change_unread} red run(s) had an unknown change (causes include a file "
            "list unavailable, empty, malformed or possibly cut off, or merge-queue ref not "
            "parsed); their failures with a test id all read touched"
        )
    for event, (got, total) in census.truncated.items():
        lines.append(
            f"WARNING: TRUNCATED -- {event}: the first page's total was {total}, but {got} "
            "entry(ies) were kept; narrow --since"
        )
    lines.append("untouched  fails  changes  quar  cand  legs  last_seen             key")
    for row in census.rows[:limit]:
        lines.append(
            f"{row.untouched:>9}  {row.failures:>5}  {len(row.changes):>7}  "
            f"{'yes' if row.quarantined else 'no':>4}  {'YES' if row.candidate else '-':>4}  "
            f"{len(row.legs):>4}  {row.last_seen:<20}  {row.key}"
        )
    if len(census.rows) > limit:
        lines.append(f"... {len(census.rows) - limit} more row(s); --limit or --json for all")
    cands = [r.key for r in census.rows if r.candidate and not r.quarantined]
    lines.append(f"candidates not in this checkout's quarantine list: {len(cands)}")
    lines += [f"  CANDIDATE {key}" for key in cands]
    return "\n".join(lines)


def parse_since(text: str, now: datetime) -> str:
    """``7d`` / ``36h`` relative to ``now``, or an ISO date; returned as ``YYYY-MM-DDTHH:MM:SSZ``."""
    found = re.fullmatch(r"(\d+)([dh])", text.strip())
    if found:
        amount = int(found.group(1))
        delta = timedelta(days=amount) if found.group(2) == "d" else timedelta(hours=amount)
        start = now - delta
    else:
        start = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
    return start.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError(f"{value} is negative")
    return value


def main(argv: list[str] | None = None, source: Source | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument("--since", default="7d", help="7d, 36h, or an ISO date (default 7d)")
    parser.add_argument("--json", action="store_true", help="print the census as JSON")
    parser.add_argument(
        "--limit", type=_non_negative, default=40, help="table rows to print (default 40)"
    )
    args = parser.parse_args(argv)
    try:
        since = parse_since(args.since, datetime.now(UTC))
    except (ValueError, OverflowError):
        parser.error(f"--since {args.since!r} is neither <n>d, <n>h nor an ISO date")
    try:
        quarantined = load_quarantine()
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"flake census: cannot read {_QUARANTINE_FILE.name} ({exc!r}).", file=sys.stderr)
        return 2
    try:
        census = run_census(source or Gh(args.repo), since, quarantined)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        # Fail closed: an error caught here prints no report and exits 2, because a census missing
        # part of its window must not print as the whole window.
        print(f"flake census: a query failed ({exc!r}); no report.", file=sys.stderr)
        return 2
    print(json.dumps(census.as_json(), indent=2) if args.json else render(census, args.limit))
    return 3 if census.incomplete_check_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
