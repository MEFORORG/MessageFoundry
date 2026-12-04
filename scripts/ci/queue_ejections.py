#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Count merge-queue ejections, and the failing job, step and test of each (BACKLOG #4773).

#4773's first closing step asks for the merge-queue ejection rate over a stated window, counted
from the queue's own runs. ``scripts/ci/flake_census.py`` counts red runs on three events and says
it does not measure that rate; this script does, and reuses the census's log parser, blamed-job
rule and reply checks so the two cannot read one log differently. It only READS: it never edits a
label, a quarantine entry, a pull request or anything else remote.

WHAT IT READS, all through ``gh api``:

  * RUNS: every ``ci.yml`` run on the ``merge_group`` event created in the window, queried one
    UTC day at a time because the runs API caps one ``created`` query at 1000 results. A day whose
    first page names more runs than were read is counted as truncated.
  * THE POPULATION: the pull requests those runs name, read from each run's
    ``gh-readonly-queue/<base>/pr-<N>-<sha>`` ref. A run whose ref does not parse names no PR, and
    is counted.
  * REMOVALS: each population PR's ``RemovedFromMergeQueueEvent`` timeline items over GraphQL,
    with GitHub's own ``reason`` string, kept as given. Only removals created inside the window
    count; the rest are counted as outside it. GitHub also records one, with reason ``merged``,
    when a queued PR MERGES (measured on this repository's first 14-day run, where every PR read
    had one), so every removal ends one queue entry, and a merge is one of them.
  * EJECTIONS: the removals whose reason is anything but ``merged`` (case-insensitive), so a
    reason GitHub adds later counts as an ejection rather than vanishing. ``manual`` is a person's
    dequeue and still counts; the by-reason lines let a reader set it aside.
  * THE LINKED RUN: for each ejection, the PR's latest ``merge_group`` run in the window created
    at or before the removal and after the PR's previous removal. That is the run the queue most
    likely ejected the PR on; it is a rule, not a record GitHub keeps, and it is printed as one.
  * FOR A LINKED RUN THAT FAILED: its jobs, the blamed jobs (flake_census's rule: failed or
    cancelled legs that are not a roll-up or advisory, else the failed roll-up), each blamed job's
    first failed step, and the test ids its log names in pytest's short summary or xdist's crash
    line. An ejection whose linked run did not fail is kept and listed with that run's conclusion:
    another workflow's check, a conflict or a manual dequeue may have removed it, and this script
    does not read which.

THE CAUSE LABEL claims no more than the evidence it can state. ``failing test file is in this
PR's own diff`` means at least one failing test's file is among the files of the PR's FINAL diff:
its ``pulls/<N>/files`` list, read in full at report time. That is not the diff the queue tested
when it ejected the PR, because commits pushed after the ejection are in it. It does not prove the
PR's change caused the red. Every other ejection is ``unknown``: a test file outside the diff does
not prove the PR innocent, because the change under test can break a test it does not touch, and
the group also carries the PRs queued ahead of it. In the ranking, a row counts an ejection as in
the diff only when that row's own test file is in the diff; a ``[no test id]`` row never does.

NOTHING UNREAD IS DROPPED. Each thing it could not read is counted and named under UNREAD,
including at least a truncated day, a queue ref that does not parse, a run with no readable time,
a timeline, a jobs list, a failed run with no job to blame, a job log, a log whose pytest summary
reported a failure that no entry parsed to a test id, a PR's file list, a window in which no
merge_group run was read at all, a run whose id is not an integer, and a window whose removals
include not one with reason ``merged`` (the reason may have changed, which would make every merge
read as an ejection). An ejection with no linked run is kept, listed with no run. Gaps
it cannot see are not counted: see KNOWN LIMITS.

KNOWN LIMITS. At least these:

  * A PR removed from the queue in the window with no merge_group run created in the window is
    outside the population and is not read.
  * The runs API reports a run's latest attempt only, so a group run re-run to green reads as
    succeeded; earlier attempts are not read.
  * Only ``ci.yml`` is read. A removal caused by another required workflow links to a ci.yml run
    that did not fail, and is listed with that conclusion.
  * The log parser is flake_census's, with its own known limits; a failed step that printed no
    pytest summary gives a ``[no test id]`` row keyed by job and step.

EVERY RATE NAMES ITS DENOMINATOR, and both sides come from one population: failed runs of the
completed merge_group runs created in the window; ejections of the removals in the window (each
removal ends one queue entry); and PRs ejected at least once of the population PRs whose timeline
was read (a PR whose timeline could not be read is left out of both sides).

WHICH GITHUB TEXT IS PRINTED ESCAPED. In the text report, the removal reason, the linked run's
conclusion, job and step names, test ids and ranking keys pass through :func:`escape`: control
characters, non-ASCII and backslashes become escapes, and long values are cut. ``--json`` output
relies on ``json.dumps``' ASCII escaping. Not escaped: the UNREAD names, built by this script
from the window's bounds and the run, job and PR ids the API returned (a run id that is not an
integer is the one value in them passed through :func:`escape`), and the stderr diagnostics,
which carry gh's own error text cut to 300 characters.

USAGE
    python scripts/ci/queue_ejections.py                 # last 14 days, gh's auth and repo
    python scripts/ci/queue_ejections.py --since 7d --repo owner/name
    python scripts/ci/queue_ejections.py --since 2026-11-20 --json

EXIT
    0  the report was produced and nothing was counted under UNREAD
    3  the report was produced, but something was counted under UNREAD (an empty window
       included); the counts may be wrong in either direction
    2  no report: a read that stops the count failed (the message names the step: a runs query,
       a job log read or a PR files read), or an option is not valid
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol


def _load(name: str, path: Path) -> ModuleType:
    """Import a sibling script by path; ``scripts/`` is not a package."""
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# The census's parser and rules are reused rather than copied, so the two read a log alike.
_CENSUS = _load("flake_census", Path(__file__).resolve().parent / "flake_census.py")
_parse_log: Callable[[str], Any] = _CENSUS.parse_log
_blamed_jobs: Callable[[Iterable[Mapping[str, object]]], list[Mapping[str, object]]] = (
    _CENSUS.blamed_jobs
)
_first_failed_step: Callable[[Mapping[str, object]], str] = _CENSUS.first_failed_step
_page: Callable[[object, str, str], tuple[list[dict[str, object]], int]] = _CENSUS._page
_group_key: Callable[[str], tuple[str, str]] = _CENSUS.group_key
_touches: Callable[[frozenset[str], str], bool] = _CENSUS.touches
_parse_since: Callable[[str, datetime], str] = _CENSUS.parse_since
_MERGE_QUEUE_REF: re.Pattern[str] = _CENSUS._MERGE_QUEUE_BASE
WORKFLOW: str = _CENSUS.WORKFLOW
PAGE: int = _CENSUS.PAGE
API_RESULT_CAP: int = _CENSUS.API_RESULT_CAP
_RED = "failure"

#: The pulls files API lists at most this many files; a list this long may be cut off.
PR_FILES_CAP = 3000
#: Attempts per gh call, and the first back-off in seconds (doubled each retry).
ATTEMPTS = 4
BACKOFF = 2.0
#: gh's stderr for a gateway or availability error, or a connection that failed before any reply
#: (the first live run met a TLS handshake timeout), which a retry can clear.
_TRANSIENT = re.compile(
    r"HTTP 50[234]\b|TLS handshake timeout|i/o timeout|connection reset by peer"
    r"|unexpected EOF|Client\.Timeout exceeded"
)

#: GitHub's removal reason when the queued PR merged: a queue exit, never an ejection.
MERGED_REASON = "merged"
EJECTION_RULE = (
    f"ejection = a removal whose reason is not '{MERGED_REASON}' (case-insensitive); a person's "
    "'manual' dequeue counts, so read the by-reason lines"
)
CAUSE_IN_DIFF = "failing test file is in this PR's own diff"
CAUSE_UNKNOWN = "unknown"
CAUSE_RULE = (
    f"cause = '{CAUSE_IN_DIFF}' when a failing test's file is in the PR's FINAL diff, its full "
    "file list read at report time (not the diff the queue tested, and not proof the PR caused "
    "the red); otherwise 'unknown' (a file outside the diff does not prove the PR innocent); a "
    "ranking row's in_diff counts only ejections where that row's own test file is in the diff"
)
LINK_RULE = (
    "linked run = the PR's latest merge_group run in the window created at or before the "
    "removal and after its previous removal; a rule, not a record GitHub keeps"
)

_REMOVALS_QUERY = """
query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      timelineItems(itemTypes: [REMOVED_FROM_MERGE_QUEUE_EVENT], first: 100, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes { ... on RemovedFromMergeQueueEvent { createdAt reason } }
      }
    }
  }
}
"""


def escape(text: str, limit: int = 200) -> str:
    """``text`` as printable ASCII: backslash, control and non-ASCII characters escaped, cut at
    ``limit`` characters of input. GitHub text is data, so nothing in it may drive a terminal."""
    cut = len(text) > limit
    out: list[str] = []
    for ch in text[:limit]:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= code < 0x7F:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out) + ("...(truncated)" if cut else "")


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _when(text: str) -> datetime:
    """An API timestamp as an aware datetime; raises ValueError on a malformed one."""
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def day_slices(since: datetime, until: datetime) -> list[tuple[str, str]]:
    """``[since, until]`` cut into UTC-day ``created`` ranges that meet end to start."""
    slices: list[tuple[str, str]] = []
    start = since
    while start < until:
        end = min(start + timedelta(days=1), until)
        slices.append((_iso(start), _iso(end)))
        start = end
    return slices


def is_merge(reason: str) -> bool:
    return reason.strip().lower() == MERGED_REASON


def pr_of(run: Mapping[str, object]) -> int | None:
    found = _MERGE_QUEUE_REF.match(str(run.get("head_branch") or ""))
    return int(found.group("pr")) if found else None


def link_run(
    runs: Sequence[Mapping[str, object]], removed_at: str, previous_at: str | None
) -> Mapping[str, object] | None:
    """The run :data:`LINK_RULE` names among one PR's ``runs``, or None."""
    upper = _when(removed_at)
    lower = _when(previous_at) if previous_at else None
    best: Mapping[str, object] | None = None
    for run in runs:
        created = _when(str(run.get("created_at") or ""))
        if created > upper or (lower is not None and created <= lower):
            continue
        if best is None or created > _when(str(best.get("created_at") or "")):
            best = run
    return best


class GhError(RuntimeError):
    """A gh call failed, after any retries."""


class StepError(RuntimeError):
    """A read that stops the count, carrying the step it stopped at for the exit-2 message."""

    def __init__(self, step: str, cause: BaseException) -> None:
        super().__init__(f"{step} failed ({cause})")
        self.step = step


def _step[**P, R](step: str, call: Callable[P, R], *args: P.args, **kwargs: P.kwargs) -> R:
    """``call(*args)``, with an error that stops the count re-raised naming ``step``."""
    try:
        return call(*args, **kwargs)
    except (RuntimeError, ValueError, OSError) as exc:
        raise StepError(step, exc) from exc


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


class Source(Protocol):
    """What the counter needs from GitHub. The live one is :class:`Gh`; tests supply a fake."""

    def runs(self, created: str) -> tuple[list[dict[str, object]], int]: ...
    def removals(self, pr: int) -> list[dict[str, object]]: ...
    def jobs(self, run_id: int) -> list[dict[str, object]]: ...
    def log(self, job_id: int) -> str | None: ...
    def pr_files(self, pr: int) -> frozenset[str] | None: ...


class Gh:
    """The live source, through the ``gh`` CLI and its auth, retrying transient failures."""

    def __init__(
        self,
        repo: str | None,
        *,
        runner: Runner = subprocess.run,
        sleep: Callable[[float], object] = time.sleep,
        attempts: int = ATTEMPTS,
    ) -> None:
        self.slug = repo or "{owner}/{repo}"
        owner, _, name = (repo or "{owner}/{repo}").partition("/")
        self.owner, self.name = owner, name
        self._runner, self._sleep, self._attempts = runner, sleep, attempts

    def _call(self, args: Sequence[str], *, raw: bool = False) -> str:
        """``gh api <args>``'s stdout. A 502/503/504 or a timeout is retried, up to ``attempts``
        calls in all, with a doubling back-off; any other failure raises at once."""
        cmd = ["gh", "api", *(["--allow-escape-sequences"] if raw else []), *args]
        detail = ""
        for attempt in range(1, self._attempts + 1):
            try:
                # Fixed argv, no shell. UTF-8 is explicit because the Windows locale codec is
                # cp1252, which garbles and can fail on log bytes.
                out = self._runner(  # noqa: S603  # nosec B603
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                )
            except subprocess.TimeoutExpired:
                detail = "timed out"
            else:
                if out.returncode == 0:
                    return str(out.stdout)
                detail = str(out.stderr).strip()[:300]
                if not _TRANSIENT.search(detail):
                    break
            if attempt < self._attempts:
                self._sleep(BACKOFF * 2 ** (attempt - 1))
        raise GhError(f"gh api {' '.join(args)[:200]} failed: {detail}")

    def _json(self, args: Sequence[str]) -> object:
        text = self._call(args)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise GhError(f"gh api {' '.join(args)[:200]}: reply is not JSON") from exc

    def runs(self, created: str) -> tuple[list[dict[str, object]], int]:
        found: dict[object, dict[str, object]] = {}
        total = 0
        for page in range(1, API_RESULT_CAP // PAGE + 1):
            path = (
                f"repos/{self.slug}/actions/workflows/{WORKFLOW}/runs?event=merge_group"
                f"&created={created}&per_page={PAGE}&page={page}"
            )
            runs, count = _page(self._json([path]), "workflow_runs", path)
            if page == 1:
                total = count
            # Keyed by id: the list grows while it is paged, so a run can come back twice.
            for run in runs:
                found[run.get("id")] = run
            if len(runs) < PAGE or len(found) >= total:
                break
        return list(found.values()), total

    def removals(self, pr: int) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        cursor: str | None = None
        while True:
            args = [
                "graphql",
                "-f",
                f"query={_REMOVALS_QUERY}",
                "-F",
                f"owner={self.owner}",
                "-F",
                f"name={self.name}",
                "-F",
                f"number={pr}",
            ]
            if cursor is not None:
                args += ["-f", f"cursor={cursor}"]
            items = _timeline(self._json(args), pr)
            nodes, info = items.get("nodes"), items.get("pageInfo")
            if not isinstance(nodes, list) or not isinstance(info, dict):
                raise GhError(f"PR {pr}: malformed timeline reply")
            # A malformed item might be a removal: the whole timeline is then unread, not short.
            if not all(isinstance(n, dict) for n in nodes):
                raise GhError(f"PR {pr}: a timeline item is not an object")
            found += nodes
            nxt = info.get("endCursor")
            if not info.get("hasNextPage"):
                return found
            if not isinstance(nxt, str) or not nxt or nxt == cursor:
                raise GhError(f"PR {pr}: timeline says more pages but gives no new cursor")
            cursor = nxt

    def jobs(self, run_id: int) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        first_total = 0
        for page in range(1, API_RESULT_CAP // PAGE + 1):
            path = f"repos/{self.slug}/actions/runs/{run_id}/jobs?per_page={PAGE}&page={page}"
            jobs, total = _page(self._json([path]), "jobs", path)
            if page == 1:
                first_total = total
            found += jobs
            if len(jobs) < PAGE or len(found) >= total:
                break
        if len(found) < first_total:
            raise GhError(f"jobs of run {run_id}: read {len(found)} of {first_total}")
        return found

    def log(self, job_id: int) -> str | None:
        try:
            return self._call([f"repos/{self.slug}/actions/jobs/{job_id}/logs"], raw=True)
        except GhError as exc:
            # Expired, deleted or oversized. The caller counts and names it.
            print(f"queue ejections: job {job_id} log unreadable ({exc})", file=sys.stderr)
            return None

    def pr_files(self, pr: int) -> frozenset[str] | None:
        names: list[str] = []
        try:
            for page in range(1, PR_FILES_CAP // PAGE + 1):
                path = f"repos/{self.slug}/pulls/{pr}/files?per_page={PAGE}&page={page}"
                reply = self._json([path])
                if not isinstance(reply, list):
                    return None
                for item in reply:
                    name = item.get("filename") if isinstance(item, dict) else None
                    # A malformed entry might be the failing test's file: the list is unknown.
                    if not isinstance(name, str) or not name:
                        return None
                    names.append(name)
                if len(reply) < PAGE:
                    return frozenset(names)
        except GhError as exc:
            print(f"queue ejections: PR {pr} files unreadable ({exc})", file=sys.stderr)
            return None
        # At the API's cap the list may be cut off, so it cannot place a file outside the diff.
        return None


def _timeline(payload: object, pr: int) -> dict[str, object]:
    """The ``timelineItems`` object of a GraphQL reply; raises on errors or a missing level."""
    if not isinstance(payload, dict):
        raise GhError(f"PR {pr}: timeline reply is not an object")
    if payload.get("errors"):
        raise GhError(f"PR {pr}: GraphQL errors: {escape(json.dumps(payload['errors']))}")
    node: object = payload
    for key in ("data", "repository", "pullRequest", "timelineItems"):
        node = node.get(key) if isinstance(node, dict) else None
    if not isinstance(node, dict):
        raise GhError(f"PR {pr}: timeline reply has no timelineItems")
    return node


@dataclass(frozen=True)
class Removal:
    pr: int
    at: str
    reason: str


@dataclass(frozen=True)
class JobFinding:
    """One blamed job of a failed linked run."""

    job: str
    step: str
    ids: tuple[str, ...]
    log_read: bool
    #: pytest's summary reported a failure, but no entry parsed to a test id (a parser gap).
    unparsed: bool = False

    def rank_keys(self) -> list[str]:
        if self.ids:
            return [_group_key(node)[0] for node in self.ids]
        if not self.log_read:
            suffix = " (log unreadable)"
        elif self.unparsed:
            suffix = " (summary not parsed)"
        else:
            suffix = ""
        return [f"[no test id] {self.job}: {self.step}{suffix}"]


@dataclass
class Ejection:
    removal: Removal
    run_id: int | None
    run_conclusion: str
    jobs: list[JobFinding]
    cause: str
    #: The PR's final diff as read at report time; None when it was not read or not needed.
    diff_files: frozenset[str] | None = None

    def in_diff_keys(self) -> set[str]:
        """The ranking keys of this ejection whose own test file is in :attr:`diff_files`."""
        if self.diff_files is None:
            return set()
        files = self.diff_files
        return {_group_key(n)[0] for job in self.jobs for n in job.ids if _touches(files, n)}


@dataclass
class RankRow:
    key: str
    ejections: int = 0
    prs: set[int] = field(default_factory=set)
    in_diff: int = 0


@dataclass
class Report:
    since: str
    until: str
    runs_total: int = 0
    conclusions: Counter[str] = field(default_factory=Counter)
    not_completed: int = 0
    prs: set[int] = field(default_factory=set)
    prs_timeline_read: set[int] = field(default_factory=set)
    removals_outside_window: int = 0
    #: Every removal in the window, merges included: each one ends one queue entry.
    removals: list[Removal] = field(default_factory=list)
    #: The removals whose reason is not a merge, with what was read of each.
    ejections: list[Ejection] = field(default_factory=list)
    unread: dict[str, list[str]] = field(default_factory=dict)

    def note(self, category: str, name: str) -> None:
        self.unread.setdefault(category, []).append(name)

    @property
    def completed(self) -> int:
        return sum(self.conclusions.values())

    def removals_by_reason(self) -> Counter[str]:
        return Counter(r.reason for r in self.removals)

    def ejection_rate(self) -> tuple[int, int]:
        """(ejections in the window, removals in the window): both are queue exits."""
        return len(self.ejections), len(self.removals)

    def ejected_pr_rate(self) -> tuple[int, int]:
        """(PRs ejected at least once in the window, population PRs whose timeline was read)."""
        ejected = {e.removal.pr for e in self.ejections} & self.prs_timeline_read
        return len(ejected), len(self.prs_timeline_read)

    def ranking(self) -> list[RankRow]:
        """One row per test id (or per job and step where none was named), counting each
        ejection at most once per key; sorted by ejections, then distinct PRs, then key."""
        rows: dict[str, RankRow] = {}
        for e in self.ejections:
            keys = {k for job in e.jobs for k in job.rank_keys()}
            in_diff = e.in_diff_keys()
            for key in keys:
                row = rows.setdefault(key, RankRow(key))
                row.ejections += 1
                row.prs.add(e.removal.pr)
                if key in in_diff:
                    row.in_diff += 1
        return sorted(rows.values(), key=lambda r: (-r.ejections, -len(r.prs), r.key))

    def as_json(self) -> dict[str, object]:
        ejected, read = self.ejected_pr_rate()
        return {
            "workflow": WORKFLOW,
            "event": "merge_group",
            "since": self.since,
            "until": self.until,
            "runs": {
                "created": self.runs_total,
                "completed": self.completed,
                "not_completed": self.not_completed,
                "by_conclusion": dict(self.conclusions),
                "failed_of_completed": [self.conclusions.get(_RED, 0), self.completed],
            },
            "population_prs": len(self.prs),
            "ejected_prs_of_timelines_read": [ejected, read],
            "removals_in_window": len(self.removals),
            "removals_outside_window": self.removals_outside_window,
            "removals_by_reason": dict(self.removals_by_reason()),
            "ejections_of_removals": list(self.ejection_rate()),
            "ejection_rule": EJECTION_RULE,
            "link_rule": LINK_RULE,
            "cause_rule": CAUSE_RULE,
            "unread": self.unread,
            "ejections": [
                {
                    "pr": e.removal.pr,
                    "removed_at": e.removal.at,
                    "reason": e.removal.reason,
                    "run_id": e.run_id,
                    "run_conclusion": e.run_conclusion,
                    "cause": e.cause,
                    "jobs": [
                        {"job": j.job, "step": j.step, "tests": list(j.ids), "log_read": j.log_read}
                        for j in e.jobs
                    ],
                }
                for e in self.ejections
            ],
            "ranking": [
                {"key": r.key, "ejections": r.ejections, "prs": sorted(r.prs), "in_diff": r.in_diff}
                for r in self.ranking()
            ],
        }


def _read_jobs(source: Source, run_id: int, report: Report) -> list[JobFinding]:
    try:
        jobs = source.jobs(run_id)
    except (GhError, RuntimeError, ValueError, OSError) as exc:
        print(f"queue ejections: jobs of run {run_id} unreadable ({exc})", file=sys.stderr)
        report.note("jobs", f"run {run_id}")
        return []
    if not jobs:
        report.note("jobs", f"run {run_id}")
        return []
    blamed = _blamed_jobs(jobs)
    if not blamed:
        # A failed run with no failed or cancelled job to read, for example a startup failure.
        report.note("blamed job", f"run {run_id}")
    found: list[JobFinding] = []
    for job in blamed:
        name = str(job.get("name") or "(unnamed job)")
        step = _first_failed_step(job)
        job_id = job.get("id")
        log = (
            _step(f"job log read (job {job_id}, run {run_id})", source.log, job_id)
            if isinstance(job_id, int)
            else None
        )
        if not log:
            report.note("job log", f"job {job_id} (run {run_id})")
            found.append(JobFinding(name, step, (), False))
            continue
        parsed = _parse_log(log)
        ids = tuple(parsed.ids)
        # pytest reported a failure the parser could not read: a gap, as flake_census counts it.
        unparsed = not ids and bool(parsed.reported)
        if unparsed:
            report.note("log unparsed", f"job {job_id} (run {run_id})")
        found.append(JobFinding(name, step, ids, True, unparsed))
    return found


def _cause(
    source: Source, pr: int, jobs: list[JobFinding], report: Report
) -> tuple[str, frozenset[str] | None]:
    """(the cause label, the PR's final diff as read now, or None when not read)."""
    ids = [node for job in jobs for node in job.ids]
    if not ids:
        return CAUSE_UNKNOWN, None
    files = _step(f"PR files read (PR {pr})", source.pr_files, pr)
    if files is None:
        report.note("pr files", f"PR {pr}")
        return CAUSE_UNKNOWN, None
    in_diff = any(_touches(files, node) for node in ids)
    return (CAUSE_IN_DIFF if in_diff else CAUSE_UNKNOWN), files


def count(source: Source, since: datetime, until: datetime) -> Report:
    """Read the window and build the report. A runs query that fails raises: without the runs
    there is no population, so no partial report is printed as a whole one."""
    report = Report(_iso(since), _iso(until))
    runs: dict[object, dict[str, object]] = {}
    for start, end in day_slices(since, until):
        created = f"{start}..{end}"
        got, total = _step(f"runs query ({created})", source.runs, created)
        if total > len(got):
            report.note("runs query truncated", f"{created} ({len(got)} of {total})")
        for run in got:
            run_id = run.get("id")
            # A run with no integer id cannot be read for jobs, and two would share one key.
            if not isinstance(run_id, int) or isinstance(run_id, bool):
                report.note("run id", f"a run in {created} with id {escape(repr(run_id), 40)}")
                continue
            runs[run_id] = run
    if not runs:
        # Nothing was measured: never a clean "0 of 0".
        report.note(
            "empty window",
            f"no {WORKFLOW} merge_group run was read for {report.since}..{report.until}",
        )
    by_pr: dict[int, list[dict[str, object]]] = {}
    for run in runs.values():
        report.runs_total += 1
        if str(run.get("status") or "") == "completed":
            report.conclusions[str(run.get("conclusion") or "(none)").lower()] += 1
        else:
            report.not_completed += 1
        pr = pr_of(run)
        if pr is None:
            report.note("queue ref", f"run {run.get('id')}")
            continue
        try:
            _when(str(run.get("created_at") or ""))
        except ValueError:
            # A run with no readable time cannot be linked to a removal; name it, keep the PR.
            report.note("run created_at", f"run {run.get('id')}")
            by_pr.setdefault(pr, [])
            continue
        by_pr.setdefault(pr, []).append(run)
    report.prs = set(by_pr)

    for pr in sorted(by_pr):
        try:
            raw = source.removals(pr)
            if not all(isinstance(r, dict) for r in raw):
                raise GhError("a timeline item is not an object")
            stamps = sorted(
                ((_when(str(r.get("createdAt") or "")), r) for r in raw), key=lambda s: s[0]
            )
        except (GhError, RuntimeError, ValueError, OSError) as exc:
            print(f"queue ejections: PR {pr} timeline unreadable ({exc})", file=sys.stderr)
            report.note("timeline", f"PR {pr}")
            continue
        report.prs_timeline_read.add(pr)
        previous: str | None = None
        for moment, item in stamps:
            at = _iso(moment)
            if not (since <= moment <= until):
                report.removals_outside_window += 1
                previous = at
                continue
            reason = item.get("reason")
            removal = Removal(pr, at, reason if isinstance(reason, str) else "(none given)")
            report.removals.append(removal)
            if not is_merge(removal.reason):
                report.ejections.append(_eject(source, removal, by_pr[pr], previous, report))
            previous = at
    if report.removals and not any(is_merge(r.reason) for r in report.removals):
        # Every PR that merges through the queue leaves a 'merged' removal. None at all means
        # the reason may have changed, and every merge would then read as an ejection.
        report.note(
            "merged reason",
            f"{len(report.removals)} removal(s) in the window and none with reason "
            f"'{MERGED_REASON}'",
        )
    return report


def _eject(
    source: Source,
    removal: Removal,
    runs: list[dict[str, object]],
    previous: str | None,
    report: Report,
) -> Ejection:
    run = link_run(runs, removal.at, previous)
    if run is None:
        return Ejection(removal, None, "(no run linked)", [], CAUSE_UNKNOWN)
    run_id = run.get("id")
    status = str(run.get("status") or "")
    conclusion = str(run.get("conclusion") or "").lower() if status == "completed" else status
    if not isinstance(run_id, int) or conclusion != _RED:
        return Ejection(
            removal, run_id if isinstance(run_id, int) else None, conclusion, [], CAUSE_UNKNOWN
        )
    jobs = _read_jobs(source, run_id, report)
    cause, files = _cause(source, removal.pr, jobs, report)
    return Ejection(removal, run_id, conclusion, jobs, cause, files)


def _pct(part: int, whole: int) -> str:
    return f"{part / whole:.1%}" if whole else "n/a"


def render(report: Report, limit: int) -> str:
    c = report.conclusions
    done = report.completed
    failed = c.get(_RED, 0)
    ejected, read = report.ejected_pr_rate()
    ejections, removals = report.ejection_rate()
    others = sum(n for k, n in c.items() if k not in (_RED, "success", "cancelled"))
    lines = [
        f"queue ejections: {WORKFLOW} merge_group runs created {report.since} to {report.until}",
        f"runs: {report.runs_total} created in the window; {done} completed (failure {failed}, "
        f"cancelled {c.get('cancelled', 0)}, success {c.get('success', 0)}, other {others}); "
        f"{report.not_completed} not completed",
        f"rate: failed {failed} of {done} completed merge_group runs = {_pct(failed, done)}",
        f"rate: cancelled {c.get('cancelled', 0)} of {done} completed merge_group runs = "
        f"{_pct(c.get('cancelled', 0), done)}",
        f"population: {len(report.prs)} PRs named by a merge_group run created in the window; "
        f"timelines read for {read}",
        f"removals: {removals} in the window (each ends one queue entry, merges included), "
        f"{report.removals_outside_window} outside it (not counted)",
    ]
    for reason, n in sorted(report.removals_by_reason().items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"  reason '{escape(reason)}': {n}")
    lines += [
        f"rate: ejections {ejections} of {removals} removals in the window = "
        f"{_pct(ejections, removals)}",
        f"rate: PRs ejected at least once in the window: {ejected} of {read} PRs whose timeline "
        f"was read = {_pct(ejected, read)}",
    ]
    linked = Counter(e.run_conclusion for e in report.ejections)
    lines.append(
        "linked run conclusion per ejection: "
        + (", ".join(f"{escape(k)} {n}" for k, n in sorted(linked.items())) or "none")
    )
    lines += [f"rule: {EJECTION_RULE}", f"rule: {LINK_RULE}", f"rule: {CAUSE_RULE}"]
    if report.unread:
        lines.append("UNREAD (the counts above may be wrong in either direction):")
        for category, names in sorted(report.unread.items()):
            lines.append(f"  {category}: {len(names)}: {', '.join(names)}")
    for e in report.ejections:
        run = f"run {e.run_id}" if e.run_id is not None else "no run"
        lines.append(
            f"EJECTION PR {e.removal.pr} at {e.removal.at} reason '{escape(e.removal.reason)}' "
            f"{run} ({escape(e.run_conclusion)}) cause: {e.cause}"
        )
        for job in e.jobs:
            if job.ids:
                tests = ", ".join(escape(t) for t in job.ids)
            elif not job.log_read:
                tests = "(log unreadable)"
            elif job.unparsed:
                tests = "(failures reported, summary not parsed)"
            else:
                tests = "(no test id in log)"
            lines.append(f"    job '{escape(job.job)}' step '{escape(job.step)}' tests: {tests}")
    ranking = report.ranking()
    lines.append("ranking (each ejection counted once per key):")
    lines.append("ejections  prs  in_diff  key")
    for row in ranking[:limit]:
        lines.append(f"{row.ejections:>9}  {len(row.prs):>3}  {row.in_diff:>7}  {escape(row.key)}")
    if len(ranking) > limit:
        lines.append(f"... {len(ranking) - limit} more row(s); --limit or --json for all")
    return "\n".join(lines)


def _non_negative(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError(f"{value} is negative")
    return value


def main(
    argv: list[str] | None = None, source: Source | None = None, now: datetime | None = None
) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument("--since", default="14d", help="14d, 36h, or an ISO date (default 14d)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--limit", type=_non_negative, default=25, help="ranking rows to print (default 25)"
    )
    args = parser.parse_args(argv)
    until = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    try:
        since = _when(_parse_since(args.since, until))
    except (ValueError, OverflowError):
        parser.error(f"--since {args.since!r} is neither <n>d, <n>h nor an ISO date")
    if since >= until:
        parser.error(f"--since {args.since!r} is not before now")
    try:
        report = count(source or Gh(args.repo), since, until)
    except StepError as exc:
        print(f"queue ejections: {exc}; no report.", file=sys.stderr)
        return 2
    except (RuntimeError, ValueError, OSError) as exc:
        print(
            f"queue ejections: the count stopped at a step it does not name ({exc}); no report.",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(report.as_json(), indent=2) if args.json else render(report, args.limit))
    return 3 if report.unread else 0


if __name__ == "__main__":
    raise SystemExit(main())
