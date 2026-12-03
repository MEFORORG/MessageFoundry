#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Count merge-queue ejections from the queue's own runs, and the failed test or step of each.

BACKLOG #4773, closing step 1. Read-only: it reads GitHub through ``gh api`` and prints; it never
writes anything local or remote. ``scripts/ci/flake_census.py`` counts red runs on three events and
says it does not measure the queue's ejection rate; this tool does, and it reuses that script's log
parser, blamed-job rule, no-test-id row key, commit file reader and ``gh`` reader (with its bounded
retry of HTTP 502, 503 and 504) rather than restating them.

WHAT IT READS, for a window from ``--since`` to the moment it runs:

  * every ``ci.yml`` run on the ``merge_group`` event created in the window (the runs API, paged);
  * for each pull request named in those runs' ``gh-readonly-queue/<base>/pr-<N>-<sha>`` refs, its
    timeline's ``AddedToMergeQueueEvent`` and ``RemovedFromMergeQueueEvent`` items (GraphQL,
    paged), each removal with GitHub's own ``reason`` and its ``beforeCommit``;
  * for each failed run, its jobs and each blamed job's log (``--allow-escape-sequences``), read
    by flake_census's rules: the failing job, its first failed step, and the node ids in pytest's
    short test summary or xdist's crash line, with the summary's message as the signature.

AN EVICTION is a removal whose reason is not ``merged``, created in the window. Its group commit is
the removal's ``beforeCommit``, which is the ``head_sha`` of the queue run for that entry, so an
eviction is JOINED to the failed ``ci.yml`` ``merge_group`` run(s) at that commit. A run created
before the window is looked up by its commit. An eviction with no failed ``ci.yml`` run at its commit
(another workflow's check, a manual removal, a conflict) is counted and named as unjoined.

THE CAUSE RULE. A red is told apart from the pull request's own change only by evidence stated with
it; every other eviction reads ``unknown``. The evidence is ``not_own_change``: the pull request
later left the queue with reason ``merged``; a ``ci.yml`` ``merge_group`` run at the merged commit
concluded ``success``; and the files its change touched, with their resulting blob ids and status,
are identical in the evicted group commit and in the merged commit (each read from the commits API
against the commit's first parent). So the same change passed, and the red came from a flake or from
what lay under it (the base, or a pull request queued ahead), never from the change alone. Any step
that cannot be read, or a file list that is empty or at the API's 300-file page, reads ``unknown``
with the reason.

THE RANKING lists each test (node id without its parameter suffix) by joined evictions, then by
failed runs in the window; each run counts at most once per test. A failed job whose log named no
test is kept as flake_census's ``[no test id] <step>`` row, never dropped.

RATES. Each names its denominator: failed runs over succeeded plus failed runs (flake_census's
``Counts.rate``; cancelled and other conclusions counted and printed, not in it); evictions over
queue entries (``AddedToMergeQueueEvent`` items created in the window on the pull requests read).

WHAT IT COULD NOT READ is counted and named, never dropped: a runs query cut short (TRUNCATED), a
queue ref that does not parse, a jobs list, a job log or a timeline that could not be read, a log
where pytest reported failures but the parser named no test, a commit lookup for a join that
failed, and, with ``--open-prs``, an open pull request list or file list. Any of those sets
INCOMPLETE (exit 3).

KNOWN LIMITS. At least these:

  * A pull request is read only if a ``ci.yml`` ``merge_group`` run created in the window names it,
    so an eviction of a pull request that had no such run (for example removed before its run was
    created) is not seen.
  * The runs API reports a run's latest attempt only; a run re-run to green reads as succeeded.
  * ``not_own_change`` compares the change's own files only. A failure the change caused only on
    top of a base that a later fix changed reads as ``not_own_change``.
  * A failed run is not an eviction: a run whose entry was rebuilt (a pull request ahead of it left
    the queue) can end red without its pull request being removed.
  * Text is log text: the signature is the first summary message line seen for a node id, and the
    parser's own limits (flake_census KNOWN LIMITS) apply.
  * ``--open-prs`` reads at most 3000 files of each open pull request, and matches a test file by
    flake_census's ``touches`` rule against each file's name and any name it was renamed from.

USAGE
    python scripts/ci/queue_evictions.py --since 7d
    python scripts/ci/queue_evictions.py --since 14d --repo owner/name --open-prs --json

EXIT
    0  the report was produced and nothing it tried to read failed
    3  the report was produced but INCOMPLETE: something it tried to read is named as unread
    2  no report: the runs query failed, or an option is not valid
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol


def _load_census() -> ModuleType:
    """flake_census, imported by path (``scripts/`` is not a package), once per process."""
    loaded = sys.modules.get("flake_census")
    if loaded is not None:
        return loaded
    path = Path(__file__).resolve().parent / "flake_census.py"
    spec = importlib.util.spec_from_file_location("flake_census", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up in sys.modules while the module is still executing.
    sys.modules["flake_census"] = module
    spec.loader.exec_module(module)
    return module


_FC: Any = _load_census()

WORKFLOW: str = _FC.WORKFLOW
PAGE: int = _FC.PAGE
EVENT = "merge_group"
MERGED = "merged"
NOT_OWN = "not_own_change"
UNKNOWN = "unknown"
#: Characters of untrusted text (a signature, a step or job name, a reason) printed per field.
TEXT_LIMIT = 160
#: Pages read from one paged list before it counts as unreadable.
MAX_PAGES = 30
#: What a failed read raises: gh's own failure, a reply that does not parse, or the process.
_READ_ERRORS = (RuntimeError, ValueError, OSError, subprocess.SubprocessError)

_TIMELINE_QUERY = (
    "query($owner: String!, $name: String!, $number: Int!, $cursor: String) {"
    " repository(owner: $owner, name: $name) { pullRequest(number: $number) {"
    " timelineItems(first: 100, after: $cursor,"
    " itemTypes: [ADDED_TO_MERGE_QUEUE_EVENT, REMOVED_FROM_MERGE_QUEUE_EVENT]) {"
    " pageInfo { hasNextPage endCursor }"
    " nodes { __typename"
    " ... on AddedToMergeQueueEvent { createdAt }"
    " ... on RemovedFromMergeQueueEvent { createdAt reason beforeCommit { oid } } } } } } }"
)

CAUSE_RULE = (
    "not_own_change = the PR later merged through the queue, a ci.yml merge_group run at the "
    "merged commit succeeded, and its change's files, blob ids and status are identical in the "
    "evicted group commit and the merged commit; every other eviction is unknown"
)
NOTICE = (
    "Counts are of what was read; anything not read is named below. A failed run is not an "
    "eviction, and not_own_change says the same change later passed, not which test is flaky."
)


def esc(text: str, limit: int = TEXT_LIMIT) -> str:
    """``text`` cut to ``limit`` characters, then printed as ASCII with every other character
    escaped, so log text cannot move the cursor, colour the terminal or break a cp1252 console."""
    return ascii(text[:limit])[1:-1] + ("..." if len(text) > limit else "")


def _conclusion(item: Mapping[str, object]) -> str:
    return str(item.get("conclusion") or "").lower()


@dataclass(frozen=True)
class Removal:
    created_at: str
    reason: str
    group_sha: str


@dataclass(frozen=True)
class Timeline:
    pr: int
    enqueued: tuple[str, ...]
    removals: tuple[Removal, ...]


def parse_timeline(pr: int, nodes: Iterable[object]) -> Timeline:
    """The queue events among ``nodes``. A node of either type without ``createdAt`` RAISES, so a
    malformed reply reads as an unread timeline, never as one with fewer events."""
    enqueued: list[str] = []
    removals: list[Removal] = []
    for node in nodes:
        if not isinstance(node, dict):
            raise RuntimeError(f"PR {pr}: a timeline item is not an object")
        kind = node.get("__typename")
        if kind not in ("AddedToMergeQueueEvent", "RemovedFromMergeQueueEvent"):
            continue
        created = node.get("createdAt")
        if not isinstance(created, str) or not created:
            raise RuntimeError(f"PR {pr}: a {kind} has no createdAt")
        if kind == "AddedToMergeQueueEvent":
            enqueued.append(created)
            continue
        before = node.get("beforeCommit")
        sha = before.get("oid") if isinstance(before, dict) else None
        reason = node.get("reason")
        removals.append(
            Removal(
                created,
                reason if isinstance(reason, str) and reason else "(no reason)",
                sha if isinstance(sha, str) else "",
            )
        )
    return Timeline(pr, tuple(enqueued), tuple(removals))


ChangeSet = frozenset[tuple[str, str, str, str]]


def change_set(entries: Iterable[Mapping[str, object]] | None) -> ChangeSet | None:
    """``(filename, previous filename, status, blob id)`` for each of a commit's file entries (as
    flake_census's ``Gh.file_entries`` returns them), or None where they are unknown or an entry
    lacks a status or blob id: none of those can say two changes are the same."""
    if entries is None:
        return None
    found: set[tuple[str, str, str, str]] = set()
    for item in entries:
        name, status, blob = item.get("filename"), item.get("status"), item.get("sha")
        if not all(isinstance(v, str) and v for v in (name, status, blob)):
            return None
        previous = str(item.get("previous_filename") or "")
        found.add((str(name), previous, str(status), str(blob)))
    return frozenset(found)


class Source(Protocol):
    """What the tool needs from GitHub. The live one is :class:`QueueGh`; tests supply a fake."""

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]: ...
    def jobs(self, run_id: int) -> list[dict[str, object]]: ...
    def log(self, job_id: int) -> str | None: ...
    def timeline(self, pr: int) -> Timeline: ...
    def runs_at(self, sha: str) -> list[dict[str, object]]: ...
    def change(self, sha: str) -> ChangeSet | None: ...
    def open_pr_files(self) -> dict[int, frozenset[str] | None]: ...


class QueueGh(_FC.Gh):  # type: ignore[misc]  # loaded by path: Gh is Any to mypy
    """flake_census's live ``gh`` reader, plus the queue reads this tool needs."""

    def __init__(self, repo: str | None, sleep: Callable[[float], None] = time.sleep) -> None:
        super().__init__(repo, sleep)
        owner, _, name = (repo or "").partition("/")
        # gh fills the {owner} and {repo} placeholders of a -F field from the current repository.
        self._owner, self._name = (owner, name) if repo else ("{owner}", "{repo}")

    def timeline(self, pr: int) -> Timeline:
        nodes: list[object] = []
        cursor = ""
        for _ in range(MAX_PAGES):
            args = ["-f", f"query={_TIMELINE_QUERY}", "-F", f"owner={self._owner}"]
            args += ["-F", f"name={self._name}", "-F", f"number={pr}"]
            if cursor:
                args += ["-f", f"cursor={cursor}"]
            payload = self._call("graphql", args=args)
            items = _dig(payload, ("data", "repository", "pullRequest", "timelineItems"))
            page, info = items.get("nodes"), items.get("pageInfo")
            if not isinstance(page, list) or not isinstance(info, dict):
                raise RuntimeError(f"PR {pr}: malformed timeline reply")
            nodes += page
            after = info.get("endCursor")
            if not info.get("hasNextPage"):
                return parse_timeline(pr, nodes)
            if not isinstance(after, str) or not after:
                raise RuntimeError(f"PR {pr}: a next page with no cursor")
            cursor = after
        raise RuntimeError(f"PR {pr}: timeline longer than {MAX_PAGES} pages")

    def runs_at(self, sha: str) -> list[dict[str, object]]:
        path = (
            f"repos/{self.slug}/actions/workflows/{WORKFLOW}/runs?event={EVENT}"
            f"&head_sha={sha}&per_page={PAGE}"
        )
        runs: list[dict[str, object]]
        runs, total = _FC._page(self._call(path), "workflow_runs", path)
        if total > len(runs):
            raise RuntimeError(f"runs at {sha}: read {len(runs)} of {total}")
        return runs

    def change(self, sha: str) -> ChangeSet | None:
        return change_set(self.file_entries(f"repos/{self.slug}/commits/{sha}"))

    def _paged_list(self, path: str) -> list[dict[str, object]]:
        """Every item of a REST list at ``path``. RAISES on a malformed page or past MAX_PAGES."""
        found: list[dict[str, object]] = []
        for page in range(1, MAX_PAGES + 1):
            batch = self._call(f"{path}per_page={PAGE}&page={page}")
            if not isinstance(batch, list) or not all(isinstance(i, dict) for i in batch):
                raise RuntimeError(f"malformed list at {path}")
            found += batch
            if len(batch) < PAGE:
                return found
        raise RuntimeError(f"more than {MAX_PAGES} pages at {path}")

    def open_pr_files(self) -> dict[int, frozenset[str] | None]:
        pulls = self._paged_list(f"repos/{self.slug}/pulls?state=open&")
        numbers = (p.get("number") for p in pulls)
        return {pr: self._pr_files(pr) for pr in numbers if isinstance(pr, int)}

    def _pr_files(self, pr: int) -> frozenset[str] | None:
        try:
            entries = self._paged_list(f"repos/{self.slug}/pulls/{pr}/files?")
        except _READ_ERRORS as exc:
            print(f"queue evictions: files of PR {pr} unreadable ({exc})", file=sys.stderr)
            return None
        names = [e.get(k) for e in entries for k in ("filename", "previous_filename")]
        if not all(isinstance(e.get("filename"), str) and e["filename"] for e in entries):
            return None
        return frozenset(str(n) for n in names if isinstance(n, str) and n)


def _dig(payload: object, keys: Sequence[str]) -> dict[str, object]:
    for key in keys:
        if not isinstance(payload, dict):
            break
        payload = payload.get(key)
    if not isinstance(payload, dict):
        raise RuntimeError(f"malformed GraphQL reply: no {'.'.join(keys)}")
    return payload


@dataclass(frozen=True)
class JobRead:
    """One blamed job of a failed run."""

    name: str
    step: str
    #: flake_census's row key for this job when its log names no test.
    no_id_key: str
    ids: tuple[str, ...] | None  # None: the log could not be read, or was empty
    signatures: Mapping[str, str]
    #: pytest reported failures in the log, yet the parser named no test (the format moved).
    unparsed: bool = False


@dataclass
class FailedRun:
    run_id: int
    url: str
    pr: str
    head_sha: str
    created_at: str
    jobs: list[JobRead] | None  # None: the jobs list could not be read

    def row_keys(self) -> dict[str, str]:
        """Each row key this run fails, with its first signature; at least one key per run."""
        if self.jobs is None:
            return {"[jobs unreadable]": ""}
        found: dict[str, str] = {}
        for job in self.jobs:
            if not job.ids:
                found.setdefault(job.no_id_key, "")
            for node in job.ids or ():
                key = _FC.group_key(node)[0]
                if not found.get(key):
                    found[key] = job.signatures.get(node, "")
        return found or {"[no failed job listed]": ""}


@dataclass
class Eviction:
    pr: int
    created_at: str
    reason: str
    group_sha: str
    runs: list[FailedRun] = field(default_factory=list)
    unjoined: str = ""
    cause: str = UNKNOWN
    evidence: str = ""


@dataclass
class Row:
    key: str
    signature: str = ""
    eviction_runs: set[int] = field(default_factory=set)
    not_own_runs: set[int] = field(default_factory=set)
    #: The failed runs naming this key, by run id.
    runs: dict[int, FailedRun] = field(default_factory=dict)
    open_prs: list[int] | None = None

    @property
    def has_test_id(self) -> bool:
        return not self.key.startswith("[")

    def urls(self, run_ids: Iterable[int]) -> list[str]:
        return [self.runs[r].url for r in sorted(run_ids)]

    def as_json(self) -> dict[str, object]:
        return {
            "key": self.key,
            "evictions": len(self.eviction_runs),
            "evictions_not_own_change": len(self.not_own_runs),
            "failed_runs": len(self.runs),
            "signature": self.signature,
            "prs": sorted({r.pr for r in self.runs.values()}),
            "eviction_run_urls": self.urls(self.eviction_runs),
            "failed_run_urls": self.urls(self.runs),
            "open_prs_touching_file": self.open_prs,
        }


def _rate(part: int, whole: int) -> float | None:
    return part / whole if whole else None


def _pct(rate: float | None) -> str:
    return "n/a (denominator 0)" if rate is None else f"{rate:.1%}"


@dataclass
class Report:
    since: str
    as_of: str
    counts: Any
    pending: int = 0
    enqueues: int = 0
    removals: Counter[str] = field(default_factory=Counter)
    evictions: list[Eviction] = field(default_factory=list)
    failed: list[FailedRun] = field(default_factory=list)
    rows: list[Row] = field(default_factory=list)
    truncated: tuple[int, int] | None = None
    unparsed_refs: list[str] = field(default_factory=list)
    timelines_unread: list[int] = field(default_factory=list)
    lookups_unread: list[str] = field(default_factory=list)
    open_prs_unread: list[int] = field(default_factory=list)
    open_prs_error: str = ""

    def unread(self) -> list[tuple[str, str, list[str]]]:
        """``(JSON key, printed label, items)`` for each kind of read that failed: the one list
        the JSON, the UNREAD lines and :attr:`incomplete` all read."""
        jobs = [(run, job) for run in self.failed for job in run.jobs or []]
        return [
            (
                "truncated",
                "TRUNCATED runs query (kept, total)",
                [str(self.truncated)] if self.truncated else [],
            ),
            ("queue_refs_unparsed", "queue refs not parsed", self.unparsed_refs),
            (
                "jobs_unread",
                "jobs lists unread",
                [r.url for r in self.failed if r.jobs is None],
            ),
            (
                "logs_unread",
                "job logs unread or empty",
                [f"{r.url} job {esc(j.name)}" for r, j in jobs if j.ids is None],
            ),
            (
                "pytest_unparsed",
                "logs where pytest reported failures but no test was parsed",
                [f"{r.url} job {esc(j.name)}" for r, j in jobs if j.unparsed],
            ),
            ("timelines_unread", "timelines unread (PR)", [str(p) for p in self.timelines_unread]),
            ("commit_lookups_unread", "commit run lookups unread", self.lookups_unread),
            (
                "open_pr_files_unread",
                "open PR file lists unread",
                [str(p) for p in self.open_prs_unread],
            ),
            (
                "open_pr_list_error",
                "open PR list unread",
                [esc(self.open_prs_error)] if self.open_prs_error else [],
            ),
        ]

    @property
    def incomplete(self) -> bool:
        return any(items for _, _, items in self.unread())

    def summary(self) -> dict[str, Any]:
        """The counts and rates, computed once for both the JSON and the text report."""
        c = self.counts
        evictions = len(self.evictions)
        return {
            "runs": {
                "total": c.total.get(EVENT, 0),
                "failed": c.failed.get(EVENT, 0),
                "succeeded": c.succeeded.get(EVENT, 0),
                "cancelled": c.cancelled.get(EVENT, 0),
                "other": c.other.get(EVENT, 0),
                "not_completed": self.pending,
                "failed_rate": c.rate,
                "failed_rate_denominator": "succeeded + failed",
            },
            "queue_entries": self.enqueues,
            "removals_by_reason": dict(sorted(self.removals.items())),
            "evictions": evictions,
            "eviction_rate": _rate(evictions, self.enqueues),
            "eviction_rate_denominator": "AddedToMergeQueueEvent items in the window",
            "eviction_rate_by_reason": {
                k: _rate(v, self.enqueues) for k, v in sorted(self.removals.items()) if k != MERGED
            },
            "evictions_joined": sum(1 for e in self.evictions if e.runs),
            "evictions_by_cause": {
                NOT_OWN: sum(1 for e in self.evictions if e.cause == NOT_OWN),
                UNKNOWN: sum(1 for e in self.evictions if e.cause == UNKNOWN),
            },
        }

    def as_json(self) -> dict[str, object]:
        return {
            "workflow": WORKFLOW,
            "event": EVENT,
            "since": self.since,
            "as_of": self.as_of,
            "notice": NOTICE,
            "cause_rule": CAUSE_RULE,
            **self.summary(),
            "eviction_list": [
                {
                    "pr": e.pr,
                    "created_at": e.created_at,
                    "reason": e.reason,
                    "group_sha": e.group_sha,
                    "run_urls": [r.url for r in e.runs],
                    "unjoined": e.unjoined,
                    "cause": e.cause,
                    "evidence": e.evidence,
                }
                for e in self.evictions
            ],
            "failed_run_list": [
                {
                    "url": r.url,
                    "pr": r.pr,
                    "created_at": r.created_at,
                    "jobs": None
                    if r.jobs is None
                    else [
                        {
                            "name": j.name,
                            "step": j.step,
                            "ids": j.ids,
                            "signatures": dict(j.signatures),
                        }
                        for j in r.jobs
                    ],
                }
                for r in self.failed
            ],
            "unread": {key: items for key, _, items in self.unread()},
            "incomplete": self.incomplete,
            "rows": [r.as_json() for r in self.rows],
        }


def read_failed_run(source: Source, run: Mapping[str, object], run_id: int) -> FailedRun:
    """The blamed jobs of one failed run, each with its first failed step and the ids its log
    named. A jobs list that cannot be read is recorded, never raised."""
    ref = _FC._queue_ref(run)
    failed = FailedRun(
        run_id,
        str(run.get("html_url") or f"run {run_id}"),
        f"PR {ref.group('pr')}" if ref else "(ref not parsed)",
        str(run.get("head_sha") or ""),
        str(run.get("created_at") or ""),
        None,
    )
    try:
        jobs = source.jobs(run_id)
    except _READ_ERRORS as exc:
        print(f"queue evictions: jobs of run {run_id} unreadable ({exc})", file=sys.stderr)
        return failed
    read: list[JobRead] = []
    for job in _FC.blamed_jobs(jobs):
        job_id = job.get("id")
        log = source.log(job_id) if isinstance(job_id, int) else None
        parsed = _FC.parse_log(log) if log else None
        ids = None if parsed is None else tuple(parsed.ids)
        read.append(
            JobRead(
                str(job.get("name") or "(unnamed job)"),
                _FC.first_failed_step(job),
                _FC.no_test_id_key(job, ids),
                ids,
                {} if parsed is None else dict(parsed.signatures),
                parsed is not None and parsed.reported and not parsed.ids,
            )
        )
    failed.jobs = read
    return failed


class _Census:
    """One pass over a window. Kept as a class only to share the source and its caches."""

    def __init__(self, source: Source, report: Report, window_runs: list[dict[str, object]]):
        self.source = source
        self.report = report
        self.by_sha: dict[str, list[dict[str, object]]] = {}
        for run in window_runs:
            self.by_sha.setdefault(str(run.get("head_sha") or ""), []).append(run)
        self.failed: dict[int, FailedRun] = {}

    def runs_at(self, sha: str) -> list[dict[str, object]] | None:
        if sha in self.by_sha:
            return self.by_sha[sha]
        try:
            runs = [r for r in self.source.runs_at(sha) if r.get("event") == EVENT]
        except _READ_ERRORS as exc:
            print(f"queue evictions: runs at {sha} unreadable ({exc})", file=sys.stderr)
            self.report.lookups_unread.append(sha)
            return None
        self.by_sha[sha] = runs
        return runs

    def failed_run(self, run: Mapping[str, object], run_id: int) -> FailedRun:
        if run_id not in self.failed:
            self.failed[run_id] = read_failed_run(self.source, run, run_id)
        return self.failed[run_id]

    def join(self, eviction: Eviction) -> None:
        if not eviction.group_sha:
            eviction.unjoined = "the removal names no group commit"
            return
        runs = self.runs_at(eviction.group_sha)
        if runs is None:
            eviction.unjoined = "the runs at its group commit could not be read"
            return
        for run in runs:
            run_id = run.get("id")
            if _conclusion(run) == _FC._RED and isinstance(run_id, int):
                eviction.runs.append(self.failed_run(run, run_id))
        if not eviction.runs:
            seen = sorted({_conclusion(r) or str(r.get("status") or "") for r in runs})
            eviction.unjoined = (
                f"no failed {WORKFLOW} {EVENT} run at its group commit (runs there: "
                f"{', '.join(seen) or 'none'})"
            )

    def classify(self, eviction: Eviction, later: Removal | None) -> None:
        if later is None:
            eviction.evidence = "the PR has not left the queue as merged since this eviction"
            return
        merged = later.group_sha
        # The run check first: it is usually a window cache hit, and the change reads are not.
        passed = next((r for r in self.runs_at(merged) or [] if _conclusion(r) == "success"), None)
        if passed is None:
            eviction.evidence = f"no successful {WORKFLOW} {EVENT} run was read at {merged[:10]}"
            return
        evicted_change = self.source.change(eviction.group_sha)
        merged_change = self.source.change(merged) if evicted_change is not None else None
        if evicted_change is None or merged_change is None:
            eviction.evidence = (
                "a change could not be compared (unreadable, empty, malformed or at the page cap)"
            )
            return
        if evicted_change != merged_change:
            eviction.evidence = (
                f"the PR's change differs between {eviction.group_sha[:10]} and {merged[:10]}"
            )
            return
        eviction.cause = NOT_OWN
        through = passed.get("html_url") or passed.get("id")
        eviction.evidence = f"the same change merged at {merged[:10]} through {through}"


def _in_window(stamp: str, since: str) -> bool:
    # Both are GitHub's fixed-width ``YYYY-MM-DDTHH:MM:SSZ`` UTC form, so text order is time order.
    return stamp >= since


def run_report(source: Source, since: str, as_of: str, open_prs: bool = False) -> Report:
    """Read the window and build the report. Raises only if the runs query itself fails."""
    runs, total = source.runs(EVENT, since)
    report = Report(since, as_of, _FC.Counts())
    if total > len(runs):
        report.truncated = (len(runs), total)
    census = _Census(source, report, runs)
    prs: set[int] = set()
    for run in runs:
        ref = _FC._queue_ref(run)
        if ref:
            prs.add(int(ref.group("pr")))
        else:
            report.unparsed_refs.append(str(run.get("html_url") or run.get("id")))
        if not _FC.counted(run):
            report.pending += 1
            continue
        report.counts.add(run)
        run_id = run.get("id")
        if _conclusion(run) == _FC._RED and isinstance(run_id, int):
            census.failed_run(run, run_id)
    for pr in sorted(prs):
        try:
            timeline = source.timeline(pr)
        except _READ_ERRORS as exc:
            print(f"queue evictions: timeline of PR {pr} unreadable ({exc})", file=sys.stderr)
            report.timelines_unread.append(pr)
            continue
        report.enqueues += sum(1 for at in timeline.enqueued if _in_window(at, since))
        ordered = sorted(timeline.removals, key=lambda r: r.created_at)
        for i, removal in enumerate(ordered):
            if not _in_window(removal.created_at, since):
                continue
            report.removals[removal.reason] += 1
            if removal.reason == MERGED:
                continue
            eviction = Eviction(pr, removal.created_at, removal.reason, removal.group_sha)
            census.join(eviction)
            later = next((r for r in ordered[i + 1 :] if r.reason == MERGED), None)
            census.classify(eviction, later)
            report.evictions.append(eviction)
    report.failed = sorted(census.failed.values(), key=lambda r: r.created_at)
    report.rows = rank(report.failed, report.evictions)
    if open_prs:
        _mark_open_prs(source, report)
    return report


def rank(failed: Iterable[FailedRun], evictions: Iterable[Eviction]) -> list[Row]:
    """One row per key; each run counts at most once per key. Every joined eviction run is among
    ``failed``, so the eviction pass only marks rows the first pass made."""
    rows: dict[str, Row] = {}
    for run in failed:
        for key, signature in run.row_keys().items():
            row = rows.setdefault(key, Row(key))
            row.signature = row.signature or signature
            row.runs[run.run_id] = run
    for eviction in evictions:
        for run in eviction.runs:
            for key in run.row_keys():
                rows[key].eviction_runs.add(run.run_id)
                if eviction.cause == NOT_OWN:
                    rows[key].not_own_runs.add(run.run_id)
    return sorted(rows.values(), key=lambda r: (-len(r.eviction_runs), -len(r.runs), r.key))


def _mark_open_prs(source: Source, report: Report) -> None:
    if not any(row.has_test_id for row in report.rows):
        return
    try:
        files = source.open_pr_files()
    except _READ_ERRORS as exc:
        report.open_prs_error = str(exc)[:300]
        return
    report.open_prs_unread = sorted(pr for pr, names in files.items() if names is None)
    for row in report.rows:
        if row.has_test_id:
            row.open_prs = sorted(
                pr for pr, names in files.items() if names and _FC.touches(names, row.key)
            )


def render(report: Report, limit: int) -> str:
    s = report.summary()
    runs, by_reason, causes = s["runs"], s["eviction_rate_by_reason"], s["evictions_by_cause"]
    decided = runs["failed"] + runs["succeeded"]
    lines = [
        f"queue evictions: {WORKFLOW} {EVENT} runs created {report.since} to {report.as_of}",
        f"NOTICE: {NOTICE}",
        f"rule: {CAUSE_RULE}",
        f"runs: {runs['total']} completed (failed {runs['failed']}, succeeded "
        f"{runs['succeeded']}, cancelled {runs['cancelled']}, other {runs['other']}); "
        f"not completed {runs['not_completed']}",
        f"failed-run rate: {runs['failed']} of {decided} succeeded+failed runs = "
        f"{_pct(runs['failed_rate'])} (cancelled and other not in the denominator)",
        f"queue entries (AddedToMergeQueueEvent in the window, PRs read): {report.enqueues}",
        "removals by reason: "
        + (", ".join(f"{esc(k)} {v}" for k, v in sorted(report.removals.items())) or "none"),
        f"eviction rate: {s['evictions']} evictions (removals not merged) of "
        f"{report.enqueues} queue entries = {_pct(s['eviction_rate'])}; "
        "by reason, same denominator: "
        + (
            ", ".join(
                f"{esc(k)} {report.removals[k]} = {_pct(rate)}" for k, rate in by_reason.items()
            )
            or "none"
        ),
        f"evictions joined to a failed {WORKFLOW} run: {s['evictions_joined']} of "
        f"{s['evictions']}; cause: {NOT_OWN} {causes[NOT_OWN]}, {UNKNOWN} {causes[UNKNOWN]} "
        f"(of {s['evictions']} evictions)",
    ]
    for _, label, items in report.unread():
        if items:
            lines.append(f"UNREAD {label}: {len(items)}: {', '.join(items)}")
    if report.incomplete:
        lines.append("INCOMPLETE: the counts above cover only what was read")
    lines += ["", "evictions:"]
    for e in report.evictions:
        where = ", ".join(r.url for r in e.runs) or f"unjoined: {e.unjoined}"
        lines.append(
            f"  PR {e.pr} {e.created_at} {esc(e.reason)} {e.group_sha[:10]} {e.cause}: "
            f"{esc(e.evidence, 300)}; {where}"
        )
    lines += ["", "failed runs:"]
    for run in report.failed:
        lines.append(f"  {run.created_at} {run.pr} {run.url}")
        if run.jobs is None:
            lines.append("    jobs unreadable")
        for job in run.jobs or []:
            ids = (
                "log unreadable"
                if job.ids is None
                else (", ".join(esc(i) for i in job.ids) or "no test id")
            )
            lines.append(f"    {esc(job.name)} / {esc(job.step)}: {ids}")
    lines += [
        "",
        "ranking (evict = joined eviction runs naming the key; failed = failed runs in the window",
        "or joined; each run once per key):",
        "evict  not_own  failed  open_prs  key | signature | runs",
    ]
    for row in report.rows[:limit]:
        open_prs = "-" if row.open_prs is None else (",".join(map(str, row.open_prs)) or "none")
        urls = row.urls(row.eviction_runs or row.runs)
        lines.append(
            f"{len(row.eviction_runs):>5}  {len(row.not_own_runs):>7}  {len(row.runs):>6}  "
            f"{open_prs:>8}  {esc(row.key)} | {esc(row.signature)} | {' '.join(urls)}"
        )
    if len(report.rows) > limit:
        lines.append(f"... {len(report.rows) - limit} more row(s); --limit or --json for all")
    return "\n".join(lines)


def main(
    argv: list[str] | None = None,
    source: Source | None = None,
    now: datetime | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument("--since", default="7d", help="7d, 36h, or an ISO date (default 7d)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--open-prs", action="store_true", help="name open PRs touching each test file"
    )
    parser.add_argument(
        "--limit", type=_FC._non_negative, default=40, help="ranking rows to print (default 40)"
    )
    args = parser.parse_args(argv)
    clock = now or datetime.now(UTC)
    try:
        since = _FC.parse_since(args.since, clock)
    except (ValueError, OverflowError):
        parser.error(f"--since {args.since!r} is neither <n>d, <n>h nor an ISO date")
    as_of = clock.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        report = run_report(source or QueueGh(args.repo), since, as_of, args.open_prs)
    except _READ_ERRORS as exc:
        print(f"queue evictions: the runs query failed ({exc!r}); no report.", file=sys.stderr)
        return 2
    print(json.dumps(report.as_json(), indent=2) if args.json else render(report, args.limit))
    return 3 if report.incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
