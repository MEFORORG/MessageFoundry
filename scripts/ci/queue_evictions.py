#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Count the merge queue's evictions over a window, and the tests that failed in each (BACKLOG #4773).

``flake_census.py`` beside this file counts red CI runs on ``main`` and in the queue together, and
does not read the queue's own removals. This script reads those removals. It uses that file's
readers for runs, jobs and logs, so the two cannot disagree on what a log said. It only READS: it
changes nothing remote and edits no file.

WHAT IT READS, all through ``gh api``:

  * The ``CI`` workflow's ``merge_group`` runs created in the window.
  * Each pull request's ``RemovedFromMergeQueueEvent`` in the window, with GitHub's own ``reason``.
    Pull requests are listed by ``updatedAt``, which a queue event does not always move (measured
    2026-12-03 on a queue entry). So the list is read back past the window, and one that a queue run
    names but the list lacks is read by number.
    An EVICTION is a removal whose reason is ``failed_checks``. Every other reason is counted and
    printed as GitHub spells it.
  * For each eviction, every workflow's runs at the evicted group's commit. The removal's
    ``beforeCommit`` is that commit, so the join is exact and needs no time heuristic.
  * For each red run, its failed jobs, steps and test ids, as ``flake_census.py`` reads them.

THE RATES, each printed with its denominator:

  * eviction rate = evictions / (evictions + removals that merged). Other reasons are left out of
    both parts. A pull request evicted twice and then merged counts as three removals.
  * failed-run rate = failed CI runs / (failed + succeeded CI runs). It is not the eviction rate: a
    group can fail and then be rebuilt because one ahead of it left, and its pull request is then not
    evicted for that run.

THE RANKING counts EVICTIONS, then red runs. A test counts once per eviction and once per run,
whatever number of jobs or parameters it failed in. A failed or cancelled job whose log named no
test has a row too, under its failing step, and so does an eviction with no red run. A run can
therefore have both a test's row and a step's row, so the rows do not add up to the evictions.

VERDICTS. Each names the evidence it rests on. Nothing here ever says that a red WAS the pull
request's own change, because nothing this script reads can show it.

  * ``same-commit-passed``: the evicted commit has no red run now, and one of its runs is green
    where its previous attempt concluded red. The same tree failed and passed, so the code alone does
    not settle the result. That attempt's jobs are not read, so no test is named.
  * ``same-head-merged``: the pull request merged later, through the queue, at the head it was queued
    with. The evidence is a later ``merged`` removal at another group commit, a ``pull_request`` CI
    run at the merged head that is older than the queue entry, and no force-push after that entry.
    So its own change does not fail every time. The cause can still be a
    flake, another pull request in the same group, or a fault on ``main`` that has since been fixed.
  * ``unknown``: anything else, with the reason.

THE UNREAD LIST counts and names the gaps this script can see. At least these are in it: a failed
read of a run's jobs, a job's log, or the runs at a commit; a log that reported failures the parser
could not read; a failed pytest step whose log has no summary of one; an eviction with no red run at
its commit, with what its runs said; a pull request that could not be read; a cut-off list; a
removal reason this script does not know, which is in neither part of the rate; and a re-run. Gaps it cannot see are possible:
see KNOWN LIMITS.

KNOWN LIMITS. At least these can still misread:

  * All of ``flake_census.py``'s log-reading limits apply.
  * Runs are chosen by creation time and removals by removal time, so a group at either edge of the
    window can appear in one count and not in the other.
  * Every red run at an evicted commit is credited with the eviction, though a job that is not a
    required context cannot evict. Read the run's workflow and job. Such a red also hides a CI
    re-run that went green, so ``same-commit-passed`` is then not considered.
  * A row in brackets joins every run with that step or gap. "(no failed step recorded)" can join
    unrelated causes, a lost runner among them.
  * Failure text is the one line of pytest's short summary, which may name a symptom.
  * A run that was re-run is read at its latest attempt only. Each such run seen is named as
    UNREAD, but other workflows' runs are seen only at an evicted commit.

USAGE
    python scripts/ci/queue_evictions.py                      # last 7 days
    python scripts/ci/queue_evictions.py --since 14d --json
    python scripts/ci/queue_evictions.py --since 2026-11-26 --until 2026-12-03

EXIT
    0  the report was produced and nothing is in the UNREAD list; see KNOWN LIMITS for what that
       does not show
    3  the report was produced, but something could not be read, or the window held no runs
    2  no report: a query that the whole window rests on failed, or an option was not valid
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol


def _load_census() -> ModuleType:
    """The sibling script, by path: ``scripts/`` is not a package."""
    loaded = sys.modules.get("flake_census")
    if loaded is not None:
        return loaded
    path = Path(__file__).resolve().parent / "flake_census.py"
    spec = importlib.util.spec_from_file_location("flake_census", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["flake_census"] = module
    spec.loader.exec_module(module)
    return module


census: Any = _load_census()

EVICTED = "failed_checks"
MERGED = "merged"
#: The reasons seen over the 14 days to 2026-12-03. GitHub may have others, a timeout for one.
KNOWN_REASONS = frozenset({EVICTED, MERGED, "manual", "merge_conflict"})
#: Run conclusions that are a failure of the run itself. ``cancelled`` is not one.
RED_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure"})
#: How far before the window queue entries are read: an eviction early in the window may have
#: entered the queue before it.
ENTRY_LOOKBACK = "3d"
#: Pull requests per GraphQL page. A page of 100 met repeated HTTP 502 replies on 2026-12-03.
PULLS_PAGE = 40
#: What one failed read can raise: a refused call, a malformed reply, or a call that never ended.
READ_ERRORS = (RuntimeError, ValueError, OSError, subprocess.SubprocessError)

SAME_COMMIT = "same-commit-passed"
SAME_HEAD = "same-head-merged"
UNKNOWN = "unknown"

_PULL_FIELDS = """
fragment PullFields on PullRequest {
  number updatedAt mergedAt headRefOid headRefName
  timelineItems(first: 100, since: $since, itemTypes: [
    ADDED_TO_MERGE_QUEUE_EVENT, REMOVED_FROM_MERGE_QUEUE_EVENT, HEAD_REF_FORCE_PUSHED_EVENT
  ]) {
    pageInfo { hasNextPage }
    nodes {
      __typename
      ... on AddedToMergeQueueEvent { createdAt }
      ... on HeadRefForcePushedEvent { createdAt }
      ... on RemovedFromMergeQueueEvent { createdAt reason beforeCommit { oid } }
    }
  }
}
"""
PULLS_QUERY = (
    _PULL_FIELDS
    + """
query($owner: String!, $name: String!, $since: DateTime!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(first: $first, after: $after, orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { ...PullFields }
    }
  }
}
"""
)
PULL_QUERY = (
    _PULL_FIELDS
    + """
query($owner: String!, $name: String!, $since: DateTime!, $number: Int!) {
  repository(owner: $owner, name: $name) { pullRequest(number: $number) { ...PullFields } }
}
"""
)


def safe(text: object, limit: int = 160) -> str:
    """``text`` as one printable ASCII line. Log text and names from GitHub are untrusted data."""
    line = "".join(c if " " <= c <= "~" else f"\\u{ord(c):04x}" for c in str(text))
    return line if len(line) <= limit else line[: limit - 3] + "..."


@dataclass(frozen=True)
class Removal:
    """One removal from the queue. ``sha`` is the group's commit, or ``""`` where not given."""

    pr: int
    at: str
    reason: str
    sha: str


@dataclass(frozen=True)
class Pull:
    """What the verdicts need from one pull request. Times are GitHub's ``...Z`` strings, which sort."""

    number: int
    updated_at: str
    merged_at: str
    head: str
    branch: str
    added: tuple[str, ...]
    forced: tuple[str, ...]
    removals: tuple[Removal, ...]
    #: True when the timeline had more items than the one page read.
    cut: bool = False


def _text(node: Mapping[str, Any], key: str) -> str:
    value = node[key]
    if not isinstance(value, str) or not value:
        raise TypeError(f"{key} is not text")
    return value


def parse_pull(node: Mapping[str, Any]) -> Pull:
    """One ``pullRequests`` node. A missing field RAISES: a dropped removal would be a wrong count."""
    try:
        number = int(node["number"])
        times: dict[str, list[str]] = {}
        removals = []
        for item in node["timelineItems"]["nodes"]:
            kind, at = _text(item, "__typename"), _text(item, "createdAt")
            times.setdefault(kind, []).append(at)
            if kind == "RemovedFromMergeQueueEvent":
                commit = item["beforeCommit"] or {}
                reason = str(item["reason"] or "(none given)")
                removals.append(Removal(number, at, reason, str(commit.get("oid") or "")))
        return Pull(
            number=number,
            updated_at=_text(node, "updatedAt"),
            merged_at=str(node["mergedAt"] or ""),
            head=_text(node, "headRefOid"),
            branch=_text(node, "headRefName"),
            added=tuple(times.get("AddedToMergeQueueEvent", ())),
            forced=tuple(times.get("HeadRefForcePushedEvent", ())),
            removals=tuple(removals),
            cut=bool(node["timelineItems"]["pageInfo"]["hasNextPage"]),
        )
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"malformed pull request in the GraphQL reply: {exc!r}") from exc


class Source(Protocol):
    """What this script needs from GitHub. The live one is :class:`QueueGh`; tests supply a fake."""

    def runs(
        self, event: str, since: str, until: str | None = None
    ) -> tuple[list[dict[str, object]], int]: ...
    def jobs(self, run_id: int) -> list[dict[str, object]]: ...
    def log(self, job_id: int) -> str | None: ...
    def pulls(self, since: str) -> list[Pull]: ...
    def pull(self, number: int, since: str) -> Pull: ...
    def runs_at(
        self, sha: str, event: str, workflow: str | None = None
    ) -> list[dict[str, object]]: ...
    def attempt(self, run_id: int, number: int) -> Mapping[str, object]: ...


class QueueGh(census.Gh):  # type: ignore[misc]  # loaded by path, so Gh is Any
    """The live source: the census's reader, plus the pull request timeline and runs by commit."""

    def __init__(self, repo: str | None) -> None:
        super().__init__(repo)
        # gh fills the placeholders in from the current repository, but only in a ``-F`` field, and
        # ``-F`` would also turn an all-digit name into a number.
        owner, name = (repo or "{owner}/{repo}").split("/", 1)
        flag = "-f" if repo else "-F"
        self._repository = [flag, f"owner={owner}", flag, f"name={name}"]

    def _graphql(self, query: str, field_name: str, args: Sequence[str]) -> Mapping[str, Any]:
        call = ["graphql", "-f", f"query={query}", *self._repository, *args]
        reply = json.loads(self._gh(call, f"graphql {field_name}"))
        try:
            found = reply["data"]["repository"][field_name]
        except (KeyError, TypeError) as exc:
            raise RuntimeError(f"malformed {field_name} reply: {exc!r}") from exc
        if not isinstance(found, dict):
            raise RuntimeError(f"malformed {field_name} reply: not an object")
        return found

    def _pulls_page(self, since: str, after: str | None) -> tuple[list[Pull], str | None]:
        """One page, and the cursor of the next one, or None where this is the last."""
        args = ["-F", f"first={PULLS_PAGE}", "-f", f"since={since}"]
        page = self._graphql(
            PULLS_QUERY, "pullRequests", args + (["-f", f"after={after}"] if after else [])
        )
        try:
            pulls = [parse_pull(node) for node in page["nodes"]]
            more = _text(page["pageInfo"], "endCursor") if page["pageInfo"]["hasNextPage"] else None
            if more and not pulls:
                raise TypeError("an empty page that is not the last")
        except (KeyError, TypeError) as exc:
            raise RuntimeError(f"malformed pullRequests reply: {exc!r}") from exc
        return pulls, more

    def pull(self, number: int, since: str) -> Pull:
        args = ["-F", f"number={number}", "-f", f"since={since}"]
        return parse_pull(self._graphql(PULL_QUERY, "pullRequest", args))

    def pulls(self, since: str) -> list[Pull]:
        """Every pull request updated since ``since``, with its queue events since then.

        Read newest-first. A pull request updated WHILE the pages are read moves to the front and
        would be missed, so the front is read again, back to where the first pass began.
        """
        found: dict[int, Pull] = {}
        stop, newest = since, ""
        for _ in range(2):
            after: str | None = None
            while True:
                page, after = self._pulls_page(since, after)
                found |= {pull.number: pull for pull in page}
                newest = newest or max((pull.updated_at for pull in page), default="")
                if after is None or page[-1].updated_at < stop:
                    break
            stop = newest or since
        return list(found.values())

    def runs_at(self, sha: str, event: str, workflow: str | None = None) -> list[dict[str, object]]:
        scope = f"workflows/{workflow}/" if workflow else ""
        path = (
            f"repos/{self.slug}/actions/{scope}runs?event={event}&head_sha={sha}"
            f"&per_page={census.PAGE}"
        )
        runs, total = census._page(self._call(path), "workflow_runs", path)
        if total > len(runs):
            raise RuntimeError(f"{path}: read {len(runs)} of {total} runs")
        return list(runs)

    def attempt(self, run_id: int, number: int) -> Mapping[str, object]:
        path = f"repos/{self.slug}/actions/runs/{run_id}/attempts/{number}"
        reply = self._call(path)
        if not isinstance(reply, dict):
            raise RuntimeError(f"malformed reply from {path}: not an object")
        return reply


@dataclass(frozen=True)
class JobFailure:
    """One blamed job of one red run. ``tests`` is empty where its log named none."""

    job: str
    step: str
    tests: tuple[str, ...]
    messages: Mapping[str, str]


@dataclass
class RedRun:
    """One red run, or one eviction for which no red run was found (then ``url`` is empty)."""

    sha: str
    url: str
    workflow: str
    pr: int | None
    at: str
    #: GitHub's reasons for removing this group's pull request; empty when it was not removed.
    reasons: tuple[str, ...]
    jobs: list[JobFailure] = field(default_factory=list)
    #: Why nothing was read, when ``jobs`` is empty.
    gap: str = ""
    verdict: str = UNKNOWN
    evidence: str = ""

    @property
    def evicted(self) -> bool:
        return EVICTED in self.reasons

    @property
    def eviction(self) -> str:
        """What tells one eviction from another: its commit, or its time where none was given."""
        return self.sha or f"PR {self.pr} at {self.at}"

    def keys(self) -> dict[str, str]:
        """This run's ranking keys, each with one failure message: tests by their base id, else the
        failing step, else why nothing was read."""
        found: dict[str, str] = {}
        for job in self.jobs:
            for node in job.tests:
                base = census.group_key(node)[0]
                found[base] = found.get(base) or job.messages.get(node, "")
            if not job.tests:
                # By step alone, as the census keys it: one broken install in four legs is one cause.
                found.setdefault(f"[no test id] {job.step}", "")
        return found or {f"[{self.gap}]": ""}


@dataclass
class Row:
    """One key's evictions and red runs in the window."""

    key: str
    evictions: set[str] = field(default_factory=set)
    verdicts: Counter[str] = field(default_factory=Counter)
    message: str = ""
    #: One per red run: a run's keys are distinct, so none is added twice.
    urls: list[str] = field(default_factory=list)


@dataclass
class Report:
    since: str
    until: str
    #: CI ``merge_group`` runs by conclusion, or by status while unfinished.
    runs: Counter[str]
    removals: Counter[str]
    evicted_prs: int
    reds: list[RedRun]
    unread: list[str]

    @property
    def failed_runs(self) -> int:
        return sum(self.runs[c] for c in RED_CONCLUSIONS)

    @property
    def failed_run_rate(self) -> Rate:
        return Rate(self.failed_runs, self.failed_runs + self.runs["success"])

    @property
    def eviction_rate(self) -> Rate:
        evicted = self.removals[EVICTED]
        return Rate(evicted, evicted + self.removals[MERGED])

    @property
    def incomplete(self) -> bool:
        return bool(self.unread) or not self.runs

    def rows(self) -> list[Row]:
        rows: dict[str, Row] = {}
        for red in self.reds:
            for key, message in red.keys().items():
                row = rows.setdefault(key, Row(key))
                if red.evicted and red.eviction not in row.evictions:
                    row.evictions.add(red.eviction)
                    row.verdicts[red.verdict] += 1
                if red.url:
                    row.urls.append(red.url)
                row.message = row.message or message
        return sorted(rows.values(), key=lambda r: (-len(r.evictions), -len(r.urls), r.key))


@dataclass(frozen=True)
class Rate:
    """``part`` of ``whole``; a rate is never shown without its denominator."""

    part: int
    whole: int

    @property
    def value(self) -> float | None:
        return self.part / self.whole if self.whole else None

    def __str__(self) -> str:
        shown = "n/a" if self.value is None else f"{self.value:.1%}"
        return f"{self.part}/{self.whole} = {shown}"

    def as_json(self) -> dict[str, float | None]:
        return {"part": self.part, "whole": self.whole, "rate": self.value}


class _Reader:
    """Reads one window. ``unread`` names everything it could not read."""

    def __init__(self, source: Source) -> None:
        self.source = source
        self.unread: list[str] = []
        #: When each pull request's merged head was first seen by CI, read once each.
        self._head_seen: dict[int, tuple[str, str]] = {}

    def red_run(self, run: Mapping[str, object], reasons: tuple[str, ...]) -> RedRun:
        queued = census._queue_ref(run)
        url = str(run.get("html_url") or f"run {run.get('id')}")
        red = RedRun(
            sha=str(run.get("head_sha") or ""),
            url=url,
            workflow=str(run.get("path") or census.WORKFLOW).rsplit("/", 1)[-1],
            pr=int(queued.group("pr")) if queued else None,
            at=str(run.get("created_at") or ""),
            reasons=reasons,
        )
        if red.pr is None:
            self.unread.append(f"{url}: its queue ref does not name a pull request")
        raw_id = run.get("id")
        try:
            if not isinstance(raw_id, int):
                raise RuntimeError("the run has no usable id")
            # The census blames failed and cancelled jobs. A timed-out job is a failed one here,
            # because this script reads timed-out runs and the census does not.
            blamed = census.blamed_jobs(
                {**job, "conclusion": "failure"} if job.get("conclusion") == "timed_out" else job
                for job in self.source.jobs(raw_id)
            )
        except READ_ERRORS as exc:
            self.unread.append(f"{url}: jobs unreadable ({exc})")
            red.gap = "jobs unreadable"
            return red
        red.jobs = [self._job(url, job) for job in blamed]
        if not red.jobs:
            self.unread.append(f"{url}: a red run with no failed job")
            red.gap = "red run with no failed job"
        return red

    def _job(self, url: str, job: Mapping[str, object]) -> JobFailure:
        name, raw_id = str(job.get("name") or "(unnamed job)"), job.get("id")
        step = census.first_failed_step(job)
        log = self.source.log(raw_id) if isinstance(raw_id, int) else None
        if not log:
            self.unread.append(f"{url}: log of job {name!r} unreadable or empty")
            return JobFailure(name, f"{step} (log unreadable)", (), {})
        parsed = census.parse_log(log)
        if parsed.reported and not parsed.ids:
            self.unread.append(f"{url}: job {name!r} reported failures the parser could not read")
        elif not parsed.ids and step.endswith(census._PYTEST_STEP_SUFFIX):
            self.unread.append(f"{url}: job {name!r} ended its pytest step with no failure summary")
        if job.get("conclusion") == "cancelled":
            step += " (job cancelled)"
        return JobFailure(name, step, parsed.ids, parsed.messages)

    def _first_seen(self, pull: Pull) -> tuple[str, str]:
        """``(when CI first ran on the merged head, "")``, or ``("", why that is not known)``."""
        if pull.number not in self._head_seen:
            self._head_seen[pull.number] = self._read_first_seen(pull)
        return self._head_seen[pull.number]

    def _read_first_seen(self, pull: Pull) -> tuple[str, str]:
        try:
            runs = self.source.runs_at(pull.head, "pull_request", census.WORKFLOW)
        except READ_ERRORS as exc:
            self.unread.append(f"PR {pull.number}: CI runs at its merged head unreadable ({exc})")
            return "", "the CI runs at the merged head could not be read"
        seen = [str(r.get("created_at") or "") for r in runs if r.get("head_branch") == pull.branch]
        # A run with no time gives "", which reads as not known rather than as the earliest.
        if not seen or not min(seen):
            return "", f"no CI run was found at PR {pull.number}'s merged head"
        return min(seen), ""

    def no_red_run(self, removal: Removal, at_commit: list[dict[str, object]]) -> RedRun:
        """The entry for an eviction whose commit has no red run."""
        said = ", ".join(
            f"{str(r.get('path')).rsplit('/', 1)[-1]} {r.get('conclusion') or r.get('status')}"
            for r in at_commit
        )
        self.unread.append(
            f"PR {removal.pr} evicted {removal.at}: no red run at {removal.sha} ({said or 'no runs'})"
        )
        entry = RedRun(removal.sha, "", "", removal.pr, removal.at, (EVICTED,))
        entry.gap = "evicted, no red run at its commit"
        for run in at_commit:
            run_id, attempt = run.get("id"), run.get("run_attempt")
            if run.get("conclusion") != "success" or not _rerun(run):
                continue
            if not isinstance(run_id, int) or not isinstance(attempt, int):
                continue
            try:
                before = self.source.attempt(run_id, attempt - 1).get("conclusion")
            except READ_ERRORS as exc:
                self.unread.append(
                    f"{run.get('html_url')}: attempt {attempt - 1} unreadable ({exc})"
                )
                continue
            if before in RED_CONCLUSIONS:
                entry.verdict = SAME_COMMIT
                entry.evidence = (
                    f"{run.get('html_url')} attempt {attempt - 1} was {before} and attempt "
                    f"{attempt} was success on that commit"
                )
                break
        return entry

    def verdict(self, pull: Pull | None, sha: str, built_at: str) -> tuple[str, str]:
        """``(verdict, evidence)`` for the group commit ``sha``, built at ``built_at``. See the module
        docstring."""
        if pull is None:
            return UNKNOWN, "the pull request's timeline was not read"
        if not pull.merged_at:
            return UNKNOWN, f"PR {pull.number} has not merged"
        # A merge by this same group, or past the queue, shows no group passing with this change.
        if not any(
            r.reason == MERGED and r.at > built_at and r.sha not in ("", sha) for r in pull.removals
        ):
            return UNKNOWN, f"PR {pull.number} was not seen to merge through another queue group"
        if pull.cut:
            return UNKNOWN, f"PR {pull.number}'s queue timeline was cut off"
        entered = max((at for at in pull.added if at <= built_at), default="")
        if not entered:
            return UNKNOWN, f"no queue entry was read for PR {pull.number}"
        if any(at > entered for at in pull.forced):
            return UNKNOWN, f"PR {pull.number} was force-pushed after it entered the queue"
        first_seen, unknown = self._first_seen(pull)
        if not first_seen:
            return UNKNOWN, unknown
        if first_seen > entered:
            return UNKNOWN, f"PR {pull.number} merged at a head newer than the one that failed"
        return SAME_HEAD, f"PR {pull.number} merged {pull.merged_at} at the head it was queued with"


def read_window(source: Source, since: str, until: str) -> Report:
    """Read the window. A failure of either list the counts rest on propagates."""
    reader = _Reader(source)
    runs, total = source.runs("merge_group", since, until)
    if total > len(runs):
        reader.unread.append(f"CI runs: {len(runs)} of {total} were kept; narrow the window")
    entries_since = census.parse_since(ENTRY_LOOKBACK, datetime.fromisoformat(since))
    pulls = {p.number: p for p in source.pulls(entries_since)}
    queued = (census._queue_ref(run) for run in runs)
    for number in sorted({int(ref.group("pr")) for ref in queued if ref} - pulls.keys()):
        try:
            pulls[number] = source.pull(number, entries_since)
        except READ_ERRORS as exc:
            reader.unread.append(f"PR {number}: queue timeline unreadable ({exc})")
    reader.unread += [
        f"PR {p.number}: its queue timeline was cut off" for p in pulls.values() if p.cut
    ]
    removals = [r for p in pulls.values() for r in p.removals if since <= r.at <= until]
    if not removals and any(r.get("conclusion") == "success" for r in runs):
        reader.unread.append(
            "no removal was found, yet queue runs succeeded; is the event readable?"
        )
    reader.unread += [
        f"PR {r.pr} removed {r.at} for {r.reason!r}, which this script does not know"
        for r in removals
        if r.reason not in KNOWN_REASONS
    ]
    reasons: dict[str, tuple[str, ...]] = {}
    for removal in (r for r in removals if r.sha):
        reasons[removal.sha] = (*reasons.get(removal.sha, ()), removal.reason)

    red_runs = {str(r.get("id")): r for r in runs if r.get("conclusion") in RED_CONCLUSIONS}
    unexplained: list[RedRun] = []
    reruns = {str(r.get("html_url")) for r in runs if _rerun(r)}
    for removal in removals:
        if removal.reason != EVICTED:
            continue
        try:
            if not removal.sha:
                raise RuntimeError("the removal names no commit")
            at_commit = source.runs_at(removal.sha, "merge_group")
        except READ_ERRORS as exc:
            reader.unread.append(f"PR {removal.pr} evicted {removal.at}: runs unreadable ({exc})")
            if not any(r.get("head_sha") == removal.sha for r in red_runs.values()):
                entry = RedRun(removal.sha, "", "", removal.pr, removal.at, (EVICTED,))
                entry.gap = "evicted, runs unreadable"
                unexplained.append(entry)
            continue
        reruns |= {str(r.get("html_url")) for r in at_commit if _rerun(r)}
        red_here = [r for r in at_commit if r.get("conclusion") in RED_CONCLUSIONS]
        red_runs |= {str(r.get("id")): r for r in red_here}
        if not red_here:
            unexplained.append(reader.no_red_run(removal, at_commit))
    reader.unread += [f"{url}: re-run; earlier attempts were not read" for url in sorted(reruns)]

    reds = [reader.red_run(r, reasons.get(str(r.get("head_sha")), ())) for r in red_runs.values()]
    reds += unexplained
    for red in reds:
        if red.verdict == UNKNOWN:
            pull = pulls.get(red.pr) if red.pr is not None else None
            red.verdict, red.evidence = reader.verdict(pull, red.sha, red.at)
    return Report(
        since=since,
        until=until,
        runs=Counter(str(r.get("conclusion") or r.get("status") or "unknown") for r in runs),
        removals=Counter(r.reason for r in removals),
        evicted_prs=len({r.pr for r in removals if r.reason == EVICTED}),
        reds=sorted(reds, key=lambda r: r.at),
        unread=reader.unread,
    )


def _rerun(run: Mapping[str, object]) -> bool:
    attempt = run.get("run_attempt")
    return isinstance(attempt, int) and attempt > 1


def _counts(counter: Mapping[str, int]) -> str:
    return ", ".join(f"{safe(k)} {n}" for k, n in sorted(counter.items())) or "none"


def eviction_verdicts(report: Report) -> Counter[str]:
    """Evictions by verdict, each evicted commit once, whatever number of its runs were red."""
    return Counter({r.eviction: r.verdict for r in report.reds if r.evicted}.values())


def summary(report: Report) -> dict[str, object]:
    """The window's counts, in the shape both outputs print."""
    return {
        "ci_merge_group_runs": sum(report.runs.values()),
        "runs_by_conclusion": dict(report.runs),
        "failed_run_rate": report.failed_run_rate.as_json(),
        "removals_by_reason": dict(report.removals),
        "evictions": report.removals[EVICTED],
        "evicted_pull_requests": report.evicted_prs,
        "eviction_rate": report.eviction_rate.as_json(),
        "red_runs_read": sum(bool(r.url) for r in report.reds),
        "red_runs_not_evicted": sum(bool(r.url) and not r.evicted for r in report.reds),
        "evictions_by_verdict": dict(eviction_verdicts(report)),
        "unread": len(report.unread),
    }


def _red_json(red: RedRun) -> dict[str, object]:
    """One entry. ``at`` is the run's creation time, or the removal's where there is no red run."""
    return {
        "url": red.url,
        "sha": red.sha,
        "workflow": red.workflow,
        "pr": red.pr,
        "at": red.at,
        "removal_reasons": list(red.reasons),
        "verdict": red.verdict,
        "evidence": red.evidence,
        "gap": red.gap,
        "jobs": [
            {"job": j.job, "step": j.step, "tests": list(j.tests), "messages": dict(j.messages)}
            for j in red.jobs
        ],
    }


def as_json(report: Report) -> dict[str, object]:
    return {
        "since": report.since,
        "until": report.until,
        "summary": summary(report),
        "incomplete": report.incomplete,
        "unread": report.unread,
        "red_runs": [_red_json(r) for r in report.reds if r.url],
        "evictions_with_no_red_run": [_red_json(r) for r in report.reds if not r.url],
        "ranking": [
            {
                "key": row.key,
                "evictions": len(row.evictions),
                "red_runs": len(row.urls),
                "eviction_verdicts": dict(row.verdicts),
                "message": row.message,
                "urls": row.urls,
            }
            for row in report.rows()
        ],
    }


def render(report: Report, limit: int) -> str:
    s = summary(report)
    lines = [
        f"queue evictions: {report.since} to {report.until}",
        f"CI merge-group runs: {s['ci_merge_group_runs']} ({_counts(report.runs)}); failed-run rate "
        f"{report.failed_run_rate} of failed + succeeded",
        f"queue removals by reason: {_counts(report.removals)}",
        f"evictions ({EVICTED}): {s['evictions']} of {report.evicted_prs} pull request(s); eviction "
        f"rate {report.eviction_rate} of evicted + merged removals",
        f"evictions by verdict: {_counts(eviction_verdicts(report))}",
        f"red runs read: {s['red_runs_read']}, of which {s['red_runs_not_evicted']} belong to a "
        f"group not removed for {EVICTED}",
    ]
    if report.incomplete:
        lines.append(f"INCOMPLETE: {len(report.unread)} item(s) could not be read:")
        lines += [f"  UNREAD {safe(item, 300)}" for item in report.unread]
        if not report.runs:
            lines.append("  no CI merge-group runs were found in the window")
    lines += ["", "RED RUNS, oldest first"]
    for red in report.reds:
        pr = f"PR {red.pr}" if red.pr is not None else "PR ?"
        removed = ", ".join(red.reasons) or "not removed"
        lines.append(
            f"{safe(red.at)} {pr} [{safe(removed)}] {safe(red.url or red.gap)} {safe(red.workflow)}"
        )
        lines.append(f"    verdict {red.verdict}: {safe(red.evidence, 300)}")
        for job in red.jobs:
            lines.append(f"    job {safe(job.job)} | step {safe(job.step)}")
            lines += [f"        {safe(node, 300)}" for node in job.tests]
    rows = report.rows()
    lines += ["", "RANKING, by evictions then red runs", "evictions  red runs  key"]
    for row in rows[:limit]:
        lines.append(f"{len(row.evictions):>9}  {len(row.urls):>8}  {safe(row.key, 300)}")
        lines.append(f"    verdicts: {_counts(row.verdicts)}")
        if row.message:
            lines.append(f"    message: {safe(row.message)}")
        lines += [f"    {safe(url)}" for url in row.urls]
    if len(rows) > limit:
        lines.append(f"... {len(rows) - limit} more row(s); --limit or --json for all")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None, source: Source | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument("--since", default="7d", help="7d, 36h, or an ISO date (default 7d)")
    parser.add_argument(
        "--until", default="0h", help="same forms as --since (default, and latest, now)"
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--limit", type=census._non_negative, default=25, help="ranking rows to print (default 25)"
    )
    args = parser.parse_args(argv)
    if args.repo is not None and args.repo.count("/") != 1:
        parser.error(f"--repo {args.repo!r} is not owner/name")
    now = datetime.now(UTC)
    try:
        since, until = census.parse_since(args.since, now), census.parse_since(args.until, now)
    except (ValueError, OverflowError):
        parser.error("--since and --until each take <n>d, <n>h or an ISO date")
    # The report names its window, so it must not claim time that has not happened yet.
    until = min(until, census.parse_since("0h", now))
    if since >= until:
        parser.error(f"--since {since} is not before --until {until}")
    try:
        report = read_window(source or QueueGh(args.repo), since, until)
    except READ_ERRORS as exc:
        # Fail closed: part of a window must not print as the whole window.
        print(f"queue evictions: a query failed ({exc!r}); no report.", file=sys.stderr)
        return 2
    print(json.dumps(as_json(report), indent=2) if args.json else render(report, args.limit))
    return 3 if report.incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
