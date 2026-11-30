#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Count which tests redden ``ci.yml`` runs on ``main`` and in the merge queue (BACKLOG #4773).

#4773 asks for the merge-queue flake RATE to be measured before any one test is fixed, and its
2026-11-25 re-score records that no instrument counted it. This is that instrument. It only
REPORTS: it never edits ``tests/timing_quarantine.txt``, a label, or anything remote.

WHAT IT READS. The ``CI`` workflow (``ci.yml``) runs created in the window (default 7 days,
``--since``) on three events: ``push`` to ``main``, ``schedule`` and ``merge_group``. Each event is
queried separately, because the runs API caps a ``created`` query at 1000 results and the merge
queue alone can come near that in a week; a query that reports more than it returned is printed as
TRUNCATED rather than read as complete.

FOR EACH FAILED RUN, each failed job that is not a roll-up (``report_ci_red._ROLLUP_JOBS``; ``CI
gate`` fails in every red run and names no test) has its log read for pytest's ``FAILED <node id>``
and ``ERROR <node id>`` summary lines, and for xdist's ``crashed while running '<node id>'``. The log
is the job's own record, so a failure is tied to the job that ran it. ``ci.yml`` also uploads junit
artifacts, but their names carry the shard and runner, not the job name, so tying one to a job would
take a name heuristic; and a step killed by its timeout writes no junit at all.

A FAILED JOB WITH NO TEST ID IS REPORTED, NOT DROPPED. It is keyed by its first failing step, for
example a step-margin watchdog (``report_ci_red._TIMING_STEP_PREFIXES``) or an IDE build, so a red
that no test explains still counts toward the rate. A job whose log could not be read is keyed the
same way and says so.

THE ATTRIBUTION RULE, printed with every report. A failure is TOUCHED when the failing test's own
file is among the files the run's change touched, and UNTOUCHED otherwise. Code the test covers is
not considered. The run's change is:

  * ``push`` and ``schedule``: the files of the run's head commit (for a push to ``main``, the merged
    squash commit). A ``schedule`` run changes nothing, so it reads untouched unless its head commit
    touched the file.
  * ``merge_group``: the files of ``<base>...<head>`` from the compare API, where ``<base>`` is the
    branch named in the ``gh-readonly-queue/<base>/pr-<N>-<sha>`` ref. That covers the queued pull
    request and any queued ahead of it that have not landed. It is read at query time against the
    base's CURRENT tip, so a pull request queued ahead that has since landed is not counted.

  Where the change's file list could not be read, the failure is counted as touched, so a failed
  lookup can never make a test look like a flake.

A CANDIDATE is a test that failed UNTOUCHED on at least two distinct changes in the window: two pull
requests for ``merge_group``, two head commits otherwise. That is the selection rule
``tests/timing_quarantine.txt`` states. Being a candidate is a fact to read, not an action: entering
the quarantine takes an owner ruling, which this script cannot give.

THE RATE. ``failed / (succeeded + failed)``, over the window's completed runs. A cancelled run is
counted and printed but not in the denominator: a merge-queue ejection cancels its siblings, so a
cancelled run is not a pass or a fail of its own.

USAGE
    python scripts/ci/flake_census.py                     # last 7 days, gh's auth and current repo
    python scripts/ci/flake_census.py --since 3d --repo owner/name
    python scripts/ci/flake_census.py --since 2026-11-25 --json

EXIT
    0  the report was produced, whatever it found
    2  a query failed; nothing is printed as though it were the whole window
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

sys.path.insert(0, str(Path(__file__).resolve().parent))
from report_ci_red import _RED, _fetch_jobs, _is_rollup  # noqa: E402

_REPO_ROOT = Path(__file__).resolve().parents[2]
_QUARANTINE_READER = _REPO_ROOT / "tests" / "_timing_quarantine.py"
_QUARANTINE_FILE = _REPO_ROOT / "tests" / "timing_quarantine.txt"

#: The workflow file this census reads, and the events it counts.
WORKFLOW = "ci.yml"
EVENTS: tuple[str, ...] = ("push", "schedule", "merge_group")
#: ``push`` runs are counted only on this branch; a push elsewhere is not a merge.
PUSH_BRANCH = "main"
#: The runs API returns at most this many results for one ``created`` query.
API_RESULT_CAP = 1000
PAGE = 100

ATTRIBUTION_RULE = (
    "touched = the failing test's own file is in the run's change (push/schedule: the head "
    "commit's files; merge_group: <base>...<head>, read now); covered code is not considered; "
    "an unreadable change counts as touched"
)
CANDIDATE_RULE = (
    "candidate = failed untouched on >= 2 distinct changes in the window (a PR's queue run and "
    "its merged commit's run are one change)"
)

#: pytest's short summary lines, and xdist's line for a worker that died mid-test. Each log line is
#: prefixed with a timestamp by Actions, and may carry ANSI colour codes.
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SUMMARY = re.compile(r"(?:^|\s)(?:FAILED|ERROR) (?P<node>\S+\.py::.+?)(?: - .*)?$")
_CRASHED = re.compile(r"crashed while running '(?P<node>\S+\.py::[^']+)'")
_SQUASH_SUBJECT = re.compile(r"\(#(?P<pr>\d+)\)\s*\Z")
_MERGE_QUEUE_BASE = re.compile(r"\Agh-readonly-queue/(?P<base>.+)/pr-(?P<pr>\d+)-[0-9a-f]+\Z")


def parse_failed_ids(log: str) -> list[str]:
    """The failing node ids in a job log, in first-seen order, each once.

    Once per job, because ``scripts/ci/retry-native-crash.sh`` can run the suite twice in one step
    and a test that failed in both passes is still one failure of that job.
    """
    seen: dict[str, None] = {}
    for raw in log.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        found = _SUMMARY.search(line) or _CRASHED.search(line)
        if found:
            seen.setdefault(found.group("node").strip(), None)
    return list(seen)


def group_key(node_id: str) -> tuple[str, str]:
    """``(node id without parameter suffix, the suffix)``; the suffix is ``""`` when there is none."""
    base, bracket, rest = node_id.partition("[")
    return base, (bracket + rest if bracket else "")


def file_of(node_id: str) -> str:
    return node_id.split("::", 1)[0]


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


def _queue_ref(run: Mapping[str, object]) -> re.Match[str] | None:
    """The parsed ``gh-readonly-queue/<base>/pr-<N>-<sha>`` ref, for a ``merge_group`` run only."""
    if str(run.get("event") or "") != "merge_group":
        return None
    return _MERGE_QUEUE_BASE.match(str(run.get("head_branch") or ""))


def failed_legs(jobs: Iterable[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """The failed jobs that are not a roll-up: the only jobs this census reads or reports."""
    return [
        job
        for job in jobs
        if str(job.get("conclusion") or "").lower() == _RED
        and not _is_rollup(str(job.get("name") or ""))
    ]


def change_of(run: Mapping[str, object]) -> str:
    """The distinct-change unit a run counts under.

    ``PR <n>`` for a ``merge_group`` run (from its queue ref) and for a ``push`` run whose head
    commit's subject ends in GitHub's squash suffix ``(#<n>)``, so a pull request's queue run and
    its merged commit's run on ``main`` count as ONE change, not two. Otherwise a short head SHA.
    """
    queued = _queue_ref(run)
    if queued:
        return f"PR {queued.group('pr')}"
    if str(run.get("event") or "") == "push":
        head = run.get("head_commit")
        message = str(head.get("message") or "") if isinstance(head, dict) else ""
        squash = _SQUASH_SUBJECT.search(message.partition("\n")[0])
        if squash:
            return f"PR {squash.group('pr')}"
    return str(run.get("head_sha") or "")[:10] or f"run {run.get('id')}"


def first_failed_step(job: Mapping[str, object]) -> str:
    steps = job.get("steps")
    for step in steps if isinstance(steps, list) else []:
        if isinstance(step, dict) and str(step.get("conclusion") or "").lower() == _RED:
            return str(step.get("name") or "") or "(unnamed step)"
    return "(no failed step recorded)"


def _failure(
    run: Mapping[str, object], job: str, key: str, param: str, touched: bool, has_test_id: bool
) -> Failure:
    return Failure(
        key=key,
        param=param,
        event=str(run.get("event") or ""),
        change=change_of(run),
        job=job,
        created_at=str(run.get("created_at") or ""),
        touched=touched,
        has_test_id=has_test_id,
    )


def failures_for_run(
    run: Mapping[str, object],
    jobs: Iterable[Mapping[str, object]],
    logs: Mapping[int, str | None],
    changed: frozenset[str] | None,
) -> list[Failure]:
    """Every failure one run holds: one per (job, test), or one per job with no test id.

    ``logs`` maps a job id to its text, or to ``None`` when the log could not be read. ``changed``
    is the run's change as a file set, or ``None`` when it could not be read; then every failure
    counts as touched (see the module docstring).
    """
    found: list[Failure] = []
    for job in failed_legs(jobs):
        name = str(job.get("name") or "")
        raw_id = job.get("id")
        log = logs.get(raw_id) if isinstance(raw_id, int) else None
        ids = parse_failed_ids(log) if log else []
        if not ids:
            step = first_failed_step(job)
            if log is None:
                step += " (log unreadable)"
            found.append(_failure(run, name, f"[no test id] {step}", "", False, False))
            continue
        for node in ids:
            key, param = group_key(node)
            touched = changed is None or file_of(node) in changed
            found.append(_failure(run, name, key, param, touched, True))
    return found


@dataclass
class Row:
    """The window's failures for one key."""

    key: str
    failures: int = 0
    untouched: int = 0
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
    """One row per key, sorted by untouched failures, then failures, then key."""
    rows: dict[str, Row] = {}
    for f in failures:
        row = rows.setdefault(f.key, Row(key=f.key, has_test_id=f.has_test_id))
        row.failures += 1
        row.changes.add(f.change)
        if not f.touched:
            row.untouched += 1
            row.untouched_changes.add(f.change)
        row.legs.add(f.job)
        row.events.add(f.event)
        if f.param:
            row.params.add(f.param)
        if f.created_at and (not row.first_seen or f.created_at < row.first_seen):
            row.first_seen = f.created_at
        if f.created_at > row.last_seen:
            row.last_seen = f.created_at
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

    def add(self, run: Mapping[str, object]) -> None:
        event = str(run.get("event") or "")
        conclusion = str(run.get("conclusion") or "").lower()
        self.total[event] = self.total.get(event, 0) + 1
        bucket = {_RED: self.failed, "success": self.succeeded, "cancelled": self.cancelled}
        if conclusion in bucket:
            target = bucket[conclusion]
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
    spec = importlib.util.spec_from_file_location("_timing_quarantine", _QUARANTINE_READER)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {_QUARANTINE_READER}")
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up in sys.modules while the module is still executing.
    sys.modules.setdefault(spec.name, module)
    try:
        spec.loader.exec_module(module)
    except ModuleNotFoundError as exc:
        if exc.name != "pytest":
            raise
        text = _QUARANTINE_FILE.read_text(encoding="utf-8")
        return frozenset(
            line.split()[0]
            for line in (raw.strip() for raw in text.splitlines())
            if line and not line.startswith("#")
        )
    ids: frozenset[str] = module.node_ids()
    return ids


class Source(Protocol):
    """What the census needs from GitHub. The live one is :class:`Gh`; tests supply a fake."""

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]: ...
    def jobs(self, run_id: int) -> list[dict[str, object]]: ...
    def log(self, job_id: int) -> str | None: ...
    def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None: ...


class Gh:
    """The live source, through the ``gh`` CLI and its auth."""

    def __init__(self, repo: str | None) -> None:
        self.repo = repo
        self.slug = repo or ":owner/:repo"
        # Runs share head commits (a schedule run and the push before it, a re-run), so one
        # commit or compare payload is fetched once per census.
        self._files: dict[str, frozenset[str] | None] = {}

    def _call(self, path: str, *, raw: bool = False) -> object:
        cmd = ["gh", "api", path]
        if raw:
            # A job log carries ANSI colour codes, which gh refuses to print without this flag.
            cmd.insert(2, "--allow-escape-sequences")
        # Fixed argv, no shell; the only variable part is the operator-supplied --repo.
        out = subprocess.run(  # noqa: S603  # nosec B603
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180
        )
        if out.returncode != 0:
            raise RuntimeError(
                f"gh api {path} failed ({out.returncode}): {out.stderr.strip()[:300]}"
            )
        return out.stdout if raw else json.loads(out.stdout)

    def runs(self, event: str, since: str) -> tuple[list[dict[str, object]], int]:
        found: list[dict[str, object]] = []
        total = 0
        branch = f"&branch={PUSH_BRANCH}" if event == "push" else ""
        for page in range(1, API_RESULT_CAP // PAGE + 1):
            payload = self._call(
                f"repos/{self.slug}/actions/workflows/{WORKFLOW}/runs?event={event}{branch}"
                f"&created=%3E%3D{since}&per_page={PAGE}&page={page}"
            )
            if not isinstance(payload, dict):
                break
            total = int(payload.get("total_count") or 0)
            batch = payload.get("workflow_runs")
            runs = [r for r in batch if isinstance(r, dict)] if isinstance(batch, list) else []
            found += runs
            if len(runs) < PAGE or len(found) >= total:
                break
        return found, total

    def jobs(self, run_id: int) -> list[dict[str, object]]:
        return _fetch_jobs(self.repo, run_id)

    def log(self, job_id: int) -> str | None:
        try:
            text = self._call(f"repos/{self.slug}/actions/jobs/{job_id}/logs", raw=True)
        except RuntimeError:
            # An expired or deleted log. The job is still reported, keyed by its step.
            return None
        return text if isinstance(text, str) else None

    def changed_files(self, run: Mapping[str, object]) -> frozenset[str] | None:
        head = str(run.get("head_sha") or "")
        if not head:
            return None
        queued = _queue_ref(run)
        if queued:
            path = f"repos/{self.slug}/compare/{queued.group('base')}...{head}"
        else:
            path = f"repos/{self.slug}/commits/{head}"
        if path not in self._files:
            self._files[path] = self._read_files(path)
        return self._files[path]

    def _read_files(self, path: str) -> frozenset[str] | None:
        try:
            payload = self._call(path)
        except RuntimeError:
            return None
        files = payload.get("files") if isinstance(payload, dict) else None
        if not isinstance(files, list):
            return None
        return frozenset(str(f.get("filename")) for f in files if isinstance(f, dict))


@dataclass
class Census:
    since: str
    counts: Counts
    rows: list[Row]
    truncated: dict[str, tuple[int, int]]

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
                "failure_rate": self.counts.rate,
            },
            "truncated": {k: {"returned": a, "total": b} for k, (a, b) in self.truncated.items()},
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
            if str(run.get("conclusion") or "").lower() != _RED:
                continue
            raw_id = run.get("id")
            if not isinstance(raw_id, int):
                continue
            jobs: Sequence[Mapping[str, object]] = source.jobs(raw_id)
            logs: dict[int, str | None] = {}
            for job in failed_legs(jobs):
                job_id = job.get("id")
                if isinstance(job_id, int):
                    logs[job_id] = source.log(job_id)
            # The change is read only when some log named a test: nothing else consults it.
            named = any(log and parse_failed_ids(log) for log in logs.values())
            changed = source.changed_files(run) if named else frozenset()
            failures += failures_for_run(run, jobs, logs, changed)
    return Census(since, counts, aggregate(failures, quarantined), truncated)


def render(census: Census, limit: int) -> str:
    c = census.counts
    rate = "n/a" if c.rate is None else f"{c.rate:.1%}"
    per_event = ", ".join(f"{e} {c.failed.get(e, 0)}/{c.total.get(e, 0)}" for e in EVENTS)
    lines = [
        f"flake census: {WORKFLOW} since {census.since}; runs {sum(c.total.values())} "
        f"(failed {sum(c.failed.values())}, succeeded {sum(c.succeeded.values())}, "
        f"cancelled {sum(c.cancelled.values())}); failed/total by event: {per_event}; "
        f"failure rate {rate} of succeeded+failed",
        f"rule: {ATTRIBUTION_RULE}",
        f"rule: {CANDIDATE_RULE}",
    ]
    for event, (got, total) in census.truncated.items():
        lines.append(
            f"WARNING: TRUNCATED -- {event} returned {got} of {total} runs; narrow --since"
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
    lines.append(f"candidates not already quarantined: {len(cands)}")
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


def main(argv: list[str] | None = None, source: Source | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", default=None, help="owner/name; defaults to gh's current repo")
    parser.add_argument("--since", default="7d", help="7d, 36h, or an ISO date (default 7d)")
    parser.add_argument("--json", action="store_true", help="print the census as JSON")
    parser.add_argument("--limit", type=int, default=40, help="table rows to print (default 40)")
    args = parser.parse_args(argv)
    try:
        since = parse_since(args.since, datetime.now(UTC))
        census = run_census(source or Gh(args.repo), since, load_quarantine())
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        # Fail closed: a census missing part of its window must not print as the whole window.
        print(f"flake census: a query failed ({exc!r}); no report.", file=sys.stderr)
        return 2
    print(json.dumps(census.as_json(), indent=2) if args.json else render(census, args.limit))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
