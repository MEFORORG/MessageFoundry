# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Refuse a release tag whose commit is not on ``main`` or did not pass main's required checks.

vault BACKLOG #2631, limb 2. A tag push runs the release, and the release builds whatever commit the
tag names. Nothing before this asked where that commit came from. So a tag on a branch nobody
merged, or on a merge whose checks went red, would build, sign and publish exactly like a tag on a
reviewed commit. This script asks two questions before anything is built:

1. **Is the commit on ``main``?** The compare API answers it: ``main...<sha>`` reports ``behind``
   when the commit is an ancestor of ``main`` and ``identical`` when it is ``main``'s tip. Any other
   answer refuses.
2. **Did its required checks pass?** The required set is the union of three readings: the contexts
   classic branch protection requires, the contexts any ruleset on the branch requires, and the
   contexts ``.github/required-contexts.txt`` records at the tagged commit. The union is
   deliberate. The file can lag the server, and the server was once cut to a single context for an
   afternoon, so any one reading alone can be short. An empty union refuses, because a set with
   nothing in it proves nothing.

   A context passes only when EVERY latest report of it passes; which reports are latest is a
   question of what supersedes what (BACKLOG #5591). The highest id in each LINEAGE is latest:

   * A commit status's lineage is its context, since GitHub itself judges a context on its newest
     status.
   * An Actions check run's lineage is its name, its workflow and the event that ran it. A re-run
     of a job adds new, higher-id runs to the same suite (measured 2026-11-14 on run 43659597734,
     attempt 2: suite 118209571176 held the failed and the passing ``CI gate`` runs), so a passing
     re-run supersedes the failed attempt. A later run of the same workflow on the same event, such
     as the next nightly or a second dispatch, supersedes an earlier one too: it repeats the same
     test of the same commit. Runs of one name from different workflows or different events are
     independent reports, for example the merge-queue run, main's push run and a dispatched run of
     one workflow, and GitHub orders nothing between them, so the latest of each must pass and a
     green in one never hides a red or a still-running run in another. Every comment on a pull
     request adds a ``cla`` suite to main's tip on ``issue_comment`` (measured 2026-11-14); those
     share one lineage, so a later comment run supersedes a red one rather than block the tip.
   * A check run whose suite no workflow run names, such as another app's or a deleted run's, is
     its suite's own lineage; one with no suite id is its own, so nothing supersedes it.

   In an Actions lineage the latest report of the NEWEST workflow run is judged as well as the
   highest id, because re-running an older run adds higher ids to that older run's suite, and a
   green re-run there must not hide a newer run's red. The workflow runs are read as well,
   because a job gated by ``needs:`` has no check run until it starts, in a first run or a
   re-run attempt: while the newest run of a lineage of a workflow that reported a context on the
   commit is unfinished, the context is waited for, and a finished red in that lineage does not
   settle the wait. Once that newest run has finished with no report of a context an older run of
   its lineage reported, the context refuses. A finished run in a lineage that never reported the
   context is not judged.

   The newest run of a context is the latest in its lineage, so this never passes a commit the
   earlier one-latest-run-per-context rule refused. Every run is read (``filter=all``), because the
   endpoint's default ``latest`` filter returns only the newest runs, which hides an earlier
   attempt from the rule that has to judge it. Ids are compared only within a kind, since the two
   kinds number their ids separately. A check run passes on the conclusions branch protection
   accepts: ``success``, ``neutral`` or ``skipped``. A commit status passes on ``success``. A
   context with no report at all refuses.

   **A red latest run blocks the tag** even when the merge-queue run passed. That covers main's own
   push run, the nightly run and a dispatched run on the same commit, and a release gate fails
   closed. (Manager ruling under the owner's driver rule, 2026-10-03, which the owner may overturn;
   the lineage rule above is BACKLOG #5591's.) The remedy is to re-run the failed jobs of that
   workflow run, or to run the same workflow on the same event again, then re-run the release; the
   refusal names the run, suite and event. GitHub re-runs a workflow run only within 30 days of it.
   A required check still RUNNING is waited for, up to ``--wait-seconds``, so a tag pushed right
   after a merge is judged on the finished run, but a red in another lineage refuses at once.

   A context the server requires now that never reported on the commit also refuses, even when it
   was added after the commit merged. Nothing tells "added later" apart from "skipped by a bypass",
   so the gate does not guess. The remedy is to tag a newer commit that ran the new check.

**Where its promise ends.** It binds only a ref that carries this copy of ``release.yml``, as the
workflow's header says of every guard in it. It is a gate inside the release; it is not a ruleset,
so it cannot stop a tag being pushed, only that tag being released. And it reads the server through
the job's own token, so an API failure refuses rather than passes.

Usage: ``python scripts/release/tag_provenance.py --repo OWNER/NAME --sha <commit>``. The ``gh`` CLI
must be authenticated, which ``GH_TOKEN`` does on a runner.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT))
from scripts.ci.required_contexts import (  # noqa: E402
    CANONICAL,
    branch_protection_contexts,
    file_contexts,
    gh_api,
    ruleset_contexts,
)

#: Compare statuses that put the commit on ``main``: an ancestor of its tip, or the tip itself.
ON_MAIN = frozenset({"behind", "identical"})

#: Check-run conclusions branch protection treats as passing.
PASSING_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})


@dataclass(frozen=True)
class Report:
    """One report for a context: a check run or a commit status, as the API returned it."""

    #: The API id. Within one kind, ids grow over time, so the largest is the latest report.
    id: int
    context: str
    #: ``check`` for a check run, ``status`` for a commit status.
    kind: str
    #: A check run's ``status`` (``completed``, ``in_progress``...) or a commit status's ``state``.
    state: str
    #: A check run's ``conclusion``; empty for a commit status or an unfinished run.
    conclusion: str = ""
    #: A check run's check-suite id; ``None`` for a commit status, or a run the API gave none for.
    suite: int | None = None
    #: The event of the workflow run that owns the suite; empty for a status or a non-Actions suite.
    event: str = ""
    #: The id of that workflow run's workflow; empty wherever ``event`` is.
    workflow: str = ""
    #: The id of the workflow run that owns the suite; ``None`` where no workflow run names it. A
    #: re-run keeps its run's id, so this orders runs by when each was first made.
    run: int | None = None

    def lineage(self) -> tuple[str, str, str]:
        """What a later report must share to supersede this one.

        A status is superseded by a later status of its context. An Actions check run is superseded
        by a later run of its workflow on its event; any other check run only by a later run in its
        own suite. A run with no suite id is superseded by nothing, because its lineage names the
        run itself.
        """
        if self.kind == "status":
            return (self.context, self.kind, "")
        if self.workflow and self.event:
            return (self.context, self.kind, f"workflow:{self.workflow}:{self.event}")
        if self.suite is None:
            return (self.context, self.kind, f"run:{self.id}")
        return (self.context, self.kind, f"suite:{self.suite}")

    def is_unfinished(self) -> bool:
        return self.state == "pending" if self.kind == "status" else self.state != "completed"

    def passed(self) -> bool:
        if self.kind == "check":
            return self.state == "completed" and self.conclusion in PASSING_CONCLUSIONS
        return self.state == "success"

    def describe(self) -> str:
        if self.kind == "check":
            suite = self.suite if self.suite is not None else "unnamed"
            return (
                f"check run {self.state}/{self.conclusion or 'none'} (run {self.id}, suite "
                f"{suite}, event {self.event or 'unknown'}, workflow run "
                f"{self.run if self.run is not None else 'unknown'})"
            )
        return f"commit status {self.state}"


@dataclass(frozen=True)
class WorkflowRun:
    """One Actions workflow run on the commit, whether or not any of its jobs has reported yet."""

    id: int
    suite: int
    workflow: str
    event: str
    #: ``False`` while the run is queued, waiting or in progress.
    finished: bool


def latest_reports(reports: Iterable[Report]) -> list[Report]:
    """The reports nothing later supersedes, in each :meth:`Report.lineage`.

    That is the highest id, and in an Actions lineage also the highest id within its NEWEST
    workflow run (BACKLOG #5591). Re-running an older run adds higher-id check runs to that older
    run's suite, so the highest id alone let a green re-run of an older run hide a newer run's
    red. Both are kept, never one instead of the other, so this never passes what the highest id
    alone refused.
    """
    latest: dict[tuple[str, str, str], Report] = {}
    newest: dict[tuple[str, str, str], Report] = {}
    for report in reports:
        key = report.lineage()
        held = latest.get(key)
        if held is None or report.id > held.id:
            latest[key] = report
        if report.run is not None:
            top = newest.get(key)
            if top is None or top.run is None or (report.run, report.id) > (top.run, top.id):
                newest[key] = report
    return list(dict.fromkeys([*latest.values(), *newest.values()]))


def unreported(
    required: Iterable[str], reports: Iterable[Report], runs: Iterable[WorkflowRun]
) -> tuple[list[tuple[str, WorkflowRun]], list[tuple[str, WorkflowRun]]]:
    """``(waiting, missing)``: required contexts a workflow run on the commit may still change.

    A job gated by ``needs:`` has no check run until it starts, so a run still going showed nothing
    for it, and a green of the same name from another run stood unopposed (BACKLOG #5591). For each
    required context some workflow has reported on this commit, in any of its runs or events, the
    NEWEST run of each lineage (workflow and event) of that workflow, read from the runs and not
    only from the reports, is:

    * ``waiting`` while it is unfinished, whether or not it has reported the context: a re-run
      attempt keeps the run's id and suite, and its gated job has no new check run until it starts;
    * ``missing`` once it has finished with no report of the context, but only when an older run
      of the SAME lineage reported it, so the lineage has dropped it. A finished run in a lineage
      that never reported the context is not judged here: a run cancelled before its gated job
      started says nothing either way, and the other lineages' latest reports are judged as before.

    A context nothing has reported is not here; :func:`verdict` refuses it as never reported.
    """
    checks = [r for r in reports if r.kind == "check" and r.run is not None]
    newest = _newest_runs(runs)
    waiting: list[tuple[str, WorkflowRun]] = []
    missing: list[tuple[str, WorkflowRun]] = []
    for context in sorted(set(required)):
        mine = [r for r in checks if r.context == context]
        workflows = {r.workflow for r in mine}
        reported = {(r.workflow, r.event) for r in mine}
        own = {r.run for r in mine}
        for run in newest.values():
            if run.workflow not in workflows:
                continue
            if not run.finished:
                waiting.append((context, run))
            elif run.id not in own and (run.workflow, run.event) in reported:
                missing.append((context, run))
    return waiting, missing


def _newest_runs(runs: Iterable[WorkflowRun]) -> dict[tuple[str, str], WorkflowRun]:
    """The highest-id workflow run of each (workflow, event)."""
    newest: dict[tuple[str, str], WorkflowRun] = {}
    for run in runs:
        key = (run.workflow, run.event)
        if key not in newest or run.id > newest[key].id:
            newest[key] = run
    return newest


def verdict(
    compare_status: str,
    required: Iterable[str],
    reports: Iterable[Report],
    still_running: Iterable[str] = (),
    runs: Iterable[WorkflowRun] = (),
) -> list[str]:
    """Every reason to refuse the release. An empty list is a pass.

    ``still_running`` names contexts whose unfinished reports are not judged yet, so a caller that
    is waiting can ask whether anything ELSE already refuses. A finished red report of such a
    context still refuses, since waiting on another suite cannot supersede it, unless the newest
    run of its own lineage is still going: that run, or its re-run attempt, may. ``runs`` are the commit's
    workflow runs, read for a run that has not reported a context yet (:func:`unreported`).
    """
    skip = set(still_running)
    problems: list[str] = []
    if compare_status not in ON_MAIN:
        problems.append(
            f"the tagged commit is not on main: comparing main with it reports {compare_status!r}, "
            f"not one of {sorted(ON_MAIN)}"
        )
    wanted = sorted(set(required))
    if not wanted:
        problems.append(
            "no required context was found, on the server or in .github/required-contexts.txt, so "
            "there is nothing to prove the commit passed"
        )
    reports = list(reports)
    runs = list(runs)
    latest = latest_reports(reports)
    # A lineage whose newest run is still going may yet supersede its finished red, so a caller
    # that is waiting does not settle on that red; it is judged again once the run ends.
    going = {key: run.id for key, run in _newest_runs(runs).items() if not run.finished}
    for context in wanted:
        lasts = [r for r in latest if r.context == context]
        if not lasts and context not in skip:
            problems.append(f"required context {context!r} never reported on the tagged commit")
        for last in lasts:
            if context in skip and (
                last.is_unfinished()
                or (last.run is not None and going.get((last.workflow, last.event), 0) >= last.run)
            ):
                continue
            if not last.passed():
                problems.append(
                    f"required context {context!r} did not pass on the tagged commit: a latest "
                    f"report of it is a {last.describe()}"
                )
    waiting, missing = unreported(wanted, reports, runs)
    problems.extend(
        f"required context {context!r} may still report in workflow run {run.id} (suite "
        f"{run.suite}, event {run.event}), which is still running, so it is not settled"
        for context, run in waiting
        if context not in skip
    )
    problems.extend(
        f"required context {context!r} did not report in workflow run {run.id} (suite "
        f"{run.suite}, event {run.event}), the newest run of a workflow and event that reported "
        f"it before"
        for context, run in missing
    )
    return problems


def reports_from(
    check_pages: list[dict[str, Any]],
    status_pages: list[list[Any]],
    run_pages: Iterable[dict[str, Any]] = (),
) -> list[Report]:
    """Reports out of the slurped ``check-runs``, ``statuses`` and ``actions/runs`` pages.

    The workflow runs give each Actions suite its workflow and event; a suite no run names gets
    neither.
    """
    owners: dict[int, tuple[str, str, int | None]] = {
        int(run["check_suite_id"]): (
            str(run.get("workflow_id") or ""),
            str(run.get("event") or ""),
            int(run["id"]) if run.get("id") is not None else None,
        )
        for page in run_pages
        for run in page.get("workflow_runs") or []
        if run.get("check_suite_id") is not None
    }
    unowned: tuple[str, str, int | None] = ("", "", None)
    return [
        Report(
            id=int(run["id"]),
            context=str(run["name"]),
            kind="check",
            state=str(run["status"]),
            conclusion=str(run.get("conclusion") or ""),
            suite=(suite := _suite_id(run)),
            workflow=(owner := owners.get(suite, unowned) if suite is not None else unowned)[0],
            event=owner[1],
            run=owner[2],
        )
        for page in check_pages
        for run in page.get("check_runs") or []
    ] + [
        Report(id=int(s["id"]), context=str(s["context"]), kind="status", state=str(s["state"]))
        for page in status_pages
        for s in page
    ]


def runs_from(run_pages: Iterable[dict[str, Any]]) -> list[WorkflowRun]:
    """The workflow runs out of the slurped ``actions/runs`` pages.

    A run with no id or no check-suite id raises rather than drop out, because a run the gate
    cannot place is a run it cannot wait for, and :func:`main` refuses on the error.
    """
    found: list[WorkflowRun] = []
    for page in run_pages:
        for run in page.get("workflow_runs") or []:
            if run.get("id") is None or run.get("check_suite_id") is None:
                raise ValueError(f"a workflow run carries no id or check suite id: {run!r}")
            found.append(
                WorkflowRun(
                    id=int(run["id"]),
                    suite=int(run["check_suite_id"]),
                    workflow=str(run.get("workflow_id") or ""),
                    event=str(run.get("event") or ""),
                    finished=run.get("status") == "completed",
                )
            )
    return found


def _suite_id(run: dict[str, Any]) -> int | None:
    suite = run.get("check_suite")
    if isinstance(suite, dict) and suite.get("id") is not None:
        return int(suite["id"])
    return None


def read_server(
    repo: str, sha: str, branch: str
) -> tuple[str, list[str], list[Report], list[WorkflowRun]]:
    """(compare status, contexts the server requires, every report on ``sha``, every workflow run
    on ``sha``) read through gh."""
    # per_page=1: only `status` is wanted, and the endpoint otherwise pages in commits and patches.
    compare = gh_api([f"repos/{repo}/compare/{branch}...{sha}?per_page=1", "--jq", "{status}"])
    server = branch_protection_contexts(gh_api([f"repos/{repo}/branches/{branch}"]))
    rule_pages = gh_api(["--paginate", "--slurp", f"repos/{repo}/rules/branches/{branch}"])
    server += ruleset_contexts([rule for page in rule_pages for rule in page])
    # The runs are read FIRST: a run already finished at this read has every check run it will
    # have by the read below, so a run that ends between the two reads is never seen finished
    # with its last check run missing.
    runs = gh_api(
        ["--paginate", "--slurp", f"repos/{repo}/actions/runs?head_sha={sha}&per_page=100"]
    )
    checks = gh_api(
        ["--paginate", "--slurp", f"repos/{repo}/commits/{sha}/check-runs?filter=all&per_page=100"]
    )
    statuses = gh_api(
        ["--paginate", "--slurp", f"repos/{repo}/commits/{sha}/statuses?per_page=100"]
    )
    return str(compare["status"]), server, reports_from(checks, statuses, runs), runs_from(runs)


def unfinished(
    required: Iterable[str], reports: Iterable[Report], runs: Iterable[WorkflowRun] = ()
) -> list[str]:
    """Required contexts with a latest report still queued, running or pending, or still to come
    from a workflow run that has not reported them yet (:func:`unreported`)."""
    wanted = set(required)
    reports = list(reports)
    running = {
        r.context for r in latest_reports(reports) if r.context in wanted and r.is_unfinished()
    }
    running.update(context for context, _run in unreported(wanted, reports, runs)[0])
    return sorted(running)


def _at_least(minimum: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        value = int(text)
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}, got {value}")
        return value

    return parse


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--repo", required=True, help="OWNER/NAME")
    parser.add_argument("--sha", required=True, help="the commit the tag names")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--contexts-file", type=Path, default=CANONICAL)
    parser.add_argument(
        "--wait-seconds",
        type=_at_least(0),
        default=1800,
        help="how long to wait for a required check that is still running (default 1800)",
    )
    parser.add_argument("--poll-seconds", type=_at_least(1), default=60)
    args = parser.parse_args(argv)
    in_file = file_contexts(args.contexts_file)

    deadline = time.monotonic() + args.wait_seconds
    while True:
        try:
            compare, server, reports, runs = read_server(args.repo, args.sha, args.branch)
        except (
            RuntimeError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            subprocess.SubprocessError,
            OSError,
        ) as exc:
            print(
                f"::error::could not read the tagged commit's provenance, so it is refused: {exc}"
            )
            return 1
        required = set(server) | set(in_file)
        running = unfinished(required, reports, runs)
        # A tag pushed minutes after a merge meets main's own push run still going. Wait for it
        # rather than refuse: the rule judges a finished run. But stop at once when something
        # waiting cannot fix has already failed, such as a commit that is not on main.
        settled = verdict(compare, required, reports, still_running=running, runs=runs)
        left = deadline - time.monotonic()
        if not running or settled or left <= 0:
            break
        # Some waited contexts have no unfinished check. The gate waits on them for a workflow
        # run still going, which may report them or not. So the line names the two kinds apart.
        unfinished_now = {r.context for r in latest_reports(reports) if r.is_unfinished()}
        checking = [c for c in running if c in unfinished_now]
        in_run = [c for c in running if c not in unfinished_now]
        print(
            f"waiting for {len(running)} required context(s): with a check not finished: "
            f"{checking}; with no latest report unfinished, held for a workflow run still going: "
            f"{in_run}"
        )
        time.sleep(min(args.poll_seconds, left))

    print(
        f"commit {args.sha}: compare with {args.branch} reports {compare!r}; "
        f"{len(required)} required context(s) ({len(set(server))} on the server, {len(in_file)} "
        f"in the file); {len(reports)} report(s) on the commit"
    )
    problems = verdict(compare, required, reports, runs=runs)
    for problem in problems:
        print(f"::error::{problem}")
    if running and not settled:
        # The same two kinds as the wait line: a context with no unfinished check is not running.
        unfinished_now = {r.context for r in latest_reports(reports) if r.is_unfinished()}
        checking = [c for c in running if c in unfinished_now]
        in_run = [c for c in running if c not in unfinished_now]
        print(
            f"::error::gave up after {args.wait_seconds}s waiting for {len(running)} required "
            f"context(s): with a check not finished: {checking}; with no latest report "
            f"unfinished, held for a workflow run still going: {in_run}. Re-run the release once "
            "they finish."
        )
    if problems:
        print(
            "::error::the release is refused (vault BACKLOG #2631). Tag a commit that is on "
            f"{args.branch} and passed every required check. A failed check run counts against "
            "the commit until the workflow run named above re-runs its failed jobs, or the same "
            "workflow runs again on the same event, and passes. A check still running counts "
            "until it ends. Then re-run the release."
        )
        return 1
    print(f"the tagged commit is on {args.branch} and passed all {len(required)} required contexts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
