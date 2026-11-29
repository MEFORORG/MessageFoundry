# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The required-contexts drift detector must fail on drift and fail closed on a bad answer."""

from __future__ import annotations

import copy
import functools
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts.ci.required_contexts import branch_protection_contexts, ruleset_contexts

_REPO = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO / "scripts" / "ci" / "check_required_contexts_drift.py"
_CANONICAL = _REPO / ".github" / "required-contexts.txt"

# A frozen payload of the shape `GET /repos/{owner}/{repo}/branches/{branch}` returns. Frozen rather
# than fetched: a test that calls the network measures the network, and this one is about the SCRIPT.
# Regenerate with: gh api repos/MEFORORG/MessageFoundry/branches/main > tests/fixtures/branch_main.json
_FIXTURE = _REPO / "tests" / "fixtures" / "branch_main.json"


def _declared() -> list[str]:
    """The register's own contexts, via the SHARED parser -- never a second hand-rolled scan."""
    sys.path.insert(0, str(_REPO))
    from tests._workflow_contexts import required_contexts

    return list(required_contexts())


def _run(payload: dict[str, Any], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    p = tmp_path / "branch.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(_SCRIPT), "--branch-json", str(p)],
        capture_output=True,
        text=True,
        cwd=str(_REPO),
        timeout=120,
    )


@pytest.fixture(scope="module")
def payload() -> dict[str, Any]:
    if not _FIXTURE.exists():
        pytest.skip(f"no frozen branch payload at {_FIXTURE}")
    parsed: dict[str, Any] = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    return parsed


def _set_server(d: dict[str, Any], names: list[str]) -> None:
    """Set the server's required set in BOTH places the payload carries it (``contexts``, ``checks``).

    The reader takes the union of the two (BACKLOG #5465), so an arm that edits only one list would
    leave the other still naming every context and measure nothing.
    """
    rsc = d["protection"]["required_status_checks"]
    rsc["contexts"] = list(names)
    rsc["checks"] = [{"context": n, "app_id": None} for n in names]


def test_it_passes_when_the_file_matches_the_server(
    payload: dict[str, Any], tmp_path: Path
) -> None:
    """THE POSITIVE ARM. Without it, a script that always exits 1 would pass every arm below."""
    d = copy.deepcopy(payload)
    _set_server(d, _declared())
    r = _run(d, tmp_path)
    assert r.returncode == 0, f"clean tree must pass:\n{r.stdout}\n{r.stderr}"
    assert "matches the server exactly" in r.stdout


def test_a_server_only_context_is_detected(payload: dict[str, Any], tmp_path: Path) -> None:
    """The measured 2026-08-30 defect: the server required a context the file did not name."""
    d = copy.deepcopy(payload)
    _set_server(d, [*_declared(), "Invented (server-only)"])
    r = _run(d, tmp_path)
    assert r.returncode == 1
    assert "Invented (server-only)" in (r.stdout + r.stderr)


def test_a_file_only_context_is_detected(payload: dict[str, Any], tmp_path: Path) -> None:
    """The other direction. A file naming a context the server dropped is drift too."""
    d = copy.deepcopy(payload)
    declared = _declared()
    assert len(declared) > 1, (
        "the register must name more than one context for this arm to mean anything"
    )
    _set_server(d, declared[1:])
    r = _run(d, tmp_path)
    assert r.returncode == 1
    assert declared[0] in (r.stdout + r.stderr)


def test_zero_server_contexts_fails_rather_than_reporting_accurate(
    payload: dict[str, Any], tmp_path: Path
) -> None:
    """FAIL CLOSED. An empty required set is not evidence the file is right."""
    d = copy.deepcopy(payload)
    _set_server(d, [])
    r = _run(d, tmp_path)
    assert r.returncode != 0
    assert "matches the server exactly" not in r.stdout


def test_a_missing_contexts_key_is_a_distinct_failure(
    payload: dict[str, Any], tmp_path: Path
) -> None:
    """An UNREADABLE answer and a REAL drift are different facts, so they carry different exits."""
    d = copy.deepcopy(payload)
    del d["protection"]["required_status_checks"]["contexts"]
    del d["protection"]["required_status_checks"]["checks"]
    r = _run(d, tmp_path)
    assert r.returncode == 2, "an unreadable payload must not share an exit code with real drift"
    assert "Treating as a FAILURE" in (r.stdout + r.stderr)


def test_an_unenforced_protection_is_refused_rather_than_matched(
    payload: dict[str, Any], tmp_path: Path
) -> None:
    """BACKLOG #5465 at the caller. With enforcement off, the contexts listed are not required.

    Before the fix the reader returned them anyway, so a file naming the same set read as an exact
    match and exited 0 while classic protection enforced nothing.
    """
    d = copy.deepcopy(payload)
    _set_server(d, _declared())
    d["protection"]["required_status_checks"]["enforcement_level"] = "off"
    r = _run(d, tmp_path)
    assert r.returncode == 2, f"an unenforced set must refuse:\n{r.stdout}\n{r.stderr}"
    assert "matches the server exactly" not in r.stdout
    assert "enforcement_level is off" in (r.stdout + r.stderr), "refused, but not for enforcement"


def test_the_canonical_file_is_the_one_being_read() -> None:
    """Guards the seam itself: if the script stops reading the register, every arm above goes quiet."""
    assert _CANONICAL.exists()
    assert "required-contexts.txt" in _SCRIPT.read_text(encoding="utf-8")


# Memoised: one call parses EVERY workflow file, none of which change during a run, and three tests
# below call it. Uncached that sweep ran three times for 0.578s where one run costs 0.190s. Same
# pattern and same reason as tests/test_failure_signal.py's four memoised readers.
@functools.cache
def _invoking_workflows_cached() -> dict[str, list[str]]:
    """Workflow file -> job keys whose steps invoke this script. Parsed, never grepped whole-file.

    A whole-file substring search would be satisfied by the script's name inside a COMMENT, which is
    exactly how the wiring would appear to have survived its own deletion -- two workflows in this
    repository already mention this script in prose only.
    """
    from tests._workflow_contexts import WORKFLOWS, jobs_of

    found: dict[str, list[str]] = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for key, job in jobs_of(path.name).items():
            steps = job.get("steps") or []
            if any(_SCRIPT.name in str((s or {}).get("run", "")) for s in steps):
                found.setdefault(path.name, []).append(str(key))
    return found


def _invoking_workflows() -> dict[str, list[str]]:
    """A private copy of the memoised scan above.

    Handing every caller the SAME mutable dict would let one caller's edit reach every later one, and
    a "treat this as read-only" comment is not a control. The copy costs nothing beside the 26-file
    parse it skips -- the same trade, and the same shape, as ``_workflow_contexts.reportable_contexts``.
    """
    return {name: list(keys) for name, keys in _invoking_workflows_cached().items()}


def test_a_workflow_actually_runs_this_checker() -> None:
    """A detector nothing invokes is a file. This is the arm that keeps the wiring from being deleted.

    THE DEFECT THIS EXISTS FOR, and it is a reading error rather than a code one. The script's own
    docstring records that it "reported to nobody" on the 2026-09-14 drift, meaning its scheduled red
    reached no pull request or session. That sentence has since been read as "no workflow runs it" --
    a conclusion that leads straight to writing a second detector beside the working one. Nothing in
    the tree contradicted the misreading, because nothing asserted the wiring at all: deleting the job
    that runs this script would have reddened no test.
    """
    invoking = _invoking_workflows()
    print(f"[drift] {_SCRIPT.name} is invoked by {invoking or 'NOTHING'}")
    assert invoking, (
        f"no workflow job runs {_SCRIPT.name}. It reads the live branch-protection set, which no "
        "in-repo test can see, so without a workflow invoking it a protection change is undetectable "
        "from this repository. Restore the step (it was required-workflow-state.yml's `accurate` job) "
        "rather than deleting this test."
    )


def test_the_scheduled_red_of_this_checker_reaches_a_person() -> None:
    """BACKLOG #1450, THE HALF THE TWO ARMS ABOVE DO NOT COVER. Wired and advisory is the posture; a
    consumer for the red is what makes the posture a control rather than a file.

    The arms around it pin that SOMETHING runs this script and that what runs it is not a required
    context. Both were satisfied throughout the 2026-09-14 drift this module's script docstring
    records, when the checker caught real drift on the first cron and reached nobody. Detection was
    never the missing half.

    KEYED OFF THE INVOKING WORKFLOW, NOT OFF A LITERAL NAME, because ``workflow_run`` matches on a
    workflow's ``name:``. Renaming that workflow would detach the notice from it silently -- no error,
    no run, permanent silence -- which is the failure mode this whole chain exists to end. Resolving
    the name from the file that actually invokes the script makes a rename red here instead.

    The cron this route depends on is asserted for every watched name by
    ``tests/test_nightly_notice.py::test_every_watched_workflow_exists_and_can_actually_fire``, and
    the same module's ``test_it_also_watches_the_required_workflow_state_workflow`` covers the move
    this row does not: the script relocating out of a file whose OTHER job still needs watching.
    """
    from tests._workflow_contexts import load_workflow, triggers_of

    watched = triggers_of("nightly-notice.yml")["workflow_run"]["workflows"]

    invoking = _invoking_workflows()
    assert invoking, (
        f"no workflow runs {_SCRIPT.name}, so there is no red for a consumer to carry. "
        "test_a_workflow_actually_runs_this_checker is the arm that explains this."
    )

    unwatched = []
    for filename in invoking:
        name = load_workflow(filename).get("name")
        assert name, f"{filename} runs {_SCRIPT.name} but declares no `name:` to watch it by"
        if name not in watched:
            unwatched.append(f"{filename} (named {name!r})")

    assert not unwatched, (
        "the drift checker's scheduled red reaches nobody: nightly-notice.yml does not watch "
        + ", ".join(unwatched)
        + f".\nIt watches {watched}.\nThis checker is advisory by design (see the arm below), so a "
        "red run carries no pull request and no label -- the notice is the whole route to a person. "
        "Add the workflow's `name:` to that watch list rather than promoting the job or writing a "
        "second detector."
    )


def test_the_job_that_runs_this_checker_is_not_a_required_context() -> None:
    """THE ASYMMETRY, and the more important half. Wired is necessary; wired-as-ADVISORY is the claim.

    This checker calls the GitHub API. A required context whose job depends on a network read would
    put every merge in the repository behind that call: a rate limit, an outage, or a revoked token
    stops being a red run and starts being a wedged queue. The register's own header names the
    required-but-absent trap for the same reason.

    So the two arms are deliberately opposite -- one fails if nothing runs the script, the other fails
    if what runs it has been promoted. Neither alone says what the posture is, and a single arm would
    be satisfiable by the state this repository must not reach.
    """
    from tests._workflow_contexts import context_of, jobs_of, required_contexts

    required = set(required_contexts())
    promoted = [
        f"{wf}:{key} reports {context_of(key, jobs_of(wf)[key])!r}"
        for wf, keys in _invoking_workflows().items()
        for key in keys
        if context_of(key, jobs_of(wf)[key]) in required
    ]
    assert not promoted, (
        "the job running the drift checker has become a REQUIRED status context:\n  "
        + "\n  ".join(promoted)
        + "\nIt reads branch protection over the network, so every merge would then depend on that "
        "call succeeding. Keep it advisory: a red run is a report, not a gate."
    )


def _branch(**rsc: Any) -> dict[str, Any]:
    return {"protected": True, "protection": {"required_status_checks": rsc}}


def test_the_reader_unions_contexts_and_checks() -> None:
    """BACKLOG #5465: a context carried only under ``checks`` is still required."""
    read = branch_protection_contexts
    assert read(_branch(contexts=[], checks=[{"context": "cla", "app_id": 1}])) == ["cla"]
    assert read(
        _branch(contexts=["CI gate"], checks=[{"context": "CI gate"}, {"context": "cla"}])
    ) == ["CI gate", "cla"]
    assert read(_branch(contexts=["CI gate"])) == ["CI gate"]


@pytest.mark.parametrize(
    ("branch", "why"),
    [
        (_branch(contexts=[], checks=[]), "lists no context"),
        (_branch(contexts=[]), "lists no context"),
        (_branch(enforcement_level="off", contexts=["CI gate"]), "enforcement_level is off"),
        (
            {
                "protected": False,
                "protection": {
                    "enabled": False,
                    "required_status_checks": {
                        "enforcement_level": "off",
                        "contexts": [],
                        "checks": [],
                    },
                },
            },
            "not protected",
        ),
        pytest.param(
            _branch(enforcement_level="off", contexts=[], checks=[]),
            "enforcement_level is off",
            id="unenforced-both-lists-empty",
        ),
        pytest.param(
            _branch(
                enforcement_level="off",
                contexts=["CI gate"],
                checks=[{"context": "CI gate", "app_id": None}],
            ),
            "enforcement_level is off",
            id="unenforced-both-lists-named",
        ),
    ],
)
def test_an_empty_or_unenforced_required_set_is_refused(branch: dict[str, Any], why: str) -> None:
    """BACKLOG #5465: each of these now refuses.

    Before the fix an empty list read as "nothing required", and an unenforced one that still listed
    contexts read them as required, though classic protection enforced none of them.
    """
    read = branch_protection_contexts
    with pytest.raises(RuntimeError, match=why):
        read(branch)
    # A caller that unions with the rulesets and refuses an empty combined set opts in to [].
    assert read(branch, allow_empty=True) == []


def test_a_payload_with_neither_list_refuses_even_when_empty_is_allowed() -> None:
    read = branch_protection_contexts
    with pytest.raises(RuntimeError, match="not an empty required set"):
        read({"protection": {}}, allow_empty=True)
    for bad in (
        _branch(contexts=[], checks=[{"app_id": 1}]),
        _branch(contexts=[""]),
        _branch(contexts=[None]),
        _branch(contexts=["CI gate"], checks=["CI gate"]),
        _branch(contexts=["  "]),
        {"protected": False, "protection": {"required_status_checks": {"checks": ["CI gate"]}}},
    ):
        with pytest.raises(RuntimeError, match="names no context"):
            read(bad, allow_empty=True)


def test_an_unprotected_branch_with_no_status_checks_block_reads_empty_when_allowed() -> None:
    """GitHub may omit required_status_checks entirely for an unprotected branch."""
    payload = {"protected": False, "protection": {"enabled": False}}
    assert branch_protection_contexts(payload, allow_empty=True) == []
    with pytest.raises(RuntimeError, match="not protected"):
        branch_protection_contexts(payload)


def test_the_frozen_live_payload_still_reads(payload: dict[str, Any]) -> None:
    """The positive control on the real shape: enforced, both lists populated, nothing refused."""
    rsc = payload["protection"]["required_status_checks"]
    expected = {*rsc["contexts"], *(c["context"] for c in rsc["checks"])}
    assert set(branch_protection_contexts(payload)) == expected


def test_a_non_object_status_check_block_is_a_refusal_not_a_crash() -> None:
    """The drift checker catches RuntimeError as "unreadable"; an AttributeError would escape it."""
    for bad in ({"protection": ["x"]}, {"protection": {"required_status_checks": "x"}}):
        with pytest.raises(RuntimeError, match="not an object"):
            branch_protection_contexts(bad)


def test_a_blank_ruleset_context_is_refused() -> None:
    for blank in (None, "", " "):
        rules = [
            {
                "type": "required_status_checks",
                "parameters": {"required_status_checks": [{"context": blank}]},
            }
        ]
        with pytest.raises(RuntimeError, match="names no context"):
            ruleset_contexts(rules)
