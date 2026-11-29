# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for the required-context reachability check.

THE DEFECT IT GUARDS — measured on the sibling vault repo (``MEFORORG/MessageFoundry-vault``),
2026-07-30: 10 required contexts whose workflows were all ``disabled_manually``. A disabled workflow
never dispatches, so NO pull request could merge and every merge had silently been riding admin
bypass — invisible because the symptom reads as "CI is stuck", not "protection is misconfigured".

``tests/test_required_contexts.py`` cannot catch that: a disabled workflow keeps its file and job name
on disk, so resolving a context against YAML passes in the healthy *and* the broken case.

WHY THESE TESTS DRIVE THE REAL ``main()``. The behaviour cases call the shipped entry point rather than
re-implementing the rule, either through its ``--states-json`` seam or with ``subprocess.run`` stubbed
beneath ``gh_api``. A few static guards near the end read the script or its workflow file and do not
call ``main()``. A guard whose test asserts a local copy of the logic is a guard nobody has run — and
this repo has been bitten by exactly that.

MEASUREMENT, DATED so it cannot age into a false claim: on **2026-07-30** MEFORORG had 19 workflows,
all ``active``, and all 13 required contexts resolved to active workflows. The hazard is real but was
not live here on that date. ``test_the_live_repo_is_currently_clean`` is deliberately NOT part of this
module — that would make the suite depend on the network and on a mutable server state.
"""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT))

from scripts.ci.check_required_workflow_state import main  # noqa: E402
from tests import _workflow_contexts as workflow_contexts  # noqa: E402
from tests._workflow_contexts import required_contexts, resolve  # noqa: E402


@functools.cache
def _required_workflow_files() -> frozenset[str]:
    """The workflow FILES that own a required context — resolved by the shipped resolver.

    Cached so the tests that clear the workflow scan do not each re-parse every real workflow.
    """
    out = set()
    for ctx in required_contexts():
        where = resolve(ctx)
        assert where is not None, (
            f"required context {ctx!r} resolves to no job. Fix that first — "
            "tests/test_required_contexts.py owns that assertion."
        )
        out.add(where[0])
    return frozenset(out)


def _payload(states: dict[str, str]) -> dict:
    """An /actions/workflows payload with the given ``{filename: state}``."""
    return {
        "total_count": len(states),
        "workflows": [
            {"id": i, "name": f, "path": f".github/workflows/{f}", "state": s}
            for i, (f, s) in enumerate(sorted(states.items()), start=1)
        ],
    }


def _write(tmp_path: Path, states: dict[str, str]) -> Path:
    p = tmp_path / "states.json"
    p.write_text(json.dumps(_payload(states)), encoding="utf-8")
    return p


def test_all_active_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The healthy case — and the baseline the failure cases are measured against.

    It also prints the all-clear line, the positive control for the tests that assert its absence.
    """
    states = dict.fromkeys(_required_workflow_files(), "active")
    assert main(["--states-json", str(_write(tmp_path, states))]) == 0
    assert "required contexts belong to active workflows." in capsys.readouterr().out


def test_one_disabled_workflow_is_caught(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A single disabled workflow makes its context permanently unreportable."""
    files = sorted(_required_workflow_files())
    assert len(files) >= 2, "expected the required set to span at least two workflows"
    states = dict.fromkeys(files, "active")
    states[files[0]] = "disabled_manually"

    assert main(["--states-json", str(_write(tmp_path, states))]) == 1
    err = capsys.readouterr().err
    assert files[0] in err and "disabled_manually" in err, err
    # A single disabled workflow is NOT the vault shape; the catastrophic message must not fire.
    assert "EVERY required context" not in err, (
        "the all-unreachable message fired for a single disabled workflow — it would cry wolf and "
        "train the reader to ignore the one case that means nothing can merge"
    )


def test_the_vault_shape_is_called_out_by_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """EVERY required context unreachable means NO PR can merge — say so, loudly.

    This is the case that cost the vault repo real time: it presents as PRs hanging, which reads as
    flakiness. The diagnosis has to be in the output or someone spends a day on it.
    """
    states = dict.fromkeys(_required_workflow_files(), "disabled_manually")
    assert main(["--states-json", str(_write(tmp_path, states))]) == 1
    err = capsys.readouterr().err
    assert "EVERY required context" in err, err
    assert "NO pull request can merge" in err, err


def test_disabled_inactivity_counts_too(tmp_path: Path) -> None:
    """``active`` is the only runnable state — not "anything that isn't disabled_manually".

    ``disabled_inactivity`` arrives on its own after 60 idle days, which is precisely the quiet period
    this check exists to cover. Matching only the one state name seen on the vault would miss it.
    """
    files = sorted(_required_workflow_files())
    states = dict.fromkeys(files, "active")
    states[files[0]] = "disabled_inactivity"
    assert main(["--states-json", str(_write(tmp_path, states))]) == 1


def test_an_empty_workflow_list_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """ "The API returned nothing" must never read as "everything is fine"."""
    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"total_count": 0, "workflows": []}), encoding="utf-8")
    assert main(["--states-json", str(p)]) == 2
    # The positive control for the strays-only test, which asserts this line's absence.
    assert "the API returned ZERO workflows" in capsys.readouterr().err


def test_an_unreadable_payload_fails_closed(tmp_path: Path) -> None:
    """Same blindness, one level up: unable to measure is a FAILURE, not a pass."""
    p = tmp_path / "missing.json"
    assert main(["--states-json", str(p)]) == 2


def _active_entries() -> list[dict[str, object]]:
    """One well-formed workflow entry per required workflow file, all ``active``."""
    workflows = _payload(dict.fromkeys(_required_workflow_files(), "active"))["workflows"]
    assert isinstance(workflows, list)
    return workflows


def _stub_gh(monkeypatch: pytest.MonkeyPatch, stdout: str) -> list[dict[str, object]]:
    """Replace ``subprocess.run`` for the script; returns the recorded calls."""
    calls: list[dict[str, object]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr("scripts.ci.required_contexts.subprocess.run", fake_run)
    return calls


def test_a_conflicting_repeat_across_pages_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    """A later ``active`` must not overwrite a ``disabled_manually`` for the same file."""
    entries = _active_entries()
    disabled = {**entries[0], "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [disabled]}, {"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2


def test_an_identical_repeat_is_harmless(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control for the conflict case: a page shift that repeats an entry unchanged still passes."""
    entries = _active_entries()
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries[:1]}, {"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 0


@pytest.mark.parametrize(
    ("returncode", "stdout"), [pytest.param(1, "", id="gh-fails"), pytest.param(0, "", id="empty")]
)
def test_a_failed_gh_read_exits_2(
    monkeypatch: pytest.MonkeyPatch, returncode: int, stdout: str
) -> None:
    def fake_run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="refused")

    monkeypatch.setattr("scripts.ci.required_contexts.subprocess.run", fake_run)
    assert main(["--repo", "owner/name"]) == 2


@pytest.mark.parametrize(
    ("argv", "route"),
    [
        pytest.param(["--repo", "owner/name"], "repos/owner/name/actions/workflows", id="named"),
        pytest.param([], "repos/{owner}/{repo}/actions/workflows", id="default"),
    ],
)
def test_the_gh_route(monkeypatch: pytest.MonkeyPatch, argv: list[str], route: str) -> None:
    calls = _stub_gh(monkeypatch, json.dumps([{"workflows": _active_entries()}]))
    assert main(argv) == 0
    cmd = calls[0]["cmd"]
    assert isinstance(cmd, list)
    assert cmd[-1] == route


def test_a_gh_timeout_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, 120)

    monkeypatch.setattr("scripts.ci.required_contexts.subprocess.run", fake_run)
    assert main(["--repo", "owner/name"]) == 2


def test_two_slurped_pages_are_both_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """More than 100 workflows arrive as several pages, and a context on page two must resolve.

    gh sends ``per_page=100`` under ``--paginate``, so the trigger is more than 100 workflows.
    """
    entries = _active_entries()
    assert len(entries) >= 2, "expected the required set to span at least two workflows"
    pages = [{"workflows": entries[:1]}, {"workflows": entries[1:]}]
    calls = _stub_gh(monkeypatch, json.dumps(pages))

    assert main(["--repo", "owner/name"]) == 0
    assert len(calls) == 1
    cmd = calls[0]["cmd"]
    assert isinstance(cmd, list)
    assert "--paginate" in cmd and "--slurp" in cmd, cmd
    assert calls[0]["encoding"] == "utf-8"


def test_a_disabled_workflow_on_page_two_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control for the two-page pass: page two's states are really read, not just tolerated."""
    entries = _active_entries()
    entries[-1] = {**entries[-1], "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries[:-1]}, {"workflows": entries[-1:]}]))
    assert main(["--repo", "owner/name"]) == 1


def test_a_list_of_workflows_is_still_read(tmp_path: Path) -> None:
    """A saved payload may be a bare workflow list, the other list shape."""
    p = tmp_path / "list.json"
    p.write_text(json.dumps(_active_entries()), encoding="utf-8")
    assert main(["--states-json", str(p)]) == 0


def test_concatenated_pages_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The output of ``--paginate`` without ``--slurp`` is not one document: unread, so exit 2."""
    page = json.dumps({"workflows": _active_entries()})
    _stub_gh(monkeypatch, page + page)
    assert main(["--repo", "owner/name"]) == 2


_GOOD = {"path": ".github/workflows/ci.yml", "state": "active"}


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"message": "Not Found"}, id="object-without-workflows"),
        pytest.param({"workflows": None}, id="workflows-null"),
        pytest.param({"workflows": "ci.yml"}, id="workflows-string"),
        pytest.param({"workflows": {"path": "ci.yml"}}, id="workflows-object"),
        pytest.param({"workflows": ["ci.yml"]}, id="workflow-entry-string"),
        pytest.param({"workflows": [None]}, id="workflow-entry-null"),
        pytest.param({"workflows": [{"state": "active"}]}, id="entry-without-path"),
        pytest.param({"workflows": [{"path": _GOOD["path"]}]}, id="entry-without-state"),
        pytest.param({"workflows": [{"path": 7, "state": "active"}]}, id="path-not-string"),
        pytest.param({"workflows": [{**_GOOD, "state": 1}]}, id="state-not-string"),
        pytest.param({"workflows": [{"path": "", "state": "active"}]}, id="path-empty"),
        pytest.param({"workflows": [{**_GOOD, "state": ""}]}, id="state-empty"),
        pytest.param({"workflows": [{"path": "   ", "state": "active"}]}, id="path-blank"),
        pytest.param({"workflows": [{**_GOOD, "state": "   "}]}, id="state-blank"),
        pytest.param(
            {"workflows": [{"path": "other/ci.yml", "state": "active"}]},
            id="path-outside-directory",
        ),
        pytest.param(
            {"workflows": [{"path": "dynamic/x/y", "state": "active"}]}, id="only-dynamic"
        ),
        pytest.param({"workflows": [{"path": ".", "state": "active"}]}, id="path-with-no-parts"),
        pytest.param([], id="empty-list"),
        pytest.param(["ci.yml"], id="list-of-strings"),
        pytest.param([None], id="list-of-null"),
        pytest.param([[_GOOD]], id="list-of-lists"),
        pytest.param([{"workflows": [_GOOD]}, "page"], id="page-then-string"),
        pytest.param([{"workflows": [_GOOD]}, _GOOD], id="page-mixed-with-workflow"),
        pytest.param([{"workflows": [_GOOD]}, {"workflows": None}], id="second-page-malformed"),
        pytest.param([{"workflows": [_GOOD]}, {"message": "error"}], id="second-page-error"),
        pytest.param(_GOOD, id="top-level-bare-workflow"),
        pytest.param("workflows", id="top-level-string"),
        pytest.param(7, id="top-level-number"),
        pytest.param(None, id="top-level-null"),
    ],
)
def test_a_malformed_shape_exits_2(tmp_path: Path, payload: object) -> None:
    """Exit 1 means "a finding", so an unreadable payload must never produce it, or a pass."""
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    assert main(["--states-json", str(p)]) == 2


@pytest.mark.parametrize(
    "template",
    [
        pytest.param("dynamic/../.github/workflows/{name}", id="traversal-out-of-dynamic"),
        pytest.param("dynamic/x/../../.github/workflows/{name}", id="deep-traversal"),
        pytest.param("dynamic/..", id="dynamic-parent"),
        pytest.param(".github/workflows/..", id="dotdot-as-the-filename"),
        pytest.param("dynamic/", id="bare-dynamic-slash"),
        pytest.param("./dynamic/x", id="dot-prefixed-dynamic"),
        pytest.param("dynamic/./.github/workflows/{name}", id="dot-segment-in-dynamic"),
        pytest.param("dynamic//x", id="doubled-slash-in-dynamic"),
    ],
)
def test_a_path_the_dynamic_skip_must_not_take_exits_2(
    monkeypatch: pytest.MonkeyPatch, template: str
) -> None:
    """Skipping one of these would hide a ``disabled_manually`` beside an active entry: a false pass."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    odd = {**entries[0], "path": template.format(name=name), "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2


@pytest.mark.parametrize(
    "path",
    [
        pytest.param("dynamic/pages/pages-build-deployment", id="dynamic"),
        pytest.param(".github/workflows/nested/other.yml", id="nested"),
    ],
)
def test_a_canonical_entry_elsewhere_is_ignored(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    """Control for the refusal above: its disabled state neither aborts nor fails the sweep."""
    other = {"path": path, "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*_active_entries(), other]}]))
    assert main(["--repo", "owner/name"]) == 0


@pytest.mark.parametrize(
    "template",
    [
        pytest.param("/.github/workflows/{name}", id="absolute"),
        pytest.param(".github/workflows/./{name}", id="dot-segment"),
        pytest.param(".github//workflows/{name}", id="doubled-slash"),
        pytest.param("./.github/workflows/{name}", id="dot-prefix"),
        pytest.param(".github/workflows/{name}/", id="trailing-slash"),
        pytest.param(".github/workflows/ {name}", id="padded-segment"),
    ],
)
def test_a_non_canonical_path_exits_2(monkeypatch: pytest.MonkeyPatch, template: str) -> None:
    """Each of these could otherwise be read as the required file, so the entry is refused: exit 2."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "path": template.format(name=name)}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2


_ELSEWHERE = [
    pytest.param(".github/workflows/nested/{name}", id="nested-under-workflows"),
    pytest.param(".github/workflows/a/b/{name}", id="deeply-nested"),
    pytest.param("dynamic/other/{name}", id="under-dynamic"),
    pytest.param(".github/workflows/nested/other.yml", id="unrelated-nested"),
]


@pytest.mark.parametrize("template", _ELSEWHERE)
def test_a_file_elsewhere_cannot_stand_in_for_an_absent_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str
) -> None:
    """Keyed on the basename, an active file here would report the required workflow as runnable."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "path": template.format(name=name)}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 1
    assert f"workflow {name} not present on the server" in capsys.readouterr().err


@pytest.mark.parametrize("template", _ELSEWHERE)
def test_a_file_elsewhere_cannot_mask_a_disabled_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str
) -> None:
    """An active same-named file beside a disabled required file leaves it reported as disabled."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    stand_in = {"path": template.format(name=name), "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, stand_in]}]))
    assert main(["--repo", "owner/name"]) == 1
    err = capsys.readouterr().err
    assert f"{name}  [state='disabled_manually']" in err, err


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(".github\\workflows\\{name}", id="backslashes"),
        pytest.param(".github/workflows\\{name}", id="mixed-separator"),
        pytest.param(".GITHUB/workflows/{name}", id="upper-case-prefix"),
        pytest.param(".github/Workflows/{name}", id="upper-case-directory"),
        pytest.param(".github/workflows/%2e/{name}", id="percent-encoded-dot"),
        pytest.param(".github/workflows/{name}\x00", id="trailing-nul"),
        pytest.param(".github/workflows/{name}\u200b", id="trailing-zero-width-space"),
        pytest.param(".github/workflows/nested\u200b/{name}", id="zero-width-in-nested"),
        pytest.param(".github/workflows/.{name}", id="leading-dot-filename"),
        pytest.param(".github/workflows/.hidden/{name}", id="leading-dot-directory"),
        pytest.param("dynamic/x\x00/{name}", id="nul-in-dynamic"),
        pytest.param("dynamic/caf\u00e9/{name}", id="non-ascii-in-dynamic"),
        pytest.param("dynamic/{name}", id="dynamic-with-one-segment"),
        pytest.param("dynamic", id="bare-dynamic"),
        pytest.param(".github/workflows", id="the-directory-itself"),
        pytest.param("vendor/.github/workflows/{name}", id="workflows-dir-further-down"),
        pytest.param(".github/workflows-old/{name}", id="sibling-directory"),
        pytest.param("{name}", id="bare-basename"),
        pytest.param("other/thing.yml", id="unrelated-elsewhere"),
    ],
)
def test_a_path_off_the_allowlist_exits_2(monkeypatch: pytest.MonkeyPatch, template: str) -> None:
    """Skipped, a disabled entry in any of these spellings would sit beside an active file: a pass."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    odd = {"path": template.format(name=name), "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2


#: The not-checked line, up to the workflow's filename.
_UNCHECKED = (
    "required contexts not checked, because a workflow entry fault may hide the state of workflow"
)

#: Spellings the allowlist refuses that name no required file: an unrelated workflow a branch
#: could add, such as one whose name holds a space or an ampersand.
_STRAY = [
    pytest.param(".github/workflows/Build & Test.yml", id="ampersand-and-spaces"),
    pytest.param(".github/workflows/build test.yml", id="space"),
    pytest.param(".github/workflows/.hidden.yml", id="leading-dot"),
]


@pytest.mark.parametrize("stray", _STRAY)
def test_a_stray_path_still_reports_a_disabled_required_workflow(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stray: str
) -> None:
    """An off-allowlist file must not hide a real finding: BACKLOG #5869.

    Aborting at the refusal printed only the refusal, so a disabled required workflow beside a
    stray branch workflow went unreported for as long as the stray file stayed. The refusal still
    exits 2, the worse of the two outcomes, and still names the path.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    odd = {"path": stray, "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [odd, *entries]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{name}  [state='disabled_manually']" in err, err
    assert f"workflow path {stray!r} is not canonical" in err, err


@pytest.mark.parametrize("stray", _STRAY)
def test_a_stray_path_still_reports_an_absent_required_workflow(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stray: str
) -> None:
    """The other finding kind: a stray that cannot spell the required file leaves it absent.

    The previous round named every absent file not checked beside any refused path, even one that
    could not spell it, which hid the absence.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    odd = {"path": stray, "state": "active"}
    kept = [entry for entry in entries if Path(str(entry["path"])).name != name]
    _stub_gh(monkeypatch, json.dumps([{"workflows": [odd, *kept]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"workflow {name} not present on the server" in err, err
    assert _UNCHECKED not in err, err
    assert f"workflow path {stray!r} is not canonical" in err, err


def test_every_stray_path_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two refused paths are both named, so renaming one does not reveal a second on the next run."""
    strays = [".github/workflows/a b.yml", ".github/workflows/c d.yml"]
    odd = [{"path": stray, "state": "active"} for stray in strays]
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*odd, *_active_entries()]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    for stray in strays:
        assert f"workflow path {stray!r} is not canonical" in err, err


def test_a_later_fault_does_not_drop_a_stray_or_a_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A conflicting repeat and a malformed entry after a stray: all three are named, and the finding.

    Raising at the first such fault would drop the strays already seen and the sweep's findings, so
    each would surface only on a later run, once the one before it cleared.
    """
    entries = _active_entries()
    disabled = Path(str(entries[0]["path"])).name
    conflicted = Path(str(entries[1]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    stray = ".github/workflows/a b.yml"
    later = [
        {**entries[1], "state": "disabled_manually"},
        # Its path spells no required file. A blank path could be any file: the test below.
        {"path": ".github/workflows/unrelated.yml", "state": 1},
    ]
    _stub_gh(
        monkeypatch,
        json.dumps(
            [{"workflows": [{"path": stray, "state": "active"}]}, {"workflows": [*entries, *later]}]
        ),
    )
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"workflow path {stray!r} is not canonical" in err, err
    assert f"workflow {conflicted} is listed with conflicting states" in err, err
    assert "lacks a usable `path` or `state`" in err, err
    assert f"{disabled}  [state='disabled_manually']" in err, err


def test_the_findings_print_before_the_faults(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """GitHub caps a step's error annotations, so strays printed first could crowd out a finding."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    strays = [{"path": f".github/workflows/s {i}.yml", "state": "active"} for i in range(12)]
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*strays, *entries]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert err.index(f"{name}  [state='disabled_manually']") < err.index("is not canonical"), err


def test_only_strays_is_not_reported_as_zero_workflows(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The API returned workflows, so the ZERO-workflows line would point at the wrong cause.

    Neither stray can spell a required file, so each required file is really absent.
    """
    strays = [".github/workflows/a b.yml", ".github/workflows/c d.yml"]
    _stub_gh(
        monkeypatch, json.dumps([{"workflows": [{"path": s, "state": "active"} for s in strays]}])
    )
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "ZERO workflows" not in err, err
    assert _UNCHECKED not in err, err
    for name in _required_workflow_files():
        assert f"workflow {name} not present on the server" in err, err
    for stray in strays:
        assert f"workflow path {stray!r} is not canonical" in err, err


def test_a_stray_repeated_by_a_page_shift_is_named_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One annotation per stray, so a page shift does not spend the step's annotation budget twice."""
    odd = {"path": ".github/workflows/a b.yml", "state": "active"}
    _stub_gh(
        monkeypatch, json.dumps([{"workflows": [odd]}, {"workflows": [odd, *_active_entries()]}])
    )
    assert main(["--repo", "owner/name"]) == 2
    assert capsys.readouterr().err.count("is not canonical") == 1


def test_a_faulty_required_entry_does_not_hide_a_disabled_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A fault on one required file's entry leaves it not checked; another file's disabled state prints."""
    entries = _active_entries()
    faulty = Path(str(entries[0]["path"])).name
    disabled = Path(str(entries[1]["path"])).name
    entries[0] = {**entries[0], "path": f".github/workflows/ {faulty}"}
    entries[1] = {**entries[1], "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{disabled}  [state='disabled_manually']" in err, err
    assert f"{_UNCHECKED} {faulty}: " in err, err


def test_a_disguised_required_entry_is_not_called_absent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-f561f51431 finding 2: the server lists the file, under a spelling it refuses.

    "not present on the server" would send an operator after a missing file instead of a bad entry.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "path": f".github/workflows/ {name}"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "not present on the server" not in err, err
    assert f"{_UNCHECKED} {name}: " in err, err


def _error_lines(err: str) -> list[str]:
    return [line for line in err.splitlines() if line.startswith("::error::")]


def test_a_fault_on_every_entry_names_the_cause_first(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-f561f51431 finding 1: every entry refused, so no state was read at all.

    No required file may be called absent, and the cause must be the first annotation, inside
    GitHub's per-step cap of 10.
    """
    entries = [{**entry, "path": "/" + str(entry["path"])} for entry in _active_entries()]
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "not present on the server" not in err, err
    first = _error_lines(err)[0]
    assert "could not read workflow state" in first and "is not canonical" in first, err


def test_a_conflict_on_every_required_file_is_not_the_vault_shape(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-f561f51431 finding 3: every required file listed both active and deleted.

    Which record is true is unknown, so neither the EVERY banner nor the re-enable hint may fire,
    and the conflicts, the true cause, come first.
    """
    entries = _active_entries()
    deleted = [{**entry, "state": "deleted"} for entry in entries]
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}, {"workflows": deleted}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "EVERY required context" not in err, err
    assert "gh workflow enable" not in err, err
    assert "[state='deleted']" not in err, err
    assert "is listed with conflicting states" in _error_lines(err)[0], err


def test_two_different_malformed_entries_are_both_counted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One line each, though the message names neither entry, so fixing one does not hide the other."""
    bad = [{"path": "x", "state": 1}, {"path": 2, "state": "active"}]
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*bad, *_active_entries()]}]))
    assert main(["--repo", "owner/name"]) == 2
    assert capsys.readouterr().err.count("lacks a usable `path` or `state`") == 2


def test_a_broken_read_inside_an_entry_still_aborts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A RecursionError is a broken read, not one bad entry, so it is not collected as a fault."""

    def recurse(_: str) -> str | None:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("scripts.ci.check_required_workflow_state._direct_workflow_file", recurse)
    _stub_gh(monkeypatch, json.dumps([{"workflows": _active_entries()}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert "RecursionError" in err, err
    assert "checked" not in out, out


def test_a_conflict_listed_active_first_is_named_not_passed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The first record seen does not decide a conflicting required file: it is named not checked."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    later = {**entries[0], "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}, {"workflows": [later]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{_UNCHECKED} {name}: " in err, err
    assert f"workflow {name} is listed with conflicting states" in err, err


def test_a_conflict_between_non_active_records_is_still_a_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-fcbbf11565 finding 1: no record says the file can run, so it cannot."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    first = {**entries[0], "state": "disabled_inactivity"}
    later = {**entries[0], "state": "disabled_manually"}
    _stub_gh(
        monkeypatch, json.dumps([{"workflows": [first, *entries[1:]]}, {"workflows": [later]}])
    )
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{name}  [state='disabled_inactivity' or 'disabled_manually']" in err, err
    assert f"workflow {name} is listed with conflicting states" in err, err
    assert _UNCHECKED not in err, err


def test_a_malformed_entry_with_a_canonical_path_marks_only_its_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A bad state on a named file leaves that file unchecked, and another absent one is absent."""
    entries = _active_entries()
    files = sorted({Path(str(entry["path"])).name for entry in entries})
    assert len(files) >= 2, files
    suspect, absent = files[0], files[1]
    kept = [entry for entry in entries if Path(str(entry["path"])).name != absent]
    bad = {"path": f".github/workflows/{suspect}", "state": "active "}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*kept, bad]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{_UNCHECKED} {suspect}: " in err, err
    assert f"workflow {absent} not present on the server" in err, err


@pytest.mark.parametrize(
    "state", [pytest.param(None, id="null"), pytest.param("disabled_manually ", id="padded")]
)
def test_a_malformed_record_beside_a_disabled_one_leaves_it_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], state: str | None
) -> None:
    """The malformed record may be the true one, so "disabled" would be a guess, not a reading."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    dup = {"path": f".github/workflows/{name}", "state": state}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, dup]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{_UNCHECKED} {name}: " in err, err
    assert "[state=" not in err, err
    assert "gh workflow enable" not in err, err


def test_a_malformed_nested_entry_leaves_an_absence_absent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A malformed entry on a canonical nested path can be no required file, so it marks none."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    kept = [entry for entry in entries if Path(str(entry["path"])).name != name]
    bad = {"path": ".github/workflows/sub/x.yml", "state": None}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*kept, bad]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"workflow {name} not present on the server" in err, err
    assert _UNCHECKED not in err, err


def test_both_finding_kinds_print_in_one_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An absent required file does not hide a disabled one until the next run (#8308 item 2)."""
    files = sorted(_required_workflow_files())
    states = dict.fromkeys(files[1:], "active")
    states[files[1]] = "disabled_manually"
    assert main(["--states-json", str(_write(tmp_path, states))]) == 1
    err = capsys.readouterr().err
    assert f"workflow {files[0]} not present on the server" in err, err
    assert f"{files[1]}  [state='disabled_manually']" in err, err


def test_one_unchecked_file_beside_disabled_ones_is_not_the_vault_shape(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One file's state unknown, every other disabled: the EVERY banner would be a false claim."""
    entries = [{**entry, "state": "disabled_manually"} for entry in _active_entries()]
    active = {**entries[0], "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}, {"workflows": [active]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "[state='disabled_manually']" in err, err
    assert "EVERY required context" not in err, err


def test_the_vault_shape_banner_still_fires_beside_a_stray(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control for the test above: every file read and disabled is the vault shape, stray or not."""
    entries = [{**entry, "state": "disabled_manually"} for entry in _active_entries()]
    stray = {"path": ".github/workflows/a b.yml", "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, stray]}]))
    assert main(["--repo", "owner/name"]) == 2
    assert "EVERY required context" in capsys.readouterr().err


def test_one_unchecked_line_per_workflow_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A file owning several contexts spends one annotation, not one per context."""
    entries = _active_entries()
    owners = [resolve(ctx) for ctx in required_contexts()]
    counts: dict[str, int] = {}
    for where in owners:
        assert where is not None
        counts[where[0]] = counts.get(where[0], 0) + 1
    busiest = max(counts, key=lambda name: counts[name])
    assert counts[busiest] >= 2, counts
    later = [
        {**entry, "state": "disabled_manually"}
        for entry in entries
        if Path(str(entry["path"])).name == busiest
    ]
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}, {"workflows": later}]))
    assert main(["--repo", "owner/name"]) == 2
    assert capsys.readouterr().err.count(f"{_UNCHECKED} {busiest}: ") == 1


def test_a_stray_repeated_with_another_state_is_named_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The refusal names the path, so a page shift's repeat with a new state adds no annotation."""
    odd = {"path": ".github/workflows/a b.yml", "state": "active"}
    moved = {**odd, "state": "disabled_manually"}
    _stub_gh(
        monkeypatch, json.dumps([{"workflows": [odd]}, {"workflows": [moved, *_active_entries()]}])
    )
    assert main(["--repo", "owner/name"]) == 2
    assert capsys.readouterr().err.count("is not canonical") == 1


def test_a_stray_path_with_no_finding_prints_no_success_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control: with every required workflow active, the refusal alone still exits 2, unpraised."""
    odd = {"path": ".github/workflows/a b.yml", "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [odd, *_active_entries()]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert "belong to active workflows" not in out, out
    assert "could not read workflow state" in err, err


def _contexts_owned_by(name: str) -> int:
    """How many required contexts resolve to the workflow file ``name``."""
    return sum(1 for ctx in required_contexts() if (resolve(ctx) or ("",))[0] == name)


@pytest.mark.parametrize(
    "state",
    [
        pytest.param(None, id="null"),
        pytest.param("disabled_manually ", id="padded-non-active"),
        pytest.param(7, id="number"),
    ],
)
def test_a_malformed_only_record_is_not_called_absent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], state: object
) -> None:
    """Review round-858933ea03 gap 1: the server lists the file, under a record it cannot read.

    "not present on the server" would print before the true cause and send an operator after a
    missing file.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {"path": entries[0]["path"], "state": state}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "not present on the server" not in err, err
    assert f"{_UNCHECKED} {name}: " in err, err
    assert "could not read workflow state" in _error_lines(err)[0], err


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(".github/workflows/sub/x.yml", id="nested"),
        pytest.param("dynamic/pages/pages-build-deployment", id="dynamic"),
    ],
)
def test_a_malformed_entry_elsewhere_alone_is_the_zero_shape(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], path: str
) -> None:
    """Review round-858933ea03 gap 2: no entry can be a direct file, so ZERO is a reading.

    Calling every required file absent, with the fault last, would bury the cause.
    """
    _stub_gh(monkeypatch, json.dumps([{"workflows": [{"path": path, "state": None}]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "the API returned ZERO workflows" in _error_lines(err)[0], err
    assert "lacks a usable `path` or `state`" in err, err
    assert "not present on the server" not in err, err
    assert _UNCHECKED not in err, err


def test_a_pathless_entry_alone_is_not_the_zero_shape(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control for the test above: an entry with no path may be any file, so zero is not read."""
    _stub_gh(monkeypatch, json.dumps([{"workflows": [{"path": None, "state": "active"}]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "ZERO workflows" not in err, err
    assert "not present on the server" not in err, err
    assert "could not read workflow state" in _error_lines(err)[0], err
    for name in _required_workflow_files():
        assert f"{_UNCHECKED} {name}: " in err, err


#: Characters that pass for others or for nothing: a zero-width space, a Hangul filler (a letter),
#: a Braille blank (a symbol), a division slash, and a Cyrillic small a.
_ZWSP, _FILLER, _BLANK, _SLASH, _CYRILLIC_A = map(chr, (0x200B, 0x3164, 0x2800, 0x2215, 0x0430))


@pytest.mark.parametrize(
    ("template", "scope"),
    [
        pytest.param("/.github/workflows/{name}", "all", id="slash"),
        pytest.param(".github/workflows/{name}" + _ZWSP, "all", id="zwsp"),
        pytest.param(".github/workflows/{name}" + _FILLER, "all", id="hangul-filler"),
        pytest.param(".github/workflows/{name}" + _BLANK, "all", id="braille-blank"),
        pytest.param(".github/workflows" + _SLASH + "{name}", "all", id="division-slash"),
        pytest.param(".GITHUB\\workflows\\{upper}", "all", id="case-and-sep"),
        pytest.param(".github/workflows/" + _CYRILLIC_A + "{tail}", "all", id="non-ascii-letter"),
        pytest.param(".github/workflows/{name}@refs/heads/main", "one", id="ref-suffix"),
        pytest.param(".github/workflows/{stem}%252E{ext}", "all", id="double-percent"),
        pytest.param(".github/workflows/{name} ", "one", id="trailing-space"),
        pytest.param(".github/workflows/{name}@main", "one", id="at-suffix"),
        pytest.param(".github/workflows/.{upper}", "one", id="dot-and-case"),
    ],
)
def test_a_refused_path_that_may_be_an_active_file_leaves_it_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str, scope: str
) -> None:
    """Review round-858933ea03 gap 3, and round-7e0d03c6aa findings 1 to 3 and 6.

    The refused record may be the true one, listed disabled, so counting the file as checked and
    active would be a guess. A path compared by name marks only the file it names; any other may
    be a spelling of any file.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    stem, dot, ext = name.rpartition(".")
    assert dot, name
    path = template.format(name=name, upper=name.upper(), tail=name[1:], stem=stem, ext=ext)
    odd = {"path": path, "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert f"{_UNCHECKED} {name}: " in err, err
    total = len(required_contexts())
    hidden = total if scope == "all" else _contexts_owned_by(name)
    assert f"checked {total - hidden} of {total} " in out, out
    assert "belong to active workflows" not in out, out
    if scope == "all":
        for other in _required_workflow_files():
            assert f"{_UNCHECKED} {other}: " in err, err
    assert "EVERY required context" not in err, err


@pytest.mark.parametrize(
    ("template", "scope"),
    [
        pytest.param(".github/workflows/{name} (old)", "one", id="name-then-suffix"),
        pytest.param(".github/workflows/{shape}", "all", id="non-ascii-in-its-shape"),
        pytest.param(".github/workflows/" + chr(0x6D4B) * 3 + ".yml", "all", id="short-non-ascii"),
        pytest.param(".github/workflows/" + chr(0x6D4B) * 40 + ".yml", "all", id="long-non-ascii"),
    ],
)
def test_a_stray_that_may_spell_a_disabled_file_names_it_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str, scope: str
) -> None:
    """The fold's chosen over-match, round-7e0d03c6aa finding 4: the safe direction, still exit 2.

    A stray that begins with a required file's name may be that file's true record, so the
    disabled state is not printed as read, and only that file is marked. A stray holding a
    character outside printable ASCII may be any file's record (round-512a274740 findings 1, 3
    and 4), so every file is marked.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    shape = "".join(chr(0x6D4B) if ch.isalnum() else ch for ch in name)
    entries[0] = {**entries[0], "state": "disabled_manually"}
    odd = {"path": template.format(name=name, shape=shape), "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert f"{_UNCHECKED} {name}: " in err, err
    assert "[state='disabled_manually']" not in err, err
    total = len(required_contexts())
    hidden = total if scope == "all" else _contexts_owned_by(name)
    assert f"checked {total - hidden} of {total} " in out, out
    if scope == "all":
        for other in _required_workflow_files():
            assert f"{_UNCHECKED} {other}: " in err, err
    assert "EVERY required context" not in err, err


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(".github/workflows/nightly {name}", id="name-after-a-word"),
    ],
)
def test_a_stray_that_cannot_spell_a_disabled_file_keeps_its_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str
) -> None:
    """Round-4fc482b4ce finding 5: a word before the name makes it another file's name.

    A non-ASCII stray no longer belongs here: it may be any file, the test above.
    """
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    assert len(name.split(".")[0]) > 3, name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    odd = {"path": template.format(name=name), "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{name}  [state='disabled_manually']" in err, err
    assert f"{_UNCHECKED} {name}: " not in err, err


def test_a_non_ascii_stray_leaves_every_file_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round-512a274740 findings 1, 3 and 4 reverse round-4fc482b4ce finding 4's vault shape.

    A character outside printable ASCII may hide a letter of any file's name, so one accented
    branch workflow beside every file disabled leaves each not checked, and the EVERY banner,
    which would be a guess, does not print. The run still exits 2.
    """
    entries = [{**entry, "state": "disabled_manually"} for entry in _active_entries()]
    stray = {"path": ".github/workflows/d" + chr(0xE9) + "ploiement.yml", "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, stray]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert "EVERY required context" not in err, err
    assert f"checked 0 of {len(required_contexts())} " in out, out
    for name in _required_workflow_files():
        assert f"{_UNCHECKED} {name}: " in err, err


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(".github/workflows/c" + _FILLER + "i.yml", id="hangul-filler-inside"),
        pytest.param(".github/workflows/" + chr(0x24D2) + "i.yml", id="circled-c"),
        pytest.param(".github/workflows/c" + chr(0x2223) + "a.yml", id="divides-for-l"),
        pytest.param(
            ".github/workflows/backlog-hygie" + chr(0x0149) + "e.yml", id="casefold-grows"
        ),
        pytest.param(".github/workflows/backlog\thygiene.yml", id="tab-between-runs"),
        pytest.param(".github/workflows/backlog\x00hygiene.yml", id="nul-between-runs"),
    ],
)
def test_a_refused_path_outside_printable_ascii_may_be_any_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], path: str
) -> None:
    """Review round-512a274740 findings 1, 3 and 4: a disabled stray beside every file active.

    A lookalike, an invisible letter, a casefold that grows a character, or a control character
    each moved the fold off the name it may spell, so that file was counted checked and active.
    """
    assert {"ci.yml", "cla.yml", "backlog-hygiene.yml"} <= _required_workflow_files()
    odd = {"path": path, "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*_active_entries(), odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    total = len(required_contexts())
    assert f"checked 0 of {total} " in out, out
    for name in _required_workflow_files():
        assert f"{_UNCHECKED} {name}: " in err, err
    assert "EVERY required context" not in err, err


def test_a_filler_before_the_only_record_is_not_called_absent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-512a274740 finding 1: ci.yml listed only as a Hangul filler then ``ci.yml``."""
    entries = [e for e in _active_entries() if Path(str(e["path"])).name != "ci.yml"]
    assert len(entries) < len(_active_entries())
    odd = {"path": ".github/workflows/" + _FILLER + "ci.yml", "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "workflow ci.yml not present on the server" not in err, err
    assert f"{_UNCHECKED} ci.yml: " in err, err


def test_a_malformed_entry_for_an_empty_skeleton_alone_is_not_the_zero_shape(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round-512a274740 finding 8: ``_`` is a direct file, so the API returned one.

    Its reach had an empty skeleton, equal by value to the reach of a fault that names no direct
    file, so ZERO printed.
    """
    bad = {"path": ".github/workflows/_", "state": None}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [bad]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert "ZERO workflows" not in err, err
    assert "lacks a usable `path` or `state`" in err, err


@pytest.mark.parametrize(
    ("template", "reach"),
    [
        pytest.param(".github/workflows/old stuff/x.yml", "none", id="refused-nested"),
        pytest.param(".github/workflows/{stem}&#46;{ext}", "all", id="html-escape"),
        pytest.param(".github/workflows/{stem}=2E{ext}", "all", id="qp-escape"),
        pytest.param(".github/workflows/x/../{name}", "all", id="dot-dot-segment"),
    ],
)
def test_what_a_refused_path_reaches_beside_disabled_files(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], template: str, reach: str
) -> None:
    """Round-4fc482b4ce findings 1 and 6: a nested refusal hides nothing, an escape may be any file."""
    entries = [{**entry, "state": "disabled_manually"} for entry in _active_entries()]
    name = Path(str(entries[0]["path"])).name
    stem, _, ext = name.rpartition(".")
    odd = {"path": template.format(name=name, stem=stem, ext=ext), "state": "active"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, odd]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    total = len(required_contexts())
    assert f"checked {total if reach == 'none' else 0} of {total} " in out, out


def test_a_malformed_record_for_a_longer_canonical_name_hides_no_other_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Round-4fc482b4ce finding 3: a canonical path names one file exactly, not every file inside it."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    bad = {"path": f".github/workflows/nightly-{name}", "state": None}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, bad]}]))
    assert main(["--repo", "owner/name"]) == 2
    err = capsys.readouterr().err
    assert f"{name}  [state='disabled_manually']" in err, err
    assert _UNCHECKED not in err, err


@pytest.mark.parametrize(
    ("fault", "scope"),
    [
        pytest.param({"path": ".github/workflows/{name}", "state": None}, "one", id="bad-state"),
        pytest.param(
            {"path": " .github/workflows/{name}", "state": "disabled_manually"},
            "all",
            id="padded-path",
        ),
    ],
)
def test_a_malformed_record_that_may_be_an_active_file_leaves_it_not_checked(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: dict[str, object],
    scope: str,
) -> None:
    """Review round-858933ea03 gap 3, for a malformed entry rather than a refused path."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    path = str(fault["path"]).format(name=name)
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, {**fault, "path": path}]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert f"{_UNCHECKED} {name}: " in err, err
    total = len(required_contexts())
    hidden = total if scope == "all" else _contexts_owned_by(name)
    assert f"checked {total - hidden} of {total} " in out, out


def test_a_pathless_fault_leaves_every_file_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Gap 3 at its widest: an entry with no path may be a record of any file."""
    entries = [{**entry, "state": "disabled_manually"} for entry in _active_entries()]
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, {"path": "   ", "state": 1}]}]))
    assert main(["--repo", "owner/name"]) == 2
    out, err = capsys.readouterr()
    assert f"checked 0 of {len(required_contexts())} " in out, out
    assert "EVERY required context" not in err, err
    assert "gh workflow enable" not in err, err
    assert "could not read workflow state" in _error_lines(err)[0], err


def test_a_non_ascii_stray_cannot_crash_a_cp1252_console(tmp_path: Path) -> None:
    """A CJK stray now reaches the sweep's output, and must not crash it into exit 1, the findings code.

    Python's stderr escapes what it cannot encode, so this passes without any handling in the script.
    It guards a change to that stream, such as a reconfigure to ``strict``.
    """
    stray = {"path": ".github/workflows/\u4e2d.yml", "state": "active"}
    p = tmp_path / "states.json"
    p.write_text(json.dumps([*_active_entries(), stray]), encoding="utf-8")
    script = _ROOT / "scripts" / "ci" / "check_required_workflow_state.py"
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, str(script), "--states-json", str(p)],
        capture_output=True,
        timeout=120,
        cwd=_ROOT,
        env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"},
    )
    assert out.returncode == 2, out.stderr
    assert b"is not canonical" in out.stderr, out.stderr
    # The positive control: the character arrived escaped, so cp1252 really was the encoding.
    assert b"\\u4e2d" in out.stderr, out.stderr


_UNRELATED_CONFLICT = [
    {"path": ".github/workflows/not-required.yml", "state": "active"},
    {"path": ".github/workflows/not-required.yml", "state": "disabled_manually"},
]


def test_a_conflict_on_an_unrelated_workflow_keeps_the_real_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A conflicting repeat on a file no required context resolves to keeps the real finding."""
    entries = _active_entries()
    name = Path(str(entries[0]["path"])).name
    entries[0] = {**entries[0], "state": "disabled_manually"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*entries, *_UNRELATED_CONFLICT]}]))
    assert main(["--repo", "owner/name"]) == 1
    assert f"{name}  [state='disabled_manually']" in capsys.readouterr().err


def test_a_conflict_on_an_unrelated_workflow_alone_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control: with every required workflow active, that conflict is not a failure at all."""
    _stub_gh(monkeypatch, json.dumps([{"workflows": [*_active_entries(), *_UNRELATED_CONFLICT]}]))
    assert main(["--repo", "owner/name"]) == 0


def test_an_interior_newline_in_state_cannot_forge_an_annotation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Printed raw, the text after the newline would be its own ``::error::`` workflow command."""
    entries = _active_entries()
    entries[0] = {**entries[0], "state": "disabled\n::error::forged"}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 1
    err = capsys.readouterr().err
    assert not any(line.startswith("::error::forged") for line in err.splitlines()), err
    assert "disabled\\n::error::forged" in err, err


@pytest.mark.parametrize(
    "blocked",
    [
        pytest.param(("yaml",), id="no-pyyaml-with-pytest"),
        pytest.param(("yaml", "pytest"), id="no-pyyaml-no-pytest"),
        pytest.param(("tests._workflow_contexts",), id="no-resolver"),
    ],
)
def test_an_unimportable_dependency_exits_2(blocked: tuple[str, ...]) -> None:
    """Exit 1 is the findings code, and an uncaught import error would exit 1 too."""
    script = _ROOT / "scripts" / "ci" / "check_required_workflow_state.py"
    probe = (
        "import runpy, sys\n"
        f"sys.modules.update(dict.fromkeys({blocked!r}))\n"
        f"sys.argv = [{str(script)!r}, '--states-json', 'absent.json']\n"
        f"runpy.run_path({str(script)!r}, run_name='__main__')\n"
    )
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-c", probe], capture_output=True, text=True, timeout=120, cwd=_ROOT
    )
    assert out.returncode == 2, out.stderr
    assert "::error::" in out.stderr, out.stderr


@pytest.mark.parametrize(
    ("field", "template"),
    [
        pytest.param("path", "{} ", id="path-trailing-space"),
        pytest.param("path", " {}", id="path-leading-space"),
        pytest.param("path", "{}\n", id="path-trailing-newline"),
        pytest.param("state", "{} ", id="state-trailing-space"),
        pytest.param("state", " {}", id="state-leading-space"),
        pytest.param("state", "{}\t", id="state-trailing-tab"),
    ],
)
def test_a_padded_value_is_malformed(
    monkeypatch: pytest.MonkeyPatch, field: str, template: str
) -> None:
    """Padding is a bad payload, exit 2. It is not a disabled or absent workflow, exit 1."""
    entries = _active_entries()
    entries[0] = {**entries[0], field: template.format(entries[0][field])}
    _stub_gh(monkeypatch, json.dumps([{"workflows": entries}]))
    assert main(["--repo", "owner/name"]) == 2


@pytest.fixture
def repoint_workflows(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Path], None]]:
    """Point the memoised workflow scan at a directory, and leave no cached scan of it behind."""

    def repoint(workflows: Path) -> None:
        monkeypatch.setattr(workflow_contexts, "WORKFLOWS", workflows)
        workflow_contexts._reportable_contexts.cache_clear()

    yield repoint
    workflow_contexts._reportable_contexts.cache_clear()


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"\xff\xfe not utf-8", id="undecodable"),
        pytest.param(b"jobs: [unclosed", id="invalid-yaml"),
        pytest.param(b"- a list\n", id="not-a-mapping"),
        pytest.param(b"jobs: [a, b]\n", id="jobs-not-a-mapping"),
        pytest.param(b"jobs:\n  build: text\n", id="job-not-a-mapping"),
    ],
)
def test_a_bad_local_workflow_file_exits_2(
    tmp_path: Path, repoint_workflows: Callable[[Path], None], content: bytes
) -> None:
    """Failing to read our own files is "could not measure", never the findings code."""
    states = _write(tmp_path, dict.fromkeys(_required_workflow_files(), "active"))
    workflows = tmp_path / "workflows"
    workflows.mkdir()
    (workflows / "bad.yml").write_bytes(content)
    repoint_workflows(workflows)
    assert main(["--states-json", str(states)]) == 2


@pytest.mark.parametrize(
    "create", [pytest.param(True, id="empty"), pytest.param(False, id="absent")]
)
def test_a_local_workflow_directory_with_no_jobs_exits_2(
    tmp_path: Path, repoint_workflows: Callable[[Path], None], create: bool
) -> None:
    """A bad checkout globs to nothing, which must not read as every context being unresolved."""
    states = _write(tmp_path, dict.fromkeys(_required_workflow_files(), "active"))
    workflows = tmp_path / "workflows"
    if create:
        workflows.mkdir()
    repoint_workflows(workflows)
    assert main(["--states-json", str(states)]) == 2


def test_an_unopenable_workflow_file_exits_2(
    tmp_path: Path, repoint_workflows: Callable[[Path], None]
) -> None:
    """A directory named like a workflow raises ``OSError`` on read, on every platform."""
    states = _write(tmp_path, dict.fromkeys(_required_workflow_files(), "active"))
    workflows = tmp_path / "workflows"
    (workflows / "bad.yml").mkdir(parents=True)
    repoint_workflows(workflows)
    assert main(["--states-json", str(states)]) == 2


@pytest.mark.parametrize(
    "content", [pytest.param(None, id="missing"), pytest.param(b"\xff\xfe", id="undecodable")]
)
def test_an_unreadable_required_contexts_file_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes | None
) -> None:
    states = _write(tmp_path, dict.fromkeys(_required_workflow_files(), "active"))
    contexts = tmp_path / "required-contexts.txt"
    if content is not None:
        contexts.write_bytes(content)
    monkeypatch.setattr(workflow_contexts, "CANONICAL_CONTEXTS", contexts)
    assert main(["--states-json", str(states)]) == 2


def test_undecodable_bytes_exit_2(tmp_path: Path) -> None:
    """Bytes that are not UTF-8 are one more unreadable payload."""
    p = tmp_path / "bad.json"
    p.write_bytes(b'{"workflows": "\xff"}')
    assert main(["--states-json", str(p)]) == 2


def test_a_context_whose_workflow_is_absent_server_side_is_reported(tmp_path: Path) -> None:
    """A required context pointing at a workflow the server does not have is equally unreportable.

    Distinct from the disabled case — the file may exist on a branch but never have landed on the
    default branch, so GitHub has no workflow to run.
    """
    files = sorted(_required_workflow_files())
    states = dict.fromkeys(files[1:], "active")  # first workflow simply absent
    assert main(["--states-json", str(_write(tmp_path, states))]) == 1


def test_it_reuses_the_shared_resolver_rather_than_a_second_copy() -> None:
    """One context->workflow mapping, two callers.

    A second implementation is the drift this repo keeps writing parity tests to catch (ruff/bandit
    scan scope; the required-set prose). If the script ever grows its own parser, this fails and forces
    that to be a deliberate decision.
    """
    src = (_ROOT / "scripts" / "ci" / "check_required_workflow_state.py").read_text(
        encoding="utf-8"
    )
    assert "from tests._workflow_contexts import" in src, (
        "the reachability check no longer imports the shared resolver — it has grown a second "
        "context->workflow mapping, which will drift from tests/_workflow_contexts.py"
    )


def test_the_script_imports_without_pytest_installed() -> None:
    """The CI job installs the SCANNER lock, not the test toolchain — so pytest is absent there.

    This is the regression that broke PR #76's first run. ``tests/_workflow_contexts`` did
    ``import pytest`` at module scope (only to reach ``importorskip("yaml")``), so the script died on
    ``ModuleNotFoundError: No module named 'pytest'`` in CI while passing locally, where a dev venv has
    pytest. A pure environment difference — exactly the class this repo keeps getting bitten by.

    Asserted by importing in a SUBPROCESS and checking ``pytest`` never entered ``sys.modules``. Testing
    it in-process would be meaningless: pytest is, by definition, already imported when this runs.
    """
    probe = (
        "import sys; "
        "sys.path.insert(0, r'" + str(_ROOT) + "'); "
        "import tests._workflow_contexts as m; "
        "assert m.required_contexts(), 'resolver returned no contexts'; "
        "print('PYTEST_IMPORTED' if 'pytest' in sys.modules else 'CLEAN')"
    )
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, "-c", probe], capture_output=True, text=True, timeout=120
    )
    assert out.returncode == 0, f"importing the resolver failed:\n{out.stderr}"
    assert "CLEAN" in out.stdout, (
        "importing tests/_workflow_contexts pulled in pytest. The CI job for "
        "scripts/ci/check_required_workflow_state.py installs only ci/locks/ci-scanners.lock, so a "
        "pytest import there is a hard failure. Import yaml directly and fall back to importorskip "
        f"only when it is absent.\nstdout: {out.stdout}\nstderr: {out.stderr}"
    )


def test_the_workflow_is_scheduled_and_least_privilege() -> None:
    """Per-PR alone cannot catch it: a workflow disabled AFTER the last PR has no PR to be caught on."""
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(
        (_ROOT / ".github" / "workflows" / "required-workflow-state.yml").read_text(
            encoding="utf-8"
        )
    )
    on = doc.get(True, doc.get("on"))
    assert isinstance(on, dict) and "schedule" in on, (
        f"required-workflow-state.yml must run on a schedule; `on:` is {on!r}. A workflow disabled "
        "after the last PR is invisible to any per-PR check."
    )
    job = doc["jobs"]["reachable"]
    assert job.get("permissions") == {"contents": "read", "actions": "read"}, (
        f"job permissions are {job.get('permissions')!r} — it needs `actions: read` to read workflow "
        "state and nothing more. Notably NOT the admin scope that reading branch protection requires."
    )
