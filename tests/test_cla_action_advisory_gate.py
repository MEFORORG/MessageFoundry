# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The advisory gate over the vendored CLA action's declared closure (BACKLOG #1578).

THE ACCEPTANCE, quoted from the ledger row: *demonstrate that a known-vulnerable dependency inside
that bundle would be reported. A gate whose success cannot be distinguished from its absence is the
thing to avoid here.* So most tests below are controls: each plants one failure the gate exists to
catch and requires the gate to name it.

NO NETWORK. The report the gate judges is npm's verbatim stdout from ``npm audit --json``. It was
taken on 2026-12-05 with npm 11.19.0, through this gate's own runner, against the vendored lockfile.
It lives under ``tests/fixtures/cla_action_audit/``. It replaced the 2026-11-23 reading, also npm
11.19.0, after GitHub published cross-spawn GHSA-ghv9-86vm-4v8m and GHSA-w3gc-668g-rf8f and glob
GHSA-c6wh-w8c3-cv3g; the baseline took GHSA-ghv9-86vm-4v8m on 2026-12-02 without a fresh reading.
The findings the gate compares differ by exactly those three, and the dependency counts are
unchanged. Twenty ``vulnerabilities`` entries were added, glob and nineteen packages that reach it,
with the moderate and total counts up by twenty. Two entries changed. cross-spawn's ``via`` gained
its two new advisories, one record per range of each, its range widened, and its severity rose
from high to critical, so the high count is down by one and the critical count up by one.
flat-cache's ``via`` gained rimraf and its range widened. The 2026-11-23 reading had replaced the
2026-10-31 one, also npm 11.19.0, after GitHub withdrew deepmerge GHSA-gcqx-w48m-w2h4 and narrowed
the ranges of lodash GHSA-f23m-r3pf-42rh and minimatch GHSA-g3hv-75wg-m249 so they no longer cover
the locked versions. The findings the gate compares differ by exactly those three. The dependency
counts are unchanged. Seven ``vulnerabilities`` entries were removed, deepmerge and the six
packages that reached it, with the low and total counts down by seven. Two entries changed, lodash
and minimatch, in their ``via`` and ``range`` fields only. Each ``via`` lost the removed advisory.
lodash's also re-issued GHSA-xxjr-mmjv-4gpg under a new npm source id with ``_.pullAt`` added to
its title; the baseline's header says what that means. The 2026-10-31 reading had replaced the
2026-10-28 one, also npm 11.19.0, after GitHub published minimatch GHSA-g3hv-75wg-m249. The
findings the gate compares differ by exactly that one. The ``vulnerabilities`` entries and the
counts are unchanged in number, and the only entry that moved is minimatch, whose ``via`` gains the
advisory and whose ``range`` widens. The 2026-10-28 reading had replaced the 2026-10-24 one, also
npm 11.19.0, after GitHub published deepmerge GHSA-gcqx-w48m-w2h4. Those two differ by exactly that
one finding, plus seven ``vulnerabilities`` entries, deepmerge and six packages that reach it, with
the low and total counts up by seven; every entry the 2026-10-24 reading held is unchanged. The
2026-10-24 reading had itself replaced the 2026-10-07 one, taken with npm 11.5.2, after GitHub
withdrew two advisories. Those two readings' findings differed by exactly the two withdrawn ids.
Other fields differed too: some followed from the withdrawals, such as the braces and js-yaml ranges
and js-yaml's ``via``, and the rest, such as some ``effects`` and ``fixAvailable`` values, were not
traced to a cause. The live call is replaced by an injected runner, so nothing here needs npm.

THE FALSE CLEAN IS A RECORDED READING, NOT A GUESS. :data:`_NO_MANIFEST_REPORT` is npm's verbatim
output with the lockfile and no ``package.json``. The gate must fail it even with an EMPTY baseline,
or it would pass on an audit that saw nothing.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import shutil
import threading
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from tests._workflow_contexts import jobs_of

REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS = REPO_ROOT / "scripts" / "security"
_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "cla_action_audit" / "npm-audit-2026-12-05.json"


def _load(name: str) -> ModuleType:
    """Load a standalone CI script by path; neither is part of the ``messagefoundry`` package."""
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load("audit_cla_action_lockfile")

#: Read once. No test mutates these; a test that needs a changed copy builds its own.
_REPORT_TEXT = _FIXTURE.read_text(encoding="utf-8")
_REPORT: dict[str, Any] = json.loads(_REPORT_TEXT)
_FOUND: set[tuple[str, str]] = set(gate.findings(_REPORT))
_LOCK_BYTES = (REPO_ROOT / gate.LOCK_PATH).read_bytes()
_LOCK: dict[str, Any] = json.loads(_LOCK_BYTES)
_EXPECTED: int = gate.lock_entry_count(_LOCK)

#: npm 11.5.2's output with the lockfile present and no package.json, recorded 2026-09-29.
_NO_MANIFEST_REPORT: dict[str, Any] = {
    "auditReportVersion": 2,
    "vulnerabilities": {},
    "metadata": {
        "vulnerabilities": {
            "info": 0,
            "low": 0,
            "moderate": 0,
            "high": 0,
            "critical": 0,
            "total": 0,
        },
        "dependencies": {
            "prod": 3,
            "dev": 3,
            "optional": 1,
            "peer": 0,
            "peerOptional": 0,
            "total": 6,
        },
    },
}

#: npm's stdout when the advisory endpoint cannot be reached, recorded 2026-09-29.
_TRANSPORT_ERROR = json.dumps(
    {
        "message": "request to https://127.0.0.1:9/-/npm/v1/security/advisories/bulk failed, "
        "reason: connect ECONNREFUSED 127.0.0.1:9",
        "error": {"summary": "", "detail": ""},
    }
)

#: A runtime dependency's advisory, used as the planted "new" finding.
_LODASH = ("GHSA-r5fr-rjxr-66jc", "lodash")


def _evaluate(report: dict[str, Any], baseline: set[tuple[str, str]]) -> list[str]:
    problems: list[str] = gate.evaluate(
        gate.audited_total(report), gate.findings(report), baseline, _EXPECTED
    )
    return problems


def _as_toml(baseline: set[tuple[str, str]]) -> str:
    return "".join(
        f'[[advisory]]\nid = "{ident}"\npackage = "{package}"\n\n'
        for ident, package in sorted(baseline)
    )


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A throwaway root holding the three files the script reads, with a baseline matching the fixture."""
    for relative in (gate.LOCK_PATH, gate.RECORD_PATH):
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / relative, destination)
    baseline = tmp_path / gate.BASELINE_PATH
    baseline.parent.mkdir(parents=True, exist_ok=True)
    baseline.write_text(_as_toml(_FOUND), encoding="utf-8")
    return tmp_path


@pytest.fixture(autouse=True)
def _no_github(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test here reaches GitHub. A stale entry's default lookup then prints a read failure."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("network refused in tests")

    monkeypatch.setattr(gate.urllib.request, "urlopen", refuse)


def _replay(*outputs: str) -> tuple[list[Path], Any]:
    """A runner that returns *outputs* in order, repeating the last, and records each workdir."""
    seen: list[Path] = []

    def runner(workdir: Path) -> tuple[str, str]:
        seen.append(workdir)
        return outputs[
            min(len(seen), len(outputs)) - 1
        ], "npm error audit endpoint returned an error"

    return seen, runner


# --- The recorded reading ---------------------------------------------------------------------


def test_the_recorded_report_audited_the_whole_lockfile() -> None:
    """The fixture is a verdict over every lockfile entry, which is what makes it a fair subject."""
    assert gate.is_verdict(_REPORT)
    assert _REPORT["metadata"]["dependencies"]["total"] == _EXPECTED
    assert _EXPECTED > 100, "the lockfile parsed to almost nothing; check the counter"


def test_the_recorded_report_names_a_runtime_advisory_in_the_bundle() -> None:
    """lodash is a declared runtime dependency, not dev toolchain, and the reading reports it."""
    assert _LODASH in _FOUND
    assert "lodash" in _LOCK["packages"][""]["dependencies"]
    assert not _LOCK["packages"]["node_modules/lodash"].get("dev", False)


def test_a_package_reached_only_through_a_dependency_carries_no_advisory_of_its_own() -> None:
    """String ``via`` entries are dependency paths, not advisories, and are not counted.

    ``@octokit/rest`` is listed in the report only because it depends on vulnerable packages, so
    counting its string ``via`` entries would invent advisories against it.
    """
    assert all(isinstance(v, str) for v in _REPORT["vulnerabilities"]["@octokit/rest"]["via"])
    assert "@octokit/rest" not in {package for _, package in _FOUND}
    assert all(ident.startswith("GHSA-") for ident, _ in _FOUND)


def test_the_script_names_the_same_paths_as_the_provenance_record() -> None:
    """Two spellings of one path drift; the provenance script is where these are defined first."""
    provenance = _load("build_cla_action_provenance")

    assert gate.LOCK_PATH == provenance.LOCK_PATH
    assert gate.RECORD_PATH == provenance.RECORD_PATH


# --- The acceptance: a known-vulnerable dependency WOULD be reported --------------------------


def test_a_baseline_matching_the_reading_passes() -> None:
    assert _evaluate(_REPORT, _FOUND) == []


def test_an_unacknowledged_advisory_in_the_bundle_is_reported() -> None:
    """THE ACCEPTANCE. Drop lodash's advisory from the baseline and the gate names it as new."""
    problems = _evaluate(_REPORT, _FOUND - {_LODASH})

    assert len(problems) == 1, problems
    assert problems[0].startswith("NEW ADVISORY")
    assert _LODASH[0] in problems[0] and "lodash" in problems[0]


def test_an_acknowledged_advisory_no_longer_reported_fails() -> None:
    """A stale entry reds, because a frozen tree that stops reporting a known advisory is suspect."""
    problems = _evaluate(_REPORT, _FOUND | {("GHSA-2222-3333-4444", "left-pad")})

    assert len(problems) == 1, problems
    assert problems[0].startswith("STALE BASELINE ENTRY") and "left-pad" in problems[0]


def test_a_stale_entry_does_not_offer_a_closed_list_of_causes() -> None:
    """The red line must not send a reader to only two causes.

    On 2026-11-23 two of three stale entries were neither withdrawn nor unseen: GitHub had narrowed
    their ranges off the locked versions. A line saying "either withdrawn or unseen" sent a reader
    to suspect the audit had gone blind. It names the narrowed range and says "at least" instead.
    """
    problems = _evaluate(_REPORT, _FOUND | {("GHSA-2222-3333-4444", "left-pad")})

    assert "either" not in problems[0]
    assert "at least" in problems[0]
    assert "range" in problems[0] and "withdrawn" in problems[0]


# --- The false clean: success must be distinguishable from absence ---------------------------


def test_the_no_manifest_false_clean_fails_even_with_an_empty_baseline() -> None:
    """THE DISCRIMINATOR. npm exited 0 and reported nothing, and the gate still says it saw nothing."""
    assert gate.is_verdict(_NO_MANIFEST_REPORT), "it is a verdict in shape, which is the trap"

    problems = _evaluate(_NO_MANIFEST_REPORT, set())

    assert any(p.startswith("COVERAGE") for p in problems), problems


def test_the_no_manifest_false_clean_also_reports_every_known_advisory_missing() -> None:
    """With the real baseline, the same reading fails on coverage AND on every stale entry."""
    problems = _evaluate(_NO_MANIFEST_REPORT, _FOUND)

    assert sum(p.startswith("STALE") for p in problems) == len(_FOUND)


def test_the_manifest_is_taken_from_the_lockfile_root() -> None:
    """The fix for the false clean: npm gets the upstream manifest, copied, not rewritten here."""
    manifest = gate.manifest_for(_LOCK)

    assert manifest["dependencies"] == _LOCK["packages"][""]["dependencies"]
    assert manifest["devDependencies"] == _LOCK["packages"][""]["devDependencies"]


# --- Transport errors are not verdicts, and running out of retries fails ----------------------


def test_a_transport_error_is_not_a_verdict() -> None:
    assert not gate.is_verdict(json.loads(_TRANSPORT_ERROR))
    assert not gate.is_verdict(None)
    assert not gate.is_verdict([])


def test_the_audit_retries_and_then_fails_closed() -> None:
    seen, runner = _replay(_TRANSPORT_ERROR)
    sleeps: list[float] = []

    report = gate.run_npm_audit(_LOCK_BYTES, gate.manifest_for(_LOCK), runner, sleep=sleeps.append)

    assert report is None
    assert len(seen) == gate.ATTEMPTS
    assert sleeps == [15, 30, 45, 60]


#: What checkout, setup-python and setup-node may take before the script starts. An allowance, not
#: a measurement: generous, so the test holds a real margin rather than the ladder alone.
_SETUP_ALLOWANCE_S = 180


def test_the_worst_case_retry_ladder_fits_inside_the_job_timeout() -> None:
    """If the runner kills the job first, the fail-closed message never prints."""
    job_seconds = int(jobs_of("security.yml")["cla-action-audit"]["timeout-minutes"]) * 60
    back_off = sum(attempt * 15 for attempt in range(1, gate.ATTEMPTS))

    lookups = gate.LOOKUP_BUDGET

    assert _SETUP_ALLOWANCE_S + gate.ATTEMPTS * gate.NPM_TIMEOUT + back_off + lookups < job_seconds


def test_a_missing_npm_fails_closed_at_once(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Retrying cannot fix a missing npm, so it is not retried or blamed on the registry."""
    seen: list[Path] = []

    def runner(workdir: Path) -> tuple[str, str]:
        seen.append(workdir)
        raise FileNotFoundError("npm is not on PATH")

    assert gate.main(["--root", str(root)], runner=runner, sleep=lambda _s: None) == 2
    assert len(seen) == 1
    assert "npm is not on PATH" in capsys.readouterr().out


def test_a_non_verdict_prints_what_npm_wrote_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    """npm's JSON error body is on stdout; dropping it hides a local failure behind 'registry'."""
    _, runner = _replay(_TRANSPORT_ERROR)

    gate.run_npm_audit(
        _LOCK_BYTES, gate.manifest_for(_LOCK), runner, attempts=1, sleep=lambda _s: None
    )

    assert "ECONNREFUSED" in capsys.readouterr().out


def test_a_retry_that_gets_a_verdict_returns_it() -> None:
    seen, runner = _replay(_TRANSPORT_ERROR, "not json", _REPORT_TEXT)

    report = gate.run_npm_audit(
        _LOCK_BYTES, gate.manifest_for(_LOCK), runner, sleep=lambda _s: None
    )

    assert report == _REPORT
    assert len(seen) == 3


def test_the_audit_directory_holds_the_verbatim_lockfile_and_is_deleted() -> None:
    """npm sees the lockfile byte for byte under the stock name, and nothing stock-named survives."""
    observed: dict[str, Any] = {}

    def runner(workdir: Path) -> tuple[str, str]:
        observed["dir"] = workdir
        observed["lock"] = (workdir / "package-lock.json").read_bytes()
        observed["manifest"] = (workdir / "package.json").read_bytes()
        return _REPORT_TEXT, ""

    gate.run_npm_audit(_LOCK_BYTES, gate.manifest_for(_LOCK), runner)

    assert observed["lock"] == _LOCK_BYTES
    assert json.loads(observed["manifest"]) == gate.manifest_for(_LOCK)
    assert not observed["dir"].exists()


# --- The command line --------------------------------------------------------------------------


def test_main_passes_on_the_recorded_reading(root: Path) -> None:
    _, runner = _replay(_REPORT_TEXT)

    assert gate.main(["--root", str(root)], runner=runner) == 0


def test_main_reds_on_a_new_advisory(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (root / gate.BASELINE_PATH).write_text(_as_toml(_FOUND - {_LODASH}), encoding="utf-8")
    _, runner = _replay(_REPORT_TEXT)

    assert gate.main(["--root", str(root)], runner=runner) == 1
    assert _LODASH[0] in capsys.readouterr().out


def test_main_fails_closed_without_a_verdict(root: Path) -> None:
    seen, runner = _replay(_TRANSPORT_ERROR)

    assert gate.main(["--root", str(root)], runner=runner, sleep=lambda _s: None) == 2
    assert len(seen) == gate.ATTEMPTS


def test_main_judges_a_saved_report(root: Path, tmp_path: Path) -> None:
    saved = tmp_path / "no-manifest.json"
    saved.write_text(json.dumps(_NO_MANIFEST_REPORT), encoding="utf-8")

    assert gate.main(["--root", str(root), "--report", str(_FIXTURE)]) == 0
    assert gate.main(["--root", str(root), "--report", str(saved)]) == 1


def test_main_prints_the_record_limitation(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The scope sentence comes from the provenance record, so the two cannot disagree."""
    gate.main(["--root", str(root), "--report", str(_FIXTURE)])

    assert "does NOT prove this bundle was built from them" in capsys.readouterr().out


# --- withdrawn_at for a stale entry ------------------------------------------------------------

#: The script's ``Lookup``; the module is loaded by path, so its alias cannot annotate here.
_Lookup = Callable[[str], str | None]

_WITHDRAWN = ("GHSA-2222-3333-4444", "left-pad")


def test_a_stale_entry_prints_its_withdrawn_at_and_stays_red(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """GitHub saying an entry was withdrawn is a hint for the person, never a pass."""
    (root / gate.BASELINE_PATH).write_text(_as_toml(_FOUND | {_WITHDRAWN}), encoding="utf-8")
    asked: list[str] = []

    def lookup(ident: str) -> str | None:
        asked.append(ident)
        return "2026-10-22T19:21:04Z"

    argv = ["--root", str(root), "--report", str(_FIXTURE)]
    assert gate.main(argv, lookup=lookup) == 1
    out = capsys.readouterr().out
    assert asked == [_WITHDRAWN[0]]
    assert (
        f"WITHDRAWN_AT {_WITHDRAWN[0]} in left-pad: GitHub withdrew it at 2026-10-22T19:21:04Z"
        in out
    )
    assert f"::error::STALE BASELINE ENTRY: {_WITHDRAWN[0]}" in out


def test_main_looks_up_through_github_by_default(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without an injected lookup, main reads GitHub; here the autouse fixture refuses the socket,
    so the line must say the read failed, never NOT withdrawn."""
    (root / gate.BASELINE_PATH).write_text(_as_toml(_FOUND | {_WITHDRAWN}), encoding="utf-8")

    assert gate.main(["--root", str(root), "--report", str(_FIXTURE)]) == 1
    out = capsys.readouterr().out
    assert "could not be read from GitHub (OSError: network refused in tests)" in out
    assert "GitHub records it as NOT withdrawn" not in out


def test_a_clean_run_looks_nothing_up(root: Path) -> None:
    def lookup(ident: str) -> str | None:
        raise AssertionError(f"looked up {ident} on a run with no stale entry")

    assert gate.main(["--root", str(root), "--report", str(_FIXTURE)], lookup=lookup) == 0


def _raise(error: Exception) -> _Lookup:
    def lookup(_ident: str) -> str | None:
        raise error

    return lookup


@pytest.mark.parametrize(
    ("lookup", "expected"),
    [
        (lambda _ident: None, "GitHub records it as NOT withdrawn"),
        (
            _raise(OSError("HTTP Error 403: rate limit")),
            "could not be read from GitHub (OSError: HTTP Error 403",
        ),
        (_raise(ValueError("the reply carries no withdrawn_at field")), "no withdrawn_at field"),
        (_raise(http.client.IncompleteRead(b"{")), "could not be read from GitHub (IncompleteRead"),
        (_raise(RuntimeError("boom")), "could not be read from GitHub (RuntimeError: boom)"),
    ],
)
def test_each_lookup_outcome_has_its_own_line(lookup: _Lookup, expected: str) -> None:
    """A failed read must not print as "not withdrawn", which would send the person the wrong way."""
    (line,) = gate.withdrawal_lines([_WITHDRAWN], lookup)

    assert line.startswith(f"WITHDRAWN_AT {_WITHDRAWN[0]} in left-pad:")
    assert expected in line
    if "NOT withdrawn" not in expected:
        assert "NOT withdrawn" not in line and f"gh api advisories/{_WITHDRAWN[0]}" in line


def test_an_npm_id_is_not_looked_up() -> None:
    (line,) = gate.withdrawal_lines([("npm-1234", "x")], _raise(AssertionError("looked up")))

    assert "has no GHSA id to look up by" in line


def test_lookups_stop_at_the_cap() -> None:
    """Dozens stale at once is a COVERAGE problem; the job timeout must not be spent on GitHub."""
    stale = [(f"GHSA-2222-3333-{digit * 4}", f"p{digit}") for digit in "23456789"]
    asked: list[str] = []

    def lookup(ident: str) -> str | None:
        asked.append(ident)
        return None

    lines = gate.withdrawal_lines(stale, lookup)

    assert len(asked) == gate.MAX_LOOKUPS and len(lines) == len(stale)
    assert sum("past the" in line for line in lines) == len(stale) - gate.MAX_LOOKUPS


def test_a_lookup_past_the_budget_is_reported_late_not_waited_for() -> None:
    """The budget is wall-clock across every lookup, so a hung read cannot spend the job's timeout."""
    release = threading.Event()

    def hang(_ident: str) -> str | None:
        release.wait(30)
        return None

    try:
        (line,) = gate.withdrawal_lines([_WITHDRAWN], hang, budget=0.2)
    finally:
        release.set()

    assert "did not answer within 0.2 s" in line and "NOT withdrawn" not in line


def test_one_id_under_several_packages_is_looked_up_once() -> None:
    asked: list[str] = []

    def lookup(ident: str) -> str | None:
        asked.append(ident)
        return "2026-10-22T19:21:04Z"

    stale = [(_WITHDRAWN[0], "a"), (_WITHDRAWN[0], "b"), (_WITHDRAWN[0], "c")]
    lines = gate.withdrawal_lines(stale, lookup)

    assert asked == [_WITHDRAWN[0]]
    assert all("withdrew it at 2026-10-22T19:21:04Z" in line for line in lines) and len(lines) == 3


def test_a_coverage_failure_looks_nothing_up(
    root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every entry reads stale when the audit saw nothing, so its WITHDRAWN_AT lines would mislead."""
    saved = tmp_path / "no-manifest.json"
    saved.write_text(json.dumps(_NO_MANIFEST_REPORT), encoding="utf-8")

    def lookup(ident: str) -> str | None:
        raise AssertionError(f"looked up {ident} on a COVERAGE failure")

    assert gate.main(["--root", str(root), "--report", str(saved)], lookup=lookup) == 1
    assert "not looked up, because COVERAGE failed" in capsys.readouterr().out


def test_no_lookup_keeps_a_stale_run_offline_and_red(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (root / gate.BASELINE_PATH).write_text(_as_toml(_FOUND | {_WITHDRAWN}), encoding="utf-8")

    def lookup(ident: str) -> str | None:
        raise AssertionError(f"looked up {ident} under --no-lookup")

    argv = ["--root", str(root), "--report", str(_FIXTURE), "--no-lookup"]
    assert gate.main(argv, lookup=lookup) == 1
    assert "not looked up (--no-lookup)" in capsys.readouterr().out


class _Reply:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> _Reply:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            b'{"ghsa_id": "GHSA-2222-3333-4444", "withdrawn_at": "2026-10-23T12:53:02Z"}',
            "2026-10-23T12:53:02Z",
        ),
        (b'{"ghsa_id": "GHSA-2222-3333-4444", "withdrawn_at": null}', None),
    ],
)
def test_the_github_lookup_reads_withdrawn_at(
    monkeypatch: pytest.MonkeyPatch, body: bytes, expected: str | None
) -> None:
    seen: list[Any] = []

    def urlopen(request: Any, timeout: float) -> _Reply:
        seen.append((request.full_url, timeout))
        return _Reply(body)

    monkeypatch.setattr(gate.urllib.request, "urlopen", urlopen)

    assert gate.github_withdrawn_at("GHSA-2222-3333-4444") == expected
    assert seen == [("https://api.github.com/advisories/GHSA-2222-3333-4444", gate.GITHUB_TIMEOUT)]


@pytest.mark.parametrize(
    "body", [b'{"ghsa_id": "GHSA-2222-3333-4444"}', b"[]", b'{"withdrawn_at": 7}']
)
def test_a_reply_without_a_timestamp_is_an_error_not_a_none(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    """A missing field read as None would print "NOT withdrawn" on no evidence."""
    monkeypatch.setattr(gate.urllib.request, "urlopen", lambda *_a, **_k: _Reply(body))

    with pytest.raises(ValueError):
        gate.github_withdrawn_at("GHSA-2222-3333-4444")


def test_the_github_lookup_refuses_a_non_ghsa_path() -> None:
    with pytest.raises(ValueError, match="not a GitHub advisory id"):
        gate.github_withdrawn_at("../users/x")


# --- The committed baseline --------------------------------------------------------------------


def test_every_committed_entry_names_a_package_in_the_lockfile() -> None:
    """The committed baseline is checked here, not only a fixture-built one.

    A misspelt package would sit in the baseline acknowledging nothing and red only on the next
    scheduled run, as a paired STALE and NEW.
    """
    locked = {key.rsplit("node_modules/", 1)[-1] for key in _LOCK["packages"] if key}
    baseline = gate.load_baseline(REPO_ROOT / gate.BASELINE_PATH)

    assert baseline
    assert {package for _, package in baseline} <= locked


def test_the_committed_baseline_still_acknowledges_the_recorded_reading() -> None:
    """Dropping an entry, say in a bad merge, reds here rather than on the next nightly.

    A SUBSET, not equality, so acknowledging a new advisory does not force a fresh reading in the
    same change. Refresh the fixture when you do have npm, and this keeps the two in step.
    """
    missing = _FOUND - gate.load_baseline(REPO_ROOT / gate.BASELINE_PATH)

    assert not missing, (
        f"the recorded reading reports these, and the baseline dropped them: {missing}"
    )


#: Identifiers measured ABSENT from the bundle, from the readings recorded in
#: cla-action-advisories.toml. Each must count 0 in ``dist/index.js``. Removing one needs its
#: reading redone, not just this edit.
#:
#: - Packages on the braces and js-yaml chains: what that reading settles is stated in the header
#:   paragraph "A BUNDLE MEASUREMENT FROM PR 2112'S TRIAGE IS KEPT".
#: - deepmerge, read 2026-10-28: what that reading settles is stated in the deepmerge triage
#:   comment, kept after its entry was removed on 2026-11-23. Only names deepmerge alone defines are
#:   re-run here, two of the six it measured. The other four are left out because other code uses
#:   them too: the is-mergeable-object package exports ``isMergeableObject``, ``arrayMerge`` and
#:   ``mergeObject`` are common helper names, and "deepmerge" is in other packages' names, such as
#:   deepmerge-ts.
#: - minimatch, read 2026-10-31: what that reading settles is stated in the minimatch
#:   GHSA-g3hv-75wg-m249 triage comment, kept after its entry was removed on 2026-11-23. These three
#:   cover minimatch by name, an identifier of its own, and glob, its runtime parent. "Toolkit"
#:   above covers actions-toolkit, the top of that chain. The bare name is kept although other
#:   packages' names can hold it, such as @types/minimatch: a false red only sends someone to redo
#:   the reading. The other two still fire if that name is gone from the file but these identifiers
#:   survive.
#: - The 2026-11-05 triage (BACKLOG #2492): what it settles is stated in the header paragraph "THE
#:   2026-11-05 TRIAGE" and in each triaged entry's comment. Re-run here are the probes those
#:   comments name as re-run. Generic names they measured, such as @babel/helpers'
#:   ``getDependencies`` and ``minVersion``, are left out. Some package names that ordinary prose
#:   could hold are kept, as minimatch's is above, for the same reason. "semver" and "braces" are
#:   not re-run: the words are common in other code's comments. semver's own identifiers below
#:   stand in for it. braces' stand-in, ``CHAR_ZERO_WIDTH_NOBREAK_SPACE``, is not braces' alone:
#:   picomatch defines it too, so it fires on either package's code.
#: - The 2026-12-05 triage of cross-spawn GHSA-w3gc-668g-rf8f and glob GHSA-c6wh-w8c3-cv3g: what it
#:   settles is stated in each entry's comment. Re-run here are the probes those comments name as
#:   re-run. glob's whole-word name is not, for the reason "semver" and "braces" are not above: the
#:   word is common in other code's comments, so a false red would be likely, not the occasional
#:   one the minimatch bullet accepts. glob's own identifiers below stand in for it.
_ABSENT_FROM_BUNDLE = (
    re.compile("sprintf", re.IGNORECASE),  # sprintf-js
    re.compile("ArgumentParser"),  # argparse
    re.compile("YAMLException"),  # js-yaml
    re.compile("safeLoad"),  # js-yaml
    re.compile("Toolkit"),  # actions-toolkit
    re.compile("CHAR_ZERO_WIDTH_NOBREAK_SPACE"),  # braces (and picomatch)
    re.compile("toRegexRange"),  # fill-range
    re.compile("cloneUnlessOtherwiseSpecified"),  # deepmerge
    re.compile("propertyIsUnsafe"),  # deepmerge
    re.compile("minimatch", re.IGNORECASE),  # minimatch
    re.compile("twoStarNoDot"),  # minimatch
    re.compile("GlobSync"),  # glob
    re.compile("loadPartialConfig"),  # @babel/core
    re.compile("NodePath"),  # @babel/traverse
    re.compile("wrapRegExp"),  # the helper @babel/helpers emits, GHSA-968p-4wvh-cqc8's code
    re.compile("browserslist", re.IGNORECASE),  # browserslist
    re.compile("compareIdentifiers"),  # semver
    re.compile("MAX_SAFE_COMPONENT_LENGTH"),  # semver
    re.compile("hookChildProcess"),  # cross-spawn
    re.compile("verifyENOENT"),  # cross-spawn
    re.compile("joinCmd"),  # execa, cross-spawn's runtime parent
    re.compile("windowsRelease"),  # windows-release, execa's other parent
    re.compile("osName"),  # os-name, windows-release's parent
    re.compile("child_process"),  # the Node module cross-spawn and execa require to spawn
    re.compile("flatted", re.IGNORECASE),  # flatted
    re.compile("expandTop"),  # brace-expansion
    re.compile("picomatch", re.IGNORECASE),  # picomatch
    re.compile("micromatch", re.IGNORECASE),  # micromatch
    re.compile("parseNonShell"),  # cross-spawn, where 6.0.5 and 7.0.3 send a command to cmd.exe
    re.compile("detectShebang"),  # cross-spawn
    re.compile("isCmdShimRegExp"),  # cross-spawn
    re.compile("needsDoubleEscapeMetaChars"),  # cross-spawn
    re.compile("setupIgnores"),  # glob 7.x, where it builds the ignore matchers
    re.compile("childrenIgnored"),  # glob 7.x, and the Ignore class read at v9.0.0 and v14.0.5
    re.compile("absoluteChildren"),  # glob's Ignore class, read at v9.0.0 and v14.0.5
    re.compile("slashRoot"),  # glob v14.0.5's Ignore class, the code GHSA-c6wh-w8c3-cv3g names
)

#: The control: two @actions/core functions the bundle does carry, so the probes can find code.
_PRESENT_IN_BUNDLE = re.compile("function getInput|function setFailed")


def _probes_found_in(text: str) -> list[str]:
    """Each probe in :data:`_ABSENT_FROM_BUNDLE` that matches *text*, by pattern."""
    return [probe.pattern for probe in _ABSENT_FROM_BUNDLE if probe.search(text)]


def test_the_recorded_bundle_reading_still_holds() -> None:
    """The baseline's recorded bundle readings, of the braces and js-yaml chains, still hold.

    So does every later reading the comment above :data:`_ABSENT_FROM_BUNDLE` lists.

    The provenance gate lets ``dist/index.js`` change whenever its record changes with it, so a
    re-vendored bundle could carry that code while the baseline still said it was absent. This reds
    instead, and the fix is taking the reading again, not a new probe list.
    """
    bundle = (REPO_ROOT / ".github/actions/cla-assistant-lite/dist/index.js").read_text(
        encoding="utf-8"
    )

    # One check per input the probe walk reads, so a zero below cannot come from walking nothing:
    # the control shows the probes can find code in this bundle text, and the probe list is
    # non-empty. Which probes the list must hold is the recorded reading's call, in the baseline;
    # the planted-source test below names the ones its own lines exercise, so update both together.
    assert len(_PRESENT_IN_BUNDLE.findall(bundle)) == 2, "the control no longer finds @actions/core"
    assert _ABSENT_FROM_BUNDLE, "no probes left, so the absence below would check nothing"
    present = _probes_found_in(bundle)
    assert not present, f"recorded as absent from the bundle, now present: {present}"


@pytest.mark.parametrize(
    ("planted", "pattern"),
    [
        # Lines read 2026-10-31 at upstream tags: minimatch v3.1.2 minimatch.js, glob v7.1.6
        # sync.js, actions-toolkit v2.2.0 src/index.ts. The first has no lowercase "minimatch", so
        # it holds the probe's IGNORECASE as well as the walk.
        ("function Minimatch (pattern, options) {", "minimatch"),
        ("var twoStarNoDot =", "twoStarNoDot"),
        ("globSync.GlobSync = GlobSync", "GlobSync"),
        ("export class Toolkit", "Toolkit"),
        # Lines read 2026-11-05 at upstream tags, for the BACKLOG #2492 triage: babel v7.22.17
        # partial.ts and path/index.ts, browserslist 4.21.10 index.js, node-semver v5.7.1
        # semver.js, node-cross-spawn v6.0.5 lib/enoent.js, execa v1.0.0, windows-release v3.2.0
        # and os-name v3.1.0 index.js, flatted v2.0.1 cjs/index.js, brace-expansion v1.1.11
        # index.js, picomatch 2.3.1 lib/picomatch.js and micromatch 4.0.5 index.js. The flatted and
        # browserslist lines start upper-case, so they hold those probes' IGNORECASE too.
        ("export function* loadPartialConfig(", "loadPartialConfig"),
        ("// NodePath is split across many files.", "NodePath"),
        # babel v7.22.15 packages/babel-helpers/src/helpers/wrapRegExp.js.
        ("export default function _wrapRegExp() {", "wrapRegExp"),
        # The 2026-10-07 probes, planted for the first time on 2026-11-05: braces 3.0.2
        # lib/constants.js, sprintf-js 1.0.3 src/sprintf.js, argparse 1.0.10
        # lib/argument_parser.js, js-yaml 3.13.1 lib/js-yaml/exception.js and lib/js-yaml.js.
        ("CHAR_ZERO_WIDTH_NOBREAK_SPACE: '\\uFEFF' /* \\uFEFF */", "CHAR_ZERO_WIDTH_NOBREAK_SPACE"),
        ("function sprintf() {", "sprintf"),
        ("* class ArgumentParser", "ArgumentParser"),
        ("function YAMLException(reason, mark) {", "YAMLException"),
        ("module.exports.safeLoad            = loader.safeLoad;", "safeLoad"),
        ("var BrowserslistError = require('./error')", "browserslist"),
        ("function compareIdentifiers (a, b) {", "compareIdentifiers"),
        ("var MAX_SAFE_COMPONENT_LENGTH = 16", "MAX_SAFE_COMPONENT_LENGTH"),
        ("function hookChildProcess(cp, parsed) {", "hookChildProcess"),
        ("function verifyENOENT(status, parsed) {", "verifyENOENT"),
        ("function joinCmd(cmd, args) {", "joinCmd"),
        ("const windowsRelease = release => {", "windowsRelease"),
        ("const osName = (platform, release) => {", "osName"),
        ("var Flatted = (function (Primitive, primitive) {", "flatted"),
        ("function expandTop(str) {", "expandTop"),
        ("const picomatch = (glob, options, returnState = false) => {", "picomatch"),
        ("const micromatch = (list, patterns, options) => {", "micromatch"),
        # Lines read 2026-12-05 at upstream tags: node-cross-spawn v7.0.3 lib/parse.js, which has
        # the same four lines as v6.0.5, and node-glob v7.1.6 common.js.
        ("function parseNonShell(parsed) {", "parseNonShell"),
        ("function detectShebang(parsed) {", "detectShebang"),
        ("const isCmdShimRegExp = /node_modules", "isCmdShimRegExp"),
        (
            "const needsDoubleEscapeMetaChars = isCmdShimRegExp.test(commandFile);",
            "needsDoubleEscapeMetaChars",
        ),
        ("function setupIgnores (self, options) {", "setupIgnores"),
        ("function childrenIgnored (self, path) {", "childrenIgnored"),
        # Lines read 2026-12-05 at node-glob v14.0.5 src/ignore.ts; the first is at v9.0.0 too.
        ("    this.absoluteChildren = []", "absoluteChildren"),
        ("    this.slashRoot = escape(", "slashRoot"),
    ],
)
def test_the_walk_names_a_chain_probe_on_planted_source(planted: str, pattern: str) -> None:
    """The walk the bundle test relies on reds on a line of the chain's source, naming the probe."""
    assert pattern in _probes_found_in(f"const bundled = 1;\n{planted}\n")


def test_the_advice_matches_the_kind_of_failure(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A STALE red must not be told to add an entry, which is the NEW remedy."""
    (root / gate.BASELINE_PATH).write_text(
        _as_toml(_FOUND | {("GHSA-2222-3333-4444", "lodash")}), encoding="utf-8"
    )

    assert gate.main(["--root", str(root), "--report", str(_FIXTURE)]) == 1
    out = capsys.readouterr().out
    assert "What to do about a STALE BASELINE ENTRY" in out
    assert "What to do about a NEW ADVISORY" not in out


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('[[advisory]]\nid = "GHSA-2222-3333-4444"\n', "non-empty id and package"),
        ('[[advisory]]\nid = "CVE-2021-1"\npackage = "x"\n', "unrecognised id"),
        (
            '[[advisory]]\nid = "GHSA-2222-3333-4444"\npackage = "x"\n'
            '[[advisory]]\nid = "GHSA-2222-3333-4444"\npackage = "x"\n',
            "listed twice",
        ),
        ("", "no [[advisory]] entries"),
        ('advisory = ["GHSA-2222-3333-4444"]\n', "is not an [[advisory]] table"),
    ],
)
def test_a_malformed_baseline_raises(tmp_path: Path, body: str, message: str) -> None:
    """A skipped entry would widen the gate silently, so a bad one stops the run instead.

    An EMPTY baseline is refused too: the stale-entry check is the live positive control, and over
    an empty baseline it has nothing to check.
    """
    path = tmp_path / "baseline.toml"
    path.write_text(body, encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(message)):
        gate.load_baseline(path)


# --- The wiring --------------------------------------------------------------------------------


def test_the_scheduled_job_runs_the_live_audit() -> None:
    """The job runs the script with no ``--report``, so it audits live rather than a saved file."""
    job = jobs_of("security.yml")["cla-action-audit"]
    runs = [str(step.get("run", "")) for step in job["steps"]]

    assert any(
        "scripts/security/audit_cla_action_lockfile.py" in run and "--report" not in run
        for run in runs
    )
    assert any("setup-node" in str(step.get("uses", "")) for step in job["steps"])


#: The vendored action's directory name, as a ``uses:`` value names it.
_CLA_ACTION = "cla-assistant-lite"


#: The GitHub-hosted x64 Ubuntu runner labels this repository's workflows use, read from their
#: ``runs-on:`` values on 2026-12-05. An allowlist, not a pattern, so a label shaped like a hosted
#: one but not on it, such as a custom ``ubuntu-*`` label or a hosted label no workflow here uses,
#: does not count. Add a label only when a workflow uses it and GitHub's list of hosted runner
#: labels names it as x64 Ubuntu. The set reads labels only: it cannot tell a hosted runner from a
#: self-hosted one registered with the same label, and does not claim to.
_HOSTED_UBUNTU = frozenset({"ubuntu-latest", "ubuntu-24.04"})


def _is_hosted_ubuntu_label(runs_on: object) -> bool:
    """Whether a job's ``runs-on`` is one literal GitHub-hosted Ubuntu label on the allowlist."""
    return isinstance(runs_on, str) and runs_on in _HOSTED_UBUNTU


@pytest.mark.parametrize(
    ("runs_on", "hosted"),
    [
        ("ubuntu-latest", True),
        ("ubuntu-24.04", True),
        ("ubuntu-latest-arm", False),
        ("ubuntu-24.04-arm", False),
        ("ubuntu-18.04", False),
        ("ubuntu-99.99", False),
        ("windows-latest", False),
        ("windows-2025", False),
        ("macos-latest", False),
        ("self-hosted", False),
        ("linux", False),
        ("ubuntu-mefor-box", False),
        ("${{ matrix.os }}", False),
        ("ubuntu-${{ matrix.version }}", False),
        (["ubuntu-latest"], False),
        ({"group": "large"}, False),
        (None, False),
    ],
)
def test_the_runner_check_refuses_what_it_cannot_read_as_ubuntu(
    runs_on: object, hosted: bool
) -> None:
    """The control for the test below: its runner check reds on a Windows, macOS or self-hosted
    label, a custom label, an ``ubuntu-*`` label not on the allowlist, whether GitHub hosts it
    (``ubuntu-24.04-arm``, retired ``ubuntu-18.04``) or not, and any form it cannot read as one
    label."""
    assert _is_hosted_ubuntu_label(runs_on) is hosted


def _yaml_of(path: Path) -> Any:
    """One YAML file, parsed, so flow style, anchors and aliases read as GitHub reads them."""
    return pytest.importorskip("yaml").safe_load(path.read_text(encoding="utf-8"))


def _step_uses(steps: object) -> list[str]:
    """The ``uses:`` value of each step in a parsed step list."""
    if not isinstance(steps, list):
        return []
    return [str(step.get("uses", "")) for step in steps if isinstance(step, dict)]


def _named(base: Path, name: str) -> list[Path]:
    """The entries of *base* that *name* names compared case-folded, as a Windows runner resolves
    a local path."""
    if name == "..":
        return [base.parent]
    if not base.is_dir():
        return []
    return [child for child in base.iterdir() if child.name.casefold() == name.casefold()]


def _reaches_the_action(uses: str, root: Path, seen: frozenset[str] = frozenset()) -> bool:
    """Whether a ``uses:`` value is the vendored action, or a local action that reaches it.

    A local action is followed through its ``action.yml`` steps, at any path and any depth, so a
    composite wrapping the action counts wherever it lives. A mention anywhere in its metadata
    text counts too: that false red only sends someone to redo the reading. Paths and names are
    compared case-folded, because a Windows runner resolves a local ``uses:`` path that way.

    Two routes find the metadata, and a use counts if either finds it: the case-folded walk, and
    the operating system's own lookup of ``root / uses[2:]``. The second keeps at least these
    forms the host resolves that the walk does not: a backslash separator, a ``..`` through a
    missing component and a trailing dot on a Windows host. *seen* holds, as strings, the resolved
    paths of the metadata files the enclosing calls read and of the earlier files at each of their
    levels, so a cycle ends. A Windows ``Path`` would not do: it compares lower-cased, which merges
    names the host keeps apart.
    """
    folded = uses.casefold()
    if _CLA_ACTION in folded:
        return True
    if not folded.startswith("./"):
        return False
    dirs = [root]
    for part in uses[2:].split("/"):
        if part not in ("", "."):
            dirs = [hit for base in dirs for hit in _named(base, part)]
    walked = [
        meta
        for directory in dirs
        for meta in [*_named(directory, "action.yml"), *_named(directory, "action.yaml")]
    ]
    looked_up = [root / uses[2:] / "action.yml", root / uses[2:] / "action.yaml"]
    for meta in [*walked, *looked_up]:
        if not meta.is_file():
            continue
        resolved = str(meta.resolve())
        if resolved in seen:
            continue
        seen |= {resolved}
        if _CLA_ACTION in meta.read_text(encoding="utf-8").casefold():
            return True
        runs = (_yaml_of(meta) or {}).get("runs") or {}
        if any(_reaches_the_action(nested, root, seen) for nested in _step_uses(runs.get("steps"))):
            return True
    return False


def _jobs_running_the_action(root: Path) -> dict[tuple[str, str], object]:
    """Every workflow job under *root* with a step that reaches the vendored action, and its
    ``runs-on``. A reusable workflow's jobs are workflow jobs here too, so they are seen."""
    workflows = root / ".github" / "workflows"
    users: dict[tuple[str, str], object] = {}
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        jobs = (_yaml_of(path) or {}).get("jobs") or {}
        for key, job in jobs.items():
            steps = (job or {}).get("steps")
            if any(_reaches_the_action(uses, root) for uses in _step_uses(steps)):
                users[path.name, key] = job.get("runs-on")
    return users


def _plant(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_the_action_finder_sees_a_second_user_and_a_wrapping_composite(tmp_path: Path) -> None:
    """The control for the test below, both ways. Its finder names a direct second user, a job that
    reaches the action only through a composite outside .github/actions two levels down, steps
    written in flow style or through an alias, a path through ``..``, and, as a Windows runner
    resolves them, a path to the action, a composite directory or its metadata file cased
    differently from the tree, and a differently cased mention in metadata. It does not name a job
    with no step, one using a composite that does not reach the action, or one using two
    composites that call each other."""
    _plant(
        tmp_path,
        ".github/workflows/a.yml",
        "jobs:\n  direct:\n    runs-on: windows-latest\n    steps:\n"
        "      - uses: ./.github/actions/cla-assistant-lite\n"
        "  none:\n    runs-on: windows-latest\n    steps:\n      - run: echo\n",
    )
    _plant(
        tmp_path,
        ".github/workflows/b.yaml",
        "x-step: &wrap ./tools/outer\n"
        "jobs:\n"
        "  wrapped:\n    runs-on: windows-latest\n    steps:\n      - uses: ./tools/outer\n"
        "  flow:\n    runs-on: windows-latest\n    steps: [{uses: ./tools/outer}]\n"
        "  aliased:\n    runs-on: windows-latest\n    steps:\n      - uses: *wrap\n"
        "  unrelated:\n    runs-on: windows-latest\n    steps:\n      - uses: ./tools/other\n"
        "  cycle:\n    runs-on: windows-latest\n    steps:\n      - uses: ./tools/ping\n"
        "  cased:\n    runs-on: windows-latest\n    steps:\n"
        "      - uses: ./.GitHub/Actions/CLA-Assistant-Lite\n"
        "  cased_wrap:\n    runs-on: windows-latest\n    steps:\n      - uses: ./Tools/OUTER\n"
        "  cased_meta:\n    runs-on: windows-latest\n    steps:\n      - uses: ./tools/upper\n"
        "  mention:\n    runs-on: windows-latest\n    steps:\n      - uses: ./tools/mention\n"
        "  dotdot:\n    runs-on: windows-latest\n    steps:\n"
        "      - uses: ./tools/other/../outer\n",
    )
    _plant(tmp_path, "tools/upper/ACTION.YML", "runs:\n  steps:\n    - uses: ./tools/inner\n")
    _plant(
        tmp_path,
        "tools/mention/action.yml",
        "# Wraps CLA-Assistant-Lite.\nruns:\n  using: node20\n  main: index.js\n",
    )
    _plant(tmp_path, "tools/outer/action.yml", "runs:\n  steps:\n    - uses: ./tools/inner\n")
    _plant(
        tmp_path,
        "tools/inner/action.yaml",
        "runs:\n  steps:\n    - uses: './.github/actions/cla-assistant-lite'\n",
    )
    _plant(tmp_path, "tools/other/action.yml", "runs:\n  steps:\n    - run: echo\n")
    _plant(tmp_path, "tools/ping/action.yml", "runs:\n  steps:\n    - uses: ./tools/pong\n")
    _plant(tmp_path, "tools/pong/action.yml", "runs:\n  steps:\n    - uses: ./tools/ping\n")

    assert _jobs_running_the_action(tmp_path) == {
        ("a.yml", "direct"): "windows-latest",
        ("b.yaml", "wrapped"): "windows-latest",
        ("b.yaml", "flow"): "windows-latest",
        ("b.yaml", "aliased"): "windows-latest",
        ("b.yaml", "cased"): "windows-latest",
        ("b.yaml", "cased_wrap"): "windows-latest",
        ("b.yaml", "cased_meta"): "windows-latest",
        ("b.yaml", "mention"): "windows-latest",
        ("b.yaml", "dotdot"): "windows-latest",
    }


@pytest.mark.skipif(
    os.name != "nt",
    reason="only a Windows host resolves a backslash separator, a '..' through a missing "
    "component or a trailing dot to the directory, so only a Windows leg can exercise these rows",
)
@pytest.mark.parametrize("uses", ["./tools\\wrap", "./tools/nonexistent/../wrap", "./tools/wrap."])
def test_the_action_finder_keeps_the_operating_system_lookup(tmp_path: Path, uses: str) -> None:
    """The control for the finder's second route. Each form reaches the action only through the
    operating system's own path lookup, which the case-folded walk does not do, so each row fails
    if that route is removed. The Linux legs cannot exercise them: there the host does not resolve
    these forms either, so the rows run only where ``os.name == "nt"``."""
    _plant(
        tmp_path,
        ".github/workflows/w.yml",
        f"jobs:\n  odd:\n    runs-on: windows-latest\n    steps:\n      - uses: '{uses}'\n",
    )
    _plant(tmp_path, "tools/wrap/action.yml", "runs:\n  steps:\n    - uses: ./tools/inner\n")
    _plant(
        tmp_path,
        "tools/inner/action.yaml",
        "runs:\n  steps:\n    - uses: './.github/actions/cla-assistant-lite'\n",
    )

    assert _jobs_running_the_action(tmp_path) == {("w.yml", "odd"): "windows-latest"}


@pytest.mark.skipif(
    os.name != "nt",
    reason="the row reaches each directory through a backslash separator, which only a Windows "
    "host resolves",
)
def test_the_action_finder_follows_a_fold_equal_use_to_another_directory(tmp_path: Path) -> None:
    """The control for the finder's seen key. ``./tools\\`` then the KELVIN SIGN (U+212A), and
    ``./tools\\k``, fold equal, yet the host keeps the two directories apart, and only the second
    reaches the action. This row fails with a seen keyed on the folded ``uses:`` string, and with
    one keyed on a Windows ``Path``, which lower-cases the KELVIN SIGN to ``k``. It relies on the
    case-folded walk not splitting on a backslash: a walk that did would find both directories in
    the first call, and the row would pass whatever the key."""
    kelvin = "\N{KELVIN SIGN}"
    _plant(
        tmp_path,
        ".github/workflows/w.yml",
        "jobs:\n  folded:\n    runs-on: windows-latest\n    steps:\n"
        f"      - uses: './tools\\{kelvin}'\n",
    )
    _plant(tmp_path, f"tools/{kelvin}/action.yml", "runs:\n  steps:\n    - uses: './tools\\k'\n")
    _plant(
        tmp_path,
        "tools/k/action.yml",
        "runs:\n  steps:\n    - uses: './.github/actions/cla-assistant-lite'\n",
    )
    assert not os.path.samefile(
        tmp_path / "tools" / kelvin / "action.yml", tmp_path / "tools" / "k" / "action.yml"
    ), "the host merged the two directories, so this row cannot tell the seen keys apart"

    assert _jobs_running_the_action(tmp_path) == {("w.yml", "folded"): "windows-latest"}


def test_the_vendored_action_runs_only_on_an_ubuntu_runner() -> None:
    """The cross-spawn entries read cla.yml's runner as a bound; this makes that reading a control.

    GHSA-w3gc-668g-rf8f and GHSA-ghv9-86vm-4v8m need Windows. The GHSA-w3gc-668g-rf8f comment in
    the baseline records that cla.yml is the only workflow using the action, and both record that
    its job runs on ubuntu-latest. A second workflow job reaching the action, directly or through a
    local composite action anywhere in the tree, or a runner that is not one GitHub-hosted Ubuntu
    label, such as Windows, a custom label, an expression or a list, reds here. The fix is redoing
    that reading, not widening this test. It does not see the bundle run any other way, such as
    under Node in a test; the comments' absent-from-the-bundle reading is what covers that.
    """
    users = _jobs_running_the_action(REPO_ROOT)

    assert set(users) == {("cla.yml", "cla")}, f"the action's users changed: {sorted(users)}"
    runs_on = users["cla.yml", "cla"]
    assert _is_hosted_ubuntu_label(runs_on), f"cla.yml's cla job runs the action on {runs_on!r}"


def test_the_runner_asks_for_every_dependency_kind(monkeypatch: pytest.MonkeyPatch) -> None:
    """An inherited omit setting would shrink the request while the reported total stayed 561."""
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        captured["argv"], captured["env"] = argv, kwargs["env"]
        return type("Done", (), {"stdout": _REPORT_TEXT, "stderr": ""})()

    monkeypatch.setenv("NODE_ENV", "production")
    monkeypatch.setenv("npm_config_omit", "dev")
    monkeypatch.setattr(gate.shutil, "which", lambda _name: "npm")
    monkeypatch.setattr(gate.subprocess, "run", fake_run)

    gate.npm_runner(Path("."))

    assert {"--include=dev", "--include=optional", "--include=peer"} <= set(captured["argv"])
    assert not {"node_env", "npm_config_omit"} & {key.lower() for key in captured["env"]}


def test_a_malformed_baseline_fails_closed_rather_than_as_a_finding(root: Path) -> None:
    """Exit 1 means a finding; a baseline that cannot be read means no audit ran, which is 2."""
    (root / gate.BASELINE_PATH).write_text("[[advisory]]\nid = 1\n", encoding="utf-8")

    assert gate.main(["--root", str(root), "--report", str(_FIXTURE)]) == 2
