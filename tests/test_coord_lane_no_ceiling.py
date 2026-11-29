# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The lane tooling carries no item ceiling (owner ruling 2026-10-26).

The ruling is stated once, in the header of ``scripts/coord/lane.ps1``. That script defaulted
``-Capacity`` to 4 and wrote it into every lane record, and ``scripts/hooks/lane-level.ps1`` read a
lane stating no free items as AT CAPACITY.

Items 1 to 5 fail if a default cap of 4 comes back in either script; items 6 and 7 fail if the
hook's read of a level's age breaks:

1. a statement records ``capacity`` as null, with no upper bound on its counts, and prints no
   ceiling; a 4 carried on an old record is replaced with null by the next statement, and kept by
   ``-Asked``, which writes no counts. The key stays, because an older lane.ps1 on another branch
   assigns it, and that throws when the key is missing;
2. ``-Capacity`` is not a parameter any more, so a caller cannot reintroduce a cap by passing one;
3. the dispatcher arm of the hook reports a lane that states 0 free and 4 in flight, on a record
   still naming capacity 4, with its in-flight count and with no capacity verdict. Against the
   scripts before this change it printed ``AT-CAPACITY`` and ``of 4``;
4. a record whose ``capacity`` is a number was written by an older lane.ps1, whose free count
   includes empty slots. The hook labels it OLD-WRITER, withholds that free count rather than show
   it as held items, and asks the lane to restate; the same counts with ``capacity`` null are shown;
5. the hook's own self-test passes;
6. a builder lane whose level is 45 minutes old is asked to restate. The hook read every stamp
   hours in the future on a machine west of UTC until PR 2543, so no level aged out there;
7. BACKLOG #5452: the age read holds on a day-first culture too. The read before PR 2543
   (59124ffe79d, which fixed it) stringified the parsed [datetime] under the invariant culture and
   re-read it under the current one, so on ``en-GB`` or ``de-DE`` a stamp dated after the 12th
   did not parse and one dated the 12th or earlier swapped day and month. Either way the STALE
   verdict and the re-prompt could miss. The tests here write the stamp from Python; whether
   lane.ps1 writes it the same way on every culture is not tested here.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
LANE = ROOT / "scripts" / "coord" / "lane.ps1"
HOOK = ROOT / "scripts" / "hooks" / "lane-level.ps1"
MAIL_KEY = ROOT / "scripts" / "coord" / "mail-key.ps1"
TIMEOUT = 90
# BACKLOG #5452: cultures that read a date day first.
DAY_FIRST = ["en-GB", "de-DE"]

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="the coordination scripts need pwsh on Windows",
)


def _env(root: Path | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("MEFOR_COORD_ROOT", "CLAUDE_CODE_SESSION_ID")
    }
    if root is not None:
        env["MEFOR_COORD_ROOT"] = str(root)
    return env


def _ps(
    script: Path,
    cwd: Path,
    *args: str,
    root: Path | None = None,
    stdin: str = "",
    culture: str | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script), *args]
    env = _env(root)
    if culture is not None:
        assert not args, "a culture run passes no script arguments"
        # The current thread's culture is set in the runspace the script then runs in, and echoed to
        # stderr first, with its short date pattern, so the run can be checked below. The names
        # travel in the environment, so no quoting of a path or culture name is needed. A script
        # error is turned into a non-zero exit: without that, an error after a native call left
        # $LASTEXITCODE at 0 would exit 0 here where -File exits 1.
        env.update(LL_CULTURE=culture, LL_SCRIPT=str(script))
        cmd = [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; "
            "[cultureinfo]::CurrentCulture = $env:LL_CULTURE; "
            "$c = [cultureinfo]::CurrentCulture; "
            "[Console]::Error.WriteLine('CULTURE=' + $c.Name + ' ' + "
            "$c.DateTimeFormat.ShortDatePattern); "
            "try { & $env:LL_SCRIPT } catch { [Console]::Error.WriteLine($_); exit 1 }; "
            "exit $LASTEXITCODE",
        ]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT,
        check=False,
        env=env,
    )
    if culture is not None:
        # Positive control: the culture took, and it reads a short date day first, which is what
        # the day-first arms rely on. Without it a culture that failed to apply would pass.
        m = re.search(r"^CULTURE=(\S+) (\S+)", proc.stderr, re.MULTILINE)
        assert m is not None and m.group(1) == culture, proc.stderr
        assert culture not in DAY_FIRST or m.group(2).startswith("d"), proc.stderr
    return proc


def _git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for args in (
        ["init", "-q", "-b", "main"],
        ["config", "user.email", "t@example.invalid"],
        ["config", "user.name", "t"],
        ["commit", "-q", "--allow-empty", "-m", "base"],
    ):
        subprocess.run(["git", "-C", str(path), *args], check=True, timeout=TIMEOUT)
    return path


def _lane_record(repo: Path) -> Path:
    files = sorted((repo / ".git" / "mefor-coord" / "lanes").glob("*.json"))
    assert len(files) == 1, f"expected exactly one lane record, found {[p.name for p in files]}"
    return files[0]


# ------------------------------------------------------------------------------------- lane.ps1


def test_a_statement_records_no_capacity_and_prints_no_ceiling(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    # 150 is past the old ValidateRange(0, 99) on both counts: no upper bound may come back either.
    proc = _ps(LANE, repo, "-Free", "150", "-InFlight", "150", "-Note", "n")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rec = json.loads(_lane_record(repo).read_text(encoding="utf-8"))
    assert "capacity" in rec and rec["capacity"] is None, rec
    # The control: the statement itself was recorded, counts and all.
    assert rec["statedFree"] == 150 and rec["statedInFlight"] == 150, rec
    assert "150 free / 150 in flight," in proc.stdout, proc.stdout
    assert " of " not in proc.stdout.split("stated")[0], proc.stdout


def test_a_negative_count_is_still_refused(tmp_path: Path) -> None:
    """The control for the unbounded range: the lower bound still holds."""
    repo = _git_repo(tmp_path / "repo")
    proc = _ps(LANE, repo, "-Free", "-1", "-InFlight", "0")
    assert proc.returncode != 0, proc.stdout
    assert not (repo / ".git" / "mefor-coord" / "lanes").exists(), "a refused call wrote a lane"


def test_a_capacity_left_on_an_old_record_is_nulled_only_by_a_statement(tmp_path: Path) -> None:
    """``-Asked`` writes no counts, so it keeps the marker of who stated the counts there."""
    repo = _git_repo(tmp_path / "repo")
    assert _ps(LANE, repo, "-Free", "1", "-InFlight", "1").returncode == 0
    record = _lane_record(repo)
    old: dict[str, Any] = json.loads(record.read_text(encoding="utf-8"))
    old["capacity"] = 4
    record.write_text(json.dumps(old), encoding="utf-8")
    # The control: -Show is a strict read and prints the old record as it is.
    show = _ps(LANE, repo, "-Show")
    assert show.returncode == 0, show.stderr
    assert json.loads(show.stdout)["capacity"] == 4

    for args, kept in ((("-Asked",), 4), (("-Free", "0", "-InFlight", "5"), None)):
        record.write_text(json.dumps(old), encoding="utf-8")
        proc = _ps(LANE, repo, *args)
        assert proc.returncode == 0, (args, proc.stdout + proc.stderr)
        new = json.loads(record.read_text(encoding="utf-8"))
        assert "capacity" in new and new["capacity"] == kept, (args, new)
        # The control: both calls wrote. -Asked stamps its time and leaves the counts; a statement
        # writes its counts.
        if kept is None:
            assert new["statedInFlight"] == 5, (args, new)
        else:
            assert new["askedByDispatcherUtc"] and new["statedInFlight"] == 1, (args, new)


def test_asked_adds_a_missing_capacity_key_as_null(tmp_path: Path) -> None:
    """An older lane.ps1 assigns ``capacity`` and throws when the key is missing, so -Asked adds it."""
    repo = _git_repo(tmp_path / "repo")
    assert _ps(LANE, repo, "-Free", "1", "-InFlight", "1").returncode == 0
    record = _lane_record(repo)
    rec: dict[str, Any] = json.loads(record.read_text(encoding="utf-8"))
    del rec["capacity"]
    record.write_text(json.dumps(rec), encoding="utf-8")
    assert _ps(LANE, repo, "-Asked").returncode == 0
    new = json.loads(record.read_text(encoding="utf-8"))
    assert "capacity" in new and new["capacity"] is None, new
    assert new["askedByDispatcherUtc"], new


def test_capacity_is_no_longer_a_parameter(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    proc = _ps(LANE, repo, "-Free", "0", "-InFlight", "4", "-Capacity", "4")
    assert proc.returncode != 0, proc.stdout
    assert "Capacity" in proc.stderr, proc.stderr
    assert not (repo / ".git" / "mefor-coord" / "lanes").exists(), "a refused call wrote a lane"


# --------------------------------------------------------------------------------- lane-level.ps1


def _box_key(path: Path) -> str:
    """The box key from the real mail-key.ps1, never a Python copy of it."""
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{MAIL_KEY}'; ConvertTo-BoxKey -Path $env:BK_PATH",
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=True,
        env=dict(os.environ, BK_PATH=str(path)),
    )
    return proc.stdout.strip()


def _plant_seat(seats: Path, box: str, worktree: Path | str, seat: str) -> None:
    d = seats / box
    d.mkdir(parents=True, exist_ok=True)
    rec = {
        "schema": 1,
        "asOf": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "lifecycle": "open",
        "boxKey": box,
        "worktree": str(worktree),
        "sessionKey": f"s-{box}",
        "seat": seat,
        "branch": "main",
        "claims": [],
        "allocations": [],
        "handoff": None,
    }
    (d / f"s-{box}.json").write_text(json.dumps(rec), encoding="utf-8")


def _dispatcher_report(
    tmp_path: Path, lane_fields: dict[str, Any], culture: str | None = None
) -> str:
    """The dispatcher arm's text for one live builder lane holding ``lane_fields``."""
    shared = tmp_path / "shared" / "mefor-coord"
    seats = shared / "seats"
    lanes = shared / "lanes"
    lanes.mkdir(parents=True)
    dispatcher = _git_repo(tmp_path / "dispatcher-lane")
    tree = tmp_path / "builder-tree"
    tree.mkdir()

    box = _box_key(tree)
    _plant_seat(seats, box, tree, "builder")
    # The hook reads no verdict below a floor of five seat directories. These name no live tree.
    for i in range(4):
        _plant_seat(seats, f"filler-{i:04d}", "C:/no/such/tree", "manager")
    # Stated just now with nothing moved since.
    lane: dict[str, Any] = {
        "v": 1,
        "statedUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "turnsSinceStated": 0,
        "tipAtStated": "x",
        "tipNow": "x",
        "claimHashAtStated": "a",
        "claimHashNow": "a",
        **lane_fields,
    }
    (lanes / f"{box}.json").write_text(json.dumps(lane), encoding="utf-8")

    proc = _ps(
        HOOK,
        dispatcher,
        root=shared,
        stdin=json.dumps({"hook_event_name": "Stop"}),
        culture=culture,
    )
    assert proc.returncode == 0, proc.stderr
    return str(json.loads(proc.stdout)["hookSpecificOutput"]["additionalContext"])


OLD_WRITER = "WRITTEN BY AN OLDER lane.ps1"


def test_the_dispatcher_report_has_no_capacity_verdict(tmp_path: Path) -> None:
    # The retired ceiling's own case, on a record written before the change: 0 free, 4 in flight,
    # capacity 4.
    text = _dispatcher_report(
        tmp_path,
        {"capacity": 4, "statedFree": 0, "statedInFlight": 4, "statedNote": "four in flight"},
    )

    # The control: the lane was discovered and its record read, before and after this change alike.
    assert 'Note: "four in flight"' in text, text
    # The ceiling checks come first, so against the old scripts they are what fails.
    assert "capacity" not in text.lower(), text
    assert "of 4" not in text, text
    assert "AT" + "-CAPACITY" not in text, text
    assert "4 in flight" in text, text
    # A level stated just now is not in the future. West of UTC the old age read said -300m here.
    assert "stated -" not in text, text


@pytest.mark.parametrize(("capacity", "old_writer"), [(4, True), (None, False)])
def test_an_older_writers_free_count_is_not_shown_as_held_items(
    tmp_path: Path, capacity: int | None, old_writer: bool
) -> None:
    """Capacity null is the control: the same counts from the current writer are held items."""
    text = _dispatcher_report(
        tmp_path, {"capacity": capacity, "statedFree": 2, "statedInFlight": 2, "statedNote": "n"}
    )
    # Both arms read the record and show its in-flight count.
    assert 'Note: "n"' in text, text
    assert "2 in flight" in text, text
    assert (OLD_WRITER in text) is old_writer, text
    assert ("OLD-WRITER" in text) is old_writer, text
    assert ("2 free by work" in text) is not old_writer, text
    assert "capacity" not in text.lower(), text


def test_the_hook_self_test_passes(tmp_path: Path) -> None:
    proc = _ps(HOOK, tmp_path, "-SelfTest")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "none of them can read a lane as full" in proc.stdout, proc.stdout


NAG = "Your lane level is unstated or stale"


@pytest.mark.parametrize("culture", [None, *DAY_FIRST])
@pytest.mark.parametrize(("minutes_ago", "nags"), [(0, False), (45, True)])
def test_a_builder_lane_is_asked_again_once_its_level_ages(
    tmp_path: Path, minutes_ago: int, nags: bool, culture: str | None
) -> None:
    """The 0-minute case is the control: the nag below is the age's, not the record's shape's.

    The day-first arms are BACKLOG #5452. They stamp "now", so on a host at UTC+0 a day whose
    number equals its month would hide the old day/month swap; the fixed-stamp test below does not
    depend on the date.
    """
    shared = tmp_path / "shared" / "mefor-coord"
    (shared / "lanes").mkdir(parents=True)
    builder = _git_repo(tmp_path / "builder-lane")
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - minutes_ago * 60))
    lane = {"v": 1, "statedFree": 0, "statedInFlight": 1, "statedUtc": stamp, "turnsSinceStated": 0}
    (shared / "lanes" / f"{_box_key(builder)}.json").write_text(json.dumps(lane), encoding="utf-8")

    proc = _ps(
        HOOK,
        builder,
        root=shared,
        stdin=json.dumps({"hook_event_name": "Stop"}),
        culture=culture,
    )
    assert proc.returncode == 0, proc.stderr
    assert (NAG in proc.stdout) is nags, proc.stdout


OLD_NAG = "Your lane level was written by an OLDER lane.ps1"


def _builder_report(tmp_path: Path, lane_fields: dict[str, Any]) -> str:
    """The builder arm's text for its own lane record holding ``lane_fields``."""
    shared = tmp_path / "shared" / "mefor-coord"
    (shared / "lanes").mkdir(parents=True)
    builder = _git_repo(tmp_path / "builder-lane")
    lane = {"v": 1, "turnsSinceStated": 0, **lane_fields}
    (shared / "lanes" / f"{_box_key(builder)}.json").write_text(json.dumps(lane), encoding="utf-8")

    proc = _ps(HOOK, builder, root=shared, stdin=json.dumps({"hook_event_name": "Stop"}))
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.strip()
    return str(json.loads(out)["hookSpecificOutput"]["additionalContext"]) if out else ""


@pytest.mark.parametrize(("capacity", "old_writer"), [(4, True), (None, False)])
def test_a_builder_lane_on_an_older_writers_level_is_asked_to_restate(
    tmp_path: Path, capacity: int | None, old_writer: bool
) -> None:
    """A fresh level, so only the writer differs; capacity null is the control and is not asked."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    text = _builder_report(
        tmp_path,
        {"capacity": capacity, "statedFree": 2, "statedInFlight": 2, "statedUtc": stamp},
    )
    assert (OLD_NAG in text) is old_writer, text
    assert NAG not in text, text
    if old_writer:
        # It names the lane.ps1 beside the hook, not the one in the worktree, which may be older.
        assert f'"{LANE}"' in text, text


def test_an_older_writers_record_with_no_level_gets_the_unstated_nag(tmp_path: Path) -> None:
    """An older ``-Asked`` record holds no count, so there is no free count to call slot-inclusive.

    The unstated nag also names the lane.ps1 beside the hook: restating through the worktree's own
    copy, if that is the older one, would write a level the OLD-WRITER nag asks about again.
    """
    text = _builder_report(
        tmp_path, {"capacity": 4, "statedFree": None, "statedInFlight": None, "statedUtc": None}
    )
    assert NAG in text, text
    assert OLD_NAG not in text, text
    assert f'"{LANE}"' in text, text


# ------------------------------------------------------------- BACKLOG #5452: day-first cultures

# The 13th cannot be a month, so a day-first re-read refused it and the age came back null. The 4th
# can, so a day-first re-read swapped it to 3 April and the age came back a month short. en-US reads
# month first, but it is no control for the old code west of UTC: there the old read was also off by
# the zone offset (PR 2543). Each stamp is fed three ways, one per branch of Get-AgeMin: through
# ConvertFrom-Json with a Z (a Utc [datetime]), through it with an offset (a Local [datetime]), and
# as a raw string.
AGE_STAMPS = [
    ("json", "2026-01-13T00:00:00Z", "System.DateTime", "Utc"),
    ("json", "2026-03-04T00:00:00Z", "System.DateTime", "Utc"),
    ("json", "2026-01-13T02:00:00+02:00", "System.DateTime", "Local"),
    ("raw", "2026-01-13T00:00:00Z", "System.String", ""),
    ("raw", "2026-03-04T00:00:00Z", "System.String", ""),
]
AGE_CASES = [(culture, *case) for culture in [*DAY_FIRST, "en-US"] for case in AGE_STAMPS]


def _utc(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(UTC)


def _minutes_since(stamp: str) -> float:
    return (datetime.now(UTC) - _utc(stamp)).total_seconds() / 60


def test_the_age_of_a_lane_stamp_holds_on_a_day_first_culture() -> None:
    """Get-AgeMin, lifted out of the hook unchanged, on stamps fixed so the date of the run is moot.

    A ``json`` stamp goes through ConvertFrom-Json, as a lane record does, so the function gets
    what the hook gets; a ``raw`` one reaches it as a string. It runs under the hook's own strict
    mode, and one pwsh runs every case. The expected age comes from the literal stamp, read in
    Python, never from the value the function was handed.
    """
    script = (
        "$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest; "
        "$ast = [System.Management.Automation.Language.Parser]::ParseFile("
        "$env:LL_HOOK, [ref]$null, [ref]$null); "
        "$fn = $ast.Find({ param($n) "
        "$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and "
        "$n.Name -eq 'Get-AgeMin' }, $true); "
        ". ([scriptblock]::Create($fn.Extent.Text)); "
        # Plain text, not JSON: ConvertFrom-Json would turn each stamp into a [datetime] before
        # the case runs, and re-stringifying that is the very conversion under test.
        "$out = foreach ($line in ($env:LL_CASES -split ';')) { "
        "$culture, $mode, $stamp = $line -split ' '; "
        "[cultureinfo]::CurrentCulture = $culture; "
        "$at = if ($mode -eq 'json') { ('{\"s\":\"' + $stamp + '\"}' | ConvertFrom-Json).s } "
        "else { $stamp }; "
        "[pscustomobject]@{ culture = [cultureinfo]::CurrentCulture.Name; mode = $mode; "
        "stamp = $stamp; type = $at.GetType().FullName; "
        "kind = $(if ($at -is [datetime]) { [string]$at.Kind } else { '' }); "
        "utc = $(if ($at -is [datetime]) { $at.ToUniversalTime().ToString("
        "'yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) } else { '' }); "
        "age = (Get-AgeMin $at) } }; "
        "ConvertTo-Json -InputObject @($out) -Compress"
    )
    cases = ";".join(f"{c} {m} {s}" for c, m, s, _, _ in AGE_CASES)
    stamps = {s for _, s, _, _ in AGE_STAMPS}
    lo = {s: _minutes_since(s) for s in stamps}
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT,
        check=False,
        env=dict(_env(), LL_HOOK=str(HOOK), LL_CASES=cases),
    )
    hi = {s: _minutes_since(s) for s in stamps}
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got: list[dict[str, Any]] = json.loads(proc.stdout)
    assert [(g["culture"], g["mode"], g["stamp"]) for g in got] == [
        (c, m, s) for c, m, s, _, _ in AGE_CASES
    ], got

    wrong = []
    for g, (_, _, stamp, want_type, want_kind) in zip(got, AGE_CASES, strict=True):
        # Positive controls: the culture took (above), the input reaches the branch named, and a
        # parsed [datetime] holds the instant written. Without them a culture or a parse that
        # went wrong before Get-AgeMin would pass.
        assert g["type"] == want_type and g["kind"] == want_kind, g
        if want_type == "System.DateTime":
            assert g["utc"] == _utc(stamp).strftime("%Y-%m-%dT%H:%M:%SZ"), g
        # Get-AgeMin rounds, so allow one minute either side of the span the run took.
        if g["age"] is None or not (lo[stamp] - 1 <= g["age"] <= hi[stamp] + 1):
            wrong.append((g["culture"], g["mode"], stamp, g["age"], round(lo[stamp])))
    assert not wrong, wrong


AGE_RE = re.compile(r"stated (\d+)m and")


@pytest.mark.parametrize("culture", DAY_FIRST)
@pytest.mark.parametrize(("minutes_ago", "stale"), [(0, False), (45, True)])
def test_the_dispatcher_calls_a_stale_lane_stale_on_a_day_first_culture(
    tmp_path: Path, culture: str, minutes_ago: int, stale: bool
) -> None:
    """Get-LaneVerdict's STALE verdict, past the 30-minute bar; the 0-minute case is the control.

    Like the builder arms above, the stamp is "now", so the date of the run can hide the old swap on
    a host at UTC+0; the fixed-stamp test above does not depend on it.
    """
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - minutes_ago * 60))
    text = _dispatcher_report(
        tmp_path,
        {"statedUtc": stamp, "statedFree": 1, "statedInFlight": 1, "statedNote": "aged"},
        culture=culture,
    )
    # The control: the lane was discovered and its record read under both stamps.
    assert 'Note: "aged"' in text, text
    assert ("STALE: the number may no longer hold" in text) is stale, text
    # An age was read at all, and it is the stamp's: not "never", and not negative. The upper slack
    # covers the setup subprocesses between the stamp and the hook's read.
    m = AGE_RE.search(text)
    assert m is not None, text
    assert minutes_ago <= int(m.group(1)) <= minutes_ago + 5, text
