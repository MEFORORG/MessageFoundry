# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A RETIRED wiring row is stripped on every install and never added back (BACKLOG #1215).

The urgent mail tier (``scripts/hooks/mail-watch.ps1``) is retired from installation: the 2026-08-06
"NOT WIRED" decision recorded in ADR 0161 stands. Its row is kept in ``$WIRING`` and marked
``Retired = $true`` rather than deleted, because the installer strips installed hooks only by walking
``$WIRING`` and matching each row's marker. Deleting the row would leave every copy already installed
in a config root in place, and invisible to ``-Status``, which also walks only ``$WIRING``.

So the row must still be stripped and still be reported, and it must never be added. Each test below
runs the real installer against a fixture settings file, never a real config root.

The owner revived the tier on 2026-11-29 ("Revive it, measure first"; ADR 0161). The old Stop row stays
retired; two new rows arm the watcher on UserPromptSubmit and on Stop, under their own marker, and are
OPT-IN. The wake measurement in ``scripts/coord/mail-wake-probe.ps1`` passed on 2026-11-29; making the
rows defaults is a separate change. The installer's header states which runs add, keep and strip them;
the tests after the retired ones pin that.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "coord" / "install-coordination.ps1"
WATCH_REL = "scripts/hooks/mail-watch.ps1"

# Below pyproject.toml's --timeout=60 so a hung subprocess fails this test by name.
TIMEOUT = 45

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="install-coordination.ps1 needs pwsh on Windows",
)

_SRC = INSTALLER.read_text(encoding="utf-8")


def _marker(name: str) -> str:
    """Parse a marker out of the installer, so the test follows the shipped value."""
    m = re.search(rf"^\${name}\s*=\s*\"([^\"]+)\"", _SRC, re.MULTILINE)
    assert m, f"could not find ${name} in {INSTALLER}"
    return m.group(1)


WAKE_MARKER = _marker("WAKE_MARKER")
URGENT_MARKER = _marker("URGENT_MARKER")
MAIL_MARKER = _marker("MAIL_MARKER")
OPT_IN_EVENTS = ("UserPromptSubmit", "Stop")

# The shape a previous install wrote: the wake shim on Stop, async and rewake both set. Only the
# marker line matters to the installer's strip predicate; the rest mirrors a real entry.
_INSTALLED_WAKE_ENTRY: dict[str, Any] = {
    "hooks": [
        {
            "type": "command",
            "command": f"# {WAKE_MARKER}\n& '{WATCH_REL}'; exit $LASTEXITCODE",
            "shell": "powershell",
            "timeout": 1200,
            "statusMessage": "Watching for urgent mail",
            "async": True,
            "asyncRewake": True,
        }
    ]
}
_FOREIGN_STOP_ENTRY: dict[str, Any] = {
    "hooks": [{"type": "command", "command": "echo foreign-stop", "shell": "powershell"}]
}


def _run(settings: Path, *args: str, installer: Path = INSTALLER) -> tuple[int, str]:
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(installer),
            "-SettingsPath",
            str(settings),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _load(settings: Path) -> dict[str, Any]:
    # utf-8-sig: Set-Content -Encoding UTF8 writes a BOM under Windows PowerShell 5.1.
    parsed: dict[str, Any] = json.loads(settings.read_text(encoding="utf-8-sig"))
    return parsed


def _commands(d: dict[str, Any]) -> list[str]:
    return [
        str(h.get("command") or "")
        for groups in (d.get("hooks") or {}).values()
        for g in groups or []
        for h in g.get("hooks") or []
    ]


def _wake_count(d: dict[str, Any]) -> int:
    return sum(WAKE_MARKER in c for c in _commands(d))


@pytest.fixture
def installed(tmp_path: Path) -> Path:
    """A settings file as a pre-retirement install left it: the wake row live, beside a foreign hook."""
    p = tmp_path / "settings.json"
    p.write_text(
        json.dumps({"hooks": {"Stop": [_FOREIGN_STOP_ENTRY, _INSTALLED_WAKE_ENTRY]}}),
        encoding="utf-8",
    )
    return p


def _status_line(out: str, event: str = "Stop", kind: str = "RETIRED") -> str:
    """The one -Status line for the watcher's ``kind`` row (RETIRED or OPT-IN) on ``event``."""
    lines = [
        ln for ln in out.splitlines() if WATCH_REL in ln and ln.split()[0] == event and kind in ln
    ]
    assert len(lines) == 1, (
        f"expected one {event} {kind} -Status line for {WATCH_REL}, got {lines}:\n{out}"
    )
    return lines[0]


def _entries(d: dict[str, Any], event: str, marker: str) -> list[dict[str, Any]]:
    return [
        h
        for g in (d.get("hooks") or {}).get(event) or []
        for h in g.get("hooks") or []
        if marker in str(h.get("command") or "")
    ]


def _wake_entries(d: dict[str, Any], event: str) -> list[dict[str, Any]]:
    """Entries under the RETIRED row's marker: a legacy install."""
    return _entries(d, event, WAKE_MARKER)


def _urgent_entries(d: dict[str, Any], event: str) -> list[dict[str, Any]]:
    """Entries under the OPT-IN rows' marker: the revival."""
    return _entries(d, event, URGENT_MARKER)


def _urgent_count(d: dict[str, Any]) -> int:
    return sum(URGENT_MARKER in c for c in _commands(d))


def _watch_rows() -> list[tuple[str, str]]:
    """(event, row) for the watcher's $WIRING rows, after checking no other row is retired or opt-in."""
    rows = [ln for ln in _SRC.splitlines() if re.search(r"^\s*@\{.*Script\s*=", ln)]
    watch: list[tuple[str, str]] = []
    for ln in rows:
        if WATCH_REL not in ln:
            continue
        m = re.search(r'Event\s*=\s*"([^"]+)"', ln)
        assert m, ln
        watch.append((m.group(1), ln))
    others = [ln for ln in rows if WATCH_REL not in ln]
    assert others, "parsed no other $WIRING rows -- the row regex has drifted from the source"
    assert not [ln for ln in others if "Retired" in ln or "OptIn" in ln], "only the urgent tier is"
    return watch


def _retired_rows() -> list[tuple[str, str]]:
    return [(e, ln) for e, ln in _watch_rows() if "Retired" in ln]


def _opt_in_rows() -> list[tuple[str, str]]:
    return [(e, ln) for e, ln in _watch_rows() if "OptIn" in ln]


def test_the_watch_row_is_kept_and_marked_retired() -> None:
    """Kept, so strip and -Status still find it; retired, so install never adds it."""
    (retired,) = _retired_rows()
    event, stop = retired
    assert event == "Stop", retired
    assert re.search(r"Retired\s*=\s*\$true", stop), stop
    assert "OptIn" not in stop and "$WAKE_MARKER" in stop, stop
    assert len(_watch_rows()) == 3, _watch_rows()


def test_the_urgent_marker_is_pairwise_non_containing() -> None:
    """Test-IsOurs is a substring match: a marker that contains another strips its rows."""
    markers = re.findall(r"^\$\w*MARKER\s*=\s*\"([^\"]+)\"", _SRC, re.MULTILINE)
    assert URGENT_MARKER in markers and WAKE_MARKER in markers, markers
    for other in markers:
        if other != URGENT_MARKER:
            assert other not in URGENT_MARKER and URGENT_MARKER not in other, other


def test_the_fixture_really_carries_an_installed_wake_row(installed: Path) -> None:
    """Positive control: a strip test over a file with nothing to strip proves nothing."""
    assert _wake_count(_load(installed)) == 1


def test_install_strips_an_installed_retired_row(installed: Path) -> None:
    rc, out = _run(installed)
    assert rc == 0, out
    d = _load(installed)
    assert _wake_count(d) == 0, f"the retired wake row survived an install:\n{out}"
    assert "echo foreign-stop" in _commands(d), "the strip took a foreign Stop hook with it"
    assert [c for c in _commands(d) if MAIL_MARKER in c], "the drain was not installed"


def test_a_second_install_does_not_add_it_back(installed: Path) -> None:
    for _ in range(2):
        rc, out = _run(installed)
        assert rc == 0, out
    assert _wake_count(_load(installed)) == 0


def test_a_fresh_install_never_adds_the_retired_row(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    rc, out = _run(settings)
    assert rc == 0, out
    assert _wake_count(_load(settings)) == 0


def test_a_script_filter_naming_the_retired_row_strips_it(installed: Path) -> None:
    """`-Script mail-watch` selects the Stop row too, so the old arming is stripped, never re-added."""
    rc, out = _run(installed, "-Script", "mail-watch")
    assert rc == 0, out
    assert _wake_entries(_load(installed), "Stop") == []


def test_uninstall_still_finds_the_retired_row(installed: Path) -> None:
    rc, out = _run(installed, "-Uninstall")
    assert rc == 0, out
    assert _wake_count(_load(installed)) == 0


def test_status_names_a_retired_row_that_is_still_installed(installed: Path) -> None:
    rc, out = _run(installed, "-Status")
    assert rc == 0, out
    line = _status_line(out)
    assert "RETIRED" in line, line
    assert "STILL INSTALLED" in line, line


def test_status_names_a_retired_row_once_it_is_stripped(installed: Path) -> None:
    rc, out = _run(installed)
    assert rc == 0, out
    rc, out = _run(installed, "-Status")
    assert rc == 0, out
    line = _status_line(out)
    assert "RETIRED" in line, line
    assert "STILL INSTALLED" not in line, line


# --------------------------------------------------------------------------------------------------
# The 2026-11-29 revival: OPT-IN rows on UserPromptSubmit and on Stop, under their own marker.
# --------------------------------------------------------------------------------------------------


def test_the_revived_rows_are_opt_in_on_both_boundaries_with_the_wake_shim() -> None:
    rows = _opt_in_rows()
    assert sorted(e for e, _ in rows) == sorted(OPT_IN_EVENTS), rows
    for _, row in rows:
        for field in (
            r"OptIn\s*=\s*\$true",
            r"Async\s*=\s*\$true",
            r'Shim\s*=\s*"wake"',
            r"Marker\s*=\s*\$URGENT_MARKER",
        ):
            assert re.search(field, row), f"{field} missing from {row}"
        assert "Retired" not in row, row


def test_a_default_install_does_not_add_the_opt_in_rows(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    rc, out = _run(settings)
    assert rc == 0, out
    d = _load(settings)
    assert _urgent_count(d) == 0
    assert [c for c in _commands(d) if MAIL_MARKER in c], (
        "positive control: the drain was installed"
    )


def test_naming_it_adds_exactly_one_row_on_each_boundary(installed: Path) -> None:
    """One row per event, both async flags, the exit-code suffix; the legacy Stop entry stripped."""
    rc, out = _run(installed, "-Script", "mail-watch")
    assert rc == 0, out
    d = _load(installed)
    for event in OPT_IN_EVENTS:
        entries = _urgent_entries(d, event)
        assert len(entries) == 1, (event, entries)
        (h,) = entries
        assert h.get("async") is True and h.get("asyncRewake") is True, h
        assert "exit $LASTEXITCODE" in str(h["command"]), h["command"]
        assert WATCH_REL in str(h["command"]), h["command"]
    assert _wake_count(d) == 0, "the legacy Stop entry survived beside the revival"
    assert _urgent_count(d) == 2
    assert "echo foreign-stop" in _commands(d)
    assert set(d["hooks"]) == {"Stop", "UserPromptSubmit"}, "-Script mail-watch installed a sibling"
    assert not [c for c in _commands(d) if MAIL_MARKER in c], (
        "-Script mail-watch installed the drain"
    )


# The least time a wake watcher must have left between the end of its wait and its hook timeout:
# pwsh's startup and arming, and a drain that starts just before the wait ends. ADR 0161 and the
# installer's retired row both state it as 300 s. It is the floor these properties hold the code to,
# so it is a constant here and not read back from the installer's own $WAKE_WAIT_MARGIN.
_MIN_HEADROOM_S = 300
# The retired Stop row's timeout, which ADR 0161 records entries were installed with, and which an
# entry that passes no wait still runs under. The row also still carries it in $WIRING, but the fact
# that roots were installed with it stays true whatever later happens to the row.
_RETIRED_INSTALL_TIMEOUT_S = 1200


def _wiring_timeout(row: str) -> int:
    """The ``Timeout = <n>;`` field of one $WIRING row, as written in the installer."""
    found = re.findall(r"\bTimeout\s*=\s*(\d+)\s*;", row)
    assert len(found) == 1, f"expected one Timeout field in {row}"
    return int(found[0])


def _mail_watch_default(param: str) -> int:
    """``param``'s default in mail-watch.ps1, as PowerShell's own parser reads its param block.

    The parser, not a regex, so a reformatted declaration is still found and a lookalike line in a
    comment is not. The parameter must be declared ``[int]``.
    """
    path = str(ROOT / WATCH_REL).replace("'", "''")
    probe = (
        "$errs = $null; "
        "$ast = [System.Management.Automation.Language.Parser]::ParseFile("
        f"'{path}', [ref]$null, [ref]$errs); "
        "if ($errs) { exit 3 }; "
        "$p = @($ast.ParamBlock.Parameters | "
        f"Where-Object {{ $_.Name.VariablePath.UserPath -eq '{param}' }}); "
        "if ($p.Count -ne 1 -or $null -eq $p[0].DefaultValue) { exit 4 }; "
        "[string]$p[0].StaticType + ' ' + [string]$p[0].DefaultValue.SafeGetValue()"
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", probe],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert proc.returncode == 0, (param, proc.returncode, proc.stdout, proc.stderr)
    printed = proc.stdout.split()
    assert len(printed) == 2, f"expected '<type> <default>' for ${param}, got {proc.stdout!r}"
    kind, value = printed
    assert kind == "int", f"{WATCH_REL} declares ${param} as {kind}, not [int]"
    return int(value)


@pytest.mark.parametrize("event", OPT_IN_EVENTS)
def test_an_opt_in_row_installs_a_wait_of_hours_inside_its_own_timeout(
    tmp_path: Path, event: str
) -> None:
    """The installed wait is at least three hours and at least 300 s under its timeout. This checks
    settings only; no run has shown a watcher living past 1200 s. The wait is the -MaxWaitSeconds
    argument of the script call (``& $s``) in the command a real install writes into a synthetic
    settings file, and the timeout is the row's own Timeout in $WIRING, which the written entry must
    carry unchanged. So a change to the row, to the margin the shim subtracts, or to how the shim
    passes the wait to the script is seen here. ADR 0161's MEASURED note records why the window is
    hours and the row's four; three hours is this test's floor under that, not a number the ADR
    states. The 300 s keeps the watcher ending on its own before Claude Code's timeout could kill it.
    """
    rows = [row for ev, row in _opt_in_rows() if ev == event]
    assert len(rows) == 1, (event, rows)
    row_timeout = _wiring_timeout(rows[0])

    settings = tmp_path / "settings.json"
    rc, out = _run(settings, "-Script", "mail-watch")
    assert rc == 0, out
    (entry,) = _urgent_entries(_load(settings), event)
    assert entry.get("timeout") == row_timeout, (event, entry.get("timeout"), row_timeout)
    command = str(entry["command"])
    assert command.count("-MaxWaitSeconds") == 1, f"{event}: {command!r}"
    passed = re.findall(r"&\s*\$s\s+-MaxWaitSeconds\s+(\d+)\s*;", command)
    assert len(passed) == 1, f"{event}: the script call passes no wait in {command!r}"
    wait = int(passed[0])

    assert wait >= 3 * 60 * 60, f"{event}: {wait} s does not span three hours"
    assert row_timeout - wait >= _MIN_HEADROOM_S, (
        f"{event}: {wait} s leaves {row_timeout - wait} s under the {row_timeout} s timeout"
    )


def test_the_scripts_own_default_wait_ends_before_every_installed_timeout() -> None:
    """An entry written before the installer passed -MaxWaitSeconds runs mail-watch.ps1's default.

    Such an entry keeps the timeout it was installed with until a run replaces or strips it: an
    ordinary install strips a retired-row entry, but leaves an opt-in entry as found until
    ``-Script mail-watch`` or an uninstall runs there. So the default has to end at least 300 s before
    every timeout a mail-watch row was installed with, or Claude Code kills that watcher at its
    timeout and a watcher killed there looks like one that found nothing. The timeouts checked are at
    least every mail-watch row's Timeout in today's $WIRING and the retired row's 1200 s, which ADR
    0161 records roots were installed with; a timeout only an older installer shipped is checked only
    if it is the 1200 s. Of those checked, the 1200 s is the one that binds.
    """
    rows = _watch_rows()
    assert len(rows) == 3, "positive control: the retired row and both opt-in rows parsed"
    in_wiring = {_wiring_timeout(row) for _, row in rows}
    default_wait = _mail_watch_default("MaxWaitSeconds")
    for timeout in sorted(in_wiring | {_RETIRED_INSTALL_TIMEOUT_S}):
        assert timeout - default_wait >= _MIN_HEADROOM_S, (
            f"the {default_wait} s default leaves {timeout - default_wait} s under {timeout} s"
        )


@pytest.mark.parametrize(("timeout", "installs"), [(300, False), (301, True)])
def test_a_wake_row_whose_timeout_leaves_no_wait_is_refused(
    tmp_path: Path, timeout: int, installs: bool
) -> None:
    """A wait of 0 would drop the argument, and the script's longer default would outlive the timeout.

    It runs a copy of the installer with both rows' timeout changed. 301 is the control: the same copy
    still installs, with the one second left as its wait.
    """
    assert _SRC.count("Timeout = 14400;") == len(OPT_IN_EVENTS)
    copy = tmp_path / "install-coordination.ps1"
    copy.write_text(
        _SRC.replace("Timeout = 14400;", f"Timeout = {timeout};"), encoding="utf-8", newline=""
    )
    settings = tmp_path / "settings.json"
    rc, out = _run(settings, "-Script", "mail-watch", installer=copy)
    if installs:
        assert rc == 0, out
        for event in OPT_IN_EVENTS:
            (h,) = _urgent_entries(_load(settings), event)
            assert "-MaxWaitSeconds 1;" in str(h["command"]), h["command"]
    else:
        assert rc == 1, out
        assert "s wake margin; nothing was written" in " ".join(out.split()), out
        assert not settings.exists()


def test_a_broader_substring_does_not_opt_in(tmp_path: Path) -> None:
    """`-Script mail` selects the drain; it must not opt a root into the watcher as a side effect."""
    settings = tmp_path / "settings.json"
    rc, out = _run(settings, "-Script", "mail")
    assert rc == 0, out
    d = _load(settings)
    assert [c for c in _commands(d) if MAIL_MARKER in c], (
        "positive control: the drain was installed"
    )
    assert _wake_count(d) == 0 and _urgent_count(d) == 0


def test_naming_it_again_is_idempotent(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    first = settings.read_bytes()
    rc, out = _run(settings, "-Script", "mail-watch")
    assert rc == 0, out
    assert settings.read_bytes() == first
    d = _load(settings)
    assert [len(_urgent_entries(d, e)) for e in OPT_IN_EVENTS] == [1, 1]


def test_a_default_reinstall_leaves_the_opted_in_rows_as_found(tmp_path: Path) -> None:
    """An ordinary re-install, as after a hook change, must not silently end a running measurement."""
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    rc, out = _run(settings)
    assert rc == 0, out
    d = _load(settings)
    assert [len(_urgent_entries(d, e)) for e in OPT_IN_EVENTS] == [1, 1], out


def test_a_reinstall_converges_a_root_holding_legacy_and_revived_stop_entries(
    installed: Path,
) -> None:
    """The retired row strips the legacy Stop entry and only it, whichever kind of run comes next."""
    assert _run(installed, "-Script", "mail-watch")[0] == 0
    for args in ((), ("-Script", "mail-watch")):
        d = _load(installed)
        d["hooks"]["Stop"].append(_INSTALLED_WAKE_ENTRY)  # a legacy entry beside the revival
        installed.write_text(json.dumps(d), encoding="utf-8")
        assert _wake_count(_load(installed)) == 1, "positive control"
        rc, out = _run(installed, *args)
        assert rc == 0, out
        d = _load(installed)
        assert _wake_count(d) == 0, (args, out)
        assert [len(_urgent_entries(d, e)) for e in OPT_IN_EVENTS] == [1, 1], (args, out)


def test_uninstall_naming_it_removes_it_alone(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    before = _load(settings)
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    assert _urgent_count(_load(settings)) == 2, "positive control"
    rc, out = _run(settings, "-Script", "mail-watch", "-Uninstall")
    assert rc == 0, out
    assert _load(settings) == before, "removing the watcher changed a sibling row"


def test_a_full_uninstall_removes_it_too(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    assert _urgent_count(_load(settings)) == 2, "positive control"
    rc, out = _run(settings, "-Uninstall")
    assert rc == 0, out
    assert _urgent_count(_load(settings)) == 0


def test_status_reports_the_opt_in_rows_both_ways(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    for event in OPT_IN_EVENTS:
        line = _status_line(out, event, "OPT-IN")
        assert "OPT-IN, absent" in line and "MISSING" not in line, line
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    for event in OPT_IN_EVENTS:
        line = _status_line(out, event, "OPT-IN")
        assert "OPT-IN, INSTALLED" in line and "STALE" not in line, line


def test_status_names_an_opt_in_entry_installed_at_an_older_timeout(tmp_path: Path) -> None:
    """A root installed before the window was raised keeps its old timeout across ordinary installs.

    -Status must tell that root apart from a current one, or nothing shows which roots still lose idle
    mail after the old short window.
    """
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    d = _load(settings)
    for event in OPT_IN_EVENTS:
        (h,) = _urgent_entries(d, event)
        h["timeout"] = 1200
    settings.write_text(json.dumps(d), encoding="utf-8")
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    for event in OPT_IN_EVENTS:
        line = _status_line(out, event, "OPT-IN")
        assert "STALE" in line and "1200" in line, line


@pytest.mark.parametrize(
    ("timeout", "printed"),
    [
        pytest.param(None, "timeout none against", id="missing"),
        pytest.param("4h", 'timeout "4h" against', id="text"),
        # The number the row wants, but as text, must not read as current.
        pytest.param("14400", 'timeout "14400" against', id="the-number-as-text"),
        pytest.param([14400], "timeout [14400] against", id="the-number-in-a-list"),
        pytest.param(14400.4, "timeout 14400.4 against", id="a-fraction-over"),
        pytest.param(True, "timeout true against", id="true"),
    ],
)
def test_status_prints_any_timeout_as_it_is_and_reports_every_row(
    tmp_path: Path, timeout: object, printed: str
) -> None:
    """One bad value must not end the report, and must not read as the row's own timeout."""
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    d = _load(settings)
    for event in OPT_IN_EVENTS:
        (h,) = _urgent_entries(d, event)
        if timeout is None:
            del h["timeout"]
        else:
            h["timeout"] = timeout
    settings.write_text(json.dumps(d), encoding="utf-8")
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    for event in OPT_IN_EVENTS:
        line = _status_line(out, event, "OPT-IN")
        assert "STALE" in line and printed in line, line


def test_status_names_an_entry_whose_command_passes_another_wait(tmp_path: Path) -> None:
    """The row's timeout beside a command that passes no wait is still the old 15-minute window."""
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    d = _load(settings)
    for event in OPT_IN_EVENTS:
        (h,) = _urgent_entries(d, event)
        assert " -MaxWaitSeconds 14100;" in h["command"]
        h["command"] = h["command"].replace(" -MaxWaitSeconds 14100;", ";")
    settings.write_text(json.dumps(d), encoding="utf-8")
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    for event in OPT_IN_EVENTS:
        line = _status_line(out, event, "OPT-IN")
        assert "STALE (its command is not the row's" in line, line
