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

The owner revived the tier on 2026-11-29 ("Revive it, measure first"; ADR 0161). The Stop row stays
retired; a second row arms the watcher on UserPromptSubmit and is OPT-IN until the wake measurement
in ``scripts/coord/mail-wake-probe.ps1`` passes. The installer's header states which runs add, keep
and strip it; the tests after the retired ones pin that.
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
MAIL_MARKER = _marker("MAIL_MARKER")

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


def _run(settings: Path, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(INSTALLER),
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


def _status_line(out: str, event: str = "Stop") -> str:
    lines = [ln for ln in out.splitlines() if WATCH_REL in ln and ln.split()[0] == event]
    assert len(lines) == 1, (
        f"expected one {event} -Status line for {WATCH_REL}, got {lines}:\n{out}"
    )
    return lines[0]


def _wake_entries(d: dict[str, Any], event: str) -> list[dict[str, Any]]:
    return [
        h
        for g in (d.get("hooks") or {}).get(event) or []
        for h in g.get("hooks") or []
        if WAKE_MARKER in str(h.get("command") or "")
    ]


def _watch_rows() -> dict[str, str]:
    """The $WIRING rows for the watcher, by event, after checking no other row is retired or opt-in."""
    rows = [ln for ln in _SRC.splitlines() if re.search(r"^\s*@\{.*Script\s*=", ln)]
    watch = [ln for ln in rows if WATCH_REL in ln]
    by_event: dict[str, str] = {}
    for ln in watch:
        m = re.search(r'Event\s*=\s*"([^"]+)"', ln)
        assert m, ln
        by_event[m.group(1)] = ln
    assert sorted(by_event) == ["Stop", "UserPromptSubmit"] and len(watch) == 2, watch
    others = [ln for ln in rows if WATCH_REL not in ln]
    assert others, "parsed no other $WIRING rows -- the row regex has drifted from the source"
    assert not [ln for ln in others if "Retired" in ln or "OptIn" in ln], "only the urgent tier is"
    return by_event


def test_the_watch_row_is_kept_and_marked_retired() -> None:
    """Kept, so strip and -Status still find it; retired, so install never adds it."""
    stop = _watch_rows()["Stop"]
    assert re.search(r"Retired\s*=\s*\$true", stop), stop
    assert "OptIn" not in stop, stop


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
# The 2026-11-29 revival: an OPT-IN UserPromptSubmit row.
# --------------------------------------------------------------------------------------------------


def test_the_revived_row_is_opt_in_on_user_prompt_submit_with_the_wake_shim() -> None:
    ups = _watch_rows()["UserPromptSubmit"]
    for field in (r"OptIn\s*=\s*\$true", r"Async\s*=\s*\$true", r'Shim\s*=\s*"wake"'):
        assert re.search(field, ups), f"{field} missing from {ups}"
    assert "Retired" not in ups, ups


def test_a_default_install_does_not_add_the_opt_in_row(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    rc, out = _run(settings)
    assert rc == 0, out
    d = _load(settings)
    assert _wake_entries(d, "UserPromptSubmit") == []
    assert [c for c in _commands(d) if MAIL_MARKER in c], (
        "positive control: the drain was installed"
    )


def test_naming_it_adds_exactly_one_user_prompt_submit_row(installed: Path) -> None:
    """One row, both async flags, the exit-code suffix; the old Stop row stripped, nothing else added."""
    rc, out = _run(installed, "-Script", "mail-watch")
    assert rc == 0, out
    d = _load(installed)
    entries = _wake_entries(d, "UserPromptSubmit")
    assert len(entries) == 1, entries
    (h,) = entries
    assert h.get("async") is True and h.get("asyncRewake") is True, h
    assert "exit $LASTEXITCODE" in str(h["command"]), h["command"]
    assert WATCH_REL in str(h["command"]), h["command"]
    assert _wake_count(d) == 1, "a wake row other than the UserPromptSubmit one survived"
    assert "echo foreign-stop" in _commands(d)
    assert set(d["hooks"]) == {"Stop", "UserPromptSubmit"}, "-Script mail-watch installed a sibling"
    assert not [c for c in _commands(d) if MAIL_MARKER in c], (
        "-Script mail-watch installed the drain"
    )


def test_a_broader_substring_does_not_opt_in(tmp_path: Path) -> None:
    """`-Script mail` selects the drain; it must not opt a root into the watcher as a side effect."""
    settings = tmp_path / "settings.json"
    rc, out = _run(settings, "-Script", "mail")
    assert rc == 0, out
    d = _load(settings)
    assert [c for c in _commands(d) if MAIL_MARKER in c], (
        "positive control: the drain was installed"
    )
    assert _wake_count(d) == 0


def test_naming_it_again_is_idempotent(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    first = settings.read_bytes()
    rc, out = _run(settings, "-Script", "mail-watch")
    assert rc == 0, out
    assert settings.read_bytes() == first
    assert len(_wake_entries(_load(settings), "UserPromptSubmit")) == 1


def test_a_default_reinstall_leaves_an_opted_in_row_as_found(tmp_path: Path) -> None:
    """An ordinary re-install, as after a hook change, must not silently end a running measurement."""
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    rc, out = _run(settings)
    assert rc == 0, out
    assert len(_wake_entries(_load(settings), "UserPromptSubmit")) == 1, out


def test_uninstall_naming_it_removes_it_alone(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    before = _load(settings)
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    assert len(_wake_entries(_load(settings), "UserPromptSubmit")) == 1, "positive control"
    rc, out = _run(settings, "-Script", "mail-watch", "-Uninstall")
    assert rc == 0, out
    assert _load(settings) == before, "removing the watcher changed a sibling row"


def test_a_full_uninstall_removes_it_too(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    assert _wake_count(_load(settings)) == 1, "positive control"
    rc, out = _run(settings, "-Uninstall")
    assert rc == 0, out
    assert _wake_count(_load(settings)) == 0


def test_status_reports_the_opt_in_row_both_ways(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    assert _run(settings)[0] == 0
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    line = _status_line(out, "UserPromptSubmit")
    assert "OPT-IN, absent" in line and "MISSING" not in line, line
    assert _run(settings, "-Script", "mail-watch")[0] == 0
    rc, out = _run(settings, "-Status")
    assert rc == 0, out
    assert "OPT-IN, INSTALLED" in _status_line(out, "UserPromptSubmit")
