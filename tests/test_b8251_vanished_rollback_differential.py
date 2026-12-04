# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8251: a failed restore's rollback, where the name of the store it placed answers that
it is not there, takes the same file actions the rollback before this item took.

Each scenario drives ``main(["restore", ...])``, an entry point both sides have, with ``os``
patched, and records every unlink of ``--to`` and of the staged copy, every truncate of a file,
and the files and directories left. The table below was measured on the rollback before this
item, by running this same module against that code, and the rollback here must match it.

What a scenario can vary: how the first unlink of ``--to`` answers (a blip that says the name is
not there while the store stays; a refusal; a refusal after which the name really goes), which
read of ``--to`` after that refusal blips, whether the staged name is held at the placement or
throughout, and whether later unlinks of ``--to`` are refused. Reads are not recorded: this
rollback reads ``--to`` where the earlier one did not, and those reads choose its outcome, at
least whether the retry unlinks again and how the rest of the rollback treats ``--to`` and the
staged copy, so they are judged by the file actions and end state they lead to, which are."""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.__main__ import main
from messagefoundry.pipeline import dr_backup
from messagefoundry.store.crypto import generate_key
from tests.test_cli_restore_dispatch import _make_archive, _restore_argv

_SCENARIOS = ("unlink-blip", "first-read-blip", "retry-read-blip", "refused-then-gone")
_STAGED = ("free", "placement", "held")
_LATER = ("allowed", "refused")

_S, _SX = "unlink staged: removed", "unlink staged: refused"
_D, _DX, _DM, _DB = (
    "unlink --to: removed",
    "unlink --to: refused",
    "unlink --to: missing",
    "unlink --to: blip",
)
_T = "truncate another file"
_STAGING = "restored/mefor-restore-*/"
_STORE = ["restored/", "restored/msg.db=full"]
_HELD = [
    "restored/",
    _STAGING,
    f"{_STAGING}.lock-held=empty",
    f"{_STAGING}.lock=empty",
    f"{_STAGING}extracted_store.db=full",
]
_EMPTIED = [*_HELD, f"{_STAGING}archive.tar=empty"]


def _m(events: list[str], left: list[str]) -> str:
    return "; ".join(events) + " || " + ", ".join(sorted(left))


def _marker(reason: str) -> str:
    return f"{_STAGING}extracted_store.db.mefor-spared={reason}"


#: Measured on the rollback before this item, origin/main at da3b355fb185, by running this module
#: against that code: (scenario, staged, later) -> what it did and left.
_MEASURED: dict[tuple[str, str, str], str] = {}
for _later in _LATER:
    _then = _D if _later == "allowed" else _DX
    _gone = _DM if _later == "allowed" else _DX
    # The unlink's blip reads as a removal: --to is never unlinked again, so the store stays.
    _MEASURED["unlink-blip", "free", _later] = _m([_S, _DB], _STORE)
    _MEASURED["unlink-blip", "placement", _later] = _m([_SX, _DB, _S], _STORE)
    _MEASURED["unlink-blip", "held", _later] = _m(
        [_SX, _DB, _SX, _SX, _SX, _SX], [*_HELD, "restored/msg.db=full"]
    )
    # The earlier rollback reads nothing before its teardown, so a read's blip is a refusal alone:
    # the staged name is dropped, or kept marked rollback-failed, and --to is unlinked by path.
    for _scenario in ("first-read-blip", "retry-read-blip"):
        _kept = [] if _later == "allowed" else _STORE
        _MEASURED[_scenario, "free", _later] = _m([_S, _DX, _then], _kept)
        _MEASURED[_scenario, "placement", _later] = _m([_SX, _DX, _S, _then], _kept)
        _MEASURED[_scenario, "held", _later] = (
            _m([_SX, _DX, _SX, _SX, _T, _T, _T, _D, _SX, _SX], [*_EMPTIED, _marker("rolled-back")])
            if _later == "allowed"
            else _m(
                [_SX, _DX, _SX, _SX, _T, _T, _T, _DX],
                [*_EMPTIED, _marker("rollback-failed"), "restored/msg.db=full"],
            )
        )
    _MEASURED["refused-then-gone", "free", _later] = _m([_S, _DX, _gone], [])
    _MEASURED["refused-then-gone", "placement", _later] = _m([_SX, _DX, _S, _gone], [])
    _MEASURED["refused-then-gone", "held", _later] = _m(
        [_SX, _DX, _SX, _SX, _T, _T, _T, _gone, _SX, _SX], [*_EMPTIED, _marker("rolled-back")]
    )


@pytest.fixture
def key_b64() -> str:
    return generate_key()


class _Recorder:
    """Patch ``os`` for one restore as the scenario says, and record what it does to files."""

    def __init__(
        self, mp: pytest.MonkeyPatch, dest: Path, scenario: str, staged: str, later: str
    ) -> None:
        self.events: list[str] = []
        self.dest = os.path.normcase(os.path.abspath(dest))
        self.dest_unlinks = 0
        self.staged_unlinks = 0
        self.dest_reads = 0
        self.torn_down = False
        self.store_id: tuple[int, int] | None = None
        real_unlink = os.unlink
        real_lstat = os.lstat
        real_ftruncate = os.ftruncate
        real_release = dr_backup._Staging.release

        def release(staging: Any, *args: Any, **kwargs: Any) -> Any:
            self.torn_down = True
            return real_release(staging, *args, **kwargs)

        def is_dest(path: Any, dir_fd: Any) -> bool:
            return (
                dir_fd is None
                and isinstance(path, (str, os.PathLike))
                and os.path.normcase(os.path.abspath(os.fspath(path))) == self.dest
            )

        def unlink(path: Any, *, dir_fd: Any = None) -> None:
            if is_dest(path, dir_fd):
                self.dest_unlinks += 1
                if self.dest_unlinks == 1:
                    st = real_lstat(path)
                    self.store_id = (st.st_dev, st.st_ino)
                    if scenario == "unlink-blip":
                        self.events.append("unlink --to: blip")
                        raise FileNotFoundError(2, "the share blinked", os.fspath(path))
                    self.events.append("unlink --to: refused")
                    if scenario == "refused-then-gone":
                        real_unlink(path)  # its holder closed, and the delete-pending name went
                    raise PermissionError(13, "held open by a scanner", os.fspath(path))
                if later == "refused":
                    self.events.append("unlink --to: refused")
                    raise PermissionError(13, "held open by a scanner", os.fspath(path))
                try:
                    real_unlink(path)
                except FileNotFoundError:
                    self.events.append("unlink --to: missing")
                    raise
                self.events.append("unlink --to: removed")
                return
            if os.path.basename(os.fspath(path)) == "extracted_store.db":
                self.staged_unlinks += 1
                if staged == "held" or (staged == "placement" and self.staged_unlinks == 1):
                    self.events.append("unlink staged: refused")
                    raise PermissionError(13, "held open by a scanner", os.fspath(path))
                real_unlink(path, dir_fd=dir_fd)
                self.events.append("unlink staged: removed")
                return
            real_unlink(path, dir_fd=dir_fd)

        def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            # Only a read before the staging teardown blips: the earlier rollback makes none, so
            # on it the scenario is the refusal alone, and a read after the teardown, which both
            # make, answers alike on both.
            if self.dest_unlinks and not self.torn_down and is_dest(path, kwargs.get("dir_fd")):
                self.dest_reads += 1
                if (scenario == "first-read-blip" and self.dest_reads == 1) or (
                    scenario == "retry-read-blip" and self.dest_reads == 2
                ):
                    raise FileNotFoundError(2, "the share blinked", os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        def ftruncate(fd: int, length: int) -> None:
            st = os.fstat(fd)
            label = "the store" if (st.st_dev, st.st_ino) == self.store_id else "another file"
            self.events.append(f"truncate {label}")
            real_ftruncate(fd, length)

        mp.setattr(os, "unlink", unlink)
        mp.setattr(os, "remove", unlink)
        mp.setattr(os, "lstat", lstat)
        mp.setattr(os, "ftruncate", ftruncate)
        mp.setattr(dr_backup._Staging, "release", release)


def _left(tmp_path: Path) -> list[str]:
    """What is left under ``--to``'s parent and the bundle directory: each directory, each file
    with its size, and each spare marker with its bytes, the staging directory's name made
    generic."""
    found: list[str] = []
    for root in (tmp_path / "restored", tmp_path / "bundle"):
        if not root.exists():
            continue
        for path in [root, *root.rglob("*")]:
            rel = re.sub(
                r"mefor-restore-[^/]+", "mefor-restore-*", path.relative_to(tmp_path).as_posix()
            )
            if path.is_dir():
                found.append(f"{rel}/")
            elif path.name.endswith(".mefor-spared"):
                found.append(f"{rel}={path.read_bytes().decode('ascii', 'replace')}")
            else:
                found.append(f"{rel}={'empty' if path.stat().st_size == 0 else 'full'}")
    return sorted(found)


@pytest.mark.parametrize("later", _LATER)
@pytest.mark.parametrize("staged", _STAGED)
@pytest.mark.parametrize("scenario", _SCENARIOS)
def test_a_vanished_name_takes_the_file_actions_the_earlier_rollback_took(
    tmp_path: Path,
    key_b64: str,
    capsys: pytest.CaptureFixture[str],
    scenario: str,
    staged: str,
    later: str,
) -> None:
    archive, toml = _make_archive(tmp_path, key_b64, capsys)
    dest = tmp_path / "restored" / "msg.db"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(dr_backup, "_STAGING_REMOVE_DELAYS", (0.0,))
        mp.setattr(dr_backup, "_MAX_CONFIG_MEMBERS", 1)
        recorder = _Recorder(mp, dest, scenario, staged, later)
        assert main(_restore_argv(archive, toml, dest, tmp_path / "bundle")) == 1
    capsys.readouterr()
    got = "; ".join(recorder.events) + " || " + ", ".join(_left(tmp_path))
    shutil.rmtree(tmp_path / "restored", ignore_errors=True)
    assert got == _MEASURED.get((scenario, staged, later)), f"{scenario}/{staged}/{later} :: {got}"
