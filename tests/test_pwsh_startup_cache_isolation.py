# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Pins ``_private_pwsh_startup_cache`` in tests/conftest.py, and the premise it rests on.

That fixture's docstring says what it does and what it does not cover. It helps only if pwsh reads
``XDG_CACHE_HOME`` for its startup profile, which is checked here by running pwsh and looking where
the profile should land.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from tests._spawn_lock import run_single

#: The value before any test's fixtures ran: this module is imported at collection.
_AT_COLLECTION = os.environ.get("XDG_CACHE_HOME")

_PROFILE = "StartupProfileData-NonInteractive"

#: The folders the parametrized test below saw, one per run of it, in whichever order they ran.
_SEEN: list[Path] = []


@pytest.mark.skipif(sys.platform == "win32", reason="the fixture changes nothing on Windows")
@pytest.mark.parametrize("run", ["one", "two"])
def test_each_test_gets_its_own_cache_folder(
    run: str, tmp_path_factory: pytest.TempPathFactory
) -> None:
    cache = Path(os.environ["XDG_CACHE_HOME"]).resolve()
    base = (tmp_path_factory.getbasetemp() / "xdg-cache").resolve()
    assert cache.is_dir(), cache
    assert cache.parent == base, f"XDG_CACHE_HOME is {cache}, not a folder in {base}"
    assert not any(cache.iterdir()), f"the per-test cache {cache} was not fresh"
    _SEEN.append(cache)
    # Whichever run comes second compares. A run that finds no other in this process (xdist
    # `--dist load` or `-k` can split them) skips rather than passing with nothing compared.
    if len(_SEEN) < 2:
        pytest.skip(f"run {run}: no other run in this process yet, so nothing to compare")
    assert len(set(_SEEN)) == len(_SEEN), f"two tests shared a cache folder: {_SEEN}"


@pytest.mark.skipif(sys.platform == "win32", reason="pwsh on Windows does not read XDG_CACHE_HOME")
@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh (PowerShell 7) not on PATH")
def test_pwsh_writes_its_startup_profile_under_xdg_cache_home() -> None:
    """The fixture's premise: pwsh keeps its startup profile under ``$XDG_CACHE_HOME/powershell``.
    The folder is fresh for this test, so it is checked empty first, and whatever is there after
    the launch ends (the profile is written at exit) was written by this launch."""
    # Recalled from the .NET runtime, not measured here: it records no multicore-JIT profile with
    # fewer than two usable processors, so an empty folder there would not show the premise false.
    # This reads CPU affinity only; a cgroup CPU quota or DOTNET_PROCESSOR_COUNT can still leave
    # .NET counting one processor here, and the test then fails falsely.
    if (os.process_cpu_count() or 1) < 2:
        pytest.skip("fewer than two usable processors: .NET records no startup profile")
    folder = Path(os.environ["XDG_CACHE_HOME"]) / "powershell"
    before = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
    assert before == [], f"the per-test cache was not fresh: {folder} already holds {before}"
    proc = run_single(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", "1"],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    assert proc.returncode == 0, f"pwsh exited {proc.returncode}: {proc.stderr}"
    written = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
    assert written, (
        f"pwsh ran but wrote nothing under {folder}, so it does not keep its startup cache under "
        "XDG_CACHE_HOME: the isolation premise of _private_pwsh_startup_cache is false"
    )
    assert _PROFILE in written, f"pwsh wrote {written} under {folder}, not {_PROFILE}"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows arm of the fixture")
def test_the_fixture_leaves_xdg_cache_home_alone_on_windows() -> None:
    assert os.environ.get("XDG_CACHE_HOME") == _AT_COLLECTION
