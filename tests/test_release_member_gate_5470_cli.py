# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The release member gate refuses the four toolkit shapes BACKLOG #5470 names, read through its CLI.

WHY A SEPARATE MODULE, AND WHY ONLY THE CLI. ``tests/test_release_member_gate.py`` imports names the
fix added (``KNOWN_DISTRIBUTIONS``, ``escapes_root`` and others), so against the code before the fix
it fails at collection and no test body runs: that shows a name was missing, not that the gate let
an engine member through. These cases touch nothing but the script's command line and exit code,
which both sides of the fix share, so they collect on either and the run says which verdict each
side gives. Each builds an archive for the TOOLKIT distribution that would put a file into the
engine's ``messagefoundry/`` package on install or extraction, which ADR 0201's split forbids.

Each case pins the verdict, refused, not which rule refuses it: on the fixed gate the leading dot,
the hyphenated wheel and the link are refused by its name, filename and link rules before the split
rule is reached, and ``tests/test_release_member_gate.py`` pins each rule on its own. The comments
below say why the pre-fix gate let each shape through.

The positive controls keep the cases honest: a clean toolkit wheel and sdist must pass, so a red
below is the shape being refused, not the gate refusing everything.
"""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

_GATE = Path(__file__).resolve().parents[1] / "scripts" / "release" / "forbidden_members.py"

_ROOT = "messagefoundry_toolkit-1.0"


def _gate(archive: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603 - resolved interpreter, fixed argv, tmp path
        [sys.executable, str(_GATE), str(archive)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _wheel(path: Path, members: list[str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name in members:
            zf.writestr(name, b"# synthetic\n")
    return path


def _sdist(path: Path, files: list[str], symlinks: dict[str, str] | None = None) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        root = tarfile.TarInfo(_ROOT)
        root.type = tarfile.DIRTYPE
        tf.addfile(root)
        for name in files:
            data = b"# synthetic\n"
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return path


_CLEAN_WHEEL = [
    "messagefoundry_toolkit/__init__.py",
    "messagefoundry_toolkit-1.0.dist-info/METADATA",
]
_CLEAN_SDIST = [f"{_ROOT}/PKG-INFO", f"{_ROOT}/messagefoundry_toolkit/__init__.py"]


def test_control_a_clean_toolkit_wheel_passes(tmp_path: Path) -> None:
    run = _gate(_wheel(tmp_path / "messagefoundry_toolkit-1.0-py3-none-any.whl", _CLEAN_WHEEL))
    assert run.returncode == 0, run.stdout + run.stderr


def test_control_a_clean_toolkit_sdist_passes(tmp_path: Path) -> None:
    run = _gate(_sdist(tmp_path / "messagefoundry_toolkit-1.0.tar.gz", _CLEAN_SDIST))
    assert run.returncode == 0, run.stdout + run.stderr


def test_an_engine_member_under_the_sdist_name_version_root_is_refused(tmp_path: Path) -> None:
    # The split rule read only a member's first component, which in an sdist is always the
    # ``<name>-<version>/`` root, so it never saw ``messagefoundry`` one level down.
    archive = _sdist(
        tmp_path / "messagefoundry_toolkit-1.0.tar.gz",
        [*_CLEAN_SDIST, f"{_ROOT}/messagefoundry/__init__.py"],
    )
    run = _gate(archive)
    assert run.returncode == 1, run.stdout + run.stderr
    assert f"{_ROOT}/messagefoundry/__init__.py" in run.stderr


@pytest.mark.parametrize("member", ["./messagefoundry/__init__.py", "./messagefoundry/x.py"])
def test_an_engine_member_behind_a_leading_dot_segment_is_refused(
    tmp_path: Path, member: str
) -> None:
    # A ``.`` first component normalised to an empty string, so the first component compared was
    # never ``messagefoundry``; an extractor drops the ``.`` and writes into the engine package.
    archive = _wheel(
        tmp_path / "messagefoundry_toolkit-1.0-py3-none-any.whl", [*_CLEAN_WHEEL, member]
    )
    run = _gate(archive)
    assert run.returncode == 1, run.stdout + run.stderr
    assert member in run.stderr


@pytest.mark.parametrize(
    "filename", ["messagefoundry-toolkit-1.0-py3-none-any.whl", "messagefoundry-toolkit-1.0.zip"]
)
def test_a_hyphenated_toolkit_archive_name_does_not_read_as_the_engine(
    tmp_path: Path, filename: str
) -> None:
    # Reading the name up to the first hyphen gave ``messagefoundry``, the engine, whose rule lets
    # ``messagefoundry/`` through, so the toolkit rule never ran on this archive. No
    # ``messagefoundry_toolkit/`` member: under the engine's rule that one is refused for itself,
    # which would turn this red for a reason other than the one under test.
    members = (
        ["messagefoundry_toolkit-1.0.dist-info/METADATA", "messagefoundry/__init__.py"]
        if filename.endswith(".whl")
        else [f"{_ROOT}/PKG-INFO", f"{_ROOT}/messagefoundry/__init__.py"]
    )
    run = _gate(_wheel(tmp_path / filename, members))
    assert run.returncode == 1, run.stdout + run.stderr
    assert filename in run.stderr


def test_a_tar_link_whose_target_is_the_engine_package_is_refused(tmp_path: Path) -> None:
    # The member's own name is innocent; only its link target points into the engine package, and
    # the listing read names alone.
    archive = _sdist(
        tmp_path / "messagefoundry_toolkit-1.0.tar.gz",
        _CLEAN_SDIST,
        symlinks={f"{_ROOT}/messagefoundry_toolkit/hook.py": "../../messagefoundry/__init__.py"},
    )
    run = _gate(archive)
    assert run.returncode == 1, run.stdout + run.stderr
    assert f"{_ROOT}/messagefoundry_toolkit/hook.py" in run.stderr
