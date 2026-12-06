# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8269 (engine PR 3109 finding 17): ``_git_head`` never opens the path a ``.git``
file's ``gitdir:`` or a ``commondir`` names when it is a UNC share or a device.

The value is joined onto the checkout, and an absolute one replaces it, so a ``.git`` file in an
ancestor folder could have pointed the engine's account at ``\\\\host\\share``, which Windows
authenticates to, or at a named pipe. The refusal is lexical and comes before any resolve or open,
so the spy below sees no such path reach ``Path.resolve``. It covers the pointer texts only, not a
symbolic link (``_local_pointer``'s docstring).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from messagefoundry.config.fingerprint import _git_head, _local_pointer

_SHA1 = "a" * 40

_REFUSED = [
    "//host/share/repo/.git/worktrees/wt",
    r"\\host\share\repo\.git\worktrees\wt",
    r"\\.\pipe\mefor",
    r"\\?\C:\repo\.git",
    r"\??\C:\repo\.git",
]


def _resolved_paths(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path ``Path.resolve`` is asked for, as text."""
    seen: list[str] = []
    real = Path.resolve

    def spy(self: Path, strict: bool = False) -> Path:
        seen.append(str(self))
        return real(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", spy)
    return seen


def _never_remote(seen: list[str]) -> None:
    assert not [p for p in seen if p.replace("\\", "/").startswith("//")], seen


def _linked(tmp_path: Path, pointer: str, commondir: str = "../..") -> Path:
    """A linked worktree whose ``.git`` file holds ``gitdir: pointer``; returns its config dir."""
    common = tmp_path / "main" / ".git"
    (common / "refs" / "heads").mkdir(parents=True)
    (common / "refs" / "heads" / "topic").write_text(f"{_SHA1}\n", encoding="utf-8")
    linked = common / "worktrees" / "wt"
    linked.mkdir(parents=True)
    (linked / "HEAD").write_text("ref: refs/heads/topic\n", encoding="utf-8")
    (linked / "commondir").write_text(f"{commondir}\n", encoding="utf-8")
    cfg = tmp_path / "wt" / "cfg"
    cfg.mkdir(parents=True)
    target = str(linked) if pointer == "LINKED" else pointer
    (tmp_path / "wt" / ".git").write_text(f"gitdir: {target}\n", encoding="utf-8")
    return cfg


def test_the_positive_control_reads_a_local_pointer(tmp_path: Path) -> None:
    assert _git_head(_linked(tmp_path, "LINKED")) == _SHA1


@pytest.mark.parametrize("pointer", _REFUSED)
def test_a_remote_or_device_gitdir_is_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pointer: str
) -> None:
    cfg = _linked(tmp_path, pointer)
    seen = _resolved_paths(monkeypatch)
    assert _git_head(cfg) is None
    _never_remote(seen)


@pytest.mark.parametrize("commondir", _REFUSED)
def test_a_remote_or_device_commondir_is_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commondir: str
) -> None:
    cfg = _linked(tmp_path, "LINKED", commondir=commondir)
    seen = _resolved_paths(monkeypatch)
    assert _git_head(cfg) is None
    _never_remote(seen)


@pytest.mark.parametrize("value", [*_REFUSED, "  //host/share", "\\\\host", "", "   "])
def test_the_refusal_is_lexical_on_every_platform(value: str) -> None:
    # Review round 1: on POSIX a backslash value is a relative name that resolves to nothing, so
    # the two tests above pass there with the check gone. This one reds wherever it is removed.
    assert not _local_pointer(value)


@pytest.mark.skipif(os.name != "nt", reason="Windows reserves device names; POSIX does not")
@pytest.mark.parametrize("value", ["NUL", "CON", "x/COM1", "worktrees/wt/AUX.txt"])
def test_a_reserved_device_name_is_refused_on_windows(value: str) -> None:
    assert not _local_pointer(value)


@pytest.mark.parametrize("value", ["../..", "C:/repo/.git/worktrees/wt", "/srv/repo/.git", ".git"])
def test_a_local_absolute_or_relative_pointer_is_read(value: str) -> None:
    assert _local_pointer(value)
