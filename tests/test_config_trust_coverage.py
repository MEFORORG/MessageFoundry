# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Which paths the config-source trust checks read (vault BACKLOG #2626 step 3, #2596 step 4).

The checks used to read the config directory and its ``*.py`` alone. A load also runs a matching
``__pycache__`` file in place of the source, and reads ``connections.toml`` and the code-set
tables, so a writer of any of those changed what ran while every vetted path stayed clean. These
tests pin the wider list and show a write grant on each new member refuses the load, on both arms.

The Windows tests replace the ctypes readers only, as ``tests/test_config_source_trust.py`` tier 3
does, so they run on every host. On win32 the suite's session fixture replaces the gate's own
call, so this module asks for it back.
"""

from __future__ import annotations

import errno
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config import wiring
from messagefoundry.config.settings import (
    INSECURE_CONFIG_SOURCE_ESCAPE_ENV,
    SECURITY_ENFORCEMENT_ENV,
)
from messagefoundry.config.wiring import WiringError, config_source_trust_paths, load_config

#: Everyone, the principal the ``fake_windows_readers`` fixture grants write to.
_EVERYONE = "S-1-1-0"

#: The ``fake_windows_readers`` fixture: a predicate naming the writable paths in, paths read out.
FakeReaders = Callable[[Callable[[Path], bool]], list[Path]]

pytestmark = pytest.mark.usefixtures("real_config_source_readers")

_CACHE_FILE = f"cfg.{sys.implementation.cache_tag}.pyc"

#: The trust-list members that are folders, so a link to one is a directory link.
_FOLDERS = frozenset({"codesets", "__pycache__"})


def _write_tree(directory: Path) -> None:
    """A config directory with every member the trust list names, and one it must not."""
    (directory / "cfg.py").write_text(
        "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n",
        encoding="utf-8",
    )
    cache = directory / "__pycache__"
    cache.mkdir()
    (cache / _CACHE_FILE).write_bytes(b"")
    (directory / "connections.toml").write_text("", encoding="utf-8")
    codesets = directory / "codesets"
    codesets.mkdir()
    (codesets / "a.csv").write_text("code,display\n", encoding="utf-8")
    (codesets / "b.TOML").write_text("", encoding="utf-8")
    # The loader reads only .csv and .toml, so a note beside the tables is not on the list.
    (codesets / "README.md").write_text("notes\n", encoding="utf-8")


def test_the_list_names_the_cache_connections_and_code_sets(tmp_path: Path) -> None:
    _write_tree(tmp_path)
    assert config_source_trust_paths(tmp_path) == [
        tmp_path,
        tmp_path / "cfg.py",
        tmp_path / "__pycache__",
        tmp_path / "__pycache__" / _CACHE_FILE,
        tmp_path / "connections.toml",
        tmp_path / "codesets",
        tmp_path / "codesets" / "a.csv",
        tmp_path / "codesets" / "b.TOML",
    ]


def test_a_bare_directory_lists_only_itself_and_its_modules(tmp_path: Path) -> None:
    """Control for the test above: the optional members appear only when they exist."""
    (tmp_path / "cfg.py").write_text("", encoding="utf-8")
    assert config_source_trust_paths(tmp_path) == [tmp_path, tmp_path / "cfg.py"]


def test_windows_reads_every_listed_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Positive control for the refusals below: a clean read of the whole tree loads."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    _write_tree(tmp_path)
    expected = config_source_trust_paths(tmp_path)
    seen = fake_windows_readers(lambda _path: False)
    # The empty cache file is not a valid .pyc, so the source loader recompiles cfg.py.
    assert "o" in load_config(tmp_path).outbound
    assert seen == expected


@pytest.mark.parametrize(
    "member", ["__pycache__", _CACHE_FILE, "connections.toml", "codesets", "a.csv"]
)
def test_windows_refuses_a_writable_member(
    member: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_windows_readers: FakeReaders,
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    _write_tree(tmp_path)
    fake_windows_readers(lambda path: path.name == member)
    with pytest.raises(WiringError, match="writable-by-others path") as excinfo:
        load_config(tmp_path)
    assert member in str(excinfo.value)
    assert _EVERYONE in str(excinfo.value)


def test_the_escape_downgrades_a_writable_cache_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fake_windows_readers: FakeReaders,
) -> None:
    """The new members go through the same refusal, so the clamped escape covers them too."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")
    _write_tree(tmp_path)
    fake_windows_readers(lambda path: path.name == _CACHE_FILE)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"):
        assert "o" in load_config(tmp_path).outbound
    assert any(
        _CACHE_FILE in r.getMessage() and "dev/test override" in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
@pytest.mark.parametrize(
    "relative",
    [Path("__pycache__") / _CACHE_FILE, Path("connections.toml"), Path("codesets") / "a.csv"],
)
def test_posix_refuses_a_group_writable_member(
    relative: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    _write_tree(tmp_path)
    (tmp_path / relative).chmod(0o664)
    with pytest.raises(WiringError, match="group/world-writable path") as excinfo:
        load_config(tmp_path)
    assert str(tmp_path / relative) in str(excinfo.value)


# --- a module that is a link (vault BACKLOG #2596 added item 2) ------------------------------------


def _link_module_into(cfg: Path, shared: Path) -> Path:
    """``cfg/cfg.py`` as a symbolic link to ``shared/cfg.py``; skips where links cannot be made."""
    cfg.mkdir()
    shared.mkdir()
    target = shared / "cfg.py"
    target.write_text(
        "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n",
        encoding="utf-8",
    )
    try:
        (cfg / "cfg.py").symlink_to(target)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    return target


def test_a_linked_module_lists_its_target_and_the_target_folder(tmp_path: Path) -> None:
    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    target = _link_module_into(cfg, shared)
    listed = config_source_trust_paths(cfg)
    assert listed[:2] == [cfg, cfg / "cfg.py"]
    assert target.resolve() in listed
    assert target.resolve().parent in listed
    assert len(listed) == len(set(listed))


def test_windows_refuses_a_module_linked_into_a_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    target = _link_module_into(cfg, shared)
    writable = target.resolve().parent
    fake_windows_readers(lambda path: path == writable)
    with pytest.raises(WiringError, match="writable-by-others path") as excinfo:
        load_config(cfg)
    assert str(writable) in str(excinfo.value)


def test_windows_loads_a_linked_module_when_every_path_is_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Control for the test above: the link alone does not refuse."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    target = _link_module_into(cfg, shared)
    seen = fake_windows_readers(lambda _path: False)
    assert "o" in load_config(cfg).outbound
    assert target.resolve() in seen


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_posix_refuses_a_module_linked_into_a_group_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    target = _link_module_into(cfg, shared)
    shared.chmod(0o775)
    with pytest.raises(WiringError, match="group/world-writable path") as excinfo:
        load_config(cfg)
    assert str(target.resolve().parent) in str(excinfo.value)


def _link_module_through_a_link(tmp_path: Path) -> tuple[Path, Path, Path]:
    """``cfg/cfg.py`` -> ``mid/cfg.py`` -> ``shared/cfg.py``: a link to a link. Returns the
    config directory, the folder holding the link in between, and the real module."""
    cfg, mid = tmp_path / "cfg", tmp_path / "mid"
    target = _link_module_into(cfg, tmp_path / "shared")
    mid.mkdir()
    (cfg / "cfg.py").unlink()
    try:
        (mid / "cfg.py").symlink_to(target)
        (cfg / "cfg.py").symlink_to(mid / "cfg.py")
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    return cfg, mid, target


def test_a_link_to_a_link_lists_the_folder_holding_the_link_in_between(tmp_path: Path) -> None:
    """Whoever can write ``mid`` can re-point the link in between, so it is vetted (vault BACKLOG
    #2596, step 4: the full link walk). A resolve() of the member skipped it."""
    cfg, mid, target = _link_module_through_a_link(tmp_path)
    listed = config_source_trust_paths(cfg)
    assert mid.resolve() in listed
    assert target.resolve() in listed and target.resolve().parent in listed
    if sys.platform == "win32":  # GetNamedSecurityInfoW reads a link's own list there
        assert mid.resolve() / "cfg.py" in listed


def test_windows_refuses_a_module_whose_link_in_between_sits_in_a_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, mid, _target = _link_module_through_a_link(tmp_path)
    writable = mid.resolve()
    fake_windows_readers(lambda path: path == writable)
    with pytest.raises(WiringError, match="writable-by-others path") as excinfo:
        load_config(cfg)
    assert str(writable) in str(excinfo.value)


def test_a_member_link_the_walk_cannot_follow_refuses_the_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """A layout the link walk refuses, here one it cannot stat, refuses the load, and the dev/test
    escape does not downgrade it: nothing past that link was vetted."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, _mid, _target = _link_module_through_a_link(tmp_path)
    fake_windows_readers(lambda _path: False)

    def unwalkable(path: Path) -> tuple[list[Path], Path | None]:
        raise OSError(errno.EIO, "synthetic: a name in the path could not be read")

    monkeypatch.setattr(wiring, "_link_chain", unwalkable)
    with pytest.raises(WiringError, match="could not be walked"):
        load_config(cfg)


def test_a_linked_config_directory_lists_the_real_directory(tmp_path: Path) -> None:
    """The real directory, and the folder holding the link to it, whose writer could re-point the
    link (vault BACKLOG #2596 step 4: the full link walk), and the folders above the real
    directory that are not above the link."""
    real = tmp_path / "elsewhere" / "real"
    real.mkdir(parents=True)
    (real / "cfg.py").write_text("", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    link = home / "cfg"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    judged, above = wiring._config_source_trust_lists(link)
    listed = judged + above
    assert listed == config_source_trust_paths(link) + above
    assert listed[0] == link
    assert real.resolve() in judged
    assert home.resolve() in judged
    # The folder above the real directory, whose writer could rename it, is listed too, on the
    # second list (vault BACKLOG #2596 step 4). Before that step it was left off.
    assert real.resolve().parent != home.resolve()
    assert real.resolve().parent in above
    # The folders above the config directory as given are not, link or no link (#3106), apart
    # from the one holding its link, which the walk names.
    assert not any(folder in listed for folder in home.absolute().parents)


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS junctions")
def test_a_junction_member_lists_the_real_folder(tmp_path: Path) -> None:
    import _winapi

    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    cfg.mkdir()
    shared.mkdir()
    (cfg / "cfg.py").write_text("", encoding="utf-8")
    (shared / "a.csv").write_text("code,display\n", encoding="utf-8")
    vars(_winapi)["CreateJunction"](str(shared), str(cfg / "codesets"))  # not in linux stubs
    listed = config_source_trust_paths(cfg)
    assert cfg / "codesets" in listed
    assert shared.resolve() in listed


def test_a_link_that_cannot_be_resolved_refuses_the_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, shared = tmp_path / "cfg", tmp_path / "shared"
    _link_module_into(cfg, shared)
    fake_windows_readers(lambda _path: False)
    real = Path.resolve

    def refusing(self: Path, strict: bool = False) -> Path:
        if self.name == "cfg.py" and self.parent.name == "cfg":
            raise ValueError("embedded null byte")
        return real(self, strict)

    monkeypatch.setattr(Path, "resolve", refusing)
    with pytest.raises(OSError, match="could not be resolved"):
        config_source_trust_paths(cfg)
    with pytest.raises(WiringError, match="could not be resolved"):
        load_config(cfg)


def test_a_dangling_module_link_refuses_the_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    # A writer of the folder it points into could create the missing file before the read.
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    try:
        (cfg / "cfg.py").symlink_to(tmp_path / "gone.py")
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    fake_windows_readers(lambda _path: False)
    with pytest.raises(OSError, match="leads to nothing"):
        config_source_trust_paths(cfg)
    with pytest.raises(WiringError, match="leads to nothing"):
        load_config(cfg)
    # Control: once the target exists, the same link loads.
    (tmp_path / "gone.py").write_text(
        "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n",
        encoding="utf-8",
    )
    assert "o" in load_config(cfg).outbound


@pytest.mark.parametrize(
    "member", ["connections.toml", "codesets", "codesets/a.csv", "__pycache__"]
)
def test_a_dangling_data_link_refuses_the_load(
    member: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_windows_readers: FakeReaders,
) -> None:
    # As for a module link: a writer of the folder it points into could create the missing name
    # before the read, so it is listed and refused rather than left off the list.
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "cfg.py").write_text(
        "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n",
        encoding="utf-8",
    )
    link = cfg / member
    link.parent.mkdir(exist_ok=True)
    target = tmp_path / "shared" / Path(member).name
    try:
        link.symlink_to(target, target_is_directory=member in _FOLDERS)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    fake_windows_readers(lambda _path: False)
    with pytest.raises(OSError, match="leads to nothing"):
        config_source_trust_paths(cfg)
    # The refusal's text is cut to a length, so a long temporary path can hide the name.
    with pytest.raises(WiringError, match="leads to nothing"):
        load_config(cfg)
    # Control: once the target exists, the same link loads.
    target.parent.mkdir(exist_ok=True)
    if member in _FOLDERS:
        target.mkdir()
    elif member == "connections.toml":
        target.write_text("", encoding="utf-8")
    else:
        target.write_text("code,display\n", encoding="utf-8")
    assert "o" in load_config(cfg).outbound


@pytest.mark.parametrize(
    "member", ["connections.toml", "codesets", "codesets/a.csv", "__pycache__", "mod.py"]
)
def test_the_escape_does_not_downgrade_a_dangling_link(
    member: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fake_windows_readers: FakeReaders,
) -> None:
    """Nothing about what a dangling trust-list link leads to was vetted, so the honoured dev/test
    escape still refuses the load, as the serve start check does for a chain it cannot walk
    (Manager decision d20261121T195422910-02289f)."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "cfg.py").write_text(
        "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n",
        encoding="utf-8",
    )
    link = cfg / member
    link.parent.mkdir(exist_ok=True)
    try:
        link.symlink_to(tmp_path / "gone", target_is_directory=member in _FOLDERS)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    fake_windows_readers(lambda _path: False)
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"),
        pytest.raises(WiringError, match="leads to nothing"),
    ):
        load_config(cfg)
    assert not any(
        "leads to nothing" in r.getMessage() and "dev/test override" in r.getMessage()
        for r in caplog.records
    )


def test_a_dangling_link_refuses_under_enforce_with_the_escape_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Control for the test above: under enforce the escape is inert, and the link still refuses."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "enforce")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "cfg.py").write_text("", encoding="utf-8")
    try:
        (cfg / "connections.toml").symlink_to(tmp_path / "gone.toml")
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    fake_windows_readers(lambda _path: False)
    with pytest.raises(WiringError, match="leads to nothing"):
        load_config(cfg, allow_empty=True)


def test_a_dangling_config_directory_link_raises_whatever_refuse_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lax read lists the directory again and refuses one that is gone as missing, so the
    directory's own fault is raised rather than handed to the escape. The module listing is
    stubbed, as if the link lost its target after it ran."""
    link = tmp_path / "cfg"
    try:
        link.symlink_to(tmp_path / "gone", target_is_directory=True)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    monkeypatch.setattr(wiring, "config_py_files", lambda _directory: [])
    handed: list[str] = []
    with pytest.raises(OSError, match="leads to nothing"):
        config_source_trust_paths(link, refuse=handed.append)
    assert handed == []


# --- the folders above a link's target and above each folder holding a link (vault BACKLOG #2596
# step 4) ------------------------------------------------------------------------------------------

_MODULE = "from messagefoundry import outbound, File\noutbound('o', File(directory='./out'))\n"


def _link_module_under(tmp_path: Path) -> tuple[Path, Path, Path]:
    """``cfg/cfg.py`` linked to ``top/shared/cfg.py``. Returns the config directory, ``top`` (a
    folder above the target's folder, unvetted before vault BACKLOG #2596 step 4) and the real
    module."""
    cfg, top = tmp_path / "cfg", tmp_path / "top"
    top.mkdir()
    target = _link_module_into(cfg, top / "shared")
    return cfg, top.resolve(), target.resolve()


def test_a_linked_module_lists_every_folder_above_its_target_last(tmp_path: Path) -> None:
    cfg, top, target = _link_module_under(tmp_path)
    judged, above = wiring._config_source_trust_lists(cfg)
    assert top in above and target.parent in judged
    # The public list holds what the config-source policy judges, and no folder above, so no
    # caller of it can judge a folder above by that policy.
    assert config_source_trust_paths(cfg) == judged
    assert top not in judged
    # The folders above the config directory are left off, as with no link (#3106).
    assert not any(folder in judged + above for folder in cfg.resolve().parents)
    assert len(above) == len(set(above))


def test_a_directory_with_no_link_lists_no_folder_above_it(tmp_path: Path) -> None:
    """Control: the folders above the config directory are listed only where a link is."""
    _write_tree(tmp_path)
    listed = config_source_trust_paths(tmp_path)
    assert not any(folder in listed for folder in tmp_path.parents)


def test_a_link_leaves_the_folders_above_the_config_directory_to_the_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Control: a folder above the config directory is not vetted because a link sits in it. Its
    writer could rename the config directory itself, link or no link (docs/SERVICE.md, #3106)."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, _top, _target = _link_module_under(tmp_path)
    above = tmp_path.resolve()
    seen = fake_windows_readers(lambda path: path == above)
    assert "o" in load_config(cfg).outbound
    assert above not in seen


def test_windows_refuses_a_module_whose_target_sits_under_a_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Whoever can write ``top`` can rename ``shared`` and put another folder, with another
    ``cfg.py``, in its place after the check."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    fake_windows_readers(lambda path: path == top)
    with pytest.raises(WiringError, match="folder above a link") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value)


def test_windows_refuses_a_module_whose_link_in_between_sits_under_a_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """``mid`` holds the link in between; whoever can write a folder above it can rename it."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top = tmp_path / "cfg", tmp_path / "top"
    mid = top / "mid"
    mid.mkdir(parents=True)
    target = _link_module_into(cfg, tmp_path / "shared")
    (cfg / "cfg.py").unlink()
    try:
        (mid / "cfg.py").symlink_to(target)
        (cfg / "cfg.py").symlink_to(mid / "cfg.py")
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    writable = top.resolve()
    assert writable not in target.resolve().parents, "control: top is above mid alone"
    fake_windows_readers(lambda path: path == writable)
    with pytest.raises(WiringError, match="folder above a link") as excinfo:
        load_config(cfg)
    assert str(writable) in str(excinfo.value)


def test_windows_refuses_a_linked_config_directory_under_a_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    real = tmp_path / "releases" / "v2"
    real.mkdir(parents=True)
    (real / "cfg.py").write_text(_MODULE, encoding="utf-8")
    link = tmp_path / "current"
    try:
        link.symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:  # Windows without the symlink privilege
        pytest.skip(f"cannot create a symlink here: {exc}")
    writable = real.resolve().parent
    fake_windows_readers(lambda path: path == writable)
    with pytest.raises(WiringError, match="folder above a link") as excinfo:
        load_config(link)
    assert str(writable) in str(excinfo.value)


def test_a_relative_config_path_with_dot_dot_vets_the_folder_it_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """``--config ../cfg`` from ``b``: ``b`` is not above the real config directory, so a target
    under ``b/shared`` has ``b`` vetted as a folder above. Read lexically, ``b/../cfg`` named ``b``
    as above the config directory, and it was left off on POSIX."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cwd = tmp_path / "b"
    cwd.mkdir()
    _link_module_into(tmp_path / "cfg", cwd / "shared")
    monkeypatch.chdir(cwd)
    writable = cwd.resolve()
    fake_windows_readers(lambda path: path == writable)
    assert writable in wiring._config_source_trust_lists(Path("../cfg"))[1]
    with pytest.raises(WiringError, match="folder above a link") as excinfo:
        load_config(Path("../cfg"))
    assert str(writable) in str(excinfo.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX folds '..' after a link, not as text")
def test_a_dot_dot_after_a_link_is_folded_as_the_kernel_folds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """``b/../cfg`` with ``b`` a link to ``opt/x/y`` opens ``opt/x/cfg``. Folded as text it read as
    ``home/cfg``, so ``opt/x``, which is above the real config directory and which #3106 leaves to
    the layout, was judged as a folder above the target and refused the load."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    home, real_x = tmp_path / "home", tmp_path / "opt" / "x"
    (real_x / "y").mkdir(parents=True)
    home.mkdir()
    (home / "b").symlink_to(real_x / "y", target_is_directory=True)
    _link_module_into(real_x / "cfg", real_x / "shared")
    monkeypatch.chdir(home)
    above_config = real_x.resolve()
    fake_windows_readers(lambda path: path == above_config)
    assert above_config not in wiring._config_source_trust_lists(Path("b/../cfg"))[1]
    assert "o" in load_config(Path("b/../cfg")).outbound


def test_windows_loads_a_linked_module_when_every_folder_above_is_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Control for the refusals above: the folders above are read, and clean ones pass."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    seen = fake_windows_readers(lambda _path: False)
    assert "o" in load_config(cfg).outbound
    assert top in seen


def test_the_escape_downgrades_a_writable_folder_above(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fake_windows_readers: FakeReaders,
) -> None:
    """A folder above goes through the policy's own refusal, so the clamped escape covers it, as
    it does the config directory; only a link the walk cannot vouch for is refused past it."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")
    cfg, top, _target = _link_module_under(tmp_path)
    fake_windows_readers(lambda path: path == top)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"):
        assert "o" in load_config(cfg).outbound
    assert any(
        str(top) in r.getMessage() and "dev/test override" in r.getMessage() for r in caplog.records
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_posix_refuses_a_module_whose_target_sits_under_a_group_writable_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    top.chmod(0o775)
    with pytest.raises(WiringError, match="folder above a link .*group or others") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits")
def test_posix_loads_a_module_whose_target_sits_under_a_sticky_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder above is judged by the trust-anchor walk's rule, which passes a sticky folder: only
    an entry's owner can rename it there, and the folder below is vetted for its own owner. A
    folder above that others can write with no sticky bit still refuses (the test above)."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    top.chmod(0o1777)
    assert "o" in load_config(cfg).outbound


def _escape(monkeypatch: pytest.MonkeyPatch, honoured: bool) -> None:
    """The dev/test escape honoured (set, at warn), or not set at all."""
    if honoured:
        monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
        monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")
    else:
        monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)


@pytest.mark.skipif(os.name != "posix", reason="POSIX stat")
@pytest.mark.parametrize("escape", [False, True], ids=["enforce", "escape"])
def test_posix_refuses_a_folder_above_it_cannot_stat(
    escape: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refused past the dev/test escape too: nothing about the folder was vetted."""
    _escape(monkeypatch, escape)
    cfg, top, _target = _link_module_under(tmp_path)
    real_lstat = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if self == top:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real_lstat(self)

    # Path.lstat alone: the walk and the resolve call os.lstat, so they still reach the folder.
    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(WiringError, match="could not be read") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")
def test_posix_refuses_a_folder_above_that_is_not_a_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The anchor walk's folder rule reads each folder with lstat, so a folder above that reads as a
    link, as one replaced since the walk would, is not a directory and refuses."""
    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    linked = tmp_path / "a-link"
    linked.symlink_to(top, target_is_directory=True)
    real_lstat = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        return real_lstat(linked if self == top else self)

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(WiringError, match="not a directory") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX stat")
@pytest.mark.parametrize("escape", [False, True], ids=["enforce", "escape"])
def test_posix_refuses_a_trust_list_path_it_cannot_stat(
    escape: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A trust-list path the policy cannot stat, for any reason but nothing being there, refuses,
    past the dev/test escape too: the POSIX arm skipped it, so nothing judged it (vault BACKLOG
    #2596 step 4)."""
    _escape(monkeypatch, escape)
    _write_tree(tmp_path)
    table = tmp_path / "codesets" / "a.csv"
    real_stat = Path.stat

    def stat(self: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if self == table and follow_symlinks:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real_stat(self, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(Path, "stat", stat)
    with pytest.raises(WiringError, match="could not be read") as excinfo:
        load_config(tmp_path)
    assert str(table) in str(excinfo.value)


# --- the rule for a folder above, on Windows: the trust-anchor walk's (WIN_DIR_MASK) ------------

_ADMINS, _SYSTEM, _USERS, _AUTH_USERS = "S-1-5-32-544", "S-1-5-18", "S-1-5-32-545", "S-1-5-11"
_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_OI_CI, _OI_CI_IO = 0x03, 0x0B  # object + container inherit; the same, inherit-only
_FULL, _RX, _MODIFY = 0x1F01FF, 0x1200A9, 0x1301BF

#: A volume root as Windows ships it (the shape icacls prints for C:\): Authenticated Users may
#: add a folder there, and hold Modify only as an inherit-only template.
_STOCK_VOLUME_ROOT = (
    _TRUSTED_INSTALLER,
    (
        (0x00, _OI_CI, _FULL, _ADMINS),
        (0x00, _OI_CI, _FULL, _SYSTEM),
        (0x00, _OI_CI, _RX, _USERS),
        (0x00, _OI_CI_IO, _MODIFY, _AUTH_USERS),
        (0x00, 0x00, 0x00000004, _AUTH_USERS),
    ),
)

#: C:\ProgramData as Windows ships it: Users may add files and folders, CREATOR OWNER holds full
#: control as an inherit-only template.
_STOCK_PROGRAMDATA = (
    _SYSTEM,
    (
        (0x00, _OI_CI, _FULL, _SYSTEM),
        (0x00, _OI_CI, _FULL, _ADMINS),
        (0x00, _OI_CI_IO, _FULL, "S-1-3-0"),
        (0x00, _OI_CI, _RX, _USERS),
        # Write data, append data, write attributes and write extended attributes, which
        # WIN_DIR_MASK does not vet the last two: see docs/SERVICE.md.
        (0x00, 0x02, 0x00000116, _USERS),
    ),
)


def _read_folders_above_as(
    monkeypatch: pytest.MonkeyPatch, folder: Path, security: object
) -> list[Path]:
    """After ``fake_windows_readers``: read ``folder``, as a folder above, through the anchor
    walk's reader shape, answering ``security``; every other folder above reads clean."""
    import dataclasses

    from messagefoundry.auth.anchor_path import WinSecurity

    probes = wiring._win32_config_source_probes()
    seen: list[Path] = []

    def read_folder_above(path: Path) -> WinSecurity:
        seen.append(path)
        if path == folder:
            assert isinstance(security, WinSecurity)
            return security
        return WinSecurity(owner=probes.self_sid, aces=((0x00, 0, _FULL, _ADMINS),))

    replaced = dataclasses.replace(probes, read_folder_above=read_folder_above)
    monkeypatch.setattr(wiring, "_win32_config_source_probes", lambda: replaced)
    return seen


@pytest.mark.parametrize("shape", [_STOCK_VOLUME_ROOT, _STOCK_PROGRAMDATA], ids=["root", "pd"])
def test_windows_loads_with_a_stock_shaped_folder_above(
    shape: tuple[str, tuple[tuple[int, int, int, str], ...]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_windows_readers: FakeReaders,
) -> None:
    """A right only to add a name cannot replace an existing one, and an inherit-only entry grants
    nothing on the folder itself, so a stock-shaped folder above passes the check. The rule does not
    vet write attributes; docs/SERVICE.md says what is measured about that. The config directory's
    own rule would have refused both (the control below)."""
    from messagefoundry.auth.anchor_path import WinSecurity

    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    fake_windows_readers(lambda _path: False)
    owner, aces = shape
    seen = _read_folders_above_as(monkeypatch, top, WinSecurity(owner=owner, aces=aces))
    assert "o" in load_config(cfg).outbound
    assert top in seen
    # Control: the config-source rule refuses the same entries.
    flat = tuple((kind, mask, sid) for kind, _flags, mask, sid in aces)
    assert wiring._evaluate_config_dacl(owner, flat, "S-1-5-21-1-2-3-1001", lambda _s: False)


@pytest.mark.parametrize(
    ("entry", "why"),
    [
        ((0x00, 0x00, 0x00000040, _AUTH_USERS), "delete or rename entries"),
        ((0x00, 0x00, 0x00040000, _USERS), "change its permissions"),
        ((0x00, _OI_CI, _MODIFY, _AUTH_USERS), "rename or delete it"),
    ],
    ids=["delete-child", "write-dac", "modify"],
)
def test_windows_refuses_a_folder_above_a_broad_group_can_rename_in(
    entry: tuple[int, int, int, str],
    why: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_windows_readers: FakeReaders,
) -> None:
    from messagefoundry.auth.anchor_path import WinSecurity

    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    fake_windows_readers(lambda _path: False)
    aces = (*_STOCK_VOLUME_ROOT[1], entry)
    _read_folders_above_as(monkeypatch, top, WinSecurity(owner=_SYSTEM, aces=aces))
    with pytest.raises(WiringError, match="folder above a link") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value) and why in str(excinfo.value)


def test_windows_judges_the_folders_above_with_no_other_path(tmp_path: Path) -> None:
    """The folder-above loop runs where no other path is handed in: no early return skips it."""
    writable = wiring._WinPathSecurity(
        owner_sid="S-1-5-21-1-2-3-1001", aces=((0x00, 0x00000040, _AUTH_USERS),)
    )
    probes = wiring._WinConfigSourceProbes(
        self_sid="S-1-5-21-1-2-3-1001",
        read_path=lambda _path: writable,
        owner_in_admins=lambda _sid: False,
    )
    refused: list[str] = []
    wiring._enforce_windows_paths([], probes, lead="lead", refuse=refused.append, above=[tmp_path])
    assert len(refused) == 1 and "folder above a link" in refused[0]


def test_windows_refuses_a_folder_above_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_windows_readers: FakeReaders
) -> None:
    """Pinned: a folder above whose owner and access list the engine cannot read refuses, as an
    unreadable trust-list path does. Nothing showed it safe."""
    from messagefoundry.auth.anchor_path import WinSecurity

    monkeypatch.delenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, raising=False)
    cfg, top, _target = _link_module_under(tmp_path)
    fake_windows_readers(lambda _path: False)
    unread = WinSecurity(owner=None, aces=(), error="Access is denied")
    _read_folders_above_as(monkeypatch, top, unread)
    with pytest.raises(WiringError, match="could not be read") as excinfo:
        load_config(cfg)
    assert str(top) in str(excinfo.value)


# --- a name-surrogate reparse point that is neither a symbolic link nor a junction ---------------


#: IO_REPARSE_TAG_LX_SYMLINK, the tag a WSL symbolic link carries: a name surrogate Python reads as
#: neither a symbolic link nor a junction.
_LX_SYMLINK_TAG = 0xA000001D


def test_a_member_that_is_another_name_surrogate_refuses_the_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fake_windows_readers: FakeReaders,
) -> None:
    """Such a member names another object, as a link does, so it is walked like one, and the walk
    refuses a reparse point it cannot follow, past the dev/test escape: nothing it leads to was
    vetted. Before vault BACKLOG #2596 step 4 it was read as a plain file and judged by its own
    access list. The
    tag comes from a stand-in, as no test can make such a point without WSL."""
    monkeypatch.setenv(INSECURE_CONFIG_SOURCE_ESCAPE_ENV, "1")
    monkeypatch.setenv(SECURITY_ENFORCEMENT_ENV, "warn")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    member = cfg / "cfg.py"
    member.write_text(_MODULE, encoding="utf-8")
    fake_windows_readers(lambda _path: False)
    real_lstat = os.lstat

    class _Tagged:
        """``member``'s own lstat, with the tag the stand-in reports."""

        st_reparse_tag = _LX_SYMLINK_TAG

        @property
        def st_file_attributes(self) -> int:
            return int(getattr(self._st, "st_file_attributes", 0)) | 0x400  # REPARSE_POINT

        def __init__(self, st: os.stat_result) -> None:
            self._st = st

        def __getattr__(self, name: str) -> object:
            return getattr(self._st, name)

    def lstat(path: Any, *args: Any, **kwargs: Any) -> object:
        st = real_lstat(path, *args, **kwargs)
        named = isinstance(path, (str, os.PathLike)) and os.fspath(path) == os.fspath(member)
        return _Tagged(st) if named and not args and "dir_fd" not in kwargs else st

    monkeypatch.setattr(os, "lstat", lstat)
    with (
        caplog.at_level(logging.WARNING, logger="messagefoundry.config.wiring"),
        pytest.raises(WiringError, match="could not be walked") as excinfo,
    ):
        load_config(cfg)
    assert f"0x{_LX_SYMLINK_TAG:08x}" in str(excinfo.value)
    assert not any("dev/test override" in r.getMessage() for r in caplog.records)
    # Control: the same member, with no tag reported, loads under the same setup.
    monkeypatch.setattr(os, "lstat", real_lstat)
    assert "o" in load_config(cfg).outbound


@pytest.mark.parametrize(
    "member", ["connections.toml", "codesets", "__pycache__", "codesets/b.csv"]
)
def test_a_member_whose_lstat_fails_stays_on_the_list(
    member: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name whose lstat fails for any reason but absence was left off as absent, so no policy
    read ran on it (vault BACKLOG #2596 step 4). It stays on the list now, for the policy to read.
    A missing name is still left off (the bare-directory test above)."""
    _write_tree(tmp_path)
    unreadable = tmp_path / member
    if member == "codesets/b.csv":
        unreadable.write_text("code,display\n", encoding="utf-8")
    real_lstat, real_stat = os.lstat, os.stat

    def refusing(real: Any) -> Any:
        def call(path: Any, *args: Any, **kwargs: Any) -> Any:
            named = isinstance(path, (str, os.PathLike)) and os.fspath(path) == os.fspath(
                unreadable
            )
            if named and not args and "dir_fd" not in kwargs:
                raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
            return real(path, *args, **kwargs)

        return call

    monkeypatch.setattr(os, "lstat", refusing(real_lstat))
    monkeypatch.setattr(os, "stat", refusing(real_stat))
    # Windows answers these natively, past os.stat, so they are told what a failed stat answers.
    for name in ("exists", "is_dir", "is_file"):
        real = getattr(Path, name)

        def answer(self: Path, *args: Any, _real: Any = real, **kwargs: Any) -> bool:
            return False if self == unreadable else bool(_real(self, *args, **kwargs))

        monkeypatch.setattr(Path, name, answer)
    assert unreadable in config_source_trust_paths(tmp_path)
