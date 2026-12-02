# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The [backup] and [dr] path settings take a local or UNC path, checked positively (BACKLOG #5110).

The refusals of the URL shapes the scheme test missed are pinned with the other URL refusals, in
``_CREDENTIAL_URLS`` in ``tests/test_cli_settings_error_render.py``, which checks every path field
and every rendering. This file holds the paths that must keep loading, and the DR runner's two
log lines, which logged the destination raw at INFO and at WARNING.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import BackupSettings, DrSettings
from messagefoundry.pipeline.dr_backup import BackupRunner

_CANARY = "canary5110"

#: Paths that must keep loading: a drive path in both slash spellings, a drive letter with a
#: doubled slash, a UNC share in both spellings, Win32 extended-length and device-namespace paths
#: in each slash spelling, an ``@`` in a later segment, a POSIX path and a relative one.
_PATHS = [
    "D:/mefor-backups",
    r"D:\mefor-backups",
    "C://mefor-backups",
    r"\\nas\share\backups",
    "//nas/share/backups",
    r"\\?\D:\mefor-backups",
    "//?/D:/mefor-backups",
    r"\\?/D:/mefor-backups",
    "//?\\D:\\mefor-backups",
    r"\\.\D:\mefor-backups",
    "//.\\D:\\mefor-backups",
    r"\\?\UNC\nas\share\backups",
    "D:/backups/ops@site/x",
    "/var/lib/mefor/backups",
    "backups",
]


def _build(section: str, field: str, value: str) -> Any:
    model = BackupSettings if section == "backup" else DrSettings
    return model.model_validate({field: value})


@pytest.mark.parametrize(
    ("section", "field"),
    [("backup", "destination"), ("dr", "seed_archive"), ("dr", "restore_token")],
)
@pytest.mark.parametrize("value", _PATHS)
def test_a_local_or_unc_path_still_loads(section: str, field: str, value: str) -> None:
    """The control for the positive check: one too wide would refuse these.

    Mutation: refuse every ``:``. Red: the drive paths. Mutation: test the Win32 characters
    before the prefix is removed. Red: the ``\\\\?\\`` paths."""
    assert getattr(_build(section, field, value), field) == value


@pytest.mark.parametrize("value", [path for path in _PATHS if os.path.isabs(path)])
def test_an_absolute_local_or_unc_seed_dir_still_loads(value: str) -> None:
    """``seed_dir`` takes the shape check and ``_seed_dir_absolute``; an absolute path passes both.

    Mutation: refuse every ``:``. Red: the drive paths."""
    assert DrSettings(seed_dir=value).seed_dir == value


_NOT_PATHS = [f"x://u:{_CANARY}@h/x", f"KEY:{_CANARY}://host/x", f"s3:bucket?sig={_CANARY}"]


def _runner(settings: BackupSettings) -> BackupRunner:
    return BackupRunner(store=object(), settings=settings, store_settings=None, config_dir=None)  # type: ignore[arg-type]


def _refuse_mkdir_of(monkeypatch: pytest.MonkeyPatch, target: str) -> None:
    """Make mkdir of ``target`` fail as an unwritable share does, on any platform, with an OSError
    whose own text quotes the path, so the WARNING branch runs and nothing is created. Any other
    mkdir runs as usual."""
    original = Path.mkdir

    def refuse(self: Path, *args: Any, **kwargs: Any) -> None:
        if str(self) == str(Path(target)):
            raise PermissionError(13, "Permission denied", str(self))
        original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", refuse)


@pytest.mark.parametrize("value", _NOT_PATHS, ids=["userinfo", "colon-in-scheme", "query"])
async def test_the_runner_never_logs_a_destination_that_is_not_a_path(
    value: str, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model built past validation can still hold one, so both log lines, the INFO at start and
    the WARNING when the destination is not writable, read ``destination_for_log``. The WARNING
    renders the OS error without its filename: an OSError's own text quotes the path.

    Mutation: log ``destination`` again in either line. Red: every value. Mutation: log
    ``safe_exc(exc)`` again. Red: every value."""
    _refuse_mkdir_of(monkeypatch, value)
    settings = BackupSettings.model_construct(
        **{**BackupSettings().model_dump(), "enabled": True, "destination": value}
    )
    runner = _runner(settings)
    with caplog.at_level(logging.DEBUG, logger="messagefoundry.pipeline.dr_backup"):
        runner.start()
        await runner.stop()
    assert "DR backup enabled" in caplog.text and "not writable at startup" in caplog.text
    assert _CANARY not in caplog.text.casefold()


def test_the_runner_still_logs_a_path_destination(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a real path is shown, and the OS error keeps its class and code, so the log
    still says where the backups go and why the write failed.

    Mutation: always log the placeholder. Red: this test."""
    destination = str(tmp_path / "backups")
    _refuse_mkdir_of(monkeypatch, destination)
    settings = BackupSettings(enabled=True, destination=destination)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        _runner(settings)._preflight_destination()
    assert destination in caplog.text
    assert "PermissionError: [Errno 13] Permission denied" in caplog.text


@pytest.mark.skipif(os.name != "nt", reason="only Windows builds an OSError with a winerror")
def test_the_warning_keeps_a_windows_error_code(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreachable share fails with a WinError code an operator searches for; the rebuilt error
    keeps it, without the filename.

    Mutation: rebuild the error from errno and strerror alone. Red: this test."""
    destination = str(tmp_path / "share")

    def refuse(self: Path, *args: Any, **kwargs: Any) -> None:
        raise OSError(None, "The network path was not found", str(self), 53)

    monkeypatch.setattr(Path, "mkdir", refuse)
    settings = BackupSettings(enabled=True, destination=destination)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        _runner(settings)._preflight_destination()
    assert "[WinError 53] The network path was not found" in caplog.text
    assert caplog.text.count(destination) == 1
