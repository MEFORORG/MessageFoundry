# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The [backup] and [dr] path settings take a local or UNC path, checked positively (BACKLOG #5110).

The scheme test ``_looks_like_url`` reads one spelling, ``<letter><one or more>://``. At least
the four canary values below miss it and loaded as paths, and a credential in one would reach
the general log through the DR runner, which logged the destination raw at INFO and at WARNING.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from messagefoundry.config.settings import BackupSettings, DrSettings, settings_error_detail
from messagefoundry.pipeline.dr_backup import BackupRunner

_CANARY = "canary5110"

#: The values the PR 2699 Builder reported, each with the canary where a secret would sit.
_MISSED_BY_THE_SCHEME_TEST = [
    f"x://u:{_CANARY}@h/x",
    f"KEY:{_CANARY}://host/x",
    f"s3:bucket?sig={_CANARY}",
    f"1s://user:{_CANARY}@host/seed",
]
_IDS = ["one-letter-scheme", "colon-in-scheme", "scheme-only", "digit-first-scheme"]

#: Paths that must keep loading: a drive path in both slash spellings, a drive letter with a
#: doubled slash, a UNC share in both spellings, a Win32 extended-length path, a POSIX path and a
#: relative one.
_PATHS = [
    "D:/mefor-backups",
    "D:\\mefor-backups",
    "C://mefor-backups",
    "\\\\nas\\share\\backups",
    "//nas/share/backups",
    "\\\\?\\D:\\mefor-backups",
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
@pytest.mark.parametrize("value", _MISSED_BY_THE_SCHEME_TEST, ids=_IDS)
def test_a_url_the_scheme_test_misses_is_refused_and_not_quoted(
    section: str, field: str, value: str
) -> None:
    """Mutation: test ``_looks_like_url`` alone again in the validator. Red: every value."""
    with pytest.raises(ValidationError) as caught:
        _build(section, field, value)
    text = "\n".join((str(caught.value), settings_error_detail(caught.value))).casefold()
    assert f"[{section}].{field} must be a local or unc path" in text
    assert _CANARY not in text


@pytest.mark.parametrize(
    ("section", "field"),
    [("backup", "destination"), ("dr", "seed_archive"), ("dr", "restore_token")],
)
@pytest.mark.parametrize("value", _PATHS)
def test_a_local_or_unc_path_still_loads(section: str, field: str, value: str) -> None:
    """The control: a check too wide would refuse these.

    Mutation: refuse every ``:``. Red: the drive paths."""
    assert getattr(_build(section, field, value), field) == value


def _runner(settings: BackupSettings) -> BackupRunner:
    return BackupRunner(store=object(), settings=settings, store_settings=None, config_dir=None)  # type: ignore[arg-type]


def _refuse_mkdir(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every mkdir fail as an unwritable share does, on any platform, with an OSError whose
    own text quotes the path, so the WARNING branch runs and nothing is created."""

    def refuse(self: Path, *args: object, **kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "mkdir", refuse)


@pytest.mark.parametrize("value", _MISSED_BY_THE_SCHEME_TEST, ids=_IDS)
async def test_the_runner_never_logs_a_destination_that_is_not_a_path(
    value: str, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model built past validation can still hold one, so both log lines, the INFO at start and
    the WARNING when the destination is not writable, read ``destination_for_log``. The WARNING
    names the OS error by its message alone: an OSError's own text quotes the path.

    Mutation: log ``destination`` again in either line. Red: every value. Mutation: log
    ``safe_exc(exc)`` again. Red: every value."""
    _refuse_mkdir(monkeypatch)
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
    """The control: a real path is shown, so the log still says where the backups go.

    Mutation: always log the placeholder. Red: this test."""
    _refuse_mkdir(monkeypatch)
    destination = str(tmp_path / "backups")
    settings = BackupSettings(enabled=True, destination=destination)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.dr_backup"):
        _runner(settings)._preflight_destination()
    assert destination in caplog.text
    assert "not writable at startup: Permission denied" in caplog.text
