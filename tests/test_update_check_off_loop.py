# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The update check reads distribution metadata off the event loop, and a bad read never stops
the engine.

``importlib.metadata.version`` scans ``sys.path`` for ``.dist-info`` directories and reads files
there. It can raise ``OSError`` on an unreadable directory and ``ValueError`` on malformed
metadata, not only ``PackageNotFoundError``. The check is advisory, so none of that may abort
``Engine.start()``, and the scan must not run on the loop every other connection shares. A delay
at or below zero, or not a number, must not spin the loop either.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

import asyncio
import threading
import time
from importlib import metadata

import pytest

from messagefoundry.config.settings import UpdateCheckSettings
from messagefoundry.pipeline.update_check import UpdateCheckRunner, installed_pinned_version


async def _until(condition: object, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():  # type: ignore[operator]
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for condition")
        await asyncio.sleep(0.01)


@pytest.mark.parametrize("error", [OSError("unreadable dist-info"), ValueError("bad metadata")])
def test_an_unreadable_install_reads_as_no_pinned_version(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def _raise(name: str) -> str:
        raise error

    monkeypatch.setattr(metadata, "version", _raise)
    assert installed_pinned_version() is None


def test_a_missing_distribution_still_reads_as_no_pinned_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _missing(name: str) -> str:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "version", _missing)
    assert installed_pinned_version() is None


async def test_a_failing_pinned_source_does_not_abort_start() -> None:
    calls: list[int] = []

    def _boom() -> str | None:
        calls.append(1)
        raise OSError("metadata scan failed")

    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=_boom,
    )
    try:
        runner.start()  # must not raise: the engine start would abort on it
        await _until(lambda: calls)
        await asyncio.sleep(0.05)
        assert runner.latest is None
    finally:
        await runner.stop()


async def test_the_pinned_source_runs_off_the_event_loop() -> None:
    loop_thread = threading.get_ident()
    seen: list[int] = []

    def _pinned() -> str | None:
        seen.append(threading.get_ident())
        return "0.3.0"

    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=_pinned,
    )
    try:
        runner.start()
        await _until(lambda: runner.latest is not None)
        assert runner.latest is not None and runner.latest.update_available is True
        assert seen and all(ident != loop_thread for ident in seen)
    finally:
        await runner.stop()


@pytest.mark.parametrize("interval", [0.0, -5.0, float("nan"), 0.000001])
async def test_a_tiny_or_non_positive_interval_does_not_spin(interval: float) -> None:
    """The setting refuses all but the last at load; no runner may busy-loop the metadata scan."""
    calls: list[int] = []

    def _pinned() -> str | None:
        calls.append(1)
        return None

    settings = UpdateCheckSettings.model_construct(check_interval_seconds=interval)
    runner = UpdateCheckRunner(settings, current_version="0.2.9", pinned_source=_pinned)
    try:
        runner.start()
        await _until(lambda: calls)
        await asyncio.sleep(0.3)
        assert len(calls) == 1
    finally:
        await runner.stop()
