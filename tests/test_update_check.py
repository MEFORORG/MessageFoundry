# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Update-check (#30, ADR 0026) tests: the no-network pinned-vs-current diff, off-by-default switch,
the version comparator, that the alert fires only on drift, and the [update_check] config clamps."""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable

import pytest

from messagefoundry.config.settings import UpdateCheckSettings
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.update_check import (
    UpdateCheckRunner,
    compare_versions,
)


class _RecordingSink(LoggingAlertSink):
    """A minimal AlertSink stub capturing update_available calls; the rest log as the default does."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def update_available(self, name: str, *, current_version: str, pinned_version: str) -> None:
        self.calls.append((name, current_version, pinned_version))


def test_compare_versions() -> None:
    assert compare_versions("0.2.9", "0.3.0") == -1
    assert compare_versions("0.3.0", "0.2.9") == 1
    assert compare_versions("0.2.9", "0.2.9") == 0
    # Short tuples right-pad with zeros.
    assert compare_versions("0.2", "0.2.0") == 0
    assert compare_versions("1.0", "1.0.1") == -1
    # Tolerant of pre-release/build markers (release tuple ordering only).
    assert compare_versions("0.3.0rc1", "0.3.0") == 0
    assert compare_versions("0.2.9", "0.3.0.dev1") == -1


async def test_diff_update_available_fires_alert() -> None:
    sink = _RecordingSink()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(),
        alert_sink=sink,
        current_version="0.2.9",
        pinned_source=lambda: "0.3.0",
    )
    result = await runner.run_once()
    assert result is not None
    assert result.update_available is True
    assert result.current_version == "0.2.9"
    assert result.pinned_version == "0.3.0"
    assert sink.calls == [("messagefoundry", "0.2.9", "0.3.0")]
    assert runner.latest == result


async def test_diff_up_to_date_no_alert() -> None:
    sink = _RecordingSink()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(),
        alert_sink=sink,
        current_version="0.3.0",
        pinned_source=lambda: "0.3.0",
    )
    result = await runner.run_once()
    assert result is not None
    assert result.update_available is False
    assert sink.calls == []


async def test_diff_running_newer_no_alert() -> None:
    # A source/dev build running ahead of the installed pin is NOT "an update available".
    sink = _RecordingSink()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(),
        alert_sink=sink,
        current_version="0.4.0",
        pinned_source=lambda: "0.3.0",
    )
    result = await runner.run_once()
    assert result is not None
    assert result.update_available is False
    assert sink.calls == []


async def test_no_pinned_metadata_no_alert() -> None:
    # A checkout with no installed distribution metadata -> pinned None -> no diff, no alert.
    sink = _RecordingSink()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(),
        alert_sink=sink,
        current_version="0.2.9",
        pinned_source=lambda: None,
    )
    result = await runner.run_once()
    assert result is not None
    assert result.update_available is False
    assert result.pinned_version is None
    assert sink.calls == []


def test_disabled_runner_does_not_start() -> None:
    runner = UpdateCheckRunner(
        UpdateCheckSettings(enabled=False),
        current_version="0.2.9",
        pinned_source=lambda: "0.3.0",
    )
    assert runner.enabled is False
    runner.start()  # no event loop needed; disabled start is a no-op
    assert runner.latest is None  # no pass ran


def test_settings_default_enabled_local() -> None:
    s = UpdateCheckSettings()
    assert s.enabled is True
    assert s.mode == "local"
    assert s.check_interval_seconds == 86_400.0


def test_settings_live_mode_rejected() -> None:
    with pytest.raises(ValueError, match="not implemented"):
        UpdateCheckSettings(mode="live")


def test_settings_bad_mode_rejected() -> None:
    with pytest.raises(ValueError, match="must be 'local'"):
        UpdateCheckSettings(mode="phone-home")


def test_settings_bad_interval_rejected() -> None:
    with pytest.raises(ValueError, match="must be > 0"):
        UpdateCheckSettings(check_interval_seconds=0)


@pytest.mark.parametrize(
    ("interval", "refusal"),
    [
        # NaN and +inf pass the field's own `v <= 0` test; _Section's model-wide non-finite refusal
        # (BACKLOG #5769) is what refuses them. -inf is refused by the field's own test first.
        (float("nan"), "check_interval_seconds must be a finite number"),
        (float("inf"), "check_interval_seconds must be a finite number"),
        (float("-inf"), "check_interval_seconds must be > 0"),
    ],
)
def test_settings_non_finite_interval_rejected(interval: float, refusal: str) -> None:
    # BACKLOG #6836: a NaN or infinite interval would break the loop's sleep.
    with pytest.raises(ValueError, match=refusal):
        UpdateCheckSettings(check_interval_seconds=interval)


def test_update_available_in_alert_event_types() -> None:
    from messagefoundry.config.settings import AlertRule

    # A rule may now match the new event type (lockstep with the AlertSink methods).
    rule = AlertRule(event_type="update_available")
    assert rule.event_type == "update_available"


def test_logging_sink_update_available(caplog: pytest.LogCaptureFixture) -> None:
    from messagefoundry.pipeline.alerts import LoggingAlertSink

    with caplog.at_level("WARNING"):
        LoggingAlertSink().update_available(
            "messagefoundry", current_version="0.2.9", pinned_version="0.3.0"
        )
    assert any("update_available" in r.getMessage() for r in caplog.records)


async def test_notifier_sink_update_available_phi_free() -> None:
    # Lockstep: the NotifierAlertSink emits a fan-out event carrying ONLY version strings (no PHI).
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink

    class _RecordingTransport:
        def __init__(self) -> None:
            self.name = "t"
            self.events: list[dict] = []

        async def send(self, event: dict, **_kw: object) -> None:
            self.events.append(event)

    t = _RecordingTransport()
    sink = NotifierAlertSink([t])
    sink.start()
    sink.update_available("messagefoundry", current_version="0.2.9", pinned_version="0.3.0")
    await asyncio.sleep(0)  # let the dispatch task pick up
    await sink.aclose()  # flush the background dispatcher
    assert len(t.events) == 1
    ev = t.events[0]
    assert ev["type"] == "update_available"
    assert ev["connection"] == "messagefoundry"
    assert ev["current_version"] == "0.2.9"
    assert ev["pinned_version"] == "0.3.0"
    assert set(ev) <= {
        "type",
        "connection",
        "current_version",
        "pinned_version",
        "ts",
        "severity",
    }


async def test_start_runs_immediate_pass_then_stops() -> None:
    sink = _RecordingSink()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        alert_sink=sink,
        current_version="0.2.9",
        pinned_source=lambda: "0.3.0",
    )
    runner.start()
    try:
        # The loop's first pass runs at once, so /status has a result without waiting the interval.
        await asyncio.wait_for(_until(lambda: runner.latest is not None), timeout=5)
        assert runner.latest is not None
        assert runner.latest.update_available is True
        assert sink.calls == [("messagefoundry", "0.2.9", "0.3.0")]
    finally:
        await runner.stop()


async def _until(condition: Callable[[], bool]) -> None:
    while not condition():
        await asyncio.sleep(0.01)


def _undecodable() -> str | None:
    # What importlib.metadata.version raised for an undecodable METADATA, measured on Python 3.14.
    raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


async def test_start_survives_an_unreadable_metadata_read(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #6836: Engine.start calls start() on the event loop. A metadata read that raises must
    not escape start(), and the pass that met it logs it and leaves no result."""
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=_undecodable,
    )
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.update_check"):
        runner.start()  # raised UnicodeDecodeError before the fix
        try:
            await asyncio.wait_for(
                _until(lambda: "could not read the installed version metadata" in caplog.text),
                timeout=5,
            )
        finally:
            await runner.stop()
    assert runner.latest is None


async def test_the_metadata_read_runs_off_the_event_loop() -> None:
    """BACKLOG #6836: the read is file I/O, so neither the loop nor a direct caller runs it on the
    event loop's thread."""
    readers: list[int] = []

    def source() -> str | None:
        readers.append(threading.get_ident())
        return "0.3.0"

    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=source,
    )
    try:
        await runner.run_once()
        runner.start()
        await asyncio.wait_for(_until(lambda: len(readers) == 2), timeout=5)
    finally:
        await runner.stop()
    assert len(readers) == 2
    assert threading.get_ident() not in readers


async def test_a_failed_read_keeps_the_known_update(caplog: pytest.LogCaptureFixture) -> None:
    """BACKLOG #6836: a read that fails for a moment keeps the previous result rather than replace a
    known update with ``update_available=False`` until the next pass."""
    sink = _RecordingSink()
    reads: list[str | None | BaseException] = ["0.3.0", OSError(5, "I/O error")]

    def source() -> str | None:
        value = reads.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    runner = UpdateCheckRunner(
        UpdateCheckSettings(), alert_sink=sink, current_version="0.2.9", pinned_source=source
    )
    first = await runner.run_once()
    assert first is not None and first.update_available is True
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.update_check"):
        second = await runner.run_once()
    assert reads == []  # both reads ran
    assert second == first
    assert runner.latest == first
    assert "keeping the previous result" in caplog.text
    assert sink.calls == [("messagefoundry", "0.2.9", "0.3.0")]  # no second alert


async def test_a_read_that_finds_no_version_after_a_pin_keeps_the_known_update(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The stdlib reader returns None for a METADATA it cannot read, so after a pin was seen a None
    is a failed read and keeps the known update."""
    reads: list[str | None] = ["0.3.0", None]
    runner = UpdateCheckRunner(
        UpdateCheckSettings(), current_version="0.2.9", pinned_source=lambda: reads.pop(0)
    )
    first = await runner.run_once()
    assert first is not None and first.update_available is True
    with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.update_check"):
        second = await runner.run_once()
    assert reads == []
    assert second == first
    assert "found no installed version metadata" in caplog.text


class _HungRead:
    """A pinned source that blocks until released, then returns or raises ``outcome``."""

    def __init__(self, outcome: str | BaseException = "0.3.0") -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        self.outcome = outcome
        self.thread_names: list[str] = []

    def __call__(self) -> str | None:
        self.thread_names.append(threading.current_thread().name)
        self.entered.set()
        self.release.wait(30)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    async def wait_entered(self) -> None:
        await asyncio.wait_for(asyncio.to_thread(self.entered.wait, 5), timeout=10)
        assert self.entered.is_set()


async def test_a_slow_read_is_logged_while_it_runs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from messagefoundry.pipeline import update_check

    monkeypatch.setattr(update_check, "_SLOW_PASS_SECONDS", 0.05)
    read = _HungRead()
    runner = UpdateCheckRunner(UpdateCheckSettings(), current_version="0.2.9", pinned_source=read)
    with caplog.at_level(logging.ERROR, logger="messagefoundry.pipeline.update_check"):
        pass_ = asyncio.create_task(runner.run_once())
        try:
            await asyncio.wait_for(_until(lambda: "may be blocked" in caplog.text), timeout=5)
        finally:
            read.release.set()
        result = await asyncio.wait_for(pass_, timeout=5)
    assert result is not None and result.update_available is True
    await runner.stop()


async def test_an_abandoned_read_that_fails_is_logged_through_the_redactor(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A read that stop() gave up on and that later raises is logged by the runner, not left for
    asyncio's 'exception was never retrieved' line with its traceback."""
    from messagefoundry.pipeline import update_check

    monkeypatch.setattr(update_check, "_STOP_WAIT_SECONDS", 0.05)
    # The error's own text must reach the log only through safe_exc.
    monkeypatch.setattr(update_check, "safe_exc", lambda exc: "REDACTED-BY-SAFE-EXC")
    read = _HungRead(OSError(5, "I/O error", "UNREDACTED-PATH"))
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=read,
    )
    with caplog.at_level(logging.WARNING):
        runner.start()
        await read.wait_entered()
        await runner.stop()
        read.release.set()
        await asyncio.wait_for(
            _until(lambda: "abandoned metadata read failed" in caplog.text), timeout=5
        )
    assert "REDACTED-BY-SAFE-EXC" in caplog.text
    assert "UNREDACTED-PATH" not in caplog.text
    assert "never retrieved" not in caplog.text


async def test_a_cancel_while_stop_awaits_the_loop_is_absorbed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cancel of stop() itself, while it awaits the loop's task, is absorbed as it was before the
    read moved off the loop, so Engine.stop, which awaits this stop outside its guarded teardown,
    still goes on to close the store."""
    from messagefoundry.pipeline import update_check

    monkeypatch.setattr(update_check, "_STOP_WAIT_SECONDS", 0.05)
    read = _HungRead()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=read,
    )
    runner.start()
    try:
        await read.wait_entered()
        stopping = asyncio.create_task(runner.stop())
        await asyncio.sleep(0)  # stop() is now awaiting the loop's task
        stopping.cancel()
        await asyncio.wait_for(stopping, timeout=5)
        assert not stopping.cancelled()
    finally:
        read.release.set()
        await runner.stop()


async def test_a_cancel_during_stops_read_wait_is_absorbed_and_the_pool_shut_down(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cancel of stop() while it waits for a running read does not leave stop(), so Engine.stop's
    teardown still runs, and the runner's pool is still shut down. The log gives the time stop()
    actually waited, not the full bound the cancel cut short."""
    from messagefoundry.pipeline import update_check

    # Long enough that stop() is certainly still in its read wait when the cancel lands.
    monkeypatch.setattr(update_check, "_STOP_WAIT_SECONDS", 30.0)
    read = _HungRead()
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=read,
    )
    runner.start()
    loop_task = runner._task
    try:
        await read.wait_entered()
        pool = runner._executor
        assert pool is not None and loop_task is not None
        stopping = asyncio.create_task(runner.stop())
        # The loop's task ends first; stop() then waits on the still-running read.
        await asyncio.wait_for(_until(loop_task.done), timeout=5)
        await asyncio.sleep(0.05)
        assert not stopping.done()  # still in the read wait
        with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.update_check"):
            stopping.cancel()
            await asyncio.wait_for(stopping, timeout=5)  # raised CancelledError before the fix
        assert not stopping.cancelled()
        assert pool._shutdown
        assert runner._executor is None
        assert "still reading the installed version metadata" in caplog.text
        assert "30s after stop" not in caplog.text
    finally:
        read.release.set()
        await runner.stop()


async def test_stop_from_a_task_holding_a_caught_cancel_runs_to_the_end() -> None:
    """Engine.stop catches a cancel from retention's stop and goes on (BACKLOG #6526), so its
    cancelling() count stays up. This stop() must still end its loop and return normally, rather than
    read that held cancel as its own and cut the rest of Engine.stop short."""
    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=lambda: "0.3.0",
    )
    runner.start()
    await asyncio.wait_for(_until(lambda: runner.latest is not None), timeout=5)
    reached_the_end: list[bool] = []
    entered = asyncio.Event()

    async def engine_stop() -> None:
        try:
            entered.set()
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            pass  # held, as Engine.stop holds retention's cancel
        await runner.stop()
        reached_the_end.append(True)

    stopping = asyncio.create_task(engine_stop())
    await entered.wait()
    stopping.cancel()
    await asyncio.wait_for(stopping, timeout=5)
    assert reached_the_end == [True]


async def test_stop_returns_while_a_read_is_hung(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A read blocked on a stalled share holds the runner's own thread, not a shared one, and stop()
    returns within its bounded wait and says so."""
    from messagefoundry.pipeline import update_check

    monkeypatch.setattr(update_check, "_STOP_WAIT_SECONDS", 0.05)
    entered = threading.Event()
    release = threading.Event()
    reader_names: list[str] = []

    def hung() -> str | None:
        reader_names.append(threading.current_thread().name)
        entered.set()
        release.wait(30)
        return "0.3.0"

    runner = UpdateCheckRunner(
        UpdateCheckSettings(check_interval_seconds=3600.0),
        current_version="0.2.9",
        pinned_source=hung,
    )
    runner.start()
    try:
        await asyncio.wait_for(asyncio.to_thread(entered.wait, 5), timeout=10)
        assert entered.is_set()
        with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.update_check"):
            await asyncio.wait_for(runner.stop(), timeout=5)
    finally:
        release.set()
    assert "still reading the installed version metadata" in caplog.text
    assert reader_names and reader_names[0].startswith("update-check")
    assert runner.latest is None  # the abandoned read stored nothing
