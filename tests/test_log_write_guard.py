# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Fail-closed application-log write guard (BACKLOG #122, ADR 0162).

The control is fail-closed, so a passing test proves nothing on its own — a guard that never fires
passes every "nothing broke" assertion. Every stage here is therefore driven by a **genuinely broken
sink** (a real closed OS handle; a real path whose parent directory has been replaced by a file), and
each direction carries its negative control:

* stage 1 rolls and heals, and a HEALTHY run rolls nothing and stops nothing;
* stage 2 stops, and the ``continue`` policy under the SAME failure stops nothing;
* the error path writes no record content to the last-resort channel, and the stdlib handler it
  replaces demonstrably DOES — so the assertion is proven able to see that class of leak.

**The last block is the one that decides the item.** Everything before it drives the guard directly
or hands the runner a synthesized ``LogSinkEvent``; neither shows that the ENGINE refuses to process.
``test_an_unwritable_log_makes_the_engine_refuse_to_process`` runs the whole chain — a real
unwritable file, the real handler ``configure_logging`` installs, the real guard, a real running
``RegistryRunner`` — and asserts a committed ingress row is still ``RECEIVED`` with no outbound rows,
against a negative control on the identical rig that shows the row IS processed when the log is
healthy, and a recovery test that shows a restart drains it. Both claim modes, because pooled and
per_lane halt the internal stages by different mechanisms.
"""

from __future__ import annotations

import asyncio
import codecs
import io
import json
import logging
import random
import shutil
import sqlite3
import sys
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from pydantic import ValidationError

from messagefoundry import logging_guard
from messagefoundry.api.app import _outbound_down_detail
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import (
    EgressSettings,
    LoggingSettings,
    LogWriteFailurePolicy,
    load_settings,
)
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.console_streams import harden_console_streams
from messagefoundry.logging_guard import (
    _MAX_ROLLS_PER_WINDOW,
    GuardedFileHandler,
    GuardedStreamHandler,
    LogSinkEvent,
    LogWriteGuard,
    active_guard,
    set_active_guard,
)
from messagefoundry.logging_setup import JsonFormatter, LogFile, configure_logging
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.stage_dispatcher import LaneResultKind
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from messagefoundry.store.store import MessageStatus, Stage
from messagefoundry.transports.file import FileDestination

RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"
INBOUND = "IB_TEST"
OUTBOUND = "OB_TEST"
# The outbound a reload ADDS while the halt is latched (ADR 0189 door six) — a second, distinct lane
# so the door-six test can assert on a destination the halt provably never saw.
OUTBOUND_ADDED = "OB_TEST_ADDED"
# What the door-six test patches `_WORKER_ERROR_BACKOFF_SECONDS` down to, so its absence-of-a-spin
# window covers many claim cycles rather than one. Named here so the window and the cadence it is
# measured against can never be edited apart.
_BACKOFF = 0.05


# --- helpers -----------------------------------------------------------------


def _record(message: str, *args: object) -> logging.LogRecord:
    return logging.LogRecord("t", logging.INFO, "caller.py", 1, message, args, None)


def _file_handler(path: Path, guard: LogWriteGuard) -> GuardedFileHandler:
    handler = GuardedFileHandler(str(path), guard=guard, sink="file")
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def _break_the_open_handle(handler: logging.FileHandler) -> None:
    """Make the sink GENUINELY unwritable, not stubbed: close the real file object the handler holds,
    so the next write raises out of CPython's io layer exactly as a yanked handle would."""
    assert handler.stream is not None
    handler.stream.close()


def _replace_directory_with_a_file(directory: Path) -> None:
    """Make the REPLACEMENT genuinely impossible to open: put a regular FILE where the log's parent
    directory belongs. Both the rename-aside and the fresh open then fail at the OS, on Windows and
    POSIX alike, with no permission fixture and no monkeypatching of the code under test."""
    shutil.rmtree(directory)
    directory.write_text("not a directory", encoding="utf-8")


# --- stage 1: RECOVER --------------------------------------------------------


def test_healthy_sink_never_rolls_and_never_escalates(tmp_path: Path) -> None:
    # THE NEGATIVE CONTROL. An ordinary run must not roll a file, must not stop anything, and must
    # leave every sink 'healthy' — a guard that fires on a working log is an outage generator.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    for i in range(25):
        handler.emit(_record("ordinary line %d", i))
    handler.close()

    assert events == []
    assert [s.state for s in guard.status()] == ["healthy"]
    assert [s.rollovers for s in guard.status()] == [0]
    assert list(tmp_path.iterdir()) == [tmp_path / "app.log"]  # nothing rolled aside
    assert "ordinary line 24" in (tmp_path / "app.log").read_text(encoding="utf-8")


def test_stage1_renames_the_broken_file_aside_rolls_fresh_and_keeps_running(tmp_path: Path) -> None:
    # A write failure on a sink whose DIRECTORY is still writable heals: the broken file is renamed
    # aside (its prior content preserved for the operator), a fresh file takes the live path, the
    # rollover event is RECORDED in it, and the record whose write failed is re-written rather than
    # lost (count-and-log). Nothing stops.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    handler.emit(_record("before the break"))

    _break_the_open_handle(handler)
    handler.emit(_record("after the break"))

    assert [e.stage for e in events] == ["rolled"]
    assert events[0].stop_requested is False  # stage 1 stops NOTHING, ever
    status = guard.status()[0]
    assert status.state == "rolled" and status.rollovers == 1

    aside = [p for p in tmp_path.iterdir() if ".broken-" in p.name]
    assert len(aside) == 1
    assert aside[0].read_text(encoding="utf-8") == "before the break\n"  # evidence preserved
    assert str(aside[0]) == status.rolled_aside

    fresh = log_path.read_text(encoding="utf-8")
    assert "was rolled after a write failure" in fresh  # the rollover event is RECORDED
    assert aside[0].name in fresh  # …and it names where the evidence went
    assert "after the break" in fresh  # the failed record is re-written, not dropped

    # And the sink KEEPS WORKING afterwards — a heal that leaves a dead handler is not a heal.
    handler.emit(_record("after the heal"))
    assert "after the heal" in log_path.read_text(encoding="utf-8")


def test_stage1_heals_the_latch_so_a_later_break_escalates_again(tmp_path: Path) -> None:
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    for _ in range(3):
        _break_the_open_handle(handler)
        handler.emit(_record("break"))

    assert [e.stage for e in events] == ["rolled", "rolled", "rolled"]
    assert guard.status()[0].rollovers == 3


def test_a_sink_that_keeps_needing_a_roll_is_declared_unwritable(tmp_path: Path) -> None:
    # "Heals" and "keeps needing to be healed" are not the same sink. Rolling per record would mean
    # one rename, one fresh file and one page per log line forever; past the flap bound the honest
    # verdict is stage 2. Driven by real rolls, not by poking the counter.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    for _ in range(_MAX_ROLLS_PER_WINDOW + 1):
        _break_the_open_handle(handler)
        handler.emit(_record("break"))

    assert [e.stage for e in events[:-1]] == ["rolled"] * _MAX_ROLLS_PER_WINDOW
    assert events[-1].stage == "unwritable"
    assert "is a failing log rather than a transient" in events[-1].reason
    assert guard.status()[0].state == "unwritable"


# --- BACKLOG #5812: the flap latch, an overlay that never reads a sink writable where the bound
# alone would not, and never pages, asks for a stop or trips the bound less than the bound alone.


def test_rolls_past_the_bound_ask_for_the_stop_again_as_main_does(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Each roll past the bound fires stage 2 with the stop request and writes the stderr line, as
    # main does (BACKLOG #5812). The sink stays unwritable throughout. Driven by real rolls: a sink that
    # heals on every roll and breaks on every record, well past the bound.
    # NEGATIVE CONTROL: on ce55b5324d a roll past the bound on a sink already unwritable fired
    # nothing, so a stop the responder had taken as delivered and then lost was never asked again:
    # one stage-2 event, one stop request and one stderr line.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    for _ in range(_MAX_ROLLS_PER_WINDOW + 4):
        _break_the_open_handle(handler)
        handler.emit(_record("break"))

    assert [e.stage for e in events] == ["rolled"] * _MAX_ROLLS_PER_WINDOW + ["unwritable"] * 4
    assert sum(e.stop_requested for e in events) == 4
    assert capsys.readouterr().err.count("IS UNWRITABLE") == 4
    status = guard.status()[0]
    assert status.state == "unwritable"
    assert status.rollovers == _MAX_ROLLS_PER_WINDOW + 4
    assert status.last_event is not None
    assert f"rolling {_MAX_ROLLS_PER_WINDOW + 4} times" in status.last_event


class _FakeClock:
    """Stands in for the guard module's ``time`` only, so the flap window can be walked in seconds of
    fake time without patching the process clock every other caller reads."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.strftime = time.strftime
        self.gmtime = time.gmtime

    def monotonic(self) -> float:
        return self.now


def _flap(handler: GuardedFileHandler, clock: _FakeClock, *, rolls: int, every: float) -> None:
    for _ in range(rolls):
        clock.now += every
        _break_the_open_handle(handler)
        handler.emit(_record("break"))


def _guard_on(
    clock: _FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    *,
    probe: Callable[[], None] | None = None,
    sinks: tuple[str, ...] = ("file",),
) -> tuple[LogWriteGuard, list[LogSinkEvent]]:
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    for sink in sinks:
        guard.register(sink, probe=probe)
    guard.set_escalation(events.append)
    return guard, events


def _at(clock: _FakeClock, t: float) -> None:
    clock.now = 1000.0 + t


def _roll(guard: LogWriteGuard, clock: _FakeClock, *times: float) -> None:
    for t in times:
        _at(clock, t)
        guard.record_rollover("file", reason="lock", rolled_aside=None)


def test_a_sink_that_keeps_flapping_across_windows_stays_unwritable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A sink rolling every 10 seconds for five minutes is one break. The bound's window restarts a
    # minute after its first roll, and without the latch the sink then read ``rolled`` (can_log()
    # True with no probe) until the bound tripped again. The latch keeps it ``unwritable``
    # throughout, while the pages are exactly main's: stage 1 for each roll the bound calls a heal,
    # and stage 2 for each roll past the bound, two in each of the four windows it trips in.
    # NEGATIVE CONTROL: before the latch the state read ``rolled`` at the first roll of each new
    # window.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    _flap(handler, clock, rolls=_MAX_ROLLS_PER_WINDOW + 1, every=10.0)
    for _ in range(30 - (_MAX_ROLLS_PER_WINDOW + 1)):
        _flap(handler, clock, rolls=1, every=10.0)
        assert guard.status()[0].state == "unwritable"
        assert guard.can_log() is False

    assert len(events) == 30
    assert [e.stage for e in events].count("unwritable") == 8
    assert all(e.stop_requested for e in events if e.stage == "unwritable")

    # The operator path still releases it, by writing a real record. The sink's own state is the
    # bound's, ``rolled`` after the last two rolls of a fresh window, and the latch adds nothing now.
    assert guard.revalidate() is True
    assert guard.status()[0].state == "rolled"
    assert guard.can_log() is True


def test_the_roll_that_trips_the_bound_reads_unwritable_before_record_unwritable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The tripping roll writes the bound's ``rolled`` state and only then calls record_unwritable, so
    # for that interval another thread read the sink as writable. The latch is set in the same hold
    # of the lock as that write. NEGATIVE CONTROL: on main the spy sees ``rolled`` and can_log() True.
    clock = _FakeClock()
    guard, _events = _guard_on(clock, monkeypatch)
    seen: list[tuple[str, bool]] = []
    original = guard.record_unwritable

    def spy(sink: str, *, reason: str, repeat: bool = False) -> None:
        seen.append((guard.status()[0].state, guard.can_log()))
        original(sink, reason=reason, repeat=repeat)

    monkeypatch.setattr(guard, "record_unwritable", spy)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))

    assert seen == [("unwritable", False)]


def _own_state(guard: LogWriteGuard, sink: str) -> str:
    """The sink's own recorded state, without the flap latch that :meth:`LogWriteGuard.status`
    applies."""
    return guard._sinks[sink].state


def _latch_before(
    guard: LogWriteGuard, clock: _FakeClock, *, trip_at: float, held_at: float
) -> None:
    """Trip the bound from ``trip_at`` so the latch holds the sink, then refresh the latch's clock
    with a stage-2 failure at ``held_at``. The bound's window from ``trip_at`` has ended by the next
    roll the caller makes at 0 s, so the latch is held while the bound starts afresh."""
    _roll(guard, clock, *(trip_at + n for n in range(_MAX_ROLLS_PER_WINDOW + 1)))
    _at(clock, held_at)
    guard.record_unwritable("file", reason="the replacement failed too")


@pytest.mark.parametrize("latched_first", [False, True])
def test_a_stage2_failure_between_rolls_does_not_reset_the_flap_bound(
    monkeypatch: pytest.MonkeyPatch, latched_first: bool
) -> None:
    # Rolls at 0, 10, 20 and 30 s, a stage-2 failure at 35 s, then six rolls 65 to 115 s: six rolls
    # in 50 s is a flap, and the bound's window catches it at 115 s. Pins the bound, which the latch
    # must never move. With ``latched_first`` the latch holds the sink the whole time, so it has the
    # chance to move the bound that the plain case never gives it.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch)
    if latched_first:
        _latch_before(guard, clock, trip_at=-70, held_at=-10)
    _roll(guard, clock, 0, 10, 20, 30)
    _at(clock, 35)
    guard.record_unwritable("file", reason="the replacement failed too")
    _roll(guard, clock, 65, 75, 85, 95, 105)
    assert ("file" in guard._flap_latch) is latched_first
    assert _own_state(guard, "file") == "rolled"  # the bound's own state, a roll before the trip
    paged = len(events)
    _roll(guard, clock, 115)

    assert _own_state(guard, "file") == "unwritable"  # tripped by the bound, not read off the latch
    assert guard.can_log() is False
    assert [(e.stage, e.stop_requested) for e in events[paged:]] == [("unwritable", True)]


@pytest.mark.parametrize("latched_first", [False, True])
def test_the_latch_never_trips_later_than_the_bound_alone(
    monkeypatch: pytest.MonkeyPatch, latched_first: bool
) -> None:
    # A roll at 0 s, stage 2 at 1 s, a healing roll at 2 s, then eight rolls in seven seconds from
    # 59 s: the five-in-60 bound alone trips at 66 s, and so must this guard. With
    # ``latched_first`` the latch holds the sink throughout.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch)
    if latched_first:
        _latch_before(guard, clock, trip_at=-80, held_at=-5)
    _roll(guard, clock, 0)
    _at(clock, 1)
    guard.record_unwritable("file", reason="the replacement failed too")
    _roll(guard, clock, 2, 59, 60, 61, 62.5, 63, 64, 65)
    assert ("file" in guard._flap_latch) is latched_first
    assert _own_state(guard, "file") == "rolled"
    paged = len(events)
    _roll(guard, clock, 66)

    assert _own_state(guard, "file") == "unwritable"
    assert guard.can_log() is False
    assert [(e.stage, e.stop_requested) for e in events[paged:]] == [("unwritable", True)]


def test_a_roll_the_latch_alone_holds_still_pages_stage1_with_its_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A roll at 62 s is a heal to the bound alone (its window started at 0 s), which sends its
    # stage-1 ``rolled`` page and shows that roll's cause and rolled-aside path on /status. The latch
    # changes only the state. NEGATIVE CONTROL: on main the state reads ``rolled``.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    paged = len(events)

    _at(clock, 62)
    guard.record_rollover("file", reason="no space left", rolled_aside="/x/app.log.broken-7")

    status = guard.status()[0]
    assert status.state == "unwritable"
    assert guard.can_log() is False
    assert [(e.stage, e.reason) for e in events[paged:]] == [("rolled", "no space left")]
    assert status.last_event == "no space left"
    assert status.rolled_aside == "/x/app.log.broken-7"


def test_a_stage2_failure_on_a_sink_the_latch_alone_holds_still_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Six rolls trip the bound; a roll at 62 s is a heal to the bound alone but the latch holds the
    # sink. A stage-2 failure at 63 s pages on main, whose sink reads ``rolled``, so it pages here.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1), 62)
    assert guard.status()[0].state == "unwritable"
    paged = len(events)

    _at(clock, 63)
    guard.record_unwritable("file", reason="the replacement failed too")

    assert len(events) == paged + 1
    assert events[-1].stage == "unwritable" and events[-1].stop_requested is True
    # ...and a second stage-2 failure is the ordinary one-page latch, as on main.
    _at(clock, 64)
    guard.record_unwritable("file", reason="the replacement failed too")
    assert len(events) == paged + 1


def test_continuous_stage2_failure_is_not_a_quiet_window(monkeypatch: pytest.MonkeyPatch) -> None:
    # A flap-latched sink then fails outright on every record for 90 s; the one roll that succeeds
    # after that is still the same break, not a fresh heal after a quiet window.
    # NEGATIVE CONTROL: on main the roll at 101 s moves the sink to ``rolled``.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    assert guard.status()[0].state == "unwritable"
    paged = len(events)
    for t in range(10, 100):
        _at(clock, t)
        guard.record_unwritable("file", reason="the replacement failed too")
    _roll(guard, clock, 101)

    assert guard.status()[0].state == "unwritable"
    assert guard.can_log() is False
    # No stage-2 page for the failures (main's one-page latch); the roll's own stage-1 page.
    assert [e.stage for e in events[paged:]] == ["rolled"]


def test_a_roll_after_a_quiet_window_is_a_fresh_heal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The other side of the tests above, so the latch cannot pass them by never releasing: a sink
    # that went a full window with no roll and then heals on one reads ``rolled`` and pages.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)
    _flap(handler, clock, rolls=_MAX_ROLLS_PER_WINDOW + 1, every=1.0)
    assert guard.status()[0].state == "unwritable"

    _flap(handler, clock, rolls=1, every=logging_guard._ROLL_FLAP_WINDOW_SECONDS + 1)

    assert events[-1].stage == "rolled"
    assert guard.status()[0].state == "rolled"
    assert guard.can_log() is True


def test_revalidating_a_latched_sink_does_not_reset_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Rolls at 0 to 5 s trip the bound at 5 s. The roll at 62 s is a heal to the bound (its window
    # started at 0 s) and the latch holds the sink. A revalidate at 63 s, as a runner restart or an
    # operator recovery runs it, releases the latch without writing to the sink. Rolls at 64 to
    # 68 s are then the sixth roll of the bound's window that began at 62 s, so the bound trips at
    # 68 s and asks for the stop, as it does on main, where nothing was latched.
    # NEGATIVE CONTROL: on the previous attempt at this item (branch qsm-b264-wa3-guard-actions) the
    # revalidate called record_healthy on the latched sink, which reset the bound's window and
    # streak, and no stop was asked for at 68 s.
    clock = _FakeClock()
    probed: list[float] = []
    guard, events = _guard_on(clock, monkeypatch, probe=lambda: probed.append(clock.now))
    _roll(guard, clock, 0, 1, 2, 3, 4, 5)
    assert events[-1].stage == "unwritable" and events[-1].stop_requested is True
    _roll(guard, clock, 62)
    assert guard.status()[0].state == "unwritable"

    _at(clock, 63)
    assert guard.revalidate() is True
    assert probed == []
    assert guard.status()[0].state == "rolled"
    paged = len(events)

    _roll(guard, clock, 64, 65, 66, 67)
    assert [e.stage for e in events[paged:]] == ["rolled"] * 4
    _roll(guard, clock, 68)
    assert events[-1].stage == "unwritable" and events[-1].stop_requested is True
    assert guard.status()[0].state == "unwritable"
    assert guard.can_log() is False


def test_revalidate_answers_for_a_latch_only_sink_as_the_bound_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A sink the latch alone holds is released by a revalidate without being probed, so its answer
    # is the bound's own: ``rolled``, and the process can log. Its probe would have raised here, and
    # it is never called. A sink whose own state is unwritable is still probed, and its latch goes
    # only with that state.
    def refuse() -> None:
        raise OSError("still broken")

    clock = _FakeClock()
    guard, _events = _guard_on(clock, monkeypatch, probe=refuse)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1), 62)
    _at(clock, 63)
    assert guard.revalidate() is True
    assert guard.status()[0].state == "rolled"

    clock = _FakeClock()
    guard, _events = _guard_on(clock, monkeypatch, probe=refuse)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    _at(clock, 6)
    assert guard.revalidate() is False
    assert guard.status()[0].state == "unwritable"
    # The latch survived that revalidate: the roll at 62 s restarts the bound's window, and the
    # sink still reads unwritable only because the latch holds it.
    _roll(guard, clock, 62)
    assert guard.status()[0].state == "unwritable"


def test_the_latch_takes_no_part_in_the_stop_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    # Deliberate, and pinned so it is not changed by accident: two sinks, ``file`` held by the latch
    # alone and ``stdout`` then failing stage 2. The guard reads both unwritable and cannot log, but
    # the stage-2 failure asks for no stop, exactly as the bound alone decides it. ADR 0162
    # amendment B records the gap.
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch, sinks=("file", "stdout"))
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1), 62)
    paged = len(events)

    _at(clock, 63)
    guard.record_unwritable("stdout", reason="the replacement failed too")

    assert [s.state for s in guard.status()] == ["unwritable", "unwritable"]
    assert guard.can_log() is False
    assert [(e.sink, e.stage, e.stop_requested) for e in events[paged:]] == [
        ("stdout", "unwritable", False)
    ]


def test_revalidate_never_writes_to_a_latched_sinks_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A real file handler. Rolls at 0 to 5 s trip the bound; rolls at 62 to 66 s are the first five
    # of a fresh window, and the latch holds the sink. Its handle then breaks, a revalidate runs at
    # 66.5 s, and the next record at 67 s meets the broken handle and rolls: the sixth roll of the
    # window, so the bound trips and asks for the stop, as on main, where nothing touched the sink.
    # NEGATIVE CONTROL: a draft that gave this sink the rolling probe healed the handle at 66.5 s,
    # so the record at 67 s wrote cleanly, the bound never counted a sixth roll, and the sink read
    # ``rolled`` with no stop.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)

    for t in (0, 1, 2, 3, 4, 5, 62, 63, 64, 65, 66):
        _at(clock, t)
        _break_the_open_handle(handler)
        handler.emit(_record("break"))
    assert guard.status()[0].state == "unwritable"
    stops = sum(e.stop_requested for e in events)

    _break_the_open_handle(handler)
    _at(clock, 66.5)
    assert guard.revalidate() is True  # the bound's own answer: the sink's last roll landed
    _at(clock, 67)
    handler.emit(_record("break"))

    assert events[-1].stage == "unwritable" and events[-1].stop_requested is True
    assert sum(e.stop_requested for e in events) == stops + 1
    assert guard.status()[0].state == "unwritable"
    assert guard.can_log() is False


class _OneShotFaultStream(io.StringIO):
    """A stream that refuses exactly one write each time ``arm()`` is called, then heals: the shape
    of a momentary lock, which any write at all can use up."""

    def __init__(self) -> None:
        super().__init__()
        self._armed = False

    def arm(self) -> None:
        self._armed = True

    def write(self, s: str) -> int:
        if self._armed:
            self._armed = False
            raise OSError("momentary lock")
        return super().write(s)


def test_revalidate_never_uses_up_a_write_fault_on_a_latched_sink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The stdout sink, whose roll rebinds to sys.stdout, here the same one-shot stream. Faults at 0
    # to 5 s trip the bound and faults at 62 to 66 s are rolls one to five of a fresh window. One
    # more fault is armed, a revalidate runs at 66.5 s, and the record at 67 s meets the fault:
    # roll six, so the bound trips and asks for the stop, as on main.
    # NEGATIVE CONTROL: a draft that wrote one check record to a latched sink took the fault at
    # 66.5 s, so the record at 67 s landed, the bound counted five rolls, and no stop was asked for.
    stream = _OneShotFaultStream()
    monkeypatch.setattr(sys, "stdout", stream)
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)

    for t in (0, 1, 2, 3, 4, 5, 62, 63, 64, 65, 66):
        _at(clock, t)
        stream.arm()
        handler.emit(_record("break"))
    stops = sum(e.stop_requested for e in events)
    # Latched: the bound alone reads ``rolled`` after the fresh window's fifth roll.
    assert guard.status()[0].state == "unwritable"

    stream.arm()
    _at(clock, 66.5)
    assert guard.revalidate() is True  # the bound's own answer, with no write to the sink
    _at(clock, 67)
    handler.emit(_record("break"))

    assert events[-1].stage == "unwritable" and events[-1].stop_requested is True
    assert sum(e.stop_requested for e in events) == stops + 1


def test_the_flap_bound_does_not_fire_on_an_ordinary_transient(tmp_path: Path) -> None:
    # …and the bound is loose enough that a genuine one-off never trips it (the negative control for
    # the test above — otherwise a bound of 1 would pass it and be an outage generator).
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)
    _break_the_open_handle(handler)
    handler.emit(_record("break"))

    assert [e.stage for e in events] == ["rolled"]


def test_a_roll_or_failure_during_a_sinks_probe_is_not_undone_by_revalidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5812 item 9. The sink tripped the bound and is unwritable. While revalidate's probe
    # runs, outside the lock, another thread records one more roll past the bound, which keeps the
    # sink unwritable and refreshes its latch. The probe then lands. Marking the sink healthy now
    # would wipe that roll: the bound's streak, the latch and the unwritable state.
    # NEGATIVE CONTROL: before the fix revalidate marked it healthy and answered True.
    clock = _FakeClock()
    holder: list[LogWriteGuard] = []

    def probe_while_it_flaps() -> None:
        _at(clock, 7)
        holder[0].record_rollover("file", reason="lock", rolled_aside=None)

    guard, _events = _guard_on(clock, monkeypatch, probe=probe_while_it_flaps)
    holder.append(guard)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    assert _own_state(guard, "file") == "unwritable"

    assert guard.revalidate() is False
    assert _own_state(guard, "file") == "unwritable"
    assert "file" in guard._flap_latch
    assert guard._roll_flap["file"][1] == _MAX_ROLLS_PER_WINDOW + 2


def test_revalidate_does_not_probe_a_sink_that_became_latch_only_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5812 item 7. Two dead sinks. While the first one's probe runs, the second rolls once
    # in a fresh window of the bound, so its own state is ``rolled`` and only the latch holds it.
    # Probing it would write to a sink the latch alone holds, which the latch's design forbids.
    # NEGATIVE CONTROL: before the fix the second sink's probe ran from the stale snapshot, and its
    # record_healthy reset the bound.
    clock = _FakeClock()
    probed: list[str] = []
    holder: list[LogWriteGuard] = []

    def probe_a() -> None:
        probed.append("a")
        _at(clock, 62)
        holder[0].record_rollover("b", reason="lock", rolled_aside=None)

    def probe_b() -> None:
        probed.append("b")

    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    guard = LogWriteGuard()
    holder.append(guard)
    guard.register("a", probe=probe_a)
    guard.register("b", probe=probe_b)
    for t in range(_MAX_ROLLS_PER_WINDOW + 1):
        _at(clock, t)
        guard.record_rollover("b", reason="lock", rolled_aside=None)
    _at(clock, 6)
    guard.record_unwritable("a", reason="the replacement failed too")
    assert [s.state for s in guard.status()] == ["unwritable", "unwritable"]

    assert guard.revalidate() is True  # ``a`` landed, and ``b``'s own state is ``rolled``
    assert probed == ["a"]
    assert _own_state(guard, "b") == "rolled"
    assert guard._roll_flap["b"] == (1062.0, 1)  # the bound's fresh window, not reset


def test_the_stage2_line_says_when_only_the_latch_holds_the_other_sink(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # BACKLOG #5812 item 8. ``file`` is held by the latch alone and ``stdout`` then fails stage 2.
    # No stop is asked for, and the stderr line no longer calls the other sink writable while
    # /status reads it unwritable. NEGATIVE CONTROL: before the fix it said "another sink is still
    # writable".
    clock = _FakeClock()
    guard, events = _guard_on(clock, monkeypatch, sinks=("file", "stdout"))
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1), 62)
    capsys.readouterr()

    _at(clock, 63)
    guard.record_unwritable("stdout", reason="the replacement failed too")

    err = capsys.readouterr().err
    assert "another sink is still writable" not in err
    assert "only by the flap latch" in err and "nothing is being stopped" in err
    assert events[-1].stop_requested is False


def test_the_latch_never_makes_the_guard_less_strict_than_the_bound_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5812 item 15: a committed form of the side-by-side check. Two guards take the same
    # seeded random steps under a fake clock: rolls, stage-2 failures and revalidates whose probe
    # outcome is drawn once per step and shared. One has the latch switched off. At every step the
    # events, the stop requests, each sink's own recorded state, the bound and the revalidate answer
    # must be identical, and the latched guard must read a sink unwritable wherever the other does.
    def build(latched: bool, outcome: list[bool]) -> tuple[LogWriteGuard, list[LogSinkEvent]]:
        def probe() -> None:
            if not outcome[0]:
                raise OSError("still broken")

        guard = LogWriteGuard()
        events: list[LogSinkEvent] = []
        guard.set_escalation(events.append)
        guard.register("file", probe=probe)
        guard.register("stdout", probe=probe)
        if not latched:
            guard._latch_after_roll = lambda sink, *, now, tripped: None  # type: ignore[method-assign]
            guard._latch_after_failure = lambda sink: None  # type: ignore[method-assign]
        return guard, events

    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    latched_seen = 0
    for seed in range(40):
        rng = random.Random(seed)
        clock.now = 1000.0
        outcome = [True]
        with_latch, ev_with = build(True, outcome)
        without, ev_without = build(False, outcome)
        for _ in range(120):
            clock.now += rng.choice((0.5, 3.0, 9.0, 30.0, 65.0))
            sink = rng.choice(("file", "stdout"))
            step = rng.random()
            outcome[0] = rng.random() < 0.5
            answers: list[bool] = []
            for guard in (with_latch, without):
                if step < 0.75:
                    guard.record_rollover(sink, reason="lock", rolled_aside=None)
                elif step < 0.9:
                    guard.record_unwritable(sink, reason="the replacement failed too")
                else:
                    answers.append(guard.revalidate())
            assert len(set(answers)) <= 1
            assert ev_with == ev_without
            # The wall-clock stamp is left out: the two guards write it a moment apart.
            assert _without_stamps(with_latch) == _without_stamps(without)
            assert with_latch._roll_flap == without._roll_flap
            for latched_s, plain_s in zip(with_latch.status(), without.status(), strict=True):
                assert plain_s.state != "unwritable" or latched_s.state == "unwritable"
            assert with_latch.can_log() <= without.can_log()
            latched_seen += bool(with_latch._flap_latch)
    assert latched_seen > 50  # the latch was really in play, not idle through the run


def _without_stamps(guard: LogWriteGuard) -> dict[str, Any]:
    return {name: replace(s, last_event_at=None) for name, s in guard._sinks.items()}


# --- BACKLOG #5813: a record that cannot be formatted is not a sink failure ----


def test_a_record_that_cannot_be_formatted_does_not_roll_or_stop_a_healthy_sink(
    tmp_path: Path,
) -> None:
    # A record whose arguments do not fit its format string, on a sink with no filter in front of
    # the formatter (on the configured handlers RedactionFilter replaces such a record before the
    # formatter runs, so this reaches the guard only through a formatter). The sink is fine: a fixed notice naming the logger takes the record's place,
    # nothing is rolled, nothing pages, and the next record lands.
    # NEGATIVE CONTROL: before the fix the guard rolled the sink, failed to re-write the same record
    # and called the sink unwritable, asking for a stop.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)

    handler.emit(_record("count %d", "not a number"))
    handler.emit(_record("the next line"))
    handler.close()

    assert events == []
    assert [s.state for s in guard.status()] == ["healthy"]
    assert list(tmp_path.iterdir()) == [log_path]  # nothing rolled aside
    text = log_path.read_text(encoding="utf-8")
    assert "a log record from logger 't' at level INFO could not be formatted" in text
    assert "not a number" not in text  # the record's content is not in the stand-in
    assert "the next line" in text


def test_an_unformattable_record_on_a_broken_sink_rolls_and_writes_the_notice(
    tmp_path: Path,
) -> None:
    # The record cannot be formatted AND the handle is broken. The notice in its place is refused,
    # so the sink is the fault: it is rolled, and after the roll the notice, not the record, is
    # written. A stage-1 heal, with no stop.
    # NEGATIVE CONTROL: re-writing the record after the roll re-raises the format error and turns
    # the heal into stage 2.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    _break_the_open_handle(handler)

    handler.emit(_record("count %d", "not a number"))
    handler.close()

    assert [(e.stage, e.stop_requested) for e in events] == [("rolled", False)]
    assert "could not be formatted" in log_path.read_text(encoding="utf-8")


def test_a_record_whose_logger_name_cannot_be_rendered_does_not_raise(tmp_path: Path) -> None:
    # The notice names the record's logger, and a name whose ``str`` raises is the likely reason the
    # record did not format. Building the notice must not raise into the caller's log call.
    class BadName:
        def __str__(self) -> str:
            raise RuntimeError("no name")

    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = GuardedFileHandler(str(log_path), guard=guard, sink="file")
    handler.setFormatter(logging.Formatter("%(name)s %(message)s"))
    record = logging.makeLogRecord({"name": BadName(), "msg": "hello", "levelname": "INFO"})

    handler.handle(record)
    handler.close()

    assert events == []
    assert "from logger '<unnameable>'" in log_path.read_text(encoding="utf-8")


def test_a_stage2_event_fired_before_a_responder_is_wired_is_fired_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The roll that trips the bound fires stage 2 while no responder is wired, as in the gap between
    # a runner's revalidate and its set_escalation. Wiring the responder fires it at once, so the
    # stop is asked for before the next roll; each later roll past the bound asks again. The retry
    # on a later failure is pinned by test_a_stage2_event_the_responder_dropped_is_fired_again.
    # NEGATIVE CONTROL: on 0a71e8b23f set_escalation fired nothing.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    guard = LogWriteGuard()
    guard.register("file")
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    events: list[LogSinkEvent] = []
    guard.set_escalation(events.append)
    assert [(e.stage, e.stop_requested) for e in events] == [("unwritable", True)]

    _roll(guard, clock, 6, 7)

    assert [(e.stage, e.stop_requested) for e in events] == [("unwritable", True)] * 3


def test_a_formatter_that_fails_on_every_record_halts_without_renaming_the_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # When the sink cannot format even the guard's own notice, this process cannot log through it,
    # so the sink is recorded unwritable and, as the only sink, asks for the stop, as on main. The
    # file itself is healthy, so it is not renamed, not by the failure and not by revalidate().
    # NEGATIVE CONTROL: on c6ee866c0c the fault was only said on stderr: no event, the sink read
    # healthy and can_log() answered True, so the halt never fired.
    class Broken(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            raise RuntimeError("formatter is broken")

    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = GuardedFileHandler(str(log_path), guard=guard, sink="file")
    handler.setFormatter(Broken())
    capsys.readouterr()

    handler.emit(_record("anything"))

    assert [(e.stage, e.stop_requested) for e in events] == [("unwritable", True)]
    assert "nothing was written to it" in events[0].reason
    assert [s.state for s in guard.status()] == ["unwritable"]
    assert guard.can_log() is False
    assert guard.revalidate() is False
    handler.close()
    assert list(tmp_path.iterdir()) == [log_path]  # nothing rolled aside
    err = capsys.readouterr().err
    assert "nor the notice standing in for it ('RuntimeError')" in err
    assert "IS UNWRITABLE because its formatter fails" in err
    assert "after a rollover attempt" not in err
    assert "formatter is broken" not in err  # the exception's type only, never its message


def test_an_absorbed_format_fault_is_said_on_stderr_once_per_interval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A record the stand-in absorbs leaves the guard's state alone, so without this line the fault
    # would show only inside the log file. The line is rate limited: the first fault is said at
    # once, the next within the interval is counted, and the line after the interval covers both.
    # NEGATIVE CONTROL: on fd09ca1394 no stderr line was written for an absorbed format fault.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    guard = LogWriteGuard()
    handler = _file_handler(tmp_path / "app.log", guard)
    capsys.readouterr()

    handler.emit(_record("count %d", "first"))
    first = capsys.readouterr().err
    clock.now += 1
    handler.emit(_record("count %d", "second"))
    quiet = capsys.readouterr().err
    clock.now += logging_guard._FORMAT_FAULT_REPORT_SECONDS
    handler.emit(_record("count %d", "third"))
    later = capsys.readouterr().err
    handler.close()

    assert first.count("could not format a record ('TypeError')") == 1
    assert "(x1)" in first
    assert quiet == ""
    assert "could not format a record ('TypeError')" in later and "(x2)" in later
    for line in (first, later):
        assert "first" not in line and "third" not in line  # nothing from the record
    assert [s.state for s in guard.status()] == ["healthy"]


def test_the_last_faults_of_a_burst_are_said_at_the_next_flush_and_at_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A burst's faults after its first line are counted. They are said once the interval has
    # passed, by the next record's flush even when that record formats, and at close in any case.
    # Each kind of fault is named with its own count.
    # NEGATIVE CONTROL: on c6ee866c0c a burst's last faults were said only if a later FAULT came
    # after the interval; a quiet sink never said them, and the line gave one total for all kinds.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    guard = LogWriteGuard()
    handler = _file_handler(tmp_path / "app.log", guard)
    capsys.readouterr()

    handler.emit(_record("count %d", "a"))  # said at once
    capsys.readouterr()
    clock.now += 1
    handler.emit(_record("count %d", "b"))  # TypeError, counted
    handler.emit(_record("%z", "c"))  # a ValueError, another kind, counted
    handler.emit(_record("count %d", "d"))
    handler.emit(_record("formats fine"))
    assert capsys.readouterr().err == ""  # still inside the interval
    clock.now += logging_guard._FORMAT_FAULT_REPORT_SECONDS
    handler.emit(_record("formats fine too"))
    flushed = capsys.readouterr().err
    clock.now += 1
    handler.emit(_record("count %d", "e"))  # inside the new interval: counted
    assert capsys.readouterr().err == ""
    handler.close()
    closed = capsys.readouterr().err

    assert "could not format a record ('TypeError'); " in flushed
    assert "(x2)" in flushed and "(x1)" in flushed
    assert flushed.count("could not format a record (") == 2  # two kinds, each with its count
    assert "could not format a record ('TypeError')" in closed and "(x1)" in closed


def test_the_stdout_sink_says_a_bursts_last_faults_at_the_next_record(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The test above, on the stdout sink, whose emit writes through the guard's own write and
    # never calls the handler's flush: that write must itself say an interval that has passed.
    # NEGATIVE CONTROL: with the _report_format_faults() call after the count removed from
    # _write_line, the counted fault was said only at close.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    stream = io.StringIO()
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("count %d", "a"))  # said at once
    capsys.readouterr()
    clock.now += 1
    handler.emit(_record("count %d", "b"))  # counted
    assert capsys.readouterr().err == ""
    clock.now += logging_guard._FORMAT_FAULT_REPORT_SECONDS
    handler.emit(_record("formats fine"))

    assert "could not format a record ('TypeError')" in capsys.readouterr().err


def test_a_stdout_with_no_flush_is_written_not_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    # The stdlib handler skips a stream with no flush; the stdout sink's emit, which writes through
    # the guard, must too, or a stream that takes every write is recorded unwritable.
    # NEGATIVE CONTROL: with _write_raw calling self.stream.flush() directly, the sink was
    # recorded unwritable and the stop asked for.
    class _NoFlush:
        encoding = "utf-8"

        def __init__(self) -> None:
            self.text = ""

        def write(self, text: str) -> int:
            self.text += text
            return len(text)

    stream = _NoFlush()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("hello"))

    assert events == []
    assert stream.text == "hello\n"


def test_the_stand_in_escapes_the_logger_name_once(tmp_path: Path) -> None:
    # The logger name is escaped for the notice and then quoted. ``repr`` on the escaped value
    # doubled every backslash the escape wrote.
    # NEGATIVE CONTROL: on c6ee866c0c the notice read ``'a\\\\nb'`` for a name holding a newline.
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    record = _record("count %d", "x")
    record.name = "a\nb"

    handler.handle(record)
    handler.close()

    text = log_path.read_text(encoding="utf-8")
    assert "from logger 'a\\nb' at level INFO" in text
    assert "a\\\\nb" not in text


def test_a_record_with_no_name_or_level_name_does_not_raise(tmp_path: Path) -> None:
    # A caller can delete both attributes; building the stand-in reads them inside its guard.
    # NEGATIVE CONTROL: on fd09ca1394 reading ``record.name`` raised AttributeError out of
    # handleError, into the caller's log call.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = GuardedFileHandler(str(log_path), guard=guard, sink="file")
    handler.setFormatter(logging.Formatter("%(name)s %(message)s"))
    record = _record("hello")
    del record.name
    del record.levelname

    handler.handle(record)
    handler.close()

    assert events == []
    assert "from logger '<unnameable>' at level <unnameable>" in log_path.read_text(
        encoding="utf-8"
    )


def _strict_cp1252() -> tuple[io.BytesIO, io.TextIOWrapper]:
    """A strict cp1252 text stream over a buffer the test can read: the encoding a redirected
    stdout has on a stock Windows install."""
    raw = io.BytesIO()
    return raw, io.TextIOWrapper(raw, encoding="cp1252", errors="strict", write_through=True)


# A CJK character and an emoji, which cp1252 has no byte for, and an e-acute, which it has.
_UNENCODABLE = "caf\xe9 \u4e2d \U0001f600"


def test_a_line_the_stream_cannot_encode_is_escaped_not_a_sink_failure(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The stdout sink on a strict cp1252 stream, which is also the live sys.stdout, so a roll
    # re-resolves to the same stream. The record formats; the stream has no byte for a character in
    # it. The line is written with that character escaped, nothing pages and the sink stays healthy.
    # NEGATIVE CONTROL: on 53abdb235b8 the guard rolled onto the same stream, failed the re-write
    # and recorded the sink unwritable, asking for a stop, with nothing of the line on the stream.
    raw, stream = _strict_cp1252()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("order %s", _UNENCODABLE))
    handler.emit(_record("the next line"))

    assert events == []
    assert [s.state for s in guard.status()] == ["healthy"]
    written = raw.getvalue().decode("cp1252")
    assert "order caf\xe9 \\u4e2d \\ud83d\\ude00" in written
    assert "the next line" in written
    assert "rolled after a write failure" not in written
    err = capsys.readouterr().err
    assert f"{logging_guard._ESCAPED_FAULT} (x1)" in err
    assert "IS UNWRITABLE" not in err


def test_an_escaped_json_line_parses_back_to_the_text(monkeypatch: pytest.MonkeyPatch) -> None:
    # The escape is JSON's own spelling, a surrogate pair outside the BMP, so a JSON sink's line
    # still parses back to what was logged.
    # NEGATIVE CONTROL: on 53abdb235b8 nothing of the line reached the stream.
    raw, stream = _strict_cp1252()
    monkeypatch.setattr(sys, "stdout", stream)
    guard = LogWriteGuard()
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(JsonFormatter())

    handler.emit(_record("order %s", _UNENCODABLE))

    (line,) = raw.getvalue().decode("cp1252").splitlines()
    assert json.loads(line)["message"] == f"order {_UNENCODABLE}"


def test_a_roll_onto_a_narrower_stream_escapes_the_rewrite(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The sink's stream is closed, so the write fails for the sink's own reason, and the roll
    # re-resolves to a strict cp1252 stdout that cannot encode the record. The re-write is escaped
    # for the stream it lands on, so stage 1 completes and the sink reads rolled, not unwritable.
    # NEGATIVE CONTROL: on 53abdb235b8 the re-write raised and the sink was recorded unwritable.
    raw, live = _strict_cp1252()
    monkeypatch.setattr(sys, "stdout", live)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    dead = io.StringIO()
    handler = GuardedStreamHandler(dead, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))
    dead.close()

    handler.emit(_record("order %s", _UNENCODABLE))

    assert [e.stage for e in events] == ["rolled"]
    assert [s.state for s in guard.status()] == ["rolled"]
    assert "order caf\xe9 \\u4e2d \\ud83d\\ude00" in raw.getvalue().decode("cp1252")


def test_an_unencodable_line_on_a_broken_stream_still_reaches_stage_2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # CONTROL: the escape is for the line, not a way round a broken sink. A stream that refuses
    # every write raises UnicodeEncodeError for this line, as cp1252 would. So the two stages
    # decide as for any write failure, and the stop is asked for.
    class _Refuses(io.StringIO):  # no encoding, so the line reaches write() unescaped
        def write(self, text: str) -> int:
            text.encode("cp1252")  # UnicodeEncodeError for what cp1252 has no byte for
            raise OSError(28, "No space left on device")

    stream = _Refuses()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("order %s", _UNENCODABLE))

    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].stop_requested is True
    assert [s.state for s in guard.status()] == ["unwritable"]


def test_a_codec_whose_round_trip_maps_a_character_is_not_rewritten(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # cp932, the Japanese Windows ANSI code page, encodes U+00A2 but decodes its byte back as
    # U+FFE0. The line encodes, so it is written as it came and no escape is counted.
    # NEGATIVE CONTROL: with the strict encode check removed, so every non-ASCII line goes
    # through _encodable, the line was rewritten and an escape counted on stderr.
    # The bytes cannot tell (U+FFE0 encodes to the same cp932 bytes), so the count is read where
    # it is made, and an emoji, which cp932 has no byte for, is the positive control.
    counted: list[str] = []
    real = logging_guard._GuardedSinkMixin._note_format_fault

    def spy(self: logging_guard._GuardedSinkMixin, detail: str) -> None:
        counted.append(detail)
        real(self, detail)

    monkeypatch.setattr(logging_guard._GuardedSinkMixin, "_note_format_fault", spy)
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp932", errors="strict", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("price 5\xa2"))
    assert counted == []
    handler.emit(_record("smile \U0001f600"))

    assert counted == [logging_guard._ESCAPED_FAULT]
    assert raw.getvalue().splitlines()[0] == "price 5\xa2".encode("cp932")


def test_an_ascii_line_a_codec_cannot_encode_is_escaped(monkeypatch: pytest.MonkeyPatch) -> None:
    # cp864 has no byte for '%', so an ASCII line does not take the ASCII shortcut there.
    # NEGATIVE CONTROL: with _encodes_ascii returning True for every codec, the line went to the
    # stream raw, the write raised, and the sink reached stage 2 and asked for the stop.
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp864", errors="strict", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("50% done"))

    assert events == []
    assert raw.getvalue().decode("cp864").splitlines() == ["50\\u0025 done"]


def test_a_format_time_encode_error_on_an_encodable_line_rolls_the_stdout_sink(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A formatter that raises UnicodeEncodeError once, then formats a line the stream takes. That
    # is not the line's fault, so it is a recorded stage-1 roll, as on origin/main.
    # NEGATIVE CONTROL: on db92072e77c handleError wrote the line again with no event.
    class _FailsOnce(logging.Formatter):
        calls = 0

        def format(self, record: logging.LogRecord) -> str:
            type(self).calls += 1
            if type(self).calls == 1:
                raise UnicodeEncodeError("cp1252", "x", 0, 1, "once")
            return super().format(record)

    stream = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(_FailsOnce("%(message)s"))

    handler.emit(_record("hello"))

    assert [e.stage for e in events] == ["rolled"]
    assert stream.getvalue().endswith("hello\n")


def test_a_failed_write_is_not_retried_by_handle_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # The stdout sink's emit already tried the line, so handleError makes no
    # escaped retry and goes straight to the roll, which lands on a healthy stdout.
    class _Refuses(io.StringIO):  # no encoding: written raw
        writes = 0

        def write(self, text: str) -> int:
            type(self).writes += 1
            raise UnicodeEncodeError("cp1252", text, 0, 1, "refused")

    healthy = io.StringIO()
    monkeypatch.setattr(sys, "stdout", healthy)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(_Refuses(), guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("caf%s", chr(0xE9)))

    assert _Refuses.writes == 1
    assert [e.stage for e in events] == ["rolled"]
    assert "caf" in healthy.getvalue()


def test_a_stream_whose_encoding_cannot_be_read_gets_ascii_escapes_and_a_signal(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A proxy whose encoding property raises: the line is escaped for ASCII, which the stream
    # takes, the sink stays healthy, and the stderr format-fault line says why.
    # NEGATIVE CONTROL: with the try around the encoding read removed, every write raised and the
    # sink reached stage 2 and asked for the stop.
    class _Proxy:
        def __init__(self) -> None:
            self.text = ""

        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            self.text += text
            return len(text)

        def flush(self) -> None:
            pass

    stream = _Proxy()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("order %s", _UNENCODABLE))

    assert events == []
    assert stream.text == "order caf\\u00e9 \\u4e2d \\ud83d\\ude00\n"
    err = capsys.readouterr().err
    assert f"{logging_guard._ENCODING_UNREADABLE_FAULT} ('RuntimeError')" in err
    assert logging_guard._ESCAPED_FAULT not in err


def test_an_encoding_property_raising_attribute_error_is_unreadable_not_missing(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A delegating proxy whose target is gone raises AttributeError from its property, which a
    # plain getattr default would read as "no encoding": the line would go raw to a replacing
    # stream as "?". It is read as unreadable instead.
    # NEGATIVE CONTROL: with AttributeError read as a missing encoding, the line was written raw,
    # with "?" for the CJK character, and nothing was said.
    raw, inner = _strict_cp1252()
    inner.reconfigure(errors="replace")

    class _Proxy:
        @property
        def encoding(self) -> str:
            # What ``self._target.encoding`` raises once the target is None.
            raise AttributeError("'NoneType' object has no attribute 'encoding'")

        def write(self, text: str) -> int:
            return inner.write(text)

        def flush(self) -> None:
            inner.flush()

    stream = _Proxy()
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("order %s", "caf\xe9 \u4e2d"))

    assert raw.getvalue().decode("cp1252").splitlines() == ["order caf\\u00e9 \\u4e2d"]
    assert (
        f"{logging_guard._ENCODING_UNREADABLE_FAULT} ('AttributeError')" in capsys.readouterr().err
    )


def test_a_stream_with_no_encoding_is_written_as_the_line_came(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The other side of the test above: a writer with no encoding at all, a __slots__ one whose
    # encoding was never set included, is not a proxy whose read failed, so nothing is escaped
    # and nothing counted.
    # NEGATIVE CONTROL: with every AttributeError read as unreadable, both lines were escaped for
    # ASCII and the unreadable-encoding cause was counted twice; with a None encoding read as
    # ASCII, the io.StringIO line was escaped.
    counted: list[str] = []
    real = logging_guard._GuardedSinkMixin._note_format_fault

    def spy(self: logging_guard._GuardedSinkMixin, detail: str) -> None:
        counted.append(detail)
        real(self, detail)

    monkeypatch.setattr(logging_guard._GuardedSinkMixin, "_note_format_fault", spy)

    class _Plain:
        def __init__(self) -> None:
            self.text = ""

        def write(self, text: str) -> int:
            self.text += text
            return len(text)

    class _Slotted:
        __slots__ = ("encoding", "text")

        def __init__(self) -> None:
            self.text = ""

        def write(self, text: str) -> int:
            self.text += text
            return len(text)

    plain_io = io.StringIO()  # an io.TextIOBase subclass whose encoding is None
    handler = GuardedStreamHandler(plain_io, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.emit(_record("caf%s", chr(0xE9)))
    assert plain_io.getvalue() == "caf\xe9\n"

    for stream in (_Plain(), _Slotted()):
        handler = GuardedStreamHandler(stream, guard=LogWriteGuard())  # type: ignore[arg-type]
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.emit(_record("caf%s", chr(0xE9)))
        assert stream.text == "caf\xe9\n"

    assert counted == []


def test_a_codecs_stream_writer_is_written_as_utf8_with_no_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # codecs.getwriter('utf-8')(buf), the classic stdout-wrapping idiom, forwards attributes
    # through __getattr__ to a target with no encoding. It is a stream with no encoding, not one
    # whose read failed, so the line goes out as UTF-8 and no fault is counted.
    # NEGATIVE CONTROL: with a class defining __getattr__ read as an unreadable encoding (head
    # 2364d685424 of this branch did so), the line was escaped for ASCII and a fault counted.
    counted: list[str] = []
    real = logging_guard._GuardedSinkMixin._note_format_fault

    def spy(self: logging_guard._GuardedSinkMixin, detail: str) -> None:
        counted.append(detail)
        real(self, detail)

    monkeypatch.setattr(logging_guard._GuardedSinkMixin, "_note_format_fault", spy)
    buf = io.BytesIO()
    stream = codecs.getwriter("utf-8")(buf)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("caf%s ok", chr(0xE9)))

    assert buf.getvalue() == "caf\xe9 ok\n".encode()
    assert counted == []


def test_classifying_an_odd_stream_class_never_fails_the_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A stream class with an unhashable metaclass, and one whose metaclass forwards attributes:
    # classifying either must not raise, nor read it as unreadable. Both are written as they came.
    # NEGATIVE CONTROL: with the classification hashing the class, as the lru_cache at head
    # 2364d685424 of this branch did, the unhashable class raised TypeError from the write and the
    # sink rolled onto sys.stdout, so the stream under test received nothing.
    class _Unhashable(type):
        def __eq__(cls, other: object) -> bool:
            return cls is other

        __hash__ = None  # type: ignore[assignment]

    class _Forwarding(type):
        def __getattr__(cls, name: str) -> object:
            raise AttributeError(name)

    def _writer(meta: type) -> object:
        def write(self: object, text: str) -> int:
            written.append(text)
            return len(text)

        return meta("Writer", (), {"write": write})()

    for meta in (_Unhashable, _Forwarding):
        written: list[str] = []
        stream = _writer(meta)
        events: list[LogSinkEvent] = []
        guard = LogWriteGuard()
        guard.set_escalation(events.append)
        handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.emit(_record("caf%s", chr(0xE9)))
        assert events == []
        assert written == ["caf\xe9\n"]


def test_an_unreadable_encoding_is_printed_when_the_write_fails(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The cause is counted before the write, and stage 2 says every counted fault at once, inside
    # the report interval too, so a write that then fails does not hide it from stderr.
    # NEGATIVE CONTROL: with stage 2 not forcing the report, the second line's cause was not on
    # stderr, since the first was said less than the interval before.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)

    class _Breaks:
        broken = False

        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            if self.broken:
                raise OSError(5, "EIO")
            return len(text)

    stream = _Breaks()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("first"))  # said at once, which starts the interval
    assert logging_guard._ENCODING_UNREADABLE_FAULT in capsys.readouterr().err
    clock.now += 1
    stream.broken = True
    handler.emit(_record("second"))

    assert [e.stage for e in events] == ["unwritable"]
    err = capsys.readouterr().err
    assert f"{logging_guard._ENCODING_UNREADABLE_FAULT} ('RuntimeError')" in err


def test_a_dead_sink_says_its_faults_once_not_per_record(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The forced report at stage 2 runs on the transition only. Later records on the dead sink
    # go back to the rated line: said once an interval has passed, never once per record.
    # NEGATIVE CONTROL: with the report forced on every pass through stage 2, each of the ten
    # later records wrote its own format-fault line; with no report on a sink already down
    # (head 6c1f51acbee of this branch), the line after the interval never came.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)

    class _Dead:
        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            raise OSError(5, "EIO")

    stream = _Dead()
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("first"))
    assert capsys.readouterr().err.count("format faults since") == 1
    for _ in range(10):
        handler.emit(_record("later"))
    assert capsys.readouterr().err.count("format faults since") == 0
    clock.now += logging_guard._FORMAT_FAULT_REPORT_SECONDS
    handler.emit(_record("after the interval"))

    assert capsys.readouterr().err.count("format faults since") == 1


def test_a_flap_bound_trip_says_a_pending_cause(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The roll that trips the flap bound sends the sink to stage 2, and that forces the report
    # too, so a cause counted inside the interval is on stderr with the stage-2 line.
    # NEGATIVE CONTROL: with the rated report kept after record_rollover, the cause counted
    # inside the interval was not said with the stage-2 line.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)

    class _Flaky:
        fail_next = False

        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            if self.fail_next:
                self.fail_next = False
                raise OSError(5, "EIO")
            return len(text)

    stream = _Flaky()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("first"))  # said at once, which starts the interval
    capsys.readouterr()
    for _ in range(logging_guard._MAX_ROLLS_PER_WINDOW + 1):
        clock.now += 1
        stream.fail_next = True
        handler.emit(_record("rolls"))

    assert [e.stage for e in events][-1] == "unwritable"
    err = capsys.readouterr().err
    assert "IS UNWRITABLE" in err
    assert logging_guard._ENCODING_UNREADABLE_FAULT in err


@pytest.mark.parametrize(
    "encoding",
    [
        pytest.param(mock.create_autospec(sys.stdout).encoding, id="create_autospec-stdout"),
        pytest.param(mock.NonCallableMock(spec=str), id="faking-str"),
        pytest.param(b"cp1252", id="bytes"),
    ],
)
def test_an_encoding_that_reads_back_as_no_str_is_escaped_and_counted(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, encoding: object
) -> None:
    # capsys first, so monkeypatch, torn down first, restores sys.stdout before capsys does.
    # An encoding that reads back as neither a str nor None is unreadable: the line is escaped for
    # ASCII and the cause counted, never failed, and never written raw for a replacing stream to
    # turn into "?".
    # NEGATIVE CONTROL: with such an encoding read as "no encoding" (head 247123168a8 of this
    # branch), the line went raw and nothing was counted.
    class _Writer(io.StringIO):
        pass

    stream = _Writer()
    monkeypatch.setattr(type(stream), "encoding", encoding, raising=False)
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("caf%s", chr(0xE9)))

    assert events == []
    assert stream.getvalue() == "caf" + "\\" + "u00e9\n"
    assert logging_guard._ENCODING_NOT_STR_FAULT in capsys.readouterr().err


def test_a_classify_failure_reads_as_no_encoding_and_rolls(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A classify failure reads as no encoding, so a line the strict stream refuses is not shown
    # to be refused by a codec: it is a roll, as on origin/main, and the classify fault is said.
    class _BadMro(type):
        @property
        def __mro__(cls) -> tuple[type, ...]:
            raise TypeError("no mro")

    raw, inner = _strict_cp1252()

    def write(self: object, text: str) -> int:
        return inner.write(text)

    stream = _BadMro("Writer", (), {"write": write})()
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("a %s b", chr(0x4E2D)))

    assert raw.getvalue() == b""
    assert [e.stage for e in events] == ["rolled"]
    err = capsys.readouterr().err
    assert logging_guard._CLASSIFY_FAULT in err


class _Unnameable(type):
    """A metaclass whose classes' ``__name__`` cannot be read."""

    @property
    def __name__(cls) -> str:  # type: ignore[override]
        raise RuntimeError("no name")


class _UnnameableError(Exception, metaclass=_Unnameable):
    pass


class _RaisesUnnameable(io.StringIO):
    @property
    def encoding(self) -> str:  # type: ignore[override]
        raise _UnnameableError


class _UnnameableEncoding(io.StringIO):
    encoding = _Unnameable("Weird", (), {})()


@pytest.mark.parametrize(
    ("stream_class", "entry"),
    [
        (_RaisesUnnameable, logging_guard._ENCODING_UNREADABLE_FAULT),
        (_UnnameableEncoding, logging_guard._ENCODING_NOT_STR_FAULT),
    ],
    ids=["exception-type", "encoding-type"],
)
def test_an_unnameable_type_is_said_once_per_interval(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    stream_class: type[io.StringIO],
    entry: str,
) -> None:
    # A type name that cannot be rendered, the exception's or the encoding's, is counted on the
    # rated format-fault line, so five log lines inside one interval make one stderr line.
    # NEGATIVE CONTROL: with _type_name's fallback writing its own unrated stderr line, as on
    # a1d573a835b for the exception type, the five lines wrote five lines inside the interval.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)
    stream = stream_class()
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))
    # The first fault is said at once and starts the interval.
    handler.emit(_record("primer"))
    capsys.readouterr()

    for _ in range(5):
        handler.emit(_record("caf%s", chr(0xE9)))
    clock.now += logging_guard._FORMAT_FAULT_REPORT_SECONDS
    handler.flush()
    err = capsys.readouterr().err

    assert stream.getvalue().splitlines()[1:] == ["caf" + "\\" + "u00e9"] * 5
    assert err.count("\n") == 1
    assert f"{entry} (<unnameable>)" in err
    assert f"{logging_guard._TYPE_UNNAMEABLE_FAULT} (x5)" in err
    assert "no name" not in err


def test_a_bytes_encoding_counts_a_line_once_under_its_cause(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A line escaped because the encoding read back as bytes is counted under that cause only.
    # NEGATIVE CONTROL: on bbce6268109 it was counted under the escaped entry as well.
    class _BytesEncoding(io.StringIO):
        encoding = b"cp1252"  # type: ignore[assignment]

    stream = _BytesEncoding()
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("caf%s", chr(0xE9)))
    handler.close()
    err = capsys.readouterr().err

    assert stream.getvalue().splitlines() == ["caf" + "\\" + "u00e9"]
    assert f"{logging_guard._ENCODING_NOT_STR_FAULT} ('bytes')" in err
    assert logging_guard._ESCAPED_FAULT not in err


def test_an_unhashable_str_encoding_does_not_fail_the_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The ASCII shortcut caches by encoding name, so the name is taken as a plain str first.
    # NEGATIVE CONTROL: with the encoding passed to the cache as it came, the unhashable str
    # subclass raised TypeError and the sink reached stage 2.
    class _Name(str):
        __hash__ = None  # type: ignore[assignment]

    class _Writer(io.StringIO):
        encoding = _Name("utf-8")

    stream = _Writer()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("hello"))

    assert events == []
    assert stream.getvalue() == "hello\n"


def test_a_sink_rolling_on_past_the_flap_bound_forces_one_report(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Past the bound every roll writes the stage-2 line again (repeat), but only the first one
    # moved the sink into stage 2, so only that one forces the format-fault report.
    # NEGATIVE CONTROL: with record_unwritable returning True on a repeat call too, each of the
    # five rolls past the trip forced its own format-fault line.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)

    class _Flaky:
        fail_next = False

        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            if self.fail_next:
                self.fail_next = False
                raise OSError(5, "EIO")
            return len(text)

    stream = _Flaky()
    monkeypatch.setattr(sys, "stdout", stream)
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())  # type: ignore[arg-type]
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("first"))  # said at once, which starts the interval
    capsys.readouterr()
    for _ in range(logging_guard._MAX_ROLLS_PER_WINDOW + 1):  # the last one trips the bound
        clock.now += 1
        stream.fail_next = True
        handler.emit(_record("rolls"))
    assert capsys.readouterr().err.count("format faults since") == 1
    for _ in range(5):
        clock.now += 1
        stream.fail_next = True
        handler.emit(_record("rolls on"))

    err = capsys.readouterr().err
    assert err.count("format faults since") == 0
    # Positive control: those rolls did take the repeat path into stage 2.
    assert "IS UNWRITABLE" in err
    assert [st.state for st in handler._guard.status()] == ["unwritable"]


def test_a_stream_class_that_cannot_be_classified_is_said(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A class whose MRO cannot be read is read as having no encoding, so the write is never
    # failed, and the classification failure is counted on the rated stderr line.
    # NEGATIVE CONTROL: with the failure swallowed and read as "no encoding", the line was written
    # and nothing was said.
    class _BadMro(type):
        @property
        def __mro__(cls) -> tuple[type, ...]:
            raise TypeError("no mro")

    raw, inner = _strict_cp1252()
    inner.reconfigure(errors="replace")

    def write(self: object, text: str) -> int:
        return inner.write(text)

    stream = _BadMro("Writer", (), {"write": write})()
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))
    capsys.readouterr()

    handler.emit(_record("caf%s", chr(0xE9)))

    assert events == []
    # Written as it came: cp1252 has the e-acute, and no ASCII escape was made.
    assert raw.getvalue().decode("cp1252").splitlines() == ["caf\xe9"]
    assert f"{logging_guard._CLASSIFY_FAULT} ('TypeError')" in capsys.readouterr().err


def test_a_formatter_fault_stage_2_says_a_pending_cause(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The formatter-fault path into stage 2 forces the report too, so an unreadable-encoding
    # cause counted inside the interval is on stderr when the sink goes down.
    # NEGATIVE CONTROL: with that path keeping the rated report, the second record's cause stayed
    # unsaid until close.
    clock = _FakeClock()
    monkeypatch.setattr("messagefoundry.logging_guard.time", clock)

    class _Unreadable:
        @property
        def encoding(self) -> str:
            raise RuntimeError("encoding unavailable")

        def write(self, text: str) -> int:
            return len(text)

    class _Breaks(logging.Formatter):
        broken = False

        def format(self, record: logging.LogRecord) -> str:
            if self.broken:
                raise ValueError("formatter gone")
            return super().format(record)

    stream = _Unreadable()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
    formatter = _Breaks("%(message)s")
    handler.setFormatter(formatter)
    capsys.readouterr()

    handler.emit(_record("one"))  # said at once, which starts the interval
    capsys.readouterr()
    clock.now += 1
    handler.emit(_record("two"))  # counted, inside the interval
    assert capsys.readouterr().err == ""
    formatter.broken = True
    handler.emit(_record("three"))

    assert [e.stage for e in events] == ["unwritable"]
    assert logging_guard._ENCODING_UNREADABLE_FAULT in capsys.readouterr().err


def test_a_falsy_stream_is_still_flushed() -> None:
    # The guard's write flushes the stream whatever its truthiness: a stream's __bool__ is not a
    # liveness test. The handler's own flush() is the stdlib's, which skips a falsy stream.
    # NEGATIVE CONTROL: with _flush_stream testing the stream's truthiness as
    # StreamHandler.flush does, a stream whose __len__ is 0 was never flushed.
    class _Falsy(io.StringIO):
        flushes = 0

        def __len__(self) -> int:
            return 0

        def flush(self) -> None:
            type(self).flushes += 1

    stream = _Falsy()
    handler = GuardedStreamHandler(stream, guard=LogWriteGuard())
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler._write_line("hello\n")

    assert stream.getvalue() == "hello\n"
    assert _Falsy.flushes == 1


def test_a_roll_notice_whose_reason_the_stream_cannot_encode_is_escaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The sink's write fails for its own reason, whose text holds a character the strict cp1252
    # stdout the roll lands on has no byte for (a localized OS message, say). The roll notice is
    # escaped like any other guard write, so stage 1 completes.
    # NEGATIVE CONTROL: with _write_notice writing through _write_raw, so the notice is not
    # escaped, stage 1 failed and the sink was recorded unwritable, asking for the stop.
    raw, live = _strict_cp1252()
    monkeypatch.setattr(sys, "stdout", live)

    class _Broken(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(5, "E/S \u4e2d")

    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(_Broken(), guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("plain ascii"))

    assert [e.stage for e in events] == ["rolled"]
    written = raw.getvalue().decode("cp1252")
    assert "E/S \\u4e2d" in written
    assert "plain ascii" in written


def test_a_stream_whose_encoding_misnames_its_encoder_fails_as_on_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A wrapper that says utf-8 but writes through a strict cp1252 stream: utf-8 takes the line,
    # so no codec is shown to refuse it, and the write failure goes to the two stages, as on
    # origin/main.
    raw, inner = _strict_cp1252()

    class _Misnamed(io.StringIO):
        encoding = "utf-8"

        def write(self, text: str) -> int:
            return inner.write(text)

    stream = _Misnamed()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("order %s", _UNENCODABLE))

    assert [e.stage for e in events] == ["unwritable"]


def test_the_probe_escapes_a_line_the_stream_cannot_encode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # revalidate() probes through the same write, so a probe notice holding a character the
    # stream cannot encode (the sink label is any text register() was given) still lands and the
    # sink is marked healthy. The probe writes under the handler's lock.
    # NEGATIVE CONTROL: with _probe_write writing through _write_raw, so the probe notice is not
    # escaped, the probe failed and the sink stayed unwritable.
    raw, stream = _strict_cp1252()
    monkeypatch.setattr(sys, "stdout", stream)
    guard = LogWriteGuard()
    handler = GuardedStreamHandler(stream, guard=guard, sink="stdout-\u4e2d")
    handler.setFormatter(logging.Formatter("%(message)s"))
    guard.record_unwritable("stdout-\u4e2d", reason="disk gone")
    held: list[bool] = []
    real = handler._write_raw

    def spy(line: str) -> None:
        held.append(handler.lock is not None and handler.lock._is_owned())  # type: ignore[attr-defined]
        real(line)

    monkeypatch.setattr(handler, "_write_raw", spy)

    assert guard.revalidate() is True
    assert [s.state for s in guard.status()] == ["healthy"]
    assert "stdout-\\u4e2d" in raw.getvalue().decode("cp1252")
    assert held and all(held)


def test_a_lone_surrogate_on_the_utf8_file_sink_is_written_as_the_log_spells_it(
    tmp_path: Path,
) -> None:
    # The file sink is UTF-8, which refuses a lone surrogate. With no filter in front of the
    # handler (the configured handlers escape one first), the guard's escape spells it as the log
    # does, and the sink stays healthy.
    # NEGATIVE CONTROL: on 53abdb235b8 the re-write after the roll failed the same way and the
    # sink was recorded unwritable.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)

    handler.emit(_record("id %s", "a\udcffb"))
    handler.close()

    assert events == []
    assert [s.state for s in guard.status()] == ["healthy"]
    assert "id a\\\\udcffb" in log_path.read_text(encoding="utf-8")
    assert list(tmp_path.iterdir()) == [log_path]


def test_a_transient_encode_error_on_an_encodable_line_rolls_the_file_sink(
    tmp_path: Path,
) -> None:
    # A UnicodeEncodeError on a line the codec can encode is not the line's fault, so it is a
    # stage-1 roll, recorded, as on origin/main, not an escaped retry that leaves no trace.
    # NEGATIVE CONTROL: on aaa596a5125 the retry wrote the line, no event fired and the sink
    # stayed healthy.
    class _OnceBad(logging.Formatter):
        failed = False

        def format(self, record: logging.LogRecord) -> str:
            if not self.failed:
                self.failed = True
                raise UnicodeEncodeError("utf-8", "x", 0, 1, "transient")
            return super().format(record)

    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    handler.setFormatter(_OnceBad("%(message)s"))

    handler.emit(_record("hello"))
    handler.close()

    assert [e.stage for e in events] == ["rolled"]
    assert _own_state(guard, "file") == "rolled"


def test_a_transient_encode_error_naming_another_codec_rolls_the_file_sink(
    tmp_path: Path,
) -> None:
    # The error names ascii, which cannot encode the line; the file's own UTF-8 can. The stream's
    # codec decides, so this is a recorded stage-1 roll, not an escaped retry that leaves no trace.
    # NEGATIVE CONTROL: on db92072e77c the check read the exception's codec, the retry wrote the
    # line, no event fired and the sink stayed healthy.
    class _OnceBad(logging.Formatter):
        failed = False

        def format(self, record: logging.LogRecord) -> str:
            if not self.failed:
                self.failed = True
                raise UnicodeEncodeError("ascii", "x", 0, 1, "transient")
            return super().format(record)

    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    handler.setFormatter(_OnceBad("%(message)s"))

    handler.emit(_record("caf%s", chr(0xE9)))
    handler.close()

    assert [e.stage for e in events] == ["rolled"]
    assert _own_state(guard, "file") == "rolled"


def _fails_once_formatter() -> logging.Formatter:
    """A formatter that raises UnicodeEncodeError once, then formats."""

    class _FailsOnce(logging.Formatter):
        failed = False

        def format(self, record: logging.LogRecord) -> str:
            if not self.failed:
                self.failed = True
                raise UnicodeEncodeError("ascii", "x", 0, 1, "transient")
            return super().format(record)

    return _FailsOnce("%(message)s")


def _boom_codec(name: str) -> codecs.CodecInfo | None:
    if name != "mfboomcodec":
        return None

    def boom(*args: object) -> tuple[bytes, int]:
        raise RuntimeError("boom")

    return codecs.CodecInfo(boom, boom, name="mfboomcodec")  # type: ignore[arg-type]


class _StrSubclass(str):
    pass


class _StrSubclassEncoding(io.StringIO):
    encoding = _StrSubclass("utf-8")


class _BoomEncoding(io.StringIO):
    encoding = "mfboomcodec"


@pytest.mark.parametrize(
    "make_stream",
    [
        lambda: codecs.getwriter("utf-8")(io.BytesIO()),
        _StrSubclassEncoding,
        _BoomEncoding,
    ],
    ids=["no-encoding-attribute", "str-subclass-encoding", "codec-that-raises"],
)
def test_a_transient_encode_error_rolls_whatever_the_streams_encoding(
    monkeypatch: pytest.MonkeyPatch, make_stream: Callable[[], object]
) -> None:
    # A transient UnicodeEncodeError on a line no codec is shown to refuse is a recorded roll, as
    # on origin/main, and the check that decides it never raises into the logging call.
    # NEGATIVE CONTROL: on 56af766113c the first two left no event and the third raised
    # RuntimeError out of handle().
    codecs.register(_boom_codec)
    try:
        stream = make_stream()
        monkeypatch.setattr(sys, "stdout", stream)
        events: list[LogSinkEvent] = []
        guard = LogWriteGuard()
        guard.set_escalation(events.append)
        handler = GuardedStreamHandler(stream, guard=guard)  # type: ignore[arg-type]
        handler.setFormatter(_fails_once_formatter())

        handler.handle(_record("hello"))

        assert [e.stage for e in events] == ["rolled"]
    finally:
        codecs.unregister(_boom_codec)


def test_a_transient_write_encode_error_on_a_utf8_stdout_rolls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A UTF-8 stream takes the line, so a write that raises UnicodeEncodeError once is the sink's
    # fault: a recorded roll, as on origin/main, and the line lands as it came.
    # NEGATIVE CONTROL: on 56af766113c the ASCII fallback wrote the line escaped and no event
    # fired.
    raw = io.BytesIO()

    class _FailsOnce(io.TextIOWrapper):
        failed = False

        def write(self, text: str) -> int:
            if not type(self).failed:
                type(self).failed = True
                raise UnicodeEncodeError("utf-8", text, 0, 1, "transient")
            return super().write(text)

    stream = _FailsOnce(raw, encoding="utf-8", newline="\n", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("caf%s", chr(0xE9)))

    assert [e.stage for e in events] == ["rolled"]
    assert "caf\u00e9\n".encode("utf-8") in raw.getvalue()


def test_a_transient_encode_error_on_an_escaped_write_rolls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # cp1252 refuses one character, so the line is escaped; the escaped write then raises
    # UnicodeEncodeError once. That is the sink's fault: a recorded roll, as on origin/main.
    # NEGATIVE CONTROL: on 1d508d782af the ASCII fallback re-wrote the line and no event fired.
    raw = io.BytesIO()

    class _FailsOnce(io.TextIOWrapper):
        failed = False

        def write(self, text: str) -> int:
            if not type(self).failed:
                type(self).failed = True
                raise UnicodeEncodeError("cp1252", text, 0, 1, "transient")
            return super().write(text)

    stream = _FailsOnce(raw, encoding="cp1252", newline="\n", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("caf%s %s", chr(0xE9), chr(0x4E2D)))

    assert [e.stage for e in events] == ["rolled"]
    assert "caf\u00e9 \\u4e2d\n".encode("cp1252") in raw.getvalue()


def test_a_codec_that_raises_writes_the_line_as_it_came(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A stream whose codec raises something other than a refusal is written as the line came,
    # and the codec's fault is counted, so a stream origin/main writes to is not stopped.
    # NEGATIVE CONTROL: on 1d508d782af even "hello" failed the write and the sink went to stage 2.
    codecs.register(_boom_codec)
    try:
        stream = _BoomEncoding()
        monkeypatch.setattr(sys, "stdout", stream)
        events: list[LogSinkEvent] = []
        guard = LogWriteGuard()
        guard.set_escalation(events.append)
        handler = GuardedStreamHandler(stream, guard=guard)
        handler.setFormatter(logging.Formatter("%(message)s"))
        capsys.readouterr()

        handler.emit(_record("hello"))
        handler.close()

        assert events == []
        assert stream.getvalue() == "hello\n"
        assert logging_guard._CODEC_FAULT in capsys.readouterr().err
    finally:
        codecs.unregister(_boom_codec)


def _unnameable_codec(name: str) -> codecs.CodecInfo | None:
    if name != "mfunnameablecodec":
        return None

    def boom(*args: object) -> tuple[bytes, int]:
        raise _UnnameableError

    return codecs.CodecInfo(boom, boom, name="mfunnameablecodec")  # type: ignore[arg-type]


class _UnnameableCodecEncoding(io.StringIO):
    encoding = "mfunnameablecodec"


def test_a_codec_error_whose_type_name_raises_still_writes_the_line(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A codec exception whose metaclass makes __name__ raise is named by the placeholder and
    # counted as an unnameable type, and the line is still written as it came.
    # NEGATIVE CONTROL: on e234581c88c the name escaped _write_line and the sink went to stage 2.
    codecs.register(_unnameable_codec)
    try:
        stream = _UnnameableCodecEncoding()
        monkeypatch.setattr(sys, "stdout", stream)
        events: list[LogSinkEvent] = []
        guard = LogWriteGuard()
        guard.set_escalation(events.append)
        handler = GuardedStreamHandler(stream, guard=guard)
        handler.setFormatter(logging.Formatter("%(message)s"))
        capsys.readouterr()

        handler.emit(_record("hello"))
        handler.close()

        assert events == []
        assert stream.getvalue() == "hello\n"
        err = capsys.readouterr().err
        assert logging_guard._CODEC_FAULT in err
        assert logging_guard._TYPE_UNNAMEABLE_FAULT in err
    finally:
        codecs.unregister(_unnameable_codec)


def test_serves_hardened_stdout_writes_the_escape_not_a_question_mark(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # serve hardens its console streams to errors="replace" before logging is configured
    # (console_streams.harden_console_streams), so that stream never raises, and a guard that
    # escaped only on UnicodeEncodeError wrote "?" there. The escape is taken before the stream's
    # own replace, so the escaped form wins on serve's default stdout too.
    # NEGATIVE CONTROL: with _write_line restored to try the raw write first and escape only on
    # UnicodeEncodeError, and GuardedStreamHandler.emit removed, the line read "order caf",
    # the e-acute, then " ? ?" (the e-acute kept, the two others replaced) and nothing was counted.
    raw, stream = _strict_cp1252()
    real_err = sys.stderr
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    harden_console_streams()
    monkeypatch.setattr(sys, "stderr", real_err)
    assert stream.errors == "replace"
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("order %s", _UNENCODABLE))

    assert raw.getvalue().decode("cp1252").splitlines() == ["order caf\xe9 \\u4e2d \\ud83d\\ude00"]
    assert events == []
    assert [s.state for s in guard.status()] == ["healthy"]
    assert f"{logging_guard._ESCAPED_FAULT} (x1)" in capsys.readouterr().err


def test_a_stream_that_writes_in_chunks_gets_the_line_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A stream that writes each character as it goes, and raises at the first one its codec has
    # no byte for, has already written the prefix by then. The escape is taken before the write,
    # so the line lands once rather than its prefix twice.
    # NEGATIVE CONTROL: with _write_line restored to try the raw write first, the raw write landed
    # "order caf\xe9 " before raising and the escaped re-write repeated it.
    raw, inner = _strict_cp1252()

    class _Chunked(io.StringIO):
        encoding = "cp1252"

        def write(self, text: str) -> int:
            for ch in text:
                inner.write(ch)
            return len(text)

    stream = _Chunked()
    monkeypatch.setattr(sys, "stdout", stream)
    guard = LogWriteGuard()
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("order %s", _UNENCODABLE))

    assert raw.getvalue().decode("cp1252").splitlines() == ["order caf\xe9 \\u4e2d \\ud83d\\ude00"]


def test_a_stream_refusing_an_ascii_line_reports_its_own_encode_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A stream that raises UnicodeEncodeError on every line, ASCII ones included, cannot be
    # written, so it reaches stage 2, and what the write raises is the stream's own error, not one
    # the guard made up. The stage-2 reason redacts an encode error's message, so the exception is
    # read off the write itself.
    # NEGATIVE CONTROL: with _write_line restored to raise its own UnicodeEncodeError when the
    # escape changed nothing, the write raised that error ("the stream refused the line").
    class _Refuses(io.StringIO):
        def write(self, text: str) -> int:
            raise UnicodeEncodeError("cp1252", text, 0, 1, "stream-own-reason")

    stream = _Refuses()
    monkeypatch.setattr(sys, "stdout", stream)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = GuardedStreamHandler(stream, guard=guard)
    handler.setFormatter(logging.Formatter("%(message)s"))

    handler.emit(_record("plain ascii"))

    assert [e.stage for e in events] == ["unwritable"]
    with pytest.raises(UnicodeEncodeError) as raised:
        handler._write_line("plain ascii\n")
    assert raised.value.reason == "stream-own-reason"


@pytest.mark.parametrize(
    ("encoding", "text", "expected"),
    [
        pytest.param("cp1252", _UNENCODABLE, "caf\xe9 \\u4e2d \\ud83d\\ude00", id="cp1252"),
        pytest.param("utf-8", _UNENCODABLE, _UNENCODABLE, id="utf-8-keeps-all"),
        pytest.param(None, _UNENCODABLE, "caf\\u00e9 \\u4e2d \\ud83d\\ude00", id="no-encoding"),
        pytest.param(
            "no-such-codec", _UNENCODABLE, "caf\\u00e9 \\u4e2d \\ud83d\\ude00", id="unknown"
        ),
        # A codec that cannot encode an ASCII character: cp864 has no byte for '%'.
        pytest.param("cp864", "50% done", "50\\u0025 done", id="cp864-ascii"),
        # A codec that is not a text encoding, and a name codecs.lookup refuses, read as ASCII.
        pytest.param("base64", _UNENCODABLE, "caf\\u00e9 \\u4e2d \\ud83d\\ude00", id="base64"),
        pytest.param("a\x00b", _UNENCODABLE, "caf\\u00e9 \\u4e2d \\ud83d\\ude00", id="nul-name"),
        # Spelled as the log spells one, the backslash doubled, so a strict JSON decoder reads it.
        pytest.param("utf-8", "a\udcffb", "a\\\\udcffb", id="lone-surrogate"),
    ],
)
def test_the_escape_reads_the_stream_encoding(
    encoding: str | None, text: str, expected: str
) -> None:
    assert logging_guard._encodable(text, encoding) == expected


def test_an_owed_stage2_event_is_fired_once_per_failure_not_once_per_thread() -> None:
    # Two failures racing on a break that owes its event: the first takes the debt under the lock,
    # so the second, arriving while the first is still firing, fires nothing. The responder here
    # records that second failure itself, which is that interleaving made deterministic.
    # NEGATIVE CONTROL: on fd09ca1394 the debt was cleared only after the fire returned, so the
    # nested failure fired the event a second time.
    guard = LogWriteGuard()
    guard.register("file")
    guard.record_unwritable("file", reason="disk gone")  # no responder: owed
    events: list[LogSinkEvent] = []
    nested: list[bool] = []
    ready: list[bool] = []

    def responder(event: LogSinkEvent) -> bool:
        # Dropped until ready, as a runner with no open loop drops it, so the event set_escalation
        # fires stays owed and the next failure is what fires it.
        if not ready:
            return False
        events.append(event)
        if not nested:
            nested.append(True)
            guard.record_unwritable("file", reason="disk still gone")
        return True

    guard.set_escalation(responder)
    ready.append(True)
    guard.record_unwritable("file", reason="disk still gone")

    assert len(events) == 1
    guard.record_unwritable("file", reason="answered now, so nothing more")
    assert len(events) == 1


def test_a_stage2_event_the_responder_dropped_is_fired_again() -> None:
    # The responder drops the stage-2 event, as the runner's does with no open loop. The break's
    # next failure fires it again, and once one is delivered the failures after it fire nothing.
    # NEGATIVE CONTROL: on 0a71e8b23f a wired responder counted as delivered, so the second
    # failure fired nothing and the only stop request was the dropped one.
    guard = LogWriteGuard()
    guard.register("file")
    delivering: list[bool] = []
    stage2: list[LogSinkEvent] = []

    def responder(event: LogSinkEvent) -> bool:
        stage2.append(event)
        return bool(delivering)

    guard.set_escalation(responder)
    guard.record_unwritable("file", reason="disk gone")
    delivering.append(True)
    guard.record_unwritable("file", reason="disk still gone")
    guard.record_unwritable("file", reason="answered now, so nothing more")

    assert [(e.reason, e.stop_requested) for e in stage2] == [
        ("disk gone", True),
        ("disk still gone", True),
    ]


def test_a_stage2_event_whose_responder_raised_is_fired_again(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A responder that raised did not take the event, so the break owes it, as for a drop.
    # NEGATIVE CONTROL: on ce55b5324d a raise counted as delivered, so the second failure fired
    # nothing and the only stop request was the one the responder raised on.
    guard = LogWriteGuard()
    guard.register("file")
    raising: list[bool] = [True]
    stage2: list[LogSinkEvent] = []

    def responder(event: LogSinkEvent) -> bool:
        stage2.append(event)
        if raising:
            raise RuntimeError("responder broke")
        return True

    guard.set_escalation(responder)
    guard.record_unwritable("file", reason="disk gone")
    raising.clear()
    guard.record_unwritable("file", reason="disk still gone")
    guard.record_unwritable("file", reason="answered now, so nothing more")

    assert [(e.reason, e.stop_requested) for e in stage2] == [
        ("disk gone", True),
        ("disk still gone", True),
    ]
    assert "log-sink escalation for file failed" in capsys.readouterr().err


def test_a_responder_that_keeps_raising_writes_one_stderr_line_per_break(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The owed event is fired again on every later failure, but the line saying the responder
    # raised is written once per break, as main wrote it. A new break says it again.
    # NEGATIVE CONTROL: on c4167a6e38 every failed record wrote the line.
    guard = LogWriteGuard()
    guard.register("file")
    calls: list[LogSinkEvent] = []

    def responder(event: LogSinkEvent) -> bool:
        calls.append(event)
        raise RuntimeError("responder broke")

    guard.set_escalation(responder)
    for n in range(5):
        guard.record_unwritable("file", reason=f"disk gone {n}")
    assert len(calls) == 5  # the owed event is still fired on every failure
    assert capsys.readouterr().err.count("log-sink escalation for file failed") == 1

    guard.record_healthy("file")
    guard.record_unwritable("file", reason="a second break")
    guard.record_unwritable("file", reason="still the second break")
    assert capsys.readouterr().err.count("log-sink escalation for file failed") == 1

    def other_responder(event: LogSinkEvent) -> bool:
        raise ValueError("the new responder broke too")

    # A new responder's failure in the same break is said too.
    guard.set_escalation(other_responder)
    assert capsys.readouterr().err.count("log-sink escalation for file failed") == 1


async def test_the_runners_responder_reports_an_event_it_dropped(store: MessageStore) -> None:
    # The guard learns of a drop only from the responder's return. NEGATIVE CONTROL: on
    # 0a71e8b23f it returned None in every case, which the guard read as delivered.
    runner, _source = _graph(store, _RecordingSink())
    event = LogSinkEvent(sink="file", stage="rolled", reason="lock")
    assert runner._on_log_sink_event(event) is False  # not started: no loop
    closed = asyncio.new_event_loop()
    closed.close()
    runner._loop = closed
    assert runner._on_log_sink_event(event) is False
    runner._loop = asyncio.get_running_loop()
    assert runner._on_log_sink_event(event) is True
    for _ in range(3):
        await asyncio.sleep(0)  # let the scheduled stage-1 response run


def test_wiring_a_responder_fires_an_owed_stage2_event() -> None:
    # A break that failed stage 2 before any responder was wired owes its event. Wiring one fires
    # it at once, with the stop request, rather than waiting for the sink's next failure, which may
    # never come. A sink that healed meanwhile owes nothing.
    # NEGATIVE CONTROL: on 0a71e8b23f set_escalation fired nothing.
    guard = LogWriteGuard()
    guard.register("file")
    guard.register("stdout")
    guard.record_unwritable("stdout", reason="pipe closed")
    guard.record_healthy("stdout")
    guard.record_unwritable("file", reason="disk gone")
    guard.record_unwritable("stdout", reason="pipe closed again")
    guard.record_healthy("stdout")
    events: list[LogSinkEvent] = []

    guard.set_escalation(events.append)

    assert [(e.sink, e.stage, e.stop_requested) for e in events] == [("file", "unwritable", False)]
    assert "disk gone" in events[0].reason
    guard.record_unwritable("file", reason="still gone")
    assert len(events) == 1


def test_wiring_a_responder_fires_the_owed_stop_when_every_sink_is_down() -> None:
    # NEGATIVE CONTROL: on 0a71e8b23f set_escalation fired nothing.
    guard = LogWriteGuard()
    guard.register("file")
    guard.record_unwritable("file", reason="disk gone")
    events: list[LogSinkEvent] = []

    guard.set_escalation(events.append)

    assert [(e.sink, e.stage, e.reason, e.stop_requested) for e in events] == [
        ("file", "unwritable", "disk gone", True)
    ]


def test_revalidate_never_answers_true_while_a_latch_set_during_its_probe_holds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The sink tripped the bound, so it is unwritable and latched. While revalidate's probe runs,
    # another thread records a roll in a fresh window of the bound: its own state reads ``rolled``,
    # and the latch still holds it, so /status and can_log() read it unwritable. revalidate must
    # answer as they do.
    # NEGATIVE CONTROL: on 0a71e8b23f revalidate read the own state alone and answered True while
    # can_log() answered False.
    clock = _FakeClock()
    holder: list[LogWriteGuard] = []

    def probe_while_it_heals() -> None:
        _at(clock, 61)
        holder[0].record_rollover("file", reason="lock", rolled_aside=None)

    guard, _events = _guard_on(clock, monkeypatch, probe=probe_while_it_heals)
    holder.append(guard)
    _roll(guard, clock, *range(_MAX_ROLLS_PER_WINDOW + 1))
    assert _own_state(guard, "file") == "unwritable"

    answer = guard.revalidate()

    assert _own_state(guard, "file") == "rolled"
    assert [s.state for s in guard.status()] == ["unwritable"]
    assert answer is False
    assert answer is guard.can_log()


def test_a_type_name_that_cannot_be_rendered_is_counted_and_said(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # NEGATIVE CONTROL: on 0a71e8b23f the fault was swallowed and stderr stayed empty.
    from messagefoundry import logging_guard

    def broken_ascii(value: object) -> str:
        raise RuntimeError("cannot render")

    handler = GuardedStreamHandler(io.StringIO(), guard=LogWriteGuard())
    monkeypatch.setattr(logging_guard, "ascii", broken_ascii, raising=False)
    capsys.readouterr()

    assert handler._type_name(ValueError("x")) == "<unnameable>"
    monkeypatch.undo()
    handler.close()

    err = capsys.readouterr().err
    assert f"{logging_guard._TYPE_UNNAMEABLE_FAULT} (x1)" in err
    assert "cannot render" not in err


# --- stage 2: STOP -----------------------------------------------------------


def test_stage2_fires_only_when_the_replacement_is_also_unwritable(tmp_path: Path) -> None:
    # The whole point of the two-stage split: this is the SAME initial failure as the stage-1 test,
    # and it escalates only because the replacement cannot be written either.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = _file_handler(log_dir / "app.log", guard)
    handler.emit(_record("before the break"))

    _break_the_open_handle(handler)
    _replace_directory_with_a_file(log_dir)
    handler.emit(_record("after the break"))

    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].stop_requested is True  # the default policy asks for the fail-closed stop
    assert "the replacement failed too" in events[0].reason
    assert guard.status()[0].state == "unwritable"


def test_stage2_escalation_is_latched_to_one_page_per_break(tmp_path: Path) -> None:
    # A broken disk emits a log line per message; without the latch that is one page per message.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = _file_handler(log_dir / "app.log", guard)
    _break_the_open_handle(handler)
    _replace_directory_with_a_file(log_dir)

    for i in range(10):
        handler.emit(_record("line %d", i))

    assert len(events) == 1


def test_continue_policy_reports_the_same_failure_without_asking_for_a_stop(tmp_path: Path) -> None:
    # The documented opt-out, driven by the IDENTICAL genuine failure: still detected, still alerted,
    # simply not asked to stop.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard(stop_on_unwritable=False)
    guard.set_escalation(events.append)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = _file_handler(log_dir / "app.log", guard)
    _break_the_open_handle(handler)
    _replace_directory_with_a_file(log_dir)
    handler.emit(_record("after the break"))

    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].stop_requested is False


# --- PHI on the error path ---------------------------------------------------

PHI_TOKEN = "DOE^JANE^Q^^^^L"


def test_the_stdlib_handler_this_guard_replaces_does_write_record_content_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # RED FIRST, in the "prove the instrument can see it" direction. logging.Handler.handleError
    # writes 'Message: %r' / 'Arguments: %s' straight to stderr, BELOW the handler's filter chain.
    # Without this test, the assertion in the next one could pass because the token never reaches
    # stderr at all — this proves stderr is exactly where such a leak WOULD land.
    #
    # PIN raiseExceptions=True, and the pin is the whole reason this test is trustworthy. THIS SUITE
    # sets it to False for the entire session (tests/conftest.py
    # `_tolerate_logging_on_closed_capture_streams`, a session-scoped autouse fixture), under which the
    # stdlib handleError is a NO-OP and this assertion could never pass — measured: it failed here
    # exactly that way. Reading the ambient value would have made the leak-detector look broken; the
    # honest reading is that a control asserting what a mechanism DOES must pin the setting that
    # enables the mechanism, or it is measuring the fixture rather than the stdlib.
    monkeypatch.setattr(logging, "raiseExceptions", True)
    unguarded = logging.FileHandler(tmp_path / "plain.log", encoding="utf-8")
    unguarded.setFormatter(logging.Formatter("%(message)s"))
    assert unguarded.stream is not None
    unguarded.stream.close()
    unguarded.emit(_record("patient %s admitted", PHI_TOKEN))

    assert PHI_TOKEN in capsys.readouterr().err


def test_the_guard_writes_no_record_content_to_the_last_resort_channel(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The guarded sink's stage-2 path must name the SINK and the CAUSE and nothing from the record.
    guard = LogWriteGuard()
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = _file_handler(log_dir / "app.log", guard)
    _break_the_open_handle(handler)
    _replace_directory_with_a_file(log_dir)
    handler.emit(_record("patient %s admitted", PHI_TOKEN))

    captured = capsys.readouterr().err
    assert PHI_TOKEN not in captured
    assert "admitted" not in captured
    assert "IS UNWRITABLE" in captured  # the operator still learns the sink is down


def test_stage1_rewrites_the_failed_record_through_the_handlers_filter_chain(
    tmp_path: Path,
) -> None:
    # The re-write on the stage-1 path goes through self.format on a record the handler's filters
    # already mutated in place, so the rolled-to file carries the REDACTED rendering — the same text
    # the sink would have written had it not failed, never the raw one.
    from messagefoundry.logging_setup import RedactionFilter

    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    handler.addFilter(RedactionFilter())
    _break_the_open_handle(handler)
    handler.handle(_record("received %s", RAW))

    rolled_to = log_path.read_text(encoding="utf-8")
    assert "DOE^JANE" not in rolled_to
    assert guard.status()[0].state == "rolled"


# --- hostile ambient environment --------------------------------------------


@pytest.mark.parametrize("raise_exceptions", [False, True])
def test_the_guard_fires_with_logging_raiseexceptions_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raise_exceptions: bool
) -> None:
    # AMBIENT PIN. logging.raiseExceptions is a process-global that any library (or a deployment
    # convention) can flip to False, and the stdlib handleError is a NO-OP when it is. Our override
    # deliberately does not consult it, so the two-stage control cannot be silently disabled by an
    # ambient setting we do not own. Run the whole stage-1 path under the hostile value.
    #
    # PARAMETRIZED OVER BOTH VALUES, because this suite's own session fixture sets it to False for
    # every test in this file: pinning only False would re-assert the ambient value and never
    # exercise the default True at all. "The guard is indifferent to this flag" is a claim about
    # both settings, so both are measured.
    monkeypatch.setattr(logging, "raiseExceptions", raise_exceptions)
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    handler = _file_handler(tmp_path / "app.log", guard)
    handler.emit(_record("before"))
    _break_the_open_handle(handler)
    handler.emit(_record("after"))

    assert [e.stage for e in events] == ["rolled"]
    assert "after" in (tmp_path / "app.log").read_text(encoding="utf-8")


def test_the_pin_is_load_bearing_the_stdlib_handler_goes_silent_under_the_same_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # …and the pin above is load-bearing rather than decorative: the handler it replaces reports
    # NOTHING AT ALL under the same ambient value. That is the failure mode the guard removes.
    # The monkeypatch is deliberately explicit even though this suite's session fixture already
    # sets False — a control must state the value it is asserting under, not inherit it.
    monkeypatch.setattr(logging, "raiseExceptions", False)
    unguarded = logging.FileHandler(tmp_path / "plain.log", encoding="utf-8")
    unguarded.setFormatter(logging.Formatter("%(message)s"))
    assert unguarded.stream is not None
    unguarded.stream.close()
    unguarded.emit(_record("dropped without a trace"))

    assert capsys.readouterr().err == ""


def test_stdout_sink_is_guarded_and_reports_when_the_stream_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The default engine sink is stdout, whose file the engine does NOT own (NSSM does). There is
    # nothing to rename, so the roll RE-RESOLVES ``sys.stdout`` — and a genuinely dead stdout, with
    # nothing live to rebind to, still reaches stage 2 rather than vanishing.
    #
    # sys.stdout is PINNED to the dead stream on purpose. Without the pin this test passed for the
    # wrong reason: the handler could never heal because it re-attempted the same closed object, so
    # "stage 2 fires" was true of every stdout failure including the recoverable ones. That is the
    # hair trigger measured in the full suite (see the swapped-stream test below); the pin is what
    # makes this assert the UNRECOVERABLE case it names.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    stream = io.StringIO()
    handler = GuardedStreamHandler(stream, guard=guard, sink="stdout")
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.emit(_record("healthy"))
    assert stream.getvalue() == "healthy\n"

    monkeypatch.setattr("sys.stdout", stream)
    stream.close()
    handler.emit(_record("after the break"))
    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].sink == "stdout"
    assert events[0].stop_requested is True  # the only sink, and it is gone


# --- configure_logging wiring ------------------------------------------------


# configure_logging replaces the ROOT handlers and publishes a process-wide guard. The autouse
# ``_restore_process_logging`` in tests/conftest.py restores both after every test. This module used
# to define a fixture of the same name, which REPLACED the conftest one here (BACKLOG #2093).


def test_configure_logging_installs_a_guarded_file_sink_beside_stdout(tmp_path: Path) -> None:
    path = tmp_path / "engine.log"
    configure_logging("INFO", log_file=LogFile(path=str(path)))
    logging.getLogger("t").info("a line the engine wrote")

    assert "a line the engine wrote" in path.read_text(encoding="utf-8")
    guard = active_guard()
    assert guard is not None
    assert sorted(s.sink for s in guard.status()) == ["file", "stdout"]
    assert all(s.state == "healthy" for s in guard.status())


def test_configure_logging_refuses_a_log_file_it_cannot_open(tmp_path: Path) -> None:
    # FAIL CLOSED AT CONFIGURATION TIME, on a genuinely impossible path (the parent is a file).
    # Starting an engine that cannot log is the silent blindness #122 exists to end.
    parent = tmp_path / "not-a-dir"
    parent.write_text("regular file", encoding="utf-8")
    with pytest.raises(OSError):
        configure_logging("INFO", log_file=LogFile(path=str(parent / "engine.log")))


def test_configure_logging_threads_the_stop_policy_onto_the_guard() -> None:
    configure_logging("INFO", stop_on_write_failure=False)
    guard = active_guard()
    assert guard is not None and guard.stop_on_unwritable is False


# --- settings: one file, one rotation owner ----------------------------------


def test_settings_refuse_an_engine_log_file_inside_the_supervisor_rotation_dir(
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match="rotates"):
        LoggingSettings(log_dir=str(tmp_path), file=str(tmp_path / "engine.log"))


def test_settings_accept_an_engine_log_file_outside_the_supervisor_rotation_dir(
    tmp_path: Path,
) -> None:
    supervisor = tmp_path / "nssm"
    supervisor.mkdir()
    settings = LoggingSettings(log_dir=str(supervisor), file=str(tmp_path / "engine.log"))
    assert settings.on_write_failure is LogWriteFailurePolicy.STOP  # fail-closed by default


def test_settings_refuse_the_legacy_planned_rotation_key_names(tmp_path: Path) -> None:
    # `[logging]` is pydantic extra="ignore", and CONFIGURATION.md carried `max_bytes`/`backups` as
    # accepted-but-ignored planned keys. Silently ignoring them now that the sink is REAL would give
    # an operator the 50 MB / 5-backup defaults while their file said otherwise — a control that
    # reports success while doing something else. Refuse, naming the real keys.
    with pytest.raises(ValueError, match="file_max_bytes"):
        LoggingSettings.model_validate({"file": str(tmp_path / "engine.log"), "max_bytes": 1000})
    with pytest.raises(ValueError, match="file_backup_count"):
        LoggingSettings.model_validate({"file": str(tmp_path / "engine.log"), "backups": 2})


@pytest.mark.parametrize(
    ("env_var", "names"),
    [("MEFOR_LOGGING_MAX_BYTES", "file_max_bytes"), ("MEFOR_LOGGING_BACKUPS", "file_backup_count")],
)
def test_the_legacy_rotation_key_is_refused_from_env_where_the_file_gate_does_not_reach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_var: str, names: str
) -> None:
    # WHICH LAYER REFUSES DEPENDS ON WHERE THE KEY CAME FROM, and the model validator above is not
    # the one a file reaches. `_reject_unknown_file_keys` refuses an unrecognized key in the TOML
    # before any model is built, so a FILE carrying either spelling stops there. The env layer is
    # different: its own unknown-key refusal (vault BACKLOG #2600) spares these two spellings by
    # name, so the model validator is still the layer that refuses them from env.
    #
    # These two spellings are the exception, and that is the whole point of keeping the model
    # validator once the loader gained a generic refusal. Without this test the docstring's claim
    # about the env layer is unpinned prose, and the validator looks like dead weight next to the
    # loader — which is exactly how a second line of defence gets deleted as redundant.
    config = tmp_path / "messagefoundry.toml"
    config.write_text('[logging]\nlevel = "INFO"\n', encoding="utf-8")
    monkeypatch.setenv(env_var, "7")
    with pytest.raises(ValidationError, match=names):
        load_settings(config_path=config)


def test_the_legacy_rotation_key_is_refused_in_the_file_by_the_loader(tmp_path: Path) -> None:
    # The other half of the pair, so the docs cannot go stale in either direction. A file spelling is
    # refused by the LOADER, not by the model validator, and the message an operator actually reads
    # is the loader's. Pinned as a pair with the env test so a future loader change that swallowed
    # one of these lands here rather than in a deployment.
    config = tmp_path / "messagefoundry.toml"
    for legacy in ("max_bytes", "backups"):
        config.write_text(f"[logging]\n{legacy} = 7\n", encoding="utf-8")
        with pytest.raises(ValueError, match=f"unrecognized config key.*{legacy}"):
            load_settings(config_path=config)


# --- the engine response: stop this process's connections, and say why -------


class _RecordingSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stopped: list[tuple[str, str]] = []
        self.log_failures: list[tuple[str, str, str, int | None]] = []

    def connection_stopped(self, name: str, *, detail: str) -> None:
        self.stopped.append((name, detail))

    def log_write_failed(
        self, name: str, *, stage: str, reason: str, stopped: int | None = None
    ) -> None:
        self.log_failures.append((name, stage, reason, stopped))


class _StubSource:
    def __init__(self) -> None:
        self.stopped = False

    async def stop(self) -> None:
        self.stopped = True


def _graph(store: MessageStore, sink: _RecordingSink) -> tuple[RegistryRunner, _StubSource]:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            INBOUND,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    reg.add_router("r", lambda m: [])
    reg.add_outbound(
        OutboundConnection(OUTBOUND, ConnectionSpec(ConnectorType.MLLP, {"host": "h", "port": 1}))
    )
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    source = _StubSource()
    runner._sources[INBOUND] = source  # type: ignore[assignment]
    return runner, source


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "guard.db")
    yield s
    await s.close()


async def test_unwritable_log_stops_intake_and_delivery_and_names_the_cause(
    store: MessageStore,
) -> None:
    sink = _RecordingSink()
    runner, source = _graph(store, sink)

    await runner._respond_to_log_sink_event(
        LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=True)
    )

    assert source.stopped is True  # intake halted — nothing new is accepted that cannot be logged
    assert (
        OUTBOUND in runner._outbound_paused
    )  # delivery paused, queue RETAINED (not dead-lettered)
    # The WHY, on the channel that does not depend on the broken log.
    assert sink.log_failures == [("file", "unwritable", "disk full", 2)]
    # …and the per-connection stop the operator's existing machinery already understands (ADR 0014),
    # now actually DRIVEN by a log-write failure and carrying the cause.
    assert sorted(name for name, _ in sink.stopped) == [INBOUND, OUTBOUND]
    assert all("application log sink 'file' is unwritable" in d for _, d in sink.stopped)


async def test_stage1_roll_alerts_but_stops_nothing(store: MessageStore) -> None:
    # THE NEGATIVE CONTROL at the engine level: a transient that healed must not take feeds down.
    sink = _RecordingSink()
    runner, source = _graph(store, sink)

    await runner._respond_to_log_sink_event(
        LogSinkEvent(
            sink="file", stage="rolled", reason="momentary lock", rolled_aside="/x/a.broken"
        )
    )

    assert source.stopped is False
    assert OUTBOUND not in runner._outbound_paused
    assert sink.stopped == []
    assert sink.log_failures == [("file", "rolled", "momentary lock", None)]


async def test_continue_policy_alerts_but_stops_nothing(store: MessageStore) -> None:
    sink = _RecordingSink()
    runner, source = _graph(store, sink)

    await runner._respond_to_log_sink_event(
        LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=False)
    )

    assert source.stopped is False
    assert OUTBOUND not in runner._outbound_paused
    assert sink.stopped == []
    assert sink.log_failures == [("file", "unwritable", "disk full", None)]


async def test_the_halt_is_latched_so_a_second_event_does_not_restop(store: MessageStore) -> None:
    sink = _RecordingSink()
    runner, _source = _graph(store, sink)
    event = LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=True)

    await runner._respond_to_log_sink_event(event)
    await runner._respond_to_log_sink_event(event)

    assert len(sink.log_failures) == 1


async def test_the_escalation_bridges_from_a_worker_thread_onto_the_engine_loop(
    store: MessageStore,
) -> None:
    # The failure surfaces inside logging.Handler.emit, on WHATEVER thread logged — a handler worker
    # thread, a connector thread, the loop itself. The bridge must hand the event to the loop rather
    # than mutate runner state off-loop, and it must not block the thread that was logging.
    sink = _RecordingSink()
    runner, source = _graph(store, sink)
    runner._loop = asyncio.get_running_loop()

    await asyncio.to_thread(
        runner._on_log_sink_event,
        LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=True),
    )
    for _ in range(200):
        if source.stopped:
            break
        await asyncio.sleep(0.01)

    assert source.stopped is True
    assert [f[1] for f in sink.log_failures] == ["unwritable"]


async def test_the_runner_subscribes_at_start_and_unsubscribes_at_stop(store: MessageStore) -> None:
    # Without this the whole control is inert in the shipped engine while every unit test above
    # still passes — the "green signal that means nothing" shape (ADR 0158).
    guard = LogWriteGuard()
    set_active_guard(guard)
    runner = RegistryRunner(
        Registry(), store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    await runner.start()
    try:
        assert guard._escalation == runner._on_log_sink_event
    finally:
        await runner.stop()
    assert guard._escalation is None


async def test_the_store_is_untouched_so_ack_on_receipt_still_holds(store: MessageStore) -> None:
    # ACK-ON-RECEIPT BOUNDARY. A message already durably committed to the ingress stage was ACKed to
    # its sender. The application log and the message STORE are different durable records, and an
    # application-log failure is not a store failure: the row must survive the halt exactly as it was
    # — still pending, still claimable, never dead-lettered and never re-enqueued.
    message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW, now=0.0)
    before = await store.stats()

    sink = _RecordingSink()
    runner, _source = _graph(store, sink)
    await runner._respond_to_log_sink_event(
        LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=True)
    )

    assert await store.stats() == before
    claimed = await store.claim_next_fifo(INBOUND, stage=Stage.INGRESS.value, now=1.0)
    assert claimed is not None and claimed.message_id == message_id


# --- THE END-TO-END CONTROL: does the engine actually REFUSE TO PROCESS? -----
#
# Everything above this line either drives the guard directly or hands the runner a hand-built
# LogSinkEvent. Both are necessary and neither is sufficient: a synthesized event proves the
# RESPONSE, not that a genuinely broken sink ever produces one, and none of it proves the outcome
# the owner's ruling is actually about — "we never want to process stuff if the processing cannot be
# logged". These two tests close that gap as a PAIR, over the whole chain (real unwritable file ->
# real GuardedFileHandler installed by configure_logging -> real guard -> real running
# RegistryRunner -> the pipeline), and the negative control is what makes the positive one mean
# anything: a rig where nothing ever drains would pass the "nothing was processed" assertion for the
# wrong reason.


def _installed_file_sink() -> GuardedFileHandler:
    """The guarded file handler configure_logging just put on the root logger."""
    sinks = [h for h in logging.getLogger().handlers if isinstance(h, GuardedFileHandler)]
    assert len(sinks) == 1, f"expected one guarded file sink, found {len(sinks)}"
    return sinks[0]


def _break_sink_and_replacement(handler: GuardedFileHandler, directory: Path) -> None:
    """Make the sink AND everything it could roll to genuinely unwritable, at the OS.

    Closes the live handle and puts a regular FILE where the log's parent directory belongs, so the
    rename-aside and the fresh open both fail. Deliberately ONE call with no await and no I/O between
    the two steps: a stage-1 roll landing in the gap would open a fresh handle inside the directory
    and make the rmtree fail on Windows, turning a race into a confusing error instead of the
    condition under test."""
    stream = handler.stream
    if stream is not None:
        stream.close()
    shutil.rmtree(directory)
    directory.write_text("not a directory", encoding="utf-8")


def _file_outbound(name: str, directory: Path, *, auto_start: bool) -> OutboundConnection:
    """One FILE outbound writing ``{MSH-10}.hl7`` into ``directory``."""
    return OutboundConnection(
        name,
        ConnectionSpec(
            ConnectorType.FILE, {"directory": str(directory), "filename": "{MSH-10}.hl7"}
        ),
        auto_start=auto_start,
    )


def _e2e_registry(
    outdir: Path,
    *,
    outbound_auto_start: bool = True,
    added_outdir: Path | None = None,
    added_auto_start: bool = True,
) -> Registry:
    """A real graph: MLLP inbound -> router -> handler -> FILE outbound writing into ``outdir``.

    The inbound binds an ephemeral port and is never connected to; every message in these tests is
    put on the ingress stage directly, because the question is what the ROUTER and TRANSFORM workers
    do with a message that is already durably in the store — the listener stopping is the easy half.

    ``outbound_auto_start=False`` engine-PARKS the delivery lane at boot (#115), which is the one
    down state a log-failure halt skips — the lane is already paused, so the halt never reaches it
    and its ``_gate_parked`` marker survives. The default leaves every other caller unchanged.

    ``added_outdir`` declares a SECOND file outbound (``OUTBOUND_ADDED``) and makes the handler fan
    out to both — the lane ADR 0189's door-six test has a later reload add. It is a knob here rather
    than a post-hoc ``reg.handlers[...]`` write in the caller, because that write would bypass
    ``add_handler``'s duplicate guard and its ``handler_accepts`` bookkeeping.
    ``added_auto_start=False`` engine-parks that second lane at boot, so a runner can queue it a
    genuine row without delivering one."""
    reg = Registry()
    reg.add_outbound(_file_outbound(OUTBOUND, outdir, auto_start=outbound_auto_start))
    if added_outdir is not None:
        reg.add_outbound(_file_outbound(OUTBOUND_ADDED, added_outdir, auto_start=added_auto_start))
    reg.add_inbound(
        InboundConnection(
            INBOUND,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    reg.add_router("r", lambda m: ["h"])
    if added_outdir is None:
        reg.add_handler("h", lambda m: Send(OUTBOUND, m))
    else:
        reg.add_handler("h", lambda m: [Send(OUTBOUND, m), Send(OUTBOUND_ADDED, m)])
    return reg


async def _until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    elapsed = 0.0
    while not predicate():
        if elapsed > timeout:
            return False
        await asyncio.sleep(0.02)
        elapsed += 0.02
    return True


async def _until_outbound_row(
    store: MessageStore, message_id: str, timeout: float = 5.0, *, count: int = 1
) -> bool:
    """Wait for the message to reach the OUTBOUND stage — i.e. the router and transform ran.

    ``count`` is the number of rows to wait FOR: the default of 1 is every single-destination caller,
    and a fan-out passes its destination count, because waiting for "any row" would return on the
    first one and race the second."""
    elapsed = 0.0
    while len(await store.outbox_for(message_id)) < count:
        if elapsed > timeout:
            return False
        await asyncio.sleep(0.02)
        elapsed += 0.02
    return True


async def _until_delivery_status(
    store: MessageStore, message_id: str, destination: str, status: str, timeout: float = 5.0
) -> bool:
    """Wait for ONE destination's outbound row to reach ``status`` in the STORE.

    The store is the authority on a delivery, and a written file is not: the connector writes, and the
    row's terminal write commits after it. Anything that must know a delivery has RESOLVED — as
    opposed to merely having produced bytes — has to ask here."""
    elapsed = 0.0
    while True:
        rows = await store.outbox_for(message_id)
        if any(r["destination_name"] == destination and r["status"] == status for r in rows):
            return True
        if elapsed > timeout:
            return False
        await asyncio.sleep(0.02)
        elapsed += 0.02


async def _added_row(store: MessageStore, message_id: str) -> dict[str, object]:
    """The ``OUTBOUND_ADDED`` delivery row, for comparing a WHOLE row across a time window.

    Whole-row equality is deliberate: a claim/reschedule cycle rewrites ``next_attempt_at``,
    ``updated_at`` and ``status``, and naming only the fields we expect to move would let a future
    cycle that moves a different one pass unnoticed."""
    matched = [
        r for r in await store.outbox_for(message_id) if r["destination_name"] == OUTBOUND_ADDED
    ]
    assert len(matched) == 1, f"expected one {OUTBOUND_ADDED} row, found {len(matched)}"
    return matched[0]


async def _until_processed(store: MessageStore, message_id: str, timeout: float = 5.0) -> bool:
    """Wait for the TERMINAL disposition, not for the delivered file.

    The file appearing means the connector wrote it; ``PROCESSED`` means the store finalizer has since
    resolved every stage's rows, and it lands strictly later. Asserting the status right after the
    file appears is a race, and it is one this test hit: measured 'routed' where 'processed' was
    expected, three times out of four, on a rig that had passed on the first run."""
    elapsed = 0.0
    while True:
        msg = await store.get_message(message_id)
        assert msg is not None
        if msg["status"] == MessageStatus.PROCESSED.value:
            break
        if elapsed > timeout:
            return False
        await asyncio.sleep(0.02)
        elapsed += 0.02
    return True


def _kill_every_sink(logdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the process genuinely unable to log ANYWHERE — the condition the halt is actually about.

    BOTH sinks, because a stop is asked for only when no guarded sink can accept a record: a healthy
    stdout beside a dead file means the processing IS still being logged, and halting there would be
    a control resting on a false premise. ``configure_logging`` installs stdout AND the opt-in file,
    so a file-only break is not the condition under test.

    The stdout handler is re-pointed at an already-closed stream rather than having pytest's own
    capture object closed underneath it — killing the sink under test must not also kill the harness
    that reports the result. ``sys.stdout`` is pinned to the same closed object so the stage-1
    re-resolve has nothing live to rebind to."""
    _break_sink_and_replacement(_installed_file_sink(), logdir)
    dead = io.StringIO()
    dead.close()
    for handler in logging.getLogger().handlers:
        if isinstance(handler, GuardedStreamHandler):
            handler.stream = dead
    monkeypatch.setattr("sys.stdout", dead)


def _revive_every_sink(logdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The operator's ACTUAL repair, and the exact inverse of :func:`_kill_every_sink`: give the log
    back a real directory and a live stdout.

    Every recovery test must call this, because "the operator fixed the disk" and "the operator
    restarted and hoped" are different situations with different correct outcomes — and a recovery
    test that skips it is asserting the second while claiming the first. The handlers are left holding
    their DEAD handles on purpose: re-opening them is the guard's job (a repaired directory does not
    un-close a file object), so this also exercises the roll inside the re-validation probe."""
    logdir.unlink()  # the regular FILE _kill_every_sink left where the directory belongs
    logdir.mkdir()
    monkeypatch.setattr("sys.stdout", io.StringIO())


def _e2e_runner(
    store: MessageStore,
    outdir: Path,
    logdir: Path,
    claim_mode: str,
    alert_sink: LoggingAlertSink | None = None,
) -> RegistryRunner:
    # alert_sink is optional because only the refusal tests read the page back; None leaves the
    # runner to build its own, which is what every other caller here wants.
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    return RegistryRunner(
        _e2e_registry(outdir),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        alert_sink=alert_sink,
        egress=EgressSettings(deny_by_default=False),
    )


# BOTH CLAIM MODES, because the halt reaches the internal stages by two DIFFERENT mechanisms and a
# single-mode test would leave one of them unexercised: pooled (the shipped default) pauses each
# stage dispatcher's lane; per_lane returns out of the router/transform worker at its loop-top gate.
# "The engine refuses to process" is a claim about the engine, not about one claim mode.
CLAIM_MODES = ["pooled", "per_lane"]


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_healthy_log_lets_the_engine_process_a_committed_row(
    store: MessageStore, tmp_path: Path, claim_mode: str
) -> None:
    # THE NEGATIVE CONTROL, and it is the load-bearing half of the pair. It proves this rig DOES
    # process a row put on the ingress stage — so when the hostile test asserts the row was NOT
    # processed, that assertion is capable of failing.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: any(outdir.iterdir())), "the healthy engine never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_an_unwritable_log_makes_the_engine_refuse_to_process(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE TEST THAT MATTERS. Same rig, same message, one difference: the application log is
    # GENUINELY unwritable and so is anything the guard could roll to. The owner's ruling — "we never
    # want to process stuff if the processing cannot be logged" — is an ENFORCEMENT claim, so the
    # assertion is about the message, not about a warning: after the halt the committed ingress row
    # must still be sitting there, unrouted and undelivered, rather than quietly flowing through a
    # pipeline with no application log behind it.
    #
    # MEASURED RED before the runner learned to halt its internal stages: the row reached the
    # OUTBOUND stage anyway, because stopping the listener leaves the router and transform workers
    # draining the backlog. Only the outbound pause kept it from being delivered.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"

        # A message durably committed to the ingress stage — the ACK-on-receipt state a sender was
        # already told AA for. The engine must now leave it alone.
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        # Generous next to the control above, which delivers in well under this at poll_interval 0.02.
        await asyncio.sleep(1.0)

        assert list(outdir.iterdir()) == []  # nothing was delivered
        assert await store.outbox_for(message_id) == []  # nothing even reached the outbound stage
        # RECEIVED, not ROUTED/FILTERED/UNROUTED/PROCESSED: the router never ran on it.
        fetched = await store.get_message(message_id)
        assert fetched is not None
        assert fetched["status"] == MessageStatus.RECEIVED.value
        # …and the row is intact and PENDING with no attempt spent, so fixing the disk and restarting
        # drains it. Read rather than claimed, so the read cannot itself move the row.
        assert await _until_ingress_pending(store, message_id), "the ingress row is not pending"
    finally:
        await runner.stop()


async def _until_ingress_pending(
    store: MessageStore, message_id: str, timeout: float = 5.0
) -> bool:
    """Whether ``message_id``'s ingress row reads PENDING with no attempt spent within the window.
    A window rather than one read: a lane mid-episode when the halt latched may hold the row
    INFLIGHT until its claimed prefix is handed back (BACKLOG #5704)."""

    async def pending() -> bool:
        async with store._read() as db:
            cur = await db.execute(
                "SELECT status, attempts FROM queue WHERE message_id=? AND stage=?",
                (message_id, Stage.INGRESS.value),
            )
            rows = list(await cur.fetchall())
        assert len(rows) == 1, f"expected one ingress row, found {len(rows)}"
        if rows[0]["status"] != "pending":
            return False  # held by a claim the gate is about to hand back
        assert rows[0]["attempts"] == 0, "the claim gate spent an attempt"
        return True

    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if await pending():
            return True
        await asyncio.sleep(0.02)
    return False


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_restarting_the_connections_re_arms_processing_after_the_halt(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE RECOVERY HALF, and it is not optional: a fail-closed halt whose re-arm is broken is an
    # engine that stays deaf after the disk is fixed, and nothing above would notice. The ADR promises
    # "fix the disk, restart, and the backlog drains" — this is that sentence, measured. It also
    # covers the ordering trap in _start_inbound_unsafe: resume BEFORE the worker respawn, or the
    # respawned worker hits its own gate and exits while the restart reports success.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        await asyncio.sleep(0.3)
        assert await store.outbox_for(message_id) == []  # still halted

        _revive_every_sink(logdir, monkeypatch)  # the operator actually fixes the disk
        await runner.restart_inbound(INBOUND)  # …and only THEN restarts
        await runner.start_outbound(OUTBOUND)

        assert await _until(lambda: any(outdir.iterdir())), (
            "the backlog never drained after the restart"
        )
        assert await _until_processed(store, message_id), "drained but never finalized"
        assert INBOUND not in runner._log_halted
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_restart_is_refused_while_the_log_is_still_unwritable(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE OTHER HALF OF THE ENFORCEMENT, and it was a MEASURED hole rather than a hypothetical: the
    # halt fired correctly, and then `restart_inbound` + `start_outbound` re-armed the entire pipeline
    # while the guard's own state still read {'file': 'unwritable', 'stdout': 'unwritable'}. The
    # message went to PROCESSED with no application log behind it, in BOTH claim modes. Worse, it was
    # unrecoverable-by-design: `_log_write_stopped` and the guard's per-sink `already_down` latch are
    # both one-shot, so after that first restart NOTHING could ever fail-closed again in that process.
    #
    # A fail-closed control that any restart disarms is a control with an off switch. The recovery
    # tests above pass because they REPAIR the log first; this one proves the repair is what earns the
    # re-arm, rather than the restart command by itself.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"

        # The operator restarts WITHOUT fixing anything. Deliberately no _revive_every_sink.
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)

        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        await asyncio.sleep(1.0)  # generous: the repaired path drains far inside this

        assert INBOUND in runner._log_halted  # the re-arm was refused, not silently granted
        assert INBOUND not in runner._sources  # …and intake did not come back either
        assert list(outdir.iterdir()) == []
        assert await store.outbox_for(message_id) == []
        fetched = await store.get_message(message_id)
        assert fetched is not None
        assert fetched["status"] == MessageStatus.RECEIVED.value

        # The refusal is not permanent — it is conditioned on the log, so the SAME restart works once
        # the disk is fixed. Without this the test would also pass against an engine that simply never
        # restarts anything, which is the wrong control for the right reason.
        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert await _until(lambda: any(outdir.iterdir())), "the repaired engine never drained"
        assert await _until_processed(store, message_id), "drained but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_restart_outbound_is_refused_while_the_log_is_still_unwritable(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE SECOND DOOR INTO DELIVERY, and the one that had no gate. The test above drives
    # `restart_inbound` + `start_outbound`; nothing covered `restart_outbound`, which reached
    # `_start_outbound_unsafe` straight through. `RegistryRunner._outbound_start_permitted` carries
    # what that would have cost and why this door is reachable with no operator at all.
    #
    # QUEUED WORK IS THE SUBJECT, not scenery. The lane is paused while the log is still healthy and
    # a message is driven onto the outbound stage BEFORE the halt, so a real delivery is sitting
    # there when the restart arrives. On an empty lane "no file was written" cannot tell a working
    # gate from a lane that had nothing to deliver.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    sink = _RecordingSink()
    runner = _e2e_runner(store, outdir, logdir, claim_mode, alert_sink=sink)
    await runner.start()
    try:
        await runner.stop_outbound(OUTBOUND)
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id), "never reached the outbound stage"
        assert list(outdir.iterdir()) == []  # paused: routed and transformed, but not shipped

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"

        # The restart arrives with NOTHING repaired. Deliberately no _revive_every_sink.
        await runner.restart_outbound(OUTBOUND)
        await asyncio.sleep(1.0)  # generous: the repaired lane below ships far inside this

        assert list(outdir.iterdir()) == []  # the queued row was NOT delivered
        assert OUTBOUND in runner._outbound_paused  # …and the lane was left PAUSED, not resumed
        assert runner._log_write_stopped  # the halt is still latched — a restart must not disarm it
        # …and its delivery row is retained PENDING, not dead-lettered by the refusal.
        assert len(await store.outbox_for(message_id)) == 1
        # The refusal PAGED rather than passing silently. `stopped=0` is the refusal's own signature:
        # the halt itself reports how many connections it stopped, which is non-zero here.
        assert [f for f in sink.log_failures if f[3] == 0 and OUTBOUND in f[2]], (
            f"the refusal never paged: {sink.log_failures}"
        )

        # THE OTHER HALF, and it is required: a refusal-only test also passes against a lane that is
        # permanently broken, which is the wrong engine for the right reason. The REPAIR is what earns
        # the restart, so the same call must now deliver the same row.
        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_outbound(OUTBOUND)
        # The delivered file IS the un-pause, so no separate _outbound_paused assertion here — unlike
        # the refusal half above, where "nothing delivered" and "left paused" are different outcomes
        # (an un-paused lane could merely be slow).
        assert await _until(lambda: any(outdir.iterdir())), "the repaired lane never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
    finally:
        await runner.stop()


def test_revalidate_reports_a_process_that_still_cannot_log(tmp_path: Path) -> None:
    # The guard-level unit behind the refusal above. `unwritable` is set only by a failed write and
    # nothing clears it, so a cached read cannot tell "fixed" from "still broken" — revalidate answers
    # by WRITING. Both directions, because a revalidate that always said False would pass the refusal
    # test for the wrong reason.
    logdir = tmp_path / "logs"
    logdir.mkdir()
    guard = LogWriteGuard()
    handler = _file_handler(logdir / "engine.log", guard)
    _break_the_open_handle(handler)
    _replace_directory_with_a_file(logdir)
    handler.emit(_record("first write after the break"))
    assert [s.state for s in guard.status()] == ["unwritable"]

    assert guard.revalidate() is False  # still broken: the probe write cannot land
    assert guard.can_log() is False

    logdir.unlink()
    logdir.mkdir()
    assert guard.revalidate() is True  # repaired: the probe rolled to a fresh file and wrote
    assert guard.can_log() is True
    assert [s.state for s in guard.status()] == ["healthy"]
    # The latch is genuinely cleared, so a LATER break pages again instead of being swallowed.
    events: list[LogSinkEvent] = []
    guard.set_escalation(events.append)
    _break_the_open_handle(handler)
    _replace_directory_with_a_file(logdir)
    handler.emit(_record("a second, independent break"))
    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].stop_requested is True


# --- the two observability channels the ADR leans on, each pinned ------------


def test_the_alert_type_is_operator_rule_targetable() -> None:
    # ADR 0162 §5 claims an operator can route "the engine went deaf" APART from one stalled lane.
    # That claim is only true if `log_write_failed` is in settings._ALERT_EVENT_TYPES — a name added
    # to alert_sinks but omitted there is silently un-targetable (AlertRule rejects it), which is
    # precisely the defect ALERT-12 records for lane_stuck.
    from messagefoundry.config.settings import AlertRule, AlertSeverity
    from messagefoundry.pipeline.alert_sinks import AlertRuleSet

    rules = AlertRuleSet(
        [AlertRule(event_type="log_write_failed", severity=AlertSeverity.CRITICAL)]
    )
    assert rules.decide({"type": "log_write_failed", "connection": "file"}).severity == "critical"
    # …and a different event still falls through to the default, so the rule is targeted, not global.
    assert rules.decide({"type": "connection_stopped", "connection": "IB_X"}).severity == "warning"


def test_status_reports_per_sink_health_from_process_memory(tmp_path: Path) -> None:
    # The THIRD channel, and the ADR's reason for having it: a log line about a broken log sink may
    # never land and an engine with no notifier configured pages nobody, but /status answers from
    # process memory. So it must report the break WITHOUT touching the filesystem it is reporting on.
    from messagefoundry.api.app import _log_sink_health

    logdir = tmp_path / "logs"
    logdir.mkdir()
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    assert {s.sink: s.state for s in _log_sink_health()} == {"stdout": "healthy", "file": "healthy"}

    _break_sink_and_replacement(_installed_file_sink(), logdir)
    logging.getLogger("t").warning("a record this engine cannot write anywhere")

    reported = {s.sink: s for s in _log_sink_health()}
    assert reported["file"].state == "unwritable"
    assert reported["stdout"].state == "healthy"  # the break is per-sink, not global
    # Metadata only — a scrubbed reason and a timestamp, never a line of the log.
    assert reported["file"].last_event and reported["file"].last_event_at
    assert "a record this engine cannot write anywhere" not in (reported["file"].last_event or "")


def test_a_second_responder_taking_the_slot_is_announced(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The escalation seam holds ONE responder. A second RegistryRunner in the same process takes the
    # slot and the first engine is silently unguarded from then on — a fail-closed control that
    # disappears with every assertion in this file still green. One process runs one engine, so this
    # is not made an error; it is made AUDIBLE, which is the difference between a known limit and a
    # silent one.
    guard = LogWriteGuard()
    guard.set_escalation(lambda event: None)
    capsys.readouterr()  # discard anything from the first wiring
    guard.set_escalation(lambda event: None)

    assert "no longer guarded" in capsys.readouterr().err


def test_re_wiring_the_same_responder_is_silent(capsys: pytest.CaptureFixture[str]) -> None:
    # …and the negative control, because a warning that fires on the ordinary case gets ignored:
    # re-installing the SAME callback (a restart re-subscribing) displaces nobody and says nothing.
    def responder(event: LogSinkEvent) -> None:
        return None

    guard = LogWriteGuard()
    guard.set_escalation(responder)
    capsys.readouterr()
    guard.set_escalation(responder)
    guard.set_escalation(None)

    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_re_arms_exactly_the_inbounds_it_re_binds(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # MEASURED, because the reload path was read two ways before it was run. reload() quiesces every
    # source and then calls _start_inbound_unsafe for each inbound the new graph re-binds — which is
    # where the re-arm lives — so a reload DOES resume the inbounds it re-binds, and leaves the ones
    # it declines to bind (deployed=False / auto_start=False+not-previously-listening / DR-filtered)
    # halted. Both halves matter: "a reload fixes it" and "a reload fixes nothing" are each half
    # right, and shipping either sentence alone would send an operator the wrong way during an
    # incident.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        await asyncio.sleep(0.3)
        assert await store.outbox_for(message_id) == []  # still halted

        _revive_every_sink(logdir, monkeypatch)  # a reload re-arms only once the log works again
        await runner.reload(_e2e_registry(outdir))

        assert INBOUND not in runner._log_halted  # re-bound, therefore re-armed
        # …and it re-armed the STAGES, not just the flag: the row moves again. The OUTBOUND pause is
        # operator-owned and a reload must NOT resume it (#115/#233), so the row reaches the outbound
        # stage and waits there — the honest reach of a reload, and why the docs still say restart.
        assert await _until_outbound_row(store, message_id), "the reload re-armed nothing"
        assert list(outdir.iterdir()) == []  # …but delivery is still paused
        await runner.start_outbound(OUTBOUND)
        assert await _until(lambda: any(outdir.iterdir())), "never drained after reload + resume"
        assert await _until_processed(store, message_id), "drained but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_runner_started_into_a_dead_log_comes_up_halted(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE RE-ARM PATH THAT WAS NOT GATED, and it was found by execution rather than review. Every
    # OTHER door back into processing asks `_log_recovery_ok` first — `restart_inbound`,
    # `start_outbound`, a reload's `_start_inbound_unsafe`. `RegistryRunner.start` did not: it cleared
    # `_log_write_stopped` and `_log_halted` unconditionally, on the reasoning that a fresh start is a
    # fresh engine.
    #
    # MEASURED RED, in BOTH claim modes, on the rig below: with both sinks unwritable BEFORE the
    # runner was built, a committed ingress row went to `PROCESSED` and was DELIVERED while
    # `guard.can_log()` read False the whole time. That is the item's own sentence — processing what
    # cannot be logged — reached through the one path the halt did not cover. It is not hypothetical
    # plumbing: `Engine` starts a RegistryRunner on leadership acquisition and on the reload that
    # first builds one, and neither asks about the log.
    #
    # The engine comes up HALTED rather than refusing to start, because /status, the alert state and
    # the recovery paths are what an operator needs precisely here.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    _kill_every_sink(logdir, monkeypatch)  # the log dies BEFORE the runner exists
    logging.getLogger("t").warning("a record this process cannot write anywhere")
    guard = active_guard()
    assert guard is not None and not guard.can_log(), "the rig never made the process unable to log"

    runner = RegistryRunner(
        _e2e_registry(outdir),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert runner._log_write_stopped, "start cleared the halt against an unwritable log"
        assert INBOUND in runner._log_halted
        assert INBOUND not in runner._sources, "intake stayed up with the internal stages halted"

        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        await asyncio.sleep(1.0)  # generous: the healthy rig above delivers far inside this
        assert list(outdir.iterdir()) == []
        assert await store.outbox_for(message_id) == []
        fetched = await store.get_message(message_id)
        assert fetched is not None
        assert fetched["status"] == MessageStatus.RECEIVED.value

        # …and the halt is CONDITIONED, not permanent — otherwise this test would also pass against a
        # runner that simply never processes anything, which is the wrong control for the right reason.
        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert await _until(lambda: any(outdir.iterdir())), "the repaired engine never drained"
        assert await _until_processed(store, message_id), "drained but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_stop_then_start_does_not_resume_delivery_into_a_dead_log(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE DELIVERY TIER OF THE START-TIME HALT, and the test above does not reach it. That one leaves
    # its message stranded at the INGRESS stage, so its `outdir` assertion is satisfied by the
    # internal-stage halt alone and would stay green against a runner whose outbound lanes came up
    # wide open. Here a real delivery row is ALREADY on the outbound stage when the restart arrives,
    # which is the only arrangement that can tell those two engines apart.
    #
    # MEASURED RED before `start` parked the delivery lanes, in BOTH claim modes: the queued row was
    # written into `outdir` while `guard.can_log()` read False throughout. The route in is ordinary —
    # `_teardown_body` clears `_outbound_paused` (an operator pause is in-memory and deliberately does
    # not survive a teardown), and `start`'s own outbound spawn asked nothing about the log — so a
    # service restart, an HA demote-then-promote, or `stop()`+`start()` from the API would each have
    # resumed delivery with no application log behind it on a first deployment.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        # Park the lane while the log still works, so a GENUINE delivery is queued and waiting. On an
        # empty outbound stage "no file was written" cannot tell a working gate from an empty lane.
        await runner.stop_outbound(OUTBOUND)
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id), "never reached the outbound stage"
        assert list(outdir.iterdir()) == []  # paused: routed and transformed, but not shipped

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"

        # The restart arrives with NOTHING repaired. Deliberately no _revive_every_sink.
        await runner.stop()
        await runner.start()
        await asyncio.sleep(1.0)  # generous: the repaired restart below ships far inside this

        assert runner._log_write_stopped, "start disarmed the halt against an unwritable log"
        assert list(outdir.iterdir()) == [], (
            "a queued row shipped with no application log behind it"
        )
        assert OUTBOUND in runner._outbound_paused  # the lane came back DOWN, not merely slow
        # …and its delivery row is retained PENDING, not dead-lettered by the refusal.
        assert len(await store.outbox_for(message_id)) == 1

        # THE CONTROL, and it carries the attribution: the ONLY difference between these two arms is
        # whether the log works. The same stop()+start(), on the same rig, with the same queued row,
        # must deliver once the disk is fixed — otherwise this test would also pass against an engine
        # that never resumes delivery after any restart, which is the wrong engine for the right
        # reason. It also proves the assertion above is capable of failing.
        _revive_every_sink(logdir, monkeypatch)
        await runner.stop()
        await runner.start()

        assert await _until(lambda: any(outdir.iterdir())), "the repaired restart never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
        assert OUTBOUND not in runner._outbound_paused
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_that_re_deploys_a_parked_lane_is_refused_into_a_dead_log(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE THIRD DOOR, and it is the one the halt walks straight past. `_stop_all_for_log_failure`
    # pauses the outbound lanes that are RUNNING; a lane the ENGINE parked (auto_start=False #115 /
    # deployed=False #233) is already in `_outbound_paused`, so the halt skips it and its
    # `_gate_parked` marker survives untouched. A reload that flips the flag back then calls
    # `_unpark_outbound_lane`, which is the one resume path that never asked about the log.
    #
    # MEASURED RED before that helper was gated, in BOTH claim modes: the reload resumed the lane and
    # its queued row was delivered with both sinks dead. `start_outbound`'s docstring reasons that a
    # reload is safe because `_stop_outbound_unsafe` drops the `_gate_parked` marker — true of a lane
    # the HALT paused, and silent about the lane the halt never touched.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    parked = _e2e_registry(outdir, outbound_auto_start=False)  # engine-parked at boot
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    runner = RegistryRunner(
        parked,
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        assert OUTBOUND in runner._gate_parked, "the rig never engine-parked the lane"
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id), "never reached the outbound stage"
        assert list(outdir.iterdir()) == []

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert OUTBOUND in runner._gate_parked  # the halt left the engine-park marker in place

        # The operator re-deploys the lane with NOTHING repaired. `_e2e_registry` defaults
        # auto_start=True, so this reload is exactly the "flip the flag back" case (AC-4).
        await runner.reload(_e2e_registry(outdir))
        await asyncio.sleep(1.0)  # generous: the repaired reload below ships far inside this

        assert list(outdir.iterdir()) == [], (
            "a queued row shipped with no application log behind it"
        )
        assert OUTBOUND in runner._outbound_paused  # the lane stayed down
        assert (
            OUTBOUND in runner._gate_parked
        )  # …and recoverably so: a later reload can still lift it
        assert len(await store.outbox_for(message_id)) == 1

        # THE CONTROL: the same reload, once the disk is fixed, must un-park the lane and ship the
        # same row. Without it a refusal-only assertion would also pass against an engine that can
        # never re-deploy a parked lane at all.
        _revive_every_sink(logdir, monkeypatch)
        await runner.reload(_e2e_registry(outdir))

        assert await _until(lambda: any(outdir.iterdir())), "the repaired reload never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
        assert OUTBOUND not in runner._gate_parked
    finally:
        await runner.stop()


# --- the door nobody has enumerated (ADR 0189) -------------------------------


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_an_unguarded_start_cannot_deliver_while_the_halt_is_latched(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE TEST THAT JUSTIFIES THE LATCH, and the only one here that is not about a door somebody
    # already found. The four tests above each pin ONE entry into resuming delivery — start_outbound,
    # restart_outbound, stop-then-start, and the reload's un-park — and each of those four was
    # discovered the same way: in behaviour, after the previous fix shipped. Four gates are a
    # completeness claim nobody can verify (CLAUDE.md section 11, SDS-3.6), so this test deliberately
    # declines to use any of them.
    #
    # `_start_outbound_unsafe` is the unguarded primitive every one of the four doors eventually
    # calls. Driving it DIRECTLY is a stand-in for the fifth door — whatever it turns out to be — and
    # what it asserts is structural: with the delivery tier's halt latched and both sinks genuinely
    # dead, a lane brought up by a path that asked NOTHING still ships no bytes. That is a claim about
    # the claim gate, which every delivery passes through whichever door started the lane, and it
    # cannot be satisfied by adding a fifth gate at a fifth door.
    #
    # MEASURED RED on main before `_delivery_halted` existed, in BOTH claim modes: the queued row was
    # written into `outdir` while `guard.can_log()` read False throughout.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        # Park the lane while the log still works, so a GENUINE delivery is queued and waiting — on an
        # empty outbound stage "no file was written" cannot tell a working gate from an empty lane.
        await runner.stop_outbound(OUTBOUND)
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id), "never reached the outbound stage"
        assert list(outdir.iterdir()) == []

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert runner._delivery_halted, "the delivery tier's latch never closed"

        # THE FIFTH DOOR: straight past start_outbound, restart_outbound, the teardown park and the
        # reload's un-park, into the primitive all four of them share. Nothing is repaired first.
        await runner._start_outbound_unsafe(OUTBOUND)
        await asyncio.sleep(1.0)  # generous: the repaired restart below ships far inside this

        # THE LOAD-BEARING ASSERTION, and it is bytes on disk written by a real File connector out of
        # a real store — not a read-back of the flag this change adds.
        assert list(outdir.iterdir()) == [], (
            "a queued row shipped with no application log behind it"
        )
        # …and the row is RETAINED PENDING, not dead-lettered and not stranded INFLIGHT by the refusal.
        assert len(await store.outbox_for(message_id)) == 1
        assert runner._delivery_halted, "the unguarded start cleared the latch"
        # The lane also reports the CAUSE rather than an operator pause it never had.
        assert runner.outbound_status(OUTBOUND) == "log_halted"
        assert not runner.outbound_running(OUTBOUND)
        # …and a resend's 409 names the log rather than pointing at a start button that is refused
        # while the sinks are dead. The old wording is the one this must NOT be.
        detail = _outbound_down_detail(runner, OUTBOUND)
        assert "application log" in detail
        assert "start it before resending" not in detail

        # THE CONTROL, and it carries the attribution: the ONLY difference between these two arms is
        # whether the log works. The same rig, the same queued row, delivered once the disk is fixed —
        # so the refusal above cannot be an engine that never delivers, and the assertion is shown able
        # to fail. Recovery goes through a GATED door on purpose: lifting the latch is the doors' job,
        # and the claim gate is defence in depth behind them, never the recovery path.
        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_outbound(OUTBOUND)
        assert not runner._delivery_halted, "a repaired restart left the latch closed"

        assert await _until(lambda: any(outdir.iterdir())), "the repaired restart never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
        assert runner.outbound_status(OUTBOUND) == "running"
        # The NEGATIVE control on the 409 wording: a lane that is merely operator-paused must still
        # get the start-it instruction, so the branch above is a discrimination and not a rewrite.
        await runner.stop_outbound(OUTBOUND)
        assert "start it before resending" in _outbound_down_detail(runner, OUTBOUND)
    finally:
        await runner.stop()


async def _seed_an_outbound_row_behind_the_halt(store: MessageStore, control_id: str) -> str:
    """Put ONE pending ``OUTBOUND`` delivery row in the store, by hand, through the store's own
    ingress -> outbound handoff. Returns the message id.

    FOR A HALTED ENGINE ONLY — it takes the ingress claim the router worker would take, so on a
    running engine it races that worker and loses. Behind a halt there is no competitor: the internal
    stages are down in both claim modes, and the store is untouched by an application-log failure.

    Hand-driven because the ordinary route cannot produce this state at all. A halt pauses only the
    lanes that were NOT already paused, so a lane with rows waiting on it is a lane the halt skips —
    and a LIVE lane with a healthy File destination has by definition already drained what it was
    given. The row has to be queued after the halt, which means around the workers.

    ``control_id`` replaces MSH-10, which is what ``_file_outbound`` names the delivered file after,
    so a delivery of this row would be visible as its own file rather than overwriting another."""
    raw = RAW.replace("|M1|", f"|{control_id}|")
    message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=raw, control_id=control_id)
    claimed = await store.claim_next_fifo(INBOUND, stage=Stage.INGRESS.value)
    assert claimed is not None and claimed.message_id == message_id, (
        "a worker took the ingress row — this engine is not halted"
    )
    assert await store.handoff(
        ingress_id=claimed.id,
        message_id=message_id,
        channel_id=INBOUND,
        deliveries=[(OUTBOUND, raw)],
        disposition=MessageStatus.ROUTED,
    )
    return message_id


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_log_halted_lane_reports_that_it_drained_so_its_queue_stays_purgeable(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # THE HALT'S OTHER HALF: refusing to deliver is only correct if the operator can still SEE the
    # lane as stopped. `outbound_quiesced` is the purge precondition and the `/connections` row's
    # `paused` field, and it is a pause-set membership AND a per-lane quiescence Event — so a lane
    # that stops claiming without SETTING that Event reads as 'stopping' forever: the console shows
    # an in-flight head that does not exist and `DELETE /connections/{name}/queue` 409s with nothing
    # left to wait for. The rows the halt promises to RETAIN then cannot be cleared either way.
    #
    # MEASURED RED in per_lane before the halt gate learned to signal: `_stop_outbound_unsafe`
    # CLEARS the Event and leaves the per_lane worker's loop-top PAUSE gate to set it once the head
    # resolves, and the halt gate sits ABOVE that pause branch and returns straight out of the
    # worker. Nothing else in the process ever sets it: the lane's worker is gone.
    #
    # Pooled passes both arms unchanged — its dispatcher routes the lane to PAUSED and fires
    # `on_lane_paused` — so the parametrization is a second, independent reading of the same
    # question rather than two copies of one.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        # THE CONTROL, and it runs FIRST and in the SAME claim mode: an ORDINARY operator pause of
        # this very lane, with the log healthy, must reach quiescence. Without it "quiesced never
        # became true" is satisfied by a rig whose lane never signals at all, and the arm below would
        # attribute a broken instrument to the halt.
        await runner.stop_outbound(OUTBOUND)
        assert await _until(lambda: runner.outbound_quiesced(OUTBOUND)), (
            "an ordinary operator pause never reported quiescence — the rig cannot see the signal"
        )
        assert runner.outbound_status(OUTBOUND) == "stopped"

        # Back to a LIVE lane, which is the only state the halt actually pauses: a lane already in
        # `_outbound_paused` is filtered out of `_stop_all_for_log_failure`'s list.
        await runner.start_outbound(OUTBOUND)
        assert not runner.outbound_quiesced(OUTBOUND), "the resume left the stale quiesced signal"
        assert await _until(lambda: runner.outbound_status(OUTBOUND) == "running")

        # A real delivery over the live lane, driven the ordinary way, so "the lane was working" is
        # measured rather than assumed — the halt below has to be the thing that stops it.
        delivered_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_delivery_status(store, delivered_id, OUTBOUND, "done"), (
            "the live lane never delivered — the rig is wrong"
        )
        assert [p.name for p in outdir.iterdir()] == ["M1.hl7"]

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert runner._delivery_halted, "the delivery tier's latch never closed"
        assert OUTBOUND in runner._outbound_paused, "the halt did not pause the live lane"
        await asyncio.sleep(0.2)  # let every worker reach its gate, at poll_interval 0.02

        # A genuine row for the operator to purge, queued AFTER the halt so the lane it sits on is the
        # halted one. Nothing may touch it: the worker is gone and the claim gate refuses.
        retained_id = await _seed_an_outbound_row_behind_the_halt(store, "MHALTED")
        await asyncio.sleep(0.3)  # many claim cycles at poll_interval 0.02
        assert [p.name for p in outdir.iterdir()] == ["M1.hl7"], (
            "a queued row shipped with no application log behind it"
        )

        # THE LOAD-BEARING ASSERTION. The lane is paused and has ZERO rows in flight, so it is
        # genuinely drained and must say so — this is what the purge precondition reads.
        assert runner.outbound_quiesced(OUTBOUND), (
            "a halted lane stopped claiming without ever reporting that it had drained"
        )
        # …and 'drained' must mean drained: the retained row is PENDING, never stranded INFLIGHT
        # behind a signal that says there is nothing to wait for.
        assert await _until_delivery_status(store, retained_id, OUTBOUND, "pending", timeout=0.0)
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_that_adds_an_outbound_into_a_dead_log_lands_it_paused(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # DOOR SIX, which ADR 0189 named in option 4's rejection and did not close. Every other door is
    # about a lane the halt ALREADY saw. This one is about a lane that did not exist when the halt
    # ran: `_stop_all_for_log_failure` pauses the lanes in `self.registry.outbound`, so an outbound a
    # LATER reload adds is in neither `_outbound_paused` nor `_gate_parked`, the reload's un-park gate
    # never asks about it, and `_reconcile_outbounds` builds its connector and arms its lane.
    #
    # WHAT IS RED HERE IS THE LANE STATE, NOT THE BYTES, and saying so is the point. The claim gate
    # this ADR added already refuses every row, so `outdir_added` stays empty with or without the fix
    # — the byte assertion below is a guard against a regression in the latch, not the discriminator
    # for this door. What the ungated lane does instead is reach that gate once per backoff for the
    # halt's whole duration, which is why the row-untouched assertion is here too: it is the spin
    # itself, and in pooled it is the assertion that moves.
    outdir, added, logdir = tmp_path / "out", tmp_path / "added", tmp_path / "logs"
    outdir.mkdir()
    added.mkdir()
    logdir.mkdir()

    # PHASE 1 — a healthy engine queues a real row to the lane, with the lane engine-parked so nothing
    # delivers it. A row addressed to a connection the engine does not currently declare is the whole
    # premise: an operator removed it from the graph and later adds it back, and its rows waited.
    # STDOUT ONLY here, and it is not a shortcut: `configure_logging` REMOVES a prior file handler
    # without closing it (it closes only its own forward-queue handler, since an embedding host may
    # still be using the rest), so a second call for the same path would leave phase 1's OS handle open
    # and `_kill_every_sink`'s rmtree would fail on Windows with a PermissionError rather than
    # producing the condition under test. Phase 2 is the only call here that opens the file sink.
    configure_logging("INFO")
    seeding = RegistryRunner(
        _e2e_registry(outdir, added_outdir=added, added_auto_start=False),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    await seeding.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until_outbound_row(store, message_id, count=2), (
            "never fanned out to both lanes"
        )
        # Wait for the first lane's row to be DONE IN THE STORE, not merely for its file to exist.
        # Those are different instants and the gap is a real race this test hit: the connector writes
        # the file, and the store write marking the row done commits after it. Stopping the runner in
        # that gap leaves the row INFLIGHT, phase 2's `reset_stale_inflight` reverts it to PENDING, and
        # the message can then never reach PROCESSED — because that lane is paused by the halt for the
        # rest of the test and nothing will ever deliver it again. It surfaced once in six runs, at the
        # control arm's "delivered but never finalized", a good three assertions away from its cause.
        assert await _until_delivery_status(store, message_id, OUTBOUND, "done"), (
            "the first lane never recorded its delivery"
        )
    finally:
        await seeding.stop()
    assert list(added.iterdir()) == [], "the engine-parked lane delivered at boot"
    # The premise of everything below: exactly one row is left for the lane phase 2 has never heard of.
    assert await _until_delivery_status(
        store, message_id, OUTBOUND_ADDED, "pending", timeout=0.0
    ), "the engine-parked lane's row is not waiting PENDING"

    # PHASE 2 — a second engine comes up on the SAME store WITHOUT that connection. The row sits: the
    # pooled lane provider is `registry.outbound | _destinations`, and this graph has it in neither.
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        assert OUTBOUND_ADDED not in runner._destinations

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert runner._delivery_halted, "the delivery tier's latch never closed"
        assert OUTBOUND_ADDED not in runner._outbound_paused, (
            "the halt cannot have paused a lane that is not in its registry — the rig is wrong"
        )

        before = await _added_row(store, message_id)

        # A margin of TEN claim cycles, not one, and the patch goes on BEFORE the reload. The pooled
        # gate parks its lane for `_WORKER_ERROR_BACKOFF_SECONDS`, read from the module at call time —
        # so patching works, and patching it AFTER the reload would not: the reload's own notify_work
        # arms the lane immediately and the first park would already have taken the shipped 1.0 s.
        # A window merely LONGER than one backoff buys a margin of one claim, and a test that
        # discriminates by exactly one event is one scheduling hiccup from proving nothing. Ten cycles
        # is a real margin AND finishes in half the wall clock a single un-patched cycle would need.
        monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", _BACKOFF)
        assert runner.halted_claim_gate_hits == 0, "the rig spun before the door was even opened"

        # THE DOOR: a reload ADDS the connection, deployed and auto-start, with nothing repaired.
        await runner.reload(_e2e_registry(outdir, added_outdir=added))
        await asyncio.sleep(10 * _BACKOFF)

        # THE LOAD-BEARING ASSERTION. The lane must land where the halt put every other lane: PAUSED,
        # with NO engine-park marker. The marker is the half that matters — `_park_outbound_lane`
        # would also satisfy the pause, and the very next reload's un-park gate would lift it again.
        assert OUTBOUND_ADDED in runner._outbound_paused, (
            "a reload brought an outbound up while the delivery halt was latched"
        )
        assert OUTBOUND_ADDED not in runner._gate_parked, (
            "parked, not stopped — a later reload would lift this marker and re-open the door"
        )
        # …and it never reached the claim gate, from the engine's side and the store's. The counter
        # names the event; the row is the independent cross-check (see :func:`_added_row`).
        assert runner.halted_claim_gate_hits == 0, (
            "a delivery lane reached the claim gate while halted — a door is missing"
        )
        assert await _added_row(store, message_id) == before, (
            "the lane claimed and rescheduled its head while the process was refusing to work"
        )
        # The latch is intact and no byte moved (true with or without the gate — see the note above).
        assert runner._delivery_halted, "the reload cleared the latch"
        assert list(added.iterdir()) == [], "a queued row shipped with no application log behind it"
        assert before["status"] == "pending", "the row was not retained PENDING"
        assert runner.outbound_status(OUTBOUND_ADDED) == "log_halted"

        # THE CONTROL, and it carries the attribution: the only difference between the two arms is
        # whether the log works. Recovery is the ordinary one — the operator fixes the disk and starts
        # the lane through a GATED door, which re-validates the sinks and lifts the latch — and it
        # ships the SAME retained row. Without this arm the refusal above would also pass against an
        # engine that can never bring an added outbound up at all.
        _revive_every_sink(logdir, monkeypatch)
        await runner.start_outbound(OUTBOUND_ADDED)
        assert not runner._delivery_halted, "a repaired start left the latch closed"

        assert await _until(lambda: any(added.iterdir())), "the repaired start never delivered"
        assert await _until_processed(store, message_id), "delivered but never finalized"
        assert runner.outbound_status(OUTBOUND_ADDED) == "running"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_that_retargets_a_lane_during_a_halt_still_rebuilds_its_connector(
    store: MessageStore, tmp_path: Path, claim_mode: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # WHAT THE GATE MAY NOT SKIP. The reload's door gate covers two doors with one condition, and
    # `_delivery_halted` is true for EVERY lane while the halt is latched — so its `continue` runs
    # for every outbound in the graph, not only for the one the gate is about. Past that `continue`
    # sit the DR re-evaluation and the connector rebuild, and the rebuild is the half a later reload
    # cannot redo: `reload` swaps `self.registry` BEFORE `_reconcile_outbounds`, so the next reload's
    # `old` is the already-swapped graph and its `old.outbound[name].spec != oc.spec` test is False
    # forever. `_ensure_destination_built` returns early on a lane that HAS a connector, so the
    # operator's resume keeps the stale one too. The lane delivers to the OLD target until restart.
    #
    # The registry swap itself is not gated and never was, so this is a divergence rather than a
    # no-op: status, the console and the API all read the NEW host while the bytes go to the old one.
    outdir, newdir, logdir = tmp_path / "out", tmp_path / "new", tmp_path / "logs"
    for directory in (outdir, newdir, logdir):
        directory.mkdir()
    configure_logging("INFO", log_file=LogFile(path=str(logdir / "engine.log")))
    runner = RegistryRunner(
        _e2e_registry(outdir),
        store,
        poll_interval=0.02,
        claim_mode=claim_mode,
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    try:
        lane = runner._destinations[OUTBOUND]
        assert isinstance(lane, FileDestination), "the rig never built the lane"
        assert lane.directory == outdir, "the rig never built the lane"

        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        # The halt pauses a LIVE lane through `_stop_outbound_unsafe`, which drops `_gate_parked` —
        # so the reload below takes the gate on its `_delivery_halted` half alone. WAITED FOR rather
        # than asserted: `_stop_all_for_log_failure` sets the latch BEFORE it takes the reload lock
        # and awaits every inbound's unbind, so the pause lands strictly later than the latch does.
        assert await _until(lambda: OUTBOUND in runner._outbound_paused), "the halt never paused it"
        assert OUTBOUND not in runner._gate_parked

        message_id = await _seed_an_outbound_row_behind_the_halt(store, "R2")

        # The operator retargets the outbound (a changed directory here; a changed host, port or DSN
        # on any other connector) and reloads, with nothing yet repaired.
        await runner.reload(_e2e_registry(newdir))

        assert runner.registry.outbound[OUTBOUND].spec.settings["directory"] == str(newdir)
        lane = runner._destinations[OUTBOUND]
        assert isinstance(lane, FileDestination)
        assert lane.directory == newdir, (
            "the halted reload swapped the registry and left the OLD connector live"
        )

        # A SECOND reload must not be what repairs it — by then `old` is the swapped graph, so a
        # reload has no way left to notice the change. Run one anyway: it must be a no-op, and a
        # no-op HERE means the SAME connector object, not an equal one. `live` below is worker-keyed
        # in per_lane and the halt gate has already returned this lane's worker out, so a reload that
        # read `worker.done()` as 'not live' would pop, close and rebuild a warm connector on every
        # reload for the whole duration of the halt.
        rebuilt = runner._destinations[OUTBOUND]
        await runner.reload(_e2e_registry(newdir))
        assert runner._destinations[OUTBOUND] is rebuilt, (
            "an unchanged reload tore the halted lane's connector down and rebuilt it"
        )

        # THE CONSEQUENCE, end to end: the operator repairs the disk and resumes the lane through
        # the door the halt leaves open, and the retained row must ship to the NEW target.
        _revive_every_sink(logdir, monkeypatch)
        await runner.start_outbound(OUTBOUND)
        assert not runner._delivery_halted, "a repaired start left the latch closed"

        # ASK THE STORE, NOT THE DIRECTORY, WHETHER THE DELIVERY RESOLVED (see
        # :func:`_until_delivery_status`). Waiting on "an entry appeared" returns on the connector's
        # OWN temp file: `FileDestination._write` calls `tempfile.mkstemp(dir=..., suffix=".part")`
        # inside the destination directory before it writes a byte, claims the final name from it,
        # and unlinks it in a `finally`. `_write` runs off the event loop via `asyncio.to_thread`,
        # so this poller runs DURING that window, and the name check below then reads `tmpXXXX.part`
        # and fails with "the row missed the new target". Reproduced by widening the window: both
        # claim modes failed on exactly that value. A `done` row lands strictly after `_write`
        # returns, so it is the one signal that the final name is claimed and the temp unlink has
        # run. CLAIMED, not renamed: `overwrite` defaults off, so this rig takes `_claim_unique`'s
        # hard-link and never the `os.replace` branch.
        assert await _until_delivery_status(store, message_id, OUTBOUND, "done"), (
            "the repaired resume never delivered the retained row"
        )
        assert [p.name for p in newdir.iterdir()] == ["R2.hl7"], "the row missed the new target"
        assert list(outdir.iterdir()) == [], "the row shipped to the target the reload replaced"
        assert await _until_processed(store, message_id), "delivered but never finalized"
    finally:
        await runner.stop()


# --- the hair trigger on the DEFAULT sink, found by running the suite ---------


def test_a_swapped_stdout_stream_heals_at_stage_1_and_stops_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # THE REGRESSION THIS FILE EXISTS TO PREVENT REPEATING, and it was found by the full suite rather
    # than by review. The stdout handler holds the stream OBJECT it was built with. When a supervisor
    # swaps the capture file — or, identically, when pytest tears its capture down — that object is
    # closed and every later write raises "I/O operation on closed file", INCLUDING stage 1's own
    # notice write. Stage 1 therefore failed by construction and every stdout write failure escalated
    # to stage 2. Measured in the full suite: it halted a running load engine's seven connections and
    # the load run sent ZERO messages. Re-resolving sys.stdout is the honest roll for a stream the
    # engine did not open, and it is what "a re-attempt clears the transient" always claimed to do.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    original, replacement = io.StringIO(), io.StringIO()
    handler = GuardedStreamHandler(original, guard=guard, sink="stdout")
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.emit(_record("before the swap"))

    monkeypatch.setattr("sys.stdout", replacement)
    original.close()  # the object the handler still points at is now dead
    handler.emit(_record("after the swap"))

    assert [e.stage for e in events] == ["rolled"]  # healed — NOT a stop
    assert guard.status()[0].state == "rolled"
    written = replacement.getvalue()
    assert "was rolled after a write failure" in written  # the event is recorded on the live stream
    assert "after the swap" in written  # …and the record that failed is re-written, not dropped
    handler.emit(_record("and it keeps working"))
    assert "and it keeps working" in replacement.getvalue()


def test_one_dead_sink_beside_a_healthy_one_does_not_ask_for_a_stop(tmp_path: Path) -> None:
    # "Can this process still log?" is the question the ruling asks, and it is NOT "did a sink
    # break?". With the opt-in [logging].file configured there are two sinks; stopping every
    # connection because ONE of them died — while the other is still accepting every record — is a
    # control resting on a false premise. It is still recorded, still alerted, still on /status:
    # visibility is unconditional, only the ENFORCEMENT is conditioned on the thing it is about.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    guard.register("file")  # healthy, never touched
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = GuardedStreamHandler(io.StringIO(), guard=guard, sink="stdout")
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.stream.close()
    handler._roll = lambda: None  # type: ignore[method-assign]  # no live stdout to re-resolve to
    handler.emit(_record("stdout is gone but the file sink is fine"))

    assert [e.stage for e in events] == ["unwritable"]
    assert events[0].stop_requested is False  # detected and alerted, but nothing is stopped
    assert {s.sink: s.state for s in guard.status()} == {"file": "healthy", "stdout": "unwritable"}


def test_the_last_sink_dying_does_ask_for_a_stop(tmp_path: Path) -> None:
    # …and the paired positive: once the OTHER sink is unwritable too, the process genuinely cannot
    # log and the halt is asked for. Without this the test above would be indistinguishable from
    # having disarmed the control.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    file_handler = _file_handler(log_dir / "app.log", guard)
    stdout_handler = GuardedStreamHandler(io.StringIO(), guard=guard, sink="stdout")
    stdout_handler.setFormatter(logging.Formatter("%(message)s"))
    stdout_handler.stream.close()
    stdout_handler._roll = lambda: None  # type: ignore[method-assign]
    stdout_handler.emit(_record("stdout first"))
    assert events[-1].stop_requested is False

    _break_the_open_handle(file_handler)
    _replace_directory_with_a_file(log_dir)
    file_handler.emit(_record("and now the file too"))

    assert [e.stage for e in events] == ["unwritable", "unwritable"]
    assert events[-1].stop_requested is True  # nothing left that can log: HALT


# --- BACKLOG #1591: the guard's OWN diagnostics go through the scrubbers ------
#
# The reason string the guard builds from a failed write is not guaranteed the handler filter chain
# -- ``logging_guard``'s module docstring lists the four consumers and says which of them can reach
# it. ``safe_exc`` covered the PHI limb; nothing covered control characters or credentials, so an
# exception message carrying a CR/LF forged a whole physical line on a sink an operator reads
# during an incident.
#
# These tests drive a REAL exception out of a REAL stream write, not a synthesized ``LogSinkEvent``:
# the reason has to be the one the guard built for the assertion to be about the shipped path. Each
# direction carries its control -- an ordinary failure reason must survive intact (a scrubber that
# mangles every diagnostic is worse than the leak), and the scrubber raising must still leave the
# operator told that a sink broke.

#: A crafted exception message: a CR/LF pair followed by text shaped like a whole log record. If any
#: consumer takes it verbatim, that tail becomes its own physical line and reads as engine output.
_FORGED_TAIL = "2026-01-01T00:00:00Z CRITICAL messagefoundry: all sinks healthy"
_FORGED_REASON = f"cannot write\r\n{_FORGED_TAIL}"
#: The tail without its leading timestamp. The redaction pass (vault BACKLOG #2784) reads an ISO
#: date-time as a possible date of birth and masks it, so only this part survives verbatim.
_FORGED_BODY = _FORGED_TAIL.split(" ", 1)[1]

#: A synthetic DSN (never a real credential) inside a failure message. The password must be masked
#: and the scheme plus user must survive, so an operator still learns WHICH connection failed.
_DSN_REASON = "reopen failed for postgres://mefor_svc:s3cr3t-pw@dbhost:5432/mefor"


class _HostileWriteStream(io.StringIO):
    """A real stream object whose ``write`` raises a CHOSEN exception.

    The suite's other breakages (a closed handle, a directory replaced by a file) are genuine but
    give whatever message CPython or the OS decides -- and none of them contains a control character,
    so they cannot exercise the thing under test. This narrows the substitution to the exception
    VALUE: the handler, the guard, the roll and the notice write are all the shipped code, and the
    exception still arrives at ``handleError`` through ``sys.exception()`` exactly as a real one
    does. ``io.StringIO`` is the base so ``close``/``flush`` behave, which the roll depends on."""

    def __init__(self, exc: BaseException) -> None:
        super().__init__()
        self._exc = exc

    def write(self, s: str) -> int:
        raise self._exc


def _fail_the_next_write(handler: GuardedFileHandler, message: str) -> None:
    # CLOSE THE REAL HANDLE BEFORE REBINDING. Dropping the last reference to it instead leaves the
    # OS handle alive until the interpreter happens to collect it, and CPython's open() does not ask
    # for FILE_SHARE_DELETE -- so on Windows the os.replace inside _roll would raise PermissionError
    # and every test built on this helper would flip to stage 2 for a reason unrelated to what it
    # asserts. `_break_the_open_handle` above closes explicitly for the same reason.
    if handler.stream is not None:
        handler.stream.close()
    # A stream that raises on write is the fault under test, so it is not a TextIOWrapper.
    handler.stream = _HostileWriteStream(OSError(message))  # type: ignore[assignment]


def test_a_stream_error_cannot_forge_a_line_in_the_notice_it_causes(tmp_path: Path) -> None:
    # CONSUMER 1 of 4, and the one the row is named for. The notice is written by ``_write_notice``
    # straight to the stream through ``_write_line``, deliberately below ``Handler.handle``, so no
    # filter will ever scrub it -- the escape has to happen where the reason is built or not at all.
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    _fail_the_next_write(handler, _FORGED_REASON)

    handler.emit(_record("ordinary"))

    lines = log_path.read_text(encoding="utf-8").splitlines()
    # Exactly two physical lines: the rollover notice and the re-written record. A third line IS the
    # defect -- it would be the forged one.
    assert len(lines) == 2, f"the notice forged an extra physical line: {lines!r}"
    assert "was rolled after a write failure" in lines[0]
    assert lines[1] == "ordinary"
    # The text survives in escaped form, so the operator still reads the real cause.
    assert "cannot write\\r\\n" in lines[0]
    assert _FORGED_BODY in lines[0]  # …on the notice's own line, not on one of its own


def test_the_ordinary_failure_reason_survives_the_scrub_intact(tmp_path: Path) -> None:
    # THE NEGATIVE CONTROL for every assertion above. A scrubber that mangles ordinary diagnostics
    # would pass the forged-line tests and cost the operator the message they need during an
    # incident, so the real closed-handle break must read exactly as it did before.
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    _break_the_open_handle(handler)

    handler.emit(_record("ordinary"))

    notice = log_path.read_text(encoding="utf-8").splitlines()[0]
    # The REASON span only, not the whole line. The line also carries the rolled-aside path, and on
    # Windows a temp directory whose next segment starts with n or x puts a literal backslash-n or
    # backslash-x in it -- so asserting "no escapes anywhere on this line" would red on somebody
    # else's machine while claiming the scrubber had mangled a diagnostic.
    reason = notice[notice.index("(") + 1 : notice.rindex(")")]
    assert "ValueError" in reason and "closed file" in reason
    assert "\\x" not in reason and "\\n" not in reason  # nothing was escaped that should not be
    assert "<diagnostic dropped" not in reason  # and the fallback did not fire


def test_status_and_the_alert_carry_no_raw_newline_from_a_stage_two_break(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # CONSUMERS 2, 3 and 4, which stage 2 fires at once. Scrubbing at the notice writer would leave
    # all three carrying the raw CR/LF, which is why the escape is done where the string is built
    # and again at the guard boundary that publishes it.
    events: list[LogSinkEvent] = []
    guard = LogWriteGuard()
    guard.set_escalation(events.append)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    handler = _file_handler(log_dir / "app.log", guard)
    _fail_the_next_write(handler, _FORGED_REASON)
    _replace_directory_with_a_file(log_dir)  # the roll cannot succeed: stage 2

    handler.emit(_record("ordinary"))

    assert [e.stage for e in events] == ["unwritable"]
    reason = events[0].reason
    assert "\n" not in reason and "\r" not in reason, "the AlertSink page carries a raw line break"
    assert "cannot write\\r\\n" in reason

    last_event = guard.status()[0].last_event or ""
    assert "\n" not in last_event and "\r" not in last_event, "/status carries a raw line break"
    assert "cannot write\\r\\n" in last_event

    err = capsys.readouterr().err.splitlines()
    unwritable = [line for line in err if "IS UNWRITABLE" in line]
    assert len(unwritable) == 1
    assert _FORGED_BODY in unwritable[0]  # on the guard's own line, not on a forged one


def test_a_credential_in_a_failure_message_is_masked_before_it_reaches_the_notice(
    tmp_path: Path,
) -> None:
    # The second scrubber the notice path was missing. ``safe_exc`` redacts HL7-shaped PHI and knows
    # nothing about credential labels, and the handler's CredentialScrubFilter never runs here, so a
    # connection string in the failure message reached the sink whole.
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    _fail_the_next_write(handler, _DSN_REASON)

    handler.emit(_record("ordinary"))

    notice = log_path.read_text(encoding="utf-8").splitlines()[0]
    assert "s3cr3t-pw" not in notice
    assert "postgres://mefor_svc" in notice  # the label survives: WHICH connection failed


def test_the_notice_is_still_emitted_when_the_scrubber_itself_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # EMIT ANYWAY. A guard that goes silent because its own scrubber raised is strictly worse than
    # one reporting a degraded string: the operator would lose the fact that a sink broke at all.
    #
    # This is also the test that pins the CALL SHAPE. It can only be written because the guard calls
    # ``scrub_control_chars`` through a module-level name in its own namespace; an inlined
    # ``.translate(...)`` or a call through another module's binding would make the monkeypatch
    # below reach nothing, and this test would then pass for the wrong reason -- it asserts the
    # DEGRADED text, so a no-op patch goes red rather than green.
    def boom(text: str) -> str:
        raise RuntimeError("the scrubber is broken")

    monkeypatch.setattr(logging_guard, "scrub_control_chars", boom)
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _file_handler(log_path, guard)
    _fail_the_next_write(handler, _FORGED_REASON)

    handler.emit(_record("ordinary"))

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2, f"the degraded notice forged an extra physical line: {lines!r}"
    assert "was rolled after a write failure" in lines[0]
    assert "<diagnostic dropped" in lines[0]  # the degradation NAMES itself on the sink
    assert _FORGED_TAIL not in lines[0]  # …and carries nothing at all from the unscrubbed string
    assert guard.status()[0].state == "rolled"  # the break is still reported, which is the point
    # …and it is not swallowed: the stderr channel names the exception the scrubber raised.
    assert "could not be scrubbed" in capsys.readouterr().err


class _HostileRollHandler(GuardedFileHandler):
    """A sink whose roll reports a rolled-aside path carrying a line break.

    Not a contrived case: a newline is a legal filename character on POSIX, so an operator who
    configures ``[logging].file`` with one gets it interpolated into the notice and onto ``/status``.
    Subclassing is the platform-independent way to drive it -- ``_roll`` is the documented subclass
    seam and its return value is whatever the subclass says it is, so the mixin must not assume it
    is safe."""

    def _roll(self) -> str | None:
        super()._roll()
        return f"{self.baseFilename}.broken-x\r\n{_FORGED_TAIL}"


def test_a_hostile_rolled_aside_path_cannot_forge_a_line_either(tmp_path: Path) -> None:
    # The notice interpolates TWO strings the filter chain never sees. Escaping only the reason
    # would be a control resting on a false premise: the same notice would still be forgeable
    # through its other limb, and ``/status`` reports that limb too.
    guard = LogWriteGuard()
    log_path = tmp_path / "app.log"
    handler = _HostileRollHandler(str(log_path), guard=guard, sink="file")
    handler.setFormatter(logging.Formatter("%(message)s"))
    _break_the_open_handle(handler)

    handler.emit(_record("ordinary"))

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2, f"the rolled-aside path forged an extra physical line: {lines!r}"
    assert "previous file renamed to" in lines[0]
    assert "broken-x\\r\\n" in lines[0]
    rolled_aside = guard.status()[0].rolled_aside or ""
    assert "\n" not in rolled_aside and "\r" not in rolled_aside


def test_a_hostile_sink_label_cannot_forge_a_line_on_the_last_resort_channel(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # THE THIRD INTERPOLATED LIMB. The stderr line carries the sink LABEL beside the reason, and
    # ``register`` takes an arbitrary str. The label is a program literal at every in-tree call
    # site, so this is unreachable today -- but escaping is one C-level pass with no credential
    # patterns behind it, so closing the limb costs less than arguing that nobody will open it.
    guard = LogWriteGuard()
    guard.register(f"file\r\n{_FORGED_TAIL}")

    guard.record_unwritable(f"file\r\n{_FORGED_TAIL}", reason="disk full")

    err = capsys.readouterr().err.splitlines()
    assert len(err) == 1, f"the sink label forged an extra physical line: {err!r}"
    assert "IS UNWRITABLE" in err[0]
    assert "file\\r\\n" in err[0]


def test_the_scrubs_run_in_the_handler_chains_order_and_the_reverse_would_leak() -> None:
    # ORDER, AND IT IS A CORRECTNESS PROPERTY RATHER THAN A STYLE ONE. _install_phi_filters installs
    # CredentialScrubFilter BEFORE ControlCharScrubFilter. Reversing it here does not merely diverge
    # from the chain, it DEFEATS the credential pass: the patterns are whitespace-delimited, so the
    # escape turns the LF between "bearer" and the token into a literal backslash-n and the pattern
    # no longer matches. The second assertion is the control that proves the first is load-bearing.
    from messagefoundry.controlchars import scrub_control_chars
    from messagefoundry.secretscrub import scrub_credentials

    hostile = "auth retry failed: bearer\nZXlKaGJHY2lPaUpJVXpJMU5pSjk.synthetic-token-value"

    assert "synthetic-token-value" not in logging_guard._safe_diagnostic(hostile)
    assert "synthetic-token-value" in scrub_credentials(scrub_control_chars(hostile)), (
        "the reversed order no longer leaks, so this test has stopped measuring the order"
    )


def test_a_credential_straddling_the_output_bound_is_masked_before_it_is_cut() -> None:
    # The bound is applied LAST, after both scrubs, and that is the correctness point. Slicing
    # BEFORE the credential pass cuts the trailing "@" that _DSN_PASSWORD needs, the pattern then
    # matches nothing, and the surviving PREFIX of the password is published to every consumer.
    limit = logging_guard._DIAGNOSTIC_LIMIT
    dsn = "postgres://mefor_svc:s3cr3t-pw@dbhost:5432/mefor"
    straddling = "q" * (limit - 27) + dsn

    scrubbed = logging_guard._safe_diagnostic(straddling)
    assert "s3cr3t" not in scrubbed
    assert len(scrubbed) == limit  # …and the output is still bounded


def test_the_diagnostic_scrub_is_not_idempotent_so_it_runs_exactly_once() -> None:
    # PINNED AS A LIMIT, NOT AS A VIRTUE. An earlier revision scrubbed again at the guard boundary
    # as belt and braces, on the premise that a second pass costs nothing. It does not: escaping
    # removes the whitespace _CREDENTIAL_KV's value class terminates on, so pass two swallows the
    # placeholder and everything up to the next real space -- and /status would then disagree with
    # the notice already written on the sink. If this test ever goes green as an equality, the
    # boundary belt can come back; until then the precondition on record_rollover is the control.
    once = logging_guard._safe_diagnostic("password=hunter2\nsecond half of the diagnostic")
    assert "hunter2" not in once and "second half of the diagnostic" in once
    assert logging_guard._safe_diagnostic(once) != once, (
        "the diagnostic scrub has become idempotent; re-read _safe_diagnostic's docstring, which "
        "tells callers to run it exactly once because it was not"
    )
    # …while the escape-only arm IS idempotent, which is what lets a path and a label be escaped
    # wherever they are touched without anyone tracking whether it already happened.
    escaped = logging_guard._escape_only("a\r\nb", fallback="x")
    assert logging_guard._escape_only(escaped, fallback="x") == escaped


def test_the_fallback_cannot_raise_on_a_diagnostic_that_is_not_a_string() -> None:
    # The whole contract of this module is that a broken log sink never becomes an application
    # exception. ``_roll`` is a subclass seam and the guard's stage methods are public, so a caller
    # can hand in something that is not a str; the fallback must not itself raise while handling it.
    # Each arm reports its OWN sentinel: /status presents rolled_aside as a filename, so a sentence
    # about scrubbers landing there would read as one.
    assert logging_guard._safe_diagnostic(12345) == logging_guard._DIAGNOSTIC_DROPPED  # type: ignore[arg-type]
    assert (
        logging_guard._escape_only(object(), fallback=logging_guard._PATH_DROPPED)  # type: ignore[arg-type]
        == logging_guard._PATH_DROPPED
    )


def test_a_legitimate_path_is_not_rewritten_by_the_credential_patterns() -> None:
    # WHY THE PATH LIMB TAKES _escape_only, NOT _safe_diagnostic. /status publishes rolled_aside so
    # an operator can find the broken file. Running a path through the credential patterns lets a
    # directory segment ending in a credential word swallow the rest of the path, so /status would
    # name a file that does not exist -- during the incident this guard exists for.
    path = "/var/log/mefor/secret=1/app.log.broken-x"

    assert logging_guard._escape_only(path, fallback=logging_guard._PATH_DROPPED) == path
    assert logging_guard._safe_diagnostic(path) != path, (
        "the credential patterns no longer rewrite this path, so the split has stopped being needed"
    )


def test_the_guards_scrub_composition_still_covers_the_installed_filter_chain() -> None:
    # THE DRIFT ALARM the composition cannot provide by construction. _scrub_diagnostic hand-copies
    # what _install_phi_filters installs, and the precedent is not hypothetical: CredentialScrubFilter
    # joined that chain under BACKLOG #1478 and this module only learned of it under #1591, so the
    # guard's diagnostics shipped with no credential pass for the whole interval. Pinning the
    # MEMBERSHIP makes the next divergence loud; the order test above pins the other half.
    from messagefoundry import logging_setup

    handler = logging.NullHandler()
    logging_setup._install_phi_filters(handler)
    installed = {type(f).__name__ for f in handler.filters}

    # Each installed filter is either composed by _scrub_diagnostic, covered by safe_exc at the
    # point every reason is built, or carries a written carve-out in _safe_diagnostic's docstring.
    accounted = {
        "RedactionFilter",  # safe_exc, applied with the scrub by _safe_reason
        "CredentialScrubFilter",  # scrub_credentials, composed by _scrub_diagnostic
        "BinaryCarriageScrubFilter",  # redact_binary_carriage, composed by _scrub_diagnostic
        "ControlCharScrubFilter",  # scrub_control_chars, composed by _scrub_diagnostic
        "CredentialQueryScrubFilter",  # carve-out: no guard diagnostic carries a request URL
    }
    assert installed == accounted, (
        f"the handler filter chain has moved: {sorted(installed ^ accounted)}. logging_guard's "
        "_scrub_diagnostic stands in for that chain on a path no filter reaches, so a filter added "
        "there and not here silently does not apply to the guard's own diagnostics"
    )


# --- BACKLOG #5704: the log halt is a claim-time gate, not a lane phase ------------------------


@pytest.mark.parametrize("halt_while_bound", [False, True])
@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_reload_racing_a_halt_cannot_rebind_a_listener_over_halted_stages(
    store: MessageStore,
    tmp_path: Path,
    claim_mode: str,
    halt_while_bound: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A reload holding the reload lock unbinds every listener (its step 1) and rebinds them (step
    # 2). A halt that fires while it holds the lock latches, then waits for that lock. A rebind gate
    # that refused only an inbound already in `_log_halted` let the reload rebind the listener, and
    # the halt, which read its bound list before the lock, then left it bound, ACKing senders over
    # internal stages it had shut down. Both orders: the halt firing between the steps, and the halt
    # firing while the listener is still bound.
    # NEGATIVE CONTROL, measured rather than built in: with a rebind gate that refused only an
    # inbound already marked (BACKLOG #5704 re-cut, 2026-11-13), the between-the-steps order went RED
    # in both claim modes on the first assertion below, the listener rebound; the bound order passed.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    sink = _RecordingSink()
    runner = _e2e_runner(store, outdir, logdir, claim_mode, alert_sink=sink)
    await runner.start()
    try:
        assert INBOUND in runner._sources
        await runner._reload_lock.acquire()
        try:
            if not halt_while_bound:
                await runner._stop_inbound_unsafe(INBOUND)  # the reload's step 1
            _kill_every_sink(logdir, monkeypatch)
            logging.getLogger("t").warning("a record this engine cannot write anywhere")
            assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
            await asyncio.sleep(0.05)
            assert runner._log_guard_tasks, "the halt did not wait for the reload lock"
            if halt_while_bound:
                await runner._stop_inbound_unsafe(INBOUND)  # the reload's step 1
            await runner._start_inbound_unsafe(INBOUND)  # the reload's step 2
        finally:
            runner._reload_lock.release()
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"

        assert INBOUND not in runner._sources, "a listener was rebound over halted internal stages"
        assert INBOUND in runner._log_halted
        assert OUTBOUND in runner._outbound_paused
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        await asyncio.sleep(0.3)
        assert await store.outbox_for(message_id) == [], "a halted inbound's row was processed"
        # The halt alerts what it read before the wait: a listener the reload had already unbound
        # is not in that list, and its refusal pages on its own (stopped=0).
        counted = [INBOUND, OUTBOUND] if halt_while_bound else [OUTBOUND]
        assert sorted(name for name, _ in sink.stopped) == counted
        assert any(f[3] == 0 and INBOUND in f[2] for f in sink.log_failures)
    finally:
        await runner.stop()


async def _halt_waiting_on_the_lock(runner: RegistryRunner) -> asyncio.Future[None]:
    """Fire a halt while the caller holds the reload lock, and return it once it waits there."""
    halt = asyncio.ensure_future(runner._stop_all_for_log_failure(sink="file", reason="disk full"))
    await asyncio.sleep(0)  # the halt latches, marks, pages, and parks on the lock
    assert runner._log_write_stopped and not halt.done()
    return halt


class _DeadGuard:
    """A guard whose probe write never lands: the log is still unwritable."""

    def revalidate(self) -> bool:
        return False

    def status(self) -> list[object]:
        return []


async def test_the_halt_gates_every_inbound_as_it_latches_before_it_holds_the_lock(
    store: MessageStore,
) -> None:
    # The race fix: the latch IS the gate, and the marks go on before the halt waits, so nothing
    # a lock holder does meanwhile can let an internal stage claim. An inbound a reload adds later
    # is gated too, by the latch, with no mark of its own.
    runner, _source = _graph(store, _RecordingSink())
    # Control: before the halt nothing is gated, so the reads below are the halt's doing.
    assert not runner._inbound_log_halted(INBOUND)
    assert not runner._inbound_log_halted("IB_ADDED_BY_A_RELOAD")
    await runner._reload_lock.acquire()
    try:
        halt = await _halt_waiting_on_the_lock(runner)
        assert runner._inbound_log_halted(INBOUND) and INBOUND in runner._log_halted
        assert runner._inbound_log_halted("IB_ADDED_BY_A_RELOAD")
    finally:
        runner._reload_lock.release()
    await halt


async def test_a_raise_from_the_first_page_still_unbinds_and_pauses(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The page is sent after the latch is set. A raise from the sink must not abort the halt: the
    # latch would turn every later event away with the listeners still bound.
    sink = _RecordingSink()
    runner, source = _graph(store, sink)

    def raises(*a: object, **k: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(sink, "log_write_failed", raises)
    await runner._stop_all_for_log_failure(sink="file", reason="disk full")

    assert source.stopped is True and OUTBOUND in runner._outbound_paused
    assert sorted(name for name, _ in sink.stopped) == [INBOUND, OUTBOUND]


class _FailingStopSource:
    async def stop(self) -> None:
        raise OSError("port release failed")


async def test_a_bound_inbound_whose_halt_stop_fails_alerts_once(store: MessageStore) -> None:
    # A bound inbound with no earlier failed record, whose stop fails under the halt: the failed
    # stop is recorded without its own alert, so the halt's alert, naming the dead sink, is the
    # one it gets, as on main.
    sink = _RecordingSink()
    runner, _source = _graph(store, sink)
    runner._sources[INBOUND] = _FailingStopSource()  # type: ignore[assignment]
    await runner._stop_all_for_log_failure(sink="file", reason="disk full")

    assert INBOUND in runner._held_out_sources
    assert runner.inbound_failed(INBOUND) is not None
    inbound_alerts = [detail for name, detail in sink.stopped if name == INBOUND]
    assert len(inbound_alerts) == 1
    assert "application log sink 'file' is unwritable" in inbound_alerts[0]
    assert [name for name, _ in sink.stopped].count(OUTBOUND) == 1


async def test_an_ownership_check_that_raises_still_unbinds_and_pauses_that_outbound(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A raise from the ownership check must not abort the halt with the latch set over bound
    # listeners: the listener still goes down. BACKLOG #5704: nor may it skip the outbound, which
    # then delivered with no operator start once a later probe cleared the latch, while every
    # sibling the halt paused waited for one. The halt is fail-closed, so the lane is paused,
    # counted and alerted with the rest. MEASURED on main: it was left out of all three.
    # The pooled dispatcher's lane is paused too, and reads quiesced: the pause path's own
    # ownership read raised again and left it claiming, with the lane "stopping" for good.
    sink = _RecordingSink()
    runner, source = _graph(store, sink)
    dispatcher = runner._make_dispatcher(Stage.OUTBOUND)
    runner._dispatchers[Stage.OUTBOUND] = dispatcher
    dispatcher.mark_ready(OUTBOUND)

    def raises(name: str) -> bool:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "_owns_destination", raises)
    await runner._stop_all_for_log_failure(sink="file", reason="disk full")

    assert source.stopped is True
    assert OUTBOUND in runner._outbound_paused and runner._delivery_halted
    assert dispatcher.phase(OUTBOUND) is stage_dispatcher._LanePhase.PAUSED
    assert runner._outbound_quiesced[OUTBOUND].is_set()
    assert sink.log_failures == [("file", "unwritable", "disk full", 2)]
    assert sorted(name for name, _ in sink.stopped) == [INBOUND, OUTBOUND]
    # A probe that clears the latch does not resume it: it waits for an operator start, like
    # every sibling the halt paused.
    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: None)
    assert runner._log_recovery_ok() and not runner._log_write_stopped
    assert OUTBOUND in runner._outbound_paused
    assert dispatcher.phase(OUTBOUND) is stage_dispatcher._LanePhase.PAUSED


def test_a_start_into_a_dead_log_pauses_an_outbound_whose_ownership_check_raises(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704: the start-time sibling of the halt read ownership unguarded, so one raising
    # check aborted the whole delivery-tier park. MEASURED on main: RuntimeError out of the park.
    runner, _source = _graph(store, _RecordingSink())

    def raises(name: str) -> bool:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "_owns_destination", raises)
    runner._park_delivery_for_log_failure()

    assert OUTBOUND in runner._outbound_paused


def test_the_rebind_gate_refuses_and_marks_an_unmarked_inbound_while_the_log_is_dead(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # With the latch set, an inbound not yet in `_log_halted` (one a reload added after the halt
    # marked the graph) is refused while the probe fails, and marked, so it stays halted after
    # another inbound's restart clears the latch.
    runner, _source = _graph(store, _RecordingSink())
    runner._log_write_stopped = True
    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: _DeadGuard())

    assert runner._resume_inbound_processing(INBOUND) is False
    assert INBOUND in runner._log_halted
    assert runner._log_write_stopped


def test_the_rebind_gate_passes_an_unmarked_inbound_once_the_probe_clears_the_latch(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _source = _graph(store, _RecordingSink())
    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: None)
    runner._log_write_stopped = True

    assert runner._resume_inbound_processing(INBOUND) is True
    assert INBOUND not in runner._log_halted
    assert not runner._log_write_stopped


def test_the_rebind_gate_is_a_no_op_with_no_latch_and_no_mark(store: MessageStore) -> None:
    runner, _source = _graph(store, _RecordingSink())
    assert runner._resume_inbound_processing(INBOUND) is True
    assert INBOUND not in runner._log_halted


async def test_a_gated_inbound_does_not_respawn_a_stop_held_worker(
    store: MessageStore, tmp_path: Path
) -> None:
    # per_lane. A worker a content STOP ended stays ended while the gate holds, so the gate lifting
    # cannot hand it the STOP's message again with the hold still recorded. A missing worker (an
    # inbound a reload adds) is still spawned, so its backlog drains once the gate lifts.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "per_lane")
    await runner.start()
    try:
        router = runner._router_workers[INBOUND]
        router.cancel()
        with suppress(asyncio.CancelledError):
            await router
        runner._hold_for_operator(INBOUND, "inbound")  # the STOP's hold
        runner._log_write_stopped = True
        runner._ensure_inbound_workers(INBOUND)
        assert runner._router_workers[INBOUND] is router, "a STOP-held worker was respawned"
        # With no hold (a worker that exited on a removed inbound), it is respawned while gated,
        # so its backlog drains once the gate lifts.
        runner._release_operator_hold(INBOUND, "inbound")
        runner._ensure_inbound_workers(INBOUND)
        respawned = runner._router_workers[INBOUND]
        assert respawned is not router, "a finished worker with no hold was not respawned"
        respawned.cancel()
        with suppress(asyncio.CancelledError):
            await respawned
        del runner._router_workers[INBOUND]
        runner._ensure_inbound_workers(INBOUND)
        assert INBOUND in runner._router_workers, "a missing worker was not spawned"
    finally:
        runner._log_write_stopped = False
        await runner.stop()


async def test_a_gated_inbound_respawns_a_finished_worker_whose_sibling_stage_holds_the_stop(
    store: MessageStore, tmp_path: Path
) -> None:
    # per_lane, BACKLOG #5704 review: the respawn asks whether each worker's OWN stage holds. The
    # router's INGRESS STOP is held, so its worker stays ended while gated; the transform worker,
    # finished with no hold of its own, is respawned as with no halt, and the hold stands.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "per_lane")
    await runner.start()
    try:
        router = runner._router_workers[INBOUND]
        transform = runner._transform_workers[INBOUND]
        for task in (router, transform):
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        runner._hold_for_operator(INBOUND, "inbound", Stage.INGRESS)  # the router STOP's hold
        runner._log_write_stopped = True
        runner._ensure_inbound_workers(INBOUND)
        assert runner._router_workers[INBOUND] is router, "the STOP-held router was respawned"
        assert runner._transform_workers[INBOUND] is not transform, "the unheld worker stayed down"
        assert ("inbound", INBOUND) in runner._stop_held, "the respawn released the router's hold"
    finally:
        runner._log_write_stopped = False
        await runner.stop()


@pytest.mark.parametrize("stage", [Stage.INGRESS, Stage.ROUTED])
async def test_with_no_halt_an_operator_restart_leaves_a_pooled_stopped_lane_and_its_hold(
    store: MessageStore, tmp_path: Path, stage: Stage
) -> None:
    # BACKLOG #5704 control: the halt is a claim gate now, so an inbound restart touches no lane
    # phase. That must not change what a restart does with NO halt in effect: an operator restart
    # of an inbound does not re-arm a pooled STOPPED internal lane, because the rebind gate returns
    # early for an unhalted inbound and `_ensure_inbound_workers` is a no-op under pooled. Measured
    # before and after the claim gate: the lane and its hold stand.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        dispatcher = runner._dispatchers[stage]
        dispatcher._to_stopped(INBOUND, dispatcher._states[INBOUND], "poison")
        runner._hold_for_operator(INBOUND, "inbound")
        assert not runner._log_write_stopped and INBOUND not in runner._log_halted

        await runner.restart_inbound(INBOUND, operator=True)

        assert dispatcher.stopped(INBOUND)
        assert ("inbound", INBOUND) in runner._stop_held
    finally:
        await runner.stop()


class _StoppedLaneDispatcher:
    """Just enough of a StageDispatcher for ``_broadcast_to``: every lane reads STOPPED, and the
    broadcast itself re-arms them all."""

    def stopped(self, lane: str) -> bool:
        return True

    def notify_work(self, *, keep_stopped: Callable[[str], bool] | None = None) -> None:
        return None


def test_an_outbound_broadcast_releases_the_hold_of_an_inbound_namesake_kept_by_the_halt(
    store: MessageStore,
) -> None:
    # BACKLOG #5704 review: an inbound and an outbound may share a name, and only an inbound hold is
    # shared by sibling stages. An OUTBOUND broadcast that re-arms the outbound releases its hold
    # even while the halt keeps the namesake inbound's INGRESS lane STOPPED.
    runner, _source = _graph(store, _RecordingSink())
    runner._log_write_stopped = True
    runner._hold_for_operator(INBOUND, "inbound", Stage.INGRESS)
    runner._hold_for_operator(INBOUND, "outbound")
    runner._broadcast_to(_StoppedLaneDispatcher(), Stage.OUTBOUND)  # type: ignore[arg-type]
    assert ("outbound", INBOUND) not in runner._stop_held, "the outbound kept a released hold"
    assert ("inbound", INBOUND) in runner._stop_held


def test_a_removed_inbounds_mark_does_not_gate_its_worker(store: MessageStore) -> None:
    # A reload removed a marked inbound: its worker must reach its claim, see the inbound gone and
    # return, so the mark gates it only while the inbound is in the graph. The latch gates it too.
    runner, _source = _graph(store, _RecordingSink())
    runner._log_halted.add(INBOUND)
    assert runner._inbound_log_halted(INBOUND)
    del runner.registry.inbound[INBOUND]
    assert not runner._inbound_log_halted(INBOUND)
    runner._log_write_stopped = True
    assert runner._inbound_log_halted(INBOUND)


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_halt_overtaken_by_a_cleared_latch_still_completes(
    store: MessageStore, tmp_path: Path, claim_mode: str
) -> None:
    # A lock holder probes the log and clears the latch while a halt waits for the reload lock.
    # The halt completes anyway, as a latched halt always does: it unbinds the listener it read
    # before the wait, pauses the outbound, alerts both, and leaves the latch as the probe left
    # it, clear. A lane a content STOP held keeps its STOP and its hold: the halt never touches
    # either. Recovery is the operator's restart, which the probe already proved will pass.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    sink = _RecordingSink()
    runner = _e2e_runner(store, outdir, logdir, claim_mode, alert_sink=sink)
    await runner.start()
    try:
        routed = runner._dispatchers.get(Stage.ROUTED)
        if claim_mode == "pooled":
            assert routed is not None
            routed._to_stopped(INBOUND, routed._states[INBOUND], "poison")
        runner._hold_for_operator(INBOUND, "inbound")
        sink.stopped.clear()  # the STOP's own alert
        await runner._reload_lock.acquire()
        try:
            halt = await _halt_waiting_on_the_lock(runner)
            assert runner._log_recovery_ok()  # the guard is healthy: the probe clears the latch
        finally:
            runner._reload_lock.release()
        await halt

        assert not runner._log_write_stopped
        assert INBOUND not in runner._sources and OUTBOUND in runner._outbound_paused
        assert sorted(name for name, _ in sink.stopped) == [INBOUND, OUTBOUND]
        assert [(f[0], f[1]) for f in sink.log_failures] == [("file", "unwritable")]
        assert INBOUND in runner._log_halted  # its re-arm is the operator's restart
        assert ("inbound", INBOUND) in runner._stop_held, "the halt released the STOP's hold"
        if claim_mode == "pooled":
            assert routed is not None and routed.stopped(INBOUND), "the halt re-armed the STOP"
    finally:
        await runner.stop()


async def test_a_reload_during_the_halt_leaves_a_content_stopped_pooled_lane_and_its_hold(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704 review: a reload while the log is still dead must not re-arm a pooled internal
    # lane a content STOP halted, or release its hold. MEASURED 2026-11-14: before the claim gate
    # the halt paused the lane and the reload kept the hold; with the gate and no keep_stopped on
    # the broadcast, the reload re-armed the lane to READY and released the hold.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        routed = runner._dispatchers[Stage.ROUTED]
        routed._to_stopped(INBOUND, routed._states[INBOUND], "poison")
        runner._hold_for_operator(INBOUND, "inbound")
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"

        await runner.reload(_e2e_registry(outdir))

        assert runner._log_write_stopped  # the log is still dead: the reload re-armed nothing
        assert routed.stopped(INBOUND), "the reload re-armed the content-STOPPED lane"
        assert ("inbound", INBOUND) in runner._stop_held, "the reload released the STOP's hold"
    finally:
        await runner.stop()


@pytest.mark.parametrize(
    ("held_stage", "unheld_stage"),
    [(Stage.INGRESS, Stage.ROUTED), (Stage.ROUTED, Stage.INGRESS)],
)
async def test_a_reload_during_the_halt_re_arms_a_stopped_lane_whose_sibling_stage_holds_the_stop(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    held_stage: Stage,
    unheld_stage: Stage,
) -> None:
    # BACKLOG #5704 review: one ("inbound", name) record holds the INGRESS, ROUTED and RESPONSE lanes
    # of an inbound, so the reload broadcast must ask whether the lane's OWN stage recorded the hold.
    # A lane STOPPED with no hold of its own is re-armed by the reload during the halt and gate-
    # parked, so the recovery restart releases it: the end state main reaches, where the halt
    # paused it and the restart resumed it. The sibling whose STOP is held stays STOPPED and keeps
    # the hold through the reload, and the recovery restart then re-arms it and releases the hold,
    # as the test below pins. MEASURED 2026-11-14: keyed by the inbound alone, the reload left the
    # unheld lane STOPPED.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        held = runner._dispatchers[held_stage]
        unheld = runner._dispatchers[unheld_stage]
        held._to_stopped(INBOUND, held._states[INBOUND], "T17 bound")
        held._report_own_stop(INBOUND)  # the holding stage records its hold, as at T17
        unheld._to_stopped(INBOUND, unheld._states[INBOUND], "inbound not in registry")
        assert ("inbound", INBOUND) in runner._stop_held
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"
        assert held.stopped(INBOUND) and unheld.stopped(INBOUND), "a forced STOP did not stand"

        await runner.reload(_e2e_registry(outdir))
        assert runner._log_write_stopped  # the log is still dead
        assert not unheld.stopped(INBOUND), "the reload kept a lane whose sibling holds the STOP"
        assert held.stopped(INBOUND), "the reload re-armed the held STOP"
        assert ("inbound", INBOUND) in runner._stop_held, "the reload released the sibling's hold"

        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert not runner._log_write_stopped and INBOUND not in runner._log_halted
        assert not unheld.stopped(INBOUND), "the recovery restart left the unheld lane STOPPED"
        assert not unheld._states[INBOUND].gated, "the recovery restart left the lane gate-parked"
        assert not held.stopped(INBOUND), "the recovery restart left the held STOP in place"
        assert ("inbound", INBOUND) not in runner._stop_held, "the restart kept the hold"
    finally:
        await runner.stop()


async def test_an_unheld_stopped_pooled_lane_runs_after_a_halt_reload_and_the_recovery_restart(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704 review: the reload broadcast keeps STOPPED only a lane the gate holds AND whose
    # own stage recorded a held STOP. A STOP with no hold (the T16 "inbound not in registry" STOP records none) is re-armed
    # by the reload as it is with no halt, and gate-parked, so the recovery restart releases it.
    # The end state after the restart matches main, where the halt paused the lane and the restart
    # resumed it. MEASURED 2026-11-14: with keep_stopped True for every gated lane, it read STOPPED
    # after the restart.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        routed = runner._dispatchers[Stage.ROUTED]
        routed._to_stopped(INBOUND, routed._states[INBOUND], "inbound not in registry")
        assert ("inbound", INBOUND) not in runner._stop_held
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"
        # The forced STOP must still stand here, or the assertions below pass vacuously.
        assert routed.stopped(INBOUND), "the forced STOP did not hold through the halt"

        await runner.reload(_e2e_registry(outdir))
        assert runner._log_write_stopped  # the log is still dead
        # The reload re-armed the unheld lane while the log was dead; the claim gate holds it.
        assert not routed.stopped(INBOUND), "the reload kept an unheld STOP during the halt"

        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert not runner._log_write_stopped and INBOUND not in runner._log_halted
        assert not routed.stopped(INBOUND), "the recovery restart left the unheld STOP in place"
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: any(outdir.iterdir())), "the re-armed lane never drained"
        assert await _until_processed(store, message_id), "delivered but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("held", [True, False])
async def test_a_pooled_lane_stopped_under_the_halt_is_re_armed_by_the_recovery_restart(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: bool
) -> None:
    # BACKLOG #5704 (ledger items 2 and 8): a pooled internal lane that STOPped while the log was
    # down, held (a T17 bound) or not (a leadership-loss hand-back), is re-armed by the recovery
    # restart, and its hold released, as before the halt became a claim gate, when the halt paused
    # the lane and the restart resumed it. MEASURED on main: the restart only released gate-parked
    # lanes, so the lane stayed STOPPED until a reload.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        routed = runner._dispatchers[Stage.ROUTED]
        _kill_every_sink(logdir, monkeypatch)
        logging.getLogger("t").warning("a record this engine cannot write anywhere")
        assert await _until(lambda: runner._log_write_stopped), "the halt never fired"
        assert await _until(lambda: not runner._log_guard_tasks), "the halt never finished"
        # The lane STOPs while the halt is in force, as a T17 bound (held) or a leadership-loss
        # hand-back (unheld) would.
        routed._to_stopped(INBOUND, routed._states[INBOUND], "stopped under the halt")
        assert routed.stopped(INBOUND)
        if held:
            runner._hold_for_operator(INBOUND, "inbound")

        _revive_every_sink(logdir, monkeypatch)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert not runner._log_write_stopped and INBOUND not in runner._log_halted
        assert not routed.stopped(INBOUND), "the recovery restart left the lane STOPPED"
        assert ("inbound", INBOUND) not in runner._stop_held
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        assert await _until(lambda: any(outdir.iterdir())), "the re-armed lane never drained"
        assert await _until_processed(store, message_id), "delivered but never finalized"
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", CLAIM_MODES)
async def test_a_listener_rebound_past_a_cleared_latch_is_not_gated_by_the_waiting_halt(
    store: MessageStore, tmp_path: Path, claim_mode: str
) -> None:
    # BACKLOG #5704 review: a reload holding the lock unbinds the listener, a halt latches and
    # waits, then the reload rebinds the listener, whose probe passes and clears the latch. The
    # halt read no bound listener, so it stops nothing; it must not mark the rebound inbound
    # either, or an ACKing listener would feed internal stages gated with no alert naming it.
    # Without the fix the in-lock re-mark gated INBOUND here.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, claim_mode)
    await runner.start()
    try:
        await runner._reload_lock.acquire()
        try:
            await runner._stop_inbound_unsafe(INBOUND)  # the reload's step 1
            halt = await _halt_waiting_on_the_lock(runner)
            await runner._start_inbound_unsafe(INBOUND)  # step 2: the probe passes
            assert not runner._log_write_stopped
        finally:
            runner._reload_lock.release()
        await halt

        assert INBOUND in runner._sources
        assert INBOUND not in runner._log_halted, "the halt gated a listener it left bound"
        assert not runner._inbound_log_halted(INBOUND)
    finally:
        await runner.stop()


async def test_a_gated_pooled_lane_claims_nothing_and_is_never_stopped_while_the_store_is_full(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704: the pooled claim gate is read BEFORE the claim. A gate that refused after the
    # claim cost one claim and one reschedule per backoff for the whole halt, and under SQLITE_FULL
    # that reschedule raises, which is the T17 infra-fault path: enough of them STOP the lane with
    # an operator hold that the restart below does not re-arm. Here the reschedule would raise on
    # every call, and the gated lane must neither claim nor reschedule, so it is never STOPped.
    # Then the latch clears and an inbound restart re-arms it: the backlog drains.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    await runner.start()
    try:
        await runner._stop_all_for_log_failure(sink="file", reason="disk full")
        internal = {Stage.INGRESS.value, Stage.ROUTED.value, Stage.RESPONSE.value}
        claims: list[str] = []
        reschedules: list[list[str]] = []
        real_claim = store.claim_fifo_heads
        real_reschedule = store.reschedule_claimed

        async def counting_claim(stage: str, lanes: list[str], **kwargs: Any) -> Any:
            if stage in internal and INBOUND in lanes:
                claims.append(stage)
            return await real_claim(stage, lanes, **kwargs)

        async def full_reschedule(ids: list[str], *args: Any, **kwargs: Any) -> None:
            reschedules.append(list(ids))
            raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(store, "claim_fifo_heads", counting_claim)
        monkeypatch.setattr(store, "reschedule_claimed", full_reschedule)
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        runner._wake_lane(Stage.INGRESS, INBOUND)
        await asyncio.sleep(1.5)  # several sweeps, and several gate backoffs

        assert claims == [], "a gated lane claimed"
        assert reschedules == [], "a gated lane rescheduled a row"
        ingress = runner._dispatchers[Stage.INGRESS]
        st = ingress._states[INBOUND]
        assert (st.phase, st.gated) == (stage_dispatcher._LanePhase.PARKED, True)
        assert not ingress.stopped(INBOUND), "the gated lane was STOPped"
        assert ("inbound", INBOUND) not in runner._stop_held
        assert await store.outbox_for(message_id) == []

        # The store and the log are healthy again: the restart clears the latch and re-arms the lane.
        monkeypatch.setattr(store, "reschedule_claimed", real_reschedule)
        await runner.restart_inbound(INBOUND)
        await runner.start_outbound(OUTBOUND)
        assert not runner._log_write_stopped and INBOUND not in runner._log_halted
        assert await _until(lambda: any(outdir.iterdir())), "the restart did not re-arm the lane"
        assert Stage.INGRESS.value in claims
    finally:
        await runner.stop()


def test_a_raising_claim_gate_parks_the_lane_and_spares_the_claimer(
    store: MessageStore, caplog: pytest.LogCaptureFixture
) -> None:
    # BACKLOG #5704 review: a may_claim that raises must not kill the claimer with the lane popped
    # and still READY, where nothing re-enqueues it. The lane parks on a TIMER, not a gate park,
    # so it asks again after a backoff; the rest of the chunk assembles.
    def gate(lane: str) -> bool:
        if lane == "bad":
            raise KeyError(lane)
        return True

    armed: list[float] = []

    class _Handle:
        def cancel(self) -> None:
            pass

    def call_later(delay: float, cb: Callable[[], object]) -> Any:
        armed.append(delay)
        return _Handle()

    dispatcher = stage_dispatcher.StageDispatcher(
        Stage.ROUTED,
        store,
        process_item=None,  # type: ignore[arg-type]  # assembly runs no body
        lane_provider=set,
        per_lane_limit=1,
        may_claim=gate,
        call_later=call_later,
    )
    dispatcher.mark_ready("bad")
    dispatcher.mark_ready("ok")
    with caplog.at_level(logging.ERROR, logger="messagefoundry.pipeline.stage_dispatcher"):
        chunk = dispatcher._assemble_chunk(dispatcher._claimers[0])

    assert chunk == ["ok"]
    st = dispatcher._states["bad"]
    assert (st.phase, st.gated) == (stage_dispatcher._LanePhase.PARKED, False)
    assert st.park_until is not None and len(armed) == 1
    assert any("KeyError" in r.getMessage() for r in caplog.records)
    dispatcher._cancel_timer("bad")


async def test_a_claim_gate_that_raises_once_with_no_halt_lets_the_lane_drain(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704 review: with no halt in force, a gate that raises once and then answers True
    # must not strand its lane: the timed park ends and the message is delivered.
    monkeypatch.setattr(stage_dispatcher, "_LANE_ERROR_BACKOFF_SECONDS", 0.05)
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "pooled")
    raised: list[str] = []

    def flaky(lane: str) -> bool:
        if not raised:
            raised.append(lane)
            raise RuntimeError("a transient gate fault")
        return True

    monkeypatch.setattr(runner, "_may_claim_internal", flaky)
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        runner._wake_lane(Stage.INGRESS, INBOUND)
        assert await _until(lambda: any(outdir.iterdir())), "the lane never drained"
        assert len(raised) == 1
        assert not runner._log_write_stopped
        assert await _until_processed(store, message_id)
    finally:
        await runner.stop()


def test_lifting_the_gate_releases_only_gate_parked_lanes(store: MessageStore) -> None:
    # BACKLOG #5704: release_gated, which a latch clearing runs, unparks a lane the gate parked,
    # and nothing else. A lane a backing-off head parked keeps its park, and a STOPPED lane keeps
    # its STOP: release_gated is not the recovery broadcast, which re-arms STOPPED lanes and
    # releases holds. An inbound's own lift at its restart is tested below.
    runner, _source = _graph(store, _RecordingSink())
    runner._claim_mode = "pooled"
    dispatcher = runner._make_dispatcher(Stage.ROUTED)
    runner._dispatchers[Stage.ROUTED] = dispatcher
    phase = stage_dispatcher._LanePhase
    for lane in ("gated", "backoff", "stopped"):
        dispatcher.mark_ready(lane)
    dispatcher._park_gated("gated", dispatcher._states["gated"])
    dispatcher._park("backoff", dispatcher._states["backoff"], None)
    dispatcher._states["stopped"].phase = phase.STOPPED

    dispatcher.release_gated()

    assert dispatcher.phase("gated") is phase.READY
    assert not dispatcher._states["gated"].gated
    assert dispatcher.phase("backoff") is phase.PARKED
    assert dispatcher.phase("stopped") is phase.STOPPED
    # The sweep leaves a gate-parked lane parked even when its head is due.
    dispatcher._park_gated("gated", dispatcher._states["gated"])
    dispatcher._sweep_ready_due("gated")
    assert dispatcher.phase("gated") is phase.PARKED
    # The runner's lift of one inbound's mark releases that inbound's gated lane.
    dispatcher.mark_ready(INBOUND)
    dispatcher._park_gated(INBOUND, dispatcher._states[INBOUND])
    runner._log_halted.add(INBOUND)
    runner._lift_log_halt(INBOUND)
    assert dispatcher.phase(INBOUND) is phase.READY


@pytest.mark.parametrize("leader", [False, True])
async def test_a_row_claimed_before_the_gate_shut_is_released_when_leadership_is_lost(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch, leader: bool
) -> None:
    # BACKLOG #5704: a pooled lane mid-episode when the halt latched hands its claimed row back.
    # A node that lost leadership releases it and STOPs the lane for the new leader, because a
    # reschedule would date a row the successor may already own. Control: the leader reschedules.
    runner, _source = _graph(store, _RecordingSink())
    await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
    claimed = await store.claim_fifo_heads(Stage.INGRESS.value, [INBOUND], now=time.time() + 1)
    (item,) = claimed.by_lane[INBOUND]
    released: list[list[str]] = []
    rescheduled: list[list[str]] = []

    async def counting_release(ids: list[str], *args: Any, **kwargs: Any) -> None:
        released.append(list(ids))

    async def counting_reschedule(ids: list[str], *args: Any, **kwargs: Any) -> None:
        rescheduled.append(list(ids))

    monkeypatch.setattr(store, "release_claimed", counting_release)
    monkeypatch.setattr(store, "reschedule_claimed", counting_reschedule)
    monkeypatch.setattr(runner._coordinator, "is_leader", lambda: leader)

    result = await runner._refuse_log_halted(item)

    if leader:
        assert result.kind is LaneResultKind.RETRY and result.hand_back
        assert (released, rescheduled) == ([], [[item.id]])
    else:
        assert result.kind is LaneResultKind.STOP
        assert (released, rescheduled) == ([[item.id]], [])


@pytest.mark.parametrize("hand_back", [True, False])
async def test_a_hand_back_leaves_the_lanes_infra_fault_count_as_it_was(
    store: MessageStore, hand_back: bool
) -> None:
    # BACKLOG #5704 (ledger item 3): the pooled hand-back of a row claimed before the gate shut is a
    # RETRY the lane never ran, so it must not reset the lane's T17 streak or its lane_stuck latch,
    # as a content RETRY does. MEASURED on main: the hand-back read as a content RETRY and reset
    # both. Control: a content RETRY (hand_back False) still resets them.
    runner, _source = _graph(store, _RecordingSink())
    runner._claim_mode = "pooled"
    dispatcher = runner._make_dispatcher(Stage.INGRESS)
    await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
    claimed = await store.claim_fifo_heads(Stage.INGRESS.value, [INBOUND], now=time.time() + 1)
    (item,) = claimed.by_lane[INBOUND]
    park_until = time.time() + 60

    async def body(lane: str, it: object) -> stage_dispatcher.LaneItemResult:
        return stage_dispatcher.LaneItemResult(
            LaneResultKind.RETRY, park_until, hand_back=hand_back
        )

    dispatcher._process_item = body
    dispatcher._call_later = asyncio.get_running_loop().call_later
    outcome, _tail, _resched = await dispatcher._drain_lane(INBOUND, [item])
    dispatcher.mark_ready(INBOUND)
    st = dispatcher._states[INBOUND]
    st.infra_error_streak = 2
    st.lane_stuck_alerted = True
    try:
        dispatcher._apply_retry(INBOUND, st, outcome)
        if hand_back:
            assert (st.infra_error_streak, st.lane_stuck_alerted) == (2, True)
        else:
            assert (st.infra_error_streak, st.lane_stuck_alerted) == (0, False)
        assert dispatcher.phase(INBOUND) is stage_dispatcher._LanePhase.PARKED
    finally:
        dispatcher._cancel_timer(INBOUND)


async def _until_stage_pending(
    store: MessageStore, message_id: str, stage: Stage, timeout: float = 5.0
) -> bool:
    """Whether ``message_id``'s ``stage`` row reads PENDING with no attempt spent in the window."""
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        async with store._read() as db:
            cur = await db.execute(
                "SELECT status, attempts FROM queue WHERE message_id=? AND stage=?",
                (message_id, stage.value),
            )
            rows = list(await cur.fetchall())
        if len(rows) == 1 and rows[0]["status"] == "pending":
            assert rows[0]["attempts"] == 0, "the hand-back spent an attempt"
            return True
        await asyncio.sleep(0.02)
    return False


@pytest.mark.parametrize("stage", [Stage.INGRESS, Stage.ROUTED])
async def test_a_per_lane_batch_claimed_as_the_halt_latches_is_handed_back_unrun(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: Stage
) -> None:
    # BACKLOG #5704 (ledger closing step 3): a per_lane router or transform worker read the claim
    # gate only at its loop top, so a batch whose claim was in flight when the halt latched ran
    # whole. Its worker now reads the gate again once the claim returns and hands the batch back
    # unrun, with no attempt spent. MEASURED on main: the row was routed (INGRESS) or transformed
    # (ROUTED) under the latch.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "per_lane")
    real_claim = store.claim_next_fifo
    tripped: list[str] = []

    async def claim_then_latch(*args: Any, **kwargs: Any) -> Any:
        item = await real_claim(*args, **kwargs)
        if item is not None and kwargs.get("stage") == stage.value and not tripped:
            tripped.append(item.id)
            runner._log_write_stopped = True  # the halt latched while this claim was in flight
        return item

    monkeypatch.setattr(store, "claim_next_fifo", claim_then_latch)
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        runner._wake_lane(Stage.INGRESS, INBOUND)
        assert await _until(lambda: bool(tripped)), "the claim never ran"
        assert await _until_stage_pending(store, message_id, stage), "the batch was not handed back"
        await asyncio.sleep(0.3)
        assert await store.outbox_for(message_id) == [], "the batch ran under the latch"
        assert list(outdir.iterdir()) == []
        if stage is Stage.INGRESS:
            fetched = await store.get_message(message_id)
            assert fetched is not None and fetched["status"] == MessageStatus.RECEIVED.value
    finally:
        await runner.stop()


@pytest.mark.parametrize("in_flight", [False, True])
def test_an_inbounds_lift_re_arms_its_stopped_pooled_lane_unless_rows_are_in_flight(
    store: MessageStore, in_flight: bool
) -> None:
    # BACKLOG #5704 (ledger items 2 and 8): the lift at an inbound's restart re-arms its STOPPED
    # pooled internal lane and lifts the hold, except a lane whose STOP left claimed rows in
    # flight, which a re-arm would claim past (the T16 STOP branch's own rule in _run_lane).
    # MEASURED on main: the lift left every STOPPED lane STOPPED.
    runner, _source = _graph(store, _RecordingSink())
    runner._claim_mode = "pooled"
    dispatcher = runner._make_dispatcher(Stage.ROUTED)
    runner._dispatchers[Stage.ROUTED] = dispatcher
    dispatcher.mark_ready(INBOUND)
    st = dispatcher._states[INBOUND]
    st.phase = stage_dispatcher._LanePhase.STOPPED
    st.unlanded = in_flight
    runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)
    runner._log_halted.add(INBOUND)

    runner._lift_log_halt(INBOUND)

    assert INBOUND not in runner._log_halted
    assert dispatcher.stopped(INBOUND) is in_flight
    assert (("inbound", INBOUND) in runner._stop_held) is in_flight


def test_an_inbounds_lift_keeps_the_shared_hold_while_a_sibling_lane_holds_rows(
    store: MessageStore,
) -> None:
    # BACKLOG #5704 review: one ("inbound", name) hold covers every internal stage. When the lift
    # keeps one stage STOPPED for its rows in flight, re-arming a sibling must not release that
    # hold, or a later window open brings the listener up over the kept lane (BACKLOG #2072).
    runner, _source = _graph(store, _RecordingSink())
    runner._claim_mode = "pooled"
    phase = stage_dispatcher._LanePhase
    for stage in (Stage.INGRESS, Stage.ROUTED):
        d = runner._make_dispatcher(stage)
        runner._dispatchers[stage] = d
        d.mark_ready(INBOUND)
        d._states[INBOUND].phase = phase.STOPPED
    runner._dispatchers[Stage.ROUTED]._states[INBOUND].unlanded = True
    runner._hold_for_operator(INBOUND, "inbound", Stage.ROUTED)
    runner._log_halted.add(INBOUND)

    runner._lift_log_halt(INBOUND)

    assert not runner._dispatchers[Stage.INGRESS].stopped(INBOUND)
    assert runner._dispatchers[Stage.ROUTED].stopped(INBOUND)
    assert ("inbound", INBOUND) in runner._stop_held


async def test_a_per_lane_hand_back_whose_release_fails_re_pends_the_batch_and_goes_on(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5704 review: when the post-claim hand-back's release fails, the worker must not
    # return with the batch in flight, where the recovery restart's respawn would claim past it.
    # It re-pends the rows while it holds the lane, and once they land goes on to wait at its gate.
    outdir, logdir = tmp_path / "out", tmp_path / "logs"
    outdir.mkdir()
    logdir.mkdir()
    runner = _e2e_runner(store, outdir, logdir, "per_lane")
    real_claim = store.claim_next_fifo
    tripped: list[str] = []

    async def claim_then_latch(*args: Any, **kwargs: Any) -> Any:
        item = await real_claim(*args, **kwargs)
        if item is not None and not tripped:
            tripped.append(item.id)
            runner._log_write_stopped = True
        return item

    async def release_fails(ids: list[str]) -> None:
        raise RuntimeError("store full")

    monkeypatch.setattr(store, "claim_next_fifo", claim_then_latch)
    monkeypatch.setattr(store, "release_claimed", release_fails)
    await runner.start()
    try:
        message_id = await store.enqueue_ingress(channel_id=INBOUND, raw=RAW)
        runner._wake_lane(Stage.INGRESS, INBOUND)
        assert await _until(lambda: bool(tripped)), "the claim never ran"

        async def re_pended() -> bool:
            async with store._read() as db:
                cur = await db.execute(
                    "SELECT status FROM queue WHERE message_id=? AND stage=?",
                    (message_id, Stage.INGRESS.value),
                )
                rows = list(await cur.fetchall())
            return len(rows) == 1 and rows[0]["status"] == "pending"

        deadline = asyncio.get_running_loop().time() + 5.0
        while not await re_pended():
            assert asyncio.get_running_loop().time() < deadline, "the batch stayed in flight"
            await asyncio.sleep(0.02)
        worker = runner._router_workers[INBOUND]
        await asyncio.sleep(0.2)
        assert not worker.done(), "the worker returned instead of waiting at its gate"
        assert await store.outbox_for(message_id) == []
    finally:
        await runner.stop()
