# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""How the harness send and file drop workers pace a batch with ``harness.mllp.paced``: a pause
between two items, never after the last one (BACKLOG #5855, #5856), and a stop seen at once.

Both workers paced a batch by pausing after every item, the last one included, so a batch ended a
whole pause after its last send or drop: 10 seconds of a busy tab at the tabs' lowest rate, 0.1 a
second. PR 3118 made that pause interruptible. These tests pin at least that no pause follows the
last item; that a stop inside a pause, or while an item is generated, ends the batch at once and
sends or drops nothing more; that a batch ended early closes its lazy source; and that a drop
directory that cannot be made ends the drop batch with one failure (BACKLOG #8525). Each tab's
shutdown inside a pause is tested beside its other panel tests, in test_harness_send_batch.py and
test_harness_file_batch.py.
"""

from __future__ import annotations

import inspect
import sys
import threading
import time
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6")

from harness import mllp  # noqa: E402
from harness.file_transport import FileDropWorker  # noqa: E402
from harness.mllp import SendItem, SendResult, SendWorker  # noqa: E402

_MSG = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01^ADT_A01|X1|P|2.5.1\rEVN|A01|20260101\r"
# Below the tabs' 0.1 floor, set on the worker directly: 0.01 a second is a 100-second pause, so a
# batch that waits one out cannot finish inside a test.
_SLOW_RATE = 0.01

# The workers are QObjects, so the module defines qapp, which puts it under conftest's
# _no_qt_object_left_in_a_reference_cycle guard.
pytestmark = pytest.mark.usefixtures("qapp")


@pytest.fixture(scope="module")
def qapp() -> Any:
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def paused(monkeypatch: pytest.MonkeyPatch) -> threading.Event:
    """Set from inside the first sleep of a pause between two items, so a test's stop lands inside
    the pause's sleep loop rather than before it starts. Any thread's pause sets it, so a test
    that uses it runs one batch at a time."""
    entered = threading.Event()
    real_sleep = time.sleep
    pause_code = mllp.pause_unless_stopped.__code__

    def sleep(seconds: float) -> None:
        # time.sleep is process-wide, so a sleep on any other path must not count: only one made
        # by the pause itself does. That is told by the caller's code, not by its thread, so a
        # pause on any thread counts. CORRECTED (BACKLOG #8525): this said a sleep on another
        # thread did not count.
        if sys._getframe(1).f_code is pause_code:
            entered.set()
        real_sleep(seconds)

    monkeypatch.setattr("harness.mllp.time.sleep", sleep)
    return entered


def _items(n: int, on_draw: Callable[[int], None] | None = None) -> Iterator[SendItem]:
    # Lazy, as the tabs' generated batches are, so the worker cannot count the items up front.
    # ``on_draw`` runs while each item is being produced, before it is yielded.
    for seq in range(1, n + 1):
        if on_draw is not None:
            on_draw(seq)
        yield SendItem(seq, "ADT", "A01", f"X{seq}", _MSG)


def _send_worker(
    n: int,
    sent: list[str],
    monkeypatch: pytest.MonkeyPatch,
    *,
    rate: float = _SLOW_RATE,
    on_draw: Callable[[int], None] | None = None,
) -> SendWorker:
    """A send worker whose sends are recorded in ``sent`` rather than dialled."""
    worker = SendWorker("127.0.0.1", 9, _items(n, on_draw), timeout=1.0, rate=rate)

    def send_one(item: SendItem) -> SendResult:
        sent.append(item.control_id)
        return SendResult(item, True, "AA", 0.0, "")

    monkeypatch.setattr(worker, "_send_one", send_one)
    return worker


def _drop_worker(
    n: int,
    directory: Path,
    *,
    rate: float = _SLOW_RATE,
    on_draw: Callable[[int], None] | None = None,
) -> FileDropWorker:
    return FileDropWorker(str(directory), _items(n, on_draw), rate=rate)


def _start(worker: SendWorker | FileDropWorker) -> threading.Thread:
    t = threading.Thread(target=worker.run, daemon=True)
    t.start()
    return t


def test_paced_pauses_between_items_and_not_after_the_last(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    def pause(_stop: threading.Event, seconds: float) -> bool:
        events.append(f"pause {seconds}")
        return False

    monkeypatch.setattr(mllp, "pause_unless_stopped", pause)
    for item in mllp.paced(iter("abc"), threading.Event(), 0.5):
        events.append(item)
    assert events == ["a", "pause 2.0", "b", "pause 2.0", "c"]
    events.clear()
    assert list(mllp.paced(iter("abc"), threading.Event(), 0.0)) == ["a", "b", "c"]
    assert events == [], "a zero rate must not pause"


def test_paced_yields_nothing_once_stopped() -> None:
    stop = threading.Event()
    stop.set()
    assert list(mllp.paced(iter("abc"), stop, 0.0)) == []


def test_a_stop_during_the_callers_work_draws_no_further_item() -> None:
    # A lazy batch is not asked for an item the batch will never send: the stop is seen before
    # the next draw, not after it.
    drawn: list[str] = []

    def lazy() -> Iterator[str]:
        for name in "abc":
            drawn.append(name)
            yield name

    stop = threading.Event()
    for _item in mllp.paced(lazy(), stop, 1.0):
        stop.set()  # as Stop pressed while the first item is being sent
    assert drawn == ["a"]


@pytest.mark.parametrize("rate", [0.0, 1.0])
@pytest.mark.parametrize("stop_on", ["a", "b"])
def test_a_stop_while_an_item_is_drawn_drops_that_item(rate: float, stop_on: str) -> None:
    """RED when: paced yields an item drawn after the stop was set, which it does when no pause
    follows the draw to see the stop: on the first item, and on any item at rate 0."""
    stop = threading.Event()

    def lazy() -> Iterator[str]:
        for name in "abc":
            if name == stop_on:
                stop.set()  # as Stop pressed while this item is being generated
            yield name

    expected = list("abc"[: "abc".index(stop_on)])
    assert list(mllp.paced(lazy(), stop, rate)) == expected


def test_a_slow_send_batch_finishes_right_after_its_last_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: the send worker pauses after its last message, so this batch of one would end
    100 seconds after the send instead of at once (BACKLOG #5856)."""
    sent: list[str] = []
    worker = _send_worker(1, sent, monkeypatch)
    t = _start(worker)
    try:
        t.join(timeout=3)
        assert not t.is_alive(), "the batch waited out a pause after its last message"
        assert sent == ["X1"]
    finally:
        worker.stop()
        t.join(timeout=5)


def test_a_slow_file_drop_finishes_right_after_its_last_file(tmp_path: Path) -> None:
    """RED when: the drop worker pauses after its last file, so this batch of one would end 100
    seconds after the drop instead of at once (BACKLOG #5855)."""
    worker = _drop_worker(1, tmp_path)
    t = _start(worker)
    try:
        t.join(timeout=3)
        assert not t.is_alive(), "the batch waited out a pause after its last file"
        assert len(list(tmp_path.glob("*.hl7"))) == 1
    finally:
        worker.stop()
        t.join(timeout=5)


def test_stop_inside_a_pause_between_messages_ends_the_send_batch(
    monkeypatch: pytest.MonkeyPatch, paused: threading.Event
) -> None:
    sent: list[str] = []
    worker = _send_worker(3, sent, monkeypatch)
    t = _start(worker)
    try:
        assert paused.wait(5), "the worker never reached the pause before the second message"
        started = time.monotonic()
        worker.stop()
        t.join(timeout=5)
        assert not t.is_alive(), "stop() did not end the pause"
        assert time.monotonic() - started < 3
        assert sent == ["X1"]
    finally:
        worker.stop()
        t.join(timeout=5)


def test_stop_inside_a_pause_between_files_ends_the_drop_batch(
    tmp_path: Path, paused: threading.Event
) -> None:
    worker = _drop_worker(3, tmp_path)
    t = _start(worker)
    try:
        assert paused.wait(5), "the worker never reached the pause before the second file"
        started = time.monotonic()
        worker.stop()
        t.join(timeout=5)
        assert not t.is_alive(), "stop() did not end the pause"
        assert time.monotonic() - started < 3
        assert len(list(tmp_path.glob("*.hl7"))) == 1
    finally:
        worker.stop()
        t.join(timeout=5)


def test_a_stop_while_a_message_is_generated_sends_none_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED when: the send worker sends a message generated after Stop was pressed, at the tabs'
    default rate of 0, where no pause follows the draw to see the stop."""
    sent: list[str] = []
    holder: list[SendWorker] = []

    def on_draw(seq: int) -> None:
        if seq == 2:
            holder[0].stop()

    worker = _send_worker(3, sent, monkeypatch, rate=0.0, on_draw=on_draw)
    holder.append(worker)
    try:
        worker.run()
        assert sent == ["X1"]
    finally:
        # holder -> worker -> its items -> on_draw -> holder: a cycle through a QObject's Python
        # attributes, which the module's Qt-cycle guard does not see (BACKLOG #8525).
        holder.clear()


def test_a_stop_while_a_file_is_generated_drops_none_of_it(tmp_path: Path) -> None:
    """RED when: the drop worker drops a file generated after Stop was pressed, at the tabs'
    default rate of 0, where no pause follows the draw to see the stop."""
    holder: list[FileDropWorker] = []

    def on_draw(seq: int) -> None:
        if seq == 2:
            holder[0].stop()

    worker = _drop_worker(3, tmp_path, rate=0.0, on_draw=on_draw)
    holder.append(worker)
    try:
        worker.run()
        assert len(list(tmp_path.glob("*.hl7"))) == 1
    finally:
        holder.clear()  # as in the send test above


def test_paced_closes_a_lazy_source_it_ends_early() -> None:
    """RED when: a batch that ends on a stop leaves its lazy source suspended for as long as the
    caller holds it, as a worker does in its ``_items`` (BACKLOG #8525)."""
    closed: list[str] = []

    def lazy() -> Iterator[str]:
        try:
            yield from "abc"
        finally:
            closed.append("closed")

    source = lazy()
    stop = threading.Event()
    for _item in mllp.paced(source, stop, 0.0):
        stop.set()  # as Stop pressed while the first item is being sent
    assert closed == ["closed"]
    assert list(source) == []


def test_a_drop_directory_that_cannot_be_made_ends_the_batch_with_one_failure(
    tmp_path: Path,
) -> None:
    """RED when: a drop worker whose directory cannot be created generates every item of the
    batch, up to a million, only to emit one failed result for each (BACKLOG #8525)."""
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory", encoding="utf-8")
    drawn: list[int] = []
    worker = _drop_worker(1000, blocker / "drop", rate=0.0, on_draw=drawn.append)
    results: list[Any] = []
    worker.result.connect(results.append)
    worker.run()
    assert results == []
    assert drawn == []
    assert worker.failure.startswith("the drop directory could not be created: ")
    items = worker._items
    assert isinstance(items, types.GeneratorType)
    assert inspect.getgeneratorstate(items) == inspect.GEN_CLOSED  # closed as paced would


def test_a_send_batch_still_paces_between_messages(monkeypatch: pytest.MonkeyPatch) -> None:
    # A control for the batch-of-one tests: that batch ends at once because no pause follows the
    # last message, not because pacing went away. Three messages at 20 a second take two pauses
    # of 0.05 seconds. Whether a third pause follows the last is left to the batch-of-one tests,
    # not timed here.
    sent: list[str] = []
    worker = _send_worker(3, sent, monkeypatch, rate=20.0)
    started = time.monotonic()
    worker.run()
    elapsed = time.monotonic() - started
    assert sent == ["X1", "X2", "X3"]
    assert elapsed >= 0.09, f"expected two pauses of 0.05 s, took {elapsed:.3f} s"


def test_paced_leaves_a_closeable_source_that_is_no_generator_alone() -> None:
    """A file or a cursor passed as a batch is its caller's to close: paced closes generators only
    (BACKLOG #8525)."""

    class Rows:
        """Its own iterator, as a file or a cursor is, with a close."""

        closed = False

        def __init__(self) -> None:
            self._rows = iter("abc")

        def __iter__(self) -> Rows:
            return self

        def __next__(self) -> str:
            return next(self._rows)

        def close(self) -> None:
            self.closed = True

    rows = Rows()
    stop = threading.Event()
    for _item in mllp.paced(rows, stop, 0.0):
        stop.set()
    assert not rows.closed
