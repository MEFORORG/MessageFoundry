# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A reload landing while an inline row's Router runs (BACKLOG #5707, limb A).

The router worker reads the inline gates, awaits the Router, then runs the inline transform. A
reload during that await used to pair gates computed for the old graph with the new graph, so a
handler that now calls ``db_lookup`` ran with no lookup runner and was dead-lettered.

Every test holds the Router on its worker thread and runs a real :meth:`RegistryRunner.reload`
meanwhile. Synthetic HL7 only; the lookup executor's query is stubbed, so no database is reached.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.db_lookup import db_lookup
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    DatabaseLookupSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.stage_dispatcher import LaneItemResult, LaneResultKind
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, Stage
from messagefoundry.transports.database import DatabaseLookupExecutor
from messagefoundry.transports.file import FileDestination

_TERMINAL = {MessageStatus.PROCESSED.value, MessageStatus.ERROR.value}


def _hl7(control_id: str) -> str:
    return (
        f"MSH|^~\\&|APP|FAC|RCV|RCVF|20260101120000||ADT^A01|{control_id}|P|2.5.1\r"
        "PID|1||100^^^H^MR||DOE^JANE\r"
    )


class _Gate:
    """Holds the Router's first ``holds`` calls until the test releases each one."""

    def __init__(self, holds: int = 1) -> None:
        self.holds = holds
        self.calls = 0
        self.entered = threading.Semaphore(0)
        self.resume = threading.Semaphore(0)
        self._lock = threading.Lock()

    def pause(self) -> None:
        with self._lock:
            self.calls += 1
            hold = self.calls <= self.holds
        if hold:
            self.entered.release()
            assert self.resume.acquire(timeout=60), "the test never released the Router"

    async def reached(self) -> None:
        assert await asyncio.to_thread(self.entered.acquire, True, 60), "the Router never ran"

    def release(self) -> None:
        self.resume.release()


def _deliver(msg: Any) -> Send:
    return Send("file_out", msg)


def _graph(
    root: Path,
    route: Any,
    *,
    handler: Any = _deliver,
    with_lookup: bool = False,
) -> Registry:
    reg = Registry()
    reg.add_outbound(
        OutboundConnection(
            "file_out",
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(root / "out"), "filename": "{MSH-10}.hl7"}
            ),
        )
    )
    reg.add_inbound(
        InboundConnection(
            "file_in",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(root / "in"), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
            inline=True,
        )
    )
    reg.add_router("r", route)
    reg.add_handler("h", handler)
    if with_lookup:
        reg.add_lookup(
            DatabaseLookupSpec(name="clarity", settings={"server": "db.local", "database": "C"})
        )
    return reg


def _without_inbound(reg: Registry) -> Registry:
    del reg.inbound["file_in"]
    return reg


def _gated(gate: _Gate) -> Callable[[Message], list[str]]:
    def route(_msg: Message) -> list[str]:
        gate.pause()
        return ["h"]

    return route


def _plain(_msg: Message) -> list[str]:
    return ["h"]


def _uses_lookup(msg: Message) -> Send:
    db_lookup("clarity", "SELECT 1", {})
    return Send("file_out", msg)


@pytest.fixture
async def store(tmp_path: Path):
    (tmp_path / "in").mkdir()
    (tmp_path / "out").mkdir()
    s = await MessageStore.open(tmp_path / "engine.db")
    yield s
    await s.close()


@pytest.fixture
def lookups(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    async def query(
        _self: DatabaseLookupExecutor,
        connection: str,
        _statement: str,
        _params: Mapping[str, Any] | None,
    ) -> list[dict[str, Any]]:
        seen.append(connection)
        return []

    monkeypatch.setattr(DatabaseLookupExecutor, "query", query)
    return seen


_MODE: dict[str, str] = {}


@pytest.fixture(autouse=True, params=["pooled", "per_lane"])
def _claim_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test runs under both claim modes: they stop and respawn a lane differently."""
    monkeypatch.setitem(_MODE, "claim", request.param)


async def _start(reg: Registry, store: MessageStore) -> RegistryRunner:
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        claim_mode=_MODE["claim"],
        egress=EgressSettings(deny_by_default=False),
    )
    await runner.start()
    return runner


async def _enqueue(runner: RegistryRunner, store: MessageStore, control_id: str) -> str:
    mid = await store.enqueue_ingress(
        channel_id="file_in",
        raw=_hl7(control_id),
        control_id=control_id,
        message_type="ADT^A01",
    )
    runner._wake_lane(Stage.INGRESS, "file_in")
    return mid


async def _status(store: MessageStore, mid: str) -> str:
    row = await store.get_message(mid)
    assert row is not None
    return str(row["status"])


async def _settled(
    store: MessageStore, mid: str, timeout: float = 20.0, *, settle: frozenset[str] = frozenset()
) -> str:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        status = await _status(store, mid)
        if status in settle | _TERMINAL:
            return status
        await asyncio.sleep(0.02)
    return await _status(store, mid)


async def _delivered(root: Path, control_id: str, timeout: float = 10.0) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout
    path = root / "out" / f"{control_id}.hl7"
    while asyncio.get_running_loop().time() < deadline:
        if path.exists():
            return True
        await asyncio.sleep(0.02)
    return path.exists()


async def test_a_handler_that_now_uses_a_lookup_is_not_dead_lettered(
    store: MessageStore, tmp_path: Path, lookups: list[str]
) -> None:
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    try:
        mid = await _enqueue(runner, store, "LOOKUP1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain, handler=_uses_lookup, with_lookup=True))
        gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        assert lookups == ["clarity"]
    finally:
        gate.release()
        await runner.stop()


async def test_a_row_behind_the_reloaded_row_is_delivered_after_it(
    store: MessageStore,
    tmp_path: Path,
    lookups: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    real_send = FileDestination.send

    async def send(self: FileDestination, payload: Any, *a: Any, **k: Any) -> Any:
        text = payload.decode() if isinstance(payload, bytes) else str(payload)
        order.append(text.split("|")[9])
        return await real_send(self, payload, *a, **k)

    monkeypatch.setattr(FileDestination, "send", send)
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    try:
        m1 = await _enqueue(runner, store, "ORDER1")
        await gate.reached()
        m2 = await _enqueue(runner, store, "ORDER2")
        await runner.reload(_graph(tmp_path, _plain, handler=_uses_lookup, with_lookup=True))
        gate.release()
        assert await _settled(store, m1) == MessageStatus.PROCESSED.value
        assert await _settled(store, m2) == MessageStatus.PROCESSED.value
        assert order == ["ORDER1", "ORDER2"]
    finally:
        gate.release()
        await runner.stop()


async def _routed_waiting(store: MessageStore, mid: str) -> None:
    """The row took the split path: routed, and waiting for its inbound like any routed row."""
    assert await _settled(store, mid, settle=frozenset({MessageStatus.ROUTED.value})) == (
        MessageStatus.ROUTED.value
    )


async def test_an_inbound_dropped_during_the_router_takes_the_split_path(
    store: MessageStore, tmp_path: Path
) -> None:
    """BACKLOG #8411: the inline gates describe the replaced graph, so the row is not transformed
    inline on the served one; it is routed, and its routed row waits for the inbound."""
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    try:
        mid = await _enqueue(runner, store, "DROP1")
        await gate.reached()
        await runner.reload(_without_inbound(_graph(tmp_path, _plain)))
        gate.release()
        await _routed_waiting(store, mid)
        await asyncio.sleep(0.2)  # an inline commit, were there one, would land here
        assert await _status(store, mid) == MessageStatus.ROUTED.value
        assert not (tmp_path / "out" / "DROP1.hl7").exists()
    finally:
        gate.release()
        await runner.stop()


@pytest.mark.parametrize("keep_handler", [False, True], ids=["whole-feed", "outbound-only"])
async def test_a_reload_dropping_the_feed_routes_the_row_to_wait_for_its_inbound(
    keep_handler: bool, store: MessageStore, tmp_path: Path
) -> None:
    """Finishing the row on the replaced graph was measured to deliver it to the outbound the
    reload removed, where this refuses it. BACKLOG #8411: it is not dead-lettered either, as an
    inline transform on the served graph did; it takes the split path and waits for its inbound."""
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    try:
        mid = await _enqueue(runner, store, "FEEDGONE")
        await gate.reached()
        after = Registry()
        if keep_handler:
            after.add_handler("h", _deliver)
        await runner.reload(after)
        gate.release()
        await _routed_waiting(store, mid)
        await asyncio.sleep(0.2)  # a dead-letter, were there one, would land here
        assert await _status(store, mid) == MessageStatus.ROUTED.value
        cur = await store._db.execute(
            "SELECT COUNT(*) FROM queue WHERE stage = ?", (Stage.OUTBOUND.value,)
        )
        row = await cur.fetchone()
        assert row is not None and row[0] == 0, "an outbound row was committed"
        assert not (tmp_path / "out" / "FEEDGONE.hl7").exists()
    finally:
        gate.release()
        await runner.stop()


@pytest.mark.parametrize("restore_before_release", [True, False], ids=["both-held", "a-then-b"])
async def test_reload_a_drops_reload_b_restores_leaves_no_stopped_lane(
    restore_before_release: bool, store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    try:
        m1 = await _enqueue(runner, store, "AB1")
        await gate.reached()
        await runner.reload(_without_inbound(_graph(tmp_path, _plain)))
        if restore_before_release:
            await runner.reload(_graph(tmp_path, _plain))
            gate.release()
        else:
            gate.release()
            await _routed_waiting(store, m1)  # the split path, BACKLOG #8411
            await runner.reload(_graph(tmp_path, _plain))
        assert await _settled(store, m1) == MessageStatus.PROCESSED.value
        # The lane is alive: a later message on the restored inbound completes too.
        m2 = await _enqueue(runner, store, "AB2")
        assert await _settled(store, m2) == MessageStatus.PROCESSED.value
    finally:
        gate.release()
        await runner.stop()


async def test_repeated_reloads_terminate_and_the_row_completes(
    store: MessageStore, tmp_path: Path
) -> None:
    passes = RegistryRunner._INGRESS_RELOAD_REPASSES + 1
    gate = _Gate(holds=passes)
    route = _gated(gate)
    runner = await _start(_graph(tmp_path, route), store)
    try:
        mid = await _enqueue(runner, store, "REPEAT1")
        for _ in range(passes):
            await gate.reached()
            await runner.reload(_graph(tmp_path, route))
            gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        # An uncapped restart would make one more, unheld, Router call after the last reload.
        assert gate.calls == passes
    finally:
        for _ in range(passes):
            gate.release()
        await runner.stop()


@pytest.mark.parametrize("gate_closed", ["none", "stopping", "log_halted"])
async def test_a_restart_does_not_pass_the_stop_or_log_gate(
    gate_closed: str, store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = _graph(tmp_path, _plain)
    runner = RegistryRunner(
        _graph(tmp_path, _plain), store, egress=EgressSettings(deny_by_default=False)
    )
    if gate_closed == "stopping":
        runner._stop.set()
    elif gate_closed == "log_halted":
        monkeypatch.setattr(runner, "_inbound_log_halted", lambda _name: True)
    await store.enqueue_ingress(channel_id="file_in", raw=_hl7("GATE1"), control_id="GATE1")
    item = await store.claim_next_fifo("file_in", stage=Stage.INGRESS.value)
    assert item is not None
    assert runner._ingress_row_restarts("file_in", item, read, 0) is (gate_closed == "none")


class _Kill(BaseException):
    """Escapes every ``except Exception``, as a process-level fault in user code does."""


async def test_a_worker_death_on_the_second_pass_is_counted_once(
    store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()
    killed = threading.Event()

    def second(_msg: Message) -> list[str]:
        if not killed.is_set():
            killed.set()
            raise _Kill
        return ["h"]

    runner = await _start(_graph(tmp_path, _gated(gate)), store)
    deaths: list[str] = []
    real = runner._record_worker_death

    async def counted(worker: str, name: str, item: Any, exc: BaseException) -> None:
        deaths.append(item.id)
        await real(worker, name, item, exc)

    runner._record_worker_death = counted  # type: ignore[method-assign]
    try:
        mid = await _enqueue(runner, store, "DEATH1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, second))
        gate.release()
        for _ in range(500):
            if deaths:
                break
            await asyncio.sleep(0.02)
        assert killed.is_set()
        await asyncio.sleep(0.1)  # a second count, were there one, would land here
        assert len(deaths) == 1
        if _MODE["claim"] == "per_lane":
            # A per-lane worker is respawned, so the row completes and no second death is counted.
            assert await _settled(store, mid) == MessageStatus.PROCESSED.value
            assert len(deaths) == 1
        else:
            # A pooled serializer is not respawned, so the row is still there to read.
            cur = await store._db.execute(
                "SELECT worker_deaths FROM queue WHERE message_id = ? AND stage = ?",
                (mid, Stage.INGRESS.value),
            )
            row = await cur.fetchone()
            assert row is not None and row[0] == 1
    finally:
        gate.release()
        await runner.stop()


# --- BACKLOG #8411: a reload during the inline transform, and a stale non-single decision ---------


def _gated_handler(gate: _Gate) -> Callable[[Message], Send]:
    def handle(msg: Message) -> Send:
        gate.pause()
        return Send("file_out", msg)

    return handle


def _counted(calls: list[str], handlers: list[str]) -> Callable[[Message], list[str]]:
    def route(_msg: Message) -> list[str]:
        calls.append("route")
        return handlers

    return route


def _counting_handler(calls: list[str]) -> Callable[[Message], Send]:
    def handle(msg: Message) -> Send:
        calls.append("handle")
        return Send("file_out", msg)

    return handle


async def test_a_reload_during_the_inline_transform_commits_none_of_its_output(
    store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _plain, handler=_gated_handler(gate)), store)
    calls: list[str] = []
    try:
        mid = await _enqueue(runner, store, "XFORM1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain, handler=_counting_handler(calls)))
        gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        # The replaced handler's output was dropped; the served graph's handler made the delivery.
        assert calls == ["handle"]
        assert await _delivered(tmp_path, "XFORM1")
    finally:
        gate.release()
        await runner.stop()


async def test_a_reload_dropping_the_inbound_during_the_transform_commits_none_of_its_output(
    store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _plain, handler=_gated_handler(gate)), store)
    try:
        mid = await _enqueue(runner, store, "XDROP1")
        await gate.reached()
        await runner.reload(_without_inbound(_graph(tmp_path, _plain)))
        gate.release()
        # It takes the split path, whose routed row waits for the inbound like any other.
        assert await _settled(store, mid, settle=frozenset({MessageStatus.ROUTED.value})) == (
            MessageStatus.ROUTED.value
        )
        cur = await store._db.execute(
            "SELECT COUNT(*) FROM queue WHERE stage = ?", (Stage.OUTBOUND.value,)
        )
        row = await cur.fetchone()
        assert row is not None and row[0] == 0, "the replaced transform's output was committed"
        assert not (tmp_path / "out" / "XDROP1.hl7").exists()
    finally:
        gate.release()
        await runner.stop()


async def test_a_replaced_handlers_raise_during_a_reload_is_not_committed(
    store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()

    def raises(_msg: Message) -> Send:
        gate.pause()
        raise RuntimeError("the replaced handler's bug")

    calls: list[str] = []
    runner = await _start(_graph(tmp_path, _plain, handler=raises), store)
    try:
        mid = await _enqueue(runner, store, "RAISE1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain, handler=_counting_handler(calls)))
        gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        assert calls == ["handle"]
    finally:
        gate.release()
        await runner.stop()


async def test_a_replaced_handlers_raise_with_no_restart_takes_the_split_path(
    store: MessageStore, tmp_path: Path
) -> None:
    # The reload drops the inbound, so the row may not start again. Its replaced handler's error is
    # not committed as a dead-letter: the row is routed for the split path, as its output would be.
    gate = _Gate()

    def raises(_msg: Message) -> Send:
        gate.pause()
        raise RuntimeError("the replaced handler's bug")

    runner = await _start(_graph(tmp_path, _plain, handler=raises), store)
    try:
        mid = await _enqueue(runner, store, "RAISE2")
        await gate.reached()
        await runner.reload(_without_inbound(_graph(tmp_path, _plain)))
        gate.release()
        assert await _settled(store, mid, settle=frozenset({MessageStatus.ROUTED.value})) == (
            MessageStatus.ROUTED.value
        )
    finally:
        gate.release()
        await runner.stop()


@pytest.mark.parametrize("handlers", [[], ["h", "h"]], ids=["none", "several"])
async def test_a_stale_non_single_router_decision_is_not_committed(
    handlers: list[str], store: MessageStore, tmp_path: Path
) -> None:
    gate = _Gate()

    def stale(_msg: Message) -> list[str]:
        gate.pause()
        return handlers

    calls: list[str] = []
    runner = await _start(_graph(tmp_path, stale), store)
    try:
        mid = await _enqueue(runner, store, "STALE1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _counted(calls, ["h"])))
        gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        assert calls == ["route"], "the served graph's Router did not decide the row"
        assert await _delivered(tmp_path, "STALE1")
    finally:
        gate.release()
        await runner.stop()


# --- BACKLOG #8411 hold repairs: a stale Router raise, and a refused restart's gates ---------------


def _raising_router(gate: _Gate, raises: int) -> Callable[[Message], list[str]]:
    """Held like ``_gated``; its first ``raises`` calls raise once released, as a replaced graph's
    Router bug would."""

    def route(_msg: Message) -> list[str]:
        gate.pause()
        if gate.calls <= raises:
            raise RuntimeError("the replaced Router's bug")
        return ["h"]

    return route


def _no_policy(runner: RegistryRunner) -> list[str]:
    """Record every internal-error policy call, which a stale-graph raise must never reach."""
    calls: list[str] = []
    real = runner._apply_router_internal_error

    async def recorded(name: str, item: Any, exc: Exception) -> Any:
        calls.append(item.id)
        return await real(name, item, exc)

    runner._apply_router_internal_error = recorded  # type: ignore[method-assign]
    return calls


async def _ingress_row(store: MessageStore, mid: str) -> tuple[str, int] | None:
    cur = await store._db.execute(
        "SELECT status, attempts FROM queue WHERE message_id = ? AND stage = ?",
        (mid, Stage.INGRESS.value),
    )
    row = await cur.fetchone()
    return None if row is None else (str(row[0]), int(row[1]))


async def _pending_ingress(store: MessageStore, mid: str) -> tuple[str, int] | None:
    """The row's ingress state once it is back in the queue, or as it stands after the wait."""
    for _ in range(250):
        row = await _ingress_row(store, mid)
        if row is not None and row[0] == "pending":
            return row
        await asyncio.sleep(0.02)
    return await _ingress_row(store, mid)


async def test_a_stale_router_raise_on_a_dropped_inbound_goes_back_to_the_queue(
    store: MessageStore, tmp_path: Path
) -> None:
    """The reload removed the inbound, so the row may not start again. Its replaced Router's raise
    is not the policy's: the row goes back to the queue, as a row claimed after the reload does,
    and a reload restoring the inbound routes it."""
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _raising_router(gate, raises=1)), store)
    policy = _no_policy(runner)
    try:
        mid = await _enqueue(runner, store, "RDROP1")
        await gate.reached()
        await runner.reload(_without_inbound(_graph(tmp_path, _plain)))
        gate.release()
        row = await _pending_ingress(store, mid)
        assert row is not None and row[0] == "pending", row
        assert await _status(store, mid) != MessageStatus.ERROR.value
        assert policy == []
        await runner.reload(_graph(tmp_path, _plain))
        assert await _settled(store, mid, timeout=30.0) == MessageStatus.PROCESSED.value
        assert policy == []
    finally:
        gate.release()
        await runner.stop()


async def test_a_stale_router_raise_under_a_closed_log_gate_goes_back_unrouted(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _raising_router(gate, raises=1)), store)
    policy = _no_policy(runner)
    halted: set[str] = set()
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda name: name in halted)
    try:
        mid = await _enqueue(runner, store, "RGATE1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain))
        halted.add("file_in")
        gate.release()
        row = await _pending_ingress(store, mid)
        assert row is not None and row[0] == "pending", row
        assert row[1] == 0, "the hand-back spent an attempt"
        assert await _status(store, mid) == MessageStatus.RECEIVED.value
        assert policy == []
        # The lane parked rather than stopping: once the gate lifts, the row is routed.
        halted.clear()
        runner._wake_log_gated()
        assert await _settled(store, mid, timeout=30.0) == MessageStatus.PROCESSED.value
    finally:
        gate.release()
        await runner.stop()


async def test_a_parked_stale_raise_keeps_its_batch_behind_it(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A per-lane worker claims two rows in one batch. The first is parked by a stale Router raise
    under a closed gate; the second goes back behind it, unrouted, rather than being routed past."""
    if _MODE["claim"] != "per_lane":
        pytest.skip("the per-lane batch loop; a pooled dispatcher releases its own tail")
    gate = _Gate()
    runner = RegistryRunner(
        _graph(tmp_path, _raising_router(gate, raises=1)),
        store,
        poll_interval=0.02,
        claim_mode="per_lane",
        fifo_claim_batch=2,
        egress=EgressSettings(deny_by_default=False),
    )
    halted: set[str] = set()
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda name: name in halted)
    first = await store.enqueue_ingress(
        channel_id="file_in", raw=_hl7("BATCH1"), control_id="BATCH1", message_type="ADT^A01"
    )
    second = await store.enqueue_ingress(
        channel_id="file_in", raw=_hl7("BATCH2"), control_id="BATCH2", message_type="ADT^A01"
    )
    await runner.start()
    try:
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain))
        halted.add("file_in")
        gate.release()
        head = await _pending_ingress(store, first)
        assert head is not None and head[0] == "pending", head
        row = await _pending_ingress(store, second)
        assert row is not None and row[0] == "pending", row
        assert await _status(store, second) == MessageStatus.RECEIVED.value
        halted.clear()
        runner._wake_log_gated()
        assert await _settled(store, first, timeout=30.0) == MessageStatus.PROCESSED.value
        assert await _settled(store, second, timeout=30.0) == MessageStatus.PROCESSED.value
    finally:
        gate.release()
        await runner.stop()


async def test_a_failed_tail_release_after_a_park_re_pends_the_tail(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As above, but releasing the second row fails. It is re-pended while the worker holds the
    lane, as the claim gate's hand-back does, so the worker goes on rather than ending with the
    row left in flight."""
    if _MODE["claim"] != "per_lane":
        pytest.skip("the per-lane batch loop; a pooled dispatcher releases its own tail")
    gate = _Gate()
    runner = RegistryRunner(
        _graph(tmp_path, _raising_router(gate, raises=1)),
        store,
        poll_interval=0.02,
        claim_mode="per_lane",
        fifo_claim_batch=2,
        egress=EgressSettings(deny_by_default=False),
    )
    halted: set[str] = set()
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda name: name in halted)
    first = await store.enqueue_ingress(
        channel_id="file_in", raw=_hl7("TAIL1"), control_id="TAIL1", message_type="ADT^A01"
    )
    second = await store.enqueue_ingress(
        channel_id="file_in", raw=_hl7("TAIL2"), control_id="TAIL2", message_type="ADT^A01"
    )
    cur = await store._db.execute(
        "SELECT id FROM queue WHERE message_id = ? AND stage = ?", (second, Stage.INGRESS.value)
    )
    tail_row = await cur.fetchone()
    assert tail_row is not None
    failed: list[list[str]] = []
    real_release = store.release_claimed

    async def release(ids: Any, now: float | None = None) -> None:
        if tail_row[0] in ids and not failed:
            failed.append(list(ids))
            raise RuntimeError("the store refused the release")
        await real_release(ids, now)

    monkeypatch.setattr(store, "release_claimed", release)
    await runner.start()
    try:
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain))
        halted.add("file_in")
        gate.release()
        row = await _pending_ingress(store, second)
        assert failed, "the tail release was never attempted"
        assert row is not None and row[0] == "pending", row
        halted.clear()
        runner._wake_log_gated()
        assert await _settled(store, first, timeout=30.0) == MessageStatus.PROCESSED.value
        assert await _settled(store, second, timeout=30.0) == MessageStatus.PROCESSED.value
    finally:
        gate.release()
        await runner.stop()


async def test_a_pooled_park_of_a_stale_raise_is_a_hand_back(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The park runs nothing to completion, so it leaves the lane's infra-fault streak and
    lane_stuck latch as they were, as the pooled claim gate's hand-back does."""
    if _MODE["claim"] != "pooled":
        pytest.skip("the pooled dispatcher's result; a per-lane worker has none")
    results: list[LaneItemResult] = []
    real = RegistryRunner._dispatch_ingress

    async def recorded(self: RegistryRunner, lane: str, item: Any) -> LaneItemResult:
        result = await real(self, lane, item)
        results.append(result)
        return result

    monkeypatch.setattr(RegistryRunner, "_dispatch_ingress", recorded)
    gate = _Gate()
    runner = await _start(_graph(tmp_path, _raising_router(gate, raises=1)), store)
    halted: set[str] = set()
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda name: name in halted)
    try:
        mid = await _enqueue(runner, store, "HANDBACK1")
        await gate.reached()
        await runner.reload(_graph(tmp_path, _plain))
        halted.add("file_in")
        gate.release()
        row = await _pending_ingress(store, mid)
        assert row is not None and row[0] == "pending", row
        for _ in range(250):  # the row is pending before the adapter returns its result
            retries = [r for r in results if r.kind is LaneResultKind.RETRY]
            if retries:
                break
            await asyncio.sleep(0.02)
        assert retries, results
        assert all(r.hand_back for r in retries), retries
        halted.clear()
        runner._wake_log_gated()
        assert await _settled(store, mid, timeout=30.0) == MessageStatus.PROCESSED.value
    finally:
        gate.release()
        await runner.stop()


async def test_a_stale_router_raise_at_the_reload_cap_routes_once_more(
    store: MessageStore, tmp_path: Path
) -> None:
    """Every capped pass's Router raises on a graph a reload replaced. None of those raises takes
    the policy: the row is routed one final time on the served graph, whose Router succeeds."""
    passes = RegistryRunner._INGRESS_RELOAD_REPASSES + 1
    gate = _Gate(holds=passes)
    route = _raising_router(gate, raises=passes)
    runner = await _start(_graph(tmp_path, route), store)
    policy = _no_policy(runner)
    try:
        mid = await _enqueue(runner, store, "RCAP1")
        for _ in range(passes):
            await gate.reached()
            await runner.reload(_graph(tmp_path, route))
            gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        assert gate.calls == passes + 1
        assert policy == []
    finally:
        for _ in range(passes):
            gate.release()
        await runner.stop()


async def test_a_stale_router_raise_on_the_final_pass_takes_the_policy(
    store: MessageStore, tmp_path: Path
) -> None:
    """The bound on a run of reloads: the final pass past the cap has no recheck, so its raise takes
    the policy even though another reload landed during it. Without that bound the row would start
    again and its next, unheld, Router call would succeed."""
    passes = RegistryRunner._INGRESS_RELOAD_REPASSES + 2
    gate = _Gate(holds=passes)
    route = _raising_router(gate, raises=passes)
    runner = await _start(_graph(tmp_path, route), store)
    policy = _no_policy(runner)
    try:
        mid = await _enqueue(runner, store, "RFINAL1")
        for _ in range(passes):
            await gate.reached()
            await runner.reload(_graph(tmp_path, route))
            gate.release()
        assert await _settled(store, mid) == MessageStatus.ERROR.value
        assert gate.calls == passes
        assert len(policy) == 1
    finally:
        for _ in range(passes):
            gate.release()
        await runner.stop()


async def test_a_refused_restart_does_not_run_the_served_graph_behind_the_old_gates(
    store: MessageStore, tmp_path: Path, lookups: list[str]
) -> None:
    """The last reload lands at the cap, so the row may not start again, and its handler now calls
    ``db_lookup``, which the old graph's inline gates never admitted. Run inline on the served graph
    it had no lookup runner and was dead-lettered; the split path gives it one."""
    passes = RegistryRunner._INGRESS_RELOAD_REPASSES + 1
    gate = _Gate(holds=passes)
    route = _gated(gate)
    runner = await _start(_graph(tmp_path, route), store)
    try:
        mid = await _enqueue(runner, store, "GATES1")
        for i in range(passes):
            await gate.reached()
            last = i == passes - 1
            await runner.reload(
                _graph(tmp_path, route, handler=_uses_lookup, with_lookup=True)
                if last
                else _graph(tmp_path, route)
            )
            gate.release()
        assert await _settled(store, mid) == MessageStatus.PROCESSED.value
        assert lookups == ["clarity"]
    finally:
        for _ in range(passes):
            gate.release()
        await runner.stop()
