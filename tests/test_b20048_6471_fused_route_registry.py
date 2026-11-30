# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The fused route path runs the Router under the graph it read on the loop (vault BACKLOG #6471,
the route half; the transform half was BACKLOG #5708).

``_fused_route_and_handoff`` builds the router-phase RunContext on the loop from the live graph's
code sets, then waits for a thread on the route executor. Before the fix, ``_run_fused_route`` read
``self.registry`` again on that thread, so a reload that swapped the graph in that wait ran the new
graph's Router under the old graph's code sets, and routed the row by a graph it was never read
against. The test swaps the graph exactly there: in the executor's ``submit``, before the body runs.
Synthetic HL7 only.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Executor, Future
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, OutboxItem, Stage

ADT = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "fused_route.db")
    yield s
    await s.close()


def _graph(handler: str) -> Registry:
    """IB -> r -> ``handler`` -> OB. The Router names ``handler``, so the handler the fused route
    hands off to says which graph's Router ran."""
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "IB",
            ConnectionSpec(ConnectorType.FILE, {"directory": "/tmp/mefor-in", "pattern": "*.hl7"}),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection("OB", ConnectionSpec(ConnectorType.FILE, {"directory": "/tmp/out"}))
    )
    reg.add_router("r", lambda m: [handler])
    reg.add_handler(handler, lambda m: Send("OB", m))
    return reg


class _SwapThenRun(Executor):
    """An executor that, as the reload race would, swaps the runner's graph after the dispatch was
    queued and before the body runs, then runs the body on the calling thread."""

    def __init__(self, runner: RegistryRunner, swap_to: Registry) -> None:
        self._runner = runner
        self._swap_to = swap_to

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        self._runner.registry = self._swap_to
        fut: Future[Any] = Future()
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:  # noqa: BLE001 - handed to the awaiting loop as-is
            fut.set_exception(exc)
        return fut


class _FakeSyncPool:
    @contextmanager
    def acquire(self) -> Iterator[Any]:
        yield object()


async def test_a_reload_during_the_executor_wait_does_not_change_the_routing_graph(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = _graph("h_old"), _graph("h_new")
    runner = RegistryRunner(old, store, egress=EgressSettings(deny_by_default=False))
    handed: list[list[str]] = []

    def _route_handoff_sync(conn: Any, **kw: Any) -> bool:
        handed.append([h for h, _ in kw["handlers"]])
        return True

    monkeypatch.setattr(store, "sync_handoff_pool", lambda stage: _FakeSyncPool(), raising=False)
    monkeypatch.setattr(store, "route_handoff_sync", _route_handoff_sync, raising=False)
    runner._fuse_route_executor = _SwapThenRun(runner, new)  # type: ignore[assignment]
    item = OutboxItem(
        id="ing-1",
        message_id="m-1",
        channel_id="IB",
        destination_name=None,
        payload=ADT,
        attempts=1,
        stage=Stage.INGRESS.value,
    )

    result = await runner._fused_route_and_handoff("IB", old.inbound["IB"], item)

    assert runner.registry is new  # the swap really landed inside the executor wait
    assert result.route_exc is None and result.handoff_exc is None
    assert result.names == ["h_old"]  # routed by the graph its code sets came from
    assert handed == [["h_old"]]
