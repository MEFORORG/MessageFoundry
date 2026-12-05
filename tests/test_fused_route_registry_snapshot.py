# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The fused route hop routes against ONE graph, read on the loop (ADR 0071 B5).

``_fused_route_and_handoff`` builds the router RunContext on the loop and runs ``route_only`` on
the route executor. A reload can swap ``runner.registry`` while the hop waits for an executor
thread. The body must then still route against the graph the loop read, so a row never runs one
graph's code sets with another graph's Router, or meets a Router the swapped-in graph dropped.

The swap is made by the executor's own ``submit``, so it lands exactly between the loop's read and
the body's run, with no timing involved.

Deliberately ASCII-only: pytest echoes a failing body to a cp1252 console on Windows.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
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
from messagefoundry.store import MessageStatus, MessageStore, OutboxItem, Stage

RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "snapshot.db")
    yield s
    await s.close()


def _reg(inbox: Path, outdir: Path, handler: str) -> Registry:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "file_in",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(inbox), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection(
            "OB1",
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(outdir), "filename": "{MSH-10}.hl7"}
            ),
        )
    )
    reg.add_router("r", lambda m: [handler])
    reg.add_handler(handler, lambda m: Send("OB1", "OUTBODY"))
    return reg


class _FakeSyncPool:
    @contextmanager
    def acquire(self, timeout: float | None = None) -> Iterator[Any]:
        yield object()


class _SwapOnSubmit(ThreadPoolExecutor):
    """Runs ``swap`` on the loop thread as the hop is handed over, as a reload landing then would."""

    def __init__(self, swap: Callable[[], None]) -> None:
        super().__init__(max_workers=1, thread_name_prefix="t-fuse-swap")
        self._swap = swap

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        self._swap()
        return super().submit(fn, *args, **kwargs)


async def test_a_reload_during_the_fused_route_hop_does_not_change_its_graph(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox, outdir = tmp_path / "in", tmp_path / "out"
    inbox.mkdir()
    outdir.mkdir()
    served = _reg(inbox, outdir, "h_old")
    reloaded = _reg(inbox, outdir, "h_new")
    runner = RegistryRunner(
        served, store, claim_mode="pooled", egress=EgressSettings(deny_by_default=False)
    )
    handed: list[list[str]] = []

    def _route_handoff_sync(conn: Any, **kwargs: Any) -> bool:
        handed.append([h for h, _ in kwargs["handlers"]])
        return True

    store.sync_handoff_pool = lambda stage: _FakeSyncPool()  # type: ignore[attr-defined]
    store.route_handoff_sync = _route_handoff_sync  # type: ignore[attr-defined]

    def _reload() -> None:
        runner.registry = reloaded

    executor = _SwapOnSubmit(_reload)
    runner._fuse_route_executor = executor
    item = OutboxItem(
        id="ing-1",
        message_id="m-1",
        channel_id="file_in",
        destination_name=None,
        payload=RAW,
        attempts=1,
        stage=Stage.INGRESS.value,
    )
    try:
        result = await runner._fused_route_and_handoff("file_in", served.inbound["file_in"], item)
    finally:
        executor.shutdown(wait=True)
    assert runner.registry is reloaded  # control: the swap did land mid-hop
    assert result.route_exc is None and result.handoff_exc is None
    assert result.names == ["h_old"]
    assert handed == [["h_old"]]
    assert result.disposition is MessageStatus.ROUTED
