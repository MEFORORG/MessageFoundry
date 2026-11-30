# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #6471, the route half: the fused route body runs the Router on the graph read on the loop.

``_fused_route_and_handoff`` reads the inbound and the run context on the loop, then runs the
Router on the route executor. If a reload swaps ``runner.registry`` while the body waits for an
executor thread, the Router must still run on the graph the loop read, not the swapped-in one, as
the transform half has done since #5708. The executor here swaps the registry at submit time, which
is the window a concurrent reload would land in. Synthetic HL7 only.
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
from messagefoundry.store import MessageStore, OutboxItem, Stage

RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "fused.db")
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


class _Pool:
    @contextmanager
    def acquire(self, timeout: float | None = None) -> Iterator[Any]:
        yield object()


class _ReloadOnSubmit(ThreadPoolExecutor):
    """Swaps the runner's registry when the fused body is handed to the executor."""

    def __init__(self, swap: Callable[[], None]) -> None:
        super().__init__(max_workers=1, thread_name_prefix="t-reload")
        self._swap = swap

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        self._swap()
        return super().submit(fn, *args, **kwargs)


async def test_fused_route_runs_on_the_graph_read_on_the_loop(
    store: MessageStore, tmp_path: Path
) -> None:
    inbox = tmp_path / "in"
    inbox.mkdir()
    old = _reg(inbox, tmp_path / "out", "h_old")
    new = _reg(inbox, tmp_path / "out", "h_new")
    runner = RegistryRunner(
        old, store, claim_mode="pooled", egress=EgressSettings(deny_by_default=False)
    )
    handed: list[list[str]] = []

    def route_handoff_sync(conn: Any, **kw: Any) -> bool:
        handed.append([h for h, _ in kw["handlers"]])
        return True

    store.sync_handoff_pool = lambda stage: _Pool()  # type: ignore[attr-defined]
    store.route_handoff_sync = route_handoff_sync  # type: ignore[attr-defined]

    def reload() -> None:
        runner.registry = new

    executor = _ReloadOnSubmit(reload)
    runner._fuse_route_executor = executor
    ic = runner.registry.inbound["file_in"]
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
        result = await runner._fused_route_and_handoff("file_in", ic, item)
    finally:
        executor.shutdown(wait=True)

    assert runner.registry is new  # the reload landed before the body ran
    assert result.route_exc is None
    assert result.names == ["h_old"]  # the Router of the graph the loop read
    assert handed == [["h_old"]]
