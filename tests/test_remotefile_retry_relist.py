# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8349: open findings from engine PR 3196 on the remote poll's retry pass.

Item 1: a retry slot was judged on the poll's own listing unless a retrieve had begun since it, so a
listing that aged with elapsed time alone (a slow ledger read, a store call) could hand off a body
rewritten in that time on a listing with no size. The pass now also lists again once its listing is
``RELIST_AFTER_SECONDS`` old.

Item 9: ``after_read = "delete"`` asked for ``processed_subdir``, which it never uses, so a share that
refused that check aborted the poll before it listed anything.

Item 12: tests the PR left out: the retrieve count moves when a retrieve begins, failed or not, and a
relist that fails after an earlier slot ran.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from messagefoundry.transports import remotefile
from messagefoundry.transports.remotefile import _Listed, _RemoteError
from tests.test_remotefile_leave_replacement import _StampedClient
from tests.test_remotefile_readonly_leave import (
    _BAD,
    _GOOD,
    _REFUSED,
    _leave,
    _make_due,
    _retrieved,
)
from tests.test_remotefile_transport import _FakeClient, _FakeLedger, _RecordingHandler, _src

_PARTIAL = b"MSH|^~\\&|PARTIAL"


class _NoSizeClient(_StampedClient):
    def list_entries(self, remote_dir: str) -> list[_Listed]:
        return [e._replace(size=0, size_known=False) for e in super().list_entries(remote_dir)]


async def _due_with_an_ingested_neighbour(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Any, _NoSizeClient]:
    """A leave source whose ``z.hl7`` is a remembered reject due its retry, settled, beside an
    ``a.hl7`` already ingested, on a listing with no size."""
    client = _NoSizeClient({"/in/z.hl7": _BAD}, {"/in/z.hl7": "1", "/in/a.hl7": "1"})
    client._rename_exc = _REFUSED
    src = _leave(monkeypatch, client)
    await src._poll_once()
    await src._poll_once()  # z is rejected and remembered
    client.files["/in/a.hl7"] = _GOOD
    await src._poll_once()
    await src._poll_once()  # a is ingested
    assert src._handler.bodies == [_GOOD], "the premise: a is ingested"
    _make_due(src, "z.hl7")
    await src._poll_once()  # z takes the slot and settles
    return src, client


async def test_a_retry_on_a_listing_aged_by_a_slow_ledger_read_is_listed_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No retrieve runs before z's slot, so only the listing's age can send the pass to list again.

    Red on the base: z's partial body is handed off, judged on the poll's first listing."""
    monkeypatch.setattr(remotefile, "RELIST_AFTER_SECONDS", 0.05)
    src, client = await _due_with_an_ingested_neighbour(monkeypatch)
    src._processed_seen.clear()  # so a's skip reads the ledger, a store call that takes time
    ledger = src.processed_ledger
    held = ledger.is_processed
    rewritten = False

    async def slow(file_key: str) -> bool:
        nonlocal rewritten
        if not rewritten:
            rewritten = True
            client.files["/in/z.hl7"] = _PARTIAL  # a partner rewrites z meanwhile
            client.mtimes["/in/z.hl7"] = "2"
            await asyncio.sleep(0.1)
        return bool(await held(file_key))

    ledger.is_processed = slow
    before = _retrieved(client, "/in/a.hl7")
    await src._poll_once()
    assert rewritten, "the premise: a's ledger read ran"
    assert _retrieved(client, "/in/a.hl7") == before, "the premise: nothing was retrieved before z"
    assert _PARTIAL not in src._handler.bodies, "the partial must not be handed off"


async def test_a_fresh_listing_with_no_retrieve_since_lists_once_and_runs_the_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 12: ``list_calls == 1`` alone holds for a poll with no slot too, so the slot must be
    seen to run."""
    client = _FakeClient(files={"/in/z.hl7": _BAD}, rename_exc=_REFUSED)
    src = _leave(monkeypatch, client)
    await src._poll_once()
    await src._poll_once()  # z is rejected and remembered
    _make_due(src, "z.hl7")
    await src._poll_once()  # z takes the slot and settles
    client.list_calls = 0
    before = _retrieved(client, "/in/z.hl7")
    await src._poll_once()
    assert client.list_calls == 1
    assert _retrieved(client, "/in/z.hl7") == before + 1, "the slot ran on the poll's own listing"


async def test_a_retrieve_counts_when_it_begins_even_if_it_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 12: the counter-at-begin rule. A failed retrieve takes time too, so the slot after it
    must be judged on a listing taken after it."""
    client = _FakeClient(files={"/in/z.hl7": _BAD}, rename_exc=_REFUSED)
    src = _leave(monkeypatch, client)
    await src._poll_once()
    await src._poll_once()  # z is rejected and remembered
    client.files["/in/a.hl7"] = _GOOD
    _make_due(src, "z.hl7")
    await src._poll_once()  # a is first seen; z takes the slot and settles
    real = client.retrieve

    def failing_for_a(path: str, *, max_bytes: int | None = None) -> bytes:
        if path == "/in/a.hl7":
            client.ops.append(("retrieve", path))
            raise _RemoteError("synthetic locked file", permanent=False)
        return real(path, max_bytes=max_bytes)

    monkeypatch.setattr(client, "retrieve", failing_for_a)
    client.list_calls = 0
    await src._poll_once()
    assert _retrieved(client, "/in/a.hl7") >= 1, "the premise: a's retrieve began and failed"
    assert client.list_calls == 2, "the slot after a failed retrieve lists again"


async def test_a_relist_that_fails_after_an_earlier_slot_ran_keeps_the_rest_due(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Item 12: the relist failure in the middle of the pass. The first slot's work stands, and
    every slot after the failure stays due with no sighting."""
    client = _FakeClient(files={"/in/y.hl7": _BAD, "/in/z.hl7": _BAD}, rename_exc=_REFUSED)
    src = _leave(monkeypatch, client, poll_max_files=20)  # a retry allowance of two
    await src._poll_once()
    await src._poll_once()  # both are rejected and remembered
    _make_due(src, "y.hl7", 1.0)
    _make_due(src, "z.hl7", 2.0)
    await src._poll_once()  # both take a slot and settle
    listed = client.list_dir
    calls = 0

    def second_fails(remote_dir: str) -> list[tuple[str, int]]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise _RemoteError("synthetic listing failure", permanent=False)
        return listed(remote_dir)

    monkeypatch.setattr(client, "list_dir", second_fails)
    before_y, before_z = _retrieved(client, "/in/y.hl7"), _retrieved(client, "/in/z.hl7")
    await src._poll_once()
    assert calls == 2, "the relist before the second slot ran, and failed"
    assert _retrieved(client, "/in/y.hl7") == before_y + 1, "the first slot ran"
    assert _retrieved(client, "/in/z.hl7") == before_z, "the second slot did not"
    assert src._stuck["z.hl7"][0].due <= time.monotonic(), "it stays due"
    assert "z.hl7" not in src._settle_seen
    assert "could not list" in caplog.text


class _RefusingProcessedDir(_FakeClient):
    """A share that refuses the check of ``.processed``, as an SFTP server does when ``stat`` of a
    path the account may not see answers permission denied."""

    def ensure_dir(self, remote_dir: str) -> bool:
        if remote_dir.endswith("/.processed"):
            self.dirs.append(remote_dir)
            raise _RemoteError("SFTP operation failed: PermissionError", permanent=False)
        return super().ensure_dir(remote_dir)


async def test_a_delete_poll_asks_only_for_the_error_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item 9. Red on the base: the refused ``.processed`` check aborts the poll."""
    client = _RefusingProcessedDir(files={"/in/a.hl7": _GOOD})
    src = _src(monkeypatch, client, after_read="delete")
    src._handler = _RecordingHandler()
    for _ in range(2):
        await src._poll_once()
    assert src._handler.bodies == [_GOOD]
    assert client.files == {}
    assert "/in/.processed" not in client.dirs


async def test_a_move_poll_still_asks_for_both_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control for item 9: ``move`` uses ``.processed``, so it still asks for it."""
    client = _FakeClient(files={})
    src = _src(monkeypatch, client, after_read="move")
    src._handler = _RecordingHandler()
    src.processed_ledger = _FakeLedger()
    await src._poll_once()
    assert client.dirs == ["/in/.processed", "/in/.error"]
