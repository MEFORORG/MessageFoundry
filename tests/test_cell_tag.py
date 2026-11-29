# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Message cells bound to their channel and preset criteria bound to their owner (BACKLOG #2593).

The unit half pins the builders: the bound column is in the tag, each cell and each table has its own
tag, and the tag keeps the cell's name. The integration half runs the cross-backend contract in
``tests/_cell_tag_contract.py`` on SQLite; the Postgres and SQL Server legs run the same contract from
``tests/test_postgres_store.py`` and ``tests/test_sqlserver_store.py``. The SQLite-only half covers
the on-open seal pass, rotation and the restore-verify cell list.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import copy
import json
import logging
import pathlib
import sqlite3
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import messagefoundry
from messagefoundry.store import MessageStore, cell_tag
from messagefoundry.store.cell_tag import (
    MESSAGE_TAG_CELLS,
    MESSAGE_TAG_FAILED_ACTION,
    NONCONFORMING_ROW_ID,
    PRESET_TAG_FAILED_ACTION,
    BlankCellError,
    CellTagError,
    CorruptCellError,
    KeylessSealedCellError,
    NonTextCellError,
    UnmarkedCellError,
    dead_letter_on_cell_tag,
    dead_letters_on_cell_tag,
    message_cell_aad,
    open_listed_cell,
    open_message_cell,
    open_preset_criteria,
    open_tagged_cell,
    preset_criteria_aad,
    report_cell_tag_failure,
    report_cell_tag_failures,
    row_tag_aad,
    row_tag_columns,
    withhold_message_cells,
    withhold_refused_cell,
)
from messagefoundry.store.cipher_cells import SQLITE_CIPHER_CELLS
from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherError,
    CipherUnavailableError,
    UnauthenticatedCipherError,
    UnmarkedCipherError,
    aad_cell_name,
    cell_aad,
    generate_key,
    make_cipher,
)
from messagefoundry.store.store import MessageStatus
from tests._cell_tag_contract import assert_cell_tag_contract

_RAW = "MSH|^~\\&|SYNTH|F|R|RF|20260101||ADT^A01|CT9|P|2.5.1\rPID|1||SYNTH-300\r"


def test_the_channel_and_the_cell_are_in_the_message_tag() -> None:
    base = message_cell_aad("raw", message_id="m1", channel_id="IB_A")
    assert message_cell_aad("raw", message_id="m1", channel_id="IB_B") != base
    assert message_cell_aad("raw", message_id="m2", channel_id="IB_A") != base
    assert message_cell_aad("summary", message_id="m1", channel_id="IB_A") != base
    assert base != cell_aad("messages", "raw", "m1")  # not the old id-only tag
    for column in MESSAGE_TAG_CELLS:
        aad = message_cell_aad(column, message_id="m1", channel_id="IB_A")
        assert aad_cell_name(aad) == ("messages", column)
    with pytest.raises(ValueError, match="not a tagged message cell"):
        message_cell_aad("status", message_id="m1", channel_id="IB_A")


def test_the_owner_is_in_the_preset_tag() -> None:
    base = preset_criteria_aad(preset_id="p1", owner_user_id="u1")
    assert preset_criteria_aad(preset_id="p1", owner_user_id="u2") != base
    assert preset_criteria_aad(preset_id="p2", owner_user_id="u1") != base
    assert aad_cell_name(base) == ("search_presets", "criteria")
    assert base != cell_aad("search_presets", "criteria", "p1")


def test_row_tag_reads_the_bound_columns_off_a_row() -> None:
    assert row_tag_columns("messages", "raw") == ("id", "channel_id")
    assert row_tag_columns("search_presets", "criteria") == ("id", "owner_user_id")
    assert row_tag_columns("users", "totp_secret") == ("id",)
    row = {"id": "m1", "channel_id": "IB_A"}
    assert row_tag_aad("messages", "error", row) == message_cell_aad(
        "error", message_id="m1", channel_id="IB_A"
    )
    assert row_tag_aad("users", "totp_secret", {"id": "u1"}) == cell_aad(
        "users", "totp_secret", "u1"
    )
    with pytest.raises(KeyError):  # a pass that forgot to select the channel fails closed
        row_tag_aad("messages", "raw", {"id": "m1"})


def test_open_message_cell_refuses_a_moved_cell_and_alerts() -> None:
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    seen: list[tuple[str, str]] = []
    cipher.set_tag_failure_hook(lambda table, reason: seen.append((table, reason)))
    sealed = cipher.encrypt(
        "SYNTH",
        aad=message_cell_aad("raw", message_id="ae7be26cdaa742ca148068d5ac90eaca", channel_id="A"),
    )
    assert (
        open_message_cell(
            cipher, "raw", sealed, message_id="ae7be26cdaa742ca148068d5ac90eaca", channel_id="A"
        )
        == "SYNTH"
    )
    assert (
        open_message_cell(
            cipher, "error", None, message_id="ae7be26cdaa742ca148068d5ac90eaca", channel_id="A"
        )
        is None
    )
    assert not seen  # control: nothing alerted
    with pytest.raises(CellTagError, match="integrity") as refused:
        open_message_cell(
            cipher, "raw", sealed, message_id="ae7be26cdaa742ca148068d5ac90eaca", channel_id="B"
        )
    assert issubclass(CellTagError, CipherError)
    assert refused.value.channel_id == "B" and refused.value.row_ref == "ae7be26cdaa7"
    assert seen and seen[0][0] == "messages" and "ae7be26cdaa7" in seen[0][1]
    # A key that is not configured is the cipher's own error, not a tag failure.
    other = make_cipher(generate_key(), write_v2=True)
    with pytest.raises(CipherError) as missing:
        open_message_cell(
            other, "raw", sealed, message_id="ae7be26cdaa742ca148068d5ac90eaca", channel_id="A"
        )
    assert not isinstance(missing.value, CellTagError)


def test_only_a_failed_tag_is_drift_and_a_corrupt_row_is_contained_without_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A corrupt cell under a held key is not drift: no alert, but still a contained refusal.

    Attack arm: a cell opened under another row's tag fails its AEAD tag and is drift. Controls:
    bad base64, and a plaintext whose tag VERIFIED but is not UTF-8, both under a held key, are a
    corrupt row (BACKLOG #2308). They must not read as a moved cell, and they stay a CellTagError
    so a handoff dead-letters them and a list withholds them."""
    monkeypatch.setattr(cell_tag, "_reported", {})  # an earlier report must not mute this one
    key_b64 = generate_key()
    cipher = make_cipher(key_b64, write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    seen: list[str] = []
    cipher.set_tag_failure_hook(lambda table, reason: seen.append(reason))
    sealed = cipher.encrypt("SYNTH", aad=message_cell_aad("raw", message_id="cr1", channel_id="A"))
    with pytest.raises(CellTagError) as moved:
        open_message_cell(cipher, "raw", sealed, message_id="cr1", channel_id="B")
    assert moved.value.drift and not isinstance(moved.value, CorruptCellError)
    assert isinstance(moved.value.__cause__, UnauthenticatedCipherError)
    assert len(seen) == 1

    # One extra base64 character leaves a length that cannot decode.
    bad_b64 = sealed + "A"
    assert cipher.holds_key_for(bad_b64)  # the marker still names a held key
    with pytest.raises(CorruptCellError, match="is corrupt") as corrupt:
        open_message_cell(cipher, "raw", bad_b64, message_id="cr2", channel_id="A")
    assert not corrupt.value.drift
    assert "bad base64" in str(corrupt.value.__cause__)

    # v1 seals with no associated data, so a hand-built value can hold bytes that are not UTF-8.
    key_id = make_cipher(key_b64).encrypt("x").split(":")[2]
    nonce = bytes(12)
    blob = AESGCM(base64.b64decode(key_b64)).encrypt(nonce, b"SYNTH" + bytes([0xFF]), None)
    not_utf8 = f"mfenc:v1:{key_id}:{base64.b64encode(nonce + blob).decode('ascii')}"
    assert cipher.holds_key_for(not_utf8)
    with pytest.raises(CorruptCellError) as undecodable:
        open_message_cell(cipher, "raw", not_utf8, message_id="cr3", channel_id="A")
    assert "not valid UTF-8" in str(undecodable.value.__cause__)

    # A body too short for a nonce and a tag: AESGCM would raise a bare ValueError, uncontained.
    marker = sealed.rsplit(":", 1)[0]
    for body in ("", "AAAA"):
        with pytest.raises(CorruptCellError) as short:
            open_message_cell(cipher, "raw", f"{marker}:{body}", message_id="cr5", channel_id="A")
        assert "too short" in str(short.value.__cause__)
    assert len(seen) == 1  # no corrupt row alerted

    # A corrupt read of a cell does not mute a later drift alert on that same cell.
    with pytest.raises(CellTagError):
        open_message_cell(cipher, "raw", sealed, message_id="cr5", channel_id="A")
    assert len(seen) == 2

    # A list-shaped read still withholds the corrupt row rather than failing the whole page.
    record: dict[str, Any] = {"raw": bad_b64, "summary": None}
    failures: list[CellTagError] = []
    withhold_message_cells(
        cipher, record, ("raw", "summary"), message_id="cr4", channel_id="A", failures=failures
    )
    assert record == {"raw": None, "summary": None}
    assert [type(f) for f in failures] == [CorruptCellError]


async def test_a_corrupt_cell_writes_no_tag_failed_audit_and_drift_does() -> None:
    """Containment reports drift alone: the audit sink sees the moved cell, never the corrupt one."""
    rows: list[str] = []

    class _Sink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            rows.append(action)

    await report_cell_tag_failure(_Sink(), CorruptCellError("messages", "raw", "au-corrupt", "A"))
    assert rows == []
    await report_cell_tag_failure(_Sink(), CellTagError("messages", "raw", "au-drift", "A"))
    assert rows == [MESSAGE_TAG_FAILED_ACTION]


@pytest.fixture
def fresh_audit_memo(monkeypatch: pytest.MonkeyPatch) -> None:
    """An earlier report of the same cell, in this run or a re-run, must not mute these tests."""
    monkeypatch.setattr(cell_tag, "_reported_audit", {})


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_failed_audit_write_does_not_mute_the_cells_next_report(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #6697: a transient audit-write failure leaves the cell unmuted, so its next refusal
    writes the row; once written, the interval mutes it. The failure logs no driver text or
    traceback."""
    rows: list[str] = []
    fail = [True]

    class _Sink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            if fail[0]:
                fail[0] = False
                raise sqlite3.OperationalError("synthetic-driver-text")
            rows.append(action)

    first = CellTagError("messages", "raw", "au-retry", "A")
    with caplog.at_level("ERROR", logger=cell_tag.__name__):
        await report_cell_tag_failure(_Sink(), first)
    assert rows == [] and not first.audited
    [line] = [r for r in caplog.records if r.name == cell_tag.__name__]
    assert line.exc_info is None and "synthetic-driver-text" not in line.getMessage()
    assert "OperationalError" in line.getMessage()

    await report_cell_tag_failure(_Sink(), first)  # a nested boundary retries the same error
    assert rows == [MESSAGE_TAG_FAILED_ACTION] and first.audited
    await report_cell_tag_failure(_Sink(), CellTagError("messages", "raw", "au-retry", "A"))
    assert rows == [MESSAGE_TAG_FAILED_ACTION]  # written, so muted for the interval


def _failing_sink(exc: Exception) -> Any:
    class _Sink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            raise exc

    return _Sink()


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_the_audit_failure_line_names_the_cell_and_a_checked_error_name(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #6697 items 4 and 10: the ERROR line names the cell and row reference, and logs
    SQLite's error name only when it has SQLite's own shape."""
    good = sqlite3.OperationalError("synthetic-driver-text")
    good.sqlite_errorname = "SQLITE_BUSY"
    bad = sqlite3.OperationalError("synthetic-driver-text")
    bad.sqlite_errorname = "not-a-name synthetic-planted"
    with caplog.at_level("ERROR", logger=cell_tag.__name__):
        await report_cell_tag_failure(
            _failing_sink(good),
            CellTagError("messages", "summary", "e493d19d3708f6ad104d6d2ba2c64222", "A"),
        )
        await report_cell_tag_failure(
            _failing_sink(bad),
            CellTagError("messages", "summary", "bd84b301ead50693ac1e8a14463334e0", "A"),
        )
    first, second = (r.getMessage() for r in caplog.records if r.name == cell_tag.__name__)
    assert "messages.summary" in first and "e493d19d3708" in first and "SQLITE_BUSY" in first
    assert "synthetic-planted" not in second and "code None" in second


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_an_audit_failure_from_our_own_bug_keeps_its_traceback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #6697 item 7: a TypeError is not a driver's, so its frames are logged; a driver
    error's are not. Neither logs the message or the chain, which may hold a driver's text."""
    bug_exc = TypeError("synthetic-bug-text")
    bug_exc.__context__ = sqlite3.OperationalError("synthetic-driver-text")
    with caplog.at_level("ERROR", logger=cell_tag.__name__):
        await report_cell_tag_failure(
            _failing_sink(bug_exc), CellTagError("messages", "raw", "au-bug", "A")
        )
        await report_cell_tag_failure(
            _failing_sink(sqlite3.OperationalError("x")),
            CellTagError("messages", "raw", "au-drv", "A"),
        )
    bug, driver = (r for r in caplog.records if r.name == cell_tag.__name__)
    assert "frames only" in bug.getMessage() and "record_audit" in bug.getMessage()
    assert "synthetic" not in bug.getMessage() and bug.exc_info is None
    assert "frames only" not in driver.getMessage() and driver.exc_info is None


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_failing_error_code_lookup_does_not_escape_the_audit_report(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #6697 item 5: an audit failure is logged and swallowed even when reading its driver
    code raises."""
    from messagefoundry.store import base

    def _boom(_exc: BaseException) -> str | None:
        raise RuntimeError("synthetic lookup failure")

    monkeypatch.setattr(base, "driver_sqlstate", _boom)
    with caplog.at_level("ERROR", logger=cell_tag.__name__):
        await report_cell_tag_failure(
            _failing_sink(sqlite3.OperationalError("x")),
            CellTagError("messages", "raw", "30e21e777065ca24295d44de645cdeb7", "A"),
        )
    assert any("30e21e777065" in r.getMessage() for r in caplog.records)


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_concurrent_report_is_not_lost_when_the_first_write_fails_or_is_cancelled() -> None:
    """BACKLOG #6697: a report that runs while another write of the same cell is in flight writes
    its own row, so the first write failing loses nothing; a cancelled write leaves the cell
    unmuted for its next refusal."""
    rows: list[str] = []
    gate = asyncio.Event()

    class _FailingSink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            await gate.wait()
            raise sqlite3.OperationalError("synthetic")

    class _Sink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            await gate.wait()
            rows.append(action)

    first = asyncio.create_task(
        report_cell_tag_failure(_FailingSink(), CellTagError("messages", "raw", "au-flight", "A"))
    )
    await asyncio.sleep(0)
    second = asyncio.create_task(
        report_cell_tag_failure(_Sink(), CellTagError("messages", "raw", "au-flight", "A"))
    )
    await asyncio.sleep(0)
    gate.set()
    await first
    await second
    assert rows == [MESSAGE_TAG_FAILED_ACTION]

    gate.clear()
    cancelled = asyncio.create_task(
        report_cell_tag_failure(_Sink(), CellTagError("messages", "raw", "au-cancel", "A"))
    )
    await asyncio.sleep(0)
    cancelled.cancel()
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    gate.set()
    await report_cell_tag_failure(_Sink(), CellTagError("messages", "raw", "au-cancel", "A"))
    assert rows == [MESSAGE_TAG_FAILED_ACTION] * 2


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_each_table_is_audited_under_its_own_action() -> None:
    """BACKLOG #6697: a preset failure is audited as a preset's, and no other table can be named, so
    no failure falls through to another table's action."""
    rows: list[str] = []

    class _Sink:
        async def record_audit(self, action: str, **_kwargs: object) -> None:
            rows.append(action)

    await report_cell_tag_failure(_Sink(), CellTagError("search_presets", "criteria", "au-p", None))
    assert rows == [PRESET_TAG_FAILED_ACTION]
    with pytest.raises(ValueError):
        CellTagError("queue", "payload", "au-q", None)
    cipher = make_cipher(generate_key(), write_v2=True)
    with pytest.raises(ValueError):  # refused on every open, not only when one fails its tag
        open_tagged_cell(cipher, None, b"", table="queue", column="payload", row_id="au-q")
    # Every table this module tags has an audit action, so no tag failure meets the ValueError.
    assert {table for table, _ in cell_tag._ROW_TAGGED} == set(cell_tag._TAG_FAILED_ACTION)


class _DeadLetterSink:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.dead: list[str] = []
        self.audits: list[str] = []

    async def record_audit(self, action: str, **_kwargs: object) -> None:
        self.audits.append(action)

    async def dead_letter_now(self, outbox_id: str, error: str, now: float | None = None) -> bool:
        if self.fail:
            raise sqlite3.OperationalError("synthetic")
        self.dead.append(outbox_id)
        return True


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_failed_dead_letter_still_writes_the_audit_row() -> None:
    """BACKLOG #6698: the dead-letter's error propagates, so the row is re-run and dead-lettered
    then, and the audit row is written regardless, once."""
    sink = _DeadLetterSink(fail=True)
    with pytest.raises(sqlite3.OperationalError):
        await dead_letter_on_cell_tag(sink, "dl-1", CellTagError("messages", "raw", "dl-fail", "A"))
    assert sink.audits == [MESSAGE_TAG_FAILED_ACTION] and sink.dead == []
    sink.fail = False  # the re-run meets the same cell: dead-lettered, and not audited twice
    await dead_letter_on_cell_tag(sink, "dl-1", CellTagError("messages", "raw", "dl-fail", "A"))
    assert sink.dead == ["dl-1"] and sink.audits == [MESSAGE_TAG_FAILED_ACTION]
    ok = _DeadLetterSink()  # control: the ordinary path dead-letters and audits
    await dead_letter_on_cell_tag(ok, "dl-2", CellTagError("messages", "raw", "dl-ok", "A"))
    assert ok.dead == ["dl-2"] and ok.audits == [MESSAGE_TAG_FAILED_ACTION]


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_dead_letter_the_store_did_not_write_is_audited_and_said(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #5724: a row already settled is not written; the audit still lands, the outcome is
    returned, and a WARNING says the row was not written. The control writes and logs nothing."""

    class _Declines(_DeadLetterSink):
        async def dead_letter_now(
            self, outbox_id: str, error: str, now: float | None = None
        ) -> bool:
            return False

    caplog.set_level(logging.WARNING, logger="messagefoundry.store.cell_tag")
    sink = _Declines()
    err = CellTagError("messages", "raw", "dff348aef12ff966801cd4d125b496fe", "A")
    assert await dead_letter_on_cell_tag(sink, "dl-3", err) is False
    assert sink.audits == [MESSAGE_TAG_FAILED_ACTION]
    (line,) = [r.getMessage() for r in caplog.records if "was not written" in r.getMessage()]
    assert "messages.raw cell (row dff348aef12f)" in line and "dead-lettered" not in line
    assert "dl-3" not in line  # the module names a row by its short reference alone
    caplog.clear()
    ok = _DeadLetterSink()
    assert await dead_letter_on_cell_tag(ok, "dl-4", CellTagError("messages", "raw", "w", "A"))
    assert not any("was not written" in r.getMessage() for r in caplog.records)


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_the_handoff_wrapper_requires_a_keyword_only_routed_id() -> None:
    """BACKLOG #6698: a handoff that could take ``routed_id`` positionally is refused at decoration,
    so the wrapper never meets a call whose ``kwargs`` lack it."""

    async def positional(self: _DeadLetterSink, routed_id: str) -> bool:
        return True

    # Each refusal has its own message, so `match=` pins which branch refused (BACKLOG #6698).
    with pytest.raises(TypeError, match="must take routed_id as a keyword-only parameter$"):
        dead_letters_on_cell_tag(positional)

    async def defaulted(self: _DeadLetterSink, *, routed_id: str = "") -> bool:
        return True

    with pytest.raises(TypeError, match="no default$"):  # a call could omit it from kwargs
        dead_letters_on_cell_tag(defaulted)

    async def absent(self: _DeadLetterSink, *, other: str) -> bool:
        return True

    with pytest.raises(TypeError, match="must take routed_id as a keyword-only parameter$"):
        dead_letters_on_cell_tag(absent)

    import functools

    # No code object to read: the signature read refuses it, as before the walk.
    with pytest.raises(TypeError, match="keyword-only parameter with no default$"):
        dead_letters_on_cell_tag(functools.partial(absent, other="x"))
    # An annotation naming a TYPE_CHECKING-only type, in a module without the future import, is not
    # evaluated at decoration.
    namespace: dict[str, Any] = {}
    exec("async def lazy(self, *, routed_id: NotDefinedHere) -> bool: ...", namespace)  # noqa: S102
    dead_letters_on_cell_tag(namespace["lazy"])

    async def keyword(self: _DeadLetterSink, *, routed_id: str) -> bool:
        raise CellTagError("messages", "raw", "kw-1", "A")

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(keyword)(sink, routed_id="r-1") is False
    assert sink.dead == ["r-1"] and sink.audits == [MESSAGE_TAG_FAILED_ACTION]


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_the_handoff_wrapper_reads_every_layer_of_a_wraps_chain() -> None:
    """A ``functools.wraps`` layer that takes ``routed_id`` positionally, or with a default, is
    refused at decoration even when the innermost function takes it keyword-only, so the wrapper
    never meets a call whose ``kwargs`` lack it (BACKLOG #6698)."""
    import functools

    async def inner(self: _DeadLetterSink, *, routed_id: str) -> bool:
        raise CellTagError("messages", "raw", "kw-2", "A")

    @functools.wraps(inner)
    async def positional(self: _DeadLetterSink, routed_id: str) -> bool:
        return await inner(self, routed_id=routed_id)

    # The refusal names the layer that failed, not the innermost name wraps copied onto it.
    with pytest.raises(TypeError, match=r"\.positional must take routed_id as a keyword-only"):
        dead_letters_on_cell_tag(positional)

    @functools.wraps(inner)
    async def defaulted(self: _DeadLetterSink, *, routed_id: str = "") -> bool:
        return await inner(self, routed_id=routed_id)

    with pytest.raises(TypeError, match=r"\.defaulted must give .* no default$"):
        dead_letters_on_cell_tag(defaulted)

    @functools.wraps(inner)
    async def passes_on(self: _DeadLetterSink, *args: Any, **kwargs: Any) -> bool:
        return await inner(self, *args, **kwargs)

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(passes_on)(sink, routed_id="r-2") is False
    assert sink.dead == ["r-2"]


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_a_wraps_layer_without_code_is_skipped_not_refused() -> None:
    """A layer with no code object (an lru_cache wrapper, a callable object) is skipped, and the
    layers that have code are judged."""
    import functools

    async def inner(self: _DeadLetterSink, *, routed_id: str) -> bool:
        raise CellTagError("messages", "raw", "kw-3", "A")

    cached = functools.lru_cache(inner)
    assert not hasattr(cached, "__code__")
    dead_letters_on_cell_tag(cached)  # type: ignore[type-var]

    class Forwarder:
        def __init__(self, target: Any) -> None:
            self.__wrapped__ = target

        async def __call__(self, *args: Any, **kwargs: Any) -> bool:
            return bool(await self.__wrapped__(*args, **kwargs))

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(Forwarder(inner))(sink, routed_id="r-3") is False
    assert sink.dead == ["r-3"]

    async def positional(self: _DeadLetterSink, routed_id: str) -> bool:
        return True

    # The layers with code are still judged through a layer without it.
    with pytest.raises(TypeError, match=r"\.positional must take routed_id as a keyword-only"):
        dead_letters_on_cell_tag(functools.lru_cache(positional))  # type: ignore[type-var]


@pytest.mark.usefixtures("fresh_audit_memo")
async def test_the_signature_read_decides_where_the_code_objects_cannot() -> None:
    """Shapes the signature read accepted before the walk are still accepted: a wraps chain whose
    innermost layer is a callable object with no code, and a ``mock.create_autospec`` function,
    whose code takes ``*args, **kwargs`` while its declared signature names ``routed_id``."""
    import functools
    from unittest import mock

    class Impl:
        async def __call__(self, sink: _DeadLetterSink, *, routed_id: str) -> bool:
            raise CellTagError("messages", "raw", "kw-4", "A")

    impl = Impl()

    @functools.wraps(impl)
    async def outer(*args: Any, **kwargs: Any) -> bool:
        return await impl(*args, **kwargs)

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(outer)(sink, routed_id="r-4") is False
    assert sink.dead == ["r-4"]

    async def spec(self: _DeadLetterSink, *, routed_id: str) -> bool:
        return True

    dead_letters_on_cell_tag(mock.create_autospec(spec))

    # The signature read still refuses what it refused before: a callable object whose call takes
    # routed_id positionally.
    class Positional:
        async def __call__(self, sink: _DeadLetterSink, routed_id: str) -> bool:
            return True

    positional = Positional()

    @functools.wraps(positional)
    async def outer_positional(*args: Any, **kwargs: Any) -> bool:
        return await positional(*args, **kwargs)

    with pytest.raises(TypeError, match="keyword-only parameter with no default$"):
        dead_letters_on_cell_tag(outer_positional)


class _NoKeyringView:
    """A cipher that, like Vault Transit, cannot say which keys it holds, and declares so
    (``names_no_keys``) unless ``declares`` is False: then it is a wrapper that just lacks
    ``holds_key_for``. ``fail``, when set, is raised by every decrypt in place of the inner
    cipher's answer."""

    def __init__(self, inner: AesGcmCipher, *, declares: bool = True) -> None:
        self._inner = inner
        self.encrypts = True
        self.fail: CipherError | None = None
        if declares:
            self.names_no_keys = True

    def decrypt(self, stored: str, *, aad: bytes | None = None) -> str:
        if self.fail is not None:
            raise self.fail
        return self._inner.decrypt(stored, aad=aad)

    def is_encrypted(self, stored: str) -> bool:
        return self._inner.is_encrypted(stored)

    def report_tag_failure(self, table: str, reason: str) -> None:
        self._inner.report_tag_failure(table, reason)


def test_a_cipher_that_cannot_name_its_keys_still_reports_its_own_tag_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5650. Such a cipher cannot say it holds the key a marker names, but its own
    ``UnauthenticatedCipherError`` says the value's tag failed, which is what Vault Transit now
    raises for its AEAD refusal. So a moved cell is a ``CellTagError``, alerted, as under a keyring.
    Before, it kept the cipher's own error and raised no alert.

    Control: an outage (``CipherUnavailableError``) and a key or format problem (plain
    ``CipherError``) on the same cipher keep their own error, and raise no alert."""
    monkeypatch.setattr(cell_tag, "_reported", {})  # an earlier report must not mute this one
    inner = make_cipher(generate_key(), write_v2=True)
    assert isinstance(inner, AesGcmCipher)
    seen: list[str] = []
    inner.set_tag_failure_hook(lambda table, reason: seen.append(reason))
    sealed = inner.encrypt(
        "SYNTH",
        aad=message_cell_aad("raw", message_id="790b90f55261282bafc9a6be1a92c721", channel_id="A"),
    )
    view = _NoKeyringView(inner)
    for kept in (
        CipherUnavailableError("Transit decrypt failed (key='k'): ConnectionError"),
        CipherError("Transit decrypt failed (key='k'): InvalidRequest"),
    ):
        view.fail = kept
        with pytest.raises(CipherError) as refused:
            open_message_cell(
                view,  # type: ignore[arg-type]
                "raw",
                sealed,
                message_id="790b90f55261282bafc9a6be1a92c721",
                channel_id="B",
            )
        assert refused.value is kept and not seen
    view.fail = None
    with pytest.raises(CellTagError) as moved:
        open_message_cell(
            view,  # type: ignore[arg-type]
            "raw",
            sealed,
            message_id="790b90f55261282bafc9a6be1a92c721",
            channel_id="B",
        )
    assert moved.value.drift and not isinstance(moved.value, CorruptCellError)
    assert isinstance(moved.value.__cause__, UnauthenticatedCipherError)
    assert len(seen) == 1 and "790b90f55261" in seen[0]
    # A wrapper that lacks holds_key_for without declaring names_no_keys may raise the same error
    # for a key that is not supplied, so it keeps its own error and raises no alert.
    wrapper = _NoKeyringView(inner, declares=False)
    with pytest.raises(CipherError) as wrapped:
        open_message_cell(
            wrapper,  # type: ignore[arg-type]
            "raw",
            sealed,
            message_id="nk2",
            channel_id="B",
        )
    assert type(wrapped.value) is UnauthenticatedCipherError and len(seen) == 1


def test_an_error_that_gave_no_verdict_is_never_a_tag_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5650: the outage test is the shared ``gave_no_verdict``, not the class alone. A
    plain ``CipherError`` raised from an ``OSError``, under a key the keyring holds, keeps its own
    error rather than reading as a corrupt row. Control: the same cell's real decrypt miss is a
    tag failure."""
    monkeypatch.setattr(cell_tag, "_reported", {})
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    sealed = cipher.encrypt("SYNTH", aad=message_cell_aad("raw", message_id="nv1", channel_id="A"))
    with pytest.raises(CellTagError):  # control
        open_message_cell(cipher, "raw", sealed, message_id="nv1", channel_id="B")
    down = CipherError("the key service could not be reached")
    down.__cause__ = OSError("connection refused")

    def unreachable(stored: str, *, aad: bytes | None = None, allow_unmarked: bool = False) -> str:
        raise down

    monkeypatch.setattr(cipher, "decrypt", unreachable)
    with pytest.raises(CipherError) as kept:
        open_message_cell(cipher, "raw", sealed, message_id="nv1", channel_id="A")
    assert kept.value is down


def test_a_planted_unmarked_cell_is_drift_with_the_ciphers_alert_alone(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5650. A non-blank unmarked value in a keyed store's tagged cell is refused by the
    cipher, which fires its own refusal hook. ``open_tagged_cell`` used to re-raise that as a plain
    ``CipherError``, so a list, a scope check or a handoff that contains only ``CellTagError``
    escaped it. It is an ``UnmarkedCellError`` now: drift, so it is audited and contained, and no
    second, ``integrity_drift``, alert fires. Under the Transit cipher too, which shares the seam.

    Control: the blank value every purge writes still reads as itself."""
    monkeypatch.setattr(cell_tag, "_reported", {})
    caplog.set_level(logging.WARNING, logger=cell_tag.__name__)
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    tagged: list[str] = []
    unmarked: list[tuple[str, str]] = []
    cipher.set_tag_failure_hook(lambda table, reason: tagged.append(reason))
    cipher.set_refusal_hook(lambda table, column: unmarked.append((table, column)))
    assert open_message_cell(cipher, "raw", "", message_id="um0", channel_id="A") == ""
    # A column per opener: unmarked reports are once per cell column, so the second opener's
    # check would otherwise be muted by the first's report.
    openers = (
        (cipher, "bfceb8b103a0968912c71aeeaf5c827c", "raw"),
        (_NoKeyringView(cipher), "e563c25ac570b17115ddeee76d6ce759", "error"),
    )
    for opener, row, column in openers:
        unmarked.clear()
        with pytest.raises(UnmarkedCellError, match="unmarked") as planted:
            open_message_cell(
                opener,  # type: ignore[arg-type]
                column,
                "MSH|^~\\&|PLANTED",
                message_id=row,
                channel_id="A",
            )
        assert planted.value.drift and isinstance(planted.value, CellTagError)
        assert isinstance(planted.value.__cause__, UnmarkedCipherError)
        assert "PLANTED" not in str(planted.value)
        assert unmarked == [("messages", column)] and not tagged  # one alert: the cipher's
    # The cipher's WARNING names only the cell; this one names the row, once per interval.
    for row in ("bfceb8b103a0968912c71aeeaf5c827c", "e563c25ac570b17115ddeee76d6ce759"):
        named = [
            r
            for r in caplog.records
            if r.name == cell_tag.__name__ and f"row {row[:12]} " in r.getMessage()
        ]
        assert len(named) == 1 and "PLANTED" not in named[0].getMessage()
        assert all(isinstance(arg, str) for arg in named[0].args or ())


async def test_a_list_of_fifty_unmarked_rows_reports_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5650: a keyless run can leave an unmarked value in every row it wrote. A list over
    50 of them withholds all 50 and writes 50 audit rows, one per row in its own scope, yet logs
    one WARNING from the cipher and one from this module. The cipher's refusal hook, its alert,
    still fires per read; the alert sink throttles that. Control: an untagged column keeps the
    cipher's WARNING on every refusal."""
    from messagefoundry.store import crypto  # noqa: PLC0415

    monkeypatch.setattr(cell_tag, "_reported", {})
    monkeypatch.setattr(cell_tag, "_reported_audit", {})
    monkeypatch.setattr(crypto, "_unmarked_logged", {})
    caplog.set_level(logging.WARNING)
    cipher = make_cipher(generate_key(), write_v2=True)
    failures: list[CellTagError] = []
    for i in range(50):
        record: dict[str, Any] = {"raw": f"PLANTED-{i}"}
        withhold_message_cells(
            cipher, record, ("raw",), message_id=f"fifty-{i}", channel_id="A", failures=failures
        )
        assert record["raw"] is None
    assert len(failures) == 50
    sink = _DeadLetterSink()
    await report_cell_tag_failures(sink, failures)
    assert sink.audits == [MESSAGE_TAG_FAILED_ACTION] * 50
    warned = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len([r for r in warned if r.name == crypto.__name__]) == 1
    assert len([r for r in warned if r.name == cell_tag.__name__]) == 1
    caplog.clear()
    for _ in range(2):  # control: a column cell_tag does not bind logs every refusal
        with pytest.raises(UnmarkedCipherError):
            cipher.decrypt("PLANTED", aad=cell_aad("users", "totp_secret", "u1"))
    assert len([r for r in caplog.records if r.name == crypto.__name__]) == 2


def test_the_ciphers_tagged_cell_list_matches_cell_tags() -> None:
    """The cipher names the row-tagged cells itself (cell_tag imports it); the two must agree."""
    from messagefoundry.store import crypto  # noqa: PLC0415

    assert frozenset(cell_tag._ROW_TAGGED) == crypto._ROW_TAGGED_CELLS


async def test_an_unmarked_report_never_mutes_a_moved_cells_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5650: both are drift, so a memo keyed on drift alone would let a planted unmarked
    value's audit row mute the audit of the same cell swapped for another row's ciphertext."""
    monkeypatch.setattr(cell_tag, "_reported_audit", {})
    sink = _DeadLetterSink()
    await report_cell_tag_failure(sink, UnmarkedCellError("messages", "raw", "mu1", "A"))
    await report_cell_tag_failure(sink, CellTagError("messages", "raw", "mu1", "A"))
    assert sink.audits == [MESSAGE_TAG_FAILED_ACTION] * 2


async def test_a_planted_unmarked_cell_is_audited_and_dead_lettered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5650: the containment the plain ``CipherError`` skipped. A handoff dead-letters the
    row and writes the tag-failed audit row, once."""
    for memo in ("_reported", "_reported_audit"):  # leave no entry for a later test
        monkeypatch.setattr(cell_tag, memo, {})
    cipher = make_cipher(generate_key(), write_v2=True)

    async def handoff(self: _DeadLetterSink, *, routed_id: str) -> bool:
        open_message_cell(cipher, "raw", "PLANTED-UM2", message_id="um2", channel_id="A")
        return True

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(handoff)(sink, routed_id="r-um2") is False
    assert sink.dead == ["r-um2"] and sink.audits == [MESSAGE_TAG_FAILED_ACTION]


@pytest.mark.parametrize("keyed", [True, False])
async def test_a_planted_blob_in_a_message_cell_is_contained(
    monkeypatch: pytest.MonkeyPatch, keyed: bool
) -> None:
    """BACKLOG #5650 added item 2: a BLOB planted in a ``messages`` cell raised ``TypeError`` out of
    a keyed cipher, so a list read failed with a 500 and a handoff re-pended the row forever; a
    keyless cipher returned the bytes unchanged. Both now raise :class:`NonTextCellError`, so a list
    withholds the row's cells and a handoff dead-letters it with one tag-failed audit row."""
    for memo in ("_reported", "_reported_audit"):  # leave no entry for a later test
        monkeypatch.setattr(cell_tag, memo, {})
    cipher = make_cipher(generate_key() if keyed else None, write_v2=True)
    with pytest.raises(NonTextCellError) as planted:
        open_message_cell(cipher, "raw", b"PLANTED-BLOB", message_id="nt1", channel_id="A")
    assert planted.value.drift and planted.value.table == "messages"
    assert "PLANTED" not in str(planted.value)

    failures: list[CellTagError] = []
    record: dict[str, Any] = {"raw": b"PLANTED-BLOB", "summary": "kept?"}
    withhold_message_cells(
        cipher, record, ("raw", "summary"), message_id="nt2", channel_id="A", failures=failures
    )
    assert record == {"raw": None, "summary": None}
    assert [type(f) for f in failures] == [NonTextCellError]

    async def handoff(self: _DeadLetterSink, *, routed_id: str) -> bool:
        open_message_cell(cipher, "raw", b"PLANTED-BLOB", message_id="nt3", channel_id="A")
        return True

    sink = _DeadLetterSink()
    assert await dead_letters_on_cell_tag(handoff)(sink, routed_id="r-nt3") is False
    assert sink.dead == ["r-nt3"] and sink.audits == [MESSAGE_TAG_FAILED_ACTION]


def test_transit_names_only_its_aead_refusal_unauthenticated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #5650: the Transit cipher's decrypt raises ``UnauthenticatedCipherError`` for Vault's
    400 whose one reason is the AEAD's authentication failure, so ``open_tagged_cell`` reads a cell
    planted across rows as drift. Controls: every other 400 (a key-version refusal, a malformed
    ciphertext, a reason list that also holds another reason), a 403, a 404 and an outage keep
    their own error; and encrypt never raises it."""
    pytest.importorskip("hvac")
    for memo in ("_reported", "_reported_audit"):  # leave no entry for a later test
        monkeypatch.setattr(cell_tag, memo, {})
    import requests
    from hvac.exceptions import (  # type: ignore[import-untyped]
        Forbidden,
        InvalidPath,
        InvalidRequest,
    )

    from messagefoundry.store.crypto_transit import TransitCipher

    def raising(exc: Exception) -> Any:
        def call(**_kw: Any) -> Any:
            raise exc

        return call

    class _Transit:
        def __init__(self) -> None:
            self.decrypt_data: Any = None
            self.encrypt_data: Any = None

    class _Client:
        def __init__(self, transit: _Transit) -> None:
            self.secrets = type("S", (), {"transit": transit})()

    transit = _Transit()
    cipher = TransitCipher(_Client(transit), "mefor-store")
    stored = "mfenc:v3:vault:v1:AAAA"
    aead = "cipher: message authentication failed"
    tag_refusals = [
        InvalidRequest(errors=[aead]),
        InvalidRequest(errors=["ChaCha20Poly1305: message authentication failed "]),
        # A proxy that adds a charset leaves the JSON in the body, unparsed by hvac.
        InvalidRequest(f'{{"errors":["{aead}"]}}', text=f'{{"errors":["{aead}"]}}'),
    ]
    for exc in tag_refusals:
        transit.decrypt_data = raising(exc)
        with pytest.raises(UnauthenticatedCipherError):
            cipher.decrypt(stored, aad=b"cell")
    kept = [
        InvalidRequest(errors=["invalid key version"]),
        InvalidRequest(errors=["ciphertext version is disallowed by policy (too old)"]),
        InvalidRequest(errors=["invalid ciphertext: no prefix"]),
        InvalidRequest(errors=[aead, "invalid key version"]),
        InvalidRequest(errors=[]),
        InvalidRequest(aead),  # the text alone, in no errors list, is not read
        Forbidden(errors=[aead]),
        InvalidPath(errors=[aead]),
        requests.exceptions.ConnectionError("connection refused"),
    ]
    for exc in kept:
        transit.decrypt_data = raising(exc)
        with pytest.raises(CipherError) as refused:
            cipher.decrypt(stored, aad=b"cell")
        assert not isinstance(refused.value, UnauthenticatedCipherError), exc
    transit.encrypt_data = raising(InvalidRequest(errors=[aead]))
    with pytest.raises(CipherError) as sealing:
        cipher.encrypt("SYNTH", aad=b"cell")
    assert not isinstance(sealing.value, UnauthenticatedCipherError)

    # End to end: Transit's AEAD refusal of a moved message cell is drift through open_tagged_cell.
    transit.decrypt_data = raising(InvalidRequest(errors=[aead]))
    with pytest.raises(CellTagError) as moved:
        open_message_cell(cipher, "raw", stored, message_id="tr1", channel_id="B")
    assert moved.value.drift and not isinstance(moved.value, CorruptCellError)
    transit.decrypt_data = raising(InvalidRequest(errors=["invalid key version"]))
    with pytest.raises(CipherError) as version:
        open_message_cell(cipher, "raw", stored, message_id="tr1", channel_id="B")
    assert not isinstance(version.value, CellTagError)


def test_an_unread_oversize_decrypt_400_is_logged_once_per_interval(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5650: a 400 body past the re-parse bound is not read, so the refusal stays plain;
    that is logged, once per interval, rather than lost silently."""
    pytest.importorskip("hvac")
    from hvac.exceptions import InvalidRequest

    from messagefoundry.store import crypto_transit
    from messagefoundry.store.crypto_transit import TransitCipher

    monkeypatch.setattr(crypto_transit, "_logged_at", {})
    body = '{"errors":["cipher: message authentication failed"]}' + " " * (64 * 1024)

    class _Transit:
        def decrypt_data(self, **_kw: Any) -> Any:
            raise InvalidRequest(body, text=body)

    client = type("C", (), {"secrets": type("S", (), {"transit": _Transit()})()})()
    cipher = TransitCipher(client, "mefor-store")
    caplog.set_level(logging.WARNING, logger=crypto_transit.__name__)
    for _ in range(3):
        with pytest.raises(CipherError) as refused:
            cipher.decrypt("mfenc:v3:vault:v1:AAAA", aad=b"cell")
        assert not isinstance(refused.value, UnauthenticatedCipherError)
    logged = [r for r in caplog.records if "past the" in r.getMessage()]
    assert len(logged) == 1 and "authentication" not in logged[0].getMessage()


def test_transit_batch_decrypt_names_an_aead_refusal_as_decrypt_does() -> None:
    """BACKLOG #5650: a batch reply's per-value error gives the class a single decrypt gives it."""
    from messagefoundry.store.crypto_transit import TransitCipher

    class _Transit:
        def decrypt_data(self, **_kw: Any) -> Any:
            return {
                "data": {
                    "batch_results": [
                        {"reference": "0", "error": "cipher: message authentication failed"},
                        {"reference": "1", "error": "invalid key version"},
                    ]
                }
            }

    client = type("C", (), {"secrets": type("S", (), {"transit": _Transit()})()})()
    cipher = TransitCipher(client, "mefor-store")
    first, second = cipher.decrypt_many(
        [("mfenc:v3:vault:v1:AAAA", b"a"), ("mfenc:v3:vault:v1:BBBB", b"b")]
    )
    assert isinstance(first, UnauthenticatedCipherError)
    assert isinstance(second, CipherError) and not isinstance(second, UnauthenticatedCipherError)


@pytest.mark.parametrize("keyed", [True, False], ids=["keyed", "keyless"])
def test_a_blank_or_non_text_preset_criteria_cell_is_refused_at_the_store(
    keyed: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5523: the store never writes NULL, empty or non-text criteria. A blank cell read as
    ``{}`` would drop a narrowing preset out of a layered search, so ``open_preset_criteria``
    refuses it on every store. Both are drift: alerted here, and audited by the store's read.
    Control: sealed criteria open."""
    monkeypatch.setattr(cell_tag, "_reported", {})  # an earlier report must not mute this one
    cipher = make_cipher(generate_key() if keyed else None, write_v2=True)
    seen: list[tuple[str, str]] = []
    setter = getattr(cipher, "set_tag_failure_hook", None)
    if setter is not None:
        setter(lambda table, reason: seen.append((table, reason)))
    aad = preset_criteria_aad(preset_id="pblank", owner_user_id="u1")
    sealed = cipher.encrypt('{"channel_id": "ch2", "target": "both", "limit": 50}', aad=aad)
    opened = open_preset_criteria(cipher, sealed, preset_id="pblank", owner_user_id="u1")
    assert opened == '{"channel_id": "ch2", "target": "both", "limit": 50}'  # control
    for stored in (None, ""):
        with pytest.raises(BlankCellError) as blank:
            open_preset_criteria(cipher, stored, preset_id="pblank", owner_user_id="u1")
        assert blank.value.drift and blank.value.table == "search_presets"
    with pytest.raises(NonTextCellError) as non_text:
        open_preset_criteria(cipher, b"{}", preset_id="pblank", owner_user_id="u1")
    assert non_text.value.drift
    if setter is not None:  # once per interval: two blank refusals of one row, one alert
        assert [t for t, reason in seen if "is blank" in reason] == ["search_presets"]
        assert [t for t, reason in seen if "not text" in reason] == ["search_presets"]


@pytest.mark.parametrize("keyed", [True, False], ids=["keyed", "keyless"])
@pytest.mark.parametrize(
    "text",
    [
        "{}",
        '{"channel_id": null}',
        "[]",
        "5",
        '{"content": "x',
        '{"target": "raw"}',
        '{"limit": 5}',
    ],
)
def test_criteria_that_are_not_a_preset_object_are_drift(
    keyed: bool, text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5523 items 1 and 23: every preset write dumps the whole criteria model, ``target``
    and ``limit`` included, so criteria that are not a JSON object naming both were written outside
    the store. A planted ``{}`` read as an empty filter and widened a layered search, even on a
    keyless store, which has no tag to fail. ``open_preset_criteria`` refuses it as drift, alerted
    on a keyed store, and the write path refuses it too. Control: the smallest object an API write
    makes opens."""
    monkeypatch.setattr(cell_tag, "_reported", {})
    cipher = make_cipher(generate_key() if keyed else None, write_v2=True)
    seen: list[tuple[str, str]] = []
    setter = getattr(cipher, "set_tag_failure_hook", None)
    if setter is not None:
        setter(lambda table, reason: seen.append((table, reason)))
    aad = preset_criteria_aad(preset_id="pshape", owner_user_id="u1")
    good = '{"target": "both", "limit": 50}'
    assert (
        open_preset_criteria(
            cipher, cipher.encrypt(good, aad=aad), preset_id="pshape", owner_user_id="u1"
        )
        == good
    )
    cell_tag.require_preset_criteria(good)  # control: the write path takes it
    with pytest.raises(cell_tag.MalformedCriteriaError) as refused:
        open_preset_criteria(
            cipher, cipher.encrypt(text, aad=aad), preset_id="pshape", owner_user_id="u1"
        )
    assert refused.value.drift and refused.value.__cause__ is None
    assert text not in str(refused.value)
    with pytest.raises(ValueError, match="JSON object naming target and limit"):
        cell_tag.require_preset_criteria(text)
    if setter is not None:
        assert [t for t, reason in seen if "not a preset object" in reason] == ["search_presets"]


async def test_the_tag_failed_row_names_the_whole_row_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #5523 item 26: the route's refusal row names the whole preset id, and the store's
    tag-failed row named only a 12-character prefix, so the two were linked by a prefix alone.
    The audit row now names the whole id; the alert and the error text keep the prefix."""
    rows: list[str | None] = []

    class _Sink:
        async def record_audit(self, action: str, **kw: Any) -> None:
            rows.append(kw.get("detail"))

    monkeypatch.setattr(cell_tag, "_reported_audit", {})
    whole = "0123456789abcdef0123456789abcdef"
    err = CellTagError("search_presets", "criteria", whole, None)
    await report_cell_tag_failure(_Sink(), err)
    assert [json.loads(d or "{}") for d in rows] == [{"cell": "criteria", "row": whole}]
    assert err.row_ref == whole[:12] and whole not in str(err) and whole not in err.alert_reason()
    # A planted row that shares the 12-character prefix does not mute the real row's report, and
    # two planted rows do not mute each other: the memo is keyed by a fixed-size key of the id as given, though each
    # planted id is recorded only as the fixed token.
    for decoy in (whole[:12] + "-decoy", whole[:12] + "-decoy2"):
        await report_cell_tag_failure(
            _Sink(), CellTagError("search_presets", "criteria", decoy, None)
        )
    recorded = [json.loads(d or "{}")["row"] for d in rows]
    assert recorded == [whole, NONCONFORMING_ROW_ID, NONCONFORMING_ROW_ID]
    # A planted id is bounded, so it cannot grow the audit chain without limit.
    long_id = "x" * 10_000
    await report_cell_tag_failure(
        _Sink(), CellTagError("search_presets", "criteria", long_id, None)
    )
    assert json.loads(rows[-1] or "{}")["row"] == NONCONFORMING_ROW_ID


async def test_a_planted_row_id_reaches_no_output(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #5523, review findings 10 and 571e9bcf47-1/2: a planted row id went into the audit
    chain as stored text, then as an unkeyed digest a low-entropy id can be guessed back from, and
    12 raw characters of it, control characters included, into the WARNING, the off-box alert and
    the error text. Only an id of the shape the store writes is named, whole or by prefix; any
    other is named only as the fixed token, with no content and no digest, in every output."""
    monkeypatch.setattr(cell_tag, "_reported", {})
    monkeypatch.setattr(cell_tag, "_reported_audit", {})
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    alerts: list[str] = []
    cipher.set_tag_failure_hook(lambda table, reason: alerts.append(reason))
    real = "0123456789abcdef0123456789abcdef"
    sealed = cipher.encrypt(
        '{"target": "raw", "limit": 50}', aad=preset_criteria_aad(preset_id=real, owner_user_id="u")
    )
    planted = "SYNTHLAST^SYNTHFIRST\r\nMSH|^~\\&|SYNTHDOB\x00\x1b[31m"
    assert any(ord(c) < 0x20 for c in planted)  # control: the plant carries control characters
    rows: list[str | None] = []

    class _Sink:
        async def record_audit(self, action: str, **kw: Any) -> None:
            rows.append(kw.get("detail"))

    class _FailingSink:
        async def record_audit(self, action: str, **kw: Any) -> None:
            raise sqlite3.OperationalError("synthetic")

    def outputs(err: CellTagError) -> list[str]:
        return [str(err), err.row_ref, err.alert_reason()]

    with caplog.at_level(logging.WARNING, logger=cell_tag.__name__):
        # Control: a conforming id is named by its prefix in every output.
        with pytest.raises(CellTagError) as ok:
            open_preset_criteria(cipher, sealed, preset_id=real[::-1], owner_user_id="u")
        assert all(real[::-1][:12] in text for text in outputs(ok.value))
        for stored_id in (planted, "1234"):  # "1234": a low-entropy id a digest would give away
            with pytest.raises(CellTagError) as refused:
                open_preset_criteria(cipher, sealed, preset_id=stored_id, owner_user_id="u")
            err = refused.value
            assert err.row_ref == NONCONFORMING_ROW_ID
            await report_cell_tag_failure(_Sink(), err)
            cell_tag._reported_audit.clear()
            err.audited = False
            await report_cell_tag_failure(_FailingSink(), err)
            detail = rows[-1]
            assert detail is not None and json.loads(detail)["row"] == NONCONFORMING_ROW_ID
            # The refusal's WARNING (with the alert's reason) and the failed audit write's ERROR.
            warning, error = (r.getMessage() for r in caplog.records[-2:])
            assert "was refused" in warning and "could not be written" in error  # control
            for text in (*outputs(err), alerts[-1], detail, warning, error):
                assert NONCONFORMING_ROW_ID in text, text
                assert "SYNTH" not in text and "MSH" not in text and "1234" not in text, text
                assert not any(ord(c) < 0x20 for c in text), text
                assert "sha256" not in text and "\\u0000" not in text, text
    assert len(alerts) == 3  # control: the alert path ran for every id
    # Upper-case hex is not the store's shape either.
    assert cell_tag._recorded_row_id("A" * 32) == NONCONFORMING_ROW_ID


def test_a_refused_cell_names_the_key_its_marker_names() -> None:
    """BACKLOG #5523 items 6 and 15: the plain-CipherError record carried only the class name, so a
    key not supplied, a retired key and a corrupt value looked alike. The cipher's error now carries
    the marker's key id, only where it has a key id's shape, and a tag failure carries it too."""
    sealer = make_cipher(generate_key(), write_v2=True)
    assert isinstance(sealer, AesGcmCipher)
    sealed = sealer.encrypt('{"target": "both", "limit": 50}', aad=b"x")
    key = sealer.named_key_id(sealed)
    assert key is not None
    other = make_cipher(generate_key(), write_v2=True)
    with pytest.raises(UnauthenticatedCipherError) as missing:
        other.decrypt(sealed, aad=b"x")
    assert missing.value.key_id == key  # a key this keyring does not hold
    with pytest.raises(CellTagError) as moved:
        open_tagged_cell(
            sealer, sealed, b"y", table="search_presets", column="criteria", row_id="p1"
        )
    assert moved.value.key_id == key  # a tag failure under a held key carries it too
    planted = sealed.replace(key, "not-a-key-id!!!!")
    with pytest.raises(CipherError) as odd:
        other.decrypt(planted, aad=b"x")
    assert odd.value.key_id is None  # a marker field without a key id's shape is not passed on
    assert CipherError("x").key_id is None


def test_a_sealed_preset_criteria_cell_on_a_keyless_store_is_refused() -> None:
    """BACKLOG #5523 item 7: the identity cipher hands a sealed cell back unchanged, so a keyless
    store read a keyed store's criteria as their ciphertext. ``open_preset_criteria`` refuses it as
    a plain CipherError, not a tag failure: it is a setting, not drift. Controls: a keyed store
    opens its own sealed cell, and a keyless store opens its own plain one."""
    keyed = make_cipher(generate_key(), write_v2=True)
    keyless = make_cipher(None, write_v2=True)
    aad = preset_criteria_aad(preset_id="pkeyless", owner_user_id="u1")
    sealed = keyed.encrypt('{"channel_id": "ch2", "target": "both", "limit": 50}', aad=aad)
    assert open_preset_criteria(keyed, sealed, preset_id="pkeyless", owner_user_id="u1") == (
        '{"channel_id": "ch2", "target": "both", "limit": 50}'
    )
    with pytest.raises(KeylessSealedCellError) as refused:
        open_preset_criteria(keyless, sealed, preset_id="pkeyless", owner_user_id="u1")
    assert isinstance(refused.value, CipherError)
    assert not isinstance(refused.value, CellTagError)
    assert sealed not in str(refused.value)
    copied = copy.copy(refused.value)  # rebuilt from its table and column, not its message
    assert (copied.table, copied.column, str(copied)) == (
        "search_presets",
        "criteria",
        str(refused.value),
    )
    plain = '{"channel_id": "ch2", "target": "both", "limit": 50}'
    assert open_preset_criteria(keyless, plain, preset_id="pkeyless", owner_user_id="u1") == plain


def test_a_failed_cell_is_reported_once_per_interval() -> None:
    """A list view meets the same failed row on every poll; it alerts once, not every time."""
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    seen: list[str] = []
    cipher.set_tag_failure_hook(lambda table, reason: seen.append(reason))
    sealed = cipher.encrypt(
        "SYNTH",
        aad=message_cell_aad("raw", message_id="b004cef3e12aa1edc13181069a0bf274", channel_id="A"),
    )
    for _ in range(3):
        with pytest.raises(CellTagError):
            open_message_cell(
                cipher, "raw", sealed, message_id="b004cef3e12aa1edc13181069a0bf274", channel_id="B"
            )
    other = cipher.encrypt(
        "SYNTH",
        aad=message_cell_aad("raw", message_id="fdcfcf6ff63abd9220f4b83be7be5178", channel_id="A"),
    )
    with pytest.raises(CellTagError):  # control: another row still alerts
        open_message_cell(
            cipher, "raw", other, message_id="fdcfcf6ff63abd9220f4b83be7be5178", channel_id="B"
        )
    assert len(seen) == 2 and "b004cef3e12a" in seen[0] and "fdcfcf6ff63a" in seen[1]


async def test_the_scoped_message_read_hides_a_failed_row_out_of_scope() -> None:
    """The API's one by-id read: out of scope a row that fails its tag is the same 404 as any other
    refused row, with the channel denial audited; in scope it is a 423, never a 500."""
    from types import SimpleNamespace

    from fastapi import HTTPException
    from starlette.requests import Request

    from messagefoundry.api.message_scope import get_scoped_message, read_scoped_message

    audits: list[str] = []

    class _Store:
        async def message_channel_id(self, message_id: str) -> str:
            return "IB_SECRET"

        async def get_message(self, message_id: str) -> None:
            raise CellTagError("messages", "raw", message_id, "IB_SECRET")

        async def record_audit(self, action: str, **_: object) -> None:
            audits.append(action)

    engine: Any = SimpleNamespace(store=_Store())
    request = Request({"type": "http", "client": ("127.0.0.1", 1), "headers": []})
    out: Any = SimpleNamespace(username="u", can_access_channel=lambda c: c != "IB_SECRET")
    inside: Any = SimpleNamespace(username="u", can_access_channel=lambda c: True)
    assert await read_scoped_message(engine, out, "m-scope", request) is None
    assert audits == ["auth.channel_denied"]
    with pytest.raises(HTTPException) as hidden:
        await get_scoped_message(engine, out, "m-scope", request)
    assert hidden.value.status_code == 404
    with pytest.raises(HTTPException) as refused:
        await get_scoped_message(engine, inside, "m-scope", request)
    assert refused.value.status_code == 423
    assert await read_scoped_message(engine, inside, "m-scope", request) is None  # export skips


@pytest.mark.parametrize(
    ("raised", "status"),
    [
        (CipherError("retired key"), 423),
        (UnauthenticatedCipherError("no key verified"), 423),
        (CipherUnavailableError("vault down"), 503),
    ],
)
async def test_the_scoped_message_read_checks_scope_before_it_decrypts(
    raised: CipherError, status: int
) -> None:
    """BACKLOG #5969, #5981: the scope is checked on the plaintext channel before any cell is
    opened. Out of scope, a message whose cells the cipher refuses is the uniform 404, audited,
    and ``get_message`` never runs; in scope a plain cipher error is a 423 and an outage a 503,
    never a 500. Before the fix ``get_message`` ran first and only a tag failure was caught."""
    from types import SimpleNamespace

    from fastapi import HTTPException
    from starlette.requests import Request

    from messagefoundry.api.message_scope import get_scoped_message, read_scoped_message

    audits: list[str] = []
    opened: list[str] = []

    class _Store:
        async def message_channel_id(self, message_id: str) -> str | None:
            return None if message_id == "m-none" else "IB_SECRET"

        async def get_message(self, message_id: str) -> None:
            opened.append(message_id)
            raise raised

        async def record_audit(self, action: str, **_: object) -> None:
            audits.append(action)

    engine: Any = SimpleNamespace(store=_Store())
    request = Request({"type": "http", "client": ("127.0.0.1", 1), "headers": []})
    out: Any = SimpleNamespace(username="u", can_access_channel=lambda c: c != "IB_SECRET")
    inside: Any = SimpleNamespace(username="u", can_access_channel=lambda c: True)
    with pytest.raises(HTTPException) as hidden:
        await get_scoped_message(engine, out, "m-scope", request)
    assert hidden.value.status_code == 404
    assert audits == ["auth.channel_denied"] and opened == []
    with pytest.raises(HTTPException) as absent:  # control: a missing id is the same 404
        await get_scoped_message(engine, inside, "m-none", request)
    assert absent.value.status_code == 404 and opened == []
    with pytest.raises(HTTPException) as refused:
        await get_scoped_message(engine, inside, "m-scope", request)
    assert refused.value.status_code == status and opened == ["m-scope"]
    if status == 503:
        assert refused.value.headers is not None and "Retry-After" in refused.value.headers
    # The export stream does not skip such a row, which would leave a gap nothing records; it
    # stops on a fresh error of the same kind that carries no chain.
    with pytest.raises(CipherError) as stopped:
        await read_scoped_message(engine, inside, "m-scope", request)
    assert stopped.value is not raised and not isinstance(stopped.value, CellTagError)
    assert isinstance(stopped.value, CipherUnavailableError) == (status == 503)
    assert stopped.value.__cause__ is None and stopped.value.__context__ is None


async def test_a_tag_failure_on_a_row_moved_between_the_reads_is_the_uniform_404() -> None:
    """The tag is built from the channel the store read. If that is out of scope although the
    channel read first was in scope, the answer is the audited 404, never a 423 that would say the
    message exists."""
    from types import SimpleNamespace

    from fastapi import HTTPException
    from starlette.requests import Request

    from messagefoundry.api.message_scope import get_scoped_message

    audits: list[str] = []

    class _Store:
        async def message_channel_id(self, message_id: str) -> str:
            return "IB_OPEN"

        async def get_message(self, message_id: str) -> None:
            raise CellTagError("messages", "raw", message_id, "IB_SECRET")

        async def record_audit(self, action: str, **_: object) -> None:
            audits.append(action)

    engine: Any = SimpleNamespace(store=_Store())
    request = Request({"type": "http", "client": ("127.0.0.1", 1), "headers": []})
    who: Any = SimpleNamespace(username="u", can_access_channel=lambda c: c == "IB_OPEN")
    with pytest.raises(HTTPException) as hidden:
        await get_scoped_message(engine, who, "m-moved", request)
    assert hidden.value.status_code == 404 and audits == ["auth.channel_denied"]


def test_a_list_read_withholds_a_cell_the_cipher_refuses() -> None:
    """BACKLOG #5970: a list-shaped read withholds a cell under a key the store does not hold,
    where the plain CipherError used to fail the page; an outage still raises, and a good cell
    opens (control)."""
    cipher = make_cipher(generate_key(), write_v2=True)
    foreign = make_cipher(generate_key(), write_v2=True).encrypt("SYNTH")
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    assert open_listed_cell(cipher, cipher.encrypt("SYNTH", aad=aad), aad, table="x") == "SYNTH"
    assert open_listed_cell(cipher, foreign, aad, table="connection_event") is None
    assert open_listed_cell(cipher, None, aad, table="connection_event") is None

    class _Down:
        def decrypt(self, stored: str, *, aad: bytes | None = None) -> str:
            raise CipherUnavailableError("vault down")

    down: Any = _Down()
    with pytest.raises(CipherUnavailableError):
        open_listed_cell(down, "mf:v2:x", aad, table="connection_event")
    record: dict[str, Any] = {"error": None, "summary": "mf:v2:x"}
    with pytest.raises(CipherUnavailableError):
        withhold_message_cells(
            down, record, ("error", "summary"), message_id="m", channel_id="IB_A", failures=[]
        )
    failures: list[CellTagError] = []
    row = {
        "error": cipher.encrypt(
            "E", aad=message_cell_aad("error", message_id="m", channel_id="IB_A")
        ),
        "summary": foreign,
    }
    withhold_message_cells(
        cipher, row, ("error", "summary"), message_id="m", channel_id="IB_A", failures=failures
    )
    assert row == {"error": None, "summary": None} and failures == []


def test_a_substituted_cell_whose_key_id_was_rewritten_out_of_shape_still_fails_a_list() -> None:
    """BACKLOG #5970, owner ruling 2026-11-19: a sibling's cell copied in with its marker's key id
    rewritten to text no key id has (``zz``) names no key, so it is not a key the store does not
    hold: the list read fails, on every table, and a messages list does not withhold it. A marker
    rewritten to a well-shaped key id outside the keyring cannot be told from a retired key, so it
    is withheld (the residual ``refused_for_key`` names)."""
    cipher = make_cipher(generate_key(), write_v2=True)
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    sibling = cipher.encrypt(
        "SYNTH", aad=cell_aad("connection_event", "reason", "IB_B", 2.0, "closed")
    )
    parts = sibling.split(":")
    assert len(parts[3]) == 16, sibling  # mfenc:v4:<alg>:<key id>:<salt>:<blob>
    out_of_shape = ":".join([*parts[:3], "zz", *parts[4:]])
    well_shaped = ":".join([*parts[:3], "0" * 16, *parts[4:]])
    for table in ("queue", "connection_event", "alert_instance"):
        with pytest.raises(CipherError) as loud:
            open_listed_cell(cipher, out_of_shape, aad, table=table)
        assert not isinstance(loud.value, CellTagError)
        assert open_listed_cell(cipher, well_shaped, aad, table=table) is None
    record: dict[str, Any] = {"error": None, "summary": out_of_shape}
    with pytest.raises(CipherError):
        withhold_message_cells(
            cipher, record, ("error", "summary"), message_id="m", channel_id="IB_A", failures=[]
        )


def test_a_list_read_still_refuses_a_tag_failure_under_a_held_key() -> None:
    """BACKLOG #5970 withholds only a cell under a key the store does not hold (owner ruling
    2026-11-19). A cell sealed under the store's own key for another cell, a substitution, fails
    its tag: on a table with no tag-failed audit or alert the cipher's error still fails the read,
    as before #5970, and is never withheld. So does a malformed or truncated cell, and an unmarked
    value."""
    cipher = make_cipher(generate_key(), write_v2=True)
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    moved = cipher.encrypt(
        "SYNTH", aad=cell_aad("connection_event", "reason", "IB_B", 2.0, "closed")
    )
    for table in ("queue", "connection_event", "alert_instance"):
        with pytest.raises(UnauthenticatedCipherError) as refused:
            open_listed_cell(cipher, moved, aad, table=table)
        assert not isinstance(refused.value, CellTagError)
    sealed = cipher.encrypt("SYNTH", aad=aad)
    for bad in (sealed[:-8], sealed[: sealed.rindex(":") + 3], "mfenc:v9:x", "SYNTH-UNMARKED"):
        with pytest.raises(CipherError) as loud:
            open_listed_cell(cipher, bad, aad, table="connection_event")
        assert not isinstance(loud.value, CellTagError), bad
    assert open_listed_cell(cipher, sealed, aad, table="connection_event") == "SYNTH"  # control


def _transit_refusing(text: str) -> Any:
    """A Vault Transit cipher whose every ``decrypt`` gets Vault's HTTP 400 with ``text``."""
    from hvac.exceptions import InvalidRequest

    from messagefoundry.store.crypto_transit import TransitCipher

    class _Transit:
        def decrypt_data(self, **_kw: Any) -> Any:
            raise InvalidRequest(errors=[text])

    client = type("C", (), {"secrets": type("S", (), {"transit": _Transit()})()})()
    return TransitCipher(client, "mefor-store")


#: Vault's 400 texts for a Transit data-key decrypt that name a retired or unknown key version,
#: read 2026-11-19 from Vault ``main`` (``sdk/helper/keysutil/policy.go``).
_TRANSIT_KEY_REFUSALS = (
    "ciphertext or signature version is disallowed by policy (too old)",
    "invalid ciphertext: version is too new",
    "no such key version",
    " Invalid Ciphertext: Version Is Too New ",
)
#: Its 400 texts for a malformed, truncated or rewritten cell and for a missing configured key,
#: from the same source and ``builtin/logical/transit/path_decrypt.go``, and wording that names no
#: key version.
_TRANSIT_LOUD_REFUSALS = (
    "encryption key not found",
    # A reason that only mentions a version is not one: matched whole, never as a substring.
    "encryption key not found (no such key version)",
    "no hmac key exists for that key version",
    "invalid ciphertext: no prefix",
    "invalid ciphertext: wrong number of fields",
    "invalid ciphertext: version number could not be decoded",
    "invalid ciphertext: could not decode base64",
    "invalid ciphertext length",
    "missing ciphertext to decrypt",
    "some wording no release has used",
)


@pytest.mark.parametrize("text", _TRANSIT_LOUD_REFUSALS)
def test_a_transit_list_read_fails_on_a_refusal_that_does_not_name_the_key(text: str) -> None:
    """BACKLOG #5970, owner ruling 2026-11-19: under Transit, which names no keys, a refused cell
    other than one Vault refuses for its key, an invalid or truncated ciphertext say, fails every
    list-shaped read loudly, exactly as a tag failure under a held key does. Before the fix every
    such 400 was withheld with one WARNING."""
    pytest.importorskip("hvac")
    cipher = _transit_refusing(text)
    stored = "mfenc:v3:vault:v1:AAAA"
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    for table in ("queue", "connection_event", "alert_instance"):
        with pytest.raises(CipherError) as refused:
            open_listed_cell(cipher, stored, aad, table=table)
        assert not isinstance(refused.value, CellTagError | UnauthenticatedCipherError)
    record: dict[str, Any] = {"error": None, "summary": stored}
    with pytest.raises(CipherError) as listed:
        withhold_message_cells(
            cipher, record, ("error", "summary"), message_id="m", channel_id="IB_A", failures=[]
        )
    assert not isinstance(listed.value, CellTagError)
    try:
        open_message_cell(cipher, "summary", stored, message_id="m", channel_id="IB_A")
    except CipherError as exc:
        with pytest.raises(CipherError):  # the content search's path
            withhold_refused_cell(cipher, "messages", exc, stored)
    else:
        raise AssertionError("the refusing cipher opened the cell")


@pytest.mark.parametrize("text", _TRANSIT_KEY_REFUSALS)
def test_a_transit_list_read_withholds_a_cell_vault_refuses_for_its_key(text: str) -> None:
    """BACKLOG #5970, owner ruling 2026-11-19 (the control): under Transit a cell Vault refuses
    for a retired or unknown key version is withheld from a list."""
    pytest.importorskip("hvac")
    cipher = _transit_refusing(text)
    stored = "mfenc:v3:vault:v9:AAAA"
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    for table in ("queue", "connection_event", "alert_instance"):
        assert open_listed_cell(cipher, stored, aad, table=table) is None
    record: dict[str, Any] = {"error": None, "summary": stored}
    failures: list[CellTagError] = []
    withhold_message_cells(
        cipher, record, ("error", "summary"), message_id="m", channel_id="IB_A", failures=failures
    )
    assert record == {"error": None, "summary": None} and failures == []


def test_a_transit_refusal_that_names_the_key_beside_another_reason_fails_loudly() -> None:
    """Every reason must name a key version; one that does not fails the read."""
    pytest.importorskip("hvac")
    from hvac.exceptions import InvalidRequest

    from messagefoundry.store.cell_tag import refused_for_key
    from messagefoundry.store.crypto_transit import _transit_failure

    cipher = _transit_refusing("no such key version")
    cases: tuple[list[object], ...] = (
        ["no such key version", "invalid ciphertext length"],
        [],
        [7],
    )
    for errors in cases:
        exc = InvalidRequest()
        exc.errors = errors  # hvac's constructor joins the list, so a non-text entry is set here
        assert not refused_for_key(
            cipher, _with_cause(_transit_failure("decrypt", "k", exc), exc), _V3
        )
    exc = InvalidRequest(errors=["no such key version"])
    assert refused_for_key(cipher, _with_cause(_transit_failure("decrypt", "k", exc), exc), _V3)


_V3 = "mfenc:v3:vault:v1:AAAA"


@pytest.mark.parametrize("fault", [MemoryError, RecursionError])
@pytest.mark.parametrize("log_faults", [False, True])
def test_a_memory_fault_reading_a_transit_400_fails_the_list_read(
    monkeypatch: pytest.MonkeyPatch, fault: type[BaseException], log_faults: bool
) -> None:
    """A memory or stack fault while the 400 is read is not a key refusal, so the list read fails
    with the cipher's own error. A second such fault while logging that is suppressed, and the
    read still fails with the cipher's error, never the fault."""
    pytest.importorskip("hvac")
    from messagefoundry.store import cell_tag, crypto_transit

    cipher = _transit_refusing("no such key version")
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")

    def faulting(*_a: Any, **_kw: Any) -> Any:
        raise fault

    monkeypatch.setattr(crypto_transit, "_reply_errors", faulting)
    if log_faults:
        monkeypatch.setattr(cell_tag._log, "warning", faulting)
    with pytest.raises(CipherError) as refused:
        open_listed_cell(cipher, _V3, aad, table="connection_event")
    assert not isinstance(refused.value, CellTagError)


def test_another_fault_reading_a_transit_400_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a memory or stack fault is caught while the 400 is read; any other propagates, so the
    list read fails with it rather than withholding the cell."""
    pytest.importorskip("hvac")
    from messagefoundry.store import crypto_transit

    cipher = _transit_refusing("no such key version")
    aad = cell_aad("connection_event", "reason", "IB_A", 1.0, "closed")
    assert open_listed_cell(cipher, _V3, aad, table="connection_event") is None  # control

    def faulting(*_a: Any, **_kw: Any) -> Any:
        raise TypeError("synthetic reader fault")

    monkeypatch.setattr(crypto_transit, "_reply_errors", faulting)
    with pytest.raises(TypeError, match="synthetic reader fault"):
        open_listed_cell(cipher, _V3, aad, table="connection_event")


def _with_cause(error: CipherError, cause: BaseException) -> CipherError:
    error.__cause__ = cause
    return error


async def test_get_message_opens_its_cells_off_the_event_loop(tmp_path: pathlib.Path) -> None:
    """BACKLOG #5981: under vault_transit each open is a blocking Vault call, so ``get_message``
    opens its four cells in a worker thread, never on the loop's own thread."""
    import threading

    store = await MessageStore.open(
        tmp_path / "off-loop.db", cipher=make_cipher(generate_key(), write_v2=True)
    )
    real = store._cipher
    try:
        mid = await store.record_received(
            channel_id="IB_A", raw=_RAW, status=MessageStatus.ERROR, summary="S"
        )
        threads: list[int] = []

        class _Watch:
            def __getattr__(self, name: str) -> Any:
                return getattr(real, name)

            def decrypt(self, stored: str, **kw: Any) -> str:
                threads.append(threading.get_ident())
                return real.decrypt(stored, **kw)

        store._cipher = _Watch()
        row = await store.get_message(mid)
        assert row is not None and row["raw"] == _RAW and row["summary"] == "S"
        assert threads and threading.get_ident() not in threads
    finally:
        store._cipher = real
        await store.close()


_STORE_DIR = pathlib.Path(messagefoundry.__file__).resolve().parent / "store"


def _literal_cells(path: pathlib.Path, tables: set[str]) -> int:
    count = 0
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", getattr(node.func, "attr", None)) == "cell_aad"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value in tables
        ):
            count += 1
    return count


def test_one_builder_builds_every_message_and_preset_tag() -> None:
    """No store module builds a message cell's or a preset's associated data except through the
    builders, whose own ``cell_aad`` frame names the table by variable, not by literal."""
    files = sorted(_STORE_DIR.rglob("*.py"))
    assert len(files) >= 3, files  # the walk found the store modules
    counts = {p.name: n for p in files if (n := _literal_cells(p, {"messages", "search_presets"}))}
    assert counts == {}, counts
    # Positive control: the same instrument finds the literal cells another table still uses.
    assert _literal_cells(_STORE_DIR / "store.py", {"queue"}) > 0
    for backend in ("store.py", "postgres.py", "sqlserver.py"):
        source = (_STORE_DIR / backend).read_text(encoding="utf-8")
        assert "message_cell_aad(" in source and "preset_criteria_aad(" in source, backend


async def test_cell_tag_contract_sqlite(tmp_path: pathlib.Path) -> None:
    db = tmp_path / "cell-tag.db"
    store = await MessageStore.open(db, cipher=make_cipher(generate_key(), write_v2=True))
    side = sqlite3.connect(db, timeout=30)  # a writer with no key, outside the store
    side.row_factory = sqlite3.Row
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            side.execute(sql, params)
            side.commit()

        async def fetch(sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
            return [dict(r) for r in side.execute(sql, params).fetchall()]

        await assert_cell_tag_contract(store, raw, fetch)
    finally:
        side.close()
        await store.close()


async def test_the_seal_pass_binds_legacy_plaintext_to_the_channel(tmp_path: pathlib.Path) -> None:
    """A keyless store's plaintext is sealed under the new tag on its first keyed open."""
    db = tmp_path / "seal.db"
    keyless = await MessageStore.open(db)
    try:
        mid = await keyless.record_received(
            channel_id="IB_S", raw=_RAW, status=MessageStatus.RECEIVED, summary="SYNTH-S"
        )
        await keyless.upsert_search_preset(
            preset_id="p-seal",
            owner_user_id="u-seal",
            name="n",
            criteria='{"c": 1, "target": "both", "limit": 50}',
        )
    finally:
        await keyless.close()
    keyed = await MessageStore.open(db, cipher=make_cipher(generate_key(), write_v2=True))
    side = sqlite3.connect(db, timeout=30)
    try:
        stored = side.execute("SELECT raw FROM messages WHERE id=?", (mid,)).fetchone()[0]
        assert keyed.cipher().is_encrypted(stored)
        record = await keyed.get_message(mid)
        assert record is not None and record["raw"] == _RAW and record["summary"] == "SYNTH-S"
        preset = await keyed.get_search_preset(preset_id="p-seal", owner_user_id="u-seal")
        assert (
            preset is not None and preset["criteria"] == '{"c": 1, "target": "both", "limit": 50}'
        )
        side.execute("UPDATE messages SET channel_id='IB_OTHER' WHERE id=?", (mid,))
        side.commit()
        with pytest.raises(CellTagError):
            await keyed.get_message(mid)
    finally:
        side.close()
        await keyed.close()


async def test_rotation_rebinds_the_tag_and_steps_over_a_moved_cell(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    """``rotate-key`` re-seals each message cell and each preset under its own tag. A cell that
    fails its tag under a held key is left as it is and counted, so it cannot block the rotation."""
    db = tmp_path / "rotate.db"
    old_key, new_key = generate_key(), generate_key()
    store = await MessageStore.open(db, cipher=make_cipher(old_key, write_v2=True))
    side = sqlite3.connect(db, timeout=30)
    try:
        keep = await store.record_received(
            channel_id="IB_R", raw=_RAW, status=MessageStatus.RECEIVED, summary="SYNTH-R"
        )
        moved = await store.record_received(
            channel_id="IB_R", raw=_RAW, status=MessageStatus.RECEIVED, summary="SYNTH-R"
        )
        await store.upsert_search_preset(
            preset_id="p-rot",
            owner_user_id="u-rot",
            name="n",
            criteria='{"c": 2, "target": "both", "limit": 50}',
        )
        side.execute("UPDATE messages SET channel_id='IB_ELSE' WHERE id=?", (moved,))
        side.commit()
    finally:
        await store.close()

    rotated = await MessageStore.open(
        db, cipher=make_cipher(new_key, retired_b64=[old_key], write_v2=True)
    )
    try:
        with caplog.at_level("WARNING"):
            assert await rotated.reencrypt_to_active() >= 3
        assert "rotation left 1 messages.raw value(s)" in caplog.text
        assert "rotation left 1 messages.summary value(s)" in caplog.text
        record = await rotated.get_message(keep)
        assert record is not None and record["raw"] == _RAW  # re-sealed under the new key and tag
        preset = await rotated.get_search_preset(preset_id="p-rot", owner_user_id="u-rot")
        assert (
            preset is not None and preset["criteria"] == '{"c": 2, "target": "both", "limit": 50}'
        )
        with pytest.raises(CellTagError):  # still refused after the rotation
            await rotated.get_message(moved)
    finally:
        side.close()
        await rotated.close()


async def test_the_restore_verify_cell_list_opens_message_and_preset_cells(
    tmp_path: pathlib.Path,
) -> None:
    """The restore verify reads every sealed value through ``SQLITE_CIPHER_CELLS``. A message cell
    and a preset's criteria open under the tag its entry builds, and a moved row does not."""
    db = tmp_path / "verify.db"
    cipher = make_cipher(generate_key(), write_v2=True)
    store = await MessageStore.open(db, cipher=cipher)
    side = sqlite3.connect(db, timeout=30)
    side.row_factory = sqlite3.Row
    try:
        mid = await store.record_received(
            channel_id="IB_V", raw=_RAW, status=MessageStatus.RECEIVED, metadata='{"a": 1}'
        )
        await store.upsert_search_preset(
            preset_id="p-ver",
            owner_user_id="u-ver",
            name="n",
            criteria='{"c": 3, "target": "both", "limit": 50}',
        )
        cells = {(c.table, c.column): c for c in SQLITE_CIPHER_CELLS}
        for (table, column), key, expected in (
            (("messages", "raw"), mid, _RAW),
            (("messages", "metadata"), mid, '{"a": 1}'),
            (("search_presets", "criteria"), "p-ver", '{"c": 3, "target": "both", "limit": 50}'),
        ):
            spec = cells[(table, column)]
            cols = ", ".join(spec.aad_columns)
            row = side.execute(
                f"SELECT {cols}, {column} AS v FROM {table} WHERE id=?", (key,)
            ).fetchone()
            values = [row[c] for c in spec.aad_columns]
            assert cipher.decrypt(row["v"], aad=spec.aad(*values)) == expected
        side.execute("UPDATE messages SET channel_id='IB_ELSE' WHERE id=?", (mid,))
        side.commit()
        spec = cells[("messages", "raw")]
        row = side.execute("SELECT id, channel_id, raw FROM messages WHERE id=?", (mid,)).fetchone()
        with pytest.raises(CipherError):
            cipher.decrypt(row["raw"], aad=spec.aad(row["id"], row["channel_id"]))
    finally:
        side.close()
        await store.close()
