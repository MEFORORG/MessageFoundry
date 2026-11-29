# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5741: SQL Server ``verify_audit_chain`` reads and walks the audit log a page at a time.

Before this, it read every ``audit_log`` row in one statement and held them all for one walk, so a
large log would have been held in memory whole while it was verified. Now it reads pages of
``_AUDIT_VERIFY_PAGE_ROWS`` rows in ``(seq, id)`` order and feeds each to one
:class:`~messagefoundry.store.store.AuditChainWalk`, each page's MACs on the Transit bulk pool when
the MAC blocks on I/O. These tests check that no read returns more than one page, that the
verdict is the one-walk verdict however the rows are cut, a key-range row, a repeated ``seq`` and
every comparator argument included, and that every page's MACs and the verdict's run off the loop.

Offline: the store has no connection, and its ``_fetchall`` serves synthetic rows, honouring the
page's ``TOP`` and keyset. What only the hosted SQL Server leg can prove is the real query.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping
from typing import Any

import pytest

from messagefoundry.store import row_seal, sqlserver
from messagefoundry.store import store as store_module
from messagefoundry.store.crypto import AUDIT_SCHEME_IN_HEAP
from messagefoundry.store.store import (
    AUDIT_KEY_EPOCH_ACTION,
    AUDIT_TRANSIT_KEY_ID,
    AuditVerdict,
    audit_genesis_detail,
    verify_audit_rows,
)
from tests.test_asvs_transit_audit_mac_server_backends import _bare, chained_rows, stub_transit_mac
from tests.test_audit_chain_scheme import _rotated_chain


def _chain(length: int = 7) -> list[dict[str, Any]]:
    """A valid Transit-keyed chain: a genesis row, then ordinary rows."""
    actions: list[tuple[str, str | None]] = [
        (AUDIT_KEY_EPOCH_ACTION, audit_genesis_detail(AUDIT_TRANSIT_KEY_ID))
    ]
    actions += [("act", str(n)) for n in range(length - 1)]
    return chained_rows(actions, mac=stub_transit_mac)


def _facts(verdict: AuditVerdict) -> tuple[Any, ...]:
    """Everything a verdict carries: ``==`` on it alone ignores the flags and the row count."""
    return (
        verdict[0],
        verdict[1],
        verdict.key_unavailable,
        verdict.keyless_walk,
        verdict.prefix_break,
        verdict.rows,
    )


def _serve_pages(
    store: Any, rows: list[dict[str, Any]], on_read: Callable[[str], None] | None = None
) -> list[int]:
    """Fake ``store._fetchall`` over ``rows`` as SQL Server would answer the audit reads: the head
    read, the NULL-``seq`` read, the ``seq = 1`` read in ``id`` order, and any other read in
    ``(seq, id)`` order with NULLs first, cut by its head bound, its keyset and its ``TOP``.
    ``on_read`` runs after each read, so a test can append between reads. Returns the list each
    row read's row count lands in."""
    sizes: list[int] = []

    def order(r: Mapping[str, Any]) -> tuple[bool, int, int]:
        return (r["seq"] is not None, r["seq"] or 0, r["id"])

    async def fetchall(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        if "MAX(seq) AS head" in sql:
            sequenced = [r["seq"] for r in rows if r["seq"] is not None]
            got: list[dict[str, Any]] = [
                {"head": max(sequenced, default=None), "n": len(sequenced)}
            ]
        else:
            if "WHERE seq IS NULL" in sql:
                got = sorted((r for r in rows if r["seq"] is None), key=lambda r: int(r["id"]))
            elif "WHERE seq = 1" in sql:
                got = sorted((r for r in rows if r["seq"] == 1), key=lambda r: int(r["id"]))
            else:
                got = sorted(rows, key=order)
                if "WHERE seq <= ?" in sql:
                    got = [r for r in got if r["seq"] is not None and r["seq"] <= params[0]]
                elif "WHERE seq >= ?" in sql:
                    seq, tie, rid, through = params
                    got = [
                        r
                        for r in got
                        if r["seq"] is not None
                        and r["seq"] >= seq
                        and (r["seq"] > tie or r["id"] > rid)
                        and r["seq"] <= through
                    ]
            top = re.search(r"TOP \((\d+)\)", sql)
            if top is not None:
                got = got[: int(top.group(1))]
            sizes.append(len(got))
            got = [dict(r) for r in got]
        if on_read is not None:
            on_read(sql)
        return got

    store._fetchall = fetchall
    return sizes


def _store(rows: list[dict[str, Any]], **bare: Any) -> tuple[Any, list[int]]:
    store = _bare("sqlserver", **bare)
    return store, _serve_pages(store, rows)


async def test_no_read_returns_more_than_one_page(monkeypatch: pytest.MonkeyPatch) -> None:
    """The failing-first test: on the whole-log read, the one read returns every row."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 3, raising=False)
    rows = _chain(10)
    store, sizes = _store(rows, mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()

    assert verdict[0] is True and verdict.rows == len(rows), verdict
    assert max(sizes) <= 3, f"one read returned {max(sizes)} rows: {sizes}"


@pytest.mark.parametrize("page", [1, 2, 3, 4, 50])
@pytest.mark.parametrize("tamper", [None, 2, 5], ids=["good", "row-2", "row-5"])
async def test_the_paged_verdict_is_the_one_walk_verdict(
    page: int, tamper: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", page)
    rows = _chain(7)
    if tamper is not None:
        rows[tamper]["detail"] = "rewritten"
    store, _ = _store(rows, mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()
    direct = verify_audit_rows(rows, mac_keys={}, mac_fn=stub_transit_mac, capable=True)

    assert verdict[0] is (tamper is None)
    assert _facts(verdict) == _facts(direct)


@pytest.mark.parametrize("page", [1, 2, 3, 4])
@pytest.mark.parametrize("broken", [None, "row", "tag"])
async def test_a_key_range_row_across_a_page_boundary(
    page: int, broken: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The range row's digest and handover tag are checked against rows fed in earlier pages. The
    "tag" chain's range row carries a valid row MAC and a handover tag taken over another scheme,
    so the tag check is the one that fires."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", page)
    tag_scheme = AUDIT_SCHEME_IN_HEAP if broken == "tag" else None
    rows, keys = _rotated_chain(scheme=None, tag_scheme=tag_scheme)
    if broken == "row":
        rows[1]["detail"] = '{"rewritten": true}'
    store, _ = _store(rows, mac_key=next(iter(keys.values())))
    store._audit_mac_keys = dict(keys)

    verdict = await store.verify_audit_chain()
    direct = verify_audit_rows(rows, mac_keys=keys, mac_fn=None, capable=True)

    assert verdict[0] is (broken is None), verdict
    if broken == "tag":
        assert "not authorised" in (verdict[1] or ""), verdict
    assert _facts(verdict) == _facts(direct)


@pytest.mark.parametrize("page", [1, 2, 3])
async def test_a_repeated_seq_on_a_page_boundary_is_still_walked(
    page: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Were the schema's UNIQUE on ``seq`` ever dropped, a keyset on ``seq`` alone would skip the
    second row of a repeated ``seq`` that a page ends on. The ``(seq, id)`` keyset hands it on."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", page)
    rows = _chain(5)
    rows.append({**rows[2], "id": 99})  # a second row at seq 3
    store, _ = _store(rows, mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()
    ordered = sorted(rows, key=lambda r: (r["seq"], r["id"]))
    direct = verify_audit_rows(ordered, mac_keys={}, mac_fn=stub_transit_mac, capable=True)

    assert verdict[0] is False and "seq=4" in (verdict[1] or ""), verdict
    assert _facts(verdict) == _facts(direct)


async def test_every_comparator_argument_still_reaches_the_walk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 2)
    rows = _chain(5)
    head = rows[-1]["row_hash"]
    store, _ = _store(rows, mac_fn=stub_transit_mac)

    assert (await store.verify_audit_chain(expected_anchor=(len(rows), head)))[0] is True
    assert (await store.verify_audit_chain(expected_anchor=(len(rows) + 1, head)))[0] is False
    cut = await store.verify_audit_chain(expected_prefix=(len(rows) + 1, head))
    assert cut[0] is False and cut.prefix_break is True
    assert (await store.verify_audit_chain(expected_rows=[(3, rows[2]["row_hash"])]))[0] is True
    assert (await store.verify_audit_chain(expected_rows=[(2, "not-the-hash")]))[0] is False


async def test_an_empty_log_reads_no_page_and_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 2)
    store, sizes = _store([], mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()

    assert _facts(verdict) == _facts(
        verify_audit_rows([], mac_keys={}, mac_fn=stub_transit_mac, capable=True)
    )
    assert sizes == [0]  # the NULL-seq read; with no head there is no page to read


async def test_every_page_and_the_verdict_mac_off_the_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A MAC that blocks on I/O: every row MAC, and the verdict, which makes any closing handover-tag
    MAC, run on the bulk pool. This chain has no range row, so only the verdict's thread is seen."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 2)
    loop_thread = threading.get_ident()
    names: list[str] = []
    threads: list[int] = []

    class _BlockingMac:
        blocks_on_io = True

        def __call__(self, data: bytes, /) -> str:
            threads.append(threading.get_ident())
            names.append(threading.current_thread().name)
            return stub_transit_mac(data)

    verdict_threads: list[str] = []
    real_verdict = store_module.AuditChainWalk.verdict

    def recorded_verdict(walk: Any) -> Any:
        verdict_threads.append(threading.current_thread().name)
        return real_verdict(walk)

    monkeypatch.setattr(store_module.AuditChainWalk, "verdict", recorded_verdict)
    rows = _chain(5)
    store, _ = _store(rows, mac_fn=_BlockingMac())

    verdict = await store.verify_audit_chain()

    assert verdict[0] is True, verdict
    assert len(threads) == len(rows)
    # The verdict makes the closing range rows' handover-tag MACs, so it runs on the pool too.
    assert len(verdict_threads) == 1, verdict_threads
    names += verdict_threads
    assert loop_thread not in threads
    assert all(n.startswith(f"{row_seal.TRANSIT_BULK_THREAD_PREFIX}_") for n in names), names


def test_a_walk_fed_in_pages_matches_one_walk() -> None:
    """The shared walk itself, cut every way, on a chain with a key-range row."""
    rows, keys = _rotated_chain(scheme=None, tag_scheme=None)
    rows[3]["detail"] = '{"rewritten": true}'
    direct = verify_audit_rows(rows, mac_keys=keys, mac_fn=None, capable=True)
    assert direct[0] is False
    for size in range(1, len(rows) + 1):
        walk = store_module.AuditChainWalk(rows[0], mac_keys=keys, mac_fn=None, capable=True)
        for start in range(0, len(rows), size):
            walk.feed(rows[start : start + size])
        assert _facts(walk.verdict()) == _facts(direct), size


def test_a_bad_expected_row_is_refused_before_any_page() -> None:
    with pytest.raises(ValueError, match="below 1"):
        store_module.AuditChainWalk(
            None, mac_keys={}, mac_fn=None, capable=False, expected_rows=[(0, "x")]
        )


async def test_rows_appended_during_the_walk_are_not_walked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pages stop at the head read first, as one read would: an anchor taken then still holds,
    and a log written as fast as it is walked still lets the walk end."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 2)
    full = _chain(12)
    rows = full[:6]
    anchor = (6, rows[-1]["row_hash"])

    def append(_sql: str) -> None:
        if len(rows) < len(full):
            rows.append(full[len(rows)])

    store = _bare("sqlserver", mac_fn=stub_transit_mac)
    _serve_pages(store, rows, on_read=append)

    verdict = await store.verify_audit_chain(expected_anchor=anchor)

    assert verdict[0] is True and verdict.rows == 6, verdict
    assert len(rows) > 6  # rows were appended while it walked


async def test_a_first_append_after_the_head_read_is_not_walked() -> None:
    """A log empty at the head read is walked as empty, though its genesis row lands next."""
    rows: list[dict[str, Any]] = []
    later = _chain(3)

    def first_append(sql: str) -> None:
        if "MAX(seq)" in sql:
            rows.extend(later)

    store = _bare("sqlserver", mac_fn=stub_transit_mac)
    _serve_pages(store, rows, on_read=first_append)

    verdict = await store.verify_audit_chain()

    assert _facts(verdict) == _facts(
        verify_audit_rows([], mac_keys={}, mac_fn=stub_transit_mac, capable=True)
    )


async def test_a_null_seq_is_a_break_at_the_first_position(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Possible only were the NOT NULL dropped. One read sorts a NULL ``seq`` first."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", 2)
    rows = _chain(4)
    unsequenced = {**rows[1], "id": 50, "seq": None}
    store, _ = _store([*rows, unsequenced], mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()
    direct = verify_audit_rows(
        [unsequenced, *rows], mac_keys={}, mac_fn=stub_transit_mac, capable=True
    )

    assert verdict[0] is False and "seq=1, row id=50" in (verdict[1] or ""), verdict
    assert _facts(verdict) == _facts(direct)


def test_a_walk_gives_one_verdict_and_none_after_a_failed_page() -> None:
    rows = _chain(3)
    walk = store_module.AuditChainWalk(rows[0], mac_keys={}, mac_fn=stub_transit_mac, capable=True)
    walk.feed(rows)
    assert walk.verdict()[0] is True
    with pytest.raises(RuntimeError, match="has ended"):
        walk.verdict()
    with pytest.raises(RuntimeError, match="has ended"):
        walk.feed(rows)

    class _MacDown(Exception):
        pass

    def failing_mac(data: bytes, /) -> str:
        raise _MacDown

    failed = store_module.AuditChainWalk(rows[0], mac_keys={}, mac_fn=failing_mac, capable=True)
    with pytest.raises(_MacDown):
        failed.feed(rows)
    with pytest.raises(RuntimeError, match="has ended"):
        failed.verdict()


def test_a_broken_chain_keeps_the_break_min_would_pick() -> None:
    """The walk keeps one break, not a list: the lowest position, a reasonless break first."""
    breaks = store_module._FirstAuditBreak()
    assert not breaks
    for found in [(5, "a", None), (2, "b", "why"), (2, "c", None), (2, "d", None), (3, "e", None)]:
        breaks.append(found)
    assert breaks and breaks.first() == (2, "c", None)


@pytest.mark.parametrize("page", [1, 2, 3])
async def test_a_row_repeating_another_rows_seq_and_id_fails_closed(
    page: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Possible only were the primary key dropped: a page ending on the pair cannot page past its
    twin, so the count of rows walked falls short and the verify fails rather than passing."""
    monkeypatch.setattr(sqlserver, "_AUDIT_VERIFY_PAGE_ROWS", page)
    rows = _chain(5)
    rows.append({**rows[2], "detail": "planted"})  # the same (seq, id) as row 3
    store, _ = _store(rows, mac_fn=stub_transit_mac)

    verdict = await store.verify_audit_chain()

    assert verdict[0] is False, verdict
