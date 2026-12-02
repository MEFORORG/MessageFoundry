# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""SQL Server store behaviour — mirrors the SQLite suite, against a real SQL Server.

**Gated**: skipped unless ``MEFOR_TEST_SQLSERVER`` is set (plus ``MEFOR_STORE_*`` connection env),
so it's a no-op locally and in normal CI. The CI mssql service-container job sets the env and runs
it for real. Requires the ``sqlserver`` extra (``aioodbc`` + ODBC Driver 18).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from uuid import uuid4

import pytest

from messagefoundry.config.models import ConnectorType, ContentType, RetryPolicy, Validation
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, InboundConnection, Registry
from messagefoundry.parsing.binary import chunk_b64, is_doc_ref, parse_doc_ref
from messagefoundry.parsing.message import Message
from messagefoundry.parsing.peek import Peek
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner, _ItemOutcome
from messagefoundry.store import FailOutcome, MessageStatus, OutboxStatus, Stage
from messagefoundry.store.cell_tag import message_cell_aad
from messagefoundry.store.content_search import make_spec
from messagefoundry.store.crypto import (
    MARKER_PREFIX,
    cell_aad,
    cipher_meta_key,
    generate_key,
    make_cipher,
)
from messagefoundry.store.store import DiskFreeStatus, UnknownRoleError, load_audit_chain
from tests._claim_lock_helpers import claim_past_empty_yield
from tests._erased_reply_contract import CASES as ERASED_REPLY_CASES
from tests._keyed_reopen_contract import (
    CONTROL_CELL,
    KeyedReopenReport,
    assert_names_the_control_cell_alone,
    remove_seal_passes,
    server_keyed_reopen_report,
)
from tests._keyless_blank_contract import CASES as KEYLESS_BLANK_CASES
from tests._keyless_blank_contract import keyed_cipher
from tests._passthrough_marker_scope_contract import CASES as PT_MARKER_SCOPE_CASES
from tests._reingress_refused_body_contract import CASES as REINGRESS_REFUSED_BODY_CASES
from tests._replay_settle_contract import CASES as REPLAY_SETTLE_CASES
from tests._replay_settle_contract import (
    assert_replayed_ingress_row_is_received,
    assert_replayed_routed_row_settles,
)
from tests._store_audit import ALERT_AUDIT, no_operator_audit, no_purge_audit
from tests._undecryptable_reply_contract import HANDOFF_CASES as UNDECRYPTABLE_HANDOFF_CASES
from tests._undecryptable_reply_contract import SPOILS as UNDECRYPTABLE_REPLY_SPOILS
from tests.audit_chain_cases import CASES, ChainBackend, server_chain_backend

# A synthetic ADT carrying a (fake) MRN + name in PID — never real PHI.
_ADT_SEARCH = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN9001^^^H^MR||DOE^JANE\r"

pytestmark = pytest.mark.skipif(
    not os.getenv("MEFOR_TEST_SQLSERVER"),
    reason="set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* connection env) to run SQL Server tests",
)

RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"

# The AA acknowledgement MessageFoundry returns to RAW's inbound sender (ADR 0021 "Response Sent") — a
# synthetic ACK frame, never real PHI. Used to exercise record_ack_sent's at-rest PHI fail-safe.
_ACK_AA = "MSH|^~\\&|C|D|A|B|20260101||ACK^A01|MSG1|P|2.5.1\rMSA|AA|MSG1\r"


# claim_fifo_heads' SQL Server path opens with SET LOCK_TIMEOUT 0 (ADR 0066 §9 never-block), so a
# transient lock can fail-close the whole batch to EMPTY-all — by_lane AND rearm both empty, rolled
# back, nothing consumed. That yield is contract-legal but flakes a single-shot assertion. _claim_until
# re-issues past a transient EMPTY-all for the sites that assert a NON-empty outcome; a successful claim
# never retries, and a genuinely-unclaimable head stays EMPTY-all every pass and still fails after the
# cap (masks nothing). Sites that assert EMPTY-all itself (a fenced ex-leader) call claim_fifo_heads
# directly. tests/_claim_lock_helpers.py holds the loop.
async def _claim_until(store: Any, *args: Any, **kwargs: Any) -> Any:
    return await claim_past_empty_yield(lambda: store.claim_fifo_heads(*args, **kwargs))


@pytest.fixture
async def store() -> AsyncIterator[object]:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    s = await SqlServerStore.open(settings)
    # BACKLOG #1629: everything between open() and the yield runs inside this try, so a setup
    # failure still closes the pool. Without it one failing setup step would leak a pool per test
    # and the rest of the run would error on the connection cap, burying the real cause.
    try:
        # Clean slate (the container DB persists across tests in a run).
        async with s._pool.acquire() as conn:
            cur = await conn.cursor()
            for table in (
                "message_events",
                "audit_log",
                "cipher_meta",  # ASVS 11.3.4 per-key GCM invocation counters (no FK)
                "keyed_surface",  # BACKLOG #3383 markers (no FK): a keyed test leaves every surface
                #                   marked, and a later keyless-then-keyed migration would then
                #                   refuse, not seal
                "connection_event",  # #46 lifecycle log (no FK) — ciphered `reason` rows else leak across
                #                      runs and break the key-rotation reencrypt scan (persistent contamination)
                "state",
                "reference",  # ADR 0006 snapshot rows (no FK) — leaked ciphered/plaintext rows break the
                #               exact reencrypt counts (the == 6 in
                #               test_reencrypt_to_active_rotates_all_columns_including_state)
                "reference_version",  # ADR 0006 active-version pointers (no FK)
                "message_attachment",  # #149 attachment linkage (no FK; cleared for a clean slate)
                "attachment_chunk",  # #149 attachment chunks (no FK)
                "attachment",  # #149 attachment headers (no FK)
                "queue",  # FK to messages(id) — must be cleared before messages
                "response",  # FK to messages(id) — must be cleared before messages
                "delivered_keys",  # H2 idempotency ledger (no FK, but ids reference messages)
                "resend_log",  # ADR 0090 idempotency ledger (no FK) — STOREF-8/9 reuse keys across tests
                "alert_instance",  # #56 operator alert-state (no FK) — ALERT-19 lists ALL active rows
                "search_presets",  # ADR 0136 saved searches (no FK) — the ciphered `criteria` rides the
                #                    key-rotation reencrypt scan, and this suite asserts EXACT rotate
                #                    counts (the == 6 / == 2 above), so a preset left behind by one test
                #                    silently miscounts an unrelated one
                "messages",
                "sessions",
                "session_lineage",  # vault BACKLOG #3028 (no FK): a stale link would lead a later
                #                     test's supersession into a session it never retired
                "webauthn_credentials",  # ADR 0068: FK to users(id) — must clear before users
                "processed_files",  # BACKLOG #3424: ledger rows a later probe would see
                "known_login_addresses",  # vault BACKLOG #2145: per-account, cleared before users
                "connection_flag",  # BACKLOG #2623 (no FK): the operator audit contract writes it
                "pending_approvals",  # vault BACKLOG #5635: an open request sealed under an earlier test's
                #                     key would stop every key rotation in a later test
                "user_roles",
                "ad_group_role_map",
                "ad_group_scope_map",  # BACKLOG #3187: the width contract writes it
                "authority_set_seal",  # BACKLOG #2592: the map's seal, under an earlier test's key
                "users",
                "roles",
            ):
                await cur.execute(f"DELETE FROM {table}")
            await conn.commit()
        # audit_log was cleared above. The handle read the chain's state at open, and a keyed chain
        # an earlier test left would make this keyless handle refuse every append, so read it again
        # from the now-empty log. A keyless handle writes nothing here.
        await load_audit_chain(s, read_only=False)
        # open() seeded the reference read-through cache BEFORE the clean-slate DELETE above, so re-load it
        # from the now-empty tables — otherwise a prior test's reference rows linger in this handle's
        # in-memory cache/versions and leak across tests (mirrors the Postgres fixture; Track B Step 6).
        await s._load_reference_cache()
        yield s
    finally:
        await s.close()


async def test_store_fixture_closes_the_pool_when_setup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #1629: a setup failure between open() and the yield still closes the pool.

    The window under test is the FIXTURE's own setup, not ``open()``'s. ``SqlServerStore.open``
    carries its own M-6 guard (``except Exception:`` -> ``pool.close()``/``wait_closed()`` plus the
    executor shutdown), so a failure injected into any step ``open()`` performs is caught and the
    pool closed *there*, ``open()`` never returns, and the fixture's ``try``/``finally`` is never
    entered -- the closed-pool assertion below would then hold with the fix reverted, which is no
    test at all.

    So the failure is armed only once ``open()`` has RETURNED, and on the returned instance rather
    than on the class. ``open()`` therefore runs its own ``_load_reference_cache`` for real, and the
    raise can only land in the fixture's own call to it -- after the clean-slate DELETE batch,
    before the ``yield``. Without the ``try``/``finally`` the generator walks away from a live pool,
    so one bad setup step would leak a handle per test and every later test would error on the
    connection cap instead of on the real fault. Test infrastructure: no deployment axis.

    ``store.__wrapped__`` is the undecorated generator pytest keeps on the fixture object.
    """
    from messagefoundry.config.settings import StoreSettings
    from messagefoundry.store.sqlserver import SqlServerStore

    opened: list[SqlServerStore] = []

    async def _boom() -> None:
        raise RuntimeError("fixture setup failed after open")

    real_open = SqlServerStore.open

    async def _open_then_arm(settings: StoreSettings) -> SqlServerStore:
        s = await real_open(settings)
        # open() returned, so its M-6 guard is behind us and the pool is live. Patching the
        # INSTANCE (not the class) is what pins the raise to a fixture-owned step: nothing
        # inside open() can reach this attribute, because open() is already done.
        assert not s._pool.closed, "open() handed back a closed pool -- anchor broken"
        setattr(s, "_load_reference_cache", _boom)  # noqa: B010 - shadows the method on purpose
        opened.append(s)
        return s

    monkeypatch.setattr(SqlServerStore, "open", _open_then_arm)

    gen = store.__wrapped__()
    with pytest.raises(RuntimeError, match="fixture setup failed after open"):
        await anext(gen)

    assert opened, "open() never returned, so no fixture-owned step ran and this asserts nothing"
    assert opened[0]._pool.closed, "the fixture left its pool open on the failure path"


# BACKLOG #2049. The child below cancels a store read whose statement is blocked on the server, then
# lets that statement return. Before the fix the cancellation closed the cursor and the connection on
# other threads while the statement still ran, and pyodbc then read the result's column metadata from
# freed handles. On a live server that could kill the process natively, so it runs in a CHILD: a crash
# there fails this test as an assertion, which the leg's native-crash retry wrapper never re-runs.
#
# The store's statement takes its applock TRANSACTION-owned, as every applock the store takes is. The
# first version took it SESSION-owned, and round 1's holder timed out on both legs. The reading that
# fits is ODBC connection pooling. pyodbc turns it on by default, and it can keep a closed
# connection's server session alive. A session-owned lock then outlives the close. pyodbc's close
# rolls back first, so a transaction-owned lock does not. Each round now checks the server side
# directly: once the close lands, the abandoned statement's session holds no lock and no open
# transaction. A close that never ran fails by name.
#
# That check then failed on both legs: the session itself outlived the close, with one open
# transaction. That is a product defect, not a test artefact, and the reading is pooling. The engine
# now turns ODBC driver-manager pooling off (messagefoundry/odbc_env.py, ADR 0159 amendment
# 2026-09-29), and test_a_closed_store_connection_ends_its_server_session checks the premise alone.
# Keep the check exactly this strict.
_CANCEL_CHILD = r"""
import asyncio, os, sys
from messagefoundry.config.settings import load_settings
from messagefoundry.store.sqlserver import SqlServerStore, _call_gate

RESOURCE, ROUNDS = sys.argv[1], int(sys.argv[2])
GETLOCK = ("DECLARE @r int; EXEC @r = sp_getapplock @Resource = ?, @LockMode = 'Exclusive',"
           " @LockOwner = '{owner}', @LockTimeout = 20000; ")
# The holder is a separate session that releases its lock explicitly, so session-owned is right.
TAKE = "SET NOCOUNT ON; " + GETLOCK.format(owner="Session") + "SELECT @r AS r;"
RELEASE = "EXEC sp_releaseapplock @Resource = ?, @LockOwner = 'Session';"
# A transaction-owned applock needs an open transaction. Open one only if none is, so the
# statement never nests @@TRANCOUNT the way the store itself never does.
BLOCKED = ("SET NOCOUNT ON; IF @@TRANCOUNT = 0 BEGIN TRANSACTION; " + GETLOCK.format(owner="Transaction")
           + "SELECT @r AS r, CAST(N'x' AS NVARCHAR(40)) AS pad;")
# The session waiting on THIS resource. The name stays under 32 characters, which is as much of an
# applock name as resource_description shows.
WAITER = ("SELECT TOP (1) request_session_id FROM sys.dm_tran_locks WHERE resource_type = 'APPLICATION'"
          " AND request_status = 'WAIT' AND CHARINDEX(?, resource_description) > 0;")
# What a session still holds: locks beyond the shared DATABASE lock every session has, and its open
# transactions (NULL once the session is gone).
HELD = ("SELECT (SELECT COUNT(*) FROM sys.dm_tran_locks WHERE request_session_id = ?"
        " AND resource_type <> 'DATABASE'),"
        " (SELECT open_transaction_count FROM sys.dm_exec_sessions WHERE session_id = ?"
        " AND login_time = ?);")
LOGIN = "SELECT login_time FROM sys.dm_exec_sessions WHERE session_id = ?;"
GRANTED = ("SELECT l.request_session_id, l.request_owner_type, s.status, s.open_transaction_count"
           " FROM sys.dm_tran_locks l LEFT JOIN sys.dm_exec_sessions s ON s.session_id = l.request_session_id"
           " WHERE l.resource_type = 'APPLICATION' AND l.request_status = 'GRANT'"
           " AND CHARINDEX(?, l.resource_description) > 0;")


def check(ok, message):
    # Not `assert`: an inherited PYTHONOPTIMIZE would strip it, and the child would pass unchecked.
    if not ok:
        raise AssertionError(message)


async def main() -> None:
    store = await SqlServerStore.open(
        load_settings(environ=os.environ).store
    )
    quarantined = []
    real_release_dirty = store._release_dirty

    async def spy(conn):
        quarantined.append((conn, getattr(conn, "_conn", None)))
        await real_release_dirty(conn)

    store._release_dirty = spy
    try:
        holder = await store._pool.acquire()
        try:
            hcur = await holder.cursor()

            async def one(sql, *params):
                await hcur.execute(sql, *params)
                row = await hcur.fetchone()
                await holder.commit()
                return row

            for n in range(ROUNDS):
                try:
                    got = (await one(TAKE, RESOURCE))[0]
                except Exception as exc:
                    got = exc
                if not isinstance(got, int) or got < 0:
                    await hcur.execute(GRANTED, RESOURCE)
                    held_by = [tuple(r) for r in await hcur.fetchall()]
                    await holder.commit()
                    raise AssertionError(f"round {n}: the holder did not get the lock ({got!r});"
                                         f" granted to (session, owner, status, open txns): {held_by}")
                task = asyncio.create_task(store._fetchall(BLOCKED, (RESOURCE,)))
                sid = None
                for _ in range(200):  # until the store's statement is waiting on the server
                    row = await one(WAITER, RESOURCE)
                    if row is not None:
                        sid = row[0]
                        break
                    await asyncio.sleep(0.05)
                check(sid is not None and not task.done(), f"round {n}: the store call never blocked")
                login = (await one(LOGIN, sid))[0]
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                try:
                    check(len(quarantined) == n + 1, f"round {n}: the cancel did not quarantine")
                    conn, raw = quarantined[-1]
                    check(raw is not None, f"round {n}: the quarantined connection had no raw handle")
                    gate = _call_gate(conn)
                    # The statement is still blocked, so the close must have been handed to it.
                    check(gate is not None and gate._deferred is raw,
                          f"round {n}: the close was not handed to the running statement")
                finally:
                    # Release even when a check failed, so the abandoned statement is not left
                    # parked for its whole lock timeout.
                    await hcur.execute(RELEASE, RESOURCE)
                    await holder.commit()
                # The abandoned statement now gets the lock and returns: the crash window. Its call
                # then closes the connection, and the close's rollback frees the session.
                state = None
                for _ in range(200):
                    state = tuple(await one(HELD, sid, sid, login))
                    if state[0] == 0 and not state[1]:
                        break
                    await asyncio.sleep(0.05)
                check(state is not None and state[0] == 0 and not state[1],
                      f"round {n}: session {sid} still holds (locks, open txns) {state} after the close")
                check(raw.closed, f"round {n}: the quarantined raw connection never closed")
            await hcur.close()
        finally:
            await store._pool.release(holder)
    finally:
        await store.close()
    print("SURVIVED", flush=True)


asyncio.run(main())
"""


def test_cancelled_statement_returning_later_does_not_crash_the_process() -> None:
    """BACKLOG #2049, live. The offline twin that pins the ordering on every runner is
    ``tests/test_backlog2049_sqlserver_cancel_handle_free.py``. Five rounds, because the source
    measured the crash as intermittent: 4 of 4 in one run, and one of two legs in another."""
    import subprocess
    import sys

    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "faulthandler",
            "-c",
            _CANCEL_CHILD,
            f"t2049:{uuid4().hex[:16]}",
            "5",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0 and "SURVIVED" in proc.stdout, (
        f"the child exited {proc.returncode} after a cancelled statement returned. A negative code"
        " is the POSIX signal that killed it; on Windows a native crash is a large NTSTATUS such"
        f" as 3221225477. stderr tail: {proc.stderr[-4000:]}"
    )


async def test_a_closed_store_connection_ends_its_server_session(store) -> None:
    """BACKLOG #2049, ADR 0159 amendment 2026-09-29: the quarantine relies on a close ending the
    session. With ODBC driver-manager pooling on, the session outlived the close on these legs.
    This measures the contract on its own, with no cancel involved. If it fails while
    ``pyodbc.pooling`` reads False, the cause is not pyodbc's pooling request: look at the driver
    manager's own configuration (unixODBC ``Pooling`` in odbcinst.ini) or at the disconnect."""
    import pyodbc

    from messagefoundry.store.sqlserver import connection_string

    raw = pyodbc.connect(connection_string(store._settings), autocommit=False, timeout=15)
    cur = raw.cursor()
    cur.execute(
        "SELECT @@SPID, (SELECT login_time FROM sys.dm_exec_sessions WHERE session_id = @@SPID)"
    )
    spid, login_time = cur.fetchone()
    cur.close()
    raw.close()
    alive = None
    for _ in range(100):
        rows = await store._fetchall(
            "SELECT COUNT(*) AS n FROM sys.dm_exec_sessions WHERE session_id = ? AND login_time = ?",
            (spid, login_time),
        )
        alive = rows[0]["n"]
        if not alive:
            break
        await asyncio.sleep(0.1)
    assert not alive, (
        f"session {spid} is still alive 10s after its connection closed (pyodbc.pooling ="
        f" {pyodbc.pooling!r}); a quarantine close would leave it open on the server"
    )


async def test_a_pooled_connection_runs_its_calls_through_the_call_gate(store) -> None:
    """Pins the aioodbc shape the BACKLOG #2049 gate relies on. The gate wraps
    ``Connection._execute`` and silently stands aside when that is not a bound method, so an aioodbc
    that renamed it would bring the crash back with every offline test still green."""
    import pyodbc

    from messagefoundry.store.sqlserver import _call_gate

    # BACKLOG #2049, ADR 0159 amendment 2026-09-29: the store turned driver-manager pooling off.
    assert pyodbc.pooling is False, "a closed connection's server session would outlive the close"
    async with store._acquire() as conn:
        gate = _call_gate(conn)
        assert gate is not None, "a real pooled connection did not get the call gate"
        async with store._cursor(conn) as cur:
            await cur.execute("SELECT 1 AS one")
            rows = await cur.fetchall()
            assert rows[0][0] == 1
            # Attached is not enough: a cursor call must actually pass through the gate.
            assert await cur._run_operation(lambda: gate._running) is True
        await conn.commit()


async def test_enqueue_creates_message_and_outbox(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB2", "p2")], control_id="MSG1"
    )
    msg = await store.get_message(mid)
    assert msg is not None and msg["status"] == MessageStatus.ROUTED.value
    assert msg["control_id"] == "MSG1"
    outbox = await store.outbox_for(mid)
    assert {o["destination_name"] for o in outbox} == {"OB1", "OB2"}
    assert all(o["status"] == OutboxStatus.PENDING.value for o in outbox)


async def test_enqueue_with_no_delivery_is_unrouted(store) -> None:
    mid = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[])
    msg = await store.get_message(mid)
    assert msg is not None and msg["status"] == MessageStatus.UNROUTED.value
    assert await store.outbox_for(mid) == []


async def test_binary_carriage_round_trips_nul_bearing(store) -> None:
    # ADR 0028: base64 carriage carries NUL-bearing bytes through the NVARCHAR(MAX) body column, where
    # the latin-1 round-trip it supersedes would be SILENTLY TRUNCATED at the first NUL.
    from messagefoundry.parsing import RawMessage

    data = bytes(range(256)) * 4
    carried = RawMessage.from_bytes(data, "binary").raw
    mid = await store.enqueue_ingress(channel_id="IB", raw=carried, message_type="binary")
    msg = await store.get_message(mid)
    assert msg is not None and "\x00" not in msg["raw"]
    assert RawMessage(msg["raw"], "binary").raw_bytes == data


# Synthetic HL7 only — never real PHI. \xff makes the first body invalid UTF-8 (decode-error path); the
# second is valid UTF-8 with a NUL in a PID field (the post-decode guard / happy path).
_INGEST4_DECODE_ERR_NUL = b"MSH|^~\\&|S|F|R|F|20260101||ADT^A01|MSG1|P|2.5\rPID|1||X\x00Y\xff\r"
_INGEST4_HAPPY_NUL = b"MSH|^~\\&|S|F|R|F|20260101||ADT^A01|MSG1|P|2.5\rPID|1||X\x00Y\r"


def _ingest4_registry() -> Registry:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            name="IB_HL7",
            spec=ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    reg.add_router("r", lambda m: [])
    return reg


async def test_ingest4_nul_ingress_persists_error_row(store) -> None:
    # INGEST-4 twin of the Postgres test (mirrored-pair convention: same name/body, backend-specific
    # comment). SQL Server never RAISED on a NUL — it SILENTLY TRUNCATES the NVARCHAR(MAX) at the first
    # NUL, so pre-fix the ERROR row persisted but the stored raw was cut mid-body (a fidelity defect, not
    # a dropped connection). The fix makes that moot: a NUL-bearing body is carried as ADR 0028 base64, so
    # the ERROR row persists with the EXACT bytes recoverable via raw_bytes — no truncation.
    from messagefoundry.parsing import RawMessage

    runner = RegistryRunner(
        _ingest4_registry(), store, egress=EgressSettings(deny_by_default=False)
    )
    ic = runner.registry.inbound["IB_HL7"]

    for body in (_INGEST4_DECODE_ERR_NUL, _INGEST4_HAPPY_NUL):
        before = {
            m["id"] for m in await store.list_messages(channel_id="IB_HL7", allowed_channels=None)
        }
        ack = await runner._handle_inbound(ic, body)  # must NOT raise
        assert ack is not None and "MSA|AR" in ack  # AR NAK
        after = await store.list_messages(channel_id="IB_HL7", allowed_channels=None)
        new = [m for m in after if m["id"] not in before]
        assert len(new) == 1
        erow = new[0]
        assert erow["status"] == MessageStatus.ERROR.value
        raw = (await store.get_message(erow["id"]))["raw"]
        assert "\x00" not in raw and RawMessage(raw, "hl7v2").is_binary
        assert RawMessage(raw, "hl7v2").raw_bytes == body  # full bytes, no NVARCHAR truncation


async def test_record_received_filtered_and_error(store) -> None:
    f = await store.record_received(channel_id="IB", raw=RAW, status=MessageStatus.FILTERED)
    e = await store.record_received(
        channel_id="IB", raw=RAW, status=MessageStatus.ERROR, error="bad parse"
    )
    assert (await store.get_message(f))["status"] == MessageStatus.FILTERED.value
    erow = await store.get_message(e)
    assert erow["status"] == MessageStatus.ERROR.value and erow["error"] == "bad parse"


async def test_claim_marks_inflight_and_increments_attempts(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    items = await store.claim_ready(limit=10, now=200.0)
    assert len(items) == 1 and items[0].attempts == 1 and items[0].destination_name == "OB1"
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.INFLIGHT.value


async def test_mark_done_finalizes_message(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    item = (await store.claim_ready(now=200.0))[0]
    await store.mark_done(item.id, now=300.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_failure_reschedules_with_backoff(store) -> None:
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    item = (await store.claim_ready(now=200.0))[0]
    await store.mark_failed(
        item.id, "boom", RetryPolicy(max_attempts=3, backoff_seconds=5.0), now=200.0
    )
    outbox = await store.outbox_for(item.message_id)
    assert outbox[0]["status"] == OutboxStatus.PENDING.value
    assert outbox[0]["next_attempt_at"] > 200.0  # rescheduled into the future
    assert outbox[0]["last_error"] == "boom"


async def test_exhausting_retries_dead_letters(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    retry = RetryPolicy(max_attempts=1)
    item = (await store.claim_ready(now=200.0))[0]  # attempts -> 1
    await store.mark_failed(item.id, "boom", retry, now=200.0)  # attempts(1) >= max(1) -> dead
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.DEAD.value
    assert (await store.get_message(mid))["status"] == MessageStatus.ERROR.value


async def test_reset_stale_inflight_recovers(store) -> None:
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    item = (await store.claim_ready(now=200.0))[0]
    recovered = await store.reset_stale_inflight(now=300.0)
    assert recovered == 1
    assert (await store.outbox_for(item.message_id))[0]["status"] == OutboxStatus.PENDING.value


async def test_inflight_by_lane_reports_claim_time(store) -> None:
    # BACKLOG #1611 part B, SQLite parity: in-flight rows only, aged from the claim, not the enqueue.
    assert await store.inflight_by_lane(stage=Stage.OUTBOUND.value) == {}
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "q")], now=150.0)
    await store.claim_next_fifo("OB1", now=500.0)
    assert await store.inflight_by_lane(stage=Stage.OUTBOUND.value) == {"OB1": (1, 500.0)}
    assert await store.inflight_by_lane(stage=Stage.INGRESS.value) == {}
    await store.reset_stale_inflight(now=600.0)
    assert await store.inflight_by_lane(stage=Stage.OUTBOUND.value) == {}


async def test_replay_requeues(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    item = (await store.claim_ready(now=200.0))[0]
    await store.mark_failed(item.id, "boom", RetryPolicy(max_attempts=1), now=200.0)  # -> dead
    requeued = await store.replay(mid, now=300.0, audit=no_operator_audit)
    assert requeued == 1
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.PENDING.value and outbox[0]["attempts"] == 0
    # Outbound-only replay -> ROUTED (no pending ingress row); staged parity with SQLite/PG.
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value


async def _dead(store, channel_id: str, dest: str, *, now: float = 100.0) -> str:
    mid = await store.enqueue_message(
        channel_id=channel_id, raw=RAW, deliveries=[(dest, "p")], now=now
    )
    item = (await store.claim_ready(now=now, destination_name=dest))[0]
    await store.mark_failed(item.id, "boom", RetryPolicy(max_attempts=1), now=now)
    return mid


async def test_list_count_and_replay_dead(store) -> None:
    await _dead(store, "IB", "OB1", now=100.0)
    await _dead(store, "IB2", "OB2", now=200.0)
    assert await store.count_dead(allowed_channels=None) == 2
    rows = await store.list_dead(allowed_channels=None)
    assert [r["destination_name"] for r in rows] == ["OB2", "OB1"]  # newest-failed first
    assert rows[0]["attempts"] == 1 and rows[0]["last_error"] == "boom"
    assert await store.count_dead(destination_name="OB1", allowed_channels=None) == 1

    # scoped replay leaves the other dead
    assert await store.replay_dead(destination_name="OB1", now=300.0, audit=no_operator_audit) == 1
    assert await store.count_dead(allowed_channels=None) == 1
    assert (await store.list_dead(allowed_channels=None))[0]["destination_name"] == "OB2"


async def test_content_search_scan_decrypt(store) -> None:
    """ADR 0046 #51 backend parity: scan-and-decrypt content search behaves identically to SQLite —
    metadata pre-filter bounds the scan, the decrypted body matches the needle, field-path resolves,
    and the scan/result caps truncate. (Runs against a real SQL Server in the gated CI leg.)"""
    await store.enqueue_message(
        channel_id="IB_A", raw=_ADT_SEARCH, deliveries=[], control_id="MSG1", message_type="ADT^A01"
    )
    await store.enqueue_message(
        channel_id="IB_B", raw=RAW, deliveries=[], control_id="MSG2", message_type="ADT^A01"
    )
    res = await store.search_messages(
        make_spec(content="JANE", field_path=None, field_value=None), allowed_channels=None
    )
    assert res.matched == 1 and res.rows[0]["control_id"] == "MSG1"
    assert "raw" not in res.rows[0]  # metadata-only result
    res2 = await store.search_messages(
        make_spec(content=None, field_path="PID-5.1", field_value="DOE"), allowed_channels=None
    )
    assert res2.matched == 1 and res2.rows[0]["control_id"] == "MSG1"
    res3 = await store.search_messages(
        make_spec(content="ADT", field_path=None, field_value=None),
        channel_id="IB_A",
        allowed_channels=None,
    )
    assert res3.scanned == 1 and res3.matched == 1
    res4 = await store.search_messages(
        make_spec(content="zzz-no-match", field_path=None, field_value=None, scan_limit=1),
        allowed_channels=None,
    )
    assert res4.scanned == 1 and res4.truncated is True


async def test_content_search_select_is_capped_at_scan_limit_plus_one(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2068 backend parity: the candidate SELECT reads at most scan_limit + 1 rows.
    (Runs against a real server in the gated CI leg.)"""
    from tests._content_search_contract import assert_search_select_is_capped

    await assert_search_select_is_capped(store, monkeypatch)


async def test_replay_dead_only_dead_rows(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB2", "p2")], now=100.0
    )
    done = (await store.claim_ready(now=100.0, destination_name="OB1"))[0]
    dead = (await store.claim_ready(now=100.0, destination_name="OB2"))[0]
    await store.mark_done(done.id, now=110.0)
    await store.mark_failed(dead.id, "boom", RetryPolicy(max_attempts=1), now=110.0)

    assert await store.replay_dead(now=200.0, audit=no_operator_audit) == 1  # only the dead row
    rows = {r["destination_name"]: r for r in await store.outbox_for(mid)}
    assert rows["OB1"]["status"] == OutboxStatus.DONE.value
    assert rows["OB2"]["status"] == OutboxStatus.PENDING.value and rows["OB2"]["attempts"] == 0
    # Dead-letter (outbound) replay reverts the message ERROR -> ROUTED; staged parity with SQLite/PG.
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value


async def test_stats_and_metrics(store) -> None:
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    stats = await store.stats()
    assert stats.get(OutboxStatus.PENDING.value) == 1
    assert await store.in_pipeline_depth() == 1  # whole-pipeline gauge (one outbound row, pending)
    metrics = await store.connection_metrics(since=0.0, now=200.0, rate_window=60.0)
    assert metrics.inbound["IB"].read == 1
    assert metrics.destinations[("IB", "OB1")].queue_depth == 1
    db = await store.db_status()
    assert db.messages == 1
    # BACKLOG #1563: the remote server's disk is not ours to stat, so this is the "unmeasurable"
    # None and never 0 — 0 is the console's critical-disk alarm, which pinned the engine-health
    # heart red on every healthy SQL Server deployment. The whole server-side fix is this one
    # literal, and nothing else asserted it at all. This module is gated like its Postgres twin, so
    # the pin holds on the SQL Server leg only — that is the sole place the real backend runs, and
    # a default run still cannot tell the literal from a 0. Naming the limit rather than implying
    # this guards every run.
    assert db.disk_free_bytes is None
    assert db.disk_free_status is DiskFreeStatus.NOT_APPLICABLE  # stated, not inferred
    # journal_mode is the recovery model, for display only: since disk_free_status states the
    # not_applicable fact, no reader infers the backend from it. Non-empty means the sys.databases
    # read answered.
    assert db.journal_mode
    ok, _ = await store.integrity_check()
    assert ok is True


async def test_security_events_for_user_scopes_to_actor(store) -> None:
    # The /me/security-events source on the real backend: only the target actor's auth.* rows,
    # newest-first, honoring limit (TOP); other actors' rows and non-auth.* rows excluded.
    # The feed starts at the account's created_at (BACKLOG #1152), so alice's account comes first.
    await store.create_user(
        user_id="u-alice",
        username="alice",
        auth_provider="local",
        password_generated=False,
        now=1.0,
        audits=(),
    )
    await store.record_audit("auth.login_success", actor="alice", detail="1")
    await store.record_audit("auth.login_failed", actor="bob", detail="b")  # other actor
    await store.record_audit("message_view", actor="alice", detail="x")  # not auth.*
    await store.record_audit("auth.password_changed", actor="alice", detail="2")
    rows = await store.security_events_for_user("alice")
    assert [r["action"] for r in rows] == ["auth.password_changed", "auth.login_success"]
    assert len(await store.security_events_for_user("alice", limit=1)) == 1
    assert len(await store.security_events_for_user("carol")) == 0


async def test_record_audit_tees_off_box_redacted(store) -> None:
    # The off-box audit tee must fire on the real backend too (sec-offbox-log), via the same shared
    # emit_audit_tee path as SQLite — metadata only, with any HL7 in `detail` redacted.
    import json as _json
    import logging as _logging

    captured: list[str] = []

    class _Handler(_logging.Handler):
        def emit(self, record: _logging.LogRecord) -> None:
            captured.append(record.getMessage())

    handler = _Handler()
    logger = _logging.getLogger("messagefoundry.audit")
    logger.addHandler(handler)
    try:
        await store.record_audit("message.error", actor="svc", detail="PID|1||DOE^JANE^Q", now=1.0)
    finally:
        logger.removeHandler(handler)
    assert len(captured) == 1
    line = captured[0]
    assert "DOE" not in line and "JANE" not in line  # PHI scrubbed before it leaves the process
    rec = _json.loads(line)
    assert rec["event"] == "audit" and rec["action"] == "message.error" and rec["actor"] == "svc"


async def test_startup_attestation_tamper_evidence_chains_and_tees(
    store, tmp_path, monkeypatch
) -> None:
    # RBAC-16: engine tampering must fail-close AND land a hash-chained, off-box-teed startup_integrity
    # row (actor=None) on the REAL SQL Server backend — proving the NULL-actor tamper row persists +
    # chain-verifies + tees here, not just on SQLite. Reuses the single-source contract from the D3 suite.
    from tests.test_startup_attestation import _assert_startup_attestation_tamper_evidence

    await _assert_startup_attestation_tamper_evidence(store, tmp_path, monkeypatch)


async def test_auth_users_roles_sessions(store) -> None:
    await store.upsert_role(role_id="operator", display_name="Operator", description=None)
    await store.create_user(
        user_id="u1",
        username="alice",
        auth_provider="local",
        display_name="Alice",
        email="a@example.org",
        password_hash="hash",
        now=1000.0,
        password_generated=False,
        audits=(),
    )
    assert await store.count_users() == 1
    user = await store.get_user_by_username("alice")
    assert user is not None and user.id == "u1" and user.password_hash == "hash"

    await store.set_user_roles("u1", ["operator"], assigned_by="t", now=2.0, audits=())
    assert await store.get_user_role_ids("u1") == ["operator"]

    await store.set_ad_group_role_map([("CN=Ops,DC=x", "operator")])
    assert await store.roles_for_ad_groups(["cn=ops,dc=x"]) == {"operator"}
    # BACKLOG #5725: a role id that names no role is refused, exactly, and nothing is written; the
    # live role still maps. tests/_role_seal_contract.py holds the case and padding variants.
    with pytest.raises(UnknownRoleError):
        await store.set_ad_group_role_map(
            [("CN=Ops,DC=x", "operator"), ("CN=Ops,DC=x", "custom:no-such-role")]
        )
    assert await store.roles_for_ad_groups(["cn=ops,dc=x"]) == {"operator"}

    await store.record_login_failure("u1", failed_attempts=2, locked_until=500.0, now=10.0)
    assert (await store.get_user("u1")).locked_until == 500.0
    await store.record_login_success("u1", now=20.0, audits=())
    refreshed = await store.get_user("u1")
    assert refreshed.failed_attempts == 0 and refreshed.last_login_at == 20.0

    await store.create_session(token_hash="tok", user_id="u1", expires_at=9_999.0, now=10.0)
    assert (await store.get_session("tok")).user_id == "u1"
    await store.revoke_session("tok", now=30.0)
    assert (await store.get_session("tok")).revoked_at == 30.0
    await store.create_session(token_hash="old", user_id="u1", expires_at=5.0, now=1.0)
    assert await store.purge_expired_sessions(now=100.0) >= 1

    await store.delete_user("u1")
    assert await store.get_user("u1") is None
    assert await store.get_user_role_ids("u1") == []


async def test_group_map_keys_at_the_api_widths_store(store) -> None:
    """BACKLOG #3187: the contract is in ``tests/_ad_group_map_store_contract.py``."""
    from tests._ad_group_map_store_contract import assert_group_map_keys_at_width_store

    await assert_group_map_keys_at_width_store(store)


async def test_last_admin_guard_contract(store) -> None:
    """Vault BACKLOG #2779 on SQL Server: the guarded removal refuses only the last administrator."""
    from tests._last_admin_store_contract import assert_last_admin_contract

    await assert_last_admin_contract(store)


async def test_concurrent_admin_removals_leave_one(store) -> None:
    """Vault BACKLOG #2779 on SQL Server: two removals on two pooled connections, at once. The
    applock is what serializes them; one is refused."""
    from tests._last_admin_store_contract import assert_concurrent_removals_leave_one

    await assert_concurrent_removals_leave_one(store)


async def test_account_write_audit_contract(store) -> None:
    """BACKLOG #2221 and #3018 step 4 on SQL Server: each audited account write commits its row in
    its own transaction, or neither lands. The contract is ``tests/_account_write_audit_contract.py``."""
    from tests._account_write_audit_contract import assert_account_write_audit_contract

    await assert_account_write_audit_contract(store)


async def test_create_user_roles_contract(store, monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #5968 on SQL Server: the account, its roles and its audit row are one transaction, so a
    fault between the account row and its role rows leaves no account."""
    from tests._create_user_roles_contract import assert_create_user_roles_contract

    await assert_create_user_roles_contract(store, monkeypatch)


async def test_role_write_if_held_contract(store) -> None:
    """Vault BACKLOG #3085 on SQL Server: the reconciler's compare-and-set role write writes only
    while the record holds the set the caller read."""
    from tests._role_write_if_held_contract import assert_role_write_if_held_contract

    await assert_role_write_if_held_contract(store)


async def test_concurrent_role_writes_from_one_read_write_once(store) -> None:
    """Vault BACKLOG #3085 on SQL Server: two writes from one read on two pooled connections, at
    once. The ``UPDLOCK, ROWLOCK`` read serializes them; one writes."""
    from tests._role_write_if_held_contract import assert_concurrent_role_writes_write_once

    await assert_concurrent_role_writes_write_once(store)


async def test_first_admin_grant_contract(store) -> None:
    """BACKLOG #3078 on SQL Server: the first-administrator grant refuses while another enabled
    administrator exists, and over credentials the caller did not write."""
    from tests._first_admin_grant_store_contract import assert_first_admin_grant_contract

    await assert_first_admin_grant_contract(store)


async def test_first_admin_grant_counts_only_a_local_administrator_that_signs_in(store) -> None:
    """Vault BACKLOG #2711 step 1 on SQL Server: a directory Administrator does not refuse the
    first-administrator grant, and a local one with a usable password does."""
    from tests._first_admin_grant_store_contract import (
        assert_grant_counts_only_a_local_administrator_that_signs_in,
    )

    await assert_grant_counts_only_a_local_administrator_that_signs_in(store)


async def test_first_admin_grant_refuses_a_row_holding_a_passkey(store) -> None:
    """BACKLOG #3078 F2 on SQL Server: the grant's refusal rolls its role write back."""
    from tests._first_admin_grant_store_contract import (
        assert_grant_refuses_a_row_holding_a_passkey,
    )

    await assert_grant_refuses_a_row_holding_a_passkey(store)


async def test_concurrent_first_admin_grants_leave_one(store) -> None:
    """BACKLOG #3078 on SQL Server: two grants to two accounts on two pooled connections, at once.
    The last-administrator guard's applock serializes them; one is refused."""
    from tests._first_admin_grant_store_contract import assert_concurrent_grants_leave_one

    await assert_concurrent_grants_leave_one(store)


async def test_roles_permissions_contract(store) -> None:
    """ADR 0045 custom-roles store contract on the real SQL Server backend (parity with SQLite):
    the additive ``roles.permissions`` column round-trips a custom role's JSON, ``get_role`` exposes
    NULL permissions for a built-in, and ``delete_custom_role`` refuses a built-in / is idempotent.
    Reuses the single source-of-truth assertion from the SQLite suite so the live-server CI leg
    actually catches a SQL Server regression in the new column/methods."""
    from tests.test_custom_roles import _assert_roles_contract

    await _assert_roles_contract(store)


async def test_enrolment_code_store_contract(store) -> None:
    """ADR 0207 on the real SQL Server backend: the enrolment code's conditional issue, revoke,
    spend and TOTP fold, the disable's clear, and AC-10's race of two spends on one code."""
    from tests._enrolment_code_store_contract import assert_enrolment_code_store_contract

    await assert_enrolment_code_store_contract(store)


async def test_webauthn_store_contract(store) -> None:
    """ADR 0068 §4 webauthn_credentials contract on the real SQL Server backend: multi-row CRUD,
    the 1023-byte credential-id round-trip (NVARCHAR(MAX) body vs the NVARCHAR(128) digest PK),
    duplicate-label integrity violation, and the strict sign-count compare-and-set under the
    UPDLOCK/ROWLOCK idiom. Extra-free import (the shared module never touches the [webauthn]
    extra, so this leg — which installs .[dev,sqlserver] — actually runs it)."""
    from tests._webauthn_store_contract import _assert_webauthn_store_contract

    await _assert_webauthn_store_contract(store)


async def test_webauthn_conditional_bind_contract(store) -> None:
    """BACKLOG #3014, #3690 item 1 on the real SQL Server backend: the conditional passkey insert,
    checked with the account row held under UPDLOCK, ROWLOCK."""
    from tests._webauthn_store_contract import _assert_webauthn_conditional_bind_contract

    await _assert_webauthn_conditional_bind_contract(store)


async def test_totp_store_contract(store) -> None:
    """WP-14 TOTP store contract on the real SQL Server backend — the backfill that finally
    executes the UPDLOCK row-lock paths (consume_totp_step / consume_recovery_code_hash)."""
    from tests._webauthn_store_contract import _assert_totp_contract

    await _assert_totp_contract(store)


async def test_lockout_store_contract(store) -> None:
    """The account-lockout counter on the real SQL Server backend.

    ``increment_login_failure`` collapsed a read-modify-write that let parallel failures each read the
    same pre-increment count and evade the lockout. This leg is the only thing that executes its
    UPDLOCK body at all -- the shared contract is otherwise proven on SQLite, where the row lock this
    backend needs does not exist."""
    from tests._lockout_store_contract import _assert_lockout_contract

    def corrupt(statement: str, param: object) -> Callable[[str], Awaitable[None]]:
        async def write(user_id: str) -> None:
            async with store._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(statement, (param, user_id))
                await cur.close()
                await conn.commit()

        return write

    await _assert_lockout_contract(
        store,
        corrupt_passkeys={
            # A lone UTF-16 surrogate: the driver's decode of the NVARCHAR cell raises
            # UnicodeDecodeError while fetching, before any parse runs. A driver that decodes it
            # anyway hands the parse a value that is not JSON, which keeps the fixed length too.
            "fetch": corrupt(
                "UPDATE webauthn_credentials SET transports=NCHAR(?) WHERE user_id=?", 55296
            ),
            "parse": corrupt(
                "UPDATE webauthn_credentials SET transports=? WHERE user_id=?", "not json"
            ),
        },
    )


async def test_login_address_store_contract(store) -> None:
    """vault BACKLOG #2145: the known sign-in address record on the real SQL Server backend. This leg
    is the only thing that executes this backend's upsert and prune bodies. Extra-free import."""
    from tests._login_address_store_contract import _assert_login_address_contract

    await _assert_login_address_contract(store)


async def test_pending_approval_store_contract(store) -> None:
    """BACKLOG #1540 ``pending_approvals.requester_user_id`` on the real SQL Server backend.

    This backend is the one where getting the migration wrong is SILENT: the ADR 0064 schema marker
    skips the whole batch once it matches, so an ``ALTER`` placed outside ``_SCHEMA`` never runs and
    the column simply never appears. ``test_store_schema_hash.py`` pins the DDL text; only this leg
    proves the column is really there and that the ``INSERT``/``SELECT`` carry it."""
    from tests._pending_approval_store_contract import _assert_pending_approval_contract

    await _assert_pending_approval_contract(store)


async def test_approval_transition_audit_contract(store) -> None:
    """vault BACKLOG #2255 on the SQL Server backend: a request or a transition and its audit row
    commit or roll back together, and a transition that matches no row writes no row."""
    from tests._pending_approval_store_contract import _assert_transition_audit_contract

    await _assert_transition_audit_contract(store)


async def test_approval_repeat_request_contract(store) -> None:
    """vault BACKLOG #2445 on the SQL Server backend: a repeat request joins the open one, and
    concurrent repeats file one request between them."""
    from tests._pending_approval_store_contract import _assert_repeat_request_contract

    await _assert_repeat_request_contract(store)


async def test_approval_repeats_racing_from_two_processes_file_one_request(store, tmp_path) -> None:
    """Vault BACKLOG #3236 on the SQL Server backend: two processes, each with its own store and
    pool, race the same repeat in every round, and each round holds one request. The in-process
    race in the contract above cannot show this, because the store's own lock serializes it first;
    across processes only the read under the audit applock does."""
    from tests._approval_repeat_two_process import (
        assert_one_request_per_round,
        filed_for,
        open_requests,
        race_repeat_requests,
    )

    nonce = uuid4().hex
    try:
        answers = await asyncio.to_thread(race_repeat_requests, "sqlserver", tmp_path, nonce)
        await assert_one_request_per_round(store, answers)
    finally:
        # A run that fails anywhere, the race itself included, must not leave its open requests
        # behind for a later test; this does not rest on the fixture's table list.
        for approval_id in filed_for(nonce, await open_requests(store)):
            await store.decide_pending_approval(
                approval_id, status="rejected", approver="race-cleanup", decided_at=1_100.0
            )


async def test_operator_mutations_commit_with_their_audit_rows(store) -> None:
    """BACKLOG #2624 on the real SQL Server backend: each operator mutation takes the audit applock
    inside its own transaction, at the append, so a failed append rolls it back. The applock needs that transaction open, and each mutation's first statement opens it."""
    from tests._operator_audit_atomic_contract import assert_operator_audit_atomic

    await assert_operator_audit_atomic(store)


async def test_overlapping_toggles_from_two_handles_leave_the_flag_matching_the_newest_row(
    store,
) -> None:
    """BACKLOG #2623 on the real SQL Server backend: a second handle stands in for a second engine
    shard, with its own in-process locks. The audit applock is taken before the flag statement, so
    a clear that matched no row cannot let a set commit beside it."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._operator_audit_atomic_contract import assert_connection_flag_ordered_across_stores

    second = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        await assert_connection_flag_ordered_across_stores(store, second)
    finally:
        await second.close()


async def test_a_foreign_lock_on_the_flag_table_holds_the_audit_chain_only_for_the_bound(
    store,
) -> None:
    """BACKLOG #2623 on the real SQL Server backend: the toggle waits for its row holding the
    audit applock, so a session holding a lock on ``connection_flag`` must cost the toggle its typed
    refusal within ``LOCK_TIMEOUT``, error 1222 unretried, and leave an audit append from another
    handle unblocked."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._operator_audit_atomic_contract import assert_flag_lock_wait_bounded

    second = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        await assert_flag_lock_wait_bounded(store, second)
    finally:
        await second.close()


async def test_approval_release_outcome_contract(store) -> None:
    """BACKLOG #1562: a release is ``executing`` until settled to ``approved``, ``failed`` or
    ``interrupted``, each through a ``from_status``-guarded update this backend's SQL performs."""
    from tests._pending_approval_store_contract import _assert_release_outcome_contract

    await _assert_release_outcome_contract(store)


async def test_interrupted_approval_resolution_contract(store) -> None:
    """BACKLOG #1562 part B: this backend lists ``interrupted`` rows apart from the pending queue and
    moves one to ``resolved_applied`` / ``resolved_not_applied`` through a guarded update, once.
    ``resolved_not_applied`` is 20 characters, the width of this backend's status column."""
    from tests._pending_approval_store_contract import _assert_interrupted_resolution_contract

    await _assert_interrupted_resolution_contract(store)


async def test_restart_reconcile_contract(store) -> None:
    """BACKLOG #1562: the claim writes this backend's ``claim_owner`` column, and a restarted gate
    moves only its own ``executing`` rows (and unowned ones) to ``interrupted``."""
    from tests._pending_approval_store_contract import _assert_restart_reconcile_contract

    await _assert_restart_reconcile_contract(store)


async def test_directory_identity_store_contract(store) -> None:
    """BACKLOG #1471 ``get_user_by_directory_object_id`` on the real SQL Server backend.

    The method shipped on all three backends with no backend-level test on any of them, and it is
    the read the whole sAMAccountName-recycle defence resolves through. The shared body is the same
    one the SQLite and Postgres suites run, so a SQL Server drift fails against the same assertions
    rather than against its own wording.

    Case is NOT asserted here -- it is where this backend legitimately differs, and it is pinned
    against the server's own collation in the next test.
    """
    from tests._directory_identity_store_contract import _assert_directory_identity_contract

    await _assert_directory_identity_contract(store)


async def test_federated_unbind_store_contract(store) -> None:
    """BACKLOG #1474 ``clear_user_federated_subject`` on the real SQL Server backend.

    The shared body is the one the SQLite and Postgres suites run. What this leg executes that no
    other does: the two UPDATEs on one cursor under ``autocommit=False`` with a single commit, and
    the FILTERED ``ux_users_federated_subject`` admitting several NULL pairs. This backend treats
    NULLs as equal in a unique index, so the filter is what lets two unbound rows coexist here.
    """
    from tests._federated_unbind_store_contract import _assert_federated_unbind_contract

    await _assert_federated_unbind_contract(store)


async def test_federated_binding_service_contract(store) -> None:
    """BACKLOG #1143 ``AuthService.bind_federated_subject`` on the real SQL Server backend.

    The shared body is the one the SQLite and Postgres suites run. What this leg executes that no
    other does: pyodbc's ``IntegrityError`` from the FILTERED ``ux_users_federated_subject``, which
    the bind must render as ``FederatedSubjectHeld`` rather than let escape as a 500.
    """
    from tests._federated_binding_service_contract import (
        _assert_federated_binding_service_contract,
    )

    await _assert_federated_binding_service_contract(store)


async def test_case_variant_id_bind_contract(store) -> None:
    """BACKLOG #5625 on real SQL Server, the one leg whose id lookup can fold case. Whether it does
    is read from ``users.id``'s collation, not assumed."""
    from tests._federated_binding_service_contract import _assert_case_variant_id_contract

    collation = await _directory_id_collation(store, column="id")
    assert collation is not None, "an NVARCHAR column with no collation cannot be compared"
    if "_CI_" not in collation.upper():
        # Visible as a skip, not a pass: the non-folding branch would pin nothing about the fix.
        pytest.skip(f"users.id collation {collation} is case-sensitive; the fix needs a _CI_ one")
    await _assert_case_variant_id_contract(store, id_lookup_folds_case=True)


async def test_bind_audit_factor_state_contract(store) -> None:
    """Vault BACKLOG #2711 step 3 on real SQL Server: the clear reads the factor state after its
    ``UPDLOCK``, with a passkey probe on the same cursor. The shared body is the one the SQLite and
    Postgres suites run."""
    from tests._federated_binding_service_contract import (
        _assert_bind_audit_names_factors_contract,
    )

    await _assert_bind_audit_names_factors_contract(store)


async def test_session_binding_guard_store_contract(store) -> None:
    """BACKLOG #1474 ``create_session(require_federated_subject=...)`` on real SQL Server.

    The shared body is the one the SQLite and Postgres suites run. What this leg executes that no
    other does: the ``WITH (UPDLOCK, ROWLOCK)`` read on one cursor under ``autocommit=False``,
    whose refusal path rolls back to release the lock rather than committing an empty transaction.
    """
    from tests._federated_unbind_store_contract import _assert_session_binding_guard_contract

    await _assert_session_binding_guard_contract(store)


async def test_bind_sweep_and_unbound_guard_store_contract(store) -> None:
    """vault BACKLOG #2609 on the real SQL Server backend: a bind ends the account's sessions in the
    transaction that writes the pair, and ``create_session`` refuses an insert that requires an
    unbound row once the row is bound.

    The shared body is the one the SQLite suite runs. What this leg executes that no other does:
    the two ``UPDATE`` statements on one cursor under ``autocommit=False``, the rollback on
    a write that changes nothing, and the ``(None, None)`` pair through the ``UPDLOCK, ROWLOCK``
    guard.
    """
    from tests._federated_unbind_store_contract import (
        _assert_bind_sweeps_and_unbound_guard_contract,
    )

    await _assert_bind_sweeps_and_unbound_guard_contract(store)


async def test_bind_and_user_delete_take_one_lock_order(store) -> None:
    """BACKLOG #2738 on the real SQL Server backend: ``delete_user`` takes the account's ``users``
    row before its sessions (#2733), under ``XLOCK, ROWLOCK``, as the bind takes it first, so the
    two cannot deadlock.

    The shared body is the one the Postgres suite runs. The probe reads ``sys.dm_exec_requests``: a
    request whose ``blocking_session_id`` is the bind's session."""
    from tests._federated_unbind_store_contract import (
        _assert_bind_and_user_delete_take_one_lock_order,
    )

    await _assert_bind_and_user_delete_take_one_lock_order(store, **_lock_wait_probes(store))


def _lock_wait_probes(store: Any) -> dict[str, Any]:
    """The lock-order tests' probes on this backend: ``holder_of`` names a cursor's server
    session, and ``is_blocking`` reads ``sys.dm_exec_requests`` for a request whose
    ``blocking_session_id`` is that session."""

    async def _session_id(cur: Any) -> object:
        await cur.execute("SELECT @@SPID")
        rows = await cur.fetchall()
        return int(rows[0][0])

    async def _is_blocking(spid: object) -> bool:
        row = await store._fetchone(
            "SELECT COUNT(*) AS n FROM sys.dm_exec_requests WHERE blocking_session_id = ?", (spid,)
        )
        return bool(row and row["n"])

    return {"holder_of": _session_id, "is_blocking": _is_blocking}


async def test_rotation_racing_a_sweep_is_swept(store) -> None:
    """BACKLOG #4974 (#2738 step 2) on the real SQL Server backend: a session rotated while a bind,
    an unbind, a revoke of the user's sessions or the every-account revoke runs is swept under its
    new hash, and a rotation started while a bind holds the account row waits for it and re-keys
    nothing.

    ``rotate_session`` takes the account's ``users`` row before its session row, so the rotation
    and the sweep take one lock order. The shared body is the one the Postgres suite runs, plus
    the second order, which only this store's rotation has. Probes as the lock-order test above."""
    from tests._federated_unbind_store_contract import (
        _assert_rotation_racing_a_sweep_is_swept,
        _assert_rotation_waits_for_a_bind,
    )

    await _assert_rotation_racing_a_sweep_is_swept(store, **_lock_wait_probes(store))
    await _assert_rotation_waits_for_a_bind(store, **_lock_wait_probes(store))


async def test_the_user_keys_are_trusted_and_an_upgrade_removes_their_orphans(
    store, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #2733 on the real SQL Server backend: the three ``users(id)`` keys are trusted, and a
    store an earlier batch left with untrusted keys over orphaned rows is repaired by the next full
    run. The plant is what that batch could leave: each key dropped and re-added ``WITH NOCHECK``,
    and one row per table naming an account that does not exist, beside one that does."""
    from messagefoundry.auth.service import _is_integrity_refusal

    keys = {
        "webauthn_credentials": "fk_webauthn_credentials_user",
        "sessions": "fk_sessions_user",
        "user_roles": "fk_user_roles_user",
    }

    async def _untrusted() -> dict[str, bool]:
        rows = await store._fetchall(
            "SELECT name, is_not_trusted FROM sys.foreign_keys WHERE name IN (?, ?, ?)",
            tuple(keys.values()),
        )
        return {str(r["name"]): bool(r["is_not_trusted"]) for r in rows}

    async def _rows(table: str) -> set[str]:
        rows = await store._fetchall(f"SELECT user_id FROM {table}")  # table is a constant
        return {str(r["user_id"]) for r in rows}

    assert await _untrusted() == dict.fromkeys(keys.values(), False)
    await store.upsert_role(role_id="viewer", display_name="Viewer", description=None, builtin=True)
    await store.create_user(
        user_id="kept",
        username="kept",
        auth_provider="local",
        password_hash="h",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        for table, name in keys.items():
            await cur.execute(f"ALTER TABLE {table} DROP CONSTRAINT {name}")
        for user_id in ("kept", "ghost"):
            await cur.execute(
                "INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, 'viewer', 1.0)",
                (user_id,),
            )
            await cur.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at)"
                " VALUES (?, ?, 1.0, 9e9, 1.0)",
                (f"{user_id:x<64}", user_id),
            )
            await cur.execute(
                "INSERT INTO webauthn_credentials (credential_id_hash, credential_id, user_id, rp_id,"
                " public_key, sign_count, device_type, label, created_at)"
                " VALUES (?, 'c', ?, 't', 'k', 0, 'single_device', 'l', 1.0)",
                (f"h-{user_id}", user_id),
            )
        for table, name in keys.items():
            await cur.execute(
                f"ALTER TABLE {table} WITH NOCHECK ADD CONSTRAINT {name}"
                " FOREIGN KEY (user_id) REFERENCES users(id)"
            )
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    # Positive controls: the plant took, so the run below has something to repair.
    assert await _untrusted() == dict.fromkeys(keys.values(), True)
    # Awaited one by one: an await inside a generator expression makes an async generator,
    # which all() cannot iterate.
    for table in keys:
        assert await _rows(table) == {"kept", "ghost"}, table

    with caplog.at_level("WARNING", logger="messagefoundry.store.sqlserver"):
        assert await store._ensure_schema() is True  # pre-marker DB: the full batch really ran
    assert await _untrusted() == dict.fromkeys(keys.values(), False)
    for table in keys:
        assert await _rows(table) == {"kept"}, table
    # One line per table, with its count and no account id (BACKLOG #2733).
    swept = [r.getMessage() for r in caplog.records if "naming an account" in r.getMessage()]
    assert sorted(swept) == sorted(
        f"sqlserver: deleted 1 {table} row(s) naming an account that does not exist, before"
        " trusting the table's user key"
        for table in keys
    ), swept
    caplog.clear()
    # Trusted keys refuse every later orphan, here a session and a role grant.
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        for sql in (
            "INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES ('ghost', 'viewer', 1.0)",
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at)"
            f" VALUES ('{'g' * 64}', 'ghost', 1.0, 9e9, 1.0)",
        ):
            with pytest.raises(Exception, match="FOREIGN KEY") as refused:  # noqa: PT011
                await cur.execute(sql)
            assert _is_integrity_refusal(refused.value), refused.value
            await conn.rollback()
        await cur.close()
    # A second full run finds the keys trusted and leaves the kept rows alone.
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    with caplog.at_level("WARNING", logger="messagefoundry.store.sqlserver"):
        assert await store._ensure_schema() is True
    for table in keys:
        assert await _rows(table) == {"kept"}, table
    assert not [r for r in caplog.records if "naming an account" in r.getMessage()]


async def test_a_session_for_a_missing_account_is_refused(store) -> None:
    """BACKLOG #2733: SQL Server's sign-in wrote an orphaned session for an account that does not
    exist. The shared body, which SQLite and Postgres run too, now meets ``create_session``'s own
    missing-account refusal, not the key; the trust test above checks the key."""
    from tests._webauthn_store_contract import assert_a_session_for_a_missing_account_is_refused

    await assert_a_session_for_a_missing_account_is_refused(store)


async def _race_a_held_user_delete(
    store: Any,
    account: str,
    step: Callable[[], Awaitable[Any]],
    seed: Callable[[], Awaitable[Any]] | None = None,
) -> Any:
    """Create ``account`` and run ``seed``; hold ``delete_user(account)`` right after it takes the
    account row, before it deletes any row keyed to it; start ``step``; require that ``step``
    really queues behind the delete's server session; release the delete, which must complete;
    return ``step``'s result, or the exception it raised (BACKLOG #2733). ``_hold_then_race``
    hooks and probes the race, as the lock-order tests above use it."""
    from tests._federated_unbind_store_contract import _hold_then_race

    async def _step_or_its_refusal() -> Any:
        try:
            return await step()
        except Exception as exc:  # noqa: BLE001 - returned for the caller to classify
            return exc

    await store.create_user(
        user_id=account,
        username=account,
        auth_provider="local",
        password_hash="h",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    if seed is not None:
        await seed()
    _, outcome = await _hold_then_race(
        store,
        attr="_delete_user_rows",
        key=account,
        first=("delete_user", lambda: store.delete_user(account)),  # completes, no 547
        second=("the step", _step_or_its_refusal),
        pause_before="DELETE FROM user_roles",
        **_lock_wait_probes(store),
    )
    assert await store.get_user(account) is None
    return outcome


async def test_a_sign_in_inside_a_user_delete_waits_and_is_refused(store) -> None:
    """BACKLOG #2733: a sign-in started while ``delete_user`` holds the account row waits for the
    delete, then finds the account gone and returns ``False`` with no INSERT, and the delete
    completes. The delete took the row under ``UPDLOCK``, which the sign-in's ``HOLDLOCK`` read
    shares, so a session could commit inside the delete, and one that committed after the delete's
    sessions delete failed its last statement with error 547. On that code the sign-in here
    finishes while the delete is held, and this test fails on the probe. Before the refusal, the
    sign-in's own INSERT failed with 547 instead, which the service did not map."""
    account = "del-sign-in"
    outcome = await _race_a_held_user_delete(
        store,
        account,
        lambda: store.create_session(token_hash="d" * 64, user_id=account, expires_at=9e9, now=2.0),
    )
    assert outcome is False, outcome
    assert await store.get_session("d" * 64) is None


@pytest.mark.parametrize(
    "write", ["remember_login_address", "reset_login_addresses", "mark_session_mfa_verified"]
)
async def test_writes_keyed_to_an_account_queue_behind_its_delete(store, write: str) -> None:
    """BACKLOG #2733: the delete holds the account row under ``XLOCK`` before any row keyed to it,
    so each write of such a row must take the account row first, or it can hold its own row while
    its key check waits on the delete, which waits on that row: a deadlock the server ends. The
    sign-in address writes and the session stamps take the account row first; each here queues
    behind a held delete and then finds the account gone, and the delete completes."""
    from messagefoundry.auth.service import _is_integrity_refusal

    account = f"del-{write}"
    token = "s" * 64
    steps: dict[str, Callable[[], Awaitable[Any]]] = {
        "remember_login_address": lambda: store.remember_login_address(
            account, "10.0.0.2", now=3.0
        ),
        "reset_login_addresses": lambda: store.reset_login_addresses(account),
        "mark_session_mfa_verified": lambda: store.mark_session_mfa_verified(token, now=3.0),
    }

    async def _seed() -> None:
        await store.remember_login_address(account, "10.0.0.1", now=2.0)
        await store.create_session(token_hash=token, user_id=account, expires_at=9e9, now=2.0)

    real_write = store._write_session
    written: list[Any] = []

    async def _spy(cur: Any, token_hash: str, change: Any, **kwargs: Any) -> Any:
        written.append(await real_write(cur, token_hash, change, **kwargs))
        return written[-1]

    store._write_session = _spy
    try:
        outcome = await _race_a_held_user_delete(store, account, steps[write], seed=_seed)
    finally:
        del store._write_session
    if write == "mark_session_mfa_verified":
        # The session went with the account, so the stamp found no row and wrote nothing.
        # It answers False, the "no anchor applied" answer (vault BACKLOG #2964 item 14).
        assert outcome is False and written == [None], (outcome, written)
    else:
        assert isinstance(outcome, Exception) and _is_integrity_refusal(outcome), outcome
    assert await store.list_known_login_addresses(account, since=0.0) == []
    assert await store.get_session(token) is None


async def test_directory_binding_column_is_unconstrained_and_username_is_not(store) -> None:
    """The layer under the lookup, on the real SQL Server backend.

    ``directory_object_id`` carries no uniqueness constraint here, unlike ``(oidc_issuer,
    oidc_subject)`` which this schema backs with a FILTERED ``ux_users_federated_subject`` -- and
    the filter is required on this backend rather than stylistic, because it treats NULLs as equal
    in a unique index. The reason the asymmetry is safe is ``UNIQUE(username)``, stated in the
    schema comment and asserted nowhere. Both halves are pinned here.
    """
    from tests._directory_identity_store_contract import (
        _assert_the_binding_column_is_unconstrained_and_username_is_not,
    )

    await _assert_the_binding_column_is_unconstrained_and_username_is_not(store)


async def test_username_refresh_contract(store) -> None:
    """BACKLOG #1532 ``set_user_username`` on the real SQL Server backend.

    Same gap as #1471's and found the same way: covered on SQLite only, incidentally, and never
    mentioned by either live suite. The ``sql server`` legs were green throughout and said nothing
    about this method, because they never called it.

    Case IS asserted for this method, unlike for ``get_user_by_directory_object_id``. The two columns
    differ in the schema: ``username`` carries ``COLLATE Latin1_General_100_BIN2`` and the id column
    carries none. An earlier version of this test excluded the case arm by analogy with the id
    column and was wrong.
    """
    from tests._directory_identity_store_contract import _assert_username_refresh_contract

    await _assert_username_refresh_contract(store)


async def test_username_comparison_is_byte_exact_on_sqlserver(store) -> None:
    """``username`` is declared ``COLLATE Latin1_General_100_BIN2``, so this backend agrees with the
    other two -- a rename differing only in case is NOT a collision.

    The arm that would have caught the false divergence note this test was written to justify. It is
    also the guard against a schema edit dropping that ``COLLATE``: the column would silently become
    case-insensitive under a ``_CI_`` database default, and the rename path would start refusing
    writes the other two backends perform.
    """
    from tests._directory_identity_store_contract import _assert_username_compare_is_byte_exact

    await _assert_username_compare_is_byte_exact(store)


async def _directory_id_collation(store, column: str = "directory_object_id") -> str | None:
    """The collation SQL Server reports for ``users.<column>``, or None if it has none."""
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute(
            "SELECT collation_name FROM sys.columns"
            " WHERE object_id = OBJECT_ID('users') AND name = ?",
            (column,),
        )
        row = await cur.fetchone()
        await cur.close()
    assert row is not None, f"users.{column} is absent from sys.columns"
    return str(row[0]) if row[0] is not None else None


async def test_directory_id_comparison_follows_this_servers_collation(store) -> None:
    """**A real cross-backend divergence, pinned rather than papered over.**

    SQLite and Postgres compare ``directory_object_id`` byte-for-byte, so an id differing only in
    case resolves to nothing on both. SQL Server hands the comparison to the DATABASE's collation:
    the column carries no ``COLLATE`` of its own, so under the common ``..._CI_...`` default two ids
    differing only in case MATCH here and do not there. ``store/sqlserver.py`` records this beside
    the method; nothing asserted it.

    The expectation is derived from the collation the server actually reports rather than guessed,
    because the answer is a property of the deployed database and a hard-coded guess would pin this
    suite to whichever container CI happens to run. What is unconditional is the half that carries
    the security property: the EXACT id always resolves, on every collation.

    Not reachable through the login path -- ``auth/ldap.py`` normalises every ``objectGUID`` through
    ``str(uuid.UUID(...))``, which emits one case -- and that normaliser is what keeps a divergence
    this test now makes visible from being a live defect. Case is the divergence measured here; it
    is not a claim to be the only one (``=`` is also trailing-space-insensitive on this backend and
    not on the other two, which is unmeasured).
    """
    from tests._directory_identity_store_contract import CASE_GUID

    await store.create_user(
        user_id="dir-case",
        username="case",
        auth_provider="ad",
        directory_object_id=CASE_GUID,
        now=1_000.0,
        password_generated=False,
        audits=(),
    )
    # Unconditional, on every collation: the id as stored resolves to its own row. This is the half
    # the recycle defence rests on, and it is also the control that makes the miss-or-match below a
    # fact about CASE rather than about the row being absent or the column unwritten.
    exact = await store.get_user_by_directory_object_id(CASE_GUID)
    assert exact is not None and exact.id == "dir-case"

    collation = await _directory_id_collation(store)
    assert collation is not None, "an NVARCHAR column with no collation cannot be compared"
    # `_CI_` is case-insensitive; `_CS_` and the `_BIN`/`_BIN2` binary collations are not.
    case_insensitive = "_CI_" in collation.upper()
    upper = await store.get_user_by_directory_object_id(CASE_GUID.upper())
    if case_insensitive:
        assert upper is not None and upper.id == "dir-case", (
            f"collation {collation} is case-insensitive, so the upper-cased id must still match;"
            " a lookup that had become case-sensitive would disagree with this server's own ="
        )
    else:
        assert upper is None, (
            f"collation {collation} is case-sensitive, so the upper-cased id must not match;"
            " matching would mean the lookup folds case somewhere the column does not"
        )


async def test_channel_scope_source_roundtrip_and_upgrade(store) -> None:
    """BACKLOG #1927 on SQL Server: a scope write records its writer, and the COL_LENGTH-gated ADD
    restores a dropped ``users.channel_scope_source`` with NULL on the existing row (no backfill).

    The column is dropped and the ``schema_meta`` marker cleared first, so the ADD branch really
    runs; with either left in place deleting the migration statement would still pass."""
    from messagefoundry.store.store import SCOPE_SOURCE_AD, SCOPE_SOURCE_MANUAL

    async def _col_length() -> int | None:
        async with store._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("SELECT COL_LENGTH('users','channel_scope_source')")
            row = await cur.fetchone()
            await cur.close()
        return None if row[0] is None else int(row[0])

    await store.create_user(
        user_id="scope-src",
        username="scope-src",
        auth_provider="ad",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    await store.set_user_channel_scope("scope-src", '["IB_A"]', source=SCOPE_SOURCE_AD)
    got = await store.get_user("scope-src")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
    await store.set_user_channel_scope("scope-src", None, source=SCOPE_SOURCE_MANUAL)
    got = await store.get_user("scope-src")
    assert (got.channel_scope, got.channel_scope_source) == (None, SCOPE_SOURCE_MANUAL)

    # The compare-and-set (BACKLOG #1927): a manual scope and a changed value both refuse it.
    await store.set_user_channel_scope("scope-src", '["IB_A"]', source=SCOPE_SOURCE_MANUAL)
    assert await store.withdraw_ad_channel_scope("scope-src", '["IB_A"]') is False
    await store.set_user_channel_scope("scope-src", '["IB_A"]', source=SCOPE_SOURCE_AD)
    assert await store.withdraw_ad_channel_scope("scope-src", '["IB_OLD"]') is False
    assert (await store.get_user("scope-src")).channel_scope == '["IB_A"]'
    assert await store.withdraw_ad_channel_scope("scope-src", '["IB_A"]') is True
    got = await store.get_user("scope-src")
    assert (got.channel_scope, got.channel_scope_source) == (None, SCOPE_SOURCE_AD)
    assert await store.withdraw_ad_channel_scope("scope-src", '["IB_A"]') is False  # idempotent

    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("ALTER TABLE users DROP COLUMN channel_scope_source")
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await _col_length() is None  # positive control: the column really is gone
    assert await store._ensure_schema() is True
    assert await _col_length() == 32  # NVARCHAR(16): the guarded ADD ran, at its declared width
    assert (await store.get_user("scope-src")).channel_scope_source is None


async def test_the_scope_write_compare_and_sets_on_its_source(store) -> None:
    """BACKLOG #2098 on SQL Server: ``set_user_channel_scope_if_source`` writes only when the stored
    source is the expected one, and a ``None`` expectation matches a NULL source. Each refusal is
    paired with the write that does go through."""
    from messagefoundry.store.store import SCOPE_SOURCE_AD, SCOPE_SOURCE_MANUAL

    await store.create_user(
        user_id="cas-src",
        username="cas-src",
        auth_provider="ad",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    cas = store.set_user_channel_scope_if_source
    assert (await store.get_user("cas-src")).channel_scope_source is None
    assert (
        await cas("cas-src", '["IB_X"]', source=SCOPE_SOURCE_MANUAL, expected_source="ad") is False
    )
    assert (
        await cas("cas-src", '["IB_A"]', source=SCOPE_SOURCE_MANUAL, expected_source=None) is True
    )
    got = await store.get_user("cas-src")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_MANUAL)
    # A sign-in takes the scope over: the write decided on "manual" is refused, and it survives.
    await store.set_user_channel_scope("cas-src", '["IB_B"]', source=SCOPE_SOURCE_AD)
    assert (
        await cas("cas-src", '["IB_C"]', source=SCOPE_SOURCE_MANUAL, expected_source="manual")
        is False
    )
    got = await store.get_user("cas-src")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_B"]', SCOPE_SOURCE_AD)
    assert (
        await cas("cas-src", '["IB_C"]', source=SCOPE_SOURCE_MANUAL, expected_source="ad") is True
    )
    got = await store.get_user("cas-src")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_C"]', SCOPE_SOURCE_MANUAL)
    assert await cas("cas-nobody", None, source=SCOPE_SOURCE_MANUAL, expected_source=None) is False


async def test_the_ad_scope_write_compare_and_sets_on_scope_and_source(store) -> None:
    """BACKLOG #6887 on SQL Server: ``set_ad_channel_scope_if_unchanged`` writes only while the row
    holds both the expected scope and source (``None`` matching NULL), marked ``ad``. Each refusal
    is paired with the write that does go through."""
    from messagefoundry.store.store import SCOPE_SOURCE_AD, SCOPE_SOURCE_MANUAL

    await store.create_user(
        user_id="adcas",
        username="adcas",
        auth_provider="ad",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    cas = store.set_ad_channel_scope_if_unchanged
    assert await cas("adcas", '["IB_A"]', expected_scope="[]", expected_source=None) is False
    assert await cas("adcas", '["IB_A"]', expected_scope=None, expected_source="ad") is False
    assert await cas("adcas", '["IB_A"]', expected_scope=None, expected_source=None) is True
    got = await store.get_user("adcas")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_A"]', SCOPE_SOURCE_AD)
    await store.set_user_channel_scope("adcas", '["IB_A"]', source=SCOPE_SOURCE_MANUAL)
    assert await cas("adcas", '["IB_B"]', expected_scope='["IB_A"]', expected_source="ad") is False
    assert (await store.get_user("adcas")).channel_scope == '["IB_A"]'
    assert (
        await cas("adcas", '["IB_B"]', expected_scope='["IB_A"]', expected_source="manual") is True
    )
    got = await store.get_user("adcas")
    assert (got.channel_scope, got.channel_scope_source) == ('["IB_B"]', SCOPE_SOURCE_AD)
    assert await cas("adcas-nobody", "[]", expected_scope=None, expected_source=None) is False


async def test_withdraw_ad_channel_scope_matches_a_scope_over_4000_characters(store) -> None:
    """The compare-and-set must match a scope longer than 4000 characters (BACKLOG #1927).

    ``channel_scope`` is NVARCHAR(MAX) and the withdrawal compares it with a bound parameter. A
    string over 4000 characters is past the NVARCHAR(n) limit, so the driver binds it as a long
    type. If it arrived as ``ntext``, SQL Server would refuse ``nvarchar(max) = ntext`` and the
    withdrawal would raise instead of returning True. The statement CASTs the bound value to
    NVARCHAR(MAX) so that cannot happen; this test is the measurement, on the ``sqlserver-store``
    leg."""
    from messagefoundry.store.store import SCOPE_SOURCE_AD

    scope = json.dumps(sorted(f"IB_LONG_SCOPE_{n:04d}" for n in range(300)))
    assert len(scope) > 4000  # positive control: really past the NVARCHAR(n) limit
    await store.create_user(
        user_id="long-scope",
        username="long-scope",
        auth_provider="ad",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    await store.set_user_channel_scope("long-scope", scope, source=SCOPE_SOURCE_AD)
    assert (await store.get_user("long-scope")).channel_scope == scope  # stored whole

    # Negative arms first. A newer scope sharing the first 4000+ characters must be refused, or a
    # prefix-only compare would pass the match below. So must one differing only in case, which a
    # case-insensitive collation would match.
    newer = scope[:-1] + ', "IB_EXTRA"]'
    assert newer[:4001] == scope[:4001]  # positive control: they share the long prefix
    assert await store.withdraw_ad_channel_scope("long-scope", newer) is False
    assert await store.withdraw_ad_channel_scope("long-scope", scope.lower()) is False
    assert (await store.get_user("long-scope")).channel_scope == scope  # untouched

    assert await store.withdraw_ad_channel_scope("long-scope", scope) is True
    got = await store.get_user("long-scope")
    assert (got.channel_scope, got.channel_scope_source) == (None, SCOPE_SOURCE_AD)


async def test_directory_object_id_column_upgrade_is_idempotent(store) -> None:
    """The COL_LENGTH-gated ADD for ``users.directory_object_id`` (BACKLOG #1471) on a pre-#1471
    database.

    Driven against a table that really lacks the column: the fixture's table has it from CREATE
    TABLE, so without dropping it first the ALTER branch is unexercised and deleting the migration
    statement would still pass. The marker row goes too -- with it current, ADR 0064's fast-path
    skips the whole batch and this would assert nothing.

    The ADD carries NO backfill, deliberately: nothing in the store has ever held the directory's
    identifier, so the only value on that schema to seed from is the recyclable username.
    """
    from tests._directory_identity_store_contract import BOUND_GUID

    async def _col_length() -> int | None:
        async with store._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("SELECT COL_LENGTH('users','directory_object_id')")
            row = await cur.fetchone()
            await cur.close()
        return None if row[0] is None else int(row[0])

    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("ALTER TABLE users DROP COLUMN directory_object_id")
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await _col_length() is None  # positive control: the column really is gone

    assert await store._ensure_schema() is True  # pre-marker DB: the full batch really ran
    # NVARCHAR(256) is 512 bytes. Asserting the WIDTH, not merely presence, is what separates the
    # guarded ADD having run from some other statement having created a differently-typed column.
    assert await _col_length() == 512

    await store.create_user(
        user_id="dir-upgrade",
        username="upgraded",
        auth_provider="ad",
        directory_object_id=BOUND_GUID,
        now=1.0,
        password_generated=False,
        audits=(),
    )
    found = await store.get_user_by_directory_object_id(BOUND_GUID)
    assert found is not None and found.id == "dir-upgrade"

    # Second full run against an already-migrated table: COL_LENGTH is not NULL, so the guard must
    # skip the ADD rather than raise "column names must be unique", and must leave the row bound.
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await store._ensure_schema() is True
    assert await _col_length() == 512
    again = await store.get_user_by_directory_object_id(BOUND_GUID)
    assert again is not None and again.id == "dir-upgrade"


async def test_session_idp_auth_time_column_upgrade_is_idempotent(store) -> None:
    """The COL_LENGTH-gated ADD for ``sessions.idp_auth_time`` (BACKLOG #2143) on a database from
    before it.

    BACKLOG #3174: only the SQLite migration was tested against an existing table. Driven against a
    table that really lacks the column, with the ``schema_meta`` marker cleared, for the reasons
    ``test_directory_object_id_column_upgrade_is_idempotent`` gives. FLOAT is 8 bytes; asserting the
    width, and a fractional value's round trip, rules out a differently-typed column."""

    async def _col_length() -> int | None:
        async with store._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("SELECT COL_LENGTH('sessions','idp_auth_time')")
            row = await cur.fetchone()
            await cur.close()
        return None if row[0] is None else int(row[0])

    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("ALTER TABLE sessions DROP COLUMN idp_auth_time")
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await _col_length() is None  # positive control: the column really is gone

    assert await store._ensure_schema() is True  # pre-marker DB: the full batch really ran
    assert await _col_length() == 8

    await store.create_user(
        user_id="idp-upgrade",
        username="idp-upgrade",
        auth_provider="ad",
        directory_object_id="guid-idp-upgrade",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    await store.create_session(
        token_hash="i" * 64,
        user_id="idp-upgrade",
        expires_at=9e9,
        now=2.0,
        auth_mechanism="oidc",
        idp_auth_time=1.25,
    )
    created = await store.get_session("i" * 64)
    assert created is not None and created.idp_auth_time == 1.25
    await store.mark_session_reauthed("i" * 64, now=3.0, idp_auth_time=2.75)
    moved = await store.get_session("i" * 64)
    assert moved is not None and moved.idp_auth_time == 2.75

    # A second full run against the migrated table skips the ADD and leaves the value alone.
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await store._ensure_schema() is True
    assert await _col_length() == 8
    again = await store.get_session("i" * 64)
    assert again is not None and again.idp_auth_time == 2.75


async def test_mark_session_reauthed_reanchors_client(store) -> None:
    """WP-L3-13: mark_session_reauthed(client=) re-anchors the session's client address via COALESCE;
    a None client leaves it unchanged while still refreshing reauth_at. Exercises the new COALESCE
    write (incl. the None-bind) on the real backend — the PR-blocking sql-server leg's coverage of it."""
    await store.create_user(
        user_id="u2",
        username="bob",
        auth_provider="local",
        display_name=None,
        email=None,
        password_hash="h",
        now=1.0,
        password_generated=False,
        audits=(),
    )
    await store.create_session(
        token_hash="s1", user_id="u2", expires_at=9_999.0, client="10.1.1.1", now=1.0
    )
    await store.mark_session_reauthed("s1", now=50.0, client="10.2.2.2")
    s = await store.get_session("s1")
    assert s is not None and s.client == "10.2.2.2" and s.reauth_at == 50.0
    # client=None keeps the stored address (COALESCE) while still refreshing reauth_at.
    await store.mark_session_reauthed("s1", now=60.0)
    s = await store.get_session("s1")
    assert s is not None and s.client == "10.2.2.2" and s.reauth_at == 60.0
    await store.delete_user("u2")


async def test_set_password_claim_stamp_round_trip(store) -> None:
    """BACKLOG #1245 ``users.password_claimed_at`` on the real SQL Server backend.

    The claim rule is ``store.password_change``, shared by all three backends since BACKLOG #2592,
    and the write is the sealed user record's one whole-row ``?`` statement -- nothing else on this
    leg executes ``set_password`` at all. An arity mismatch in that statement shifts every later
    bind by one, which would write the claim timestamp into a neighbouring column (or the user id
    into a FLOAT one) rather than failing outright.

    Every assertion below compares against the EXACT timestamp passed, never merely ``is not
    None``: a shifted bind that landed the ``must_change_password`` flag in the column would still
    read as non-NULL and pass a presence check. The neighbouring columns the term sits between
    (``password_changed_at``, ``updated_at``, ``failed_attempts``) are asserted for the same reason.
    """
    await store.create_user(
        user_id="u3",
        username="carol",
        auth_provider="local",
        display_name=None,
        email=None,
        password_hash="h0",
        now=1_000.0,
        password_generated=False,
        audits=(),
    )
    # Precondition: the INSERT does not list the column, so a stamp seen later came from set_password.
    seeded = await store.get_user("u3")
    assert seeded is not None and seeded.password_claimed_at is None
    # A non-zero lock state, so the statement's own `failed_attempts=0, locked_until=NULL` reset is a
    # positive control that the UPDATE actually executed rather than silently matching zero rows.
    await store.record_login_failure("u3", failed_attempts=3, locked_until=5_000.0, now=1_500.0)

    # must_change_password False = a credential the holder chose, so this call records the claim. This
    # is the arity that carries the EXTRA positional argument in the middle of the list.
    await store.set_password(
        "u3", password_hash="h1", must_change_password=False, now=2_000.0, password_generated=False
    )
    claimed = await store.get_user("u3")
    assert claimed is not None
    assert claimed.password_claimed_at == 2_000.0
    assert claimed.password_hash == "h1"
    assert claimed.password_changed_at == 2_000.0
    assert claimed.updated_at == 2_000.0
    assert claimed.must_change_password is False
    assert claimed.failed_attempts == 0 and claimed.locked_until is None

    # Second rotation: COALESCE makes the claim write-once, so the stamp must NOT move. The other two
    # timestamps moving to 3000.0 is what makes that a real assertion — it proves this UPDATE ran.
    await store.set_password(
        "u3", password_hash="h2", must_change_password=False, now=3_000.0, password_generated=False
    )
    rotated = await store.get_user("u3")
    assert rotated is not None
    assert rotated.password_claimed_at == 2_000.0
    assert rotated.password_changed_at == 3_000.0 and rotated.updated_at == 3_000.0

    # must_change_password True (an admin reset) takes the OTHER arity — an empty claim term and an
    # empty claim_args tuple, so the column is absent from the SET list and the statement can neither
    # stamp nor clear it. Both arities are hand-bound; neither was executed on this leg before this test.
    await store.set_password(
        "u3", password_hash="h3", must_change_password=True, now=4_000.0, password_generated=False
    )
    reset = await store.get_user("u3")
    assert reset is not None
    assert reset.password_claimed_at == 2_000.0  # an admin reset leaves the claim alone
    assert reset.must_change_password is True
    assert reset.password_changed_at == 4_000.0 and reset.updated_at == 4_000.0

    await store.delete_user("u3")


# --- staged pipeline (ADR 0001) — ingress -> routed -> outbound on real SQL Server -------------
# These exercise the concurrency-correct paths the faked-driver tests can't (DELETE...OUTPUT claim
# idempotency, the sp_getapplock finalize serialization, RCSI) against the live container.


async def _ingress_and_claim(store, channel: str, raw: str, now: float = 100.0):
    """enqueue_ingress + claim the ingress row to inflight; returns (message_id, ingress_item)."""
    mid = await store.enqueue_ingress(channel_id=channel, raw=raw, now=now)
    ing = await store.claim_next_fifo(channel, stage=Stage.INGRESS.value, now=now)
    assert ing is not None and ing.stage == Stage.INGRESS.value
    return mid, ing


async def test_staged_flow_end_to_end_processed(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    assert (await store.get_message(mid))["status"] == MessageStatus.RECEIVED.value
    assert await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    assert rtd is not None and rtd.stage == Stage.ROUTED.value
    assert await store.transform_handoff(
        routed_id=rtd.id, message_id=mid, channel_id="IB", deliveries=[("OB1", "body")], now=100.0
    )
    ob = await store.claim_next_fifo("OB1", stage=Stage.OUTBOUND.value, now=100.0)
    assert ob is not None and ob.payload == "body" and ob.stage == Stage.OUTBOUND.value
    await store.mark_done(ob.id, now=110.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value
    assert [e["event"] for e in await store.events_for(mid)] == [
        "received",
        "routed",
        "transformed",
        "delivered",
    ]


@pytest.mark.parametrize("verbosity", ["all", "errors", "off"])
async def test_mark_done_writes_reply_dropped_with_the_delivery(store, verbosity: str) -> None:
    """BACKLOG #3462: the SQL Server twin of the SQLite test of the same name. ``reply_dropped``
    rides the DONE flip beside ``delivered``. Controls: a vanished row writes nothing and returns
    False, and a plain ``mark_done`` writes no ``reply_dropped``. Events are read through
    ``events_for``, which decrypts ``detail``. Parametrized over the event verbosity as the
    SQLite test is (BACKLOG #4917): ``delivered`` is thinned below ``all`` and ``reply_dropped``
    is not. Set on the fixture's store, since each backend reads it at write time."""
    store._message_events = verbosity
    delivered = [("delivered", "OB1", None)] if verbosity == "all" else []
    detail = "HTTP 200; reply body over the 64-byte bound"

    async def _to_outbound(now: float) -> tuple[str, Any]:
        mid, rid = await _ss_seed_routed(store, channel_id="IB", raw=RAW, now=now)
        assert await store.transform_handoff(
            routed_id=rid, message_id=mid, channel_id="IB", deliveries=[("OB1", "body")], now=now
        )
        ob = await store.claim_next_fifo("OB1", stage=Stage.OUTBOUND.value, now=now)
        assert ob is not None and ob.stage == Stage.OUTBOUND.value
        return mid, ob

    def _tail(events: list[dict[str, Any]]) -> list[tuple[str, str | None, str | None]]:
        return [
            (e["event"], e["destination"], e["detail"] if e["event"] == "reply_dropped" else None)
            for e in events
            if e["event"] in ("delivered", "reply_dropped")
        ]

    mid, ob = await _to_outbound(100.0)
    assert await store.mark_done(ob.id, now=110.0, reply_dropped=detail) is True
    after_drop = await store.events_for(mid)
    assert _tail(after_drop) == [*delivered, ("reply_dropped", "OB1", detail)]
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value

    async def _dropped_anywhere() -> int:
        # A count over every message, so a stray write against another message would show. It
        # reads no detail, so no ciphertext comes back.
        rows = await store._fetchall(
            "SELECT COUNT(*) AS n FROM message_events WHERE event = 'reply_dropped'"
        )
        return int(rows[0]["n"])

    assert await _dropped_anywhere() == 1
    assert await store.mark_done("no-such-row", now=111.0, reply_dropped=detail) is False
    assert await store.events_for(mid) == after_drop
    assert await _dropped_anywhere() == 1  # the vanished row wrote nothing anywhere

    plain, other = await _to_outbound(120.0)
    assert await store.mark_done(other.id, now=130.0) is True
    assert _tail(await store.events_for(plain)) == delivered
    assert await _dropped_anywhere() == 1


async def test_all_declined_finalizes_not_deployed(store) -> None:
    """#233 (ADR 0111) parity: a routed message whose only handler declined every Send (each to a
    present-but-not-deployed target) finalizes NOT_DEPLOYED — not FILTERED — carries a ``not_deployed``
    event naming the connection, and queues ZERO outbound rows. The decline is persisted in the SAME
    handoff txn (both SS finalize twins share ``_finalize_from_message_status``), so the finalizer
    distinguishes it from an intentional filter."""
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    await store.transform_handoff(
        routed_id=rtd.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        declined=["OB_OFF"],
        now=100.0,
    )
    assert (await store.get_message(mid))["status"] == MessageStatus.NOT_DEPLOYED.value
    nd = [e["destination"] for e in await store.events_for(mid) if e["event"] == "not_deployed"]
    assert nd == ["OB_OFF"]
    assert await store.outbox_for(mid) == []  # AC-2: not one row in the outbound stage


@pytest.mark.parametrize(("declined", "expected"), REPLAY_SETTLE_CASES)
async def test_replayed_routed_row_that_sends_nothing_settles(store, declined, expected) -> None:
    """Vault BACKLOG #2723 on SQL Server; ``tests/_replay_settle_contract`` carries the property."""
    await assert_replayed_routed_row_settles(store, declined, expected)


async def test_replayed_ingress_row_is_received(store) -> None:
    """Vault BACKLOG #2723 on SQL Server: the RECEIVED arm of replay's status pick."""
    await assert_replayed_ingress_row_is_received(store)


async def test_declined_sibling_still_processed_event_retained(store) -> None:
    """#233 mixed parity: one deployed delivery + one declined leg → the message finalizes PROCESSED
    once the deployed leg delivers (it DID deliver somewhere — not NOT_DEPLOYED), and the
    ``not_deployed`` event for the skipped leg is still recorded."""
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    await store.transform_handoff(
        routed_id=rtd.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB1", "body")],
        declined=["OB_OFF"],
        now=100.0,
    )
    ob = await store.claim_next_fifo("OB1", stage=Stage.OUTBOUND.value, now=110.0)
    await store.mark_done(ob.id, now=120.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value
    nd = [e["destination"] for e in await store.events_for(mid) if e["event"] == "not_deployed"]
    assert nd == ["OB_OFF"]


async def test_claim_routed_carries_handler_name(store) -> None:
    # REGRESSION: the routed-stage claim MUST surface handler_name so the transform worker knows which
    # handler to run. A claim whose OUTPUT/SELECT drops the column returns handler_name=None, so the
    # runner dead-letters every routed row ("handler None ... missing"). The store-flow tests never
    # read it (transform_handoff keys off routed_id, not the name), so only the load smoke caught it.
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H_alpha", RAW), ("H_beta", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    # FIFO claim (the transform worker's path) preserves handler-list order and carries the name.
    first = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    assert first is not None and first.handler_name == "H_alpha"
    second = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    assert second is not None and second.handler_name == "H_beta"
    # Deliver one; outbound rows carry no handler_name, and claim_ready must round-trip that NULL too.
    await store.transform_handoff(
        routed_id=first.id, message_id=mid, channel_id="IB", deliveries=[("OB1", "b")], now=100.0
    )
    ob = await store.claim_ready(now=100.0)
    assert len(ob) == 1 and ob[0].destination_name == "OB1" and ob[0].handler_name is None


async def test_handoff_idempotent_second_call_returns_false(store) -> None:
    # The DELETE...OUTPUT claim-readback no-op guard (the @table-var bug would ship green on a fake).
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    kw = dict(ingress_id=ing.id, message_id=mid, channel_id="IB", disposition=MessageStatus.ROUTED)  # noqa: C408
    assert await store.route_handoff(handlers=[("H1", RAW)], now=100.0, **kw)
    assert await store.route_handoff(handlers=[("H1", RAW)], now=100.0, **kw) is False
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    tkw = dict(routed_id=rtd.id, message_id=mid, channel_id="IB", deliveries=[("OB1", "b")])  # noqa: C408
    assert await store.transform_handoff(now=100.0, **tkw)
    assert await store.transform_handoff(now=100.0, **tkw) is False


async def test_route_unrouted_no_handlers(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    assert await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[],
        disposition=MessageStatus.UNROUTED,
        now=100.0,
    )
    assert (await store.get_message(mid))["status"] == MessageStatus.UNROUTED.value
    assert await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0) is None


async def test_transform_filtered_when_no_deliveries(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    assert await store.transform_handoff(
        routed_id=rtd.id, message_id=mid, channel_id="IB", deliveries=[], now=100.0
    )
    # every handler ran and delivered nothing -> FILTERED
    assert (await store.get_message(mid))["status"] == MessageStatus.FILTERED.value


async def test_finalizer_not_premature_across_sibling_handlers(store) -> None:
    # GATING: a delivered handler must not finalize while a sibling's routed row is still in flight.
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW), ("H2", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    r1 = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    await store.transform_handoff(
        routed_id=r1.id, message_id=mid, channel_id="IB", deliveries=[("OB1", "b1")], now=100.0
    )
    o1 = await store.claim_next_fifo("OB1", stage=Stage.OUTBOUND.value, now=100.0)
    await store.mark_done(o1.id, now=101.0)
    # H2's routed row is still pending -> NOT processed yet
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value
    r2 = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    await store.transform_handoff(
        routed_id=r2.id, message_id=mid, channel_id="IB", deliveries=[("OB2", "b2")], now=100.0
    )
    o2 = await store.claim_next_fifo("OB2", stage=Stage.OUTBOUND.value, now=100.0)
    await store.mark_done(o2.id, now=102.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_reset_stale_inflight_recovers_all_stages(store) -> None:
    # An inflight ingress/routed row (not just outbound) MUST be re-pended or the message hangs.
    _m1, _i1 = await _ingress_and_claim(store, "IB", RAW)  # ingress inflight
    m2, i2 = await _ingress_and_claim(store, "IB2", RAW)
    await store.route_handoff(
        ingress_id=i2.id,
        message_id=m2,
        channel_id="IB2",
        handlers=[("H", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    await store.claim_next_fifo("IB2", stage=Stage.ROUTED.value, now=100.0)  # routed inflight
    m3, i3 = await _ingress_and_claim(store, "IB3", RAW)
    await store.handoff(
        ingress_id=i3.id,
        message_id=m3,
        channel_id="IB3",
        deliveries=[("OB", "b")],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=100.0)  # outbound inflight
    assert await store.reset_stale_inflight(now=200.0) == 3


async def test_dead_letter_missing_handlers_errors_the_message(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("GoneHandler", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    assert await store.dead_letter_missing_handlers({"OtherHandler"}, now=200.0) == 1
    assert (await store.get_message(mid))["status"] == MessageStatus.ERROR.value


async def test_dead_letter_missing_inbounds_errors_the_message(store) -> None:
    # BACKLOG #1612. The channel-keyed sweep, at parity with its two siblings: an ingress row whose
    # inbound left the registry is dead-lettered (nothing else would ever claim it), while an
    # outbound row is spared even when ITS origin channel is the removed one — outbound lanes key on
    # destination_name and drain regardless of where the message came from.
    orphan = await store.enqueue_ingress(channel_id="GONE_IN", raw=RAW, now=100.0)
    outbound = await store.enqueue_message(
        channel_id="GONE_IN", raw=RAW, deliveries=[("OB", "p")], now=100.0
    )
    assert await store.dead_letter_missing_inbounds({"IB"}, now=200.0) == 1
    assert (await store.get_message(orphan))["status"] == MessageStatus.ERROR.value
    assert (await store.outbox_for(outbound))[0]["status"] == OutboxStatus.PENDING.value
    # Replayable: the operator restores the inbound and the row comes back pending at its own stage.
    assert await store.replay(orphan, now=300.0, audit=no_operator_audit) == 1
    item = await store.claim_next_fifo("GONE_IN", stage=Stage.INGRESS.value, now=300.0)
    assert item is not None and item.payload == RAW


async def test_transform_state_persists_and_reloads_on_reopen(store) -> None:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    await store.transform_handoff(
        routed_id=rtd.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "b")],
        state_ops=[("ns", "k", {"v": 1})],
        now=100.0,
    )
    assert dict(store.state_view())[("ns", "k")] == {"v": 1}
    s2 = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert dict(s2.state_view())[("ns", "k")] == {"v": 1}  # _load_state_cache repopulated it
    finally:
        await s2.close()


async def test_state_merge_collapses_case_variants_under_a_ci_default(store) -> None:
    """BACKLOG #1588, the control: the defect is real on this server. This is the experiment the
    row asked for, and the positive control for the next test.

    On a ``_CI_`` database it runs the shipped ``_SQL_STATE_MERGE`` against a scratch table whose key
    columns take the database default, and shows the two spellings collapse into one row that keeps
    the stored spelling. The scratch table's key columns say ``COLLATE DATABASE_DEFAULT``, which
    resolves to the current user database's collation, the one an older ``state`` table took. It
    skips only off ``_CI_``, where there is no collapse to show."""
    from messagefoundry.store.sqlserver import _SQL_STATE_MERGE, _state_merge_params

    db = await store._fetchall(
        "SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'Collation') AS NVARCHAR(128)) AS c"
    )
    collation = str(db[0]["c"])
    if "_CI_" not in collation.upper():
        pytest.skip(f"collation {collation} is not _CI_, so there is no collapse to show here")

    probe = f"state_collation_probe_{uuid4().hex[:12]}"
    merge = _SQL_STATE_MERGE.replace("MERGE state ", f"MERGE {probe} ", 1)
    assert merge != _SQL_STATE_MERGE, "the MERGE no longer targets `state`; re-point the probe"
    # One transaction, never committed: DDL is transactional here, so the scratch table cannot
    # outlive the test even if the run is killed mid-way.
    async with store._acquire() as conn, store._cursor(conn) as cur:
        try:
            await cur.execute(
                f"CREATE TABLE {probe} ("
                " namespace NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,"
                " [key] NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,"
                " value NVARCHAR(MAX) NOT NULL, set_at FLOAT NOT NULL,"
                f" message_id NVARCHAR(64) NULL, CONSTRAINT pk_{probe} PRIMARY KEY (namespace, [key]))"
            )
            for key in ("MRN-abc", "mrn-ABC"):
                await cur.execute(merge, _state_merge_params("ns", key, "v", 1.0, "m"))
            await cur.execute(f"SELECT [key] FROM {probe}")
            collapsed = [str(r[0]) for r in await cur.fetchall()]
        finally:
            await conn.rollback()
    assert collapsed == ["MRN-abc"], (
        f"collation {collation} is case-insensitive, so the two spellings must merge into the"
        " stored one; if they did not, this control no longer shows the defect"
    )


async def test_state_case_distinct_keys_survive_a_keyed_reopen(store) -> None:
    """BACKLOG #1588: ``state.namespace`` and ``state.[key]`` are BIN2, so two spellings the cache
    holds apart stay two rows, and a keyed reopen decrypts each under the AAD it was sealed with.
    Passes on every database collation, for a ``state`` table this build created: the DDL runs only
    where the table is absent, so a reused database whose table predates it fails here, and that
    failure is the defect being real on that database. The hosted ``sqlserver-store`` legs create
    their database fresh; the on-demand self-hosted 2025 workflow reuses ``mefor_ci``, so there the
    old ``state`` table must be dropped once before this passes. Encryption is on because the keyed symptom of a merged row is a
    CipherError when ``_load_state_cache`` rebuilds the AAD from the stored spelling. Accent and
    composed-versus-decomposed spellings ride along: BIN2 compares code points, as the cache does.

    Trailing spaces are not covered here: SQL Server pads ``=`` under BIN2 too, so ``SetState``
    refuses a trailing space instead (``tests/test_transform_state.py``)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    first = [("ns", "MRN-abc", {"v": 1}), ("NS", "k", {"v": 2}), ("ns", "caf\u00e9", {"v": 3})]
    second = [("ns", "mrn-ABC", {"v": 4}), ("ns", "k", {"v": 5}), ("ns", "cafe\u0301", {"v": 6})]
    expected = {(ns, k): v for ns, k, v in first + second}

    async def _handoff(s: Any, state_ops: list[tuple[str, str, Any]], now: float) -> None:
        mid, rid = await _ss_seed_routed(s, channel_id="IB", raw=RAW, now=now)
        assert await s.transform_handoff(
            routed_id=rid,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB", "b")],
            state_ops=state_ops,
            now=now,
        )

    settings = load_settings(environ=os.environ).store
    k = generate_key()
    try:
        # write_v2: the v1 writer ignores AAD, so only a v2 seal can show the AAD mismatch a merged
        # row would carry (BACKLOG #4917, finding 5).
        keyed = await SqlServerStore.open(settings, cipher=make_cipher(k, write_v2=True))
        try:
            await _handoff(keyed, first, 100.0)
            await _handoff(keyed, second, 200.0)
            rows = await keyed._fetchall("SELECT namespace, [key] FROM state")
            assert {(r["namespace"], r["key"]) for r in rows} == set(expected)
            assert dict(keyed.state_view()) == expected
            cols = await keyed._fetchall(
                "SELECT name, collation_name FROM sys.columns"
                " WHERE object_id = OBJECT_ID('state') AND name IN ('namespace', 'key')"
            )
            assert {r["name"]: r["collation_name"] for r in cols} == {
                "namespace": "Latin1_General_100_BIN2",
                "key": "Latin1_General_100_BIN2",
            }
        finally:
            await keyed.close()

        reopened = await SqlServerStore.open(settings, cipher=make_cipher(k, write_v2=True))
        try:
            assert dict(reopened.state_view()) == expected  # every row decrypts under its own AAD
        finally:
            await reopened.close()
    finally:
        # Purge the sealed rows so the next keyless fixture open does not fail closed inside
        # _load_state_cache. Through the fixture's already-open pool, not a keyed open: a keyed open
        # warms the same cache, so it would raise on exactly the rows a failing run leaves.
        async with store._pool.acquire() as conn:
            cur = await conn.cursor()
            for table in ("message_events", "state", "response", "queue", "messages"):
                await cur.execute(f"DELETE FROM {table}")
            await conn.commit()


async def test_concurrent_route_handoff_exactly_one_wins(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    results = await asyncio.gather(
        *[
            store.route_handoff(
                ingress_id=ing.id,
                message_id=mid,
                channel_id="IB",
                handlers=[("H", RAW)],
                disposition=MessageStatus.ROUTED,
                now=100.0,
            )
            for _ in range(4)
        ]
    )
    assert sum(1 for r in results if r) == 1  # exactly one True; no PK/1205 deadlock escaped


async def test_audit_chain_no_fork_under_concurrent_record_audit(store) -> None:
    await asyncio.gather(
        *[store.record_audit("act", actor="u", detail=f"d{i}", now=100.0 + i) for i in range(25)]
    )
    ok, detail = await store.verify_audit_chain()
    assert ok is True, detail
    count, _head = await store.audit_anchor()
    assert count == 25


async def test_rcsi_enabled_after_open(store) -> None:
    row = await store._fetchone(
        "SELECT is_read_committed_snapshot_on AS r FROM sys.databases WHERE name = DB_NAME()"
    )
    assert row is not None and row["r"] == 1


async def test_purge_message_bodies_blanks_delivered(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "secret-body")],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    ob = await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=100.0)
    await store.mark_done(ob.id, now=110.0)  # -> PROCESSED, all terminal
    assert await store.purge_message_bodies(older_than=200.0) == 1
    assert (await store.get_message(mid))["raw"] == ""  # blanked, not deleted


async def _set_meta_ss(store, message_id: str, bag: dict) -> None:
    """Attach a metadata bag the way transform_handoff does (encrypted, cell-AAD bound)."""
    async with store._acquire() as conn, store._cursor(conn) as cur:
        await cur.execute("SELECT channel_id FROM messages WHERE id=?", (message_id,))
        channel = (await cur.fetchone())[0]
        tag = message_cell_aad("metadata", message_id=message_id, channel_id=channel)
        await cur.execute(
            "UPDATE messages SET metadata=? WHERE id=?",
            (store._enc(json.dumps(bag), aad=tag), message_id),
        )
        await store._commit(conn)


async def _terminal_message(store, *, control: str = "CID-M", now: float = 100.0) -> str:
    """Drive one message all the way to terminal (every queue row DONE) and return its id."""
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "secret-body")],
        disposition=MessageStatus.ROUTED,
        now=now,
    )
    ob = await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=now)
    await store.mark_done(ob.id, now=now + 10.0)
    return mid


async def test_purge_nulls_metadata_with_the_body(store) -> None:
    """ASVS 14.2.7 parity on SQL Server — metadata is NULLed by the same widened statement."""
    mid = await _terminal_message(store)
    await _set_meta_ss(store, mid, {"user": {"mrn": "MRN001"}})
    assert await store.message_metadata_json(mid) is not None

    assert await store.purge_message_bodies(older_than=200.0) == 1

    assert await store.message_metadata_json(mid) is None


@pytest.mark.parametrize("criteria", ["", None], ids=["empty", "null"])
async def test_a_preset_write_refuses_empty_criteria_ss(store, criteria) -> None:
    """BACKLOG #5523: the read refuses an empty or NULL criteria cell as drift, so the write
    refuses one before sealing it, on this backend too; nothing is stored."""
    with pytest.raises(ValueError, match="must be text and not empty"):
        await store.upsert_search_preset(
            preset_id="ss-blank", owner_user_id="blank-owner", name="blank", criteria=criteria
        )
    assert await store.list_search_presets("blank-owner") == []


async def test_purge_search_presets_ss(store) -> None:
    """ASVS 14.2.7 Tier 2 parity on SQL Server: old presets purged, new kept, second pass a no-op.

    Cleans up after itself even on failure — `search_presets` rides the key-rotation reencrypt scan and
    this suite asserts EXACT rotate counts, so a leaked row would red an unrelated test. That matters
    more here than on Postgres: a pyodbc native crash re-runs this WHOLE file (retry-native-crash.sh)
    against a DB that would still hold the leftovers.
    """
    try:
        await store.upsert_search_preset(
            preset_id="ss-stale", owner_user_id="alice", name="stale", criteria="{}", now=0.0
        )
        await store.upsert_search_preset(
            preset_id="ss-fresh", owner_user_id="alice", name="fresh", criteria="{}", now=40 * DAY
        )

        assert await store.purge_search_presets(older_than=30 * DAY) == 1

        assert {r["name"] for r in await store.list_search_presets("alice")} == {"fresh"}
        assert await store.purge_search_presets(older_than=30 * DAY) == 0  # idempotent
    finally:
        async with store._acquire() as conn, store._cursor(conn) as cur:
            await cur.execute("DELETE FROM search_presets")
            await store._commit(conn)


async def test_search_preset_retention_keys_on_last_used_ss(store) -> None:
    """#306 parity on SQL Server: a RECALLED-but-unedited preset survives; NULL `last_used_at` still ages.

    T-SQL has GREATEST only from 2022, so the greatest-of-two is spelled as
    `updated_at < cutoff AND (last_used_at IS NULL OR last_used_at < cutoff)`. The pair keeps the
    query valid on pre-2022 T-SQL, as the store's 2016 SP1 guards (`sqlserver._claim_proc_ddl`,
    ADR 0114) also do; docs/SYSTEM-REQUIREMENTS.md states what is supported. This pins BOTH arms:
    the recall arm and the NULL (pre-column migration) arm. Cleans up after itself (see above).
    """
    try:
        for pid, name in (("ss-used", "used"), ("ss-idle", "idle"), ("ss-legacy", "legacy")):
            await store.upsert_search_preset(
                preset_id=pid, owner_user_id="alice", name=name, criteria="{}", now=0.0
            )
        # The recall stamps last_used_at past the cutoff...
        got = await store.get_search_preset(
            preset_id="ss-used", owner_user_id="alice", now=40 * DAY
        )
        assert got is not None and got["last_used_at"] is None  # PRE-stamp snapshot
        row = await store._fetchone("SELECT last_used_at FROM search_presets WHERE id='ss-used'")
        assert row is not None and row["last_used_at"] == 40 * DAY
        # ...while the migration row is explicitly NULL (the post-ALTER state).
        await store._execute("UPDATE search_presets SET last_used_at=NULL WHERE id='ss-legacy'")

        assert await store.purge_search_presets(older_than=30 * DAY) == 2  # idle + legacy

        assert {r["name"] for r in await store.list_search_presets("alice")} == {"used"}
    finally:
        async with store._acquire() as conn, store._cursor(conn) as cur:
            await cur.execute("DELETE FROM search_presets")
            await store._commit(conn)


async def test_a_v032_preset_table_is_migrated_ss(store) -> None:
    """BACKLOG #1909 on SQL Server: a 0.3.2 ``search_presets`` table keeps its presets across the
    upgrade, keyed on user ids, so listing and ``delete_user`` work.

    Renaming the column back to ``owner`` and writing usernames into it gives exactly the 0.3.2
    table: the DDL is otherwise the same, and the unique index follows the column. The marker row goes
    too, so the batch really runs. ``provisioning=True`` is the batch ``provision_schema`` runs (ADR
    0192), without the database-options step, which could end other sessions' transactions. ``auto``
    runs the same batch. ``ghost`` matches no account."""

    async def _has(column: str) -> bool:
        row = await store._fetchone(f"SELECT COL_LENGTH('search_presets','{column}') AS n")
        return row is not None and row["n"] is not None

    for uid, uname in (("u-alice", "alice"), ("u-bob", "bob"), ("u-carol", "carol")):
        await store.create_user(
            user_id=uid,
            username=uname,
            auth_provider="local",
            now=1.0,
            password_generated=False,
            audits=(),
        )
    try:
        for pid, owner, name, now in (
            ("pa", "alice", "ACME ADT", None),
            ("pb", "bob", "ACME ADT", None),
            ("pg", "ghost", "orphan", None),
            ("pc", "carol", "inherited", 0.5),  # last saved before the carol account existed
            ("pr", "carol", "resaved", 0.5),
            ("pr", "carol", "resaved", 2.0),  # ...but the current carol saved this one again
            (
                "ps",
                "system",
                "no-auth",
                None,
            ),  # no-auth rows cannot be told from a deleted "system"
        ):
            await store.upsert_search_preset(
                preset_id=pid,
                owner_user_id=owner,
                name=name,
                criteria='{"target": "raw"}',
                now=now,
            )
        await store._execute("EXEC sp_rename 'search_presets.owner_user_id', 'owner', 'COLUMN'")
        await store._execute("DELETE FROM schema_meta")
        assert not await _has("owner_user_id")  # positive control

        assert await store._ensure_schema(provisioning=True) is True
        assert await _has("owner_user_id") and not await _has("owner")

        assert [p["id"] for p in await store.list_search_presets("u-alice")] == ["pa"]
        assert [p["id"] for p in await store.list_search_presets("u-bob")] == ["pb"]
        assert [p["id"] for p in await store.list_search_presets("u-carol")] == ["pr"]
        assert await store.list_search_presets("system") == []
        got = await store.get_search_preset(preset_id="pa", owner_user_id="u-alice")
        assert got is not None and json.loads(got["criteria"]) == {"target": "raw"}
        rows = await store._fetchall("SELECT id FROM search_presets ORDER BY id")
        # The three orphans are gone, nothing else is.
        assert [r["id"] for r in rows] == ["pa", "pb", "pr"]

        await store.delete_user("u-bob")
        assert await store.list_search_presets("u-bob") == []
        assert [p["id"] for p in await store.list_search_presets("u-alice")] == ["pa"]

        await store._execute("DELETE FROM schema_meta")
        assert await store._ensure_schema() is True  # a second full run finds nothing to move
        assert [p["id"] for p in await store.list_search_presets("u-alice")] == ["pa"]
    finally:
        # Put the column back whatever happened, or every later preset test fails on it. A pyodbc
        # native crash re-runs this whole file against the same DB, so this matters here.
        await store._execute("DELETE FROM search_presets")
        if not await _has("owner_user_id"):
            await store._execute("EXEC sp_rename 'search_presets.owner', 'owner_user_id', 'COLUMN'")


async def test_purge_sweeps_pre_upgrade_metadata_via_the_temp_eligible_table(store) -> None:
    """The upgrade case, and the proof the widened statement still reads connection-scoped #eligible.

    A row purged by a pre-upgrade engine has a blank `raw` but live `metadata`; the
    `raw <> '' OR metadata IS NOT NULL` guard must still find it THROUGH `#eligible`, which is created
    without params so it lives at connection scope rather than being scoped to an sp_executesql call.
    """
    mid = await _terminal_message(store)
    assert await store.purge_message_bodies(older_than=200.0) == 1  # the pre-upgrade purge
    await _set_meta_ss(store, mid, {"user": {"mrn": "MRN001"}})
    assert (await store.get_message(mid))["raw"] == ""

    assert await store.purge_message_bodies(older_than=200.0) == 1  # counted → audited

    assert await store.message_metadata_json(mid) is None
    assert await store.purge_message_bodies(older_than=200.0) == 0  # idempotent once both blank


async def test_transform_handoff_crash_between_statements_rolls_back(store, monkeypatch) -> None:
    # The at-least-once invariant: a handoff is ONE txn. Abort after produce, before finalize/commit,
    # and assert nothing leaked (routed row recovered, no orphan outbound/state, no cache leak).
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)

    async def boom(*a, **k):
        raise RuntimeError("simulated crash before commit")

    monkeypatch.setattr(store, "_maybe_finalize", boom)
    with pytest.raises(RuntimeError):
        await store.transform_handoff(
            routed_id=rtd.id,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB", "b")],
            state_ops=[("ns", "k", 1)],
            now=100.0,
        )
    monkeypatch.undo()
    assert ("ns", "k") not in dict(store.state_view())  # post-commit-only cache; no leak
    rows = await store._fetchall("SELECT stage, status FROM queue WHERE message_id=?", (mid,))
    pairs = {(r["stage"], r["status"]) for r in rows}
    assert (Stage.OUTBOUND.value, OutboxStatus.PENDING.value) not in pairs  # no orphan outbound
    assert (Stage.ROUTED.value, OutboxStatus.INFLIGHT.value) in pairs  # consumed row rolled back
    # recover + a clean re-run delivers exactly once
    assert await store.reset_stale_inflight(now=200.0) >= 1
    rtd2 = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=200.0)
    assert await store.transform_handoff(
        routed_id=rtd2.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "b")],
        state_ops=[("ns", "k", 1)],
        now=200.0,
    )
    ob = await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=200.0)
    await store.mark_done(ob.id, now=210.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_reencrypt_to_active_rotates_all_columns_including_state(store) -> None:
    # GATING: key rotation must rotate messages.raw + queue.payload + state.value, or transform state
    # is silently lost after the retired key is dropped.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"k" * 32, b"K" * 32
    old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
    try:
        mid, ing = await _ingress_and_claim(old, "IB", RAW)
        await old.route_handoff(
            ingress_id=ing.id,
            message_id=mid,
            channel_id="IB",
            handlers=[("H", RAW)],
            disposition=MessageStatus.ROUTED,
            now=100.0,
        )
        rtd = await old.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
        await old.transform_handoff(
            routed_id=rtd.id,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB", "body")],
            state_ops=[("ns", "k", {"v": 1})],
            now=100.0,
        )
    finally:
        await old.close()

    # Assert against the very cipher that does the rewriting, via the marker prefix IT writes — so the
    # check pins marker + version + key id together (and the alg too, on v2) and stays right whatever
    # at-rest format is active. The `== 6` below is the independent proof that rotation really ran.
    active_cipher = AesGcmCipher(k2, retired_keys=[k1])
    rotated = await SqlServerStore.open(settings, cipher=active_cipher)
    try:
        # messages.raw + the outbound queue.payload + state.value (3 core) + the 3 lifecycle-event
        # message_events.detail rows this flow writes — all now ciphered under H4 — = 6 under the
        # retired key (H4 added error/last_error/detail to the rotation; here only the event details
        # are populated). The dedicated H4 columns get their own check in
        # test_reencrypt_rotates_error_lasterror_detail.
        assert await rotated.reencrypt_to_active() == 6
        blobs = await rotated._fetchall(
            "SELECT value AS v FROM state"
            " UNION ALL SELECT raw FROM messages"
            " UNION ALL SELECT payload FROM queue WHERE payload <> ''"
        )
        for r in blobs:
            assert r["v"].startswith(active_cipher.active_marker_prefix), r["v"]
        assert dict(rotated.state_view())[("ns", "k")] == {"v": 1}  # still decrypts
        assert await rotated.reencrypt_to_active() == 0  # idempotent
    finally:
        # #241 F2: this test leaves state.value ciphered under k2 (+ the message/queue rows). Purge them
        # with this still-open keyed handle BEFORE closing, so the next KEYLESS `store` fixture open does
        # not fail-close inside _load_state_cache — SqlServerStore.open eagerly warms the state cache
        # during open(), before the fixture's clean-slate DELETE can run. (Postgres has no analogue of
        # this state-rotating test, so its suite never hit this cascade.)
        try:
            async with rotated._pool.acquire() as conn:
                cur = await conn.cursor()
                for table in ("message_events", "state", "response", "queue", "messages"):
                    await cur.execute(f"DELETE FROM {table}")
                await conn.commit()
        finally:
            await rotated.close()


async def test_replay_two_mode_recover_then_resend(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB2", "p2")], now=100.0
    )
    d1 = (await store.claim_ready(now=100.0, destination_name="OB1"))[0]
    d2 = (await store.claim_ready(now=100.0, destination_name="OB2"))[0]
    await store.mark_done(d1.id, now=110.0)
    await store.mark_failed(d2.id, "boom", RetryPolicy(max_attempts=1), now=110.0)  # -> dead
    # recover mode: a dead row exists -> re-pend ONLY it; the DONE sibling is NOT re-fired (M-2)
    assert await store.replay(mid, now=200.0, audit=no_operator_audit) == 1
    by = {r["destination_name"]: r for r in await store.outbox_for(mid)}
    assert by["OB1"]["status"] == OutboxStatus.DONE.value
    assert by["OB2"]["status"] == OutboxStatus.PENDING.value
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value
    # finish OB2 -> fully delivered -> resend mode re-pends BOTH done rows
    o2 = await store.claim_next_fifo("OB2", stage=Stage.OUTBOUND.value, now=200.0)
    await store.mark_done(o2.id, now=210.0)
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value
    assert await store.replay(mid, now=300.0, audit=no_operator_audit) == 2


async def test_dead_letter_missing_destinations_errors_the_message(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("GoneDest", "b")],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    assert await store.dead_letter_missing_destinations({"OtherDest"}, now=200.0) == 1
    assert (await store.get_message(mid))["status"] == MessageStatus.ERROR.value


async def test_cancel_queued_finalizes_via_batch_lock(store) -> None:
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "b")],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    assert await store.cancel_queued(None, "OB", now=200.0, audit=no_purge_audit) == 1
    assert (await store.outbox_for(mid))[0]["status"] == OutboxStatus.CANCELLED.value
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_cancel_queued_top_only_cancels_a_backing_off_head(store) -> None:
    # vault BACKLOG #2754: a backed-off head is later-due than the row behind it; "purge top" must
    # still cancel the FIFO head (seq order, as claim_next_fifo), not the earliest-due row.
    m1 = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "p1")], now=100.0)
    m2 = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "p2")], now=101.0)
    head = await store.claim_next_fifo("OB", now=102.0)
    assert head is not None and head.message_id == m1
    await store.mark_failed(
        head.id, "boom", RetryPolicy(max_attempts=None, backoff_seconds=60.0), now=102.0
    )
    assert (await store.outbox_for(m1))[0]["next_attempt_at"] > (await store.outbox_for(m2))[0][
        "next_attempt_at"
    ]
    assert await store.claim_next_fifo("OB", now=103.0) is None  # the head blocks the lane
    assert (
        await store.cancel_queued(None, "OB", top_only=True, now=103.0, audit=no_purge_audit) == 1
    )
    assert (await store.outbox_for(m1))[0]["status"] == OutboxStatus.CANCELLED.value
    assert (await store.outbox_for(m2))[0]["status"] == OutboxStatus.PENDING.value
    nxt = await store.claim_next_fifo("OB", now=103.0)
    assert nxt is not None and nxt.message_id == m2


# --- query/response (ADR 0013) — capture, correlate, re-ingress on real SQL Server ------------


async def _delivered_outbound(store, channel: str = "IB", dest: str = "OB", now: float = 100.0):
    """A message with one claimed outbound delivery (ready for complete_with_response)."""
    mid = await store.enqueue_message(
        channel_id=channel, raw=RAW, deliveries=[(dest, "req")], now=now
    )
    item = await store.claim_next_fifo(dest, stage=Stage.OUTBOUND.value, now=now)
    assert item is not None
    return mid, item


async def test_complete_with_response_captures_and_finalizes(store) -> None:
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="ACK^AA", outcome="ok", detail="all good", now=110.0
    )
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value
    resps = await store.correlate_response(mid)
    assert len(resps) == 1
    r = resps[0]
    assert r.destination_name == "OB" and r.response_seq == 1 and r.outcome == "ok"
    assert r.body == "ACK^AA" and r.detail == "all good"  # both decrypted (both ciphertext at rest)


async def test_complete_with_response_scrubs_detail_ss(store) -> None:
    # BACKLOG #2984: a reply's detail is stored through safe_text(detail, limit=200), as an ack_sent
    # row's is, whatever the connector put in it. Synthetic PID fragment, invented for this test.
    detail = "partner note PID|1||MRN7731^^^H^MR||ZEPHYRTEST^QUINN||19700101"
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="ACK^AA", outcome="accepted", detail=detail, now=110.0
    )
    (reply,) = await store.correlate_response(mid)
    # The exact value is pinned against safe_text on SQLite (tests/test_b2984_reply_detail_scrub.py);
    # importing redaction here would widen this suite's serverdb path gate.
    assert reply.detail is not None and reply.detail.startswith("partner note ")
    assert "ZEPHYRTEST" not in reply.detail and "MRN7731" not in reply.detail


async def test_correlate_orders_by_seq_and_decrypts(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB", "a"), ("OB", "b")], now=100.0
    )
    i1 = await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=100.0)
    i2 = await store.claim_next_fifo("OB", stage=Stage.OUTBOUND.value, now=100.0)
    await store.complete_with_response(i1.id, body="first", outcome="ok", now=110.0)
    await store.complete_with_response(i2.id, body="second", outcome="ok", now=120.0)
    resps = await store.correlate_response(mid)
    assert [r.response_seq for r in resps] == [1, 2]  # 1+MAX per (message,dest), latest last
    assert [r.body for r in resps] == ["first", "second"]


# --- ADR 0021 "Response Sent" inbound ACK capture parity (MLLP-20) -----------------------------
# record_ack_sent's PHI fail-safe on the SERVER store — mirrors tests/test_ack_sent_store.py (SQLite):
# an AA body is stored ONLY when the store is encrypted and is ciphertext at rest; a NAK never stores a
# body; the ack_sent row surfaces under a sentinel destination without disturbing outbound reply order.


async def test_record_ack_sent_aa_body_encrypted_at_rest_ss(store) -> None:
    # (1) An AA ack_body is persisted only on an ENCRYPTED store, and on disk it is ciphertext: it
    # carries the mfenc: marker, is not the plaintext AA frame, and decrypts back to exactly it. A
    # second, ciphered handle is needed because the fixture store is the identity cipher (unencrypted)
    # — mirrors the existing at-rest encryption tests in this file.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    cipher = make_cipher(generate_key())  # held so we can assert the decrypt round-trip below
    s = await SqlServerStore.open(settings, cipher=cipher)
    try:
        mid = await s.enqueue_message(channel_id="IB_X", raw=RAW, deliveries=[("d", "p")])
        await s.record_ack_sent(
            message_id=mid,
            inbound_name="IB_X",
            ack_body=_ACK_AA,
            ack_code="AA",
            ack_phase="ingest",
            outcome="accepted",
        )
        # correlate_response surfaces the ack_sent row and decrypts its body at the read boundary.
        ack = next(r for r in await s.correlate_response(mid) if r.kind == "ack_sent")
        assert ack.ack_code == "AA" and ack.ack_phase == "ingest"
        assert ack.body == _ACK_AA  # decrypted round-trip
        # Raw column read (the ciphered handle's _fetchone does NOT decrypt) → ciphertext on disk. Assert
        # the deterministic decrypt round-trip, NOT `"MSA" not in <b64>` (base64 can contain that run).
        # destination_name + response_seq come back alongside the body: they are the row half of the
        # cell AAD the store binds it under (sqlserver.py record_ack_sent), and destination_name is a
        # SENTINEL ("\x1fack:" + inbound_name), so read it rather than reconstructing it here.
        row = await s._fetchone(
            "SELECT body, destination_name, response_seq FROM response"
            " WHERE message_id=? AND kind=?",
            (mid, "ack_sent"),
        )
        assert row is not None
        disk = row["body"]
        assert disk.startswith(MARKER_PREFIX)  # stored under the encrypted marker, not in the clear
        assert disk != _ACK_AA
        # Decrypt under the SAME cell AAD the store wrote with (ASVS 11.3.3 / ADR 0019): a v2 value is
        # bound to its (table, column, row) cell, so a bare decrypt fails closed on one. Harmless on a
        # v1 value — that reader ignores the caller's aad by design (dual-read).
        aad = cell_aad("response", "body", mid, row["destination_name"], row["response_seq"])
        assert cipher.decrypt(disk, aad=aad) == _ACK_AA  # and it genuinely encrypts the AA frame
    finally:
        await s.close()


async def test_record_ack_sent_nak_stores_no_body_ss(store) -> None:
    # (2) PHI fail-safe: a NAK passes ack_body=None → body is always NULL on disk (even on an ENCRYPTED
    # store), and the offending field value lives only in the safe_text-scrubbed detail. The ciphered
    # handle proves the NULL is the fail-safe itself, not merely the unencrypted-store behaviour.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    s = await SqlServerStore.open(settings, cipher=make_cipher(generate_key()))
    try:
        mid = await s.enqueue_message(channel_id="IB_X", raw=RAW, deliveries=[("d", "p")])
        await s.record_ack_sent(
            message_id=mid,
            inbound_name="IB_X",
            ack_body=None,
            ack_code="AR",
            ack_phase="parse",
            outcome="rejected",
            detail=f"bad PID: {_ADT_SEARCH}",
        )
        ack = next(r for r in await s.correlate_response(mid) if r.kind == "ack_sent")
        assert ack.ack_code == "AR" and ack.body is None  # metadata captured, body never stored
        assert ack.detail is not None and "DOE" not in ack.detail  # safe_text-scrubbed (#120)
        # NULL at rest even though the store is encrypted (the encrypt-only-AA gate is body-specific).
        disk = (
            await s._fetchone(
                "SELECT body FROM response WHERE message_id=? AND kind=?", (mid, "ack_sent")
            )
        )["body"]
        assert disk is None
    finally:
        await s.close()


async def test_record_ack_sent_sentinel_disjoint_from_outbound_ss(store) -> None:
    # (3) The ack_sent row sorts under a sentinel destination (\x1fack:<inbound>) disjoint from every
    # real destination, so an outbound reply's per-destination ordering is untouched and the seqs are
    # kind-scoped. Runs on the default (unencrypted) fixture handle, which ALSO exercises the fail-safe
    # that an AA body is not stored in the clear on an unencrypted store.
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(item.id, body="PARTNER-REPLY", outcome="ok", now=110.0)
    await store.record_ack_sent(
        message_id=mid,
        inbound_name="IB",
        ack_body=_ACK_AA,
        ack_code="AA",
        ack_phase="ingest",
        outcome="accepted",
    )
    by_kind = {r.kind: r for r in await store.correlate_response(mid)}
    assert by_kind["response"].destination_name == "OB"
    assert by_kind["response"].response_seq == 1  # outbound reply unaffected by the ack row
    assert by_kind["ack_sent"].destination_name.startswith("\x1fack:")
    assert by_kind["ack_sent"].response_seq == 1  # its own kind-scoped sequence
    assert by_kind["ack_sent"].body is None  # unencrypted store → AA body not stored in the clear
    # A second ack for the same message increments only the ack lane.
    await store.record_ack_sent(
        message_id=mid,
        inbound_name="IB",
        ack_body=None,
        ack_code="AA",
        ack_phase="ingest",
        outcome="accepted",
    )
    acks = [r for r in await store.correlate_response(mid) if r.kind == "ack_sent"]
    assert sorted(r.response_seq for r in acks) == [1, 2]


async def test_reingress_happy_path(store) -> None:
    from messagefoundry.store.store import MessageStore

    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="MSH|reply", outcome="ok", reingress_to="LOOP", now=110.0
    )
    # the pending RESPONSE token holds the origin non-terminal
    assert (await store.get_message(mid))["status"] != MessageStatus.PROCESSED.value
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    assert token is not None and token.stage == Stage.RESPONSE.value
    assert await store.response_body_for_work_row(token.id) == "MSH|reply"
    assert await store.ingress_handoff(
        response_row_id=token.id,
        loopback_channel_id="LOOP",
        correlation_depth_cap=10,
        control_id=None,
        message_type=None,
        summary=None,
        now=110.0,
    )
    # the re-ingress child exists under the canonical content-addressed id, RECEIVED, with lineage
    child_id = MessageStore._reingress_message_id(mid, "OB", 1, "MSH|reply")
    child = await store.get_message(child_id)
    assert child is not None and child["status"] == MessageStatus.RECEIVED.value
    assert child["raw"] == "MSH|reply"
    ing = await store.claim_next_fifo("LOOP", stage=Stage.INGRESS.value, now=110.0)
    assert ing is not None and ing.message_id == child_id  # child queued on the loopback lane
    # token consumed -> origin finalizes PROCESSED
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_reingress_idempotent_rerun(store) -> None:
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="reply", outcome="ok", reingress_to="LOOP", now=110.0
    )
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    kw = dict(  # noqa: C408
        response_row_id=token.id,
        loopback_channel_id="LOOP",
        correlation_depth_cap=10,
        control_id=None,
        message_type=None,
        summary=None,
        now=110.0,
    )
    assert await store.ingress_handoff(**kw) is True
    assert await store.ingress_handoff(**kw) is False  # token consumed -> guarded no-op


async def test_reingress_corrupt_ref_dead_letters(store) -> None:
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="reply", outcome="ok", reingress_to="LOOP", now=110.0
    )
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    # tamper the token ref to something unparseable (no US separator)
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("UPDATE queue SET payload=? WHERE id=?", ("garbage-no-sep", token.id))
        await conn.commit()
    assert (
        await store.ingress_handoff(
            response_row_id=token.id,
            loopback_channel_id="LOOP",
            correlation_depth_cap=10,
            control_id=None,
            message_type=None,
            summary=None,
            now=110.0,
        )
        is True
    )  # consumed (dead-lettered), never re-looped
    assert (await store.get_message(mid))[
        "status"
    ] == MessageStatus.ERROR.value  # a DEAD row -> ERROR


async def test_reingress_depth_cap_dead_letters(store) -> None:
    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="reply", outcome="ok", reingress_to="LOOP", now=110.0
    )
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    # cap=0 -> child_depth (0+1) > 0 -> depth-cap dead-letter
    assert (
        await store.ingress_handoff(
            response_row_id=token.id,
            loopback_channel_id="LOOP",
            correlation_depth_cap=0,
            control_id=None,
            message_type=None,
            summary=None,
            now=110.0,
        )
        is True
    )
    assert (await store.get_message(mid))["status"] == MessageStatus.ERROR.value


async def test_response_rotation_and_purge(store) -> None:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, _fingerprint
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"r" * 32, b"R" * 32
    old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
    try:
        mid, item = await _delivered_outbound(old)
        await old.complete_with_response(
            item.id, body="secret-reply", outcome="ok", detail="secret-detail", now=110.0
        )
    finally:
        await old.close()

    # Assert through the rotating cipher's own marker prefix, not a hand-rolled split of one field —
    # the shipped accessor tracks whatever at-rest format the writer emits (v1 pins marker+version+key
    # id; v2 pins the alg too). Paired with the retired fingerprint's ABSENCE, which is derived from a
    # DIFFERENT property (_fingerprint, not active_marker_prefix) so the two still cross-check: were
    # the prefix ever to go over-broad, rotation would silently no-op and startswith pass vacuously.
    retired_id = _fingerprint(k1)
    active_cipher = AesGcmCipher(k2, retired_keys=[k1])
    rotated = await SqlServerStore.open(settings, cipher=active_cipher)
    try:
        await rotated.reencrypt_to_active()  # rotates response.body + detail (among others)
        blobs = await rotated._fetchall("SELECT body, detail FROM response")
        assert blobs, "expected a rotated response row"
        for b in blobs:
            for v in (b["body"], b["detail"]):
                assert v.startswith(active_cipher.active_marker_prefix), v
                assert retired_id not in v
        r = (await rotated.correlate_response(mid))[0]
        assert (
            r.body == "secret-reply" and r.detail == "secret-detail"
        )  # still decrypts post-rotation
    finally:
        await rotated.close()

    purged = await SqlServerStore.open(settings, cipher=AesGcmCipher(k2, retired_keys=[k1]))
    try:
        await purged.purge_message_bodies(older_than=10_000.0)
        r = (await purged.correlate_response(mid))[0]
        assert (
            r.body is None and r.detail is None
        )  # purged to NULL -> None on read (PG/SQLite parity)
    finally:
        await purged.close()


async def test_reingress_peek_failed_errors_child_and_skips_ingress(store) -> None:
    from messagefoundry.store.store import MessageStore

    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="bad-body", outcome="ok", reingress_to="LOOP", now=110.0
    )
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    assert (
        await store.ingress_handoff(
            response_row_id=token.id,
            loopback_channel_id="LOOP",
            correlation_depth_cap=10,
            control_id=None,
            message_type=None,
            summary=None,
            peek_failed=True,
            now=110.0,
        )
        is True
    )
    child_id = MessageStore._reingress_message_id(mid, "OB", 1, "bad-body")
    child = await store.get_message(child_id)
    # child is persisted (counted) but ERROR, and NO ingress row is queued (no downstream work)
    assert child is not None and child["status"] == MessageStatus.ERROR.value
    assert child["error"] == "re-ingress body failed HL7 peek"
    assert await store.claim_next_fifo("LOOP", stage=Stage.INGRESS.value, now=110.0) is None
    # token still consumed -> origin finalizes
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


@pytest.mark.parametrize("case", REINGRESS_REFUSED_BODY_CASES)
async def test_reingress_refused_body_contract(store, case) -> None:
    """Vault BACKLOG #4796: a refused loopback re-ingress is charged to the refused-body allowance,
    the same contract the SQLite suite runs: past it only the head is stored, inside it the whole."""
    await case(store)


@pytest.mark.parametrize("case", PT_MARKER_SCOPE_CASES)
async def test_passthrough_marker_scope_contract(store, case) -> None:
    """BACKLOG #5614: a pass-through marker is scoped to its parent's channel, the same contract the
    SQLite suite runs, so a dead one is listed under the parent's channel, not the pass-through's."""
    await case(store)


async def test_reingress_peek_error_is_the_recorded_reason(store) -> None:
    # BACKLOG #1914: the oversize refusal passes its own reason in place of the HL7-peek wording.
    from messagefoundry.store.store import MessageStore

    mid, item = await _delivered_outbound(store)
    await store.complete_with_response(
        item.id, body="big-body", outcome="ok", reingress_to="LOOP", now=110.0
    )
    token = await store.claim_next_fifo("LOOP", stage=Stage.RESPONSE.value, now=110.0)
    reason = "ingress exceeds max size (9 > 8 bytes)"
    assert await store.ingress_handoff(
        response_row_id=token.id,
        loopback_channel_id="LOOP",
        correlation_depth_cap=10,
        control_id=None,
        message_type="json",
        summary=None,
        peek_failed=True,
        peek_error=reason,
        now=110.0,
    )
    child = await store.get_message(MessageStore._reingress_message_id(mid, "OB", 1, "big-body"))
    assert child is not None and child["status"] == MessageStatus.ERROR.value
    assert child["error"] == reason
    assert await store.claim_next_fifo("LOOP", stage=Stage.INGRESS.value, now=110.0) is None


async def test_reencrypt_skips_null_response_detail(store) -> None:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, _fingerprint
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"n" * 32, b"N" * 32
    old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
    try:
        mid, item = await _delivered_outbound(old)
        # detail=None (the common case) -> response.detail stored NULL
        await old.complete_with_response(item.id, body="reply-body", outcome="ok", now=110.0)
    finally:
        await old.close()

    retired_id = _fingerprint(k1)
    active_cipher = AesGcmCipher(k2, retired_keys=[k1])
    rotated = await SqlServerStore.open(settings, cipher=active_cipher)
    try:
        await rotated.reencrypt_to_active()  # must not crash on / mis-handle the NULL detail
        row = (await rotated._fetchall("SELECT body, detail FROM response"))[0]
        assert row["detail"] is None  # NULL skipped (IS NOT NULL guard), not crashed
        # The row itself was NOT skipped: body carries the rotating cipher's active marker prefix,
        # and no longer the retired fingerprint (checked off _fingerprint, so it cross-checks the
        # prefix rather than restating it — an over-broad prefix would make startswith vacuous).
        assert row["body"].startswith(active_cipher.active_marker_prefix)
        assert retired_id not in row["body"]
        r = (await rotated.correlate_response(mid))[0]
        assert r.body == "reply-body" and r.detail is None
    finally:
        await rotated.close()


# --- EF-3: summary + metadata (MRN + patient name) encrypted at rest ---------


async def test_summary_metadata_encrypted_at_rest_and_decrypt(store) -> None:
    """EF-3: summary/metadata (direct MRN + patient name) ciphered at rest on SQL Server and
    decrypt on the detail + tracking-list read paths — parity with the SQLite/PG suites."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    summary, metadata = "MRN=999001 NAME=DOE^JANE", '{"site": "WESTWING"}'
    s = await SqlServerStore.open(settings, cipher=AesGcmCipher(b"k" * 32))
    try:
        mid = await s.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], summary=summary, metadata=metadata
        )
        # at rest: ciphertext, with no MRN/name/site visible in the blob.
        row = (await s._fetchall("SELECT summary, metadata FROM messages WHERE id=?", (mid,)))[0]
        assert row["summary"].startswith(MARKER_PREFIX) and "999001" not in row["summary"]
        assert row["metadata"].startswith(MARKER_PREFIX) and "WESTWING" not in row["metadata"]
        # decrypt on the read paths.
        rec = await s.get_message(mid)
        assert rec is not None
        assert rec["summary"] == summary and rec["metadata"] == metadata
        assert any(
            m["summary"] == summary and m["metadata"] == metadata
            for m in await s.list_messages(allowed_channels=None)
        )
    finally:
        await s.close()


async def test_reencrypt_rotates_summary_and_metadata(store) -> None:
    """EF-3: summary/metadata are rotated under the active key like the body — not stranded under a
    retired key (which a later retired-key drop would make undecryptable)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, _fingerprint
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"k" * 32, b"K" * 32
    summary, metadata = "MRN=42 NAME=ROE^RICH", '{"site": "EAST"}'
    old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
    try:
        await old.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[], summary=summary, metadata=metadata
        )
    finally:
        await old.close()

    retired_id = _fingerprint(k1)
    active_cipher = AesGcmCipher(k2, retired_keys=[k1])
    rotated = await SqlServerStore.open(settings, cipher=active_cipher)
    try:
        await rotated.reencrypt_to_active()
        row = (await rotated._fetchall("SELECT summary, metadata FROM messages"))[0]
        # Under the ACTIVE key in the ACTIVE marker format — the prefix the rotating cipher writes —
        # and no longer under the retired one. The second check comes off _fingerprint, not
        # active_marker_prefix, so it independently proves rotation ran rather than restating it.
        for v in (row["summary"], row["metadata"]):
            assert v.startswith(active_cipher.active_marker_prefix), v
            assert retired_id not in v
        [m] = await rotated.list_messages(allowed_channels=None)
        assert (
            m["summary"] == summary and m["metadata"] == metadata
        )  # still decrypts under the new key
    finally:
        await rotated.close()


# --- H4: error / last_error / message_events.detail encrypted at rest ----------
# SQL Server parity with SQLite/Postgres: the three nullable disposition-text columns route through the
# SAME store cipher — at-rest ciphertext in whichever mfenc format that cipher writes, decrypt-on-read,
# rotated on rekey, and legacy plaintext migrated on open. (Naming a version here would be wrong: these
# tests hand the store a make_cipher() handle, whose writer default is still the frozen v1; the SHIPPED
# store builds its cipher via build_cipher with write_v2=[store].aad_bind, now on. The claim is which
# columns are enciphered, which holds either way.) The prior "SQL Server keeps these plaintext"
# residual is retired.


async def test_error_lasterror_detail_encrypted_at_rest_and_decrypt(store) -> None:
    """H4: messages.error / queue.last_error / message_events.detail are ciphertext at rest on SQL
    Server and decrypt on every read path — parity with the SQLite/PG suites. Error strings are plain
    (no HL7 delimiters) so safe_text leaves them intact and the round-trip is exact."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    s = await SqlServerStore.open(settings, cipher=AesGcmCipher(b"k" * 32))
    try:
        # messages.error (record_received) + message_events.detail (the "error" event row).
        err = "bad parse error from upstream"
        eid = await s.record_received(
            channel_id="IB", raw=RAW, status=MessageStatus.ERROR, error=err
        )
        # queue.last_error (mark_failed -> dead) + a "dead" message_events.detail.
        mid = await s.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=100.0)
        item = (await s.claim_ready(now=100.0))[0]
        fail = "delivery refused by partner endpoint"
        await s.mark_failed(item.id, fail, RetryPolicy(max_attempts=1), now=110.0)  # -> DEAD

        # AT REST: every value is mfenc:... ciphertext — the cleartext phrase never appears in the col.
        # (Version-agnostic per the section header: the marker version belongs to the cipher, not to
        # this claim — v1 here, v2 via build_cipher/[store].aad_bind or MEFOR_TEST_FORCE_AAD_BIND.)
        erow = (await s._fetchall("SELECT error FROM messages WHERE id=?", (eid,)))[0]
        assert erow["error"].startswith(MARKER_PREFIX) and "bad parse" not in erow["error"]
        qrow = (await s._fetchall("SELECT last_error FROM queue WHERE message_id=?", (mid,)))[0]
        assert qrow["last_error"].startswith(MARKER_PREFIX) and "refused" not in qrow["last_error"]
        drows = await s._fetchall(
            "SELECT detail FROM message_events WHERE detail IS NOT NULL ORDER BY id"
        )
        assert drows, "expected at least one event with a detail"
        for d in drows:
            assert d["detail"].startswith(MARKER_PREFIX)  # no plaintext detail at rest
            assert "bad parse" not in d["detail"] and "refused" not in d["detail"]

        # DECRYPT ON READ: every read path returns the cleartext.
        fetched = await s.get_message(eid)
        assert fetched is not None
        assert fetched["error"] == err
        assert any(m["error"] == err for m in await s.list_messages(allowed_channels=None))
        [dead] = await s.list_dead(allowed_channels=None)
        assert dead["last_error"] == fail
        assert all(o["last_error"] == fail for o in await s.outbox_for(mid))
        events = await s.events_for(eid)
        assert any(e["detail"] == err for e in events)  # the "error" event detail decrypts
    finally:
        await s.close()


async def test_reencrypt_rotates_error_lasterror_detail(store) -> None:
    """H4: the three disposition-text columns are rotated to the active key on rekey like the body —
    not stranded under a retired key (which a later retired-key drop would make undecryptable)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, _fingerprint
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"k" * 32, b"K" * 32
    err, fail = "bad parse rotated", "delivery rotated failure"
    old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
    try:
        await old.record_received(channel_id="IB", raw=RAW, status=MessageStatus.ERROR, error=err)
        await old.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=100.0)
        item = (await old.claim_ready(now=100.0))[0]
        await old.mark_failed(item.id, fail, RetryPolicy(max_attempts=1), now=110.0)  # -> DEAD
    finally:
        await old.close()

    retired_id = _fingerprint(k1)
    active_cipher = AesGcmCipher(k2, retired_keys=[k1])
    rotated = await SqlServerStore.open(settings, cipher=active_cipher)
    try:
        await rotated.reencrypt_to_active()
        # every non-null disposition-text value now carries the ACTIVE key id, in whichever marker
        # format the rotating cipher writes (active_marker_prefix spans marker + version + fingerprint,
        # plus the alg on v2) — and none still carries the RETIRED fingerprint. That second check is
        # derived from _fingerprint rather than the prefix, so it cross-checks rotation actually ran.
        blobs = await rotated._fetchall(
            "SELECT error AS v FROM messages WHERE error IS NOT NULL"
            " UNION ALL SELECT last_error FROM queue WHERE last_error IS NOT NULL"
            " UNION ALL SELECT detail FROM message_events WHERE detail IS NOT NULL"
        )
        assert blobs, "expected rotated disposition-text values"
        for r in blobs:
            assert r["v"].startswith(active_cipher.active_marker_prefix), r["v"]
            assert retired_id not in r["v"], r["v"]
        # still decrypts under the new key on the read paths.
        assert any(m["error"] == err for m in await rotated.list_messages(allowed_channels=None))
        assert (await rotated.list_dead(allowed_channels=None))[0]["last_error"] == fail
        assert await rotated.reencrypt_to_active() == 0  # idempotent
    finally:
        await rotated.close()


async def test_legacy_plaintext_error_detail_migrated_on_open(store) -> None:
    """H4: a no-key -> key restart encrypts legacy plaintext error/last_error/detail in place via
    _encrypt_existing_rows (the message_events.detail pass is keyed on the INT IDENTITY id). After the
    keyed open, the at-rest columns are ciphertext and reads still return the original cleartext."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    err, fail = "legacy bad parse", "legacy delivery failure"
    # (1) Keyless (identity cipher): values land as PLAINTEXT at rest.
    plain = await SqlServerStore.open(settings)
    try:
        eid = await plain.record_received(
            channel_id="IB", raw=RAW, status=MessageStatus.ERROR, error=err
        )
        mid = await plain.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=100.0
        )
        item = (await plain.claim_ready(now=100.0))[0]
        await plain.mark_failed(item.id, fail, RetryPolicy(max_attempts=1), now=110.0)
        # sanity: stored plaintext (no cipher prefix) before the migration runs. A NEGATIVE assert, so
        # it must exclude EVERY marker version — a v1-only spelling would pass on an encrypted v2 value.
        erow = (await plain._fetchall("SELECT error FROM messages WHERE id=?", (eid,)))[0]
        assert erow["error"] == err and not erow["error"].startswith(MARKER_PREFIX)
    finally:
        await plain.close()

    # (2) Re-open WITH a key: open() runs _encrypt_existing_rows and migrates the legacy plaintext.
    keyed = await SqlServerStore.open(settings, cipher=AesGcmCipher(b"k" * 32))
    try:
        erow = (await keyed._fetchall("SELECT error FROM messages WHERE id=?", (eid,)))[0]
        assert erow["error"].startswith(MARKER_PREFIX) and "bad parse" not in erow["error"]
        qrow = (await keyed._fetchall("SELECT last_error FROM queue WHERE message_id=?", (mid,)))[0]
        assert qrow["last_error"].startswith(MARKER_PREFIX)
        drows = await keyed._fetchall("SELECT detail FROM message_events WHERE detail IS NOT NULL")
        assert drows and all(d["detail"].startswith(MARKER_PREFIX) for d in drows)
        # reads still return the original cleartext after the in-place migration.
        fetched = await keyed.get_message(eid)
        assert fetched is not None
        assert fetched["error"] == err
        assert (await keyed.list_dead(allowed_channels=None))[0]["last_error"] == fail
    finally:
        await keyed.close()


async def test_unmarked_value_on_a_sealed_surface_is_refused_not_sealed(store) -> None:
    """BACKLOG #1169 (ASVS 11.3.3), the ``sqlserver-store`` twin of
    ``tests/test_store_strict_ciphertext.py``. Once ``messages.raw`` holds ciphertext, a keyed reopen
    must NOT seal a planted plaintext row (that launders it), and a read of it must be REFUSED with the
    cell named to the refusal hook -- never returned as the row's content. Also pins the purged-blank
    guard the first id-keyed loop used to lack: a ``raw=''`` stays blank through a keyed open."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, CipherError
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    plant = "MSH|^~\\&|EVIL|F|R|RF|20260101||ADT^A01|PLANTED|P|2.5.1\r"
    keyed = await SqlServerStore.open(settings, cipher=AesGcmCipher(bytearray(b"k" * 32)))
    try:
        good = await keyed.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=100.0
        )
        planted = await keyed.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=101.0
        )
        blank = await keyed.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=102.0
        )
        row = (await keyed._fetchall("SELECT raw FROM messages WHERE id=?", (planted,)))[0]
        assert row["raw"].startswith(MARKER_PREFIX)  # the surface IS sealed
        await keyed._execute("UPDATE messages SET raw=? WHERE id=?", (plant, planted))
        await keyed._execute("UPDATE messages SET raw='' WHERE id=?", (blank,))
    finally:
        await keyed.close()

    cipher = AesGcmCipher(bytearray(b"k" * 32))
    refused: list[tuple[str, str]] = []
    cipher.set_refusal_hook(lambda t, c: refused.append((t, c)))
    reopened = await SqlServerStore.open(settings, cipher=cipher)
    try:
        # The open's sweep visits the surface once and reports the planted row once (#1169 round 2);
        # the read below adds one more report for its refusal. Two events, by design.
        assert refused == [("messages", "raw")], "the open must report the surface exactly once"
        row = (await reopened._fetchall("SELECT raw FROM messages WHERE id=?", (planted,)))[0]
        assert row["raw"] == plant, "the keyed reopen sealed a planted row on a sealed surface"
        row = (await reopened._fetchall("SELECT raw FROM messages WHERE id=?", (blank,)))[0]
        assert row["raw"] == "", "a purged blank was sealed into ciphertext-of-empty"
        fetched = await reopened.get_message(good)
        assert fetched is not None
        assert fetched["raw"] == RAW
        fetched = await reopened.get_message(blank)
        assert fetched is not None
        assert fetched["raw"] == ""
        with pytest.raises(CipherError, match=r"messages\.raw"):
            await reopened.get_message(planted)
        assert refused == [("messages", "raw")] * 2  # the open's finding, then this refusal
    finally:
        await reopened.close()


async def test_a_plant_on_a_never_written_keyed_surface_is_refused_ss(store) -> None:
    """BACKLOG #3383 (owner ruling 2026-10-10), the ``sqlserver-store`` twin of the same-named test
    in ``tests/test_store_strict_ciphertext.py``. ``messages.error`` is never written here, so it
    holds no ciphertext. The keyed open still writes its ``keyed_surface`` marker, the marker
    survives a restart, and a plant written there afterwards is refused rather than sealed."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher, CipherError
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    plant = "MSH|^~\\&|EVIL|F|R|RF|20260101||ADT^A01|PLANTED|P|2.5.1\r"
    keyed = await SqlServerStore.open(settings, cipher=AesGcmCipher(bytearray(b"k" * 32)))
    try:
        mid = await keyed.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=100.0
        )
        row = (await keyed._fetchall("SELECT error FROM messages WHERE id=?", (mid,)))[0]
        assert row["error"] in (None, "")  # the surface holds no ciphertext
        await keyed._execute("UPDATE messages SET error=? WHERE id=?", (plant, mid))
    finally:
        await keyed.close()
    rows = await store._fetchall("SELECT surface_table, surface_column FROM keyed_surface")
    marks = {(r["surface_table"], r["surface_column"]) for r in rows}
    assert {("messages", "error"), ("messages", "raw")} <= marks  # survived the close

    cipher = AesGcmCipher(bytearray(b"k" * 32))
    refused: list[tuple[str, str]] = []
    cipher.set_refusal_hook(lambda t, c: refused.append((t, c)))
    reopened = await SqlServerStore.open(settings, cipher=cipher)
    try:
        assert refused == [("messages", "error")], "the open must find the plant once"
        row = (await reopened._fetchall("SELECT error FROM messages WHERE id=?", (mid,)))[0]
        assert row["error"] == plant, "the keyed reopen sealed a plant on a keyed surface"
        with pytest.raises(CipherError, match=r"messages\.error"):
            await reopened.get_message(mid)
    finally:
        await reopened.close()


async def test_state_plaintext_migrated_on_keyed_reopen(store) -> None:
    """BACKLOG #1723: the no-key -> key open must seal ``state.value`` on THIS backend too.

    ``state`` is the cell the static parity guard could not see here, because SQL Server writes it
    with ``MERGE`` and ``tests/test_store_cipher_sweep_parity.py`` scoped itself with ``INSERT INTO``
    alone. The scan is widened there; this is the runtime half, and it is separate from
    ``test_legacy_plaintext_error_detail_migrated_on_open`` above because ``state`` reaches the sweep
    through the COMPOSITE-PK pass rather than the id-keyed ``_CIPHER_COLUMNS`` loop that test drives —
    a pass dropped from one is invisible to the other.

    ``state`` carries transform state, which is PHI-bearing by design — that is why
    ``test_keyless_open_of_encrypted_state_fails_closed`` exists — so leaving it plaintext through a
    keying is the defect this pins.
    """
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    key = b"s" * 32
    try:
        # (1) KEYLESS: the MERGE lands the value as plaintext at rest.
        plain = await SqlServerStore.open(settings)
        try:
            mid, ing = await _ingress_and_claim(plain, "IB", RAW)
            await plain.route_handoff(
                ingress_id=ing.id,
                message_id=mid,
                channel_id="IB",
                handlers=[("H", RAW)],
                disposition=MessageStatus.ROUTED,
                now=100.0,
            )
            rtd = await plain.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
            await plain.transform_handoff(
                routed_id=rtd.id,
                message_id=mid,
                channel_id="IB",
                deliveries=[("OB", "b")],
                state_ops=[("ns", "k", {"mrn": "M-LEGACY-STATE"})],
                now=100.0,
            )
            rows = await plain._fetchall("SELECT value FROM state")
            # A NEGATIVE assert, so it must exclude EVERY marker version: a v1-only spelling passes
            # on an encrypted v2 value and would make this whole setup vacuous. Over EVERY row, not
            # row 0: the CI database is shared, so which row comes back first is not this test's to
            # decide, and a `rows[0]` spelling would pass while a sibling row stayed plaintext.
            assert rows and all(not r["value"].startswith(MARKER_PREFIX) for r in rows), rows
        finally:
            await plain.close()

        # (2) Re-open WITH a key: open() runs _encrypt_existing_rows over the legacy plaintext.
        keyed = await SqlServerStore.open(settings, cipher=AesGcmCipher(key))
        try:
            rows = await keyed._fetchall("SELECT value FROM state")
            assert rows and all(r["value"].startswith(MARKER_PREFIX) for r in rows), (
                f"state.value is still plaintext at rest after a keyed reopen: {rows}"
            )
            assert all("M-LEGACY-STATE" not in r["value"] for r in rows), rows
            # ... and the read path still returns the original cleartext through the new key.
            assert keyed.state_view()[("ns", "k")] == {"mrn": "M-LEGACY-STATE"}
        finally:
            await keyed.close()
    finally:
        # Shared-DB hygiene, even on assertion failure: state sealed under this test's key makes the
        # next KEYLESS fixture open fail closed inside _load_state_cache, cascading setup ERRORs
        # across every later test in the run.
        cleanup = await SqlServerStore.open(settings, cipher=AesGcmCipher(key))
        try:
            async with cleanup._pool.acquire() as conn:
                cur = await conn.cursor()
                for table in ("message_events", "state", "response", "queue", "messages"):
                    await cur.execute(f"DELETE FROM {table}")
                await conn.commit()
        finally:
            await cleanup.close()


async def test_legacy_plaintext_migrated_on_keyed_reopen(store) -> None:
    """BACKLOG #1723: a no-key -> key restart must seal every written cell IN PLACE on this backend,
    and each must then read back through its real read path.

    The cells are the ones ``tests/test_store_cipher_sweep_parity.py`` finds written in
    ``sqlserver.py``, and the writers and readers are ``tests/_keyed_reopen_contract.py``, which the
    ``postgres-store`` leg and the plain leg share. It takes ``state`` through its ``MERGE`` writer
    and every other cell through its own, under the cell-bound format.
    """
    assert await server_keyed_reopen_report(store) == KeyedReopenReport()


async def test_removing_a_cells_on_open_pass_reds_the_keyed_reopen_contract(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The negative control on this backend's own sweep, so the test above is shown able to fail
    here and not only on SQLite."""
    remove_seal_passes(monkeypatch, type(store), {CONTROL_CELL})
    assert_names_the_control_cell_alone(await server_keyed_reopen_report(store))


# --- ADR 0006 reference snapshots (BACKLOG #235) — the T-SQL port proof --------------------------
# Mirrors the Postgres suite (test_postgres_store.py) + the SQLite donor (test_reference_sets.py),
# plus the T-SQL-only seams: the UTF-16 NVARCHAR(450) width guard, the BIN2 collation, and the
# no-key -> key `_encrypt_existing_rows` reference pass. Runs only on the CI sqlserver-store legs.
# HYGIENE RULE: a test that writes reference rows under a TEST-LOCAL key must purge them on exit
# via _purge_reference_rows in a finally (even on assertion failure) — see its docstring for why.


async def _purge_reference_rows(*keys: bytes) -> None:
    """Shared-DB hygiene for tests that write reference rows under a TEST-LOCAL key — run it in a
    ``finally`` so it happens even on assertion failure. The CI suites share ONE database per run,
    and the ``store`` fixture OPENS the store BEFORE its clean-slate DELETE: reference rows left
    encrypted under a key the next (keyless) fixture open doesn't carry crash that open inside
    _load_reference_cache — IdentityCipher passes the mfenc blob through and json.loads raises —
    cascading setup ERRORs across every later test in the run. Opens with the test's own key(s)
    (first = active, rest = retired) so the cleanup open itself can decrypt whatever state the
    failure left behind, then raw-DELETEs the reference tables (the fixture's clean-slate idiom)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    cipher = AesGcmCipher(keys[0], retired_keys=list(keys[1:]))
    cleanup = await SqlServerStore.open(load_settings(environ=os.environ).store, cipher=cipher)
    try:
        async with cleanup._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("DELETE FROM reference")
            await cur.execute("DELETE FROM reference_version")
            await conn.commit()
    finally:
        await cleanup.close()


async def test_reference_snapshot_write_and_read(store) -> None:
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    await store.write_reference_snapshot(
        name="providers", version="v1", rows={"P1": {"name": "Dr A"}, "P2": {"name": "Dr B"}}
    )
    view = store.reference_view()
    assert view["providers"]["P1"] == {"name": "Dr A"}
    # A new version flips atomically and replaces the prior snapshot.
    await store.write_reference_snapshot(
        name="providers", version="v2", rows={"P1": {"name": "Dr A2"}}
    )
    view = store.reference_view()
    assert view["providers"] == {"P1": {"name": "Dr A2"}}
    # Only the active version's rows remain in the table (DELETE + INSERT in ONE transaction).
    rows = await store._fetchall("SELECT DISTINCT version FROM reference")
    assert [r["version"] for r in rows] == ["v2"]
    # Reopen reloads the active snapshot from reference_version.
    reopened = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert reopened.reference_view()["providers"] == {"P1": {"name": "Dr A2"}}
    finally:
        await reopened.close()


async def test_keyless_open_of_encrypted_reference_fails_closed(store) -> None:
    """#241 F2: a keyless open of a store carrying key-encrypted ``reference`` rows must fail closed
    with the operator-facing StoreKeylessError (naming the table + remedy), not a raw JSONDecodeError
    from feeding an ``mfenc:`` blob straight into ``json.loads`` in ``_read_active_reference_snapshots``.
    The CI sqlserver-store leg is the authoritative proof of this T-SQL read seam."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import StoreKeylessError
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k = generate_key()
    try:
        keyed = await SqlServerStore.open(settings, cipher=make_cipher(k))
        try:
            await keyed.write_reference_snapshot(
                name="providers", version="v1", rows={"P1": {"mrn": "M-SECRET-REF"}}
            )
        finally:
            await keyed.close()

        with pytest.raises(StoreKeylessError) as ei:
            await SqlServerStore.open(settings)  # keyless open of an encrypted store — fail closed
        assert "reference" in str(ei.value) and "MEFOR_STORE_ENCRYPTION_KEY" in str(ei.value)
    finally:
        # Shared-DB hygiene (even on assertion failure): purge the encrypted reference rows with the
        # SAME key that wrote them — make_cipher(k), a base64-str key — so the next keyless fixture open
        # does not itself fail-close inside _read_active_reference_snapshots. NB: not the raw-bytes
        # _purge_reference_rows helper: it takes bytes keys (AesGcmCipher(keys[0])) and a base64 str `k`
        # both TypeErrors and would open under the wrong key (the write used make_cipher(k)).
        cleanup = await SqlServerStore.open(settings, cipher=make_cipher(k))
        try:
            async with cleanup._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute("DELETE FROM reference")
                await cur.execute("DELETE FROM reference_version")
                await conn.commit()
        finally:
            await cleanup.close()


async def test_keyless_open_of_encrypted_state_fails_closed(store) -> None:
    """#241 F2 (the un-mask): a keyless open of a store carrying key-encrypted ``state`` rows must fail
    closed with StoreKeylessError, NOT silently skip the rows (``_load_state_cache`` previously caught
    ``(CipherError, ValueError)`` and dropped them — quietly losing PHI-bearing transform state). The
    CI sqlserver-store leg is the authoritative proof of this T-SQL read seam."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import StoreKeylessError
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k = generate_key()
    try:
        keyed = await SqlServerStore.open(settings, cipher=make_cipher(k))
        try:
            mid, ing = await _ingress_and_claim(keyed, "IB", RAW)
            await keyed.route_handoff(
                ingress_id=ing.id,
                message_id=mid,
                channel_id="IB",
                handlers=[("H", RAW)],
                disposition=MessageStatus.ROUTED,
                now=100.0,
            )
            rtd = await keyed.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
            await keyed.transform_handoff(
                routed_id=rtd.id,
                message_id=mid,
                channel_id="IB",
                deliveries=[("OB", "b")],
                state_ops=[("ns", "k", {"mrn": "M-SECRET-STATE"})],
                now=100.0,
            )
            sealed = await keyed._fetchall("SELECT value FROM state")
            assert sealed and sealed[0]["value"].startswith(MARKER_PREFIX)  # ciphertext at rest
        finally:
            await keyed.close()

        with pytest.raises(StoreKeylessError) as ei:
            await SqlServerStore.open(settings)  # keyless open — fail closed, not a silent skip
        assert "state" in str(ei.value) and "MEFOR_STORE_ENCRYPTION_KEY" in str(ei.value)
    finally:
        # Purge the encrypted state (+ the ingress message/queue rows) with a keyed handle so the next
        # keyless fixture open does not fail-close inside _load_state_cache.
        cleanup = await SqlServerStore.open(settings, cipher=make_cipher(k))
        try:
            async with cleanup._pool.acquire() as conn:
                cur = await conn.cursor()
                for table in ("message_events", "state", "response", "queue", "messages"):
                    await cur.execute(f"DELETE FROM {table}")
                await conn.commit()
        finally:
            await cleanup.close()


async def test_reference_empty_snapshot_present_after_reopen(store) -> None:
    # A source that syncs to ZERO rows is a valid (empty) set — present as {} both before and after
    # a reopen (the cache load drives from reference_version LEFT JOIN reference, so it isn't lost).
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    await store.write_reference_snapshot(name="codes", version="v1", rows={})
    assert store.reference_view()["codes"] == {}
    reopened = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert reopened.reference_view()["codes"] == {}  # still present, not absent
    finally:
        await reopened.close()


async def test_converge_reference_cache_follower_read_through(store) -> None:
    """Track B Step 6: a FOLLOWER handle converges its read cache from a snapshot another handle (the
    leader) wrote into the shared DB — without re-reading the external source. Idempotent + the
    empty-snapshot case both covered, plus the pin that the LEADER's own write leaves nothing for its
    own converge (write_reference_snapshot's post-commit bookkeeping set both cache and versions)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    # A second store handle on the SAME DB simulating a follower node. It opened before any snapshot,
    # so its cache starts empty.
    follower = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert "providers" not in follower.reference_view()

        # The "leader" (the fixture handle) materializes a snapshot → reference_version + rows advance.
        await store.write_reference_snapshot(
            name="providers", version="v1", rows={"P1": {"npi": "111"}}
        )
        # The leader's own converge refreshes NOTHING: its post-commit bookkeeping already recorded
        # the version it just wrote, so it never re-reads its own snapshot.
        assert await store.converge_reference_cache() == []
        # The follower read-through pulls it into its own cache and reports the refreshed name.
        refreshed = await follower.converge_reference_cache()
        assert refreshed == ["providers"]
        assert follower.reference_view()["providers"] == {"P1": {"npi": "111"}}
        # Idempotent: a second converge with no change refreshes nothing.
        assert await follower.converge_reference_cache() == []

        # A newer snapshot the leader writes is picked up on the next converge (version advanced).
        await store.write_reference_snapshot(
            name="providers", version="v2", rows={"P1": {"npi": "222"}}
        )
        assert await follower.converge_reference_cache() == ["providers"]
        assert follower.reference_view()["providers"] == {"P1": {"npi": "222"}}

        # The empty-snapshot case: a set synced to zero rows still converges as a present empty {}.
        await store.write_reference_snapshot(name="empty", version="v1", rows={})
        assert await follower.converge_reference_cache() == ["empty"]
        assert follower.reference_view()["empty"] == {}
    finally:
        await follower.close()


async def test_reference_snapshot_encrypted_at_rest(store) -> None:
    """Reference values (may carry PHI for patient-keyed sets) are mfenc ciphertext at rest while
    reference_view() serves plaintext — SQLite/PG parity (test_reference_sets.py analog)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    try:
        s = await SqlServerStore.open(settings, cipher=AesGcmCipher(b"k" * 32))
        try:
            await s.write_reference_snapshot(name="codes", version="v1", rows={"MRN": "SECRET999"})
            assert s.reference_view()["codes"]["MRN"] == "SECRET999"  # cache is plaintext
            # The value column at rest is ciphertext (no PHI visible in the blob).
            row = (await s._fetchall("SELECT value FROM reference"))[0]
            assert row["value"].startswith(MARKER_PREFIX) and "SECRET999" not in row["value"]
        finally:
            await s.close()
        # Reopening with the same cipher decrypts back into the cache.
        reopened = await SqlServerStore.open(settings, cipher=AesGcmCipher(b"k" * 32))
        try:
            assert reopened.reference_view()["codes"]["MRN"] == "SECRET999"
        finally:
            await reopened.close()
    finally:
        # Rows here are encrypted under this test's own key — never leave them for the next
        # (keyless) fixture open to trip over.
        await _purge_reference_rows(b"k" * 32)


async def test_reference_non_ascii_value_round_trips(store) -> None:
    # pyodbc/aioodbc NVARCHAR unicode binding: a non-ASCII JSON value (through NVARCHAR(MAX)) and a
    # non-ASCII key (through NVARCHAR(450)) round-trip exactly on the KEYLESS path — the one where
    # the column carries raw JSON rather than ASCII base64 ciphertext, so the N-column encoding is
    # actually exercised.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    rows = {"clinic-Ærø": {"name": "Sørensen 診療所", "note": "café"}}
    await store.write_reference_snapshot(name="clinics", version="v1", rows=rows)
    assert store.reference_view()["clinics"] == rows
    reopened = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert reopened.reference_view()["clinics"] == rows  # read back from the DB, not the cache
    finally:
        await reopened.close()


async def test_reference_key_at_450_code_units_passes(store) -> None:
    # Exactly the NVARCHAR(450) bound, in UTF-16 code units — accepted by the guard AND by the DB.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    key = "k" * 450
    await store.write_reference_snapshot(name="wide", version="v1", rows={key: "v"})
    assert store.reference_view()["wide"][key] == "v"
    reopened = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert reopened.reference_view()["wide"][key] == "v"  # the DB round-trips the full key
    finally:
        await reopened.close()


async def test_reference_key_over_450_code_units_fails_guard_keeps_last_good(store) -> None:
    """The fail-closed width guard: a 451-code-unit key is refused BEFORE the snapshot transaction —
    named error carrying set name + ordinal + code-unit length + truncated hash, NEVER the raw key
    (reference keys may be PHI) — and the prior snapshot stays live."""
    await store.write_reference_snapshot(name="wide", version="v1", rows={"ok": "1"})
    bad_key = "x" * 451
    with pytest.raises(ValueError, match=r"NVARCHAR\(450\)") as exc:
        await store.write_reference_snapshot(name="wide", version="v2", rows={bad_key: "2"})
    msg = str(exc.value)
    assert "reference set 'wide'" in msg  # names the set...
    assert "key #0" in msg and "451 UTF-16 code units" in msg and "sha256:" in msg  # ...and the how
    assert bad_key not in msg and "xxxx" not in msg  # the raw key never leaks into the error (PHI)
    # The prior snapshot stays live — in the read cache AND as the DB's active version.
    assert store.reference_view()["wide"] == {"ok": "1"}
    vrow = (await store._fetchall("SELECT version FROM reference_version WHERE name=?", ("wide",)))[
        0
    ]
    assert vrow["version"] == "v1"


async def test_reference_astral_key_fails_guard_not_insert(store) -> None:
    # 300 code POINTS (< 450, so a naive len() passes it) but 600 UTF-16 code units (> 450, so the
    # NVARCHAR(450) bind would truncate mid-transaction): the guard measures code units and refuses
    # up front — a ValueError with the guard's named text, not a driver truncation error.
    key = "\U0001d11e" * 300  # U+1D11E MUSICAL SYMBOL G CLEF — 2 UTF-16 code units per code point
    assert len(key) == 300 and len(key.encode("utf-16-le")) // 2 == 600
    with pytest.raises(ValueError, match="UTF-16 code units") as exc:
        await store.write_reference_snapshot(name="astral", version="v1", rows={key: "v"})
    assert "refusing the snapshot" in str(exc.value)  # the GUARD's error, not pyodbc's
    assert key not in str(exc.value)  # raw key withheld (PHI)
    # Nothing landed: the guard fired BEFORE the transaction opened.
    rows = await store._fetchall("SELECT name FROM reference_version WHERE name=?", ("astral",))
    assert rows == []


async def test_reference_case_differing_keys_stay_distinct(store) -> None:
    # Binary collation (Latin1_General_100_BIN2) on [key]: under a case-insensitive database default
    # these two externally-sourced keys would raise a PK duplicate MID-transaction — a perpetual
    # per-interval sync failure. With BIN2 they load and read back as two distinct rows.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    rows = {"mrn-abc": "lower", "MRN-ABC": "upper"}
    await store.write_reference_snapshot(name="cased", version="v1", rows=rows)
    assert store.reference_view()["cased"] == rows
    table = await store._fetchall("SELECT [key] FROM reference WHERE name=?", ("cased",))
    assert {r["key"] for r in table} == {"mrn-abc", "MRN-ABC"}  # two distinct rows landed
    reopened = await SqlServerStore.open(load_settings(environ=os.environ).store)
    try:
        assert reopened.reference_view()["cased"] == rows  # distinct through the JOIN read too
    finally:
        await reopened.close()


async def test_reference_keys_differing_by_a_trailing_space_fail_guard(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #4917: keys equal once trailing spaces are stripped are refused BEFORE the snapshot
    transaction, by ordinal only, and the prior snapshot stays live. The control removes the
    guard and shows ``pk_reference`` itself raising the duplicate mid-transaction, so the guard is
    not refusing a case the database would have accepted."""
    import pyodbc

    from messagefoundry.store.sqlserver import SqlServerStore

    await store.write_reference_snapshot(name="padded", version="v1", rows={"ok": "1"})
    twins = {"MRN-1": "a", "MRN-1 ": "b"}
    with pytest.raises(ValueError, match="only by trailing spaces") as exc:
        await store.write_reference_snapshot(name="padded", version="v2", rows=twins)
    assert "keys #0 and #1 differ" in str(exc.value)
    assert "MRN" not in str(exc.value)  # raw keys withheld (PHI)
    assert store.reference_view()["padded"] == {"ok": "1"}
    # A lone key with a trailing space is not a collision and lands as written.
    await store.write_reference_snapshot(name="padded", version="v3", rows={"MRN-2 ": "c"})
    assert store.reference_view()["padded"] == {"MRN-2 ": "c"}

    monkeypatch.setattr(SqlServerStore, "_guard_reference_widths", lambda self, name, rows: None)
    with pytest.raises(pyodbc.IntegrityError):
        await store.write_reference_snapshot(name="padded", version="v4", rows=twins)
    assert store.reference_view()["padded"] == {"MRN-2 ": "c"}


async def test_state_keys_at_the_pair_bound_land_and_one_unit_over_fails(store) -> None:
    """BACKLOG #4917: ``SetState`` admits a namespace plus key of up to 450 UTF-16 code units, which
    is exactly the 900 bytes ``pk_state``'s clustered key holds. Both splits at the bound commit and
    read back. The control hands the store one unit more directly, past ``SetState``, and shows the
    database refusing it, so the bound is the real one and not merely a cautious one."""
    import pyodbc

    from messagefoundry.config.wiring import STATE_KEY_MAX_PAIR_UNITS, STATE_KEY_MAX_UNITS, SetState

    rest = STATE_KEY_MAX_PAIR_UNITS - STATE_KEY_MAX_UNITS
    full = STATE_KEY_MAX_UNITS
    ops = [SetState("n" * full, "k" * rest, 1), SetState("m" * rest, "j" * full, 2)]
    mid, rid = await _ss_seed_routed(store, channel_id="IB", raw=RAW, now=100.0)
    assert await store.transform_handoff(
        routed_id=rid,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB", "b")],
        state_ops=[(op.namespace, op.key, op.value) for op in ops],
        now=100.0,
    )
    stored = await store._fetchall("SELECT namespace, [key] FROM state")
    assert {(r["namespace"], r["key"]) for r in stored} == {(op.namespace, op.key) for op in ops}

    over = ("n" * STATE_KEY_MAX_UNITS, "k" * (rest + 1), 3)  # 451 units, 902 bytes
    mid2, rid2 = await _ss_seed_routed(store, channel_id="IB", raw=RAW, now=200.0)
    with pytest.raises(pyodbc.Error):
        await store.transform_handoff(
            routed_id=rid2,
            message_id=mid2,
            channel_id="IB",
            deliveries=[("OB", "b")],
            state_ops=[over],
            now=200.0,
        )
    after = await store._fetchall("SELECT COUNT(*) AS n FROM state")
    assert int(after[0]["n"]) == len(ops)  # the refused write left nothing behind


async def test_reference_plaintext_migrated_on_keyed_reopen(store) -> None:
    """STORE-1 x ADR 0006: reference rows are NOT "born encrypted" — under a no-key deployment
    IdentityCipher writes plaintext JSON, and the first keyed open's _encrypt_existing_rows reference
    pass encrypts them in place (the no-key -> key transition)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    try:
        # (1) The keyless fixture handle writes plaintext JSON at rest. A NEGATIVE assert, so it must
        # exclude EVERY marker version — a v1-only spelling would pass on an encrypted v2 value.
        await store.write_reference_snapshot(name="codes", version="v1", rows={"MRN": "SECRET999"})
        row = (await store._fetchall("SELECT value FROM reference"))[0]
        assert row["value"] == '"SECRET999"' and not row["value"].startswith(MARKER_PREFIX)

        # (2) Re-open WITH a key: open() runs the _encrypt_existing_rows reference pass and
        # migrates it.
        keyed = await SqlServerStore.open(
            load_settings(environ=os.environ).store, cipher=AesGcmCipher(b"k" * 32)
        )
        try:
            row = (await keyed._fetchall("SELECT value FROM reference"))[0]
            assert row["value"].startswith(MARKER_PREFIX) and "SECRET999" not in row["value"]
            assert keyed.reference_view()["codes"]["MRN"] == "SECRET999"  # decrypts on cache load
        finally:
            await keyed.close()
    finally:
        # Stage (2) leaves rows encrypted under this test's own key — purge them, or the next
        # (keyless) fixture open crashes. (A stage-(1) failure leaves decodable plaintext, and the
        # keyed cleanup open handles that state too — decrypt is a passthrough on plaintext.)
        await _purge_reference_rows(b"k" * 32)


async def test_reference_rows_rotate_on_reencrypt_to_active(store) -> None:
    """Key rotation must rotate reference.value too, or a later retired-key drop silently loses every
    synced snapshot. Self-contained: the fixture's clean slate + only-reference writes make the
    rotation count exactly this snapshot's 2 rows (the == 6 in
    test_reencrypt_to_active_rotates_all_columns_including_state is untouched — that test writes no
    reference rows, and the fixture clears `reference` between tests)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = b"k" * 32, b"K" * 32
    # Entry cleanliness: the exact == 2 below assumes the fixture's clean slate held.
    assert await store._fetchall("SELECT name FROM reference") == []
    try:
        old = await SqlServerStore.open(settings, cipher=AesGcmCipher(k1))
        try:
            await old.write_reference_snapshot(
                name="codes", version="v1", rows={"P1": {"mrn": "M-SECRET-1"}, "P2": "plain"}
            )
        finally:
            await old.close()

        active_cipher = AesGcmCipher(k2, retired_keys=[k1])
        rotated = await SqlServerStore.open(settings, cipher=active_cipher)
        try:
            assert await rotated.reencrypt_to_active() == 2  # exactly the two reference rows
            rows = await rotated._fetchall("SELECT value FROM reference")
            assert len(rows) == 2
            for r in rows:
                # under the ACTIVE key, in the ACTIVE marker format; no plaintext PHI visible
                assert r["value"].startswith(active_cipher.active_marker_prefix)
                assert "M-SECRET-1" not in r["value"]
            assert rotated.reference_view()["codes"]["P1"] == {"mrn": "M-SECRET-1"}  # decrypts
            assert await rotated.reencrypt_to_active() == 0  # idempotent
        finally:
            await rotated.close()

        # Proof the rows were actually rewritten: a handle with ONLY k2 (retired dropped) reads them.
        solo = await SqlServerStore.open(settings, cipher=AesGcmCipher(k2))
        try:
            assert solo.reference_view()["codes"] == {"P1": {"mrn": "M-SECRET-1"}, "P2": "plain"}
        finally:
            await solo.close()
    finally:
        # Rows here sit under k1 or k2 depending on where a failure struck — the cleanup handle
        # carries both, so the purge works from any exit path.
        await _purge_reference_rows(k2, k1)


# --- H1: store-checked leader epoch (fencing token) ---------------------------

# SqlServerCoordinator's lease key: constant, because this store ignores [store].db_schema.
_LEASE_KEY = "mefor_cluster_leader"


async def _seed_lease_epoch(store, lease_key: str, epoch: int) -> None:
    """Upsert the single ``leader_lease`` row to ``epoch`` (the authoritative current leader epoch). The
    cluster coordinator owns this row in production; the test sets it directly to simulate the DB state a
    standby's fresh-acquire bump left behind, so the store's claim guard has something to validate."""
    await store._execute(
        "IF OBJECT_ID(N'leader_lease', N'U') IS NULL"
        " CREATE TABLE leader_lease ("
        " lease_key NVARCHAR(256) NOT NULL PRIMARY KEY, owner NVARCHAR(256) NULL,"
        " lease_expires_at FLOAT NOT NULL,"
        " leader_epoch BIGINT NOT NULL CONSTRAINT DF_leader_lease_epoch DEFAULT 0);"
    )
    await store._execute(
        "MERGE leader_lease WITH (HOLDLOCK) AS t USING (SELECT ? AS lease_key) AS s"
        " ON t.lease_key = s.lease_key"
        " WHEN MATCHED THEN UPDATE SET leader_epoch = ?"
        " WHEN NOT MATCHED THEN INSERT (lease_key, owner, lease_expires_at, leader_epoch)"
        " VALUES (?, 'live', 9e18, ?);",
        (lease_key, epoch, lease_key, epoch),
    )


async def test_stale_epoch_claim_is_rejected_zero_rows(store) -> None:
    # The fence. leader_lease.leader_epoch is 5 (a standby took over + bumped). A superseded ex-leader
    # still believes it holds epoch 3 (held < current) — its FIFO claim must affect 0 rows (None) and
    # leave the head PENDING, untouched.
    lease_key = _LEASE_KEY
    await _seed_lease_epoch(store, lease_key, 5)
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    store.set_leader_epoch(3, lease_key=lease_key)  # ex-leader holds a STALE (older) epoch
    assert await store.claim_next_fifo("OB1", now=200.0) is None  # rejected by the fence
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.PENDING.value  # head untouched, lane intact
    assert outbox[0]["attempts"] == 0


async def test_current_epoch_claim_succeeds(store) -> None:
    # The live leader holds the SAME epoch as the lease row (held == current): its claim passes. Equality
    # is the boundary — held >= current must include equality, else the true leader could never claim.
    lease_key = _LEASE_KEY
    await _seed_lease_epoch(store, lease_key, 5)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    store.set_leader_epoch(5, lease_key=lease_key)
    claimed = await store.claim_next_fifo("OB1", now=200.0)
    assert claimed is not None and claimed.destination_name == "OB1"


async def test_epoch_guard_disabled_when_none_is_byte_identical(store) -> None:
    # set_leader_epoch(None) leaves the claim unfenced — byte-identical to pre-H1 (claims with no lease).
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    store.set_leader_epoch(None)
    assert await store.claim_next_fifo("OB1", now=200.0) is not None


async def test_stale_then_promoted_claim_preserves_fifo_head(store) -> None:
    # FIFO survives the fence: two messages on one lane (N, N+1). A stale ex-leader is rejected (delivers
    # neither); once this node is the current leader it claims the OLDEST first (N), preserving per-lane
    # order across the would-be split-brain.
    lease_key = _LEASE_KEY
    await _seed_lease_epoch(store, lease_key, 5)
    m1 = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "n")], now=100.0)
    m2 = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "n1")], now=101.0
    )
    store.set_leader_epoch(3, lease_key=lease_key)  # stale ex-leader
    assert await store.claim_next_fifo("OB1", now=200.0) is None
    store.set_leader_epoch(5, lease_key=lease_key)  # current leader
    first = await store.claim_next_fifo("OB1", now=201.0)
    assert first is not None and first.message_id == m1  # OLDEST first — FIFO intact
    await store.mark_done(first.id, now=202.0)
    second = await store.claim_next_fifo("OB1", now=203.0)
    assert second is not None and second.message_id == m2


async def test_pooled_claim_fenced_ex_leader_claims_zero_across_all_lanes(store) -> None:
    # ADR 0066 §8 row 7 (H1 pooled): the epoch guard rides the pooled claim's probe AND UPDATE, so a
    # superseded ex-leader's claim_fifo_heads matches 0 rows across ALL requested lanes in one shot —
    # and leaves every head PENDING with attempts untouched (the probe locked nothing).
    lease_key = _LEASE_KEY
    await _seed_lease_epoch(store, lease_key, 5)
    m1 = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB_PF1", "p")], now=100.0
    )
    m2 = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB_PF2", "p")], now=100.0
    )
    store.set_leader_epoch(3, lease_key=lease_key)  # ex-leader holds a STALE (older) epoch
    res = await store.claim_fifo_heads(Stage.OUTBOUND.value, ["OB_PF1", "OB_PF2"], now=200.0)
    assert res.by_lane == {} and res.rearm == frozenset()  # fenced: 0 rows, EMPTY-all
    for mid in (m1, m2):
        outbox = await store.outbox_for(mid)
        assert outbox[0]["status"] == OutboxStatus.PENDING.value
        assert outbox[0]["attempts"] == 0  # untouched — no claim, no increment
    store.set_leader_epoch(5, lease_key=lease_key)  # the current leader claims normally
    res2 = await _claim_until(store, Stage.OUTBOUND.value, ["OB_PF1", "OB_PF2"], now=201.0)
    assert set(res2.by_lane) == {"OB_PF1", "OB_PF2"}


async def test_require_rcsi_for_pooled_passes_on_healthy_db(store) -> None:
    # _ensure_database_options force-enabled RCSI at open (the CI container permits the ALTER), so
    # the pooled hard-verify passes; on a locked-down DB it raises with the DBA remediation text.
    await store.require_rcsi_for_pooled()


# --- H2: outbound idempotency ledger parity (gated) --------------------------------------------


async def _ss_ledger(store) -> list[dict]:
    return await store._fetchall("SELECT * FROM delivered_keys ORDER BY delivery_seq")


async def test_mark_done_writes_one_ledger_row_ss(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1")], control_id="MSG1", now=100.0
    )
    item = await store.claim_next_fifo("OB1", now=200.0)
    assert item is not None
    await store.mark_done(item.id, now=300.0)
    rows = await _ss_ledger(store)
    assert len(rows) == 1
    assert rows[0]["outbox_id"] == item.id and rows[0]["delivery_seq"] == 1
    assert "p1" not in str(rows[0].values()) and "MSH" not in str(rows[0].values())
    assert len(rows[0]["delivery_key"]) == 64
    assert mid


async def test_two_messages_sharing_a_control_id_each_get_a_ledger_row_ss(store) -> None:
    # vault BACKLOG #2768: both messages compute delivery_seq=1 (the count is per message id), so a key
    # that hashed the control id in place of the message id made the second ledger insert a no-op.
    mids = [
        await store.enqueue_message(
            channel_id="IB", raw=RAW, deliveries=[("OB1", f"p{i}")], control_id="MSG1", now=100.0
        )
        for i in range(2)
    ]
    for t in (200.0, 201.0):
        item = await store.claim_next_fifo("OB1", now=t)
        assert item is not None
        await store.mark_done(item.id, now=t + 50.0)
    rows = await _ss_ledger(store)
    assert sorted(r["message_id"] for r in rows) == sorted(mids)
    assert [r["delivery_seq"] for r in rows] == [1, 1]
    assert rows[0]["delivery_key"] != rows[1]["delivery_key"]


async def test_a_seq_gap_does_not_collide_two_rows_of_one_message_ss(store) -> None:
    # Mirrors the SQLite test: dropping one row's ledger entry (built directly, not via replay) makes
    # its re-delivery recompute the sibling's seq; the outbox id in the key keeps the two keys apart.
    await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1"), ("OB1", "p2")], now=100.0
    )
    first = await store.claim_next_fifo("OB1", now=200.0)
    assert first is not None
    await store.mark_done(first.id, now=250.0)
    second = await store.claim_next_fifo("OB1", now=260.0)
    assert second is not None
    await store.mark_done(second.id, now=270.0)
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("DELETE FROM delivered_keys WHERE outbox_id=?", (first.id,))
        await cur.execute(
            "UPDATE queue SET status=? WHERE id=?", (OutboxStatus.PENDING.value, first.id)
        )
        await conn.commit()
    again = await store.claim_next_fifo("OB1", now=400.0)
    assert again is not None and again.id == first.id
    await store.mark_done(again.id, now=450.0)
    rows = await _ss_ledger(store)
    assert sorted(r["outbox_id"] for r in rows) == sorted([first.id, second.id])
    assert len({r["delivery_key"] for r in rows}) == 2


async def test_claim_skips_already_delivered_head_no_resend_ss(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1")], now=100.0
    )
    item = await store.claim_next_fifo("OB1", now=200.0)
    assert item is not None
    await store.mark_done(item.id, now=300.0)
    assert len(await _ss_ledger(store)) == 1
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute(
            "UPDATE queue SET status=? WHERE id=?", (OutboxStatus.PENDING.value, item.id)
        )
        await conn.commit()
    assert await store.claim_next_fifo("OB1", now=400.0) is None  # dup head completed in place
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.DONE.value
    assert len(await _ss_ledger(store)) == 1
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_crash_re_run_mark_done_is_idempotent_ss(store) -> None:
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p1")], now=100.0)
    item = await store.claim_next_fifo("OB1", now=200.0)
    assert item is not None
    await store.mark_done(item.id, now=300.0)
    await store.mark_done(item.id, now=301.0)  # re-run after crash → no duplicate ledger row
    assert len(await _ss_ledger(store)) == 1


async def test_replay_resend_not_deduped_ss(store) -> None:
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p1")], now=100.0
    )
    item = await store.claim_next_fifo("OB1", now=200.0)
    assert item is not None
    await store.mark_done(item.id, now=300.0)
    assert len(await _ss_ledger(store)) == 1
    # re-send drops the ledger entry
    assert await store.replay(mid, now=400.0, audit=no_operator_audit) == 1
    assert await _ss_ledger(store) == []
    again = await store.claim_next_fifo("OB1", now=500.0)
    assert again is not None and again.id == item.id  # claimed normally, NOT deduped
    await store.mark_done(again.id, now=600.0)
    assert len(await _ss_ledger(store)) == 1


# --- pass-through (PT) re-ingress parity (mirrors tests/test_passthrough.py, ADR 0013) ---
#
# The atomic PT branch inside transform_handoff (a Send into an internal PT inbound re-ingresses the
# body as a new INGRESS child + stamps the parent's terminal marker) is implemented at full SQLite
# parity here (supports_pt_reingress=True). These drive the real staged flow (enqueue_ingress →
# route_handoff → transform_handoff) to land an INFLIGHT routed row, then exercise the PT branch.


async def _ss_seed_routed(
    store,
    *,
    channel_id: str = "IB_REAL",
    raw: str = "MSH|payload",
    metadata: str | None = None,
    now: float = 100.0,
):
    """A message at the ROUTED stage with a single INFLIGHT routed row (as the transform worker would
    have claimed it), ready for a transform_handoff. Returns (message_id, routed_id)."""
    mid = await store.enqueue_ingress(channel_id=channel_id, raw=raw, metadata=metadata, now=now)
    ing = await store.claim_next_fifo(channel_id, stage=Stage.INGRESS.value, now=now)
    assert ing is not None
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id=channel_id,
        handlers=[("h1", raw)],
        disposition=MessageStatus.ROUTED,
        now=now,
    )
    rtd = await store.claim_next_fifo(channel_id, stage=Stage.ROUTED.value, now=now)
    assert rtd is not None
    return mid, rtd.id


async def test_pt_handoff_produces_child_and_parent_processed_ss(store) -> None:
    import json

    parent, routed = await _ss_seed_routed(store, now=100.0)
    ok = await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        now=110.0,
    )
    assert ok is True
    # Parent: PROCESSED (a done PT marker row, no in-flight rows) — NOT FILTERED.
    pmsg = await store.get_message(parent)
    assert pmsg is not None and pmsg["status"] == MessageStatus.PROCESSED.value
    # Child: a distinct message on the PT channel, RECEIVED, correlated, with a pending INGRESS row.
    msgs = await store.list_messages(channel_id="PT_NEXT", allowed_channels=None)
    assert len(msgs) == 1
    child = msgs[0]
    assert child["id"] != parent
    assert child["status"] == MessageStatus.RECEIVED.value
    assert child["source_type"] == "passthrough"
    full = await store.get_message(child["id"])
    assert full is not None and full["raw"] == "MSH|child"
    meta = json.loads(full["metadata"])
    assert meta["correlation_id"] == parent
    assert meta["correlation_root_id"] == parent
    assert meta["correlation_depth"] == 1
    assert meta["passthrough_from"] == parent
    depth, _ = await store.pending_depth("PT_NEXT", stage=Stage.INGRESS.value)
    assert depth == 1


async def test_pt_child_id_is_content_addressed_ss(store) -> None:
    parent, routed = await _ss_seed_routed(store, now=100.0)
    await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        now=110.0,
    )
    from messagefoundry.store.store import MessageStore

    expected = MessageStore._passthrough_message_id(routed, "PT_NEXT", "MSH|child")
    assert (await store.list_messages(channel_id="PT_NEXT", allowed_channels=None))[0][
        "id"
    ] == expected


async def test_pt_plus_outbound_in_one_handler_ss(store) -> None:
    parent, routed = await _ss_seed_routed(store, now=100.0)
    ok = await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[("OB_REAL", "MSH|out")],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        now=110.0,
    )
    assert ok is True
    # The real outbound row is pending → parent not yet finalized (stays ROUTED until delivery).
    depth_out, _ = await store.pending_depth("OB_REAL", stage=Stage.OUTBOUND.value)
    assert depth_out == 1
    assert (await store.get_message(parent))["status"] == MessageStatus.ROUTED.value
    # The PT child exists independently.
    assert len(await store.list_messages(channel_id="PT_NEXT", allowed_channels=None)) == 1


async def test_pt_handoff_idempotent_rerun_ss(store) -> None:
    parent, routed = await _ss_seed_routed(store, now=100.0)
    assert await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        now=110.0,
    )
    # Routed row is gone → second call is a no-op (False), writes nothing.
    assert (
        await store.transform_handoff(
            routed_id=routed,
            message_id=parent,
            channel_id="IB_REAL",
            deliveries=[],
            pt_deliveries=[("PT_NEXT", "MSH|child")],
            now=120.0,
        )
        is False
    )
    assert len(await store.list_messages(channel_id="PT_NEXT", allowed_channels=None)) == 1


async def test_pt_depth_cap_drops_child_and_errors_parent_ss(store) -> None:
    import json

    cap = 3
    parent, routed = await _ss_seed_routed(
        store,
        metadata=json.dumps({"correlation_depth": cap, "correlation_root_id": "root-1"}),
        now=100.0,
    )
    ok = await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        correlation_depth_cap=cap,
        now=110.0,
    )
    assert ok is True
    # No child produced; parent finalizes ERROR (the dead PT marker row).
    assert await store.list_messages(channel_id="PT_NEXT", allowed_channels=None) == []
    pmsg = await store.get_message(parent)
    assert pmsg is not None and pmsg["status"] == MessageStatus.ERROR.value


async def test_pt_correlation_root_propagates_ss(store) -> None:
    import json

    parent, routed = await _ss_seed_routed(
        store,
        metadata=json.dumps(
            {"correlation_depth": 2, "correlation_root_id": "ROOT", "correlation_id": "mid-prev"}
        ),
        now=100.0,
    )
    await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        now=110.0,
    )
    child_id = (await store.list_messages(channel_id="PT_NEXT", allowed_channels=None))[0]["id"]
    full = await store.get_message(child_id)
    assert full is not None
    meta = json.loads(full["metadata"])
    assert meta["correlation_root_id"] == "ROOT"
    assert meta["correlation_depth"] == 3
    assert meta["correlation_id"] == parent


async def test_pt_no_pt_is_byte_identical_ss(store) -> None:
    # Regression: empty pt_deliveries leaves the pre-feature path unchanged (normal FILTERED collapse).
    parent, routed = await _ss_seed_routed(store, now=100.0)
    assert await store.transform_handoff(
        routed_id=routed, message_id=parent, channel_id="IB_REAL", deliveries=[], now=110.0
    )
    pmsg = await store.get_message(parent)
    assert pmsg is not None and pmsg["status"] == MessageStatus.FILTERED.value


async def test_supports_pt_reingress_true_ss(store) -> None:
    assert store.supports_pt_reingress is True


# BACKLOG #1580: a PT completion marker stays out of replay, bulk dead replay and resend. Mirrors
# tests/test_passthrough.py. This fixture is keyless, where the #1560 erased-body predicate already
# skipped the marker's literal '' body, so the stamp and the resend source read are the arms that fail
# without the fix here; tests/test_replay_erased_body_scope.py pins the SQL on every backend.


async def _ss_pt_parent(store, *, outbound: bool, depth_capped: bool = False) -> str:
    metadata = json.dumps({"correlation_depth": 3}) if depth_capped else None
    parent, routed = await _ss_seed_routed(store, metadata=metadata, now=100.0)
    assert await store.transform_handoff(
        routed_id=routed,
        message_id=parent,
        channel_id="IB_REAL",
        deliveries=[("OB_REAL", "MSH|out")] if outbound else [],
        pt_deliveries=[("PT_NEXT", "MSH|child")],
        correlation_depth_cap=3,
        now=110.0,
    )
    return parent


async def _ss_deliver(store, *, now: float) -> int:
    items = await store.claim_ready(now=now, stage=Stage.OUTBOUND.value, destination_name="OB_REAL")
    for item in items:
        await store.mark_done(item.id, now=now)
    return len(items)


async def test_pt_marker_is_stamped_and_a_mixed_replay_ends_processed_ss(store) -> None:
    from messagefoundry.store.store import PASSTHROUGH_MARKER_HANDLER

    parent = await _ss_pt_parent(store, outbound=True)
    rows = {r["destination_name"]: r for r in await store.outbox_for(parent)}
    assert rows["PT_NEXT"]["handler_name"] == PASSTHROUGH_MARKER_HANDLER
    assert rows["OB_REAL"]["handler_name"] is None
    assert await _ss_deliver(store, now=120.0) == 1
    assert (await store.get_message(parent))["status"] == MessageStatus.PROCESSED.value

    # the real delivery only
    assert await store.replay(parent, now=200.0, audit=no_operator_audit) == 1
    assert await _ss_deliver(store, now=210.0) == 1
    assert (await store.get_message(parent))["status"] == MessageStatus.PROCESSED.value
    assert await store.dead_letter_missing_destinations({"OB_REAL"}, now=300.0) == 0
    assert (await store.get_message(parent))["status"] == MessageStatus.PROCESSED.value


async def test_pt_marker_is_never_a_resend_source_ss(store) -> None:
    from messagefoundry.store.store import ResendSourceNotFound

    parent = await _ss_pt_parent(store, outbound=True)
    assert await _ss_deliver(store, now=120.0) == 1
    outcome = await store.resend_to(
        message_id=parent,
        to="OB_STANDBY",
        idempotency_key=uuid4().hex,
        now=200.0,
        audit=no_operator_audit,
    )
    assert outcome.status == "resent" and outcome.from_destination == "OB_REAL"

    alone = await _ss_pt_parent(store, outbound=False)
    with pytest.raises(ResendSourceNotFound):
        await store.resend_to(
            message_id=alone,
            to="OB_STANDBY",
            idempotency_key=uuid4().hex,
            now=300.0,
            audit=no_operator_audit,
        )


async def test_pt_depth_capped_marker_stays_out_of_bulk_dead_replay_ss(store) -> None:
    capped = await _ss_pt_parent(store, outbound=False, depth_capped=True)
    assert (await store.get_message(capped))["status"] == MessageStatus.ERROR.value
    assert await store.replay_dead(now=200.0, audit=no_operator_audit) == 0
    assert (await store.get_message(capped))["status"] == MessageStatus.ERROR.value


# --- ADR 0064: schema-init fast-path -------------------------------------------


async def test_schema_fastpath_skips_and_reruns(store) -> None:
    """The ``schema_meta`` marker skips the DDL batch on a current DB; a missing marker (a pre-marker
    upgrade) or a stale hash (a future DDL edit) forces one full idempotent run that restores it."""
    assert await store._ensure_schema() is False  # marker current after open → skipped
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("DELETE FROM schema_meta")
        await conn.commit()
        await cur.close()
    assert await store._ensure_schema() is True  # pre-marker DB → full run, marker rewritten
    assert await store._ensure_schema() is False
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("UPDATE schema_meta SET schema_hash='stale' WHERE id=1")
        await conn.commit()
        await cur.close()
    assert await store._ensure_schema() is True  # hash mismatch (a DDL edit) → full run


async def test_mark_failed_returns_reschedule_time(store) -> None:
    """WS-C: the runner arms the per-lane retry wake on the ``retry_at`` mark_failed returns:
    the epoch time when rescheduled, and a missing row writes nothing (parity with SQLite)."""
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    item = (await store.claim_ready(now=200.0))[0]
    next_at = (await store.mark_failed(item.id, "transient", RetryPolicy(), now=1000.0)).retry_at
    assert next_at == 1005.0  # attempts=1 → backoff 5.0 * 2**0
    assert (await store.mark_failed("no-such-row", "x", RetryPolicy(), now=1000.0)) == FailOutcome()


async def test_mark_failed_and_mark_batch_failed_say_what_they_did(store) -> None:
    """Vault BACKLOG #3211 on this backend: each call returns a FailOutcome read inside its write."""
    from tests._fail_outcome_contract import assert_fail_outcomes

    await assert_fail_outcomes(store)


# --- #149 Phase 4: streaming attachment substrate parity (ADR 0105) ------------------------------
# Mirrors tests/test_attachment_substrate.py (the SQLite reference) against a real SQL Server: the
# verbatim chunked round-trip, per-chunk seal at rest, content-address dedup, refcount incref/decref +
# GC, the two-object ingress commit + rollback on a missing ref, the retention decref + join-DELETE
# (idempotent, no shared-attachment underflow), the dead-row keeps/releases split (either purge order),
# fan-out single decref, the below-threshold byte-identical path, and the key-rotation re-seal.

import hashlib as _hashlib  # noqa: E402 - local to the attachment block, mirrors the SQLite suite

_A_CHUNKS = ["QUJDRA==part0::", "RUZHSA==part1::", "SUpLTA==part2::"]
_A_DOC = "".join(_A_CHUNKS)
_A_REF = _hashlib.sha256(_A_DOC.encode("utf-8")).hexdigest()
DAY = 86_400.0


async def _a_read(s, ref: str) -> list[str]:
    return [c async for c in s.read_attachment(ref)]


async def _a_refcount(s, ref: str) -> int | None:
    row = await s._fetchone("SELECT refcount FROM attachment WHERE id=?", (ref,))
    return None if row is None else int(row["refcount"])


async def _a_chunks(s, ref: str) -> int:
    row = await s._fetchone(
        "SELECT COUNT(*) AS n FROM attachment_chunk WHERE attachment_id=?", (ref,)
    )
    return int(row["n"])


async def _a_joins(s, mid: str) -> int:
    row = await s._fetchone(
        "SELECT COUNT(*) AS n FROM message_attachment WHERE message_id=?", (mid,)
    )
    return int(row["n"])


async def _a_row_payload(s, oid: str) -> str:
    row = await s._fetchone("SELECT payload FROM queue WHERE id=?", (oid,))
    return str(row["payload"])


async def _a_detach_and_settle(s, *, now: float, ref: str) -> str:
    """Ingest a detached-attachment message and consume its ingress row (handoff, no deliveries) so it
    has no pending/inflight row and is retention-eligible when now < the purge cutoff."""
    mid = await s.enqueue_ingress(channel_id="IB", raw="MSH|skel", attachment_refs=[ref], now=now)
    item = await s.claim_next_fifo("IB", stage=Stage.INGRESS.value)
    assert item is not None
    await s.handoff(
        ingress_id=item.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        disposition=MessageStatus.FILTERED,
        now=now,
    )
    return mid


async def _a_dead_deliver(s, *, now: float, ref: str, dest: str = "OB_D") -> tuple[str, str]:
    """Ingest a detached message, route it to ONE outbound, then dead-letter that row — leaving a single
    DEAD, still-replayable outbound row that HOLDS the attachment (its payload is kept)."""
    mid = await s.enqueue_ingress(channel_id="IB", raw="MSH|skel", attachment_refs=[ref], now=now)
    item = await s.claim_next_fifo("IB", stage=Stage.INGRESS.value)
    assert item is not None
    await s.handoff(
        ingress_id=item.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[(dest, "MSH|dead|mfdoc:v1:ref:doc")],
        disposition=MessageStatus.ROUTED,
        now=now,
    )
    [row] = await s.outbox_for(mid)
    await s.claim_ready(now=now)
    await s.dead_letter_now(row["id"], "permanent reject (AR)", now=now)
    return mid, row["id"]


async def test_attachment_put_read_roundtrip_verbatim(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    assert ref == _A_REF  # content-addressed by the sha256 of the verbatim concatenated plaintext
    assert await _a_chunks(store, ref) == len(_A_CHUNKS)
    assert await _a_read(store, ref) == _A_CHUNKS  # exact slices back — reconstructs byte-for-byte
    assert "".join(await _a_read(store, ref)) == _A_DOC
    assert await _a_refcount(store, ref) == 0  # fresh: refcount 0 until increffed


async def test_attachment_read_missing_raises(store) -> None:
    with pytest.raises(KeyError):
        await _a_read(store, _A_REF)


async def test_attachment_dedups_identical_content(store) -> None:
    r1 = await store.put_attachment(_A_CHUNKS, "application/pdf")
    r2 = await store.put_attachment(_A_CHUNKS, "application/pdf")
    assert r1 == r2 == _A_REF
    assert await _a_chunks(store, r1) == len(_A_CHUNKS)  # one physical copy, not two
    row = await store._fetchone("SELECT COUNT(*) AS n FROM attachment WHERE id=?", (r1,))
    assert int(row["n"]) == 1
    other = await store.put_attachment(["totally different"], "text/plain")
    assert other != r1


async def test_attachment_incref_decref_gc_at_zero(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    await store.attachment_incref(ref)
    await store.attachment_incref(ref)
    assert await _a_refcount(store, ref) == 2
    await store.attachment_decref(ref)
    assert await _a_refcount(store, ref) == 1
    assert await _a_read(store, ref) == _A_CHUNKS
    await store.attachment_decref(ref)  # last decref GCs header + chunks
    assert await _a_refcount(store, ref) is None
    assert await _a_chunks(store, ref) == 0
    with pytest.raises(KeyError):
        await _a_read(store, ref)
    await store.attachment_decref(ref)  # double-decref past zero is a tolerant no-op


async def test_attachment_incref_missing_raises(store) -> None:
    with pytest.raises(KeyError):
        await store.attachment_incref("f" * 64)


async def test_attachment_startup_sweep_reclaims_orphans_and_incomplete(store) -> None:
    zero_ref = await store.put_attachment(_A_CHUNKS, "application/pdf")  # refcount-0
    orphan_id = "a" * 64  # header-less chunk (incomplete write)
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute(
            "INSERT INTO attachment_chunk (attachment_id, seq, ciphertext) VALUES (?,?,?)",
            (orphan_id, 0, store._cipher.encrypt("orphaned pdf bytes")),
        )
        await conn.commit()
        await cur.close()
    live_ref = await store.put_attachment(["a live document"], "text/plain")
    await store.attachment_incref(live_ref)

    assert await store.sweep_orphan_attachments() == 2  # refcount-0 header + header-less group
    assert await _a_refcount(store, zero_ref) is None
    assert await _a_chunks(store, zero_ref) == 0
    assert await _a_chunks(store, orphan_id) == 0
    assert await _a_refcount(store, live_ref) == 1  # live attachment survives
    assert "".join(await _a_read(store, live_ref)) == "a live document"
    assert await store.sweep_orphan_attachments() == 0  # idempotent


async def test_attachment_aged_sweep_keeps_a_fresh_refcount_0_attachment(store) -> None:
    """BACKLOG #5615: ``older_than`` keeps a fresh refcount-0 attachment, a sibling's mid-ingest put
    on a shared store, and reclaims an older one."""
    fresh = await store.put_attachment(["a sibling's mid-ingest document"], "text/plain")
    old = await store.put_attachment(["an orphan from an old crash"], "text/plain")
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        await cur.execute("UPDATE attachment SET created_at=? WHERE id=?", (1000.0, old))
        await conn.commit()
        await cur.close()
    assert await store.sweep_orphan_attachments(older_than=2000.0) == 1
    assert await _a_refcount(store, old) is None
    assert await _a_chunks(store, old) == 0
    assert await _a_refcount(store, fresh) == 0
    assert await store.sweep_orphan_attachments() == 1


# =====================================================================================================
# BACKLOG #5696: the startup sweep's key-range locks, measured live. The sweep deletes each
# header-less chunk group under a HOLDLOCK probe of its own header key. Under key-range locking a
# probe of a MISSING key also locks the next key and the gap before it, so a sibling engine shard's
# put into that gap, or incref of that next header, waits for the probe's commit. The tests below
# measure that wait on the leg's server and print it with a stable prefix, so the numbers can be
# read from the CI log (grep RANGELOCK-5696). Synthetic ids and ciphertext only; nothing decrypts.
# =====================================================================================================

# The second session's lock wait, bounded so a held lock fails its statement with 1222 rather than
# hanging the leg past pytest's per-test timeout.
_RANGELOCK_SHORT_MS = 2000
_RANGELOCK_LONG_MS = 15000
_RANGELOCK_LOGIN_S = 10
# Ids under one prefix that sorts after every hex content address the suite writes. Each test
# adds its own letter after it, later in the file sorting later, so no earlier test's key, or the
# ghost record its fixture's DELETE leaves, can sit in the gaps a later test measures.
_RL = "r5696-"


def _rangelock_print(capsys: Any, line: str) -> None:
    # capsys.disabled() writes past pytest's capture, so the line reaches the CI log whether the
    # test passes, fails or xfails. The store suite step runs without -n, so no worker eats it.
    with capsys.disabled():
        print(f"RANGELOCK-5696: {line}", flush=True)


class _ProbeSeamCursor:
    """Forwards to the store's cursor. Awaits ``before`` ahead of each HOLDLOCK header probe the
    sweep runs, and ``after`` once that probe's rows are fetched, which is before the sweep can
    commit it. Test-only: the seam is a monkeypatch of the store's ``_cursor``, not product config."""

    def __init__(
        self,
        cur: Any,
        before: Callable[[], Awaitable[None]],
        after: Callable[[], Awaitable[None]],
    ) -> None:
        self._cur = cur
        self._before = before
        self._after = after
        self._probed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cur, name)

    async def execute(self, sql: str, *args: Any) -> Any:
        self._probed = "FROM attachment WITH (HOLDLOCK)" in sql
        if self._probed:
            await self._before()
        return await self._cur.execute(sql, *args)

    async def fetchall(self) -> Any:
        rows = await self._cur.fetchall()
        if self._probed:
            self._probed = False
            await self._after()
        return rows


def _seam_at_probe(
    store: Any,
    monkeypatch: pytest.MonkeyPatch,
    probe: int,
    reached: asyncio.Event,
    release: asyncio.Event | None,
    *,
    after: bool = False,
) -> None:
    """Set ``reached`` just before the sweep's ``probe``-th header probe (1-based), or with
    ``after`` just after that probe's rows are fetched, and hold the sweep there until ``release``
    is set, if one is given. Before probe 2 the sweep is between groups, so a lock still held
    there outlives its group; after probe 1, its own group's locks are held by design."""
    original = store._cursor
    seen = 0

    async def _stop() -> None:
        reached.set()
        if release is not None:
            await release.wait()

    async def _before() -> None:
        nonlocal seen
        seen += 1
        if seen == probe and not after:
            await _stop()

    async def _after() -> None:
        if seen == probe and after:
            await _stop()

    @contextlib.asynccontextmanager
    async def _cursor(conn: Any) -> AsyncIterator[Any]:
        async with original(conn) as cur:
            yield _ProbeSeamCursor(cur, _before, _after)

    monkeypatch.setattr(store, "_cursor", _cursor)


def _rangelock_session(store: Any, lock_timeout_ms: int) -> Any:
    """A second session on the same database, standing in for a sibling engine shard: autocommit,
    as each of an engine shard's increfs and puts commits on its own, with a bounded lock wait."""
    import pyodbc

    from messagefoundry.store.sqlserver import connection_string

    conn = pyodbc.connect(
        connection_string(store._settings), autocommit=True, timeout=_RANGELOCK_LOGIN_S
    )
    conn.timeout = lock_timeout_ms // 1000 + 5  # a query bound past the lock bound, never under it
    cur = conn.cursor()
    cur.execute(f"SET LOCK_TIMEOUT {int(lock_timeout_ms)}")
    cur.close()
    return conn


def _rangelock_timed(conn: Any, sql: str, params: tuple[object, ...]) -> tuple[float, bool]:
    """Run one statement on ``conn``; return (seconds waited, whether it hit the lock timeout)."""
    import pyodbc

    cur = conn.cursor()
    start = time.perf_counter()
    try:
        cur.execute(sql, params)
        blocked = False
    except pyodbc.Error as exc:
        if "1222" not in str(exc):  # 1222: lock request time out period exceeded
            raise
        blocked = True
    finally:
        cur.close()
    return time.perf_counter() - start, blocked


def _rangelock_seed(
    store: Any, headers: list[tuple[str, int]], chunk_groups: list[tuple[str, int]]
) -> None:
    """Insert ``(id, refcount)`` headers and ``(attachment_id, n_chunks)`` chunk groups directly.
    Blocking: call it through ``asyncio.to_thread``."""
    conn = _rangelock_session(store, _RANGELOCK_LONG_MS)
    try:
        cur = conn.cursor()
        cur.fast_executemany = True
        if headers:
            cur.executemany(
                "INSERT INTO attachment (id, content_type, total_bytes, refcount, created_at)"
                " VALUES (?,?,?,?,?)",
                [(ref, "text/plain", 1, refcount, 1000.0) for ref, refcount in headers],
            )
        rows = [(ref, seq, "synthetic") for ref, n in chunk_groups for seq in range(n)]
        if rows:
            cur.executemany(
                "INSERT INTO attachment_chunk (attachment_id, seq, ciphertext) VALUES (?,?,?)",
                rows,
            )
        cur.close()
    finally:
        conn.close()


async def _rangelock_rcsi(store: Any) -> bool:
    row = await store._fetchone(
        "SELECT is_read_committed_snapshot_on AS on_ FROM sys.databases WHERE name = DB_NAME()"
    )
    return row is not None and bool(row["on_"])


async def _finish(sweep: asyncio.Task[int]) -> None:
    """Cancel a sweep task a failed test left running, and wait for it to unwind, so it does not
    still hold a pooled connection while the fixture closes the store. The sweep's own
    cancellation or error is swallowed here; a cancellation of this test's task is not."""
    if not sweep.done():
        sweep.cancel()
    try:
        await asyncio.wait_for(sweep, timeout=5)
    except asyncio.CancelledError:
        current = asyncio.current_task()
        if current is not None and current.cancelling():
            raise
    except Exception:  # noqa: S110 - the test's own failure is already propagating
        pass


_UPDATE_INCREF = "UPDATE attachment SET refcount = refcount + 1 OUTPUT inserted.id WHERE id=?"
_INSERT_HEADER = (
    "INSERT INTO attachment (id, content_type, total_bytes, refcount, created_at)"
    " VALUES (?,?,?,?,?)"
)


async def _sibling_waits_at_a_paused_probe(
    store: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any, *, tag: str, after: bool
) -> tuple[bool, bool]:
    """Seed two header-less groups around a live header, under ids prefixed with ``tag``; pause
    the sweep (before probe 2, or with ``after`` right after probe 1's rows); and from a second
    session insert a header into the gap probe 1 covers and incref the next header. Prints both
    waits; returns whether each hit the lock timeout. The sweep is then released and must reclaim
    both groups."""
    rcsi = await _rangelock_rcsi(store)
    _rangelock_print(capsys, f"rcsi={'on' if rcsi else 'off'}")
    # The store refuses to open with RCSI off (BACKLOG #1628), so this is the mode it runs in.
    assert rcsi
    pre = f"{_RL}{tag}-"
    first, second = f"{pre}a1", f"{pre}d"  # header-less chunk groups, probed in this order
    gap, nxt = f"{pre}b", f"{pre}c"  # gap lies between first and nxt; nxt is the next header key
    await asyncio.to_thread(_rangelock_seed, store, [(nxt, 1)], [(first, 2), (second, 2)])

    reached, release = asyncio.Event(), asyncio.Event()
    _seam_at_probe(store, monkeypatch, 1 if after else 2, reached, release, after=after)
    sweep = asyncio.create_task(store.sweep_orphan_attachments())
    sibling = None
    try:
        await asyncio.wait_for(reached.wait(), timeout=10)
        sibling = await asyncio.to_thread(_rangelock_session, store, _RANGELOCK_SHORT_MS)
        put_wait, put_blocked = await asyncio.to_thread(
            _rangelock_timed, sibling, _INSERT_HEADER, (gap, "text/plain", 1, 1, 1000.0)
        )
        incref_wait, incref_blocked = await asyncio.to_thread(
            _rangelock_timed, sibling, _UPDATE_INCREF, (nxt,)
        )
        release.set()
        reclaimed = await asyncio.wait_for(sweep, timeout=15)
    finally:
        release.set()
        await _finish(sweep)
        if sibling is not None:
            await asyncio.to_thread(sibling.close)
    where = "after-probe-1-before-its-commit" if after else "between-groups-before-probe-2"
    _rangelock_print(
        capsys,
        f"paused={where} lock_timeout_ms={_RANGELOCK_SHORT_MS}"
        f" put_into_gap_s={put_wait:.3f} put_blocked={put_blocked}"
        f" incref_next_header_s={incref_wait:.3f} incref_blocked={incref_blocked}",
    )
    assert reclaimed == 2
    assert await _a_chunks(store, first) == 0
    assert await _a_chunks(store, second) == 0
    assert await _a_refcount(store, nxt) == (1 if incref_blocked else 2)
    assert await _a_refcount(store, gap) == (None if put_blocked else 1)
    return put_blocked, incref_blocked


async def test_the_sweep_does_not_hold_a_probe_range_lock_against_a_sibling(
    store, monkeypatch, capsys
) -> None:
    """BACKLOG #5696. Pause the sweep between its first and second probe (the first of a missing
    header key), then from a second session insert a header into the gap the first probe covered
    and incref the next header. The hold on PR 3461 asks that neither wait for the sweep: both
    must finish inside the second session's lock timeout while the sweep is still paused."""
    put_blocked, incref_blocked = await _sibling_waits_at_a_paused_probe(
        store, monkeypatch, capsys, tag="g", after=False
    )
    assert not put_blocked, "a put into the probed gap waited for the sweep"
    assert not incref_blocked, "an incref of the next header waited for the sweep"


async def test_a_probe_range_lock_is_held_until_its_group_commits(
    store, monkeypatch, capsys
) -> None:
    """The control for the test above: pause right after the first probe's rows, before its
    group commits, and the same two statements must hit the lock timeout. This shows the seam,
    the second session and the 1222 check detect a range lock that is held, so the test above
    cannot pass on an instrument that sees none."""
    put_blocked, incref_blocked = await _sibling_waits_at_a_paused_probe(
        store, monkeypatch, capsys, tag="h", after=True
    )
    assert put_blocked, "a put into the gap of an uncommitted probe did not wait"
    assert incref_blocked, "an incref of the next header of an uncommitted probe did not wait"


async def test_the_sweep_of_a_few_hundred_orphans_is_timed_with_a_sibling_incref(
    store, monkeypatch, capsys
) -> None:
    """BACKLOG #5696, the measurement only: time a sweep of 300 orphans (150 refcount-0
    attachments and 150 header-less groups, three chunks each), and how long a sibling's incref
    of the header just after the first probed key waits. The sweep is held before probe 2 while
    the sibling logs in and sends the incref, then released ``held`` seconds later, so the incref
    is known to be in flight while the rest of the sweep runs. On a sweep that holds its range
    locks to one commit, the incref waits for about ``held`` plus the rest of the sweep; that
    wait, set against command_timeout, is what the hold asks for. Asserts only what the sweep
    reclaims. The bounds below sum to under the leg's 60 s per-test timeout, seeding included."""
    count = 300
    orphans = [f"{_RL}o-{i:04d}" for i in range(count)]
    # Sorts just after orphans[0], a header-less group, so it is probe 1's next key.
    live = f"{_RL}o-0000-live"
    zero = orphans[1::2]  # refcount-0 headers; the even ones, orphans[0] included, are header-less
    await asyncio.to_thread(
        _rangelock_seed,
        store,
        [(live, 1), *((ref, 0) for ref in zero)],
        [(live, 3), *((ref, 3) for ref in orphans)],
    )

    held = 0.25
    started, release = asyncio.Event(), asyncio.Event()
    _seam_at_probe(store, monkeypatch, 2, started, release)
    begun = time.perf_counter()
    sweep = asyncio.create_task(store.sweep_orphan_attachments())
    sibling = None
    incref: asyncio.Future[tuple[float, bool]] | None = None
    try:
        await asyncio.wait_for(started.wait(), timeout=8)
        paused = time.perf_counter()
        sibling = await asyncio.to_thread(_rangelock_session, store, _RANGELOCK_LONG_MS)
        incref = asyncio.ensure_future(
            asyncio.to_thread(_rangelock_timed, sibling, _UPDATE_INCREF, (live,))
        )
        await asyncio.sleep(held)
        released = time.perf_counter()
        release.set()
        reclaimed = await asyncio.wait_for(sweep, timeout=8)
        ended = time.perf_counter()
        incref_wait, incref_blocked = await asyncio.wait_for(incref, timeout=20)
    finally:
        release.set()
        await _finish(sweep)
        if incref is not None and not incref.done():
            with contextlib.suppress(Exception):
                await asyncio.wait_for(incref, timeout=20)
        if sibling is not None:
            await asyncio.to_thread(sibling.close)
    _rangelock_print(
        capsys,
        f"sweep orphans={count} chunks_each=3 refcount0_phase_s={paused - begun:.3f}"
        f" held_s={held:.3f} rest_of_sweep_s={ended - released:.3f}"
        f" incref_next_header_s={incref_wait:.3f} incref_blocked={incref_blocked}"
        f" lock_timeout_ms={_RANGELOCK_LONG_MS}",
    )
    assert reclaimed == count
    assert await _a_refcount(store, live) == (1 if incref_blocked else 2)
    assert await _a_chunks(store, live) == 3
    assert await _a_chunks(store, orphans[0]) == 0
    assert await _a_chunks(store, orphans[-1]) == 0


async def test_attachment_ingress_two_object_commit(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    assert await _a_refcount(store, ref) == 0
    mid = await store.enqueue_ingress(channel_id="IB", raw="MSH|skel", attachment_refs=[ref])
    assert await _a_refcount(store, ref) == 1  # increffed by the ingress commit
    assert await _a_joins(store, mid) == 1  # one linkage row
    row = await store._fetchone(
        "SELECT attachment_id FROM message_attachment WHERE message_id=?", (mid,)
    )
    assert row["attachment_id"] == ref


async def test_attachment_ingress_dedups_duplicate_refs(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    await store.enqueue_ingress(channel_id="IB", raw="skel", attachment_refs=[ref, ref])
    assert await _a_refcount(store, ref) == 1  # distinct refs → increffed once


async def test_attachments_for_returns_linked_metadata(store) -> None:
    # #149 Phase 3b operator read surface: attachments_for JOINs the linkage → header (metadata only).
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid = await store.enqueue_ingress(channel_id="IB", raw="MSH|skel", attachment_refs=[ref])
    rows = await store.attachments_for(mid)
    assert len(rows) == 1
    row = dict(rows[0])
    assert row["attachment_id"] == ref
    assert row["content_type"] == "application/pdf"
    assert row["total_bytes"] == len(_A_DOC.encode("utf-8"))
    # A message with no detached document → empty.
    plain = await store.enqueue_ingress(channel_id="IB", raw="MSH|plain")
    assert await store.attachments_for(plain) == []


async def test_attachment_ingress_missing_ref_rolls_back(store) -> None:
    with pytest.raises(KeyError):
        await store.enqueue_ingress(channel_id="IB", raw="skel", attachment_refs=["0" * 64])
    row = await store._fetchone("SELECT COUNT(*) AS n FROM messages")
    assert int(row["n"]) == 0  # rolled back — no skeleton row, no ACK


async def test_attachment_purge_decrefs_and_deletes_linkage(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid = await _a_detach_and_settle(store, now=0.0, ref=ref)
    assert await _a_refcount(store, ref) == 1

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert (await store.get_message(mid))["raw"] == ""
    assert await _a_refcount(store, ref) is None  # decref'd → GC
    assert await _a_chunks(store, ref) == 0
    assert await _a_joins(store, mid) == 0


async def test_attachment_shared_refcount_two_purge_each(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    m1 = await _a_detach_and_settle(store, now=0.0, ref=ref)
    m2 = await _a_detach_and_settle(store, now=20 * DAY, ref=ref)
    assert await _a_refcount(store, ref) == 2

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1  # only m1 eligible
    assert await _a_refcount(store, ref) == 1  # sibling m2 keeps the document
    assert await _a_chunks(store, ref) == len(_A_CHUNKS)
    assert "".join(await _a_read(store, ref)) == _A_DOC
    assert await _a_joins(store, m1) == 0 and await _a_joins(store, m2) == 1

    assert await store.purge_message_bodies(older_than=30 * DAY) == 1  # now m2
    assert await _a_refcount(store, ref) is None
    assert await _a_chunks(store, ref) == 0


async def test_attachment_double_purge_idempotent_no_underflow(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    m1 = await _a_detach_and_settle(store, now=0.0, ref=ref)
    m2 = await _a_detach_and_settle(store, now=20 * DAY, ref=ref)  # sibling, not yet eligible
    assert await _a_refcount(store, ref) == 2

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert await store.purge_message_bodies(older_than=10 * DAY) == 0  # re-run: nothing to null

    assert await _a_refcount(store, ref) == 1  # NO double-decref → sibling survives
    assert await _a_chunks(store, ref) == len(_A_CHUNKS)
    assert "".join(await _a_read(store, ref)) == _A_DOC
    assert await _a_joins(store, m1) == 0 and await _a_joins(store, m2) == 1


async def test_attachment_fanout_single_decref_at_purge(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid = await store.enqueue_ingress(
        channel_id="IB", raw="MSH|skel", attachment_refs=[ref], now=0.0
    )
    item = await store.claim_next_fifo("IB", stage=Stage.INGRESS.value)
    assert item is not None
    await store.handoff(
        ingress_id=item.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "pa"), ("OB_B", "pb")],
        disposition=MessageStatus.ROUTED,
        now=0.0,
    )
    assert await _a_refcount(store, ref) == 1  # handoff did not incref
    rows = await store.outbox_for(mid)
    assert len(rows) == 2
    await store.claim_ready(now=0.0)
    for r in rows:
        await store.mark_done(r["id"], now=0.0)
    assert await _a_refcount(store, ref) == 1  # delivery never touches the refcount

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert await _a_refcount(store, ref) is None  # exactly one decref at purge
    assert await _a_joins(store, mid) == 0


async def test_attachment_no_attachment_retention_byte_identical(store) -> None:
    mid = await store.enqueue_ingress(channel_id="IB", raw="MSH|plain", now=0.0)
    item = await store.claim_next_fifo("IB", stage=Stage.INGRESS.value)
    assert item is not None
    await store.handoff(
        ingress_id=item.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        disposition=MessageStatus.FILTERED,
        now=0.0,
    )
    assert await _a_joins(store, mid) == 0
    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert (await store.get_message(mid))["raw"] == ""
    row = await store._fetchone("SELECT COUNT(*) AS n FROM message_attachment")
    assert int(row["n"]) == 0  # linkage table untouched


async def test_attachment_release_standalone_and_idempotent(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid = await store.enqueue_ingress(channel_id="IB", raw="MSH|skel", attachment_refs=[ref])
    assert await _a_refcount(store, ref) == 1
    await store.release_message_attachments(mid)
    assert await _a_refcount(store, ref) is None
    assert await _a_joins(store, mid) == 0
    await store.release_message_attachments(mid)  # idempotent no-op
    assert await _a_refcount(store, ref) is None


async def test_attachment_dead_row_keeps_through_body_purge(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid, oid = await _a_dead_deliver(store, now=0.0, ref=ref)
    assert await _a_refcount(store, ref) == 1

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert (await store.get_message(mid))["raw"] == ""
    assert await _a_row_payload(store, oid) == "MSH|dead|mfdoc:v1:ref:doc"  # still replayable
    assert await _a_refcount(store, ref) == 1  # attachment SURVIVES for the replay
    assert "".join(await _a_read(store, ref)) == _A_DOC


async def test_attachment_dead_purge_releases_after_body_purge(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid, oid = await _a_dead_deliver(store, now=0.0, ref=ref)
    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert await _a_refcount(store, ref) == 1  # kept: dead row still replayable

    assert (await store.purge_dead_letters(older_than=10 * DAY)).bodies == 1
    assert await _a_row_payload(store, oid) == ""
    assert await _a_refcount(store, ref) is None  # last replayable holder gone → GC
    assert await _a_joins(store, mid) == 0


async def test_attachment_dead_purge_releases_when_run_first(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    mid, oid = await _a_dead_deliver(store, now=0.0, ref=ref)

    assert (
        await store.purge_dead_letters(older_than=10 * DAY)
    ).bodies == 1  # dead purge BEFORE body purge
    assert await _a_row_payload(store, oid) == ""
    assert await _a_refcount(store, ref) is None  # released here — dead row was the last holder
    assert await _a_joins(store, mid) == 0

    assert await store.purge_message_bodies(older_than=10 * DAY) == 1
    assert (await store.get_message(mid))["raw"] == ""
    assert await _a_refcount(store, ref) is None  # no double-decref / underflow


async def test_attachment_dead_purge_idempotent_no_underflow(store) -> None:
    ref = await store.put_attachment(_A_CHUNKS, "application/pdf")
    m1, _ = await _a_dead_deliver(store, now=0.0, ref=ref, dest="OB_1")
    m2, _ = await _a_dead_deliver(store, now=20 * DAY, ref=ref, dest="OB_2")
    assert await _a_refcount(store, ref) == 2

    assert (await store.purge_dead_letters(older_than=10 * DAY)).bodies == 1  # only m1 past cutoff
    assert (
        await store.purge_dead_letters(older_than=10 * DAY)
    ).bodies == 0  # re-run: nothing to blank

    assert await _a_refcount(store, ref) == 1  # m1 released once; m2 survives
    assert await _a_chunks(store, ref) == len(_A_CHUNKS)
    assert await _a_joins(store, m1) == 0 and await _a_joins(store, m2) == 1


async def test_attachment_chunks_sealed_at_rest_and_reseal_on_rotation(store) -> None:
    # The `store` fixture truncated the attachment tables → clean slate. Use dedicated keyed handles for
    # the seal/rotation round-trip (mirrors the SQLite reseal test on a persistent server DB).
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k1, k2 = generate_key(), generate_key()

    s1 = await SqlServerStore.open(settings, cipher=make_cipher(k1))
    try:
        ref = await s1.put_attachment(_A_CHUNKS, "application/pdf")
        rows = await s1._fetchall(
            "SELECT ciphertext FROM attachment_chunk WHERE attachment_id=? ORDER BY seq", (ref,)
        )
        assert len(rows) == len(_A_CHUNKS)
        for r in rows:  # each chunk independently mfenc-sealed at rest, not plaintext
            assert r["ciphertext"].startswith(MARKER_PREFIX)
        assert await _a_read(s1, ref) == _A_CHUNKS
    finally:
        await s1.close()

    # Rotate: active = k2, k1 kept decrypt-only for the re-encrypt pass.
    s2 = await SqlServerStore.open(settings, cipher=make_cipher(k2, [k1]))
    try:
        rotated = await s2.reencrypt_to_active()
        assert rotated >= len(_A_CHUNKS)  # every chunk re-sealed under the active key
        assert await _a_read(s2, ref) == _A_CHUNKS
    finally:
        await s2.close()

    # Reopen with ONLY k2 (no retired key): reading proves the chunks are now sealed under k2.
    s3 = await SqlServerStore.open(settings, cipher=make_cipher(k2))
    try:
        assert await _a_read(s3, ref) == _A_CHUNKS
        assert ref == _A_REF  # the content address is over plaintext — rotation-stable
    finally:
        await s3.close()


# --- STORE-4: runner-level ACK-on-receipt + post-ingress no-NAK on the real backend ----------
# Drives the runner's real AA-emitting path (_handle_inbound) + _process_ingress_item against THIS
# file's real backend `store` fixture — no `.start()`, no socket (port=0 never binds). The SQLite
# suites cover the AA-after-commit tie and the FILE-source post-ingress path; these pin them on the
# reply-capable (MLLP) path against SS. Gated like every test here; a green leg confirms the design.


def _mllp_inbound_registry(name: str, route) -> Registry:
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            name,
            ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
            router="r",
        )
    )
    reg.add_router("r", route)
    return reg


async def test_mllp_inbound_commits_ingress_before_aa(store) -> None:
    # ACK-on-receipt tie: _handle_inbound builds the AA only AFTER enqueue_ingress durably commits the
    # raw to the ingress stage. Assert the AA reply AND that the committed ingress row is visible +
    # claimable — the AA was not returned ahead of a durable commit (count-and-log intact).
    reg = _mllp_inbound_registry("IB_MLLP", lambda m: [])
    runner = RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False))
    ack = await runner._handle_inbound(reg.inbound["IB_MLLP"], RAW.encode("utf-8"))
    assert ack is not None and Peek.parse(ack).field("MSA-1") == "AA"  # positive ACK to the sender
    ing = await store.claim_next_fifo("IB_MLLP", stage=Stage.INGRESS.value)
    assert ing is not None and ing.stage == Stage.INGRESS.value
    msg = await store.get_message(ing.message_id)
    assert msg is not None and msg["status"] == MessageStatus.RECEIVED.value
    assert msg["raw"] == RAW and msg["control_id"] == "MSG1"  # raw preserved, durably persisted


async def test_mllp_post_ingress_failure_errors_without_nak(store) -> None:
    # Reply-capable post-ingress no-NAK path: AA'd on receipt, then a router-phase failure (an unknown
    # handler name — fail-closed in route_only) dead-letters the message to ERROR AFTER the ACK. No
    # second reply/NAK: _handle_inbound wrote the one AA; _process_ingress_item holds no sender socket
    # and returns a control-flow outcome, never an ACK string.
    reg = _mllp_inbound_registry("IB_MLLP", lambda m: ["ghost"])  # names an unregistered handler
    runner = RegistryRunner(reg, store, egress=EgressSettings(deny_by_default=False))
    ack = await runner._handle_inbound(reg.inbound["IB_MLLP"], RAW.encode("utf-8"))
    assert (
        ack is not None and Peek.parse(ack).field("MSA-1") == "AA"
    )  # the sole sender-facing reply
    item = await store.claim_next_fifo("IB_MLLP", stage=Stage.INGRESS.value)
    assert item is not None
    outcome = await runner._process_ingress_item("IB_MLLP", item)
    assert (await store.get_message(item.message_id))["status"] == MessageStatus.ERROR.value
    assert outcome[0] is _ItemOutcome.PROCESSED  # lane advanced; no NAK back to the sender


# =====================================================================================================
# P1 batch 2 — cross-backend store-method parity (mirrors tests/test_postgres_store.py twins).
# STOREF-8 (resend_to), STOREF-9 (reingress + edit-and-resend), RBAC-8 (summary_access census),
# ALERT-19 (alert_instance CRUD). Synthetic HL7 only; every assertion is deterministic (no sleeps).
# =====================================================================================================

# Synthetic ADT + a distinct transformed/edited body — never real PHI (ADR 0090 resend/edit matrix).
_RS_ADT = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||100^^^H^MR||DOE^JANE\r"
_RS_TRANSFORMED = "MSH|^~\\&|MEFOR|RF|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rZXF|sent\r"
_RS_EDITED = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||200^^^H^MR||DOE^JOHN\r"

# A PENDING outbound queue row insert (seq is IDENTITY/auto). Used to plant an uncommitted producer
# row for the SS concurrency divergence tests — the fixture handle opens with no cipher so payload
# is plaintext.
_INSERT_PENDING_OUTBOUND = (
    "INSERT INTO queue (id, message_id, stage, channel_id, destination_name, payload,"
    " status, attempts, next_attempt_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
)


async def _rs_seed(
    store, *, channel: str = "in1", deliveries: list[tuple[str, str]] | None = None
) -> str:
    """Shared STOREF-8/9 seed: a logged message with retained transformed outbound bodies."""
    return await store.enqueue_message(
        channel_id=channel,
        raw=_RS_ADT,
        deliveries=deliveries if deliveries is not None else [("OB1", _RS_TRANSFORMED)],
        control_id="MSG1",
        source_type="file",
    )


async def _ss_force_error(store, mid: str, error: str) -> None:
    """Force a seeded origin to a terminal ERROR (ciphered at rest) — proves the direct edit-resend
    never reopens/overwrites it (mirrors test_edit_resend.py::_seed_error)."""
    async with store._acquire() as conn, store._cursor(conn) as cur:
        try:
            await cur.execute("SELECT channel_id FROM messages WHERE id=?", (mid,))
            channel = (await cur.fetchone())[0]
            await cur.execute(
                "UPDATE messages SET status=?, error=? WHERE id=?",
                (
                    MessageStatus.ERROR.value,
                    store._enc(
                        error, aad=message_cell_aad("error", message_id=mid, channel_id=channel)
                    ),
                    mid,
                ),
            )
            await store._commit(conn)
        except Exception:
            await conn.rollback()
            raise


# --- STOREF-8: resend_to plain-parity matrix (mirrors tests/test_resend.py, on real SQL Server) ------


async def test_resend_plain_parity_ss(store) -> None:
    from messagefoundry.store.base import (
        ResendKeyConflict,
        ResendSourceAmbiguous,
        ResendSourceEmpty,
        ResendSourceNotFound,
    )

    # at-least-once: a genuine NEW pending tail row shipping the retained TRANSFORMED body.
    mid = await _rs_seed(store)
    before = {r["id"] for r in await store.outbox_for(mid)}
    out = await store.resend_to(
        message_id=mid, to="OB2", idempotency_key="k1", audit=no_operator_audit
    )
    assert out.status == "resent" and out.to_destination == "OB2" and out.from_destination == "OB1"
    ob2 = [r for r in await store.outbox_for(mid) if r["destination_name"] == "OB2"]
    assert len(ob2) == 1 and ob2[0]["id"] not in before and ob2[0]["id"] == out.outbox_id
    assert ob2[0]["status"] == OutboxStatus.PENDING.value
    payloads = {p["destination_name"]: p["payload"] for p in await store.outbox_payloads_for(mid)}
    assert payloads["OB2"] == _RS_TRANSFORMED  # ships the TRANSFORMED body, decrypted at rest
    # TAIL: the resend row has the greatest seq (BIGINT IDENTITY) of the lane, so FIFO orders it last.
    seqs = {
        r["id"]: r["seq"]
        for r in await store._fetchall("SELECT id, seq FROM queue WHERE message_id=?", (mid,))
    }
    assert seqs[ob2[0]["id"]] == max(seqs.values())

    # same-key duplicate -> exactly one row, reports the prior outcome.
    dup = await store.resend_to(
        message_id=mid, to="OB2", idempotency_key="k1", audit=no_operator_audit
    )
    assert dup.status == "duplicate" and dup.outbox_id == out.outbox_id
    assert len([r for r in await store.outbox_for(mid) if r["destination_name"] == "OB2"]) == 1
    # new key -> a genuine second resend (source pinned; OB2 is now ambiguous).
    out2 = await store.resend_to(
        message_id=mid, to="OB2", idempotency_key="k2", from_="OB1", audit=no_operator_audit
    )
    assert out2.status == "resent"
    assert len([r for r in await store.outbox_for(mid) if r["destination_name"] == "OB2"]) == 2

    # key reused across a DIFFERENT message -> conflict (409), never a silent drop.
    m2 = await _rs_seed(store)
    with pytest.raises(ResendKeyConflict):
        await store.resend_to(
            message_id=m2, to="OB2", idempotency_key="k1", audit=no_operator_audit
        )
    assert [r for r in await store.outbox_for(m2) if r["destination_name"] == "OB2"] == []
    # key reused for a DIFFERENT target -> conflict.
    with pytest.raises(ResendKeyConflict):
        await store.resend_to(
            message_id=mid, to="OB3", idempotency_key="k1", audit=no_operator_audit
        )

    # retention-nulled source -> ResendSourceEmpty (never a zero-length PROCESSED body).
    m3 = await _rs_seed(store)
    for r in await store.outbox_for(m3):
        await store.mark_done(str(r["id"]))
    assert await store.purge_message_bodies(older_than=9_999_999_999.0) >= 1
    with pytest.raises(ResendSourceEmpty):
        await store.resend_to(
            message_id=m3, to="OB2", idempotency_key="k3", audit=no_operator_audit
        )

    # no delivered body (ERROR-only) -> ResendSourceNotFound.
    eid = await store.record_received(
        channel_id="in1", raw=_RS_ADT, status=MessageStatus.ERROR, error="parse boom"
    )
    with pytest.raises(ResendSourceNotFound):
        await store.resend_to(
            message_id=eid, to="OB2", idempotency_key="k4", audit=no_operator_audit
        )

    # a dead-lettered source is an eligible source (divert-to-standby, ADR 0090 §1).
    m4 = await _rs_seed(store)
    src = [r for r in await store.outbox_for(m4) if r["destination_name"] == "OB1"][0]
    await store.mark_failed(str(src["id"]), "permanent AR", RetryPolicy(max_attempts=0))
    out4 = await store.resend_to(
        message_id=m4, to="OB2", idempotency_key="k5", audit=no_operator_audit
    )
    assert out4.status == "resent" and out4.from_destination == "OB1"

    # ambiguous multi-destination source requires from_; naming it ships THAT source's body.
    m5 = await _rs_seed(
        store, deliveries=[("OB1", _RS_TRANSFORMED), ("OB3", _RS_TRANSFORMED + "X")]
    )
    with pytest.raises(ResendSourceAmbiguous):
        await store.resend_to(
            message_id=m5, to="OB2", idempotency_key="k6", audit=no_operator_audit
        )
    out5 = await store.resend_to(
        message_id=m5, to="OB2", idempotency_key="k7", from_="OB3", audit=no_operator_audit
    )
    assert out5.status == "resent" and out5.from_destination == "OB3"
    p5 = {p["destination_name"]: p["payload"] for p in await store.outbox_payloads_for(m5)}
    assert p5["OB2"] == _RS_TRANSFORMED + "X"

    # the resend event records the lane hop but never the PHI body.
    details = [str(e["detail"] or "") for e in await store.events_for(mid)]
    assert any("OB1->OB2" in d for d in details)
    assert all("ZXF|" not in d and "PID|" not in d for d in details)


async def test_resend_reopens_processed_to_routed_ss(store) -> None:
    # The ROUTED write is the replay re-queue exception; the finalizer stays terminal-authority.
    mid = await _rs_seed(store)
    for r in await store.outbox_for(mid):
        await store.mark_done(str(r["id"]))
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value
    await store.resend_to(message_id=mid, to="OB2", idempotency_key="k1", audit=no_operator_audit)
    assert (await store.get_message(mid))["status"] == MessageStatus.ROUTED.value
    ob2 = [r for r in await store.outbox_for(mid) if r["destination_name"] == "OB2"][0]
    await store.mark_done(str(ob2["id"]))
    assert (await store.get_message(mid))["status"] == MessageStatus.PROCESSED.value


async def test_resend_does_not_funnel_ss(store) -> None:
    # ADR 0090 §3 SS divergence (deliberate contrast to PG's funnel): SS resend_to takes NO per-lane
    # write-funnel — only the per-key applock (sqlserver.py:5620, declined-funnel note :5607) — so it
    # COMPLETES while a producer holds an uncommitted OB2 row, never blocking on the lane. DETERMINISTIC:
    # genuinely non-blocking (were it to funnel, the wait_for timeout would fail the test).
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    mid = await store.enqueue_message(
        channel_id="in1", raw=_RS_ADT, deliveries=[("OB1", "SRC")], now=100.0
    )
    pmid = await store.enqueue_message(channel_id="IB", raw=_RS_ADT, deliveries=[], now=100.0)
    other = await SqlServerStore.open(load_settings(environ=os.environ).store)
    async with store._acquire() as conn, store._cursor(conn) as cur:
        try:
            await cur.execute(
                _INSERT_PENDING_OUTBOUND,
                (
                    uuid4().hex,
                    pmid,
                    Stage.OUTBOUND.value,
                    "IB",
                    "OB2",
                    "PRODUCER",
                    OutboxStatus.PENDING.value,
                    0,
                    101.0,
                    101.0,
                    101.0,
                ),
            )  # producer held uncommitted (seq N)
            out = await asyncio.wait_for(
                other.resend_to(
                    message_id=mid,
                    to="OB2",
                    idempotency_key="k1",
                    from_="OB1",
                    now=102.0,
                    audit=no_operator_audit,
                ),
                timeout=10.0,
            )
            assert out.status == "resent"  # no funnel: completes despite the held producer
        finally:
            await conn.rollback()  # discard the producer
            await other.close()


async def test_serial_claim_blocks_on_uncommitted_producer_ss(store) -> None:
    # ADR 0090 §3 (SS serial strong FIFO, sqlserver.py:4187): claim_next_fifo reads the head WITH
    # (UPDLOCK, ROWLOCK) and deliberately NO READPAST, so it head-of-line-BLOCKS on a lower-seq
    # uncommitted producer — strict per-lane FIFO. DETERMINISTIC: a genuine lock wait (observed via
    # wait_for(shield) TimeoutError); once the producer commits, it is delivered FIRST (seq N before N+1).
    pmid = await store.enqueue_message(channel_id="IB", raw=_RS_ADT, deliveries=[], now=100.0)
    task: asyncio.Task | None = None
    async with store._acquire() as conn, store._cursor(conn) as cur:
        try:
            await cur.execute(
                _INSERT_PENDING_OUTBOUND,
                (
                    uuid4().hex,
                    pmid,
                    Stage.OUTBOUND.value,
                    "IB",
                    "OB2",
                    "PRODUCER",
                    OutboxStatus.PENDING.value,
                    0,
                    101.0,
                    101.0,
                    101.0,
                ),
            )  # producer seq N, held uncommitted
            # a serial claim on a spare pooled connection blocks on the uncommitted head N.
            task = asyncio.create_task(store.claim_next_fifo("OB2", now=300.0))
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.shield(task), timeout=2.0)
            await store._commit(conn)  # commit producer -> the blocked claim gets the head N
        except BaseException:
            await conn.rollback()  # unblock the claim on the failure path
            raise
    head = await asyncio.wait_for(task, timeout=10.0)
    assert (
        head is not None and head.payload == "PRODUCER"
    )  # seq N first — strong FIFO across the block


async def test_pooled_claim_skips_uncommitted_producer_ss(store) -> None:
    # ADR 0066/0090 §3 (SS pooled weak fan-in, sqlserver.py claim_fifo_heads): the pooled claim probes
    # with an RCSI snapshot, so an uncommitted lower-seq producer is INVISIBLE and the committed resend
    # is claimed ahead of it — the deliberately-accepted weak cross-source fan-in (per-source FIFO still
    # holds). The contrast to the serial claim's head-of-line block above. DETERMINISTIC: the snapshot
    # visibility is fixed by insert-commit state, not timing (wait_for only bounds a would-be hang).
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    mid = await store.enqueue_message(
        channel_id="in1", raw=_RS_ADT, deliveries=[("OB1", "SRCB")], now=100.0
    )
    pmid = await store.enqueue_message(channel_id="IB", raw=_RS_ADT, deliveries=[], now=100.0)
    other = await SqlServerStore.open(load_settings(environ=os.environ).store)
    async with store._acquire() as conn, store._cursor(conn) as cur:
        try:
            await cur.execute(
                _INSERT_PENDING_OUTBOUND,
                (
                    uuid4().hex,
                    pmid,
                    Stage.OUTBOUND.value,
                    "IB",
                    "OB2B",
                    "PRODUCER",
                    OutboxStatus.PENDING.value,
                    0,
                    101.0,
                    101.0,
                    101.0,
                ),
            )  # producer seq M, held uncommitted
            # the resend commits at seq M+1 on OB2B (no funnel) while the producer stays uncommitted.
            out = await asyncio.wait_for(
                other.resend_to(
                    message_id=mid,
                    to="OB2B",
                    idempotency_key="k1",
                    from_="OB1",
                    now=102.0,
                    audit=no_operator_audit,
                ),
                timeout=10.0,
            )
            assert out.status == "resent"
            # pooled claim: the invisible uncommitted producer is skipped -> the resend IS claimed.
            res = await asyncio.wait_for(
                _claim_until(store, Stage.OUTBOUND.value, ["OB2B"], now=300.0), timeout=10.0
            )
            claimed = res.by_lane.get("OB2B", [])
            assert len(claimed) == 1 and claimed[0].payload == "SRCB"
        finally:
            await conn.rollback()  # discard the producer
            await other.close()


# --- STOREF-9: reingress (RE-ROUTE) + resend_to(body_override=) (DIRECT edit), on real SQL Server ----


async def test_reingress_parity_ss(store) -> None:
    from messagefoundry.store.base import ReingressOriginMissing, ResendKeyConflict
    from messagefoundry.store.store import REINGRESS_TARGET_PREFIX

    origin = await _rs_seed(store)
    before = await store.get_message(origin)
    out = await store.reingress(
        origin_message_id=origin, raw=_RS_EDITED, idempotency_key="k1", audit=no_operator_audit
    )
    assert out.status == "resubmitted" and out.message_id == origin and out.new_message_id != origin
    assert out.channel_id == "in1"

    child = await store.get_message(out.new_message_id)
    assert child is not None and child["raw"] == _RS_EDITED  # the EDITED body, decrypted at rest
    assert child["status"] == MessageStatus.RECEIVED.value and child["channel_id"] == "in1"
    meta = json.loads(child["metadata"])
    assert meta["correlation_id"] == origin and meta["correlation_root_id"] == origin
    assert meta["edited_from"] == origin
    # the child carries exactly one pending INGRESS row; the origin owns none of its own.
    crows = await store._fetchall(
        "SELECT status FROM queue WHERE message_id=? AND stage=?",
        (out.new_message_id, Stage.INGRESS.value),
    )
    orows = await store._fetchall(
        "SELECT status FROM queue WHERE message_id=? AND stage=?", (origin, Stage.INGRESS.value)
    )
    assert len(crows) == 1 and crows[0]["status"] == OutboxStatus.PENDING.value
    assert orows == []

    # origin byte-identical (never opened for write).
    after = await store.get_message(origin)
    assert after["raw"] == before["raw"] == _RS_ADT
    assert after["status"] == before["status"] and after["metadata"] == before["metadata"]

    # same key -> duplicate, same child, still exactly one child + one ingress row (no double-inject).
    dup = await store.reingress(
        origin_message_id=origin, raw=_RS_EDITED, idempotency_key="k1", audit=no_operator_audit
    )
    assert dup.status == "duplicate" and dup.new_message_id == out.new_message_id
    n = (
        await store._fetchone(
            "SELECT COUNT(*) AS n FROM messages WHERE id=?", (out.new_message_id,)
        )
    )["n"]
    ing = await store._fetchall(
        "SELECT status FROM queue WHERE message_id=? AND stage=?",
        (out.new_message_id, Stage.INGRESS.value),
    )
    assert n == 1 and len(ing) == 1
    # new key -> a distinct second child.
    out2 = await store.reingress(
        origin_message_id=origin, raw=_RS_EDITED, idempotency_key="k2", audit=no_operator_audit
    )
    assert out2.status == "resubmitted" and out2.new_message_id != out.new_message_id
    # key reused across a DIFFERENT message -> conflict.
    other = await _rs_seed(store)
    with pytest.raises(ResendKeyConflict):
        await store.reingress(
            origin_message_id=other, raw=_RS_EDITED, idempotency_key="k1", audit=no_operator_audit
        )
    # missing origin -> ReingressOriginMissing.
    with pytest.raises(ReingressOriginMissing):
        await store.reingress(
            origin_message_id="nope", raw=_RS_EDITED, idempotency_key="k9", audit=no_operator_audit
        )
    # the re-ingress records its DISJOINT target key (@reingress:<channel>).
    td = (
        await store._fetchone("SELECT to_destination FROM resend_log WHERE resend_key=?", ("k1",))
    )["to_destination"]
    assert td == f"{REINGRESS_TARGET_PREFIX}in1"


async def test_direct_edit_parity_ss(store) -> None:
    from messagefoundry.store.base import ResendSourceEmpty

    origin = await _rs_seed(store)
    await _ss_force_error(store, origin, "connection refused: partner down")
    before = await store.get_message(origin)
    assert before["status"] == MessageStatus.ERROR.value

    out = await store.resend_to(
        message_id=origin,
        to="OB2",
        idempotency_key="k1",
        body_override=_RS_EDITED,
        audit=no_operator_audit,
    )
    assert out.status == "resent" and out.to_destination == "OB2" and out.message_id == origin

    # ORIGIN byte-identical — raw + status + ERROR text + metadata all preserved (read, never written).
    after = await store.get_message(origin)
    assert after["raw"] == before["raw"] == _RS_ADT
    assert after["status"] == before["status"] == MessageStatus.ERROR.value
    assert after["error"] == before["error"] == "connection refused: partner down"
    assert after["metadata"] == before["metadata"]
    origin_payloads = {
        p["destination_name"]: p["payload"] for p in await store.outbox_payloads_for(origin)
    }
    assert origin_payloads == {"OB1": _RS_TRANSFORMED}  # origin outbox untouched

    # the edited OB2 delivery hangs off a NEW correlated child, never the origin.
    crows = await store._fetchall(
        "SELECT id, message_id FROM queue WHERE stage=? AND destination_name=?",
        (Stage.OUTBOUND.value, "OB2"),
    )
    assert len(crows) == 1 and crows[0]["id"] == out.outbox_id
    child_id = crows[0]["message_id"]
    assert child_id != origin
    child = await store.get_message(child_id)
    assert child["raw"] == _RS_EDITED and child["status"] == MessageStatus.ROUTED.value
    cmeta = json.loads(child["metadata"])
    assert cmeta["correlation_id"] == origin and cmeta["edited_from"] == origin
    child_payloads = {
        p["destination_name"]: p["payload"] for p in await store.outbox_payloads_for(child_id)
    }
    assert child_payloads == {"OB2": _RS_EDITED}

    # empty edited body -> ResendSourceEmpty, with NO partial mutation (no OB2E row, no child).
    m2 = await _rs_seed(store)
    with pytest.raises(ResendSourceEmpty):
        await store.resend_to(
            message_id=m2,
            to="OB2E",
            idempotency_key="k2",
            body_override="",
            audit=no_operator_audit,
        )
    ne = await store._fetchall(
        "SELECT id FROM queue WHERE stage=? AND destination_name=?", (Stage.OUTBOUND.value, "OB2E")
    )
    assert ne == []

    # idempotent: same key/body -> duplicate, exactly one OB3 delivery on one child.
    first = await store.resend_to(
        message_id=m2,
        to="OB3",
        idempotency_key="k3",
        body_override=_RS_EDITED,
        audit=no_operator_audit,
    )
    second = await store.resend_to(
        message_id=m2,
        to="OB3",
        idempotency_key="k3",
        body_override=_RS_EDITED,
        audit=no_operator_audit,
    )
    assert first.status == "resent" and second.status == "duplicate"
    ob3 = await store._fetchall(
        "SELECT id FROM queue WHERE stage=? AND destination_name=?", (Stage.OUTBOUND.value, "OB3")
    )
    assert len(ob3) == 1 and ob3[0]["id"] == first.outbox_id


async def test_recent_audit_of_reads_the_newest_matching_row_ss(store) -> None:
    # vault BACKLOG #2597: the start's config baseline read, on the real backend.
    actions = ["config_loaded", "config_reload"]
    assert await store.recent_audit_of(actions, limit=5) == []
    await store.record_audit("config_loaded", actor="system", detail='{"fingerprint": "a"}')
    await store.record_audit("config_reload", actor="alice", detail='{"fingerprint": "b"}')
    await store.record_audit("export", actor="bob", detail="not a baseline")
    await store.record_audit("config_loaded", actor="system", detail='{"fingerprint": "c"}')
    rows = await store.recent_audit_of(actions, limit=2)
    # Newest first, matching actions only, cut at the limit.
    assert [(r["action"], r["detail"]) for r in rows] == [
        ("config_loaded", '{"fingerprint": "c"}'),
        ("config_reload", '{"fingerprint": "b"}'),
    ]
    assert rows[1]["actor"] == "alice"
    assert isinstance(rows[0]["ts"], float) and rows[0]["id"] > rows[1]["id"]
    assert len(await store.recent_audit_of(actions, limit=10)) == 3
    assert await store.recent_audit_of([], limit=5) == []


# --- RBAC-8: server-side summary_access census (record_audit + list_audit), on real SQL Server ------


async def test_summary_access_census_survives_and_coalesces_ss(store) -> None:
    # Drive the REAL backend-agnostic coalescer end-to-end so the census JSON detail (NVARCHAR(MAX)) +
    # NULL/scope keying persist through record_audit and read back via list_audit on the real backend
    # (the piece that today rides SQLite only). Fixed `now` makes the hour bucketing deterministic.
    from messagefoundry.api.app import _SummaryAuditCoalescer

    c = _SummaryAuditCoalescer()
    await c.note(store, "alice", "ch1", 3, 0.0)  # hour 0
    await c.note(store, "alice", "ch1", 2, 60.0)  # same hour -> accumulate, no emit
    assert [r for r in await store.list_audit() if r["action"] == "summary_access"] == []
    await c.note(store, "alice", "ch1", 1, 3600.0)  # hour 1 -> flush hour-0 window (count 5)
    rows = [r for r in await store.list_audit() if r["action"] == "summary_access"]
    assert len(rows) == 1
    assert json.loads(rows[0]["detail"]) == {"count": 5, "masked": 0, "window_start": 0}
    assert rows[0]["actor"] == "alice" and rows[0]["channel_id"] == "ch1"

    await c.note(store, "bob", "", 4, 3600.0)  # hour 1, scope "" -> channel_id NULL (NVARCHAR NULL)
    await c.flush(store)  # emit alice hour-1 (count 1) + bob (count 4)
    rows = [r for r in await store.list_audit() if r["action"] == "summary_access"]
    assert len(rows) == 3
    got = sorted((r["actor"], r["channel_id"], json.loads(r["detail"])["count"]) for r in rows)
    assert got == [("alice", "ch1", 1), ("alice", "ch1", 5), ("bob", None, 4)]
    assert any(
        r["actor"] == "bob" and r["channel_id"] is None for r in rows
    )  # scope "" -> SQL NULL
    # the #170 list_audit filters resolve summary_access rows on the real backend.
    af = await store.list_audit(action="summary_access", actor="alice")
    assert len(af) == 2 and all(
        r["action"] == "summary_access" and r["actor"] == "alice" for r in af
    )
    ok, _ = await store.verify_audit_chain()
    assert ok is True  # the census rows didn't fork the audit chain


# --- ALERT-19: alert_instance CRUD lifecycle + reason cipher-at-rest, on real SQL Server ------------


async def test_alert_generation_bounds_the_resolve_ss(store) -> None:
    """BACKLOG #3269, #4916: the generation-bounded resolves, the shared contract."""
    from tests._alert_generation_contract import (
        check_alert_generation_contract,
        check_fenced_resolve_contract,
    )

    await check_alert_generation_contract(store)
    await check_fenced_resolve_contract(store)


async def test_suspended_until_after_reads_only_open_suspends_ss(store) -> None:
    """Vault BACKLOG #3100 item 14: the suspend prime's filter, after ``TOP (?)``'s placeholder."""
    from tests.test_alert_state import _assert_suspended_until_after_reads_only_open_suspends

    await _assert_suspended_until_after_reads_only_open_suspends(store)


async def test_alert_instance_lifecycle_ss(store) -> None:
    from messagefoundry.store.store import AlertSummary

    # first fire opens one `open` instance (count 1, first_seen==last_seen).
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_X", severity="critical", now=100.0
    )
    (a,) = await store.list_active_alert_instances(allowed_channels=None)
    assert a.status == "open" and a.count == 1 and a.first_seen == 100.0 and a.last_seen == 100.0
    assert a.severity == "critical"
    # pyodbc returns Decimal for BIGINT/FLOAT; _alert_instance_row coerces id/count to int (sqlserver.py:3241).
    assert isinstance(a.id, int) and isinstance(a.count, int)

    # re-fire folds into the live instance (SS UPDATE-then-conditional-INSERT path): same id, count++.
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_X", severity="warning", now=150.0
    )
    (a2,) = await store.list_active_alert_instances(allowed_channels=None)
    assert a2.id == a.id and a2.count == 2 and a2.last_seen == 150.0 and a2.severity == "warning"
    # a DIFFERENT key opens a distinct instance.
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_Y", severity="critical", now=160.0
    )
    assert len(await store.list_active_alert_instances(allowed_channels=None)) == 2

    # ack -> acknowledged + acked_by/at, excluded from the open count; unknown id -> False.
    assert await store.ack_alert_instance(a.id, actor="scott", now=200.0, audit=ALERT_AUDIT) is True
    got = await store.get_alert_instance(a.id, allowed_channels=None)
    assert got is not None and got.status == "acknowledged"
    assert got.acked_by == "scott" and got.acked_at == 200.0
    assert await store.ack_alert_instance(999999, actor="scott", audit=ALERT_AUDIT) is False
    assert await store.count_open_alerts_by_connection() == {"OB_Y": 1}
    # BACKLOG #1564: run the scoped aggregate on a REAL server. The generated severity CASE, the
    # `AS n`/`AS worst` aliases, the dialect scope bind and the row unpack never execute under the
    # SQLite suite, so a dialect error in this leg is discoverable nowhere else.
    assert await store.summarize_active_alert_instances(allowed_channels=None) == AlertSummary(
        total=2, worst_severity="critical"
    )
    assert await store.summarize_active_alert_instances(allowed_channels=["OB_Y"]) == AlertSummary(
        total=1, worst_severity="critical"
    )
    assert await store.summarize_active_alert_instances(allowed_channels=[]) == AlertSummary(
        total=0, worst_severity=None
    )
    # an acknowledged re-fire folds in (count++) but does NOT pop back to open.
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_X", severity="critical", now=210.0
    )
    got = await store.get_alert_instance(a.id, allowed_channels=None)
    assert got.status == "acknowledged" and got.count == 3
    assert await store.count_open_alerts_by_connection() == {"OB_Y": 1}

    # resolve closes it; the same key re-opens a FRESH distinct instance (partial index frees it).
    assert await store.resolve_alert_instance(a.id, now=300.0, audit=ALERT_AUDIT) is True
    assert {
        r.connection for r in await store.list_active_alert_instances(allowed_channels=None)
    } == {"OB_Y"}
    assert await store.resolve_alert_instance(a.id, audit=ALERT_AUDIT) is False
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_X", severity="warning", now=310.0
    )
    (reopened,) = [
        r
        for r in await store.list_active_alert_instances(allowed_channels=None)
        if r.connection == "OB_X"
    ]
    assert reopened.id != a.id and reopened.status == "open" and reopened.count == 1

    # inverse-signal resolver closes only the matching key; a no-match is a no-op (0).
    assert (
        await store.resolve_alert_instances_for(
            event_type="connection_error", connection="OB_X", now=320.0
        )
        == 1
    )
    assert {
        r.connection for r in await store.list_active_alert_instances(allowed_channels=None)
    } == {"OB_Y"}
    assert (
        await store.resolve_alert_instances_for(event_type="connection_error", connection="NOPE")
        == 0
    )

    # purge: only RESOLVED rows older than the cutoff are pruned (open/ack survive).
    (y,) = [
        r
        for r in await store.list_active_alert_instances(allowed_channels=None)
        if r.connection == "OB_Y"
    ]
    await store.resolve_alert_instance(
        y.id, now=100.0, audit=ALERT_AUDIT
    )  # resolved at 100.0 -> purgeable
    assert await store.purge_alert_instances(older_than=200.0) == 1
    await store.upsert_alert_instance(
        event_type="queue_buildup", connection="OB_R", severity="warning", now=500.0
    )
    (rr,) = [
        r
        for r in await store.list_active_alert_instances(allowed_channels=None)
        if r.connection == "OB_R"
    ]
    await store.resolve_alert_instance(
        rr.id, now=500.0, audit=ALERT_AUDIT
    )  # too recent for older_than=200.0
    assert await store.purge_alert_instances(older_than=200.0) == 0

    # side-observer: an alert write creates NO message/queue row (invisible to the finalizer).
    before = await store.stats()
    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_Z", severity="critical", now=600.0
    )
    assert await store.stats() == before


async def test_alert_reason_encrypted_at_rest_ss(store) -> None:
    # Metadata-only + the scrubbed reason is encrypted at rest through a keyed handle (SS NVARCHAR(MAX)
    # cipher pass — closes the ALERT-18 "SS separate cipher pass not exercised" note) — decrypted at the
    # read boundary, ciphertext on disk.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    s2 = await SqlServerStore.open(settings, cipher=make_cipher(generate_key()))
    try:
        await s2.upsert_alert_instance(
            event_type="connection_error",
            connection="OB_ENC",
            severity="critical",
            reason="connect refused to 10.0.0.9",
            now=100.0,
        )
        (a,) = [
            r
            for r in await s2.list_active_alert_instances(allowed_channels=None)
            if r.connection == "OB_ENC"
        ]
        assert a.reason == "connect refused to 10.0.0.9"  # decrypted at the boundary
    finally:
        await s2.close()
    raw = (
        await store._fetchone("SELECT reason FROM alert_instance WHERE connection=?", ("OB_ENC",))
    )["reason"]
    assert isinstance(raw, str) and raw.startswith(MARKER_PREFIX)  # ciphertext on disk
    assert "refused" not in raw


# --- BATCH-3 cross-backend guards: store-once-inert + rotate/audit CLI on a live SQL Server ----


async def test_store_once_deliver_many_body_ref_inert(store) -> None:
    """STOREF-17: store-once-deliver-many dedup is SQLite-only this increment (ADR 0099); on SQL Server
    it is INERT — the schema carries ``shared_body`` + ``queue.body_ref`` (parity comments
    sqlserver.py:661-664/715-717), but ``transform_handoff`` writes each fan-out delivery inline
    (``_insert_outbound`` omits ``body_ref`` → NULL), never a shared copy. The SAME input that dedups on
    SQLite (test_store_once_deliver_many.py:88) must here create ZERO ``shared_body`` rows and leave
    every outbound ``body_ref`` NULL — and delivery parity must still hold: each independent inline
    ciphertext decrypts to the identical plaintext (the LEFT-JOIN read falls through to the inline
    payload when ``body_ref`` IS NULL, byte-identical to the pre-dedup path)."""
    # A transformed body fanned out to ≥2 destinations — the exact shape that triggers the SQLite dedup;
    # kept distinct from RAW (the routed handler body) as the SQLite reference test does.
    body = "MSH|^~\\&|XFORM|||||20260101||ADT^A01|OUT1|P|2.5.1\r"
    dests = ["OB_A", "OB_B", "OB_C"]
    mid, ing = await _ingress_and_claim(store, "IB", RAW)
    await store.route_handoff(
        ingress_id=ing.id,
        message_id=mid,
        channel_id="IB",
        handlers=[("H1", RAW)],
        disposition=MessageStatus.ROUTED,
        now=100.0,
    )
    rtd = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value, now=100.0)
    assert rtd is not None
    await store.transform_handoff(
        routed_id=rtd.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[(d, body) for d in dests],
        now=100.0,
    )
    # (1) No shared copy was ever created — dedup is inert on this backend.
    n = await store._fetchone("SELECT COUNT(*) AS n FROM shared_body")
    assert n is not None and int(n["n"]) == 0
    # (2) Every fan-out outbound row stores the body inline (body_ref NULL) — N independent copies.
    rows = await store._fetchall(
        "SELECT body_ref AS v FROM queue WHERE message_id=? AND stage=?",
        (mid, Stage.OUTBOUND.value),
    )
    assert len(rows) == len(dests) and all(r["v"] is None for r in rows)
    # (3) Delivery parity: each destination's inline ciphertext decrypts to the identical plaintext.
    for d in dests:
        item = await store.claim_next_fifo(d, stage=Stage.OUTBOUND.value, now=100.0)
        assert item is not None and item.payload == body


async def test_audit_verify_cli_server(store, capsys, monkeypatch) -> None:
    """CLI-22: the ``audit-verify`` CLI wrapper (load_settings + open_store + printed OK/FAIL + exit
    code) has only ever run against SQLite; here it reaches the live SQL Server store via ``MEFOR_STORE_*``
    env (no ``--db`` — that only rewrites the unused SQLite ``[store].path``; the M-31 missing-DB guard is
    SQLite-only, so it's inert and the CLI goes straight to ``open_store`` on the env-configured backend).
    Seed a keyless audit chain through the fixture handle (``record_audit`` commits per row, so the CLI's
    separate connection sees it), then run the CLI OFF the event loop — ``_audit_verify`` calls
    ``asyncio.run`` internally, which raises inside a running loop, so ``asyncio.to_thread`` gives it a
    fresh loop + its own pool against the same server DB."""
    from messagefoundry.__main__ import main
    from tests._phi_gate_provisions import delenv_at_rest_opt_out, setenv_at_rest_opt_out

    # At enforce the CLI passes the enforcing posture (BACKLOG #2532), which refuses this leg's
    # self-signed certificate; at warn it passes none, as before.
    monkeypatch.setenv("MEFOR_SECURITY_ENFORCEMENT", "warn")
    # The chain is keyless, so verify it under the opt-out a keyless engine runs with: in a shell
    # whose settings require a key, a clean keyless walk exits 5 (vault BACKLOG #3054).
    setenv_at_rest_opt_out(monkeypatch)
    await store.record_audit("message_view", actor="alice", detail="v1")
    await store.record_audit("export", actor="bob", detail="e1")
    rc = await asyncio.to_thread(main, ["audit-verify"])  # backend from env; NO --db
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK:" in out and "verified 2" in out

    # Vault BACKLOG #3110, item 3: the same clean keyless chain from a shell whose settings require
    # a key exits 5 on this backend too. The exit is decided in the CLI, so this pins that nothing
    # backend-specific sits between the walk's flag and the code.
    delenv_at_rest_opt_out(monkeypatch)
    rc = await asyncio.to_thread(main, ["audit-verify"])
    captured = capsys.readouterr()
    assert rc == 5, (captured.out, captured.err)
    assert captured.out.startswith("NOT CHECKED: "), captured.out
    assert "WARNING: the audit chain is keyless" in captured.err, captured.err


async def test_audit_anchor_cli_server(store, capsys, monkeypatch) -> None:
    """BACKLOG #328: ``audit-anchor`` + ``audit-verify --expected-anchor`` on the LIVE server store.

    ``audit_anchor()`` is implemented separately per backend (``store.py`` / ``sqlserver.py`` /
    ``postgres.py``), so a SQLite-only test is not evidence for this one. The ``expected_anchor``
    COMPARISON is byte-equivalent across all three, so what this case actually exercises is this
    backend's own anchor SQL plus the CLI wrapper's connection handling.

    Same idiom as CLI-22 above: backend from ``MEFOR_STORE_*`` env, NO ``--db`` (the M-31 missing-DB
    guard is SQLite-only and inert here), driven through ``asyncio.to_thread`` because ``_audit_anchor``
    calls ``asyncio.run`` internally. The anchor is captured at RUNTIME and never written as a literal:
    DELETE does not reseed SQL Server IDENTITY, so a hard-coded count or head would be wrong."""
    from messagefoundry.__main__ import main
    from tests._phi_gate_provisions import setenv_at_rest_opt_out

    monkeypatch.setenv("MEFOR_SECURITY_ENFORCEMENT", "warn")  # as above (BACKLOG #2532)
    setenv_at_rest_opt_out(monkeypatch)  # a keyless chain, as above (vault BACKLOG #3054)

    await store.record_audit("message_view", actor="alice", detail="v1")
    await store.record_audit("export", actor="bob", detail="e1")

    rc = await asyncio.to_thread(main, ["audit-anchor"])  # backend from env; NO --db
    assert rc == 0
    anchor = capsys.readouterr().out.strip()
    count_text, _, head = anchor.partition(":")
    assert count_text == "2" and len(head) == 64

    # Round-trips against the unchanged chain.
    rc = await asyncio.to_thread(main, ["audit-verify", "--expected-anchor", anchor])
    assert rc == 0
    assert "OK:" in capsys.readouterr().out

    # Cut the NEWEST row: the walk still verifies the surviving prefix; only the anchor sees it.
    await store._execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
    rc = await asyncio.to_thread(main, ["audit-verify"])
    assert rc == 0
    assert "OK:" in capsys.readouterr().out
    rc = await asyncio.to_thread(main, ["audit-verify", "--expected-anchor", anchor])
    assert rc == 1
    assert "truncated or rewritten" in capsys.readouterr().out


def _chain_backend(store) -> ChainBackend:
    """The live SQL Server store, as ``tests/audit_chain_cases.py`` drives it."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    return server_chain_backend(
        "sqlserver",
        SqlServerStore,
        load_settings(environ=os.environ).store,
        store,
        # DELETE, not TRUNCATE: it leaves IDENTITY where it is, so `id` keeps climbing across cases
        # while `seq` restarts at 1 -- the two numbers these cases must never confuse.
        reset_sql="DELETE FROM audit_log",
    )


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.__name__)
async def test_audit_chain_case_on_sqlserver(store, case) -> None:
    """Vault BACKLOG #2594, on the real backend: the genesis row, the sequence number inside the
    MAC, the keyed-store rule and the key rotation, stated once in ``tests/audit_chain_cases.py``
    and run here against SQL Server's own append, read and applock statements. A SQLite-only run
    of those cases is not evidence for this backend."""
    await case(_chain_backend(store))


async def test_the_rekey_audit_command_is_gone_server(store, capsys) -> None:
    """``rekey-audit`` is deleted (vault BACKLOG #2594): the parser refuses the name on a server
    backend as on SQLite, before it opens anything."""
    from messagefoundry.__main__ import main

    with pytest.raises(SystemExit) as excinfo:
        await asyncio.to_thread(main, ["rekey-audit"])
    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


#: A synthetic TOTP secret for the rotate-key leg (BACKLOG #3510), derived so a secret scanner
#: reading the source sees no key-shaped literal.
_ROTATED_TOTP_SECRET = base64.b32encode(b"rotate-key-user-row!").decode("ascii")


async def test_rotate_key_cli_reencrypts_server_store(store, capsys, monkeypatch, tmp_path) -> None:
    """CLI-24: the ``rotate-key`` CLI wrapper (resolve_active_key + keyring from env + open_store dispatch
    + reencrypt_to_active) has only ever run against SQLite ``--db``; the underlying store method is
    covered on SS, but not the CLI wiring. Drive ``main(["rotate-key"])`` against the live SQL Server
    store: the backend + retired/active keyring come purely from ``MEFOR_STORE_*`` env (no ``--db``). The
    ``store`` fixture truncated every table, so rotation sees ONLY this test's key_a rows (no foreign-key
    leftover → no CipherError). After rotation every ciphertext carries the new active key's fingerprint
    and the message decrypts under key_b ALONE (retired key dropped) — end-to-end proof."""
    from messagefoundry.__main__ import main
    from messagefoundry.auth.service import AuthService
    from messagefoundry.config.settings import AuthSettings, load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    monkeypatch.chdir(
        tmp_path
    )  # isolate from any stray ./messagefoundry.toml (env wins, but be safe)
    settings = load_settings(environ=os.environ).store
    key_a, key_b = generate_key(), generate_key()
    # The rotation writer is NOT an object this test holds: main(["rotate-key"]) -> open_store ->
    # build_store_cipher(settings), i.e. write_v2=[store].aad_bind. Mirror that posture so the marker
    # this test expects is the one the CLI actually wrote, whichever way the aad_bind default sits.
    cipher_b = make_cipher(key_b, write_v2=settings.aad_bind)
    assert isinstance(cipher_b, AesGcmCipher)

    seed = await SqlServerStore.open(settings, cipher=make_cipher(key_a))
    try:
        mid = await seed.enqueue_message(channel_id="ch", raw=RAW, deliveries=[("d", RAW)])
        # BACKLOG #3510: a user row, so the leg proves the sealed record and its TOTP secret come
        # through the rotation too, not only the message cells.
        await seed.create_user(
            user_id="u-rot",
            username="rot",
            auth_provider="local",
            password_generated=False,
            audits=(),
        )
        await seed.set_totp_secret("u-rot", secret=_ROTATED_TOTP_SECRET)
        # Vault BACKLOG #5635: an open request another test left, sealed under its own key,
        # would stop this run. The fixture clears this table too; this test clears it again so
        # it does not rest on the fixture's table list.
        async with seed._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("DELETE FROM pending_approvals")
            await conn.commit()
    finally:
        await seed.close()

    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", key_b)  # new active
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEYS_RETIRED", key_a)  # old, decrypt-only bridge
    # At enforce the CLI passes the enforcing posture (BACKLOG #2532), which refuses this leg's
    # self-signed certificate; at warn it passes none, as before.
    monkeypatch.setenv("MEFOR_SECURITY_ENFORCEMENT", "warn")
    rc = await asyncio.to_thread(main, ["rotate-key"])  # asyncio.run inside → off the loop
    assert rc == 0
    assert "re-encrypted" in capsys.readouterr().out

    verify = await SqlServerStore.open(settings, cipher=cipher_b)  # key_b alone, no retired
    try:
        assert len(await verify.list_messages(allowed_channels=None)) == 1
        fetched = await verify.get_message(mid)
        assert fetched is not None
        assert fetched["raw"] == RAW  # decrypts under the new key alone
        blobs = await verify._fetchall(
            "SELECT raw AS v FROM messages UNION ALL SELECT payload FROM queue WHERE payload <> ''"
        )
        assert blobs  # at least messages.raw + the one outbound payload
        for r in blobs:
            assert r["v"].startswith(MARKER_PREFIX)
            assert r["v"].startswith(cipher_b.active_marker_prefix)  # active key, active format
        # The account resolves under key_b alone, re-sealed under it, its secret re-encrypted.
        sealer = verify.row_sealer()
        user = await AuthService(verify, AuthSettings())._load_user("u-rot")
        assert sealer is not None and user is not None and user.row is not None
        assert sealer.is_active(user.row.authz_seal)
        assert await verify.get_totp_secret("u-rot") == _ROTATED_TOTP_SECRET
    finally:
        await verify.close()


# =====================================================================================================
# P1 batch 4 — STOREF-11: the ingress document-detach PIPELINE on real SQL Server (#149, ADR 0105
# Phase 1a). SS advertises supports_streaming_attachments=True and implements put_attachment /
# read_attachment / sweep_orphan_attachments + enqueue_ingress(attachment_refs=) (the two-object commit),
# so the SAME over-threshold OBX-5 ED detach that tests/test_ingress_document_detach.py exercises on
# SQLite runs identically here. Those SQLite tests, plus the store-level two-object-commit tests already
# in this file, cover the pieces separately; this block drives the runner end-to-end
# (RegistryRunner._handle_inbound / _detach_documents) against the LIVE server store — the piece the
# server legs were missing. Every assertion is deterministic (no sleeps, no kills); synthetic HL7 only.
# =====================================================================================================


def _big_b64(nbytes: int) -> str:
    """A big UNBROKEN base64 string standing in for a base64 PDF sitting in OBX-5.5 (synthetic)."""
    return base64.b64encode(b"P" * nbytes).decode("ascii")


def _hl7_with_doc(b64: str) -> str:
    """A minimal MDM^T02 carrying one OBX-5 ED Base64 document (``^Application^PDF^Base64^<b64>``)."""
    return (
        "MSH|^~\\&|APP|FAC|RCV|RCVF|20260101120000||MDM^T02|MSGID001|P|2.5\r"
        "EVN|T02|20260101120000\r"
        "PID|1||MRN123^^^FAC||DOE^JOHN\r"
        f"OBX|1|ED|PDF^Report||^Application^PDF^Base64^{b64}||||||F\r"
    )


def _stream_ack_code(ack: str | None) -> str | None:
    """The MSA-1 acknowledgement code (AA/AE/AR) from a framed HL7 ACK string, or None."""
    if ack is None:
        return None
    for seg in ack.replace("\n", "\r").split("\r"):
        if seg.startswith("MSA|"):
            return seg.split("|")[1]
    return None


def _streaming_ic(
    *, threshold: int | None = 500, max_message_bytes: int | None = None, strict: bool = False
) -> InboundConnection:
    return InboundConnection(
        name="IB_STREAM",
        spec=ConnectionSpec(ConnectorType.MLLP, {"host": "127.0.0.1", "port": 0}),
        router="r",
        content_type=ContentType.HL7V2,
        validation=Validation(strict=strict),
        stream_threshold_bytes=threshold,
        max_message_bytes=max_message_bytes,
    )


def _streaming_registry(ic: InboundConnection) -> Registry:
    reg = Registry()
    reg.add_inbound(ic)
    reg.add_router("r", lambda m: [])  # no-op router; ingress never routes in these tests
    return reg


async def _only_message(store) -> dict:
    """The single ``messages`` row (the fixture truncates, and each test drives one inbound)."""
    rows = await store._fetchall("SELECT status, raw, error FROM messages")
    assert len(rows) == 1
    return dict(rows[0])


async def _attachment_count(store) -> int:
    row = await store._fetchone("SELECT COUNT(*) AS n FROM attachment")
    return int(row["n"])


async def test_over_threshold_detaches_verbatim_ss(store) -> None:
    b64 = _big_b64(2000)  # ~2668 base64 chars, well over the 500-byte message threshold
    raw = _hl7_with_doc(b64)
    ic = _streaming_ic(threshold=500)
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    ack = await runner._handle_inbound(ic, raw.encode("utf-8"))

    assert _stream_ack_code(ack) == "AA"
    row = await _only_message(store)
    assert row["status"] == MessageStatus.RECEIVED.value
    skeleton = row["raw"]
    # The skeleton is SMALL (the bulky base64 is gone) and the other segments are intact.
    assert len(skeleton) < len(raw)
    assert "DOE^JOHN" in skeleton and "EVN|T02" in skeleton
    assert b64 not in skeleton  # the document was lifted out
    # OBX-5.5 now holds a live ref handle whose content address is the sha256 of the verbatim base64.
    obx5_5 = Message.parse(skeleton).field("OBX-5.5")
    assert obx5_5 is not None and is_doc_ref(obx5_5)
    ref, content_type = parse_doc_ref(obx5_5)
    assert ref == _hashlib.sha256(b64.encode("utf-8")).hexdigest()
    assert content_type == "Application"
    # The attachment holds the EXACT base64 bytes on the server store, increffed once by the ingress commit.
    assert await _a_refcount(store, ref) == 1
    assert "".join(await _a_read(store, ref)) == b64
    assert await _a_chunks(store, ref) == len(list(chunk_b64(b64)))


async def test_below_threshold_byte_identical_ss(store) -> None:
    b64 = _big_b64(50)  # small; the whole message stays under the 5000-byte threshold
    raw = _hl7_with_doc(b64)
    assert len(raw) < 5000
    ic = _streaming_ic(threshold=5000)
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    ack = await runner._handle_inbound(ic, raw.encode("utf-8"))

    assert _stream_ack_code(ack) == "AA"
    row = await _only_message(store)
    assert row["status"] == MessageStatus.RECEIVED.value
    assert row["raw"] == raw  # BYTE-IDENTICAL: no detach, no re-encode
    assert await _attachment_count(store) == 0  # no attachment row


async def test_over_max_message_bytes_naks_ar_ss(store) -> None:
    b64 = _big_b64(4000)
    raw = _hl7_with_doc(b64)
    # Cap below the body but at/above the threshold: admitted past the threshold gate, then rejected by the
    # total cap (Peek.parse) → NAK AR + ERROR, before any detach.
    ic = _streaming_ic(threshold=500, max_message_bytes=1000)
    assert len(raw) > 1000
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    ack = await runner._handle_inbound(ic, raw.encode("utf-8"))

    assert _stream_ack_code(ack) == "AR"
    row = await _only_message(store)
    assert row["status"] == MessageStatus.ERROR.value
    assert "exceeds max size" in row["error"]
    assert await _attachment_count(store) == 0


async def test_stream_inflight_budget_naks_ar_ss(store) -> None:
    b64 = _big_b64(2000)
    raw = _hl7_with_doc(b64)
    ic = _streaming_ic(threshold=500)
    runner = RegistryRunner(
        _streaming_registry(ic),
        store,
        stream_inflight_budget_bytes=10,
        egress=EgressSettings(deny_by_default=False),
    )

    ack = await runner._handle_inbound(ic, raw.encode("utf-8"))

    # The body alone is over the whole budget, so no re-send could fit: final, AR (BACKLOG #5078).
    assert _stream_ack_code(ack) == "AR"
    row = await _only_message(store)
    assert row["status"] == MessageStatus.ERROR.value
    assert "streaming detach failed" in row["error"]
    assert (
        await _attachment_count(store) == 0
    )  # nothing written (budget checked before put_attachment)
    assert runner._stream_inflight_bytes == 0  # counter released in the finally


async def test_ack_fires_after_skeleton_and_incref_commit_ss(store) -> None:
    # When _handle_inbound returns AA, the RECEIVED skeleton row AND the attachment incref are already
    # durable (the two-object commit) — count-and-log holds on the server store.
    b64 = _big_b64(1500)
    ic = _streaming_ic(threshold=500)
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    ack = await runner._handle_inbound(ic, _hl7_with_doc(b64).encode("utf-8"))
    assert _stream_ack_code(ack) == "AA"

    row = await _only_message(store)
    assert row["status"] == MessageStatus.RECEIVED.value
    ref, _ = parse_doc_ref(Message.parse(row["raw"]).field("OBX-5.5"))
    assert await _a_refcount(store, ref) == 1  # incref durable at the moment AA is available


async def test_crash_orphan_sweep_and_rerun_dedups_ss(store) -> None:
    # Simulate a crash AFTER put_attachment (refcount 0) but BEFORE the skeleton commit: _detach_documents
    # stores the attachment, then the process dies before enqueue_ingress. No ACK was sent.
    b64 = _big_b64(1500)
    raw = _hl7_with_doc(b64)
    ic = _streaming_ic(threshold=500)
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    skeleton, refs = await runner._detach_documents(ic, raw)
    assert len(refs) == 1
    ref = refs[0]
    assert await _a_refcount(store, ref) == 0  # orphan: stored, never increffed (no commit, no ACK)

    # The Phase-0 startup sweep reclaims the refcount-0 orphan so no PHI chunk is left at rest.
    assert await store.sweep_orphan_attachments() == 1
    assert await _a_refcount(store, ref) is None

    # The sender resends (no ACK) → a full re-run re-derives identically: same ref (dedup on sha256), one
    # attachment at refcount 1, verbatim bytes recovered, RECEIVED.
    ack = await runner._handle_inbound(ic, raw.encode("utf-8"))
    assert _stream_ack_code(ack) == "AA"
    assert await _a_refcount(store, ref) == 1
    assert "".join(await _a_read(store, ref)) == b64


async def test_strict_downgraded_to_header_only_over_threshold_ss(store, monkeypatch) -> None:
    # Over the streaming threshold, whole-body hl7apy validation is NOT invoked (header-only downgrade) —
    # the detached document is opaque, so the header parse Peek already did is the validation seam.
    def _boom(text, *, expected_version=None):
        raise AssertionError("whole-body validate must not run over the streaming threshold")

    monkeypatch.setattr(wiring_runner, "validate", _boom)
    b64 = _big_b64(2000)
    ic = _streaming_ic(threshold=500, strict=True)
    runner = RegistryRunner(
        _streaming_registry(ic), store, egress=EgressSettings(deny_by_default=False)
    )

    ack = await runner._handle_inbound(ic, _hl7_with_doc(b64).encode("utf-8"))
    assert _stream_ack_code(ack) == "AA"  # RECEIVED, not blocked by (skipped) strict validation
    assert (await _only_message(store))["status"] == MessageStatus.RECEIVED.value


async def test_http_grant_deny_audit_precision(store) -> None:
    """RBAC-4 (ASVS 16.3.2) on the real SQL Server backend: the HTTP ``require()`` grant/deny audit set
    is EXACT and the ``method != "GET"`` guard REFUSES to audit a sensitive-permission READ. Reuses the
    single source-of-truth helper from the SQLite suite so this live-server leg proves the deny/grant
    row is actually written by ``record_audit`` / read by ``list_audit`` on SQL Server — not just SQLite."""
    from tests.test_auth_hardening import _assert_http_grant_deny_precision

    await _assert_http_grant_deny_precision(store)


# --- ADR 0150: the client address column, on real SQL Server ----------------------------------------


async def test_audit_client_recorded_and_chained(store) -> None:
    """The address round-trips through record_audit/list_audit on the real backend, a `system` write
    stays NULL rather than inheriting it, and the chain verifies across both row shapes."""
    await store.record_audit("messages.export", actor="alice", client="10.4.2.9")
    await store.record_audit("retention.purge", actor="system")  # engine-internal: no client
    rows = [dict(r) for r in await store.list_audit(limit=2)]
    assert rows[0]["action"] == "retention.purge" and rows[0]["client"] is None
    assert rows[1]["client"] == "10.4.2.9"
    ok, message = await store.verify_audit_chain()
    assert ok, message


# --- ASVS 11.3.4: the persisted per-key AES-GCM invocation bound -------------
# These exercise the BACKEND-SPECIFIC upsert SQL (the only place it runs at all). The offline unit
# suite in tests/test_asvs_gcm_invocation_bound.py covers the arithmetic on SQLite; nothing but this
# gated leg proves the SQL Server statement is even syntactically valid, so a skip here is a real
# coverage hole, not a formality.


async def test_cipher_invocations_upsert_is_atomic_and_additive(store) -> None:
    key_id = f"testkey-{uuid4().hex[:12]}"
    assert await store.cipher_invocations(key_id) == 0  # an unknown key reads as zero, never raises

    assert await store.add_cipher_invocations(key_id, 100) == 100  # INSERT arm
    assert await store.add_cipher_invocations(key_id, 50) == 150  # UPDATE arm accumulates
    assert await store.cipher_invocations(key_id) == 150

    # Concurrent adds against one row: the whole point of the atomic upsert is that N processes on the
    # one unified store aggregate rather than clobber. A last-write-wins upsert would land on 151.
    await asyncio.gather(*(store.add_cipher_invocations(key_id, 1) for _ in range(20)))
    assert await store.cipher_invocations(key_id) == 170


async def test_cipher_invocations_are_keyed_per_key_id(store) -> None:
    a = f"testkey-{uuid4().hex[:12]}"
    b = f"testkey-{uuid4().hex[:12]}"
    await store.add_cipher_invocations(a, 7)
    await store.add_cipher_invocations(b, 3)
    # Rotation semantics: a new key_id is an independent row, and the old one is untouched.
    assert await store.cipher_invocations(a) == 7
    assert await store.cipher_invocations(b) == 3


async def test_a_pre_tag_cipher_meta_row_is_folded_once(store) -> None:
    # BACKLOG #3421: a row keyed on the bare id, as a release before scheme tags wrote it, keeps its
    # count. The DELETE's row lock, held to the commit, makes concurrent adds fold it exactly once.
    key_id = uuid4().hex[:16]
    await store._execute(
        "INSERT INTO cipher_meta (key_id, invocations, updated_at) VALUES (?, 100, 0)", (key_id,)
    )
    assert await store.cipher_invocations(key_id) == 100
    await asyncio.gather(*(store.add_cipher_invocations(key_id, 1) for _ in range(10)))
    assert await store.cipher_invocations(key_id) == 110
    rows = await store._fetchall(
        "SELECT key_id FROM cipher_meta WHERE key_id IN (?, ?)", (key_id, cipher_meta_key(key_id))
    )
    assert [r["key_id"] for r in rows] == [cipher_meta_key(key_id)]


async def test_checkpoint_is_a_noop_without_a_bounded_cipher(store) -> None:
    # The gated fixtures open with the default (identity) cipher, so there is no birthday budget to
    # bound and the checkpoint must return None rather than writing a row.
    assert await store.checkpoint_cipher_invocations() is None


async def test_the_BOUNDED_path_survives_a_keyed_reopen(store) -> None:
    """The bound END TO END on the SQL Server store of record, not just the upsert primitive.

    The fixture above opens with the IDENTITY cipher, so it exercises none of the enable-and-reserve
    inside ``SqlServerStore.open``, the close-time settlement, or the persistence across a reopen. A
    keyed handle is the only way those run here at all."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.gcm_bound import GCM_RESERVE_BLOCK
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    k = generate_key()
    cipher = make_cipher(k)
    key_id = cipher.active_key_id
    try:
        keyed = await SqlServerStore.open(settings, cipher=cipher)
        try:
            assert cipher.invocation_bound_enabled, (
                "open() must enable + reserve BEFORE the first write"
            )
            assert await keyed.cipher_invocations(key_id) >= GCM_RESERVE_BLOCK
            for _ in range(5):
                await keyed.enqueue_ingress(channel_id="IB", raw=RAW)
            spent = cipher.cumulative_invocations()
            assert 0 < spent < GCM_RESERVE_BLOCK
        finally:
            await keyed.close()  # settles to the exact spend

        reopened_cipher = make_cipher(k)
        reopened = await SqlServerStore.open(settings, cipher=reopened_cipher)
        try:
            # The requirement: the KEY's lifetime figure survives the process, on this backend.
            assert reopened_cipher.cumulative_invocations() == spent
            await reopened.enqueue_ingress(channel_id="IB", raw=RAW)
            assert reopened_cipher.cumulative_invocations() > spent
        finally:
            await reopened.close()
    finally:
        # Shared-DB hygiene: drop this test's encrypted rows + counter row (the fixture clears on entry,
        # but a later keyless open must never meet ciphertext it cannot read).
        cleanup = await SqlServerStore.open(settings, cipher=make_cipher(k))
        try:
            async with cleanup._pool.acquire() as conn:
                cur = await conn.cursor()
                for table in ("message_events", "queue", "response", "messages"):
                    await cur.execute(f"DELETE FROM {table}")  # FK order: children first
                await cur.execute(
                    "DELETE FROM cipher_meta WHERE key_id = ?", (cipher_meta_key(key_id),)
                )
                await conn.commit()
        finally:
            await cleanup.close()


async def test_session_rotation_contract(store) -> None:
    """ASVS 7.2.4: rotate_session is a pure re-key — old hash dead, every other column carried
    forward, replay and revoked rows refused. Extra-free shared contract, so this leg actually runs
    it rather than importorskip-skipping."""
    from tests._session_rotation_contract import assert_session_rotation_contract

    await assert_session_rotation_contract(store)


async def test_session_seal_contract(store) -> None:
    """BACKLOG #2592: session-row integrity seals, the same contract the SQLite suite runs, on a
    keyed handle. ``raw`` runs each statement on a pooled connection, outside the store's helpers.
    The fixture clears the session and user tables on the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._session_seal_contract import assert_session_columns, assert_session_seal_contract

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async def columns() -> set[str]:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(
                    "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('sessions')"
                )
                return {str(r[0]) for r in await cur.fetchall()}

        await assert_session_seal_contract(keyed, raw)
        assert_session_columns(await columns())
    finally:
        await keyed.close()


async def test_every_account_revoke_contracts(store) -> None:
    """BACKLOG #5091 and #2614: the global session epoch's contract, a revoke racing sign-ins, and
    the every-account revoke's own contract, on a keyed handle. Run here because the leg runs this
    file and not ``tests/test_b5091_global_session_epoch.py`` or ``tests/test_b2614_revoke_all.py``.
    The race is the lock-order check ``SqlServerStore.revoke_all_sessions`` states: a cycle would
    raise the server's deadlock error out of it. The fixture clears the session and user tables on
    the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests.test_b2614_revoke_all import assert_revoke_all_contract
    from tests.test_b5091_global_session_epoch import (
        assert_global_epoch_contract,
        assert_revoke_all_races_sign_ins,
    )

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        await assert_global_epoch_contract(keyed, raw)
        await assert_revoke_all_races_sign_ins(keyed)
        await assert_revoke_all_contract(keyed, raw)
    finally:
        await keyed.close()


async def test_user_seal_contract(store) -> None:
    """BACKLOG #2592: the sealed user record, the same contract the SQLite suite runs, on a keyed
    handle, with the round trip that pins the canonical bytes (AC-19). ``raw`` runs each statement
    on a pooled connection, outside the store's helpers. The fixture clears the user and role
    tables on the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._user_seal_contract import (
        assert_user_columns,
        assert_user_record_round_trips,
        assert_user_seal_contract,
    )

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async def columns() -> set[str]:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(
                    "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('users')"
                )
                return {str(r[0]) for r in await cur.fetchall()}

        assert_user_columns(await columns())
        await assert_user_record_round_trips(keyed)
        await assert_user_seal_contract(keyed, raw)
    finally:
        await keyed.close()


async def test_notice_gate_seal_contract(store) -> None:
    """BACKLOG #5629: the startup security-notice gate weighs only sealed records, the same
    contract the SQLite suite runs, on a keyed handle. The fixture clears the user and role
    tables on the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._notice_gate_seal_contract import assert_notice_gate_reads_sealed_rows

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        await assert_notice_gate_reads_sealed_rows(keyed, raw)
    finally:
        await keyed.close()


async def test_role_seal_contract(store) -> None:
    """BACKLOG #2592: sealed custom role definitions and the sealed AD group-to-role map, the same
    contract the SQLite suite runs, on a keyed handle, with the role table's columns pinned to the
    record the seal covers. ``raw`` runs each statement on a pooled connection, outside the store's
    helpers. The fixture clears the role and map tables on the next entry."""
    from dataclasses import fields

    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from messagefoundry.store.store import RoleRow
    from tests._role_seal_contract import assert_role_seal_contract

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async with keyed._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('roles')")
            columns = {str(r[0]) for r in await cur.fetchall()}
        assert columns == {f.name for f in fields(RoleRow)}
        await assert_role_seal_contract(keyed, raw)
    finally:
        await keyed.close()


async def test_reseal_outcome_contract(store) -> None:
    """Vault BACKLOG #5635: ``reencrypt_to_active`` records what its re-seal passes left under a
    key it does not hold, for ``rotate-key`` to read, on a keyed handle. ``raw`` runs each
    statement outside the store's helpers. The fixture clears the tables on the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._reseal_outcome_contract import assert_reseal_outcome_contract

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        await assert_reseal_outcome_contract(keyed, raw)
    finally:
        await keyed.close()


async def test_approval_seal_contract(store) -> None:
    """BACKLOG #2592: sealed dual-control approval requests, the same contract the SQLite suite
    runs, on a keyed handle, with the table's columns pinned to the record the seal covers. ``raw``
    runs each statement on a pooled connection, outside the store's helpers. The contract keys every
    assertion on the requests it files, because this table is shared across tests."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._approval_seal_contract import (
        assert_approval_columns,
        assert_approval_seal_contract,
    )

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async with keyed._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute(
                "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('pending_approvals')"
            )
            columns = {str(r[0]) for r in await cur.fetchall()}
        assert_approval_columns(columns)
        await assert_approval_seal_contract(keyed, raw)
    finally:
        await keyed.close()


async def test_rotation_moves_an_approval_tombstone_to_the_active_key(store) -> None:
    """BACKLOG #3638: the re-seal pass moves a rejected request's tombstone to the active key and
    still refuses one changed outside the store, the same contract the SQLite suite runs. The table
    is shared across tests, so its refused counts are not pinned here."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._approval_seal_contract import assert_tombstone_reseal_contract
    from tests._session_seal_contract import RawSql

    async def open_store(key: str, retired: tuple[str, ...]) -> SqlServerStore:
        return await SqlServerStore.open(
            load_settings(environ=os.environ).store, cipher=make_cipher(key, list(retired))
        )

    def raw_for(keyed: SqlServerStore) -> RawSql:
        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        return raw

    first, second = await assert_tombstone_reseal_contract(open_store, raw_for)
    # Only the contract's rows verify under its two keys: the sound request and the tombstone.
    assert first[0] == 2 and second[0] == 0


async def test_a_role_delete_racing_a_grant_leaves_no_dangling_role_row(store) -> None:
    """BACKLOG #2592: this backend has the ``user_roles`` role foreign key too, so a grant that
    commits while its custom role is deleted fails the delete rather than leaving a sealed role row
    with no role behind it. The race is made, not hoped for: ``tests/_user_seal_contract.py`` runs
    the grant on a second connection inside the delete."""
    import pyodbc

    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._user_seal_contract import assert_role_delete_race_refused

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key())
    )
    try:
        await assert_role_delete_race_refused(keyed, pyodbc.IntegrityError)
    finally:
        await keyed.close()


async def test_queue_tag_contract(store) -> None:
    """BACKLOG #2593: the queue payload's routing tag, the same contract the SQLite suite runs, on a
    keyed handle under the cell-bound writer. ``raw`` and ``fetch`` run on pooled connections,
    outside the store's helpers. The ``store`` fixture clears the queue tables on the next entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._queue_tag_contract import assert_queue_tag_contract

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store,
        cipher=make_cipher(generate_key(), write_v2=True),
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async def fetch(sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                names = [c[0] for c in cur.description]
                rows = [dict(zip(names, r, strict=True)) for r in await cur.fetchall()]
                await conn.commit()
                return rows

        await assert_queue_tag_contract(
            keyed, raw, fetch, store_once=False, claim_reads_body_ref=False
        )
    finally:
        await keyed.close()


def _raw_adapters(s) -> tuple[Any, Any]:
    """``(raw, fetch)`` for the contracts below, on pooled connections, outside the store."""

    async def raw(sql: str, params: tuple[Any, ...]) -> None:
        async with s._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute(sql, params)
            await conn.commit()

    async def fetch(sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
        async with s._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute(sql, params)
            names = [c[0] for c in cur.description]
            rows = [dict(zip(names, r, strict=True)) for r in await cur.fetchall()]
            await conn.commit()
            return rows

    return raw, fetch


@pytest.mark.parametrize("keyed", [False, True], ids=["keyless", "keyed"])
@pytest.mark.parametrize("case", ERASED_REPLY_CASES)
async def test_erased_reply_contract(store, case, keyed) -> None:
    """BACKLOG #1560: a replay never re-ingresses a reply retention erased, the same contract the
    SQLite suite runs, on both cipher shapes."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    raw, fetch = _raw_adapters(store)
    if not keyed:
        await case(store, fetch, raw)
        return
    sealed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        await case(sealed, fetch, raw)
    finally:
        await sealed.close()


@pytest.mark.parametrize("spoil", UNDECRYPTABLE_REPLY_SPOILS, ids=lambda s: s.__name__)
async def test_undecryptable_reply_contract(store, spoil) -> None:
    """BACKLOG #4995: a reply body that does not decrypt is dead-lettered with its reference kept and
    the loopback lane moves, the same contract the SQLite suite runs, on a keyed handle."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests import _undecryptable_reply_contract as contract

    raw, fetch = _raw_adapters(store)
    sealed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        await contract.assert_lane_moves_past_an_undecryptable_reply(sealed, fetch, raw, spoil)
    finally:
        await sealed.close()


@pytest.mark.parametrize("case", UNDECRYPTABLE_HANDOFF_CASES, ids=lambda c: c.__name__)
async def test_handoff_containment_contract(store, case) -> None:
    """BACKLOG #5727: the handoff's containment, the same contract the SQLite suite runs."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    raw, fetch = _raw_adapters(store)
    sealed = await SqlServerStore.open(
        load_settings(environ=os.environ).store, cipher=make_cipher(generate_key(), write_v2=True)
    )
    try:
        await case(sealed, fetch, raw)
    finally:
        await sealed.close()


@pytest.mark.parametrize("case", KEYLESS_BLANK_CASES, ids=lambda c: c.__name__)
async def test_keyless_blank_contract(store, case) -> None:
    """BACKLOG #3495: the first keyed open seals a live empty row, the same contract the SQLite suite
    runs. The ``store`` fixture is the keyless handle, and it clears ``keyed_surface`` on entry."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    key = generate_key()

    async def open_keyed(**kw: Any) -> SqlServerStore:
        return await SqlServerStore.open(
            load_settings(environ=os.environ).store,
            cipher=keyed_cipher(make_cipher, key, **kw),
        )

    raw, fetch = _raw_adapters(store)
    await case(store, open_keyed, fetch, raw)


async def test_cell_tag_contract(store) -> None:
    """BACKLOG #2593: message cells bound to their channel and preset criteria to their owner, the
    same contract the SQLite suite runs, on a keyed handle under the cell-bound writer. ``raw`` and
    ``fetch`` run on pooled connections, outside the store's helpers."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore
    from tests._cell_tag_contract import assert_cell_tag_contract

    keyed = await SqlServerStore.open(
        load_settings(environ=os.environ).store,
        cipher=make_cipher(generate_key(), write_v2=True),
    )
    try:

        async def raw(sql: str, params: tuple[Any, ...]) -> None:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                await conn.commit()

        async def fetch(sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
            async with keyed._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(sql, params)
                names = [c[0] for c in cur.description]
                rows = [dict(zip(names, r, strict=True)) for r in await cur.fetchall()]
                await conn.commit()
                return rows

        await assert_cell_tag_contract(keyed, raw, fetch)
    finally:
        await keyed.close()


async def test_session_supersession_contract(store) -> None:
    """BACKLOG #2146: supersede_session revokes and returns in one transaction, so a rotation after
    it fails closed. Extra-free shared contract, run here as on SQLite."""
    from tests._session_rotation_contract import assert_session_supersession_contract

    await assert_session_supersession_contract(store)


async def test_session_lineage_contract(store) -> None:
    """Vault BACKLOG #3028: a rotation links the hash it retired, the supersession follows the
    links inside its window, and the purge drops them past it. Extra-free shared contract."""
    from tests._session_rotation_contract import assert_session_lineage_contract

    await assert_session_lineage_contract(store)


async def test_session_cap_contract(store) -> None:
    """BACKLOG #1900: the per-user cap counts only LIVE sessions. What this leg executes that no
    other does: ``TOP (?)`` ahead of the subquery's WHERE, which binds ``keep`` before the liveness
    parameters rather than after them. Extra-free shared contract, so it actually runs."""
    from tests._session_cap_contract import assert_session_cap_contract

    await assert_session_cap_contract(store)


# --- the per-message finalize lock, under real concurrency -----------------------------------------


async def test_concurrent_mark_done_finalizes_processed_every_round(store) -> None:
    """Both destinations of ONE message complete at the same moment, every round -> PROCESSED.

    Pins the per-message ``sp_getapplock`` finalize lock as the SINGLE authority on disposition.
    ``tests/_finalize_race_contract`` carries the property, the mechanism and the measurement behind
    the round count; the shared module is what keeps this leg and the Postgres one asking the same
    question rather than two hand-synced copies drifting apart.

    This backend's own lock-removed result is recorded in that module too; read it there rather
    than here. The negative control below re-measures it whenever the gated ``sqlserver-store`` job
    runs, and that job's log carries the printed line.
    """
    from tests._finalize_race_contract import assert_concurrent_finalize_reaches_processed

    await assert_concurrent_finalize_reaches_processed(store)


async def test_concurrent_mark_done_strands_rounds_without_the_finalize_applock(
    store, monkeypatch, capsys
) -> None:
    """NEGATIVE CONTROL for the test above: with ONLY the finalize applock removed, the race shows.

    WHY THIS EXISTS (BACKLOG #1610). A race test that passes proves nothing unless it can also fail:
    the benign interleaving can win every round over a store carrying no lock at all. The Postgres
    arm was shown to fail with its lock removed, and two CI jobs showed the same here (recorded in
    ``tests/_finalize_race_contract``). A recorded sample is not a standing proof, so this control
    re-runs the proof instead of relying on the record. This test is a STANDING
    expected-red-under-patch control: it removes the lock on every run and
    asserts the race is observable, so a change that made the test above blind (a pool of one, a
    serialised ``mark_done``, a round body that stopped racing) turns THIS test red instead of
    leaving the positive test green for the wrong reason.

    ONLY the finalize lock is removed. ``SqlServerStore._applock`` also takes at least the schema
    and audit-append locks, so it is wrapped, not replaced: a resource starting
    ``mefor:finalize:`` is skipped and counted, everything else runs. Every ``mark_done`` must skip
    at least once, so a renamed resource string, or a finalize that stopped going through
    ``_applock`` (the batched and sync twins issue ``sp_getapplock`` directly), fails this loudly
    rather than passing it with the lock still in place.

    The per-round failure rate is printed outside pytest's capture, so the ``sqlserver-store`` job
    log carries it on a pass as well as a failure. That line is this backend's measurement.
    """
    from tests._finalize_race_contract import FINALIZE_RACE_ROUNDS, count_round_statuses

    real_applock = store._applock
    skipped = 0

    async def _applock_without_finalize(
        cur: Any, resource: str, *, timeout_ms: int | None = None
    ) -> None:
        nonlocal skipped
        if resource.startswith("mefor:finalize:"):
            skipped += 1
            return
        await real_applock(cur, resource, timeout_ms=timeout_ms)

    monkeypatch.setattr(store, "_applock", _applock_without_finalize)

    statuses = await count_round_statuses(store, rounds=FINALIZE_RACE_ROUNDS)
    missed = FINALIZE_RACE_ROUNDS - statuses[MessageStatus.PROCESSED.value]
    with capsys.disabled():
        print(
            f"\n[#1610 control] finalize applock removed: {missed} of {FINALIZE_RACE_ROUNDS} rounds "
            f"not PROCESSED ({missed / FINALIZE_RACE_ROUNDS:.2f} per round); statuses "
            f"{dict(statuses)}; {skipped} finalize applock calls skipped"
        )

    assert skipped >= 2 * FINALIZE_RACE_ROUNDS, (
        f"{skipped} finalize applock calls skipped for {2 * FINALIZE_RACE_ROUNDS} mark_done calls, "
        "so some finalize still took its lock -- the resource was renamed, or mark_done stopped "
        "finalizing through _applock; this control did not remove the lock it claims to"
    )
    assert missed > 0, (
        f"all {FINALIZE_RACE_ROUNDS} rounds reached PROCESSED with the finalize applock removed, so "
        "the positive test above cannot fail on this backend. Causes include at least: a per-round "
        "race rate low enough for 30 rounds to miss, a round body that no longer races, a pool that "
        "serialises the two mark_done calls, or a new serialisation inside mark_done"
    )


async def test_record_connection_events_writes_a_burst_all_or_nothing(store) -> None:
    """BACKLOG #1731: the drainer's burst writer. Every row lands with the singular's scrub, seal and
    AAD binding, and a burst that fails part-way writes none of its rows."""
    from messagefoundry.store.store import ConnectionEventWrite

    def ev(kind: str, now: float, **over: object) -> ConnectionEventWrite:
        e = ConnectionEventWrite(
            connection="IB_BURST",
            transport="mllp",
            direction="inbound",
            kind=kind,
            peer_host="10.0.0.1",
            message_id=None,
            reason=None,
            now=now,
        )
        e.update(over)  # type: ignore[typeddict-item]
        return e

    await store.record_connection_events(
        [
            ev("established", 100.0),
            ev("closed", 101.0, reason="clean eof"),
            ev(
                "connection_lost",
                102.0,
                connection="OB_BURST",
                direction="outbound",
                peer_host=None,
                message_id="m-1",
                reason="connect refused",
            ),
        ]
    )
    events = await store.list_connection_events(allowed_channels=None)
    assert [(e.kind, e.reason) for e in events] == [
        ("connection_lost", "connect refused"),
        ("closed", "clean eof"),
        ("established", None),
    ]
    assert events[0].message_id == "m-1" and events[0].direction == "outbound"
    assert events[2].peer_host == "10.0.0.1"

    # THE FAILING ROW IS REJECTED BY THE SERVER, not by the driver: a NULL into ``connection``,
    # which is NVARCHAR(256) NOT NULL. pyodbc binds NULL happily, so row 2 fails at the server with
    # row 1 already executed on the same cursor -- which is exactly the state the rollback has to
    # undo. A value the driver refuses would prove less: the failure would land at bind time and say
    # nothing about what the server had accepted.
    with pytest.raises(Exception):  # noqa: B017 -- pyodbc's IntegrityError, via its base
        await store.record_connection_events(
            [ev("established", 200.0), ev("closed", 201.0, connection=None)]
        )
    # Asserted on the CONTENT, not the count: what a missing rollback would leave behind is the
    # ts=200.0 row, and naming it is what tells "rolled back" from "never arrived".
    assert sorted(e.ts for e in await store.list_connection_events(allowed_channels=None)) == [
        100.0,
        101.0,
        102.0,
    ]

    await store.record_connection_events([])  # an empty burst is a no-op
    assert len(await store.list_connection_events(allowed_channels=None)) == 3


# --- BACKLOG #1628: RCSI off + a login that cannot enable it refuses the open (gated) -------------


async def test_open_refuses_a_least_privilege_login_on_an_rcsi_off_database() -> None:
    """The branch CI's ``sa`` login can never reach on its own: a principal WITHOUT ``ALTER
    DATABASE`` opening a store whose database has READ_COMMITTED_SNAPSHOT off. Under locking READ
    COMMITTED the finalizer deadlocks (Fable packet 4, P4-05), so the open must REFUSE rather than
    warn and run. Fable packet 4 marked this branch "by reading" because no run used a denied
    principal; this one does.

    A purpose-made scratch database (RCSI explicitly OFF) and a purpose-made login holding exactly
    the docs/DEPLOY-SERVER-DB.md §1.1 grant, so the shared ``MessageFoundry`` database and its RCSI
    setting are never touched. The positive control flips RCSI on as ``sa`` and re-runs the same
    probe as the same login: it must then pass, which ties the refusal to the RCSI state rather than
    to a login that cannot connect at all."""
    import contextlib
    import secrets

    import aioodbc

    from messagefoundry.config.settings import SqlAuth, load_settings
    from messagefoundry.store.sqlserver import SqlServerStore, connection_string

    base = load_settings(environ=os.environ).store
    suffix = uuid4().hex[:12]  # [0-9a-f] only, so the names need no quoting beyond brackets
    db = f"mefor_rcsi_off_{suffix}"
    login = f"mefor_rcsi_lp_{suffix}"
    password = "Px9_" + secrets.token_urlsafe(24)  # generated per run; [A-Za-z0-9_-] only

    async def _admin(database: str, *statements: str) -> None:
        """Run DDL as the configured (sa) principal on an AUTOCOMMIT connection: CREATE DATABASE and
        ALTER DATABASE are refused inside a transaction. Identifiers cannot be bound as parameters,
        which is why every name above is generated from hex and never taken from input."""
        dsn = connection_string(base.model_copy(update={"database": database}))
        conn = await aioodbc.connect(dsn=dsn, autocommit=True, timeout=base.connect_timeout)
        try:
            cur = await conn.cursor()
            for stmt in statements:
                await cur.execute(stmt)
        finally:
            await conn.close()

    async def _rcsi_state() -> int:
        dsn = connection_string(base.model_copy(update={"database": "master"}))
        conn = await aioodbc.connect(dsn=dsn, autocommit=True, timeout=base.connect_timeout)
        try:
            cur = await conn.cursor()
            await cur.execute(
                "SELECT is_read_committed_snapshot_on FROM sys.databases WHERE name=?", (db,)
            )
            row = await cur.fetchone()
        finally:
            await conn.close()
        assert row is not None, f"scratch database {db} not visible to the admin login"
        return int(row[0])

    try:
        await _admin(
            "master",
            f"CREATE DATABASE [{db}]",
            f"ALTER DATABASE [{db}] SET READ_COMMITTED_SNAPSHOT OFF WITH ROLLBACK IMMEDIATE",
            f"CREATE LOGIN [{login}] WITH PASSWORD='{password}', CHECK_POLICY=OFF",
        )
        await _admin(
            db,
            f"CREATE USER [{login}] FOR LOGIN [{login}]",
            f"ALTER ROLE db_datareader ADD MEMBER [{login}]",
            f"ALTER ROLE db_datawriter ADD MEMBER [{login}]",
            f"ALTER ROLE db_ddladmin ADD MEMBER [{login}]",
        )
        assert await _rcsi_state() == 0  # the premise: this database really is in locking RC

        least = base.model_copy(
            update={"database": db, "auth": SqlAuth.SQL, "username": login, "password": password}
        )
        with pytest.raises(RuntimeError, match="READ_COMMITTED_SNAPSHOT is OFF") as refused:
            await SqlServerStore.open(least)
        assert f"alter database [{db}] SET READ_COMMITTED_SNAPSHOT on" in str(refused.value)
        assert await _rcsi_state() == 0  # the denied login changed nothing

        # Positive control: once a DBA has enabled RCSI, the same login passes the same check.
        await _admin(
            "master",
            f"ALTER DATABASE [{db}] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE",
        )
        assert await _rcsi_state() == 1
        await SqlServerStore._ensure_database_options(least)
    finally:
        # Two separate best-effort drops, so a failed DROP DATABASE never strands the login.
        with contextlib.suppress(Exception):
            await _admin(
                "master",
                f"IF DB_ID('{db}') IS NOT NULL BEGIN"
                f" ALTER DATABASE [{db}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;"
                f" DROP DATABASE [{db}]; END",
            )
        with contextlib.suppress(Exception):
            await _admin("master", f"IF SUSER_ID('{login}') IS NOT NULL DROP LOGIN [{login}]")


async def test_concurrent_keyed_opens_of_one_database_settle_on_one_store_salt(store) -> None:
    """ADR 0196 AC-2 on this backend: several processes opening one database with no salt row race to
    mint it, and the HOLDLOCK MERGE leaves exactly one that every handle adopts (retrying a lost
    deadlock, which is safe because the insert-if-absent is idempotent)."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import AesGcmCipher
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    await store._execute("DELETE FROM store_salt")  # a database no keyed engine has opened
    key = generate_key()
    ciphers = [make_cipher(key, write_v2=True) for _ in range(4)]
    assert all(isinstance(c, AesGcmCipher) for c in ciphers)
    opened = await asyncio.gather(
        *(SqlServerStore.open(settings, cipher=c) for c in ciphers), return_exceptions=True
    )
    handles = [h for h in opened if isinstance(h, SqlServerStore)]
    try:
        assert len(handles) == len(ciphers), [h for h in opened if isinstance(h, BaseException)]
        salts = {c.store_salt for c in ciphers if isinstance(c, AesGcmCipher)}
        assert len(salts) == 1
        row = await store._fetchone("SELECT salt FROM store_salt WHERE id = 1")
        assert row is not None and bytes.fromhex(row["salt"]) in salts
    finally:
        for handle in handles:
            await handle.close()
        for c in ciphers:
            if isinstance(c, AesGcmCipher):
                await store._execute(
                    "DELETE FROM cipher_meta WHERE key_id = ?",
                    (cipher_meta_key(c.invocation_key_id),),
                )


async def test_list_audit_exclusion_runs_in_sql_before_limit_mssql(store) -> None:
    """BACKLOG #1131: the users:manage-only exclusion on the real backend. A whole-action hide, an
    exact (action, detail) hide, a NULL-detail row of the same action that must survive, and a
    LIMIT that counts only the rows left."""
    from messagefoundry.store.audit_exclusion import AuditExclusion

    ex = AuditExclusion(
        actions=frozenset({"auth.account_locked"}),
        rows=frozenset({("auth.mfa_failed", '{"reason": "locked"}')}),
    )
    who = "x1131-mssql"
    for action, detail in (
        ("auth.mfa_failed", None),
        ("auth.mfa_failed", '{"reason": "expired"}'),
        ("auth.account_locked", '{"provider": "local"}'),
        ("auth.mfa_failed", '{"reason": "locked"}'),
        ("auth.login_failed", '{"reason": "locked"}'),
    ):
        await store.record_audit(action, actor=who, detail=detail)
    rows = await store.list_audit(actor=who, exclude=ex, limit=10)
    assert [(r["action"], r["detail"]) for r in rows] == [
        ("auth.login_failed", '{"reason": "locked"}'),
        ("auth.mfa_failed", '{"reason": "expired"}'),
        ("auth.mfa_failed", None),
    ]
    assert len(await store.list_audit(actor=who, exclude=ex, limit=2)) == 2
    assert len(await store.list_audit(actor=who, limit=10)) == 5
    # Vault BACKLOG #2776: the keyset cursor and the count bind after TOP (?) and the exclusion.
    ids = [r["id"] for r in await store.list_audit(actor=who, exclude=ex, limit=10)]
    page = await store.list_audit(actor=who, exclude=ex, limit=10, before_id=ids[0])
    assert [r["id"] for r in page] == ids[1:]
    assert await store.count_audit(actor=who, exclude=ex, limit=10) == 3
    assert await store.count_audit(actor=who, exclude=ex, limit=2) == 2
    assert await store.count_audit(actor=who, exclude=ex, limit=10, before_id=ids[0]) == 2


async def test_audit_events_and_security_events_page_by_offset_mssql(store) -> None:
    """BACKLOG #2438: offset-and-total paging on the real backend, through the shared contract that
    ``tests/test_audit_event_paging.py`` runs on SQLite."""
    from tests._audit_event_paging_contract import (
        check_audit_paging,
        check_connection_event_paging,
        check_keyed_audit_evidence,
        check_security_events_paging,
    )

    await check_audit_paging(store, "mssql")
    await check_keyed_audit_evidence(store, "mssql")
    await check_security_events_paging(store, "mssql")
    await check_connection_event_paging(store, "mssql")


# --- BACKLOG #2097: can a pooled session carry SET NOCOUNT ON? --------------------------------------


async def _nocount_reading(store: Any) -> tuple[int, int]:
    """``(session id, NOCOUNT bit)`` on whichever connection the store lends next."""
    row = await store._fetchone("SELECT @@SPID AS spid, @@OPTIONS & 512 AS nocount")
    assert row is not None
    return int(row["spid"]), int(row["nocount"])


async def test_an_alert_ack_under_nocount_still_writes_its_audit_row(store) -> None:
    """Vault BACKLOG #3217, review round two: the alert mutations read their match from ``OUTPUT``,
    so a session with ``SET NOCOUNT ON`` left on still appends the row for a matched change, and
    an unmatched one still writes none. A one-connection store makes the NOCOUNT session the one
    the ack borrows; the reading of the bit is the control that it is."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.base import AuditAppend
    from messagefoundry.store.sqlserver import SqlServerStore

    await store.upsert_alert_instance(
        event_type="connection_error", connection="OB_NOCOUNT", severity="warning", now=100.0
    )
    [a] = [
        x
        for x in await store.list_active_alert_instances(allowed_channels=None)
        if x.connection == "OB_NOCOUNT"
    ]
    action = f"test.alert.nocount.{uuid4().hex[:8]}"
    settings = load_settings(environ=os.environ).store
    async with SqlServerStore._one_connection_store(settings, posture=None) as one:
        try:
            await one._fetchall("SET NOCOUNT ON; SELECT 1 AS one")
            _, nocount = await _nocount_reading(one)
            assert nocount == 512, "the control: the session the ack borrows has NOCOUNT on"
            audit = AuditAppend(action, actor="op")
            assert await one.ack_alert_instance(a.id, actor="op", audit=audit) is True
            assert await one.ack_alert_instance(999999999, actor="op", audit=audit) is False
        finally:
            await one._execute("SET NOCOUNT OFF;")
    assert len(await store.list_audit(action=action)) == 1


async def test_writes_that_read_output_hold_under_nocount(store) -> None:
    """BACKLOG #5672, #5675, #5692: ``delete_search_preset``, ``attachment_incref`` and
    ``upsert_alert_instance`` read their match from ``OUTPUT``, so a session with ``SET NOCOUNT ON``
    left on still reports a delete, refuses an incref of a missing blob, and inserts a first alert.
    Each was red before its row on such a session, where ``rowcount`` is -1."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    await store.upsert_search_preset(
        preset_id="nocount-preset", owner_user_id="alice", name="nocount", criteria="{}"
    )
    settings = load_settings(environ=os.environ).store
    async with SqlServerStore._one_connection_store(settings, posture=None) as one:
        try:
            await one._fetchall("SET NOCOUNT ON; SELECT 1 AS one")
            _, nocount = await _nocount_reading(one)
            assert nocount == 512, "the control: the session the writes borrow has NOCOUNT on"
            assert (
                await one.delete_search_preset(preset_id="nocount-preset", owner_user_id="alice")
                is True
            )
            with pytest.raises(KeyError):
                await one.attachment_incref("e" * 64)
            await one.upsert_alert_instance(
                event_type="connection_error", connection="OB_NOCOUNT_5692", severity="warning"
            )
        finally:
            await one._execute("SET NOCOUNT OFF;")
    assert [
        a
        for a in await store.list_active_alert_instances(allowed_channels=None)
        if a.connection == "OB_NOCOUNT_5692"
    ], "the first fire under NOCOUNT was inserted"


async def test_concurrent_first_alert_fires_do_not_collide(store) -> None:
    """BACKLOG #5692: a per-key applock held to the commit makes concurrent first fires on one key
    queue rather than both INSERT and fail on ``ux_alert_instance_open``. Every fire lands on one
    live instance. Nothing here proves the fires overlapped, so a pass without the lock is
    possible on a fast leg; the unit test pins that the lock is taken."""
    fires = 8
    await asyncio.gather(
        *(
            store.upsert_alert_instance(
                event_type="connection_error", connection="OB_RACE_5692", severity="warning"
            )
            for _ in range(fires)
        )
    )
    [alert] = [
        a
        for a in await store.list_active_alert_instances(allowed_channels=None)
        if a.connection == "OB_RACE_5692"
    ]
    assert alert.count == fires


async def test_backlog_2097_nocount_persistence_probe() -> None:
    """A MEASUREMENT, reported as a warning rather than asserted, because the answer is research.

    A one-connection store makes "return it, borrow again" land on the same session, and the asserted
    session id proves it did. Three arms, all through the store's own helpers:

    * PARAMETERIZED: ``_SQL_APPLOCK``, the shipped statement that opens with ``SET NOCOUNT ON``, run
      with parameters, the shape production sends. It skips ``_applock``, whose timeout and
      return-code check do not bear on the reading. Production assumes SQL Server restores NOCOUNT
      when that call returns; the reading after it is what says whether that holds.
    * PLAIN: the same ``SET`` in a batch with no parameters. That persists by T-SQL's own rules, so it
      is ASSERTED: it is the positive control that shows the instrument can see the bit.
    * REOPENED: close that store with NOCOUNT still on, open a fresh one, read again. This is the route
      the ledger row suspects, ODBC driver-manager reuse of the physical connection. The bit itself is
      the reading; no session-identity field is reported, because a pooled reset and a recycled
      session id both make those misleading.

    Grep the CI warnings summary for ``BACKLOG-2097-NOCOUNT``. When ``baseline`` is 0, a non-zero
    ``parameterized`` reading means the parameterized call left NOCOUNT on. A non-zero ``reopened``
    reading means a fresh store was handed a session that carried it. A non-zero ``baseline`` is its
    own finding: the session arrived with NOCOUNT on, and ``parameterized`` then proves nothing.

    Residual risk, stated rather than hidden: the third arm closes a NOCOUNT-on session on purpose. The
    cleanup restores whichever session ``second`` is handed. If a driver-manager pool hands it a
    different one, the leaked session could reach a later test. That would show there as a wrong
    ``rowcount``, not in ``reset_stale_inflight``, which since #2097 does not read it."""
    import warnings

    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import _SQL_APPLOCK, SqlServerStore, _applock_params

    settings = load_settings(environ=os.environ).store
    async with SqlServerStore._one_connection_store(settings, posture=None) as first:
        try:
            spid, baseline = await _nocount_reading(first)
            await first._fetchall(_SQL_APPLOCK, _applock_params(f"mefor-2097-{uuid4()}", 5000))
            spid_p, parameterized = await _nocount_reading(first)
            await first._fetchall("SET NOCOUNT ON; SELECT 1 AS one")
            spid_c, plain = await _nocount_reading(first)
        except BaseException:
            await first._execute("SET NOCOUNT OFF;")
            raise
    # `first` is closed with NOCOUNT still on, which is the point of the third arm.
    async with SqlServerStore._one_connection_store(settings, posture=None) as second:
        try:
            _, reopened = await _nocount_reading(second)
        finally:
            # Put the session back, so a leak here fails loudly rather than in an unrelated test.
            await second._execute("SET NOCOUNT OFF;")
        _, restored = await _nocount_reading(second)

    warnings.warn(
        f"BACKLOG-2097-NOCOUNT baseline={baseline} parameterized={parameterized} plain={plain}"
        f" reopened={reopened}",
        stacklevel=1,
    )
    assert spid == spid_p == spid_c, "the arms read different sessions, so they compare nothing"
    assert plain == 512, "the positive control did not see NOCOUNT: the instrument is dead"
    assert restored == 0


async def test_lane_discovery_and_the_head_claim_leave_nocount_off() -> None:
    """BACKLOG #5673: ``list_fifo_lanes`` and the shipped ``claim_fifo_heads`` batch each open with
    ``SET NOCOUNT ON``. Both run parameterized, which the ``BACKLOG-2097-NOCOUNT`` probe above reads
    as restored on return (``parameterized=0`` on both hosted legs, merge-group run 46227404768).
    This pins that reading for these two batches: a one-connection store lends the next borrower
    the same session, the asserted session id proves it did, and a leaked bit would hand a later
    ``cursor.rowcount`` reader -1. The plain-batch control shows the instrument sees the bit."""
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.sqlserver import SqlServerStore

    settings = load_settings(environ=os.environ).store
    async with SqlServerStore._one_connection_store(settings, posture=None) as one:
        try:
            spid, baseline = await _nocount_reading(one)
            assert baseline == 0, "the session arrived with NOCOUNT on, so this reads nothing"
            await one.list_fifo_lanes(Stage.OUTBOUND.value)
            spid_l, listed = await _nocount_reading(one)
            await one.claim_fifo_heads(Stage.OUTBOUND.value, [f"OB_5673_{uuid4().hex[:6]}"])
            spid_c, claimed = await _nocount_reading(one)
            await one._fetchall("SET NOCOUNT ON; SELECT 1 AS one")
            _, plain = await _nocount_reading(one)
        finally:
            await one._execute("SET NOCOUNT OFF;")
    assert spid == spid_l == spid_c, "the readings came from different sessions"
    assert plain == 512, "the control did not see NOCOUNT: the instrument is dead"
    assert listed == 0, "list_fifo_lanes left SET NOCOUNT ON on its connection"
    assert claimed == 0, "the claim_fifo_heads batch left SET NOCOUNT ON on its connection"


async def test_transit_bound_attestation_roundtrip_ss(store) -> None:
    """BACKLOG #2337: record, replace and withdraw the vault_transit bound attestation, each with its
    audit row in the same transaction."""
    from tests.test_transit_bound_attestation_server_backends import attestation_roundtrip

    await attestation_roundtrip(store)


async def test_the_config_changed_reason_survives_a_long_node_ss(store) -> None:
    """vault BACKLOG #2944, item 6: the start-time config_changed detail at the longest node id
    is stored uncut by this backend's reason column."""
    from tests.test_start_config_change_alert import (
        check_config_changed_reason_survives_a_long_node,
    )

    await check_config_changed_reason_survives_a_long_node(store)


# --- vault BACKLOG #2223: the ServerCertificate pin is enforced under Encrypt=strict (gated) -------


def _presented_certificate_pem(host: str, port: int) -> str:
    """The certificate the server presents on a TDS 8.0 handshake, which opens with TLS on the
    listener port. Read with verification off on purpose: this is the instrument that learns which
    certificate to pin, and the pinned connect below is what verifies it."""
    import socket
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["tds/8.0"])
    with (
        socket.create_connection((host, port), timeout=5) as raw,
        ctx.wrap_socket(raw, server_hostname=host) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
    assert der, "the server presented no certificate"
    return ssl.DER_cert_to_PEM_cert(der)


def _odbc_pairs(dsn: str) -> list[tuple[str, str]]:
    """Split an ODBC connection string into ``(keyword, raw value)`` pairs, in order.

    Keys are read as keys, never as substrings: ``"ServerCertificate" in dsn`` is also true of
    ``TrustServerCertificate=no;``, which every verified string carries (vault BACKLOG #3714). A
    brace-quoted value is read whole, with ``}}`` as an escaped brace, so a ``;`` or ``=`` inside
    one, as a password may hold, starts no keyword."""
    pairs: list[tuple[str, str]] = []
    i = 0
    while i < len(dsn):
        eq = dsn.index("=", i)
        j = eq + 1
        if dsn.startswith("{", j):
            j += 1
            while True:
                close = dsn.index("}", j)
                if dsn.startswith("}}", close):
                    j = close + 2
                    continue
                j = close + 1
                break
        end = dsn.find(";", j)
        if end == -1:
            end = len(dsn)
        pairs.append((dsn[i:eq], dsn[eq + 1 : end]))
        i = end + 1
    return pairs


def _odbc_value(dsn: str, keyword: str) -> str | None:
    """The value ``keyword`` takes in ``dsn``, or ``None``. ODBC keywords are case-insensitive and
    the last one wins, as the driver reads them."""
    values = [v for k, v in _odbc_pairs(dsn) if k.strip().lower() == keyword.lower()]
    return values[-1] if values else None


def _odbc_with(dsn: str, keyword: str, value: str) -> str:
    """``dsn`` with every ``keyword`` set to ``value`` and nothing else changed. A substring
    ``replace`` would also rewrite matching text inside a brace-quoted value."""
    pairs = _odbc_pairs(dsn)
    assert any(k.strip().lower() == keyword.lower() for k, _ in pairs), (
        f"no {keyword} in the string"
    )
    return "".join(f"{k}={value if k.strip().lower() == keyword.lower() else v};" for k, v in pairs)


def test_odbc_keyword_reader_tells_server_certificate_from_trust_server_certificate() -> None:
    """The pin test's string checks, on the builder's own strings, with no server. It needs none,
    so it runs on both SQL Server legs ahead of the strict step that depends on it (vault BACKLOG
    #3714). The password holds the text a substring check would trip on."""
    from messagefoundry.config.settings import StoreBackend, StoreSettings
    from messagefoundry.store.sqlserver import connection_string

    base = StoreSettings(
        backend=StoreBackend.SQLSERVER,
        server="localhost",
        port=14330,
        database="master",
        username="sa",
        password="p}w;Encrypt=yes;ServerCertificate={x}",
    )

    def dsn(pin: str | None) -> str:
        # model_copy, as the pin test does: the builder reads no file, so none need exist.
        return connection_string(
            base.model_copy(update={"trust_server_certificate": False, "ssl_root_cert": pin})
        )

    unpinned, pinned = dsn(None), dsn("/tmp/presented.pem")
    # CONTROL: the substring guard this replaced misreads the unpinned string as pinned.
    assert "ServerCertificate" in unpinned
    assert _odbc_value(unpinned, "ServerCertificate") is None
    assert _odbc_value(unpinned, "TrustServerCertificate") == "no"
    assert _odbc_value(unpinned, "Encrypt") == "yes"
    assert _odbc_value(pinned, "ServerCertificate") == "{/tmp/presented.pem}"
    assert _odbc_value(pinned, "Encrypt") == "strict"
    # The password is one value, read whole, and a rewrite leaves it as it was.
    assert _odbc_value(unpinned, "PWD") == "{p}}w;Encrypt=yes;ServerCertificate={x}}}"
    assert "".join(f"{k}={v};" for k, v in _odbc_pairs(unpinned)) == unpinned
    chain = _odbc_with(unpinned, "Encrypt", "strict")
    assert _odbc_value(chain, "Encrypt") == "strict"
    assert _odbc_value(chain, "PWD") == _odbc_value(unpinned, "PWD")
    assert chain == unpinned.replace("Encrypt=yes;TrustServer", "Encrypt=strict;TrustServer")


@pytest.mark.skipif(
    os.getenv("MEFOR_TEST_SQLSERVER_STRICT") != "1",
    reason="set MEFOR_TEST_SQLSERVER_STRICT=1 only where the SQL Server is configured for TDS 8.0 "
    "strict encryption; the CI service containers are not, so the TLS-first read is cut. The 2025 "
    "sqlserver-store leg starts a strict-configured container for this test (vault BACKLOG #3714)",
)
async def test_server_certificate_pin_is_enforced_under_strict_encryption(tmp_path: Any) -> None:
    """The store's pinned string, ``ServerCertificate`` with ``Encrypt=strict``, connects with the
    certificate the server presents and is refused with any other. Vault BACKLOG #3009 measured on
    Windows that Driver 18.7 enforced the pin with strict and not with ``Encrypt=yes``, and that
    measurement is the evidence the store change rests on. This is the Linux driver's reading,
    toward closing step 1 of #2223, on a server configured for strict encryption.

    POSITIVE CONTROL: the right pin connects through the same builder, so the wrong pin's refusal is
    the pin's doing and not a strict handshake this server cannot make. The two strings differ only
    in the pinned file.

    TWO ARMS (vault BACKLOG #3714 item 6). CI runs this test twice on the 2025 leg. The UNTRUSTED arm
    runs first, with the server's certificate outside the runner's trust store. The TRUSTED arm sets
    ``MEFOR_TEST_SQLSERVER_PIN_TRUSTED=1`` after CI adds that certificate to the OpenSSL store. In the
    untrusted arm a driver that skipped the pin would still refuse the wrong pin through the chain,
    so only the trusted arm can tell a pin refusal from a chain refusal: there the chain passes, and
    ``strict_wrong`` must still be refused. ``strict_chain`` is strict with no pin, which is a chain
    check alone. Each arm asserts it: CONNECTED in the trusted arm, because an arm whose chain does
    not pass proves nothing about the pin, and REFUSED in the untrusted arm, so that arm is not the
    trusted condition under the wrong name. A refusal is not asserted to be a certificate mismatch;
    its driver message is in the warning line.

    MEASUREMENT, not asserted: the same two pins beside ``Encrypt=yes``, the string the store sent
    before #2223. On a server that does not force strict encryption, ``yes_right`` is the control
    for ``yes_wrong`` in the untrusted arm: if ``yes_right`` is REFUSED, the chain check refused
    both and ``yes_wrong`` says nothing about the pin. The CI server forces strict encryption, so
    there every ``Encrypt=yes`` login is refused before the certificate matters, in both arms, and
    both readings say nothing about the pin. The test is skipped unless
    ``MEFOR_TEST_SQLSERVER_STRICT=1`` is set on a strict-configured server; where it runs, its
    ``BACKLOG-2223-PIN`` warning line names the arm and carries each outcome, and a refusal carries
    the driver's message."""
    import warnings

    import aioodbc
    import pyodbc

    from messagefoundry.config.settings import load_settings
    from messagefoundry.pki import make_self_signed
    from messagefoundry.store.sqlserver import connection_string

    base = load_settings(environ=os.environ).store
    right = tmp_path / "presented.pem"
    right.write_text(
        await asyncio.to_thread(_presented_certificate_pem, base.server or "localhost", base.port)
    )
    # A fresh self-signed certificate the server never presents.
    wrong = tmp_path / "not-presented.pem"
    wrong.write_bytes(make_self_signed("mf-test-not-the-server", [], 30)[0])

    def pinned_dsn(pin: Any) -> str:
        # Verification on, so the pin rides the secure posture and goes out with Encrypt=strict.
        return connection_string(
            base.model_copy(update={"trust_server_certificate": False, "ssl_root_cert": str(pin)})
        )

    async def outcome(dsn: str) -> str:
        # A short login timeout, so a stalled handshake reports here and not at the test watchdog.
        try:
            conn = await aioodbc.connect(dsn=dsn, autocommit=True, timeout=10)
        except pyodbc.Error as exc:
            # pyodbc puts the SQLSTATE in args[0] and the driver's message in args[1].
            return f"REFUSED ({exc.args[-1] if exc.args else type(exc).__name__})"
        try:
            cur = await conn.cursor()
            await cur.execute("SELECT 1")
            row = await cur.fetchone()
        finally:
            await conn.close()
        assert row is not None and row[0] == 1
        return "CONNECTED"

    trusted = os.getenv("MEFOR_TEST_SQLSERVER_PIN_TRUSTED") == "1"
    right_dsn, wrong_dsn = pinned_dsn(right), pinned_dsn(wrong)
    # Keys, not substrings: "ServerCertificate" is also inside "TrustServerCertificate=no;", which
    # every verified string carries (vault BACKLOG #3714; run 40524945884 failed on exactly that).
    for dsn in (right_dsn, wrong_dsn):
        assert _odbc_value(dsn, "Encrypt") == "strict"
        assert _odbc_value(dsn, "ServerCertificate") is not None
    # No pin and verification on: the builder sends Encrypt=yes, so strict here is the chain alone.
    unpinned_dsn = connection_string(
        base.model_copy(update={"trust_server_certificate": False, "ssl_root_cert": None})
    )
    assert _odbc_value(unpinned_dsn, "Encrypt") == "yes"
    assert _odbc_value(unpinned_dsn, "ServerCertificate") is None
    results = {
        "strict_right": await outcome(right_dsn),
        "strict_wrong": await outcome(wrong_dsn),
        "strict_chain": await outcome(_odbc_with(unpinned_dsn, "Encrypt", "strict")),
        "yes_right": await outcome(_odbc_with(right_dsn, "Encrypt", "yes")),
        "yes_wrong": await outcome(_odbc_with(wrong_dsn, "Encrypt", "yes")),
    }
    arm = "trusted" if trusted else "untrusted"
    warnings.warn(
        f"BACKLOG-2223-PIN arm={arm} " + " ".join(f"{k}={v}" for k, v in results.items()),
        stacklevel=1,
    )
    # The right pin first: if it fails, the server or the login is at fault, and the chain
    # assertions below would name the wrong cause.
    assert results["strict_right"] == "CONNECTED", "the right pin was refused: the control failed"
    if trusted:
        assert results["strict_chain"] == "CONNECTED", (
            "the trusted arm's strict login with no pin was refused, so this arm cannot tell a pin "
            f"refusal from a chain refusal (driver: {results['strict_chain']})"
        )
    else:
        assert results["strict_chain"].startswith("REFUSED"), (
            "the untrusted arm's strict login with no pin connected, so the certificate is already "
            "trusted through the chain and this arm measured the trusted condition"
        )
    assert results["strict_wrong"].startswith("REFUSED"), "a pin of another certificate connected"


async def test_processed_files_key_forms(store) -> None:
    # BACKLOG #3424: the 68-character tagged key must fit file_key (NVARCHAR(128)), and the bare
    # pre-tag one still reads, at SQLite parity.
    from tests.test_processed_files_ledger import check_processed_files_key_forms

    await check_processed_files_key_forms(store)


async def test_webauthn_rehash_contract(store) -> None:
    # BACKLOG #3423: the tagged credential-id hash fits NVARCHAR(128) and a passkey moves to it.
    from tests._webauthn_store_contract import _assert_webauthn_rehash_contract

    await _assert_webauthn_rehash_contract(store)


async def test_microsoft_odbc_driver_reads_the_braced_password_escape() -> None:
    """BACKLOG #2705 limb 1: Microsoft's ODBC Driver 18 reads the ``}}`` escape in a braced
    password, so a password holding ``};``, ``}=``, a trailing ``}}``, ``{``, ``;`` and ``=`` logs
    in as written and adds no keyword.

    Measures ODBC Driver 18 for SQL Server on Linux (``msodbcsql18`` under unixODBC), on the hosted
    ``sql server (store + connector)`` leg. The comment above ``_DRIVER_FAMILIES`` in
    ``messagefoundry/transports/database.py`` holds what stays unmeasured, Windows
    ``msodbcsql18.dll`` among it.

    Every string braces the password with :func:`~messagefoundry.odbc_dsn.odbc_brace`. The generic
    builder's (:func:`_build_odbc_dsn`, whose password goes through :func:`_odbc_password` for the
    ``msodbc`` family) names the host alone, so it reaches the default port; every string
    verifies the server's certificate, which the leg's runner trusts (vault BACKLOG #3533 item 2).
    The store's (:func:`connection_string`) takes its TLS from the leg's settings; where two strings
    match byte for byte one login covers both. They go through
    aioodbc and pyodbc.

    A driver that ended a braced value at its first ``}`` or its first ``};``, or did not turn
    ``}}`` into ``}``, would send another password or a malformed string, and would not log in.
    The control shows a refusal is what a wrong password gets here: the same escaped shape with
    only its head changed is refused with SQLSTATE 28000. No assertion expression or message holds
    the password, since pytest prints the parts of a failed assert, and only a refusal's SQLSTATE
    is kept, never the driver's message."""
    import secrets

    import aioodbc
    import pyodbc

    from messagefoundry.config.settings import load_settings
    from messagefoundry.odbc_dsn import odbc_brace
    from messagefoundry.odbc_env import disable_driver_manager_pooling
    from messagefoundry.store.sqlserver import connection_string
    from messagefoundry.transports.database import _build_dsn, _build_odbc_dsn
    from tests._live_scratch import scratch_name, sqlserver_admin

    # BACKLOG #2049. Effective only if no earlier test has touched ODBC in this process; teardown's
    # KILL ends any probe session pooling keeps alive either way.
    disable_driver_manager_pooling()
    base = load_settings(environ=os.environ).store
    on_default_port = base.port == 1433
    assert on_default_port, (
        "this test sends the generic string, which names the host alone, to the default port"
    )
    login = scratch_name("mefor_brace")
    tail = secrets.token_hex(8)

    def shaped(head: str) -> str:
        """A password of the measured shape. No quote character, so the CREATE LOGIN literal below
        needs no escaping, as the other live tests here and tests/_live_scratch.py write it."""
        return f"T}};{head}}}=s=t{{{tail}}}}}"

    password = shaped(secrets.token_hex(8))
    escaped = odbc_brace(password)
    has_escape = "}};" in escaped and "}}=" in escaped and escaped.endswith("}}}}}")
    assert has_escape, "the premise: the escaped password holds }}; and }}= and closes on }}}}}"

    async def login_outcome(dsn: str) -> tuple[str | None, str]:
        """``(login, "")`` with the login the server names, or ``(None, SQLSTATE)`` when the connect
        is refused."""
        try:
            conn = await aioodbc.connect(dsn=dsn, autocommit=True, timeout=5)
        except pyodbc.Error as exc:
            return None, str(exc.args[0]) if exc.args else type(exc).__name__
        try:
            cur = await conn.cursor()
            try:  # the cursor closes before its connection (tests/_live_scratch.py says why)
                await cur.execute("SELECT SUSER_SNAME()")
                row = await cur.fetchone()
            finally:
                await cur.close()
        finally:
            await conn.close()
        return (None if row is None else str(row[0])), ""

    generic = _build_odbc_dsn(
        {
            "odbc_driver": "ODBC Driver 18 for SQL Server",
            "server": base.server or "localhost",
            "database": "master",
            "username": login,
            "password": password,
            "odbc_params": {"Encrypt": "yes"},
        }
    )
    preset = _build_dsn(
        {
            "server": base.server or "localhost",
            "port": base.port,
            "database": "master",
            "username": login,
            "password": password,
            # Verifying: CI trusts the server's generated certificate (vault BACKLOG #3533 item 2).
        }
    )
    store = connection_string(
        base.model_copy(update={"database": "master", "username": login, "password": password})
    )
    strings = {"generic": generic, "preset": preset, "store": store}
    for label, dsn in strings.items():
        sent_escaped = _odbc_value(dsn, "PWD") == escaped
        assert sent_escaped, f"the {label} string did not send the password braced with the escape"
    distinct = {dsn: label for label, dsn in reversed(strings.items())}  # first label wins
    async with sqlserver_admin(base.model_copy(update={"database": "master"})) as admin:
        try:
            await admin.run(f"CREATE LOGIN [{login}] WITH PASSWORD='{password}', CHECK_POLICY=OFF")
            for dsn, label in distinct.items():
                who, state = await login_outcome(dsn)
                assert who == login, f"the {label} string did not log in (SQLSTATE {state!r})"
            wrong = odbc_brace(shaped(secrets.token_hex(8)))
            who, state = await login_outcome(_odbc_with(generic, "PWD", wrong))
            assert who is None and state == "28000", (
                f"another password of the same shape was not refused as a login (SQLSTATE {state!r})"
            )
        finally:
            await admin.teardown(logins=[login])


async def _empty_every_census_table(store) -> None:
    """Every table the census lists, emptied but for ``schema_meta``, and the epoch back at its
    seed, so the census reads a store nothing has used. The fixture leaves at least store_salt,
    nodes and leader_lease as earlier tests wrote them. Deleted in passes, because a foreign key
    refuses a parent before its children are gone."""
    import pyodbc

    pending = [n for n in await store.table_occupancy() if n != "schema_meta"]
    pending.remove("global_session_epoch")
    async with store._pool.acquire() as conn:
        cur = await conn.cursor()
        for _ in range(len(pending) + 1):
            refused: list[str] = []
            for name in pending:
                try:
                    await cur.execute("DELETE FROM [" + name.replace("]", "]]") + "]")
                    await conn.commit()
                except pyodbc.IntegrityError:
                    await conn.rollback()
                    refused.append(name)
            pending = refused
            if not pending:
                break
        assert not pending, pending
        await cur.execute("DELETE FROM global_session_epoch WHERE id <> 1")
        await cur.execute("UPDATE global_session_epoch SET epoch = 0 WHERE id = 1")
        await conn.commit()


async def test_table_occupancy_reads_the_store_schema_and_counts_a_connection_event(
    store,
) -> None:
    # PR 2804 hold (A): the mint's server probe reads every table in the store's schema from the
    # catalog, so a connection event alone holds data. The negative arm reads a store nothing has
    # used as absent first, so the positive one is not true of every store.
    from messagefoundry.store import sqlserver
    from messagefoundry.store.custody_host import store_holds_data

    await _empty_every_census_table(store)
    before = await store.table_occupancy()
    # The control on the census itself, from this build's DDL rather than from the census: every
    # table the schema batch creates is listed, so emptying "every census table" emptied them all.
    created = re.compile(r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", re.I)
    assert {t for statement in sqlserver._SCHEMA for t in created.findall(statement)} <= set(before)
    assert before["connection_event"] is False
    assert not await store_holds_data(store)
    await store.record_connection_event(
        connection="IB_TEST_ADT", transport="mllp", direction="inbound", kind="established"
    )
    after = await store.table_occupancy()
    assert after["connection_event"] is True
    assert await store_holds_data(store)


async def test_a_keyed_fresh_store_holds_data_until_its_chain_is_gone(store) -> None:
    # PR 2804 hold (A): a keyed open, the shape a mint makes, starts the chain and so holds data. A
    # mint that failed after the keyed open's own commits but before its genesis record leaves only
    # the salt, counter and markers, which do not count, so the mint can be run again.
    #
    # Each open passes the audit MAC key open_store derives from a local cipher, whose audit MAC
    # function is None. Without the key the handle has no active audit key, so _load_audit_chain
    # writes no genesis row; the negative arm pins that.
    from messagefoundry.config.settings import load_settings
    from messagefoundry.store.crypto import audit_key_id
    from messagefoundry.store.custody_host import KEYED_OPEN_TABLES, store_holds_data
    from messagefoundry.store.sqlserver import SqlServerStore
    from messagefoundry.store.store import AUDIT_KEY_EPOCH_ACTION, parse_audit_genesis

    settings = load_settings(environ=os.environ).store

    async def open_keyed(*, with_audit_key: bool = True) -> str | None:
        """Open and close a keyed handle. The key id its genesis row should name, or None when no
        audit key was passed and so no genesis row is written."""
        cipher = make_cipher(generate_key(), write_v2=True)
        mac_key = cipher.audit_mac_key()
        assert mac_key is not None and cipher.audit_mac_fn() is None
        opened = await SqlServerStore.open(
            settings, cipher=cipher, audit_mac_key=mac_key if with_audit_key else None
        )
        await opened.close()
        return audit_key_id(mac_key) if with_audit_key else None

    async def assert_chain_started_under(key_id: str | None) -> None:
        assert key_id is not None
        genesis = await store._audit_genesis_row()
        assert genesis is not None
        assert genesis["action"] == AUDIT_KEY_EPOCH_ACTION
        assert parse_audit_genesis(genesis["detail"]) == key_id

    async def empty_audit_log() -> None:
        async with store._pool.acquire() as conn:
            cur = await conn.cursor()
            await cur.execute("DELETE FROM audit_log")
            await conn.commit()

    await _empty_every_census_table(store)
    try:
        # The mint's create on a fresh store: markers sealed and the chain started in one open.
        await assert_chain_started_under(await open_keyed())
        occupancy = await store.table_occupancy()
        assert all(occupancy[table] for table in KEYED_OPEN_TABLES)
        assert await store_holds_data(store)
        # A mint that failed before its genesis record: the keyed tables alone.
        await empty_audit_log()
        assert not await store_holds_data(store)
        # Negative control: a keyed open with no audit key starts no chain over them.
        await open_keyed(with_audit_key=False)
        assert not (await store.table_occupancy())["audit_log"]
        assert not await store_holds_data(store)
        # The re-run's own create: a new key opens over the salt, counter and markers the failed
        # one left, and starts its chain.
        await assert_chain_started_under(await open_keyed())
        assert await store_holds_data(store)
    finally:
        # Leave no chain under a key nobody holds for a later module on this database.
        await empty_audit_log()


# --- vault BACKLOG #4607 step 6: a row that keeps killing its worker is dead-lettered ------------


async def _ss_death_row(store, row_id: str) -> tuple[str, int, int]:
    r = await store._fetchone(
        "SELECT status, attempts, worker_deaths FROM queue WHERE id=?", (row_id,)
    )
    assert r is not None
    return str(r["status"]), int(r["attempts"]), int(r["worker_deaths"])


async def test_record_worker_death_counts_then_dead_letters_at_the_cap(store) -> None:
    mid = await store.enqueue_ingress(channel_id="IB", raw=RAW, now=100.0)
    for death in (1, 2, 3):
        # Past the recovery below, which re-pends the row due at its own now (300).
        item = await store.claim_next_fifo("IB", now=400.0, stage=Stage.INGRESS.value)
        assert item is not None and item.message_id == mid
        counted = await store.record_worker_death(item.id, 3, "router worker killed by _Kill")
        assert (counted.deaths, counted.dead) == (death, death == 3)
        if death < 3:
            assert await _ss_death_row(store, item.id) == ("inflight", death, death)
            await store.reset_stale_inflight(now=300.0)
    assert await _ss_death_row(store, item.id) == ("dead", 3, 3)
    msg = await store.get_message(mid)
    assert msg is not None and msg["status"] == MessageStatus.ERROR.value


async def test_record_worker_death_counts_a_re_pended_row_and_skips_a_resolved_one(store) -> None:
    """A lease sweep may re-pend the row before the death is recorded; it still counts. A row
    already resolved is never counted."""
    await store.enqueue_ingress(channel_id="IB", raw=RAW, now=100.0)
    item = await store.claim_next_fifo("IB", now=200.0, stage=Stage.INGRESS.value)
    assert item is not None
    await store.reset_stale_inflight(now=300.0)
    counted = await store.record_worker_death(item.id, 3, "router worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (1, False)
    assert await _ss_death_row(store, item.id) == ("pending", 1, 1)
    await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0)
    sent = await store.claim_next_fifo("OB1", now=200.0)
    assert sent is not None
    assert await store.mark_done(sent.id, now=201.0)
    counted = await store.record_worker_death(sent.id, 1, "delivery worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (0, False)
    assert await _ss_death_row(store, sent.id) == ("done", 1, 0)


async def test_record_worker_death_fenced_rolls_back_whole_and_re_pends(store) -> None:
    """ADR 0157 C3: a fenced dead-letter rolls the increment back with it and re-pends the row."""
    await _seed_lease_epoch(store, _LEASE_KEY, 5)
    store.set_leader_epoch(5, lease_key=_LEASE_KEY)
    await store.enqueue_ingress(channel_id="IB", raw=RAW, now=100.0)
    item = await store.claim_next_fifo("IB", now=200.0, stage=Stage.INGRESS.value)
    assert item is not None
    store.set_leader_epoch(3, lease_key=_LEASE_KEY)  # demoted after the claim
    counted = await store.record_worker_death(item.id, 1, "router worker killed by _Kill")
    assert (counted.deaths, counted.dead) == (0, False)
    # C3 re-pends through release_claimed, which also returns the claim's attempt.
    assert await _ss_death_row(store, item.id) == ("pending", 0, 0)
    assert store.fenced_writes == 1


async def test_mark_failed_at_its_cap_leaves_a_done_row_done(store) -> None:
    """A late death after the send was marked done must not turn a delivered row DEAD."""
    mid = await store.enqueue_message(
        channel_id="IB", raw=RAW, deliveries=[("OB1", "p")], now=100.0
    )
    item = await store.claim_next_fifo("OB1", now=200.0)
    assert item is not None
    assert await store.mark_done(item.id, now=201.0)
    outcome = await store.mark_failed(item.id, "late death", RetryPolicy(max_attempts=1))
    assert outcome == FailOutcome()
    outbox = await store.outbox_for(mid)
    assert outbox[0]["status"] == OutboxStatus.DONE.value


class _AuditLockProbeSealer:
    """Delegates to ``inner``, recording at each seal and verify whether the store's process-wide
    ``_audit_lock`` was held: the conditional login reset's Vault transit round trips must never
    hold it (BACKLOG #5900)."""

    def __init__(self, store: Any, inner: Any) -> None:
        self._store = store
        self._inner = inner
        self.calls: list[tuple[str, bool]] = []

    async def seal_async(self, kind: str, fields: Any) -> str:
        self.calls.append(("seal", self._store._audit_lock.locked()))
        return str(await self._inner.seal_async(kind, fields))

    async def verify_held_async(self, kind: str, fields: Any, stored: Any) -> bool:
        self.calls.append(("verify", self._store._audit_lock.locked()))
        return bool(await self._inner.verify_held_async(kind, fields, stored))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def _conditional_reset_user(store: Any) -> tuple[object, ...]:
    from messagefoundry.store.row_seal import RowSealer
    from messagefoundry.store.store import full_authentication_snapshot

    store._row_sealer = RowSealer(bytes(32))
    await store.create_user(
        user_id="u-carol",
        username="carol",
        auth_provider="local",
        password_generated=False,
        audits=(),
    )
    await store.record_login_failure("u-carol", failed_attempts=3, locked_until=None)
    user = await store.get_user("u-carol")
    assert user is not None
    return full_authentication_snapshot(user)


async def test_conditional_login_reset_holds_no_audit_lock_across_transit(store) -> None:
    """BACKLOG #5900: the reset's verify and seal, each a Vault round trip under a Transit sealer,
    run before ``_audit_lock`` is taken, so they never hold every audit write in the process."""
    from messagefoundry.store.store import AuditAppend

    expected = await _conditional_reset_user(store)
    probe = _AuditLockProbeSealer(store, store._row_sealer)
    store._row_sealer = probe
    answer = await store.record_login_success(
        "u-carol", expected=expected, audits=[AuditAppend("auth.reauth", actor="carol")]
    )
    assert answer == "written"
    assert {name for name, _ in probe.calls} == {"seal", "verify"}
    assert not any(held for _, held in probe.calls), probe.calls
    user = await store.get_user("u-carol")
    assert user is not None and user.failed_attempts == 0


async def test_conditional_login_reset_reverifies_a_row_changed_under_it(store) -> None:
    """BACKLOG #5900: a row rewritten without a seal between the reset's seal work and its lock is
    never decided on unverified: the seal work is redone, and the forged row raises."""
    from messagefoundry.store.row_seal import RowSealError
    from messagefoundry.store.store import AuditAppend

    expected = await _conditional_reset_user(store)
    real = store._preseal_user
    done: list[bool] = []

    async def preseal_then_forge(user_id: str, change: Any) -> Any:
        out = await real(user_id, change)
        if not done:
            done.append(True)
            async with store._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute("UPDATE users SET failed_attempts=9 WHERE id=?", (user_id,))
                await conn.commit()
                await cur.close()
        return out

    store._preseal_user = preseal_then_forge
    with pytest.raises(RowSealError):
        await store.record_login_success(
            "u-carol", expected=expected, audits=[AuditAppend("auth.reauth", actor="carol")]
        )
    assert not await store.list_audit(action="auth.reauth")
