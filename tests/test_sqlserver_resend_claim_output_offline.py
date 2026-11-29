# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""SQL Server resend_to and reingress read their idempotency claim from OUTPUT (BACKLOG #5676,
#5691), with no live server.

Both took the key's ``resend_log`` row with ``INSERT ... WHERE NOT EXISTS`` and gated on
``if not cur.rowcount``. Under a session-wide ``SET NOCOUNT ON`` the driver reports ``-1`` for the
zero-row insert, which is truthy, so a repeated key went on to mint a second resend, or a child for
another message, instead of answering ``duplicate`` or raising :class:`ResendKeyConflict`. The
cursor below always reports ``-1``, the NOCOUNT reading; each test was red before the fix."""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.store import sqlserver as sqlserver_module
from messagefoundry.store.base import ResendKeyConflict
from messagefoundry.store.queue_tag import QUEUE_TAG_COLUMNS
from messagefoundry.store.store import REINGRESS_TARGET_PREFIX
from tests._store_audit import no_operator_audit
from tests.test_sqlserver_store_batch609_unit import _NocountCursor, _store


async def _nothing(*_a: Any, **_kw: Any) -> None:
    return None


def _resend_store(cur: _NocountCursor) -> Any:
    store: Any
    store, _commits = _store(cur)
    store._append_operator_audit = _nothing  # the audit row is not what these tests read
    store._rollback_or_discard = _nothing
    return store


def _claims(cur: _NocountCursor) -> list[str]:
    return [s for s in cur.executed if s == sqlserver_module._SQL_CLAIM_RESEND_KEY]


async def test_a_repeated_resend_key_answers_duplicate_under_nocount() -> None:
    # Rowsets: the applock's return code, the claim's empty OUTPUT, the key's existing row.
    cur = _NocountCursor([[(0,)], [], [("m-1", "OB_B", "OB_A", "ob-1")]])
    outcome = await _resend_store(cur).resend_to(
        message_id="m-1", to="OB_B", idempotency_key="k-1", from_="OB_A", audit=no_operator_audit
    )
    assert outcome.status == "duplicate" and outcome.outbox_id == "ob-1", outcome
    assert len(_claims(cur)) == 1, cur.executed
    assert "OUTPUT inserted.resend_key" in sqlserver_module._SQL_CLAIM_RESEND_KEY
    assert not any("INSERT INTO queue" in s for s in cur.executed), "nothing was resent"


async def test_a_resend_key_reused_for_another_message_conflicts_under_nocount() -> None:
    cur = _NocountCursor([[(0,)], [], [("m-other", "OB_B", "", "ob-1")]])
    with pytest.raises(ResendKeyConflict):
        await _resend_store(cur).resend_to(
            message_id="m-1", to="OB_B", idempotency_key="k-1", audit=no_operator_audit
        )
    assert not any("INSERT INTO queue" in s for s in cur.executed), "nothing was resent"


async def test_a_repeated_reingress_key_answers_duplicate_under_nocount() -> None:
    # Rowsets: the origin read, the applock, the claim's empty OUTPUT, the key's existing row.
    target = f"{REINGRESS_TARGET_PREFIX}IB_A"
    cur = _NocountCursor(
        [[("IB_A", "mllp", "ADT^A01", None)], [(0,)], [], [("m-1", target, "child-1")]]
    )
    outcome = await _resend_store(cur).reingress(
        origin_message_id="m-1", raw="MSH|^~\\&|", idempotency_key="k-2", audit=no_operator_audit
    )
    assert outcome.status == "duplicate" and outcome.new_message_id == "child-1", outcome
    assert len(_claims(cur)) == 1, cur.executed
    assert not any("INSERT INTO messages" in s for s in cur.executed), "no child was minted"


async def test_a_reingress_key_reused_for_another_origin_conflicts_under_nocount() -> None:
    cur = _NocountCursor(
        [[("IB_A", "mllp", "ADT^A01", None)], [(0,)], [], [("m-other", "@reingress:IB_A", "")]]
    )
    with pytest.raises(ResendKeyConflict):
        await _resend_store(cur).reingress(
            origin_message_id="m-1",
            raw="MSH|^~\\&|",
            idempotency_key="k-2",
            audit=no_operator_audit,
        )
    assert not any("INSERT INTO messages" in s for s in cur.executed), "no child was minted"


async def test_the_claim_reads_its_output_row() -> None:
    """The control: the claim's one OUTPUT row is a claim, and an empty rowset is none, whatever
    ``rowcount`` says."""
    made = _NocountCursor([[("k",)]])
    assert await sqlserver_module._claim_resend_key(made, "k", "m", "OB", "", 1.0) is True
    taken = _NocountCursor([[]])
    assert await sqlserver_module._claim_resend_key(taken, "k", "m", "OB", "", 1.0) is False


async def test_the_stored_body_resend_writes_status_under_the_finalize_applock() -> None:
    """BACKLOG #5691, the SQL Server half: the origin's finalize applock is held before the
    resend writes ROUTED, so a finalizer whose RCSI count missed the uncommitted row cannot write
    a terminal status over it. Red before the fix: no finalize applock was taken."""
    src = dict.fromkeys(QUEUE_TAG_COLUMNS)
    src.update(destination_name="OB_A", channel_id="IB_A", payload="sealed", body_ref=None)
    source_row = tuple(src[c] for c in QUEUE_TAG_COLUMNS) + ("sealed",)
    cur = _NocountCursor([[("k-1",)], [source_row]])
    store = _resend_store(cur)

    async def applock(_cur: Any, resource: str) -> None:
        cur.executed.append(f"applock {resource}")
        cur._current = []

    async def open_body(_cur: Any, _row: Any) -> str:
        return "MSH|^~\\&|"

    async def seal(body: str, **_kw: Any) -> str:
        return body

    store._applock = applock
    store._open_queue_body = open_body
    store._aencrypt = seal
    store._event = _nothing
    store.body_copies = 0
    outcome = await store.resend_to(
        message_id="m-1", to="OB_B", idempotency_key="k-1", audit=no_operator_audit
    )
    assert outcome.status == "resent", outcome
    held = cur.executed.index("applock mefor:finalize:m-1")
    status = next(
        i for i, s in enumerate(cur.executed) if s.startswith("UPDATE messages SET status")
    )
    assert held < status, cur.executed


async def test_a_setmeta_handoff_writes_the_metadata_after_the_finalizer() -> None:
    """The SQL Server transform handoff's SetMeta write locks the message row. It now runs after
    the finalizer, which takes the finalize applock first, the order resend_to and every finalizer
    use, so the two cannot deadlock. Red before: the metadata UPDATE ran before the finalizer."""
    # Rowsets: the routed row's DELETE guard, then the metadata read (no row).
    cur = _NocountCursor([[("r-1",)], []])
    store = _resend_store(cur)

    async def seal(value: str, **_kw: Any) -> str:
        return value

    async def finalizer(_cur: Any, message_id: str, _now: float) -> None:
        cur.executed.append(f"finalize {message_id}")

    store._insert_outbound = _nothing
    store._aenc = seal
    store._event = _nothing
    store._maybe_finalize = finalizer
    store.publish_state_cache = lambda _applied: None
    done = await store.transform_handoff(
        routed_id="r-1",
        message_id="m-1",
        channel_id="IB_A",
        deliveries=[("OB_B", "MSH|^~\\&|")],
        meta_ops=[("k", "v")],
    )
    assert done is True
    meta = cur.executed.index(sqlserver_module._SQL_UPDATE_METADATA)
    assert cur.executed.index("finalize m-1") < meta, cur.executed


async def test_a_preset_upsert_holds_the_owner_account_row_first() -> None:
    """BACKLOG #5671: the preset upsert takes its owner's account row, shared, as the sign-in
    address writes do, before it writes the preset and after its criteria seal, so the lock never
    waits on the Transit pool; it reads the preset again under the lock. Red before: no account
    row lock."""
    cur = _NocountCursor([[], [], []])  # no preset, the account row, no preset again
    store = _resend_store(cur)

    async def seal(value: str, **_kw: Any) -> str:
        return value

    store._aenc = seal
    await store.upsert_search_preset(
        preset_id="p-1",
        owner_user_id="u-1",
        name="n",
        criteria='{"q": 1, "target": "both", "limit": 50}',
    )
    held = cur.executed.index("SELECT id FROM users WITH (HOLDLOCK, ROWLOCK) WHERE id=?")
    reads = [i for i, s in enumerate(cur.executed) if s.startswith("SELECT id FROM search_presets")]
    write = next(
        i for i, s in enumerate(cur.executed) if s.startswith("INSERT INTO search_presets")
    )
    assert reads[0] < held < reads[1] < write, cur.executed
