# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Transform-accessible state (ADR 0005): the SetState write contract + state_get read side.

Adversarial focus — the exactly-once / pure-re-run invariant the staged pipeline depends on:
a state write is committed **inside the routed→outbound handoff transaction**, so a crash before
commit leaves NO state (table or cache) and a replay applies it exactly once. Also covers atomicity
with the outbound rows, at-rest encryption + key rotation, the read-through cache, retention purge,
backward compatibility, and dry-run resolution + PHI gating.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config import wiring as wiring_module
from messagefoundry.config.models import ConnectorType, Validation
from messagefoundry.config.settings import RetentionSettings
from messagefoundry.config.state import activated as state_activated
from messagefoundry.config.state import reset, set_active, state_get
from messagefoundry.config.wiring import (
    STATE_KEY_MAX_PAIR_UNITS,
    STATE_KEY_MAX_UNITS,
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
    SetState,
    StateKeyError,
    WiringError,
)
from messagefoundry.parsing.message import Message, RawMessage
from messagefoundry.pipeline.dryrun import dry_run, transform_one
from messagefoundry.pipeline.retention import RetentionRunner
from messagefoundry.store.crypto import MARKER_PREFIX, generate_key, make_cipher
from messagefoundry.store.store import MessageStatus, MessageStore, Stage

RAW = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||100||DOE^JANE\r"


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "state.db")
    yield s
    await s.close()


async def _route_one_handler(store: MessageStore, channel: str = "IB") -> tuple[str, str]:
    """Drive a message to a single claimed **routed** row, ready for transform_handoff. Returns
    ``(message_id, routed_row_id)``."""
    mid = await store.enqueue_ingress(channel_id=channel, raw=RAW)
    ingress = await store.claim_next_fifo(channel, stage=Stage.INGRESS.value)
    assert ingress is not None
    await store.route_handoff(
        ingress_id=ingress.id,
        message_id=mid,
        channel_id=channel,
        handlers=[("h", RAW)],
        disposition=MessageStatus.ROUTED,
    )
    routed = await store.claim_next_fifo(channel, stage=Stage.ROUTED.value)
    assert routed is not None
    return mid, routed.id


def _state_at_rest(db_path: Path, namespace: str, key: str) -> str:
    """Read state.value straight from the DB file, bypassing the store's decryption."""
    con = sqlite3.connect(db_path)
    try:
        row = con.execute(
            "SELECT value FROM state WHERE namespace=? AND key=?", (namespace, key)
        ).fetchone()
        return str(row[0]) if row else ""
    finally:
        con.close()


# --- SetState construction-time validation -----------------------------------


def test_setstate_accepts_json_serializable_values() -> None:
    SetState("ns", "k", "v")
    SetState("ns", "k", 1)
    SetState("ns", "k", {"a": [1, 2, 3]})
    SetState("ns", "k", None)


def test_setstate_rejects_non_serializable_value() -> None:
    with pytest.raises(WiringError, match="JSON-serializable"):
        SetState("ns", "k", object())  # type: ignore[arg-type]


def test_setstate_rejects_empty_namespace_or_key() -> None:
    with pytest.raises(WiringError, match="namespace"):
        SetState("", "k", "v")
    with pytest.raises(WiringError, match="key"):
        SetState("ns", "", "v")


def test_setstate_rejects_a_trailing_space_and_names_no_value() -> None:
    """BACKLOG #1588: SQL Server pads a trailing space in ``=`` and its primary key under every
    collation, so 'k' and 'k ' would be one row there. Refused on every backend, at construction.
    The value may be PHI, so the message names only the field."""
    with pytest.raises(WiringError, match="namespace must not end with a space") as ns_exc:
        SetState("MRN-NS ", "k", "v")
    with pytest.raises(WiringError, match="key must not end with a space") as key_exc:
        SetState("ns", "MRN-KEY ", "v")
    assert "MRN" not in str(ns_exc.value) and "MRN" not in str(key_exc.value)
    # Control: a space anywhere else, and a trailing tab, are still accepted; only U+0020 pads.
    for ns, key in (("ns", " k"), ("ns", "k k"), (" ns", "k"), ("n s", "k"), ("ns", "k\t")):
        assert SetState(ns, key, "v").key == key
    # The JSON check beside it names no value either.
    with pytest.raises(WiringError, match="JSON-serializable") as json_exc:
        SetState("MRN-NS", "MRN-KEY", {"MRN-IN-VALUE": object()})
    assert "MRN" not in str(json_exc.value)
    # Nothing chained: json's own exception carries a note naming the dict key it failed on.
    assert json_exc.value.__cause__ is None and json_exc.value.__context__ is None


def test_setstate_refuses_a_nul_and_names_no_value() -> None:
    """BACKLOG #4917: Postgres text cannot hold U+0000, so the handoff INSERT would fail there.
    Refused on every backend, at construction, as a typed ``StateKeyError``."""
    for ns, key, field in (("MRN-NS\x00", "k", "namespace"), ("ns", "MRN\x00KEY", "key")):
        with pytest.raises(StateKeyError, match=rf"{field} must not contain U\+0000") as exc:
            SetState(ns, key, "v")
        assert "MRN" not in str(exc.value)
        assert isinstance(exc.value, WiringError)  # every existing handler still catches it
    # Control: other control characters are not this rule's business.
    assert SetState("ns", "k\x01", "v").key == "k\x01"


def test_setstate_bounds_each_field_and_the_pair_in_utf16_units() -> None:
    """BACKLOG #4917: SQL Server's ``state`` columns are ``NVARCHAR(256)`` and ``pk_state`` is a
    clustered key capped at 900 bytes, two per UTF-16 code unit. Each bound is accepted exactly at
    its limit and refused one unit over, and an astral character counts as two units, as NVARCHAR
    counts it."""
    assert (STATE_KEY_MAX_UNITS, STATE_KEY_MAX_PAIR_UNITS) == (256, 450)
    full = "n" * STATE_KEY_MAX_UNITS
    rest = "k" * (STATE_KEY_MAX_PAIR_UNITS - STATE_KEY_MAX_UNITS)
    assert SetState(full, rest, 1).namespace == full  # exactly at both limits
    assert SetState(rest, full, 1).key == full
    with pytest.raises(StateKeyError, match="namespace is 257 UTF-16 code units; the limit is 256"):
        SetState(full + "n", "k", 1)
    with pytest.raises(StateKeyError, match="key is 257 UTF-16 code units"):
        SetState("n", full + "k", 1)
    with pytest.raises(StateKeyError, match="together are 451 UTF-16 code units; the limit is 450"):
        SetState(full, rest + "k", 1)
    # U+1F600 is one code point and two UTF-16 code units: 128 of them fill a column exactly.
    astral = "\U0001f600"
    assert SetState("ns", astral * 128, 1).key == astral * 128
    with pytest.raises(StateKeyError, match="key is 258 UTF-16 code units"):
        SetState("ns", astral * 129, 1)
    # A lone surrogate is refused as a key fault, not raised as a bare UnicodeEncodeError, and at
    # construction rather than inside the handoff, where the backend's bind of the key would raise
    # it as a store error. cell_aad binds a lone surrogate via surrogatepass (BACKLOG #5962).
    # BACKLOG #6613: a valid pair held as two code points (U+D83D U+DE00, not U+1F600) is refused
    # too, since no backend stores it as two code points either, and the message no longer calls
    # it a lone surrogate.
    pair = chr(0xD83D) + chr(0xDE00)
    for surrogate in (chr(0xD800), chr(0xDFFF), "MRN-" + chr(0xDC80), "MRN-" + pair):
        with pytest.raises(StateKeyError, match=r"surrogate code point \(U\+D800") as exc:
            SetState("ns", surrogate, 1)
        assert "MRN" not in str(exc.value) and "lone" not in str(exc.value)
        # Nothing chained: the encode error's `.object` is the whole key.
        assert exc.value.__cause__ is None and exc.value.__context__ is None
    # A non-ASCII key already over the limit in code points is refused without an encode.
    with pytest.raises(StateKeyError, match="key is at least 300 UTF-16 code units"):
        SetState("ns", "\u00e9" * 300, 1)


def test_setstate_converts_a_too_deep_value_to_a_wiring_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #4917: ``json.dumps`` raises ``RecursionError`` on a value nested past the
    interpreter's depth. The Handler sees the documented ``WiringError``, with nothing chained and
    none of json's notes, which can name the value's own keys.

    The serializer raises it here on purpose. Which depth trips it belongs to the interpreter, the
    platform and the stack, not to this contract: a 100,000-deep list tripped it on 3.14 and did not
    on the ubuntu 3.15.2 canary, which failed this arm with DID NOT RAISE. The stand-in module is
    in place only for the SetState call, both as wiring's ``json`` and for an ``import json``."""
    # The text 3.14.7's json raises, measured; its notes name each container on the way down, and
    # a dict's name its keys.
    refusal = RecursionError("Stack overflow (used 2912 kB) while encoding a JSON object")
    refusal.add_note("when serializing dict item 'MRN-4917'")

    def _too_deep(value: object, *args: object, **kwargs: object) -> str:
        raise refusal

    stand_in = types.ModuleType("json")
    stand_in.dumps = _too_deep  # type: ignore[attr-defined]
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, "json", stand_in)
        patch.setattr(wiring_module, "json", stand_in)
        with pytest.raises(WiringError, match="JSON-serializable .* while encoding a JSON") as exc:
            SetState("ns", "k", {"MRN-4917": [[]]})
    assert not isinstance(exc.value, StateKeyError)  # a value fault, not a key fault
    assert exc.value.__cause__ is None and exc.value.__context__ is None
    assert "MRN-4917" not in str(exc.value), exc.value
    assert not getattr(exc.value, "__notes__", None), exc.value.__notes__


def _nested(depth: int, leaf: object, key: str | None = None) -> Any:
    """``depth`` containers around ``leaf``: lists, or one-key dicts under ``key``."""
    value: Any = leaf
    for _ in range(depth):
        value = [value] if key is None else {key: value}
    return value


@pytest.mark.parametrize("key", [None, "MRN-0001"], ids=["lists", "dicts"])
def test_setstate_accepts_a_value_exactly_at_the_depth_cap(key: str | None) -> None:
    """A fixed cap, not the interpreter's stack, sets the depth; at the cap the value constructs,
    and what it serializes to reads back on this interpreter."""
    cap = wiring_module.STATE_VALUE_MAX_DEPTH
    value = _nested(cap, "leaf", key)
    op = SetState("ns", "k", value)
    assert json.loads(json.dumps(op.value)) == value


@pytest.mark.parametrize("key", [None, "MRN-0001"], ids=["lists", "dicts"])
def test_setstate_refuses_one_level_past_the_depth_cap_naming_no_value(key: str | None) -> None:
    cap = wiring_module.STATE_VALUE_MAX_DEPTH
    with pytest.raises(WiringError, match=f"more than {cap} levels deep.*flatten") as exc:
        SetState("ns", "k", _nested(cap + 1, "PHI-LEAF", key))
    assert not isinstance(exc.value, StateKeyError)  # a value fault, not a key fault
    assert "PHI-LEAF" not in str(exc.value) and "MRN-0001" not in str(exc.value), exc.value
    assert exc.value.__cause__ is None and exc.value.__context__ is None


def test_setstate_refuses_a_tuple_nest_past_the_depth_cap() -> None:
    """json.dumps writes a tuple as a list, so a tuple counts as a level too."""
    value: Any = 0
    for _ in range(wiring_module.STATE_VALUE_MAX_DEPTH + 1):
        value = (value,)
    with pytest.raises(WiringError, match="levels deep"):
        SetState("ns", "k", value)


@pytest.mark.parametrize("make", ["list", "dict"])
def test_setstate_leaves_a_circular_value_to_json_and_ends(make: str) -> None:
    """The walk does not descend into a container already on its path, so it ends; json.dumps then
    refuses the cycle with its own reason, not the depth cap's 'flatten' remedy."""
    loop: Any = []
    if make == "list":
        loop.append({"PHI-KEY": loop})
    else:
        loop = {"PHI-KEY": [0]}
        loop["PHI-KEY"].append(loop)
    with pytest.raises(WiringError, match="Circular reference") as exc:
        SetState("ns", "k", loop)
    assert "flatten" not in str(exc.value) and "PHI-KEY" not in str(exc.value), exc.value


def test_the_depth_walk_judges_a_shared_container_on_every_path() -> None:
    """A container reached by two paths is judged on each, whichever the walk meets first."""
    cap = wiring_module.STATE_VALUE_MAX_DEPTH
    shared = _nested(cap - 2, 0)  # under the root below, its deepest list sits at cap - 1
    deep = _nested(2, shared)  # puts that list at cap + 1
    too_deep = wiring_module._state_value_too_deep
    assert too_deep([shared, deep]) and too_deep([deep, shared])
    assert not too_deep([shared, [shared]])  # exactly the cap
    assert not too_deep("scalar") and not too_deep([])


def test_the_depth_walk_visits_a_shared_container_once() -> None:
    """Heights are remembered, so 2**60 paths through 60 shared lists cost 60 walks: the walk
    finishes (json.dumps would not, so this calls the walk alone)."""
    fan: Any = 0
    for _ in range(60):
        fan = [fan, fan]
    too_deep = wiring_module._state_value_too_deep
    assert not too_deep(fan)
    tower: Any = fan
    for _ in range(wiring_module.STATE_VALUE_MAX_DEPTH - 60):
        tower = [tower, fan]
    assert not too_deep(tower)  # exactly the cap
    assert too_deep([tower])


def test_setstate_converts_a_malformed_dict_subclass_to_a_wiring_error() -> None:
    """The depth walk unpacks a dict subclass's items() as json.dumps would; a malformed one is
    the documented WiringError, as it was when json.dumps met it first."""

    class Malformed(dict[str, Any]):
        def items(self) -> Any:
            return [("PHI-KEY", 1, 2)]

    with pytest.raises(WiringError, match="JSON-serializable") as exc:
        SetState("ns", "k", Malformed(a=1))
    assert "PHI-KEY" not in str(exc.value)
    assert exc.value.__cause__ is None and exc.value.__context__ is None


# --- write side: applied in the handoff transaction --------------------------


async def test_state_write_persists_and_loads_into_cache(store: MessageStore) -> None:
    mid, routed_id = await _route_one_handler(store)
    ok = await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "payload")],
        state_ops=[("patient_anon", "MRN1", "ANON-7")],
    )
    assert ok is True
    # Persisted (decodes back to the native value) and visible in the synchronous read view.
    assert store.state_view()[("patient_anon", "MRN1")] == "ANON-7"
    with state_activated(store.state_view()):
        assert state_get("patient_anon", "MRN1") == "ANON-7"
    # The outbound row was produced in the same handoff.
    assert {r["destination_name"] for r in await store.outbox_for(mid)} == {"OB_A"}


async def test_state_upsert_overwrites_same_key(store: MessageStore) -> None:
    mid1, routed1 = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed1,
        message_id=mid1,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "k", "first")],
    )
    mid2, routed2 = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed2,
        message_id=mid2,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "k", "second")],
    )
    assert store.state_view()[("ns", "k")] == "second"
    cur = await store._db.execute("SELECT COUNT(*) FROM state WHERE namespace='ns' AND key='k'")
    fetched_row = await cur.fetchone()
    assert fetched_row is not None
    assert fetched_row[0] == 1  # upsert, not a second row


# --- ADVERSARIAL: re-run safety (crash-before-commit) ------------------------


async def test_rollback_leaves_no_state_row_and_no_cache_entry(
    store: MessageStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate a crash mid-handoff AFTER the state op is applied, BEFORE commit: the whole txn rolls
    # back, so NO state row persists and the cache is untouched (a rolled-back write must not leak).
    mid, routed_id = await _route_one_handler(store)

    async def boom(*a: object, **k: object) -> None:
        raise RuntimeError("crash before commit")

    monkeypatch.setattr(store, "_event", boom)  # raises after _apply_state_op, before commit
    with pytest.raises(RuntimeError):
        await store.transform_handoff(
            routed_id=routed_id,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB_A", "p")],
            state_ops=[("ns", "k", "leaked?")],
        )
    monkeypatch.undo()
    # No state row, no outbound row, and nothing in the read-through cache.
    cur = await store._db.execute("SELECT COUNT(*) FROM state")
    fetched_row = await cur.fetchone()
    assert fetched_row is not None
    assert fetched_row[0] == 0
    assert ("ns", "k") not in store.state_view()
    assert await store.outbox_for(mid) == []
    # The routed row is recoverable so the transform re-runs (pure re-derivation).
    recovered = await store.reset_stale_inflight(stage=Stage.ROUTED.value)
    assert recovered == 1


async def test_replay_applies_state_write_exactly_once(store: MessageStore) -> None:
    # A committed handoff has consumed (DELETEd) the routed row, so re-invoking transform_handoff for
    # the same routed id is a no-op: the state value is the committed one, never double-applied.
    mid, routed_id = await _route_one_handler(store)
    assert await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "p")],
        state_ops=[("counter", "c", 1)],
    )
    # A second call for the same routed row (the "replay after the worker already committed" case).
    again = await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "p")],
        state_ops=[("counter", "c", 999)],  # would double-apply if not idempotent
    )
    assert again is False  # routed row already gone → no-op
    assert store.state_view()[("counter", "c")] == 1  # the committed value, not the replay's 999
    assert len(await store.outbox_for(mid)) == 1  # no duplicate outbound row either


async def test_rerun_after_recovery_reapplies_identically(store: MessageStore) -> None:
    # Full crash→recover→re-run cycle: a rolled-back handoff leaves the routed row inflight; recovery
    # reverts it; the worker re-runs the (pure) transform and the state write lands exactly once.
    mid, routed_id = await _route_one_handler(store)

    calls = {"n": 0}
    real_event = store._event

    async def fail_once(*a: Any, **k: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("crash on first attempt")
        await real_event(*a, **k)

    store._event = fail_once  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await store.transform_handoff(
            routed_id=routed_id,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB_A", "p")],
            state_ops=[("ns", "k", "v")],
        )
    assert ("ns", "k") not in store.state_view()  # first (rolled-back) attempt left nothing
    # Recover the inflight routed row and re-run (same routed id — the worker re-derives identically).
    assert await store.reset_stale_inflight(stage=Stage.ROUTED.value) == 1
    routed = await store.claim_next_fifo("IB", stage=Stage.ROUTED.value)
    assert routed is not None and routed.id == routed_id
    assert await store.transform_handoff(
        routed_id=routed.id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "p")],
        state_ops=[("ns", "k", "v")],
    )
    assert store.state_view()[("ns", "k")] == "v"
    cur = await store._db.execute("SELECT COUNT(*) FROM state")
    fetched_row = await cur.fetchone()
    assert fetched_row is not None
    assert fetched_row[0] == 1  # exactly once


# --- ADVERSARIAL: atomicity (state + outbound commit together) ---------------


async def test_outbound_and_state_commit_together(store: MessageStore) -> None:
    mid, routed_id = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[("OB_A", "p1"), ("OB_B", "p2")],
        state_ops=[("ns", "k1", "v1"), ("ns", "k2", "v2")],
    )
    # Both outbound rows and both state ops present after commit.
    assert {r["destination_name"] for r in await store.outbox_for(mid)} == {"OB_A", "OB_B"}
    assert store.state_view()[("ns", "k1")] == "v1"
    assert store.state_view()[("ns", "k2")] == "v2"


# --- encryption at rest + round-trip + key rotation --------------------------


async def test_state_value_encrypted_at_rest_and_read_back(tmp_path: Path) -> None:
    db = tmp_path / "enc.db"
    store = await MessageStore.open(db, cipher=make_cipher(generate_key()))
    try:
        mid, routed_id = await _route_one_handler(store)
        await store.transform_handoff(
            routed_id=routed_id,
            message_id=mid,
            channel_id="IB",
            deliveries=[],
            state_ops=[("patient_anon", "MRN-DOE", "ANON-XYZ")],
        )
    finally:
        await store.close()
    # On disk: ciphertext (version-agnostic marker present, plaintext value not visible). Same rule as
    # the rotation test below — the marker version is the cipher's choice (v1 from make_cipher's default
    # here, v2 via build_cipher/[store].aad_bind or MEFOR_TEST_FORCE_AAD_BIND), not this test's claim.
    at_rest = _state_at_rest(db, "patient_anon", "MRN-DOE")
    assert at_rest.startswith(MARKER_PREFIX)
    assert "ANON-XYZ" not in at_rest


async def test_state_round_trip_across_reopen(tmp_path: Path) -> None:
    db = tmp_path / "rt.db"
    k = generate_key()
    store = await MessageStore.open(db, cipher=make_cipher(k))
    mid, routed_id = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "k", {"anon": "A1", "n": 3})],
    )
    await store.close()
    # Reopen with the same key: the on-open cache load decrypts + JSON-decodes the value.
    store2 = await MessageStore.open(db, cipher=make_cipher(k))
    try:
        assert store2.state_view()[("ns", "k")] == {"anon": "A1", "n": 3}
    finally:
        await store2.close()


async def test_key_rotation_reencrypts_state_and_reads_still_work(tmp_path: Path) -> None:
    db = tmp_path / "rotate.db"
    old = generate_key()
    store = await MessageStore.open(db, cipher=make_cipher(old))
    mid, routed_id = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "k", "secret")],
    )
    old_id = make_cipher(old).active_key_id  # type: ignore[attr-defined]
    await store.close()
    # Reopen with a NEW active key, old kept as retired (decrypt-only) — the rotation scenario.
    new = generate_key()
    rotating = make_cipher(new, [old])
    store2 = await MessageStore.open(db, cipher=rotating)
    try:
        # Before rotation the value is still under the old key but reads work (keyring).
        assert store2.state_view()[("ns", "k")] == "secret"
        rotated = await store2.reencrypt_to_active()
        assert rotated >= 1  # the state value (among others) re-encrypted
        # On disk it is now under the NEW key id, and reads still resolve. Take the expected marker
        # from the rotating cipher itself instead of hand-building f"mfenc:v1:{new_id}:" — that spelling
        # bakes in the v1 field order and misreads a v2 value (mfenc:v2:<alg>:<key_id>:), which is what
        # [store].aad_bind makes the default at rest. `old_id not in` keeps the independent proof that
        # rotation actually moved the value, derived from active_key_id rather than the prefix.
        at_rest = _state_at_rest(db, "ns", "k")
        assert at_rest.startswith(rotating.active_marker_prefix)  # type: ignore[attr-defined]
        assert old_id not in at_rest
        assert store2.state_view()[("ns", "k")] == "secret"
    finally:
        await store2.close()


# --- read-through cache + state_get default ----------------------------------


async def test_state_get_reflects_committed_write_and_default_on_miss(store: MessageStore) -> None:
    with state_activated(store.state_view()):
        assert state_get("ns", "missing") is None
        assert state_get("ns", "missing", "fallback") == "fallback"
    mid, routed_id = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "k", "now-set")],
    )
    with state_activated(store.state_view()):
        assert state_get("ns", "k") == "now-set"


def test_state_get_returns_default_with_no_active_view() -> None:
    # Called outside any run/dry-run (no published view) → default, never an error.
    assert state_get("ns", "k") is None
    assert state_get("ns", "k", "d") == "d"


def test_set_active_and_reset_restore_cleanly() -> None:
    token = set_active({("ns", "k"): "v"})
    try:
        assert state_get("ns", "k") == "v"
    finally:
        reset(token)
    assert state_get("ns", "k") is None  # restored to "no active view"


# --- retention purge ---------------------------------------------------------


async def test_purge_state_removes_aged_entries_keeps_fresh(store: MessageStore) -> None:
    # Write two entries at distinct timestamps via two handoffs.
    mid1, r1 = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=r1,
        message_id=mid1,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "old", "x")],
        now=1_000.0,
    )
    mid2, r2 = await _route_one_handler(store)
    await store.transform_handoff(
        routed_id=r2,
        message_id=mid2,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "new", "y")],
        now=2_000.0,
    )
    purged = await store.purge_state(older_than=1_500.0)
    assert purged == 1
    assert ("ns", "old") not in store.state_view()  # evicted from cache too
    assert store.state_view()[("ns", "new")] == "y"  # fresh one kept
    cur = await store._db.execute("SELECT namespace, key FROM state")
    assert [(r["namespace"], r["key"]) for r in await cur.fetchall()] == [("ns", "new")]


async def test_retention_runner_purges_state(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "ret.db")
    try:
        mid, routed_id = await _route_one_handler(store)
        await store.transform_handoff(
            routed_id=routed_id,
            message_id=mid,
            channel_id="IB",
            deliveries=[],
            state_ops=[("ns", "k", "v")],
            now=0.0,
        )
        settings = RetentionSettings(state_max_age_days=1)
        runner = RetentionRunner(store, settings)
        # 'now' two days later → the 1-day-old entry is past the cutoff.
        result = await runner.run_once(now=2 * 86_400.0)
        assert result.state_purged == 1
        assert ("ns", "k") not in store.state_view()
    finally:
        await store.close()


# --- backward compatibility (Send-only handlers) -----------------------------


def _registry_with_handler(handle):
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "in",
            ConnectionSpec(ConnectorType.MLLP, {"host": "0.0.0.0", "port": 2575}),
            router="r",
            validation=Validation(strict=False, hl7_version="2.5.1"),
        )
    )
    reg.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": "./out"}))
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", handle)
    return reg


def test_send_only_handler_yields_empty_state_ops() -> None:
    def handle(msg: Message) -> Send:
        return Send("out", msg)

    reg = _registry_with_handler(handle)
    deliveries, state_ops, _meta, _ = transform_one(reg, "h", RAW)
    assert len(deliveries) == 1 and state_ops == []


def test_handler_returning_none_yields_no_deliveries_no_state() -> None:
    reg = _registry_with_handler(lambda m: None)
    deliveries, state_ops, _meta, _ = transform_one(reg, "h", RAW)
    assert deliveries == [] and state_ops == []


def test_mixed_send_and_setstate_list_is_partitioned() -> None:
    def handle(msg: Message) -> list:
        return [Send("out", msg), SetState("ns", "k", "v")]

    reg = _registry_with_handler(handle)
    deliveries, state_ops, _meta, _ = transform_one(reg, "h", RAW)
    assert len(deliveries) == 1
    assert len(state_ops) == 1 and state_ops[0].namespace == "ns"


# --- dry-run resolution + PHI gating -----------------------------------------


def test_dry_run_resolves_state_get_and_captures_ops() -> None:
    def handle(msg: Message) -> list:
        prior = state_get("patient_anon", "MRN1")  # no active store cache in dry-run
        assert prior is None  # nothing written yet this simulation
        return [Send("out", msg), SetState("patient_anon", "MRN1", "ANON-1")]

    reg = _registry_with_handler(handle)
    result = dry_run(reg, RAW)
    assert result.disposition is MessageStatus.RECEIVED
    assert len(result.state_ops) == 1
    op = result.state_ops[0]
    assert (op.namespace, op.key, op.value) == ("patient_anon", "MRN1", "ANON-1")


def test_dry_run_state_get_sees_earlier_handler_write() -> None:
    # Two handlers, second reads what the first declared (self-consistent simulation).
    def h1(msg: Message | RawMessage) -> SetState:
        return SetState("ns", "k", "from-h1")

    def h2(msg: Message | RawMessage) -> Send:
        assert state_get("ns", "k") == "from-h1"
        return Send("out", msg)

    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "in",
            ConnectionSpec(ConnectorType.MLLP, {"host": "0.0.0.0", "port": 2575}),
            router="r",
            validation=Validation(strict=False, hl7_version="2.5.1"),
        )
    )
    reg.add_outbound(
        OutboundConnection("out", ConnectionSpec(ConnectorType.FILE, {"directory": "./out"}))
    )
    reg.add_router("r", lambda m: ["h1", "h2"])
    reg.add_handler("h1", h1)
    reg.add_handler("h2", h2)
    result = dry_run(reg, RAW)
    assert [op.value for op in result.state_ops] == ["from-h1"]
    assert len(result.deliveries) == 1


async def test_state_op_value_serializes_through_handoff(store: MessageStore) -> None:
    # A dict value round-trips through json.dumps in the handoff and json.loads on read.
    mid, routed_id = await _route_one_handler(store)
    payload = {"mrn": "100", "tags": [1, 2], "active": True, "note": None}
    await store.transform_handoff(
        routed_id=routed_id,
        message_id=mid,
        channel_id="IB",
        deliveries=[],
        state_ops=[("ns", "rec", payload)],
    )
    assert store.state_view()[("ns", "rec")] == payload
    # And the on-disk JSON (identity cipher here) is well-formed.
    cur = await store._db.execute("SELECT value FROM state WHERE namespace='ns' AND key='rec'")
    fetched_row = await cur.fetchone()
    assert fetched_row is not None
    assert json.loads(fetched_row[0]) == payload
