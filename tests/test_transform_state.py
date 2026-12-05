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
    STATE_VALUE_MAX_DEPTH,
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


# --- a fixed nesting cap on the value ------------------------------------------

_NESTED_TEXT = ("MRN-4917", "DOE^JANE")


def _nest(kind: str, depth: int) -> Any:
    """``depth`` containers of ``kind`` around a PHI-shaped leaf, each dict keyed by a PHI-shaped key."""
    value: Any = _NESTED_TEXT[1]
    for _ in range(depth):
        if kind == "list":
            value = [value]
        elif kind == "tuple":
            value = (value,)
        elif kind == "dict":
            value = {_NESTED_TEXT[0]: value}
        else:  # alternating, so a walk that only follows one container type is caught
            value = [value] if isinstance(value, dict) else {_NESTED_TEXT[0]: value}
    return value


def _wrap(value: Any, depth: int) -> Any:
    for _ in range(depth):
        value = [value]
    return value


_KINDS = ("list", "tuple", "dict", "mixed")


@pytest.mark.parametrize("kind", _KINDS)
def test_setstate_accepts_a_value_nested_exactly_to_the_cap(kind: str) -> None:
    value = _nest(kind, STATE_VALUE_MAX_DEPTH)
    assert SetState("ns", "k", value).value is value


def test_an_empty_innermost_container_counts_as_a_level() -> None:
    assert SetState("ns", "k", _wrap([], STATE_VALUE_MAX_DEPTH - 1)).value
    with pytest.raises(WiringError, match="nested more than 256"):
        SetState("ns", "k", _wrap([], STATE_VALUE_MAX_DEPTH))


@pytest.mark.parametrize("kind", _KINDS)
def test_setstate_refuses_a_value_nested_one_past_the_cap(kind: str) -> None:
    with pytest.raises(WiringError, match=r"nested more than 256 containers deep") as exc:
        SetState("ns", "k", _nest(kind, STATE_VALUE_MAX_DEPTH + 1))
    assert not isinstance(exc.value, StateKeyError)
    assert "flatten the state" in str(exc.value)
    for text in _NESTED_TEXT:
        assert text not in str(exc.value), exc.value
    assert exc.value.__cause__ is None and exc.value.__context__ is None


def test_the_state_depth_cap_is_256_and_fixed() -> None:
    """The cap is a number in the code, not the interpreter's stack: a value far past it is refused
    by the cap, with the cap's own message, rather than by json's RecursionError."""
    assert STATE_VALUE_MAX_DEPTH == 256
    with pytest.raises(WiringError, match="nested more than 256 containers deep"):
        SetState("ns", "k", _nest("list", 100_000))


def test_setstate_depth_walk_counts_a_shared_container_at_its_deepest_place() -> None:
    """A container reached twice is walked at each place, as json encodes it at each place, so a
    shallow first sighting does not hide a deeper second one."""
    shared = _nest("list", 200)
    # The outer list, 55 wrappers, then the 200-deep shared value: 256.
    assert SetState("ns", "k", [shared, _wrap(shared, 55)]).value
    with pytest.raises(WiringError, match="nested more than 256"):
        SetState("ns", "k", [shared, _wrap(shared, 56)])  # 257


def test_setstate_depth_walk_leaves_a_cycle_to_json() -> None:
    """A cycle ends the walk, so json's own circular-reference refusal is what the author sees."""
    loop: list[Any] = []
    loop.append(loop)
    with pytest.raises(WiringError, match="Circular reference"):
        SetState("ns", "k", loop)
    looped: dict[str, Any] = {}
    looped["MRN-4917"] = [looped]
    with pytest.raises(WiringError, match="Circular reference") as exc:
        SetState("ns", "k", looped)
    assert "MRN-4917" not in str(exc.value)


class _HiddenList(list[Any]):
    """Stores ``[1]`` but iterates as ``self.shown``, which is what json encodes."""

    def __init__(self, shown: Any) -> None:
        super().__init__([1])
        self.shown = shown

    def __iter__(self) -> Any:
        return iter([self.shown])


class _HiddenDict(dict[str, Any]):
    """Stores ``{"a": 1}`` but lists ``self.shown`` from ``items()``, which is what json encodes."""

    def __init__(self, shown: Any) -> None:
        super().__init__(a=1)
        self.shown = shown

    def items(self) -> Any:
        return [("MRN-4917", self.shown)]


@pytest.mark.parametrize("kind", [_HiddenList, _HiddenDict])
def test_setstate_depth_walk_measures_a_subclass_as_json_encodes_it(kind: type) -> None:
    """The walk agrees with ``json.dumps`` on a container subclass: what its ``__iter__`` or
    ``items()`` yields is what is stored, so that is what is measured, not its storage."""
    at_cap = kind(_wrap("leaf", STATE_VALUE_MAX_DEPTH - 1))
    assert json.dumps(at_cap).count("[") + json.dumps(at_cap).count("{") == STATE_VALUE_MAX_DEPTH
    assert SetState("ns", "k", at_cap).value is at_cap
    past = kind(_wrap("leaf", STATE_VALUE_MAX_DEPTH))
    with pytest.raises(WiringError, match="nested more than 256") as exc:
        SetState("ns", "k", past)
    assert "MRN-4917" not in str(exc.value)


def test_setstate_depth_walk_reads_the_real_type_not_a_spoofed_class() -> None:
    """A non-container claiming ``__class__ = list`` is not walked as a list, so json's own
    not-serializable refusal is what the author sees, as the documented WiringError."""

    class _Spoof:
        @property  # type: ignore[misc]
        def __class__(self) -> type:  # noqa: PLE0237
            return list

    with pytest.raises(WiringError, match="JSON-serializable"):
        SetState("ns", "k", [_Spoof()])


def test_setstate_depth_walk_stops_at_the_first_path_past_the_cap() -> None:
    """A value sharing one subtree at every level has 2**depth paths; past the cap the walk returns
    at the first path that crosses it, rather than walking them all."""
    value: Any = 1
    for _ in range(STATE_VALUE_MAX_DEPTH + 1):
        value = [value, value]
    with pytest.raises(WiringError, match="nested more than 256"):
        SetState("ns", "k", value)


def test_setstate_depth_walk_reads_tuple_subclass_pairs_as_json_does() -> None:
    """json takes a dict subclass's ``items()`` entry when it is a tuple of any subclass, so the
    walk measures that entry too."""

    class _Pair(tuple[Any, ...]):
        pass

    class _PairDict(dict[str, Any]):
        def __init__(self, shown: Any) -> None:
            super().__init__(a=1)
            self.shown = shown

        def items(self) -> Any:
            return [_Pair(("MRN-4917", self.shown))]

    with pytest.raises(WiringError, match="nested more than 256"):
        SetState("ns", "k", _PairDict(_wrap("leaf", STATE_VALUE_MAX_DEPTH)))
    assert SetState("ns", "k", _PairDict(_wrap("leaf", STATE_VALUE_MAX_DEPTH - 1))).value


def test_setstate_depth_walk_reads_a_list_spoofing_dict_as_a_list() -> None:
    """A list subclass whose ``__class__`` claims ``dict`` is a list to json, and to the walk."""

    class _SpoofList(list[Any]):
        @property  # type: ignore[misc]
        def __class__(self) -> type:  # noqa: PLE0237
            return dict

    value = [_SpoofList([1, 2])]
    assert SetState("ns", "k", value).value is value


def test_a_raise_from_a_subclass_iter_is_the_documented_wiring_error() -> None:
    """The walk runs a subclass's ``__iter__`` before json does; a ``TypeError`` it raises is
    converted as json's own would be, with nothing chained."""

    class _Bad(list[Any]):
        def __iter__(self) -> Any:
            raise TypeError("iteration refused")

    with pytest.raises(WiringError, match="JSON-serializable .*: iteration refused") as exc:
        SetState("ns", "k", [_Bad([1])])
    assert exc.value.__cause__ is None and exc.value.__context__ is None


def test_sandbox_codec_depth_cap_clears_the_setstate_cap() -> None:
    """A value at the SetState cap must cross the sandbox codec, or ``mode=subprocess`` would refuse
    what ``mode=off`` stores. Pinned on the numbers and on a real round trip of each kind at the cap."""
    from messagefoundry.pipeline import _sandbox_codec as codec

    assert codec._MAX_DEPTH >= STATE_VALUE_MAX_DEPTH
    for kind in _KINDS:
        value = _nest(kind, STATE_VALUE_MAX_DEPTH)
        blobs = codec._Blobs()
        node = codec.enc_value(value, blobs)
        # Through the real frame encoder, so the header's JSON depth is exercised too.
        header, segments = codec.decode_frame(codec.encode_frame({"v": node}, blobs.items))
        reader = codec._Reader(segments)
        assert codec.dec_value(header["v"], reader) == value
        reader.finish()


_DEEPEN_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, File, Send, SetState

inbound("IB_DEEP", File(directory={inbox!r}, poll_seconds=0.05), router="r")
outbound("OB", File(directory={outbox!r}))


def _chain(head, depth):
    inner = head
    for _ in range(depth):
        nxt = ["MRN-4917"]
        inner.append(nxt)
        inner = nxt


@router("r")
def r(msg):
    return "h_deepen"


@handler("h_deepen")
def h_deepen(msg):
    # Built shallow, so the constructor passes; deepened after, before the Handler returns it.
    value = []
    op = SetState("ns", "k", value)
    _chain(value, {past_cap})
    return [Send("OB", "DELIVERED"), op]


@handler("h_deepen_dict")
def h_deepen_dict(msg):
    value = {{"MRN-4917": []}}
    op = SetState("ns", "k", value)
    _chain(value["MRN-4917"], {past_cap})
    return [Send("OB", "DELIVERED"), op]


@handler("h_at_cap")
def h_at_cap(msg):
    value = []
    op = SetState("ns", "k", value)
    _chain(value, {at_cap})
    return [Send("OB", "DELIVERED"), op]


@handler("h_poisoned")
def h_poisoned(msg):
    value = []
    op = SetState("ns", "k", value)
    value.append(object())
    return [Send("OB", "DELIVERED"), op]
"""


@pytest.fixture
def deepen_graph(tmp_path: Path) -> tuple[Registry, str]:
    dirs = {key: tmp_path / key for key in ("inbox", "outbox", "cfg")}
    for path in dirs.values():
        path.mkdir()
    # The head list is depth 1 and _chain adds one level per step.
    source = _DEEPEN_GRAPH.format(
        inbox=str(dirs["inbox"]),
        outbox=str(dirs["outbox"]),
        past_cap=STATE_VALUE_MAX_DEPTH,
        at_cap=STATE_VALUE_MAX_DEPTH - 1,
    )
    (dirs["cfg"] / "graph.py").write_text(source, encoding="utf-8")
    return wiring_module.load_config(str(dirs["cfg"])), str(dirs["cfg"])


def _depth(value: Any) -> int:
    depth = 0
    while isinstance(value, list):
        depth += 1
        value = value[-1] if value else None
    return depth


def test_a_value_deepened_after_construction_is_refused_at_mode_off(
    deepen_graph: tuple[Registry, str],
) -> None:
    registry, _ = deepen_graph
    for name in ("h_deepen", "h_deepen_dict"):
        with pytest.raises(WiringError, match="nested more than 256 containers deep") as exc:
            transform_one(registry, name, RAW)
        assert "MRN-4917" not in str(exc.value)
    with pytest.raises(WiringError, match="JSON-serializable"):
        transform_one(registry, "h_poisoned", RAW)
    _, ops, _, _ = transform_one(registry, "h_at_cap", RAW)
    assert [_depth(op.value) for op in ops] == [STATE_VALUE_MAX_DEPTH]


def test_a_value_deepened_after_construction_is_refused_at_mode_subprocess(
    deepen_graph: tuple[Registry, str],
) -> None:
    """The worker re-checks before the codec describes the value, so the refusal is the Handler's
    WiringError, in mode=off's words, never a codec refusal of an unmarshallable result."""
    from messagefoundry.config.run_context import RunContext
    from messagefoundry.pipeline.sandbox import SandboxError, SandboxMode, SandboxPolicy
    from tests.test_sandbox import _session

    registry, cfg = deepen_graph
    session = _session(
        cfg, "IB_DEEP", SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=30.0)
    )
    try:
        for name in ("h_deepen", "h_deepen_dict"):
            with pytest.raises(SandboxError, match=f"sandbox failed transform '{name}'") as exc:
                transform_one(registry, name, RAW, sandbox=session, run_context=RunContext())
            text = str(exc.value)
            assert "WiringError: SetState value is nested more than 256 containers deep" in text
            for codec_words in ("unmarshallable", "could not be rebuilt", "sandbox value nesting"):
                assert codec_words not in text, text
            assert "MRN-4917" not in text
        with pytest.raises(SandboxError, match="WiringError: SetState value must be JSON"):
            transform_one(registry, "h_poisoned", RAW, sandbox=session, run_context=RunContext())
        _, ops, _, _ = transform_one(
            registry, "h_at_cap", RAW, sandbox=session, run_context=RunContext()
        )
        assert [_depth(op.value) for op in ops] == [STATE_VALUE_MAX_DEPTH]
    finally:
        session.close()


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
