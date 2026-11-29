# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``[sandbox].mode`` parity for a Send's ``encode()`` and a SetMeta's text (vault BACKLOG #5890).

The three cases engine PR 3098 left open on the row. The sandbox worker encodes every Send a
Handler returns before the result crosses, so at ``mode=subprocess`` an ``encode()`` that raises or
returns ``bytes`` failed the Handler whatever its target, while ``mode=off`` called ``encode()`` only
for a deployed target and passed ``bytes`` on as the payload. A ``SetMeta`` value that is a ``str``
subclass ran its own ``__len__`` in the worker and its own ``encode()`` at ``mode=off``. Both modes now
apply one rule (``wiring.send_text``, ``wiring.exact_set_meta``), so each case gets one disposition.
Synthetic HL7 only.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.run_context import RunContext
from messagefoundry.config.wiring import Registry, SetMeta, exact_set_meta, load_config, send_text
from messagefoundry.pipeline.dryrun import TransformOutcome, transform_one
from messagefoundry.pipeline.sandbox import SandboxError, SandboxMode, SandboxPolicy
from tests.test_sandbox import RAW, _session

_GRAPH = """
from messagefoundry import inbound, outbound, router, handler, File, Send, SetMeta, SetState

inbound("IB", File(directory={inbox!r}, poll_seconds=0.05), router="r")
outbound("OB", File(directory={outbox!r}))
outbound("OB_PARKED", File(directory={parked!r}), deployed=False)


class _RaisingMessage:
    def encode(self):
        raise RuntimeError("encode failed")


class _BytesMessage:
    def encode(self):
        return b"MSH|bytes"


class _LoudText(str):
    # Its own methods are user code that must run in neither mode once the Handler has returned.
    def __len__(self):
        raise RuntimeError("len failed")

    def encode(self, *args, **kwargs):
        raise RuntimeError("str encode failed")


class _QuietLen(str):
    # A key: SetMeta's own non-empty test reads its length when the Handler builds it.
    def encode(self, *args, **kwargs):
        raise RuntimeError("key encode failed")


class _LoudHash(str):
    # A destination: a dict lookup on it would run these.
    def __hash__(self):
        raise RuntimeError("hash failed")

    def __eq__(self, other):
        raise RuntimeError("eq failed")


@router("r")
def r(msg):
    return "h_parked_raise"


@handler("h_parked_raise")
def h_parked_raise(msg):
    return [Send("OB", "DELIVERED"), Send("OB_PARKED", _RaisingMessage())]


@handler("h_bytes")
def h_bytes(msg):
    return Send("OB", _BytesMessage())


@handler("h_parked_bytes")
def h_parked_bytes(msg):
    return Send("OB_PARKED", _BytesMessage())


@handler("h_meta_loud")
def h_meta_loud(msg):
    return [Send("OB", "DELIVERED"), SetMeta(_QuietLen("k"), _LoudText("v"))]


@handler("h_state_loud")
def h_state_loud(msg):
    return [Send("OB", "DELIVERED"), SetState("ns", "k", [_LoudText("v"), dict(n=_LoudText("w"))])]


@handler("h_to_loud")
def h_to_loud(msg):
    return Send(_LoudHash("OB"), "DELIVERED")
"""

_DIRS = ("inbox", "outbox", "parked", "cfg")


@pytest.fixture
def graph(tmp_path: Path) -> tuple[Registry, str]:
    dirs = {key: tmp_path / key for key in _DIRS}
    for path in dirs.values():
        path.mkdir()
    shown = {key: str(path) for key, path in dirs.items()}
    (dirs["cfg"] / "graph.py").write_text(_GRAPH.format(**shown), encoding="utf-8")
    return load_config(shown["cfg"]), shown["cfg"]


def _off(registry: Registry, name: str) -> TransformOutcome:
    return transform_one(registry, name, RAW, run_context=RunContext())


def test_mode_off_encodes_a_send_to_a_target_that_is_not_deployed(
    graph: tuple[Registry, str],
) -> None:
    """Red on the unfixed code: the parked Send was declined and its encode() never ran."""
    registry, _ = graph
    with pytest.raises(RuntimeError, match="encode failed"):
        _off(registry, "h_parked_raise")


@pytest.mark.parametrize("name", ["h_bytes", "h_parked_bytes"])
def test_mode_off_refuses_bytes_from_encode(graph: tuple[Registry, str], name: str) -> None:
    """Red on the unfixed code: ``h_bytes`` delivered ``b"MSH|bytes"`` as its payload."""
    registry, _ = graph
    with pytest.raises(TypeError, match="Send message encoded to bytes, expected a str"):
        _off(registry, name)


def test_mode_off_takes_a_send_destination_str_subclass_as_exact_text(
    graph: tuple[Registry, str],
) -> None:
    """Red on the unfixed code: the target lookup ran the subclass's own ``__hash__``."""
    registry, _ = graph
    ds, _, _, _ = _off(registry, "h_to_loud")
    assert [(d.to, d.payload) for d in ds] == [("OB", "DELIVERED")]
    assert type(ds[0].to) is str


def test_mode_off_takes_a_set_meta_str_subclass_as_exact_text(
    graph: tuple[Registry, str],
) -> None:
    """Red on the unfixed code: the meta cap called the subclass's own ``encode()``."""
    registry, _ = graph
    ds, _, meta, _ = _off(registry, "h_meta_loud")
    assert [(d.to, d.payload) for d in ds] == [("OB", "DELIVERED")]
    assert [(m.key, m.value) for m in meta] == [("k", "v")]
    assert all(type(m.key) is str and type(m.value) is str for m in meta)


def test_the_worker_gives_each_case_the_mode_off_disposition(graph: tuple[Registry, str]) -> None:
    """One worker, every case: the same error text or the same result as ``mode=off``, and the
    worker survives each. Red on the unfixed code for ``h_meta_loud`` and ``h_state_loud``
    (``len failed``)."""
    registry, config_dir = graph
    off_state = _off(registry, "h_state_loud")
    session = _session(
        config_dir, "IB", SandboxPolicy(mode=SandboxMode.SUBPROCESS, wall_seconds=30.0)
    )

    def run(name: str) -> TransformOutcome:
        return transform_one(registry, name, RAW, sandbox=session, run_context=RunContext())

    def pid() -> int | None:
        proc = session._proc
        return proc.pid if proc is not None and proc.poll() is None else None

    try:
        ds, _, meta, _ = run("h_meta_loud")
        assert [(d.to, d.payload) for d in ds] == [("OB", "DELIVERED")]
        assert [(m.key, m.value) for m in meta] == [("k", "v")]
        first = pid()
        assert first is not None
        for name, tail in (
            ("h_parked_raise", "RuntimeError: encode failed"),
            ("h_bytes", "TypeError: Send message encoded to bytes, expected a str"),
            ("h_parked_bytes", "TypeError: Send message encoded to bytes, expected a str"),
        ):
            with pytest.raises(SandboxError, match=f"sandbox failed transform '{name}'") as info:
                run(name)
            assert tail in str(info.value)
            assert pid() == first
        state = run("h_state_loud")
        assert [(d.to, d.payload) for d in state.deliveries] == [("OB", "DELIVERED")]
        # The same values as mode=off. The sandbox's are exact str; mode=off keeps the subclass.
        assert [(o.namespace, o.key, o.value) for o in state.state_ops] == [
            (o.namespace, o.key, o.value) for o in off_state.state_ops
        ]
        (value,) = (o.value for o in state.state_ops)
        assert isinstance(value, list) and type(value[0]) is str
        assert isinstance(value[1], dict) and type(value[1]["n"]) is str
        ds, _, _, _ = run("h_to_loud")
        assert [(d.to, d.payload) for d in ds] == [("OB", "DELIVERED")]
        assert pid() == first
    finally:
        session.close()


def test_send_text_and_exact_set_meta_run_no_subclass_method() -> None:
    class _Loud(str):
        def __len__(self) -> int:
            raise RuntimeError("len failed")

        def __str__(self) -> str:
            raise RuntimeError("str failed")

    # The control: each override is live, so a pass below is not vacuous.
    with pytest.raises(RuntimeError, match="len failed"):
        len(_Loud("x"))
    with pytest.raises(RuntimeError, match="str failed"):
        str(_Loud("x"))
    text = send_text(_Loud("BODY"))
    assert type(text) is str and text == "BODY"

    class _Key(str):
        def __str__(self) -> str:
            raise RuntimeError("str failed")

    meta = exact_set_meta(SetMeta(_Key("k"), _Loud("v")))
    assert type(meta.key) is str and type(meta.value) is str
    assert (meta.key, meta.value) == ("k", "v")
    plain = SetMeta("k", "v")
    assert exact_set_meta(plain) is plain
