# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The sandbox codec's refusals stay inside the SandboxError contract, with the caught error's text
redacted through ``safe_exc`` and the error itself off the chain.

* BACKLOG #6030: a decode or encode wrapper rendered the caught exception's raw text into its
  :class:`SandboxCodecError` and chained the exception, so a value the exception quoted or held (an
  ISO-8601 slot, a body that is not UTF-8, a user iterator's own error, json's ``__notes__``) would
  reach an operator-visible diagnostic or anything that walks the chain. ``_dec_item`` also let a
  ``RecursionError`` out of the contract.
* BACKLOG #6809: an integer too large for a float in a float-typed slot raised a bare
  ``OverflowError`` from ``_req_float``.
* BACKLOG #6810: ``build_payload`` decoded a binary or DICOM body's bytes as UTF-8 instead of
  carrying them (ADR 0028), which raised ``UnicodeDecodeError`` or broke ``raw_bytes``.

The refusal tests that plant a value assert it is reachable from neither the message nor anything on
``__cause__``/``__context__``. The planted value is mostly HL7-shaped, which ``safe_exc``'s
redactor catches; a lone token it does not catch would still show where the refusal renders the
caught error's text, which is the redactor's documented residual. Synthetic values only.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from messagefoundry.config.models import ContentType
from messagefoundry.config.run_context import RunContext
from messagefoundry.config.wiring import Send
from messagefoundry.parsing.message import Message, RawMessage
from messagefoundry.pipeline import _sandbox_codec as codec
from messagefoundry.pipeline._sandbox_codec import (
    SandboxCodecError,
    _Blobs,
    _dec_item,
    _Reader,
    build_payload,
    dec_payload,
    dec_run_context,
    dec_value,
    decode_request,
    enc_payload,
    enc_result,
    enc_run_context,
    encode_frame,
    encode_request,
)
from tests.test_refusals_carry_no_chain import _chain, _raise_recursion

_PLANTED = "SYNTHETICPLANTED"
#: An HL7-shaped value, the shape a message-derived field has, holding the planted marker.
_HL7_VALUE = "PID|1||" + _PLANTED + "^^^MRN||DOE^JANE"


def _assert_bare(exc: BaseException) -> None:
    """``exc`` is a SandboxCodecError alone on its chain, and nothing on it holds the planted value."""
    assert isinstance(exc, SandboxCodecError)
    assert _chain(exc) == [exc], [type(e).__name__ for e in _chain(exc)]
    fields = (str(exc), repr(exc.args), repr(getattr(exc, "__notes__", None)), repr(vars(exc)))
    assert not any(_PLANTED in f for f in fields), str(exc)


def test_the_bare_check_finds_a_chained_holder() -> None:
    """Control: the pre-fix shape (a chained exception that quotes the value) is found."""
    with pytest.raises(SandboxCodecError) as caught:
        try:
            raise ValueError(_HL7_VALUE)
        except ValueError as exc:
            raise SandboxCodecError("refused") from exc
    with pytest.raises(AssertionError):
        _assert_bare(caught.value)


# --- BACKLOG #6030 ---------------------------------------------------------------------------------


@pytest.mark.parametrize("value", [_HL7_VALUE, _PLANTED], ids=["hl7-shaped", "lone-token"])
@pytest.mark.parametrize("tag", ["D", "E", "T"])
def test_a_bad_iso_slot_is_refused_without_its_text(tag: str, value: str) -> None:
    """fromisoformat's error is the input quoted, so even a lone token the redactor would pass is
    left out."""
    with pytest.raises(SandboxCodecError) as caught:
        dec_value({tag: value}, _Reader([]))
    assert str(caught.value) == f"sandbox {tag!r} tag is not ISO-8601"
    _assert_bare(caught.value)


def test_an_iso_value_still_decodes() -> None:
    """Control: a valid ISO-8601 value is unchanged by the refusal path."""
    assert str(dec_value({"E": "2026-01-02"}, _Reader([]))) == "2026-01-02"


class _UnprintableError(TypeError):
    """A Handler's exception whose own ``__str__`` raises, holding the value in its args."""

    def __str__(self) -> str:
        raise RuntimeError("boom")


def test_an_error_whose_text_raises_is_still_refused_bare() -> None:
    """Rendering the caught error must not raise inside the handler, or the error holding the value
    would ride the chain of whatever it raised."""

    def _names() -> Iterator[str]:
        raise _UnprintableError(_HL7_VALUE)
        yield "never"

    with pytest.raises(SandboxCodecError) as caught:
        enc_result("router", _names(), _Blobs())
    assert str(caught.value) == (
        "router result iteration failed: an error whose text could not be rendered"
    )
    _assert_bare(caught.value)


class _ExitingError(TypeError):
    """A Handler's exception whose own ``__str__`` calls ``sys.exit()``."""

    def __str__(self) -> str:
        raise SystemExit(_HL7_VALUE)


def test_an_error_whose_text_calls_sys_exit_is_refused_bare() -> None:
    """A SystemExit raised while rendering is a failure to render: the fixed text, unchained, never
    the SystemExit itself escaping with the error that holds the value on its context."""

    def _names() -> Iterator[str]:
        raise _ExitingError(_HL7_VALUE)
        yield "never"

    with pytest.raises(SandboxCodecError) as caught:
        enc_result("router", _names(), _Blobs())
    assert str(caught.value) == (
        "router result iteration failed: an error whose text could not be rendered"
    )
    _assert_bare(caught.value)


class _OutOfMemoryError(TypeError):
    """A Handler's exception whose rendering runs out of memory."""

    def __str__(self) -> str:
        raise MemoryError


def test_a_memory_error_while_rendering_propagates() -> None:
    """Rendering must not swallow a MemoryError, or the worker's out-of-memory arm never sees it and
    never recycles the process."""

    def _names() -> Iterator[str]:
        raise _OutOfMemoryError(_HL7_VALUE)
        yield "never"

    with pytest.raises(MemoryError):
        enc_result("router", _names(), _Blobs())


class _RaisingMessageSend(Send):
    """A Send subclass whose ``message`` property raises, holding the value in its text."""

    @property
    def message(self) -> Any:
        raise ValueError(_HL7_VALUE)


def _raising_message_send() -> Send:
    # Built without __init__: the frozen dataclass's __init__ cannot set a field a property replaced.
    item = object.__new__(_RaisingMessageSend)
    object.__setattr__(item, "to", "OB_TEST")
    return item


def test_a_send_whose_message_property_raises_is_refused_bare() -> None:
    """``item.message`` is read inside the guard, so a direct codec caller gets the codec's own
    refusal, not the property's bare error."""
    with pytest.raises(SandboxCodecError, match="^Send message is not encodable: ") as caught:
        enc_result("transform", _raising_message_send(), _Blobs())
    _assert_bare(caught.value)


def test_a_send_with_a_plain_message_still_encodes() -> None:
    """Control: an ordinary Send encodes unchanged by the guarded read."""
    node = enc_result("transform", Send("OB_TEST", "MSH|^~\\&|A"), _Blobs())
    assert node["shape"] == "one"
    assert node["i"]["m"] == "MSH|^~\\&|A"


def test_a_snapshot_file_that_is_not_base64_is_refused_bare() -> None:
    node = {"dir": "cfg", "files": [["routers.py", "!!" + _PLANTED]]}
    with pytest.raises(SandboxCodecError, match="is not base64") as caught:
        codec.dec_snapshot(node, _Reader([]))
    _assert_bare(caught.value)


def test_a_code_set_policy_refusal_is_bare() -> None:
    node: dict[str, Any] = {"sets": [["cs", _HL7_VALUE, None, {"s": {}}]]}
    with pytest.raises(SandboxCodecError, match="invalid unmapped policy") as caught:
        codec.dec_code_sets(node, _Reader([]))
    _assert_bare(caught.value)


def test_a_recursion_error_while_encoding_stays_a_sandbox_codec_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The encoder recurses too, and the parent encodes the run context's values with it."""
    monkeypatch.setattr(codec, "_enc_value", _raise_recursion)
    with pytest.raises(SandboxCodecError, match="could not be encoded: RecursionError") as caught:
        codec.enc_value([1], _Blobs())
    _assert_bare(caught.value)


def test_a_text_body_that_is_not_utf8_is_refused_without_the_byte() -> None:
    """A text-typed body carried as bytes that are not UTF-8: the refusal names a position, never
    the byte, and the Unicode error holding the whole body is not chained (vault BACKLOG #3185)."""
    blobs = _Blobs()
    body = b"\xff" + _HL7_VALUE.encode()
    node = enc_payload(None, (body, ContentType.JSON.value), blobs)
    with pytest.raises(SandboxCodecError) as caught:
        dec_payload(node, _Reader(blobs.items))
    assert "0xff" not in str(caught.value)
    assert "UnicodeDecodeError" in str(caught.value)
    _assert_bare(caught.value)


def test_a_payload_that_is_not_base64_is_refused_bare() -> None:
    node = {"k": "origin", "enc": "b", "raw": "!!" + _PLANTED, "ct": ContentType.JSON.value}
    with pytest.raises(SandboxCodecError, match="sandbox payload is not valid base64") as caught:
        dec_payload(node, _Reader([]))
    _assert_bare(caught.value)


@pytest.mark.parametrize(
    "node",
    [
        pytest.param({"d": [[{"l": [_PLANTED]}, 1]]}, id="unhashable-key"),
        pytest.param({"b": "!!" + _PLANTED}, id="bad-base64"),
        pytest.param({"b": "é" + _PLANTED}, id="non-ascii-base64"),
    ],
)
def test_other_value_refusals_are_bare(node: Any) -> None:
    with pytest.raises(SandboxCodecError) as caught:
        dec_value(node, _Reader([]))
    _assert_bare(caught.value)


def test_a_router_iterator_error_is_refused_without_its_text() -> None:
    """A generator Router's own ``TypeError`` is user code, and its text can be the message."""

    def _names() -> Iterator[str]:
        raise TypeError(f"bad router input {_HL7_VALUE}")
        yield "never"

    with pytest.raises(SandboxCodecError) as caught:
        enc_result("router", _names(), _Blobs())
    assert str(caught.value).startswith("router result iteration failed: TypeError: ")
    _assert_bare(caught.value)


def test_a_router_result_that_is_not_iterable_is_named_so() -> None:
    with pytest.raises(SandboxCodecError, match="^router result is not iterable: TypeError: "):
        enc_result("router", 7, _Blobs())


def test_a_router_that_returns_a_message_is_named_so() -> None:
    """A Message has ``__getitem__``, so ``iter()`` accepts it and only the first step fails. That is
    a Router returning a Message, not a failed iteration of its names, and the refusal says so."""
    message = Message.parse("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\rPID|1||" + _PLANTED)
    with pytest.raises(SandboxCodecError) as caught:
        enc_result("router", message, _Blobs())
    assert str(caught.value) == "router returned a Message, not handler names"
    _assert_bare(caught.value)


class _NamingMessage(Message):
    """A Message subclass that iterates to handler names, as ``list()`` takes it at mode=off."""

    def __iter__(self) -> Iterator[str]:
        yield "H_ADT"


def test_a_message_subclass_that_iterates_names_still_routes() -> None:
    """Control: only a Message that ``iter()`` reaches through ``__getitem__`` is refused."""
    message = _NamingMessage.parse("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5")
    assert enc_result("router", message, _Blobs()) == {"r": "names", "n": ["H_ADT"]}


class _InterruptingError(TypeError):
    """A Handler's exception whose own ``__str__`` raises a KeyboardInterrupt."""

    def __str__(self) -> str:
        raise KeyboardInterrupt


def test_a_keyboard_interrupt_while_rendering_escapes_chained() -> None:
    """``_reason`` catches no BaseException that is not an Exception, so a KeyboardInterrupt raised
    while rendering escapes with the caught error on its chain, as its docstring says."""

    def _names() -> Iterator[str]:
        raise _InterruptingError(_HL7_VALUE)
        yield "never"

    with pytest.raises(KeyboardInterrupt) as caught:
        enc_result("router", _names(), _Blobs())
    assert any(isinstance(e, _InterruptingError) for e in _chain(caught.value))


@pytest.mark.parametrize(
    ("form", "ct"),
    [("s", ContentType.HL7V2.value), ("obj", ContentType.HL7V2.value)],
)
def test_a_body_that_is_not_hl7_is_refused_on_every_payload_form(form: str, ct: str) -> None:
    """``Message.parse``'s refusal is a ValueError on the str-origin and object forms too, not only
    the base64 one."""
    if form == "s":
        node: dict[str, Any] = {"k": "origin", "enc": "s", "raw": _PLANTED, "ct": ct}
    else:
        node = {"k": "obj", "kind": "hl7", "text": _PLANTED}
    with pytest.raises(
        SandboxCodecError, match="^sandbox payload could not be rebuilt: "
    ) as caught:
        dec_payload(node, _Reader([]))
    _assert_bare(caught.value)


def test_an_unencodable_header_keeps_json_notes_off_the_chain() -> None:
    """json adds a ``__notes__`` line naming the dict key it was serializing; a traceback prints
    it, so the json error must not ride the chain."""
    with pytest.raises(SandboxCodecError) as caught:
        encode_frame({"rows": {_HL7_VALUE: object()}}, [])
    assert str(caught.value).startswith("sandbox frame header is not encodable: TypeError: ")
    _assert_bare(caught.value)


def test_an_item_that_cannot_be_rebuilt_is_refused_bare() -> None:
    # A key ending in a space is refused by SetState's own check: a codec bug or a forged frame.
    node = {"o": "state", "ns": "ns", "key": "k ", "v": _HL7_VALUE}
    with pytest.raises(SandboxCodecError, match="could not be rebuilt") as caught:
        _dec_item(node, _Reader([]))
    _assert_bare(caught.value)


@pytest.mark.parametrize("patched", ["_dec_value", "_rebuild_item"])
def test_a_recursion_error_in_dec_item_stays_a_sandbox_codec_error(
    monkeypatch: pytest.MonkeyPatch, patched: str
) -> None:
    """A value within the codec's own depth cap can still exhaust a stack that was already deep: the
    rejection must be a SandboxCodecError, not a RecursionError outside the contract. Manufactured,
    never real nesting (BACKLOG #1222), at the value decoder and at the item rebuild."""
    node = {"o": "state", "ns": "ns", "key": "k", "v": {"l": ["leaf"]}}
    assert _dec_item(node, _Reader([])) is not None  # control: it decodes unpatched
    monkeypatch.setattr(codec, patched, _raise_recursion)
    with pytest.raises(SandboxCodecError) as caught:
        _dec_item(node, _Reader([]))
    assert "RecursionError" in str(caught.value)
    _assert_bare(caught.value)


# --- BACKLOG #6809 ---------------------------------------------------------------------------------


def _rc_node(ingest_time: object) -> dict[str, Any]:
    return {**enc_run_context(RunContext(), _Blobs()), "ingest_time": ingest_time}


def test_an_integer_past_float_range_in_a_float_slot_is_a_codec_error() -> None:
    with pytest.raises(SandboxCodecError, match="ingest_time is out of the float range") as caught:
        dec_run_context(_rc_node(10**400), _Reader([]))
    _assert_bare(caught.value)


def test_an_integer_past_float_range_is_refused_through_a_whole_frame() -> None:
    """End to end: json.loads hands the decoder a Python int, which ``float()`` cannot hold."""
    frame = encode_request(
        request_id="r:1",
        phase="router",
        name="r",
        payload=None,
        origin=("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5", ContentType.HL7V2.value),
        run_context=RunContext(ingest_time=10**400),
    )
    with pytest.raises(SandboxCodecError, match="ingest_time is out of the float range"):
        decode_request(frame)


@pytest.mark.parametrize("literal", ["1e400", "-1e400"])
def test_a_float_literal_past_float_range_is_refused(literal: str) -> None:
    """json.loads parses an overflowing float literal to an infinity, which the encoder can never
    write (allow_nan=False), so it is refused too."""
    with pytest.raises(SandboxCodecError, match="ingest_time is out of the float range"):
        dec_run_context(_rc_node(json.loads(literal)), _Reader([]))


def test_an_integer_in_float_range_still_decodes() -> None:
    """Control: an int a float slot can hold is still accepted, as a float."""
    rc = dec_run_context(_rc_node(1_700_000_000), _Reader([]))
    assert rc.ingest_time == 1_700_000_000.0
    assert isinstance(rc.ingest_time, float)


# --- BACKLOG #6810 ---------------------------------------------------------------------------------

#: Bytes that are not UTF-8, and bytes that are: a binary body must be carried either way.
_NOT_UTF8 = b"\x00\xffDICM\x80" + _PLANTED.encode()
_UTF8 = b"plain ascii bytes " + _PLANTED.encode()


@pytest.mark.parametrize("ct", [ContentType.BINARY.value, ContentType.DICOM.value])
@pytest.mark.parametrize("data", [_NOT_UTF8, _UTF8], ids=["not-utf8", "utf8"])
def test_build_payload_carries_binary_bytes(ct: str, data: bytes) -> None:
    payload = build_payload(data, ct)
    assert isinstance(payload, RawMessage)
    assert payload.content_type == ct
    assert payload.raw == RawMessage.from_bytes(data, ct).raw
    assert payload.raw_bytes == data


@pytest.mark.parametrize("ct", [ContentType.BINARY.value, ContentType.DICOM.value])
def test_a_binary_origin_crosses_the_codec_as_bytes(ct: str) -> None:
    """The child rebuilds a bytes origin through build_payload; the body arrives carried."""
    blobs = _Blobs()
    node = enc_payload(None, (_NOT_UTF8, ct), blobs)
    payload = dec_payload(node, _Reader(blobs.items))
    assert isinstance(payload, RawMessage)
    assert payload.raw_bytes == _NOT_UTF8


def test_a_text_body_as_bytes_is_still_decoded_as_utf8() -> None:
    """Control: a text type's UTF-8 bytes keep their decode, unchanged by the binary branch."""
    payload = build_payload(b'{"a": 1}', ContentType.JSON.value)
    assert isinstance(payload, RawMessage)
    assert payload.raw == '{"a": 1}'


def test_a_carried_str_for_a_binary_type_passes_through() -> None:
    """Control: the routed form (a marked str) is used verbatim, never carried again."""
    carried = RawMessage.from_bytes(_NOT_UTF8, ContentType.DICOM.value).raw
    payload = build_payload(carried, ContentType.DICOM.value)
    assert isinstance(payload, RawMessage)
    assert payload.raw == carried
    assert payload.raw_bytes == _NOT_UTF8
