# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""MFW2 — the non-executing IPC codec for the sandbox pipe (ADR 0087, BACKLOG #197).

**Why a codec at all.** The sandbox exists to put an OS address-space boundary between the engine
(the DEK, the tamper-evident audit chain, every live socket) and admin-authored Router/Handler code.
A codec that can *name a type* while decoding — ``pickle`` is the canonical one — hands that boundary
straight back: a Handler returning an object with a custom ``__reduce__`` executes arbitrary code in
whichever process loads the frame. So **both legs are untrusted by contract**:

* **child → parent** is untrusted because the child runs exactly the code the sandbox exists to
  distrust, and because a *grandchild* the Handler spawns inherits fd 1 (the response pipe) and can
  stage a frame while the worker is alive. (Killing the worker now reaps its whole process tree, so
  such a grandchild no longer outlives the kill — BACKLOG #342 — but that reap is best-effort process
  hygiene, not the trust control this codec provides.)
* **parent → child** is untrusted because the same reasoning read in the other direction is the only
  reason the first bullet is a boundary at all; a single schema, one review, one fuzz target.

Decoding here reduces to :func:`json.loads` plus :meth:`bytes.decode` over a **closed tag set**, then
a literal ``if``/``elif`` match that calls the ordinary constructors of a fixed handful of types.
Nothing in the decode path can name a type, import a module, or reach ``__reduce__``.

**Frame shape.** :func:`sandbox._write_frame` owns the outer ``>I length || body`` framing and the
64 MiB :data:`MAX_FRAME` ceiling (defined here, so the two layers cannot drift apart). This module owns
the *body*, which is **segmented** so a big message payload never round-trips through JSON string
escaping::

    >I header_len || header_json || ( >I blob_len || blob_bytes ) *

``header_json`` is the whole envelope; any long ``str`` slot is replaced by ``{"$": i}`` and carried
verbatim in blob ``i``. Blob references are **strictly sequential and exactly-once** — the decoder
holds a cursor, ``{"$": i}`` is legal only when ``i`` is the cursor, and decode succeeds only if every
blob was consumed. That makes the one dangerous failure mode of an indirection table (an off-by-one
silently cross-wiring one ``Send``'s body onto another ``Send``'s destination) *structurally*
unreachable rather than merely untested. The inline-vs-blob threshold is encoder-side **policy**: every
``str`` slot accepts either form, so the two ends can never disagree about it.

**Non-goal (ADR 0028).** A binary body is ALREADY an ordinary ASCII ``str`` in ``RawMessage.raw`` (the
self-describing ``mfb64:v1:<base64>`` marker). It rides this codec as a plain ``str`` slot and MUST NOT
be re-wrapped through the ``{"b": ...}`` bytes tag — double-encoding would break
:attr:`RawMessage.raw_bytes` at the far end.

**Fail-closed.** Every rejection raises :class:`SandboxCodecError`, a :class:`SandboxError` subclass,
so the caller routes it to ``ERROR``/dead-letter **post-ACK** exactly like any other isolation fault —
never a NAK, never an accept-and-drop, never a crashed connection.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import math
import re
import struct
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final, cast

from messagefoundry.config.code_sets import CodeSet, UnmappedKind, UnmappedPolicy
from messagefoundry.config.models import ContentType
from messagefoundry.config.response import CapturedResponse
from messagefoundry.config.run_context import RunContext
from messagefoundry.config.snapshot import ConfigSnapshot
from messagefoundry.config.wiring import (
    Send,
    SetMeta,
    SetState,
    handler_item_fault,
    handler_result_items,
    send_text,
)
from messagefoundry.fhirsearch import FhirRaw, FhirToken, ForeignSearchValue
from messagefoundry.parsing.message import Message, RawMessage
from messagefoundry.redaction import safe_exc

__all__ = [
    "MAX_FRAME",
    "SandboxError",
    "SandboxCodecError",
    "GraphShape",
    "LOOKUP_DB",
    "LOOKUP_FHIR",
    "LookupRequest",
    "PreparedLookup",
    "Request",
    "Response",
    "build_payload",
    "decode_boot",
    "decode_answer",
    "decode_boot_reply",
    "decode_frame",
    "decode_lookup_reply",
    "decode_request",
    "decode_response",
    "encode_bootfail",
    "encode_boot",
    "encode_fail",
    "encode_frame",
    "encode_lookup",
    "encode_prepared_lookup",
    "encode_lookup_fail",
    "encode_lookup_ok",
    "encode_ok",
    "prepare_lookup",
    "encode_ready",
    "encode_request",
    "enc_value",
    "dec_value",
]


class SandboxError(RuntimeError):
    """A sandboxed Router/Handler was denied, timed out, crashed, or could not be marshalled.

    Raised only in a worker mode, ``subprocess`` or ``isolated`` (``off`` never raises this). The caller treats it exactly
    like any other post-ACK router/transform failure: ``ERROR``/dead-letter, no NAK.

    Defined **here**, not in :mod:`messagefoundry.pipeline.sandbox`, only because
    :class:`SandboxCodecError` must subclass it and the codec is the lower layer of the pair; the
    public name stays ``messagefoundry.pipeline.sandbox.SandboxError`` (re-exported there)."""


class SandboxCodecError(SandboxError):
    """A sandbox IPC frame was rejected: malformed, over a cap, or outside the closed value grammar.

    A :class:`SandboxError` subclass so ``route_only``/``transform_one``'s documented "raises
    SandboxError" contract keeps meaning what it says for every rejection."""


# --- caps --------------------------------------------------------------------

_LEN: Final = struct.Struct(">I")
#: The longest segment a ``>I`` length prefix can state.
_MAX_SEGMENT: Final = (1 << (8 * _LEN.size)) - 1
#: The one wire ceiling, imported by :mod:`messagefoundry.pipeline.sandbox` as its ``_MAX_FRAME`` so the
#: outer framing and the body decoder cannot drift apart.
MAX_FRAME: Final = 64 * 1024 * 1024
#: Deliberately the SAME number, not a tighter one. A tighter header cap is fail-CLOSED against traffic
#: it has no business judging: a request header carries the whole ``reference_view`` (an ADR 0006
#: snapshot), so a 16 MiB header cap silently became a ~700k-entry ceiling on reference tables —
#: every message on a bigger graph dead-lettered forever, where ``mode=off`` served them fine. Since
#: :func:`sandbox._read_frame_or_oversize` (the parent's reader) and ``_read_frame_bytes`` (the
#: child's) already refuse a frame over :data:`MAX_FRAME` before a byte is parsed, a separate lower bound buys no protection; it only buys a mode-dependent outage.
_MAX_HEADER: Final = MAX_FRAME
_MAX_BLOBS: Final = 65536
#: Own nesting counter for the value grammar, independent of (and below) ``RecursionError``. Each level
#: is TWO JSON levels (``{"l":[…]}``), so this must stay well under half the recursion limit — but it
#: must also clear anything ``mode=off`` accepts: at or above ``wiring.STATE_VALUE_MAX_DEPTH``, the
#: deepest ``SetState`` value, or a value ``mode=off`` stores would be a codec refusal here.
#: ``tests/test_transform_state.py`` pins that with a round trip at the SetState cap.
_MAX_DEPTH: Final = 256
#: Encoder-side POLICY only — a ``str`` at least this long travels out of band. Every ``str`` slot
#: decodes an inline string or a reference interchangeably, so the two ends cannot disagree.
_BLOB_MIN: Final = 4096

_WIRE_VERSION: Final = 1


# --- framing -----------------------------------------------------------------


def _guarded[**P, T](
    what: str,
    errors: tuple[type[Exception], ...],
    build: Callable[P, T],
    /,
    *args: P.args,
    **kwargs: P.kwargs,
) -> T:
    """``build(*args, **kwargs)``, with any of ``errors`` it raises refused as a
    :class:`SandboxCodecError` naming ``what`` (BACKLOG #6030). The arguments are passed rather than
    closed over, so a call in a loop binds them as it runs.

    The caught error is rendered through ``safe_exc`` and the refusal is raised OUTSIDE the handler,
    as :func:`decode_frame` does, so nothing chains it: its text can quote a value the frame or the
    Handler carried (``fromisoformat`` quotes the string, a Unicode error the byte, a Handler's own
    iterator anything), and the object itself can hold more (a Unicode error's ``.object`` is the whole
    body, json's ``__notes__`` name the dict key it was serializing).

    Not every error raised while rendering becomes a refusal: :func:`_reason` says which escape, at
    least a ``MemoryError``, raised inside the handler, so the caught error IS on its chain."""
    try:
        return build(*args, **kwargs)
    except errors as exc:
        reason = _reason(exc)
    raise SandboxCodecError(f"{what}: {reason}")


def _reason(exc: Exception) -> str:
    """``exc`` as :func:`_guarded` names it. A Handler's exception can carry a ``__str__`` that
    raises, and an error raised in the handler would chain ``exc``. A ``RecursionError``'s text is
    fixed, and its handler may have little stack left, so the redactor does not run on it.

    Rendering turns any ``Exception`` other than a ``MemoryError``, and a ``SystemExit`` (a
    ``__str__`` that calls ``sys.exit()``), into the fixed text, and the caller raises its refusal
    outside the handler, so neither that error nor ``exc`` is chained. **What rendering raises
    otherwise escapes, raised in the handler, with ``exc`` on its chain.** That is at least a
    ``MemoryError``, which propagates deliberately, as it did before this helper existed, so the
    worker's out-of-memory arm still recycles the process; and any ``BaseException`` that is not an
    ``Exception``, at least a ``KeyboardInterrupt`` or a ``GeneratorExit``, which this function does
    not catch. Nothing here keeps that chain out of a traceback: at least
    ``last_resort._excepthook`` prints a ``KeyboardInterrupt``'s raw traceback, chain included."""
    if isinstance(exc, RecursionError):
        return _RECURSION_TEXT
    try:
        return safe_exc(exc)
    except MemoryError:
        raise
    except (Exception, SystemExit):  # noqa: BLE001 - any failure to render is reported, never raised
        return _UNRENDERABLE_TEXT


#: How a refusal names a caught error whose text could not be rendered.
_UNRENDERABLE_TEXT: Final = "an error whose text could not be rendered"


#: How a refusal names a ``RecursionError``: its fixed text, rendered without ``safe_exc``.
_RECURSION_TEXT: Final = "RecursionError: maximum recursion depth exceeded"


def _reject_nonfinite(token: str) -> Any:
    """``json.loads(parse_constant=...)`` hook: a bare ``NaN``/``Infinity`` literal never rides the wire
    (non-finite floats travel as the explicit ``{"f": ...}`` tag instead)."""
    raise SandboxCodecError(f"non-finite JSON literal {token!r} is not allowed in a sandbox frame")


def encode_frame(header: Mapping[str, Any], blobs: Sequence[str]) -> bytes:
    """Serialize one frame body: the JSON header plus its out-of-band ``str`` segments."""
    text = _guarded(
        "sandbox frame header is not encodable",
        (TypeError, ValueError, RecursionError),
        json.dumps,
        header,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    )
    head = text.encode("utf-8", "surrogatepass")
    if len(head) > _MAX_HEADER:
        raise SandboxCodecError(f"sandbox frame header too large: {len(head)} bytes")
    if len(blobs) > _MAX_BLOBS:
        raise SandboxCodecError(f"sandbox frame carries {len(blobs)} segments (> {_MAX_BLOBS})")
    parts: list[bytes] = [_LEN.pack(len(head)), head]
    for blob in blobs:
        body = blob.encode("utf-8", "surrogatepass")
        if len(body) > _MAX_SEGMENT:  # past what the >I length prefix can state
            raise SandboxCodecError(f"sandbox frame segment too large: {len(body)} bytes")
        parts += (_LEN.pack(len(body)), body)
    return b"".join(parts)


def decode_frame(body: bytes) -> tuple[dict[str, Any], list[str]]:
    """Parse one frame body into ``(header, blobs)``. Never constructs anything but JSON primitives.

    The refusal is raised OUTSIDE the handler (BACKLOG #2085): a frame carries message bodies, and
    the caught ``JSONDecodeError``/``UnicodeDecodeError`` holds the text it failed on. Only its
    rendered text is kept, through ``safe_exc``: redacted and bounded, and for a decode error a class,
    codec and position with never the offending byte (vault BACKLOG #3185)."""
    try:
        if len(body) < _LEN.size:
            raise SandboxCodecError("truncated sandbox frame (no header length)")
        (head_len,) = _LEN.unpack_from(body, 0)
        if head_len > _MAX_HEADER:
            raise SandboxCodecError(f"sandbox frame header too large: {head_len} bytes")
        end = _LEN.size + head_len
        if len(body) < end:
            raise SandboxCodecError("truncated sandbox frame header")
        header = json.loads(
            body[_LEN.size : end].decode("utf-8", "surrogatepass"),
            parse_constant=_reject_nonfinite,
        )
        if not isinstance(header, dict):
            raise SandboxCodecError("sandbox frame header must be a JSON object")
        blobs: list[str] = []
        pos, total = end, len(body)
        while pos < total:
            if pos + _LEN.size > total:
                raise SandboxCodecError("truncated sandbox frame segment length")
            (blob_len,) = _LEN.unpack_from(body, pos)
            pos += _LEN.size
            if pos + blob_len > total:
                raise SandboxCodecError("truncated sandbox frame segment")
            if len(blobs) >= _MAX_BLOBS:
                raise SandboxCodecError(f"sandbox frame carries > {_MAX_BLOBS} segments")
            blobs.append(str(memoryview(body)[pos : pos + blob_len], "utf-8", "surrogatepass"))
            pos += blob_len
    except (ValueError, UnicodeDecodeError, RecursionError, struct.error) as exc:
        # RecursionError is NOT a ValueError, and it is exactly what a depth-100000 header raises;
        # without it the rejection would escape the fail-closed SandboxError contract.
        malformed = f"malformed sandbox frame: {safe_exc(exc)}"
    else:
        return header, blobs
    raise SandboxCodecError(malformed)


class _Blobs:
    """Encoder-side segment accumulator. ``ref()`` is the ONLY thing that appends, and it appends at
    the same instant it emits the reference — so segment order IS schema walk order."""

    __slots__ = ("items",)

    def __init__(self) -> None:
        self.items: list[str] = []

    def ref(self, text: object) -> Any:
        if not isinstance(text, str):
            raise SandboxCodecError(f"expected a str slot, got {type(text).__name__}")
        # An exact copy first, so a str subclass's own __len__ never runs here, whatever the slot
        # (a SetMeta value, a SetState value or one nested in it; vault BACKLOG #5890).
        text = str.__str__(text)
        if len(text) < _BLOB_MIN:
            return text
        self.items.append(text)
        return {"$": len(self.items) - 1}


class _Reader:
    """Decoder-side segment cursor enforcing the **strictly sequential, exactly-once** discipline.

    Out-of-range, duplicated, skipped and trailing-unconsumed segments are all rejected *by
    construction*: a reference is legal only at the cursor, and :meth:`finish` demands the cursor
    reached the end. That is what makes a cross-wired PHI body (one ``Send``'s payload landing on
    another ``Send``'s destination) unreachable rather than merely untested."""

    __slots__ = ("blobs", "cursor")

    def __init__(self, blobs: Sequence[str]) -> None:
        self.blobs = blobs
        self.cursor = 0

    def text(self, node: Any) -> str:
        if isinstance(node, str):
            return node
        if isinstance(node, dict) and len(node) == 1 and "$" in node:
            index = node["$"]
            if not isinstance(index, int) or isinstance(index, bool):
                raise SandboxCodecError("sandbox segment reference must be an integer")
            if index != self.cursor or index >= len(self.blobs):
                raise SandboxCodecError(
                    f"sandbox segment reference {index} is out of sequence (expected {self.cursor})"
                )
            self.cursor += 1
            return self.blobs[index]
        raise SandboxCodecError("sandbox frame slot is neither a string nor a segment reference")

    def finish(self) -> None:
        if self.cursor != len(self.blobs):
            raise SandboxCodecError(
                f"sandbox frame carries {len(self.blobs)} segments but consumed {self.cursor}"
            )


# --- the closed value grammar ------------------------------------------------


def enc_value(value: object, blobs: _Blobs) -> Any:
    """Describe one genuinely-``Any`` value (a reference/code-set entry, a ``SetState`` value).

    Containers are **wrapped** in a single-key tag object, so a bare JSON array is illegal at value
    level and a legitimate list can never be mistaken for a tag — an unambiguous grammar with zero
    escaping. ``blobs`` is required: an "inline everything" variant would be a second encoding of the
    same value that no caller wants and nobody fuzzes.

    A ``RecursionError`` is refused as :func:`dec_value` refuses one (BACKLOG #6030)."""
    try:
        return _enc_value(value, blobs, 0)
    except RecursionError:
        pass
    raise SandboxCodecError(f"sandbox value could not be encoded: {_RECURSION_TEXT}")


def _enc_value(value: object, blobs: _Blobs, _depth: int) -> Any:
    """:func:`enc_value` at nesting ``_depth``."""
    if _depth > _MAX_DEPTH:
        raise SandboxCodecError(f"sandbox value nesting exceeds {_MAX_DEPTH}")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        # A tag, not a narrowing: SetState.__post_init__ validates with json.dumps' DEFAULT
        # allow_nan=True, so SetState(ns, k, float("nan")) constructs today. Refusing it here would
        # turn a working Handler into a new dead-letter purely on upgrade.
        if math.isnan(value):
            return {"f": "nan"}
        if math.isinf(value):
            return {"f": "inf" if value > 0 else "-inf"}
        return value
    if isinstance(value, str):
        return blobs.ref(value)
    if isinstance(value, bytes | bytearray):
        return {"b": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, Decimal):
        # A NUMERIC/DECIMAL/MONEY column comes back from the driver as a Decimal, so a brokered
        # db_lookup row carries one wherever mode=off would hand the Handler one (ADR 0147). Its str()
        # round-trips exactly, NaN and Infinity included.
        return {"N": str(value)}
    # datetime BEFORE date — datetime is a date subclass, and tomllib produces all three natively, so a
    # .toml code set with a date value is a legitimate shape plain JSON refuses.
    if isinstance(value, _dt.datetime):
        return {"D": value.isoformat()}
    if isinstance(value, _dt.date):
        return {"E": value.isoformat()}
    if isinstance(value, _dt.time):
        return {"T": value.isoformat()}
    if isinstance(value, list):
        return {"l": [_enc_value(item, blobs, _depth + 1) for item in value]}
    if isinstance(value, tuple):
        # Preserved as its own tag: a JSON-array shortcut would silently flatten a tuple to a list,
        # a value-shape change mode=off does not make.
        return {"p": [_enc_value(item, blobs, _depth + 1) for item in value]}
    if isinstance(value, Mapping):
        return {
            "d": [
                [_enc_value(k, blobs, _depth + 1), _enc_value(v, blobs, _depth + 1)]
                for k, v in value.items()
            ]
        }
    raise SandboxCodecError(
        f"value of type {type(value).__name__} cannot cross the sandbox boundary"
    )


_FLOAT_TAGS: Final[dict[str, float]] = {"nan": math.nan, "inf": math.inf, "-inf": -math.inf}


#: The constructor each ISO-8601 value tag names, and the refusal that names the tag.
_ISO_TAGS: Final[dict[str, tuple[Callable[[str], object], str]]] = {
    tag: (build, f"sandbox {tag!r} tag is not ISO-8601")
    for tag, build in (
        ("D", _dt.datetime.fromisoformat),
        ("E", _dt.date.fromisoformat),
        ("T", _dt.time.fromisoformat),
    )
}


def dec_value(node: Any, reader: _Reader) -> Any:
    """Rebuild one value from the closed grammar. A closed literal match — no getattr, no import.

    A value within :data:`_MAX_DEPTH` can still exhaust a stack that was already deep when this was
    called, and the ``RecursionError`` that raises is refused here rather than let out of the
    :class:`SandboxError` contract (BACKLOG #6030), with a fixed text, so a handler near the stack
    limit runs nothing more."""
    try:
        return _dec_value(node, reader, 0)
    except RecursionError:
        pass
    raise SandboxCodecError(f"sandbox value could not be decoded: {_RECURSION_TEXT}")


def _dec_value(node: Any, reader: _Reader, depth: int) -> Any:
    """:func:`dec_value` at nesting ``depth``."""
    if depth > _MAX_DEPTH:
        raise SandboxCodecError(f"sandbox value nesting exceeds {_MAX_DEPTH}")
    if node is None or isinstance(node, bool | int | float | str):
        return node
    if isinstance(node, list):
        raise SandboxCodecError("a bare array is not a sandbox value (containers are tagged)")
    if not isinstance(node, dict) or len(node) != 1:
        raise SandboxCodecError("a sandbox value object must carry exactly one tag")
    ((tag, arg),) = node.items()
    if tag == "$":
        return reader.text(node)
    if tag == "l":
        return [_dec_value(item, reader, depth + 1) for item in _tag_list(tag, arg)]
    if tag == "p":
        return tuple(_dec_value(item, reader, depth + 1) for item in _tag_list(tag, arg))
    if tag == "d":
        out: dict[Any, Any] = {}
        for pair in _tag_list(tag, arg):
            if not isinstance(pair, list) or len(pair) != 2:
                raise SandboxCodecError("a sandbox dict entry must be a [key, value] pair")
            key = _dec_value(pair[0], reader, depth + 1)
            value = _dec_value(pair[1], reader, depth + 1)
            # An unhashable decoded key must not escape as a bare TypeError. Inline rather than
            # through _guarded, since this runs once per dict entry; raised outside the handler.
            try:
                out[key] = value
            except TypeError as exc:
                unhashable = _reason(exc)
            else:
                continue
            raise SandboxCodecError(f"sandbox dict key is unhashable: {unhashable}")
        return out
    if tag == "b":
        if not isinstance(arg, str):
            raise SandboxCodecError("sandbox bytes tag must carry a base64 string")
        return _guarded(
            "sandbox bytes tag is not valid base64",
            (ValueError, TypeError),
            base64.b64decode,
            arg,
            validate=True,
        )
    if tag == "N":
        if not isinstance(arg, str):
            raise SandboxCodecError("sandbox decimal tag must carry a string")
        return _guarded(
            "sandbox decimal tag is not a decimal number", (InvalidOperation,), Decimal, arg
        )
    if tag == "f":
        if not isinstance(arg, str) or arg not in _FLOAT_TAGS:
            raise SandboxCodecError(f"unknown sandbox float tag {arg!r}")
        return _FLOAT_TAGS[arg]
    iso = _ISO_TAGS.get(tag) if isinstance(tag, str) else None
    if iso is not None:
        if not isinstance(arg, str):
            raise SandboxCodecError(f"sandbox {tag!r} tag must carry an ISO-8601 string")
        build, refusal = iso
        # fromisoformat's error is nothing but the input quoted, so it is not rendered at all, and
        # the refusal is raised outside the handler (BACKLOG #6030).
        try:
            return build(arg)
        except ValueError:
            pass
        raise SandboxCodecError(refusal)
    raise SandboxCodecError(f"unknown sandbox value tag {tag!r}")


def _tag_list(tag: str, arg: Any) -> list[Any]:
    if not isinstance(arg, list):
        raise SandboxCodecError(f"sandbox {tag!r} tag must carry an array")
    return arg


# --- small typed slot helpers -------------------------------------------------


def _req_str(node: Any, what: str) -> str:
    if not isinstance(node, str):
        raise SandboxCodecError(f"sandbox {what} must be a string")
    return node


def _opt_str(node: Any, what: str) -> str | None:
    if node is None:
        return None
    return _req_str(node, what)


def _req_int(node: Any, what: str) -> int:
    if not isinstance(node, int) or isinstance(node, bool):
        raise SandboxCodecError(f"sandbox {what} must be an integer")
    return node


def _req_float(node: Any, what: str) -> float:
    if isinstance(node, bool) or not isinstance(node, int | float):
        raise SandboxCodecError(f"sandbox {what} must be a number")
    # A JSON integer past what a float holds raises OverflowError, and a float literal past it
    # (1e400) parses to an infinity, which the encoder can never write (BACKLOG #6809).
    try:
        value = float(node)
    except OverflowError:
        value = math.inf
    if not math.isfinite(value):
        raise SandboxCodecError(f"sandbox {what} is out of the float range")
    return value


def _opt_float(node: Any, what: str) -> float | None:
    if node is None:
        return None
    return _req_float(node, what)


def _req_bool(node: Any, what: str) -> bool:
    if not isinstance(node, bool):
        raise SandboxCodecError(f"sandbox {what} must be a boolean")
    return node


def _req_list(node: Any, what: str) -> list[Any]:
    if not isinstance(node, list):
        raise SandboxCodecError(f"sandbox {what} must be an array")
    return node


def _req_obj(node: Any, what: str) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise SandboxCodecError(f"sandbox {what} must be an object")
    return node


# --- the payload (parent -> child) --------------------------------------------


#: The ``content_type`` values whose bodies are base64-carried bytes (ADR 0028), as strings, since
#: :func:`build_payload` takes the type by value.
_BINARY_TYPE_VALUES: Final = frozenset(ct.value for ct in ContentType if ct.is_binary)


def build_payload(raw: str | bytes, content_type: str) -> Message | RawMessage:
    """The object a Router/Handler receives (ADR 0004): a mutable HL7 :class:`Message` for ``hl7v2``,
    a verbatim :class:`RawMessage` otherwise.

    The single definition of that construction, shared by :func:`dryrun._payload` and the sandbox
    child, so the child rebuilds the **same** object the parent would have built rather than a
    look-alike that could drift. It lives here (not in ``dryrun``) because the child must not import
    ``dryrun`` — that would pull ``messagefoundry.store`` into the sandboxed process, which is exactly
    what the forbidden-import guard denies (and what "the child loads the graph, not the store"
    means).

    ``bytes`` for a binary type (``binary``, ``dicom``) are carried through
    :meth:`RawMessage.from_bytes`, as the listener carries them (ADR 0028), never decoded as text: a
    decode would fail on bytes that are not UTF-8 and leave :attr:`RawMessage.raw_bytes` unreadable on
    bytes that are (BACKLOG #6810). Other ``bytes`` are decoded as UTF-8; a ``str`` is used as given,
    taken to be in routed form already.

    **No branch applies a size bound, the binary branch included.** None applies the engine's
    ingress ceiling (SEC-017, ``ingress_guards``) or any other: a caller is trusted to have bounded
    ``raw`` already, whatever its type, and the binary branch's base64 carriage is about a third
    larger than the bytes it is given. On the
    sandbox path, the frame that carries the bytes to the child is still held to :data:`MAX_FRAME`."""
    if content_type == ContentType.HL7V2.value:
        return Message.parse(raw)
    if isinstance(raw, str):
        return RawMessage(raw, content_type)
    if content_type in _BINARY_TYPE_VALUES:
        return RawMessage.from_bytes(raw, content_type)
    return RawMessage(raw.decode("utf-8"), content_type)


def enc_payload(
    payload: object, origin: tuple[str | bytes, str] | None, blobs: _Blobs
) -> dict[str, Any]:
    """Describe the Router/Handler input.

    ``origin`` is the ``(raw, content_type)`` the PARENT derived the payload from — passed only when
    the caller's own ``payload`` argument was ``None`` (all three live engine call sites), so the child
    can call the identical :func:`build_payload` and get a byte-faithful object. Otherwise the
    caller's actual object is described (``dryrun.route_message(payload=shared)`` is public API)."""
    if origin is not None:
        raw, content_type = origin
        if isinstance(raw, str):
            return {"k": "origin", "enc": "s", "raw": blobs.ref(raw), "ct": content_type}
        return {
            "k": "origin",
            "enc": "b",
            "raw": blobs.ref(base64.b64encode(raw).decode("ascii")),
            "ct": content_type,
        }
    if isinstance(payload, Message):
        return {"k": "obj", "kind": "hl7", "text": blobs.ref(payload.encode())}
    if isinstance(payload, RawMessage):
        return {
            "k": "obj",
            "kind": "raw",
            "text": blobs.ref(payload.raw),
            "ct": payload.content_type,
        }
    raise SandboxCodecError(
        f"a sandbox payload must be a Message or RawMessage, got {type(payload).__name__}"
    )


def dec_payload(node: Any, reader: _Reader) -> Message | RawMessage:
    """Rebuild the Router/Handler input in the child (see :func:`enc_payload` for the two forms).

    Every rebuild is guarded, whichever form the frame took: ``Message.parse`` refuses a body that is
    not HL7 with a ``ValueError``, and a text type's bytes may not decode as UTF-8, whose error holds
    the whole body (BACKLOG #6030)."""
    return _guarded(
        "sandbox payload could not be rebuilt",
        (ValueError, TypeError),
        _rebuild_payload,
        _req_obj(node, "payload"),
        reader,
    )


def _rebuild_payload(obj: dict[str, Any], reader: _Reader) -> Message | RawMessage:
    """:func:`dec_payload`'s body, unguarded."""
    kind = obj.get("k")
    if kind == "origin":
        text = reader.text(obj.get("raw"))
        content_type = _req_str(obj.get("ct"), "payload content type")
        enc = obj.get("enc")
        if enc == "s":
            return build_payload(text, content_type)
        if enc == "b":
            data = _guarded(
                "sandbox payload is not valid base64",
                (ValueError, TypeError),
                base64.b64decode,
                text,
                validate=True,
            )
            return build_payload(data, content_type)
        raise SandboxCodecError(f"unknown sandbox payload encoding {enc!r}")
    if kind == "obj":
        text = reader.text(obj.get("text"))
        shape = obj.get("kind")
        if shape == "hl7":
            return Message.parse(text)
        if shape == "raw":
            return RawMessage(text, _req_str(obj.get("ct"), "payload content type"))
        raise SandboxCodecError(f"unknown sandbox payload shape {shape!r}")
    raise SandboxCodecError(f"unknown sandbox payload kind {kind!r}")


# --- the run context (parent -> child) ----------------------------------------


def enc_run_context(rc: RunContext, blobs: _Blobs) -> dict[str, Any]:
    """Describe the run-scoped views for the child.

    Snapshotting is **by construction** here: the engine's live ``MappingProxyType`` windows onto the
    store caches are walked into plain wire rows at this instant, which is exactly the read-only
    content an in-process run would have seen (and re-run stability makes a point-in-time copy the
    contract anyway). There is deliberately no second marshalling layer.

    ``code_sets`` is **absent by design** — the engine's tables ride the one-per-spawn ``boot`` frame
    instead (see :func:`enc_code_sets`). Re-sending them per dispatch was ~430 KB and ~4.6 ms of pure
    marshalling per message on a realistic crosswalk."""
    return {
        "reference_view": _enc_reference_view(rc.reference_view, blobs),
        "state_view": _enc_state_view(rc.state_view, blobs),
        "response_view": _enc_response_view(rc.response_view, blobs),
        "active_environment": rc.active_environment,
        "ingest_time": rc.ingest_time,
        "message_id": rc.message_id,
        "snapshot_on_send": bool(rc.snapshot_on_send),
    }


def dec_run_context(node: Any, reader: _Reader) -> RunContext:
    """Rebuild the child-side :class:`RunContext` (``code_sets`` stays ``None`` — the worker
    substitutes its OWN registry's tables)."""
    obj = _req_obj(node, "run context")
    # The three view slots are read in the SAME order enc_run_context wrote them: segment order is
    # schema walk order, so this ordering is load-bearing, not stylistic.
    reference_view = _dec_reference_view(obj.get("reference_view"), reader)
    state_view = _dec_state_view(obj.get("state_view"), reader)
    response_view = _dec_response_view(obj.get("response_view"), reader)
    return RunContext(
        code_sets=None,
        reference_view=reference_view,
        state_view=state_view,
        response_view=response_view,
        active_environment=_opt_str(obj.get("active_environment"), "active_environment"),
        ingest_time=_opt_float(obj.get("ingest_time"), "ingest_time"),
        message_id=_opt_str(obj.get("message_id"), "message_id"),
        snapshot_on_send=_req_bool(obj.get("snapshot_on_send"), "snapshot_on_send"),
    )


def _snapshot(view: Mapping[Any, Any]) -> Mapping[Any, Any]:
    """One copy of a live store view, taken before it is walked.

    The engine's views are live windows onto caches the event loop keeps mutating, while this encoder
    runs in a worker thread. Walking the live view can hit a key the loop just removed, so copy it
    first: a ``MappingProxyType``'s ``copy`` calls its target's, which for a store's sealed cache
    copies ciphertext without decrypting (BACKLOG #1174). Duck-typed on purpose, so this module keeps
    importing nothing from the store. Anything else is copied into a ``dict``."""
    copier = getattr(view, "copy", None)
    if callable(copier):
        try:
            snap = copier()
        except (AttributeError, TypeError):  # a proxy over a mapping with no plain copy()
            snap = None
        if isinstance(snap, Mapping):
            return snap
    return dict(view)


def _enc_table(what: str, table: Mapping[Any, Any], blobs: _Blobs) -> Any:
    """One lookup table (an ADR 0006 reference set, a code set), with a fast path for the shape that
    dominates real traffic.

    A crosswalk is overwhelmingly ``str -> short str``. Describing those entry by entry through
    :func:`enc_value` costs a per-entry Python round trip in BOTH directions, which made the
    ``reference_view`` the single largest per-message cost of ``mode=subprocess`` (measurably worse than
    the pickle it replaced). When every entry fits that shape the table travels as ONE plain JSON
    object and the C encoder/decoder does the walk. This is an ENCODING choice, not a grammar change:
    the decoder still proves every value is a ``str`` before it is used, and either form decodes, so the
    two ends can never disagree about which one to use.

    The table is read ONCE, into ``entries``: a store's reference set is a sealed cache that decrypts
    on every read (BACKLOG #1174), so a shape check and then a copy would decrypt each value twice."""
    entries = dict(_snapshot(table))
    if all(
        isinstance(k, str) and isinstance(v, str) and len(v) < _BLOB_MIN for k, v in entries.items()
    ):
        return {"s": entries}
    return {"a": [[_req_str(k, f"{what} key"), enc_value(v, blobs)] for k, v in entries.items()]}


def _dec_table(node: Any, what: str, reader: _Reader) -> dict[str, Any]:
    """Rebuild one lookup table from either form (see :func:`_enc_table`)."""
    obj = _req_obj(node, what)
    if len(obj) != 1:
        # Exactly one form, like every other tagged node here — a frame carrying both would decode
        # under one of them and leave the other silently unread.
        raise SandboxCodecError(f"a {what} must carry exactly one table form")
    flat = obj.get("s")
    if flat is not None:
        entries = _req_obj(flat, what)
        # JSON object keys are strings by construction; the VALUES are what a forged frame could vary,
        # so they carry the whole type proof for this form.
        if not all(type(value) is str for value in entries.values()):
            raise SandboxCodecError(f"{what}: every compact-table value must be a string")
        return entries
    out: dict[str, Any] = {}
    for entry in _req_list(obj.get("a"), f"{what} entries"):
        kv = _req_list(entry, f"{what} entry")
        if len(kv) != 2:
            raise SandboxCodecError(f"a {what} entry must be [key, value]")
        out[_req_str(kv[0], f"{what} key")] = dec_value(kv[1], reader)
    return out


def _enc_reference_view(view: object, blobs: _Blobs) -> Any:
    if view is None:
        return None
    if not isinstance(view, Mapping):
        raise SandboxCodecError(f"reference_view must be a mapping, got {type(view).__name__}")
    rows: list[Any] = []
    for name, table in _snapshot(view).items():
        if not isinstance(name, str):
            raise SandboxCodecError("reference_view names must be strings")
        if not isinstance(table, Mapping):
            raise SandboxCodecError(f"reference set {name!r} must be a mapping")
        rows.append([name, _enc_table("reference set", table, blobs)])
    return {"refs": rows}


def _dec_reference_view(node: Any, reader: _Reader) -> dict[str, dict[str, Any]] | None:
    if node is None:
        return None
    rows = _req_list(_req_obj(node, "reference_view").get("refs"), "reference_view rows")
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        pair = _req_list(row, "reference_view row")
        if len(pair) != 2:
            raise SandboxCodecError("a reference_view row must be [name, entries]")
        name = _req_str(pair[0], "reference name")
        out[name] = _dec_table(pair[1], "reference set", reader)
    return out


def _enc_state_view(view: object, blobs: _Blobs) -> Any:
    if view is None:
        return None
    if not isinstance(view, Mapping):
        raise SandboxCodecError(f"state_view must be a mapping, got {type(view).__name__}")
    rows: list[Any] = []
    for key, value in _snapshot(view).items():
        if not (isinstance(key, tuple) and len(key) == 2 and all(isinstance(p, str) for p in key)):
            raise SandboxCodecError("state_view keys must be (namespace, key) string tuples")
        rows.append([key[0], key[1], enc_value(value, blobs)])
    return {"state": rows}


def _dec_state_view(node: Any, reader: _Reader) -> dict[tuple[str, str], Any] | None:
    if node is None:
        return None
    rows = _req_list(_req_obj(node, "state_view").get("state"), "state_view rows")
    out: dict[tuple[str, str], Any] = {}
    for row in rows:
        triple = _req_list(row, "state_view row")
        if len(triple) != 3:
            raise SandboxCodecError("a state_view row must be [namespace, key, value]")
        # The key is rebuilt as a TUPLE deliberately: state_get() does a dict lookup on
        # (namespace, key), so a list/joined key would turn every state_get into a SILENT miss
        # returning its default — fail-open, inverting a suppression/dedup Handler with no ERROR,
        # no dead-letter and no disposition anomaly.
        out[(_req_str(triple[0], "state namespace"), _req_str(triple[1], "state key"))] = dec_value(
            triple[2], reader
        )
    return out


def _enc_response_view(view: object, blobs: _Blobs) -> Any:
    if view is None:
        return None
    if not isinstance(view, Mapping):
        raise SandboxCodecError(f"response_view must be a mapping, got {type(view).__name__}")
    rows: list[Any] = []
    for dest, reply in view.items():
        if not isinstance(dest, str):
            raise SandboxCodecError("response_view destinations must be strings")
        if not isinstance(reply, CapturedResponse):
            raise SandboxCodecError(
                f"response_view[{dest!r}] must be a CapturedResponse, got {type(reply).__name__}"
            )
        rows.append(
            [
                dest,
                {
                    "message_id": reply.message_id,
                    "destination_name": reply.destination_name,
                    "response_seq": reply.response_seq,
                    "outcome": reply.outcome,
                    "detail": reply.detail,
                    "captured_at": reply.captured_at,
                    "body": None if reply.body is None else blobs.ref(reply.body),
                    "kind": reply.kind,
                    "ack_code": reply.ack_code,
                    "ack_phase": reply.ack_phase,
                    "headers": [[k, v] for k, v in reply.headers.items()],
                },
            ]
        )
    return {"replies": rows}


def _dec_response_view(node: Any, reader: _Reader) -> dict[str, CapturedResponse] | None:
    if node is None:
        return None
    rows = _req_list(_req_obj(node, "response_view").get("replies"), "response_view rows")
    out: dict[str, CapturedResponse] = {}
    for row in rows:
        pair = _req_list(row, "response_view row")
        if len(pair) != 2:
            raise SandboxCodecError("a response_view row must be [destination, reply]")
        rec = _req_obj(pair[1], "captured reply")
        headers: dict[str, str] = {}
        for entry in _req_list(rec.get("headers"), "captured reply headers"):
            kv = _req_list(entry, "captured reply header")
            if len(kv) != 2:
                raise SandboxCodecError("a captured reply header must be [name, value]")
            headers[_req_str(kv[0], "header name")] = _req_str(kv[1], "header value")
        body_node = rec.get("body")
        out[_req_str(pair[0], "response destination")] = CapturedResponse(
            message_id=_req_str(rec.get("message_id"), "reply message_id"),
            destination_name=_req_str(rec.get("destination_name"), "reply destination_name"),
            response_seq=_req_int(rec.get("response_seq"), "reply response_seq"),
            outcome=_req_str(rec.get("outcome"), "reply outcome"),
            detail=_opt_str(rec.get("detail"), "reply detail"),
            captured_at=_req_float(rec.get("captured_at"), "reply captured_at"),
            body=None if body_node is None else reader.text(body_node),
            kind=_req_str(rec.get("kind"), "reply kind"),
            ack_code=_opt_str(rec.get("ack_code"), "reply ack_code"),
            ack_phase=_opt_str(rec.get("ack_phase"), "reply ack_phase"),
            headers=headers,
        )
    return out


# --- the result (child -> parent) ---------------------------------------------


def enc_result(phase: str, result: object, blobs: _Blobs) -> dict[str, Any]:
    """Describe a Router/Handler/predicate return value, phase-typed."""
    if phase == "accepts":
        # Strict: the caller reads the verdict through accepts_verdict BEFORE this point (see
        # _sandbox_worker), which returns a bool or raises, so a truthy non-bool such as an re.Match
        # never reaches the encoder.
        if not isinstance(result, bool):
            raise SandboxCodecError(f"accepts verdict must be a bool, got {type(result).__name__}")
        return {"r": "bool", "b": result}
    if phase == "router":
        # _sandbox_worker._run_one now materialises a Router's return first, inside the run context,
        # and refuses most non-str names there (vault BACKLOG #3134, BACKLOG #5780). This check still
        # refuses a non-str name that passes the handler lookup, and serves a direct codec caller.
        # Materialise with _handler_names' OWN logic HERE, in the child: that is what makes a
        # generator Router (documented-supported, and unpicklable) work under mode=subprocess. The
        # parent's _handler_names then sees a list[str] and its list(...) is a no-op copy.
        if result is None:
            names: list[Any] = []
        elif isinstance(result, str):
            names = [result]
        elif isinstance(result, Message) and getattr(type(result), "__iter__", None) is None:
            # A Message's __getitem__ makes iter() accept it, so only the first step would fail,
            # and the refusal would blame an iteration that never was one. A subclass that defines
            # __iter__ is iterated as mode=off iterates it. Like the rest of this branch, this text
            # reaches only a direct codec caller: the worker's _run_one and mode=off's
            # _handler_names list() a Router's return first and report list()'s own TypeError.
            raise SandboxCodecError(f"router returned a {type(result).__name__}, not handler names")
        else:
            # A generator Router's own TypeError is user code, and its text can be the message. It
            # is told apart from a result that is not iterable at all.
            iterable = cast("Iterable[Any]", result)
            iterator = _guarded("router result is not iterable", (TypeError,), iter, iterable)
            names = _guarded("router result iteration failed", (TypeError,), list, iterator)
        for item in names:
            if not isinstance(item, str):
                raise SandboxCodecError(
                    f"router returned a non-string handler name ({type(item).__name__})"
                )
        return {"r": "names", "n": names}
    if phase == "transform":
        # Materialise with _partition's OWN rule HERE, in the child — exactly what the router branch
        # above does with `_handler_names`' logic. `handler_result_items` (config.wiring) is that
        # single shared rule, so a tuple/set/generator fan-out delivers under mode=subprocess exactly
        # as it does under mode=off (BACKLOG #341); fixing only the parent's _partition would make the
        # disposition MODE-DEPENDENT, which is worse than the original accept-and-drop. A value the
        # rule does not recognise as a container stays a "one" item, and `_enc_item` then applies the
        # shared ADMISSIBILITY rule to it — so an inadmissible single value is rejected HERE, in the
        # child, exactly as the parent's _partition rejects it under mode=off (BACKLOG #1687).
        if result is None:
            return {"r": "items", "shape": "none"}
        items = handler_result_items(result)
        if items is not None:
            # Every item's admissibility first, as _partition checks it, so an inadmissible item is
            # refused before any Send's encode() below runs (BACKLOG #5890).
            for it in items:
                if (fault := handler_item_fault(it)) is not None:
                    raise SandboxCodecError(f"handler {fault}")
            return {"r": "items", "shape": "list", "i": [_enc_item(it, blobs) for it in items]}
        return {"r": "items", "shape": "one", "i": _enc_item(result, blobs)}
    raise SandboxCodecError(f"unknown sandbox phase {phase!r}")


def dec_result(phase: str, node: Any, reader: _Reader) -> object:
    """Rebuild a Router/Handler/predicate return value in the parent."""
    obj = _req_obj(node, "result")
    tag = obj.get("r")
    if phase == "accepts":
        if tag != "bool":
            raise SandboxCodecError(f"expected an accepts verdict, got {tag!r}")
        return _req_bool(obj.get("b"), "accepts verdict")
    if phase == "router":
        if tag != "names":
            raise SandboxCodecError(f"expected router names, got {tag!r}")
        return [_req_str(item, "handler name") for item in _req_list(obj.get("n"), "router names")]
    if phase == "transform":
        if tag != "items":
            raise SandboxCodecError(f"expected transform items, got {tag!r}")
        shape = obj.get("shape")
        if shape == "none":
            return None
        if shape == "one":
            return _dec_item(obj.get("i"), reader)
        if shape == "list":
            return [_dec_item(it, reader) for it in _req_list(obj.get("i"), "transform items")]
        raise SandboxCodecError(f"unknown transform result shape {shape!r}")
    raise SandboxCodecError(f"unknown sandbox phase {phase!r}")


def _send_message_text(item: Send) -> str:
    """:func:`send_text` of ``item.message``, the attribute read included, for :func:`_guarded`."""
    return send_text(item.message)


def _enc_item(item: object, blobs: _Blobs) -> dict[str, Any]:
    # The SAME admissibility rule _partition applies in the parent (config.wiring), for the parity
    # reason enc_result's transform branch states above (BACKLOG #1687). The verdict travels back as a
    # `kind="error"` frame, so the worker survives for the next message and only THIS one dead-letters.
    fault = handler_item_fault(item)
    if fault is not None:
        raise SandboxCodecError(f"handler {fault}")
    # isinstance, in _partition's order — NOT type identity, so a user SUBCLASS of Send still
    # delivers exactly as it does in-process.
    if isinstance(item, Send):
        # On the worker path `_run_one` has already encoded every Send's message, inside its run
        # context and exception arms (BACKLOG #5890), so this `.encode()` call serves only a direct
        # codec caller. It applies `wiring.send_text` itself, refused with the codec's own error
        # class, and `blobs.ref` copies a str subclass to exact text. Carrying text (never a live
        # Message) is what makes the parent's Send() rebuild a provable no-op for ADR 0104's
        # copy-on-Send choke point. `item.message` is read inside the guard too: a Send subclass's
        # `message` property can raise.
        text = _guarded(
            "Send message is not encodable",
            (AttributeError, TypeError, ValueError),
            _send_message_text,
            item,
        )
        return {"o": "send", "to": _req_str(item.to, "Send destination"), "m": blobs.ref(text)}
    if isinstance(item, SetState):
        return {
            "o": "state",
            "ns": _req_str(item.namespace, "SetState namespace"),
            "key": _req_str(item.key, "SetState key"),
            "v": enc_value(item.value, blobs),
        }
    if isinstance(item, SetMeta):
        return {
            "o": "meta",
            "key": _req_str(item.key, "SetMeta key"),
            "v": blobs.ref(item.value),
        }
    # Unreachable while HANDLER_ITEM_TYPES matches the three branches above; a raise rather than a
    # silent slot so widening that tuple without a branch here fails loudly instead of re-dropping.
    raise SandboxCodecError(f"handler result item {type(item).__name__} has no encoder branch")


def _dec_item(node: Any, reader: _Reader) -> object:
    obj = _req_obj(node, "transform item")
    tag = obj.get("o")
    # The NORMAL constructors over a CLOSED three-tag literal match — no getattr, no import, no
    # registry keyed by a wire string. The grammar lost its fourth tag with BACKLOG #1687: `"other"`
    # described an item the parent would ignore, and nothing admissible encodes to it any more. A
    # forged frame carrying it now falls to the unknown-tag rejection below, which is the honest
    # diagnosis — rebuilding it would hand `_partition` a value it must reject, blaming the config
    # AUTHOR for a frame their Handler never produced.
    # The child ALREADY ran these constructors successfully (a Handler had to build the object to
    # return it), so a raise here cannot be an authoring fault — it is a codec bug or a forged frame.
    # Reporting it as a WiringError would put a FALSE diagnosis in the operator's last_error.
    # ValueError covers WiringError, its subclass. RecursionError is a backstop: dec_value already
    # refuses one from a deep value, but this keeps any other from the constructors inside the
    # SandboxError contract too.
    return _guarded(
        "sandbox result item could not be rebuilt",
        (TypeError, ValueError, RecursionError),
        _rebuild_item,
        tag,
        obj,
        reader,
    )


def _rebuild_item(tag: object, obj: dict[str, Any], reader: _Reader) -> object:
    """The one constructor ``tag`` names, over ``obj``'s slots (see :func:`_dec_item`)."""
    if tag == "send":
        return Send(_req_str(obj.get("to"), "Send destination"), reader.text(obj.get("m")))
    if tag == "state":
        return SetState(
            _req_str(obj.get("ns"), "SetState namespace"),
            _req_str(obj.get("key"), "SetState key"),
            dec_value(obj.get("v"), reader),
        )
    if tag == "meta":
        return SetMeta(_req_str(obj.get("key"), "SetMeta key"), reader.text(obj.get("v")))
    raise SandboxCodecError(f"unknown sandbox result item tag {tag!r}")


# --- the code-set tables (parent -> child, once per spawn) --------------------


def enc_code_sets(code_sets: object, blobs: _Blobs) -> Any:
    """Describe the ENGINE's live ``{name: CodeSet}`` tables for the worker's bootstrap frame.

    Sent **once per spawn**, not per dispatch: re-sending them with every message was ~430 KB and
    ~4.6 ms of pure marshalling on a realistic crosswalk. Sending them at all — rather than letting the
    child parse its own — is what keeps ``mode=subprocess`` byte-identical to ``mode=off``: the
    engine's tables are the single source of truth on both sides, and with them published the boot
    frame leaves the snapshot's ``codesets/`` files out (vault BACKLOG #2596).

    ``None`` means "the caller published no tables" and leaves the child on its own bootstrap load (the
    pre-existing behaviour for a session constructed without them); an empty mapping means "the engine
    has none", which is a different statement."""
    if code_sets is None:
        return None
    if not isinstance(code_sets, Mapping):
        raise SandboxCodecError(f"code_sets must be a mapping, got {type(code_sets).__name__}")
    rows: list[Any] = []
    for name, table in code_sets.items():
        if not isinstance(name, str):
            raise SandboxCodecError("code set names must be strings")
        if not isinstance(table, Mapping):
            raise SandboxCodecError(f"code set {name!r} must be a mapping")
        policy = getattr(table, "policy", None)
        declared = policy if isinstance(policy, UnmappedPolicy) else UnmappedPolicy()
        rows.append(
            [
                name,
                declared.kind.value,
                declared.default_value,
                _enc_table(f"code set {name!r}", table, blobs),
            ]
        )
    return {"sets": rows}


def _unmapped_policy(kind: str, default_value: str | None) -> UnmappedPolicy:
    return UnmappedPolicy(kind=UnmappedKind(kind), default_value=default_value)


def dec_code_sets(node: Any, reader: _Reader) -> dict[str, CodeSet] | None:
    """Rebuild the engine's code-set tables in the child (the ordinary :class:`CodeSet` constructor)."""
    if node is None:
        return None
    rows = _req_list(_req_obj(node, "code_sets").get("sets"), "code_sets rows")
    out: dict[str, CodeSet] = {}
    for row in rows:
        quad = _req_list(row, "code_sets row")
        if len(quad) != 4:
            raise SandboxCodecError("a code_sets row must be [name, kind, default_value, entries]")
        name = _req_str(quad[0], "code set name")
        kind = _req_str(quad[1], "code set policy kind")
        default_value = _opt_str(quad[2], "code set policy default_value")
        entries = _dec_table(quad[3], f"code set {name!r}", reader)
        # UnmappedKind rejects an unknown kind and UnmappedPolicy.__post_init__ rejects an
        # inconsistent (kind, default_value) pair — both ValueError, both folded into the codec's
        # fail-closed contract rather than escaping as a config-layer diagnosis.
        policy = _guarded(
            f"code set {name!r} carries an invalid unmapped policy",
            (ValueError,),
            _unmapped_policy,
            kind,
            default_value,
        )
        out[name] = CodeSet(name, entries, policy)
    return out


# --- envelopes ----------------------------------------------------------------


def _envelope(header: dict[str, Any], kind: str) -> dict[str, Any]:
    return {"v": _WIRE_VERSION, "t": kind, **header}


def _open(body: bytes, allowed: tuple[str, ...]) -> tuple[dict[str, Any], _Reader, str]:
    header, blobs = decode_frame(body)
    if header.get("v") != _WIRE_VERSION:
        raise SandboxCodecError(f"unsupported sandbox wire version {header.get('v')!r}")
    kind = header.get("t")
    if not isinstance(kind, str) or kind not in allowed:
        raise SandboxCodecError(f"unexpected sandbox frame type {kind!r}")
    return header, _Reader(blobs), kind


def enc_snapshot(snapshot: ConfigSnapshot, blobs: _Blobs, *, code_sets: bool = True) -> Any:
    """Describe the config snapshot the engine loaded, for the worker's bootstrap frame.

    The worker runs these bytes and never reads the config directory (vault BACKLOG #2596): a
    respawn, after a crash or a wall-cap kill, runs what the engine loaded rather than whatever is
    on disk then. Each file's bytes travel as base64 in a segment, so source in any encoding crosses
    unchanged. Only what a load reads is sent (:meth:`ConfigSnapshot.loaded`). Without
    ``code_sets`` the ``codesets/`` tables are left out: the frame carries the engine's parsed
    tables already, and both copies would halve the volume of tables :data:`MAX_FRAME` admits."""
    loaded = snapshot.loaded(code_sets=code_sets)
    return {
        "dir": blobs.ref(str(loaded.directory)),
        "files": [
            [rel, blobs.ref(base64.b64encode(data).decode("ascii"))]
            for rel, data in loaded.files.items()
        ],
    }


def dec_snapshot(node: Any, reader: _Reader) -> ConfigSnapshot:
    """Rebuild the engine's config snapshot in the worker. Each path is checked against the closed
    set of names a snapshot may hold (:class:`ConfigSnapshot`), and nothing is ever opened by it."""
    obj = _req_obj(node, "config snapshot")
    directory = reader.text(obj.get("dir"))
    files: dict[str, bytes] = {}
    for pair in _req_list(obj.get("files"), "config snapshot files"):
        if len(_req_list(pair, "config snapshot file")) != 2:
            raise SandboxCodecError("a config snapshot file must be [path, base64]")
        rel = _req_str(pair[0], "config snapshot path")
        if rel in files:
            raise SandboxCodecError(f"config snapshot path {rel!r} appears twice")
        # ValueError: binascii.Error, or a str segment that is not ASCII.
        files[rel] = _guarded(
            f"config snapshot file {rel!r} is not base64",
            (ValueError,),
            base64.b64decode,
            reader.text(pair[1]),
            validate=True,
        )
    return _guarded(
        "config snapshot is not valid",
        (ValueError,),
        ConfigSnapshot,
        directory=Path(directory),
        files=files,
    )


def encode_boot(
    *,
    snapshot: ConfigSnapshot,
    forbidden: Sequence[str],
    mem_mb: int | None,
    code_sets: object,
    broker: bool = False,
) -> bytes:
    """The one-per-spawn bootstrap frame.

    It carries the config snapshot the engine loaded, not a directory: the worker loads the graph
    from those bytes and reads nothing from disk (vault BACKLOG #2596).

    ``env`` is deliberately NOT marshalled: the worker's load takes only the snapshot and the worker
    never read it — a dead field on the wire is a field nobody validates.

    ``broker`` tells the worker to ask the parent for a Handler's ``db_lookup``/``fhir_lookup``
    (``mode=isolated``, ADR 0147) rather than refuse it in the child. It is a request for a protocol,
    not a grant: the parent answers a ``lookup`` frame only on a session whose own policy is
    isolated, so a worker that claims it on any other session is dropped."""
    blobs = _Blobs()
    header = _envelope(
        {
            # The tables go once: as the engine's parsed ones when it published any, else as
            # the snapshot's files, which the worker then parses.
            "snapshot": enc_snapshot(snapshot, blobs, code_sets=code_sets is None),
            "forbidden": list(forbidden),
            "mem_mb": None if mem_mb is None else int(mem_mb),
            "code_sets": enc_code_sets(code_sets, blobs),
            "broker": bool(broker),
        },
        "boot",
    )
    return encode_frame(header, blobs.items)


@dataclass(frozen=True)
class Boot:
    """The decoded bootstrap frame (child side)."""

    snapshot: ConfigSnapshot
    forbidden: tuple[str, ...]
    mem_mb: int | None
    code_sets: dict[str, CodeSet] | None
    broker: bool = False


def decode_boot(body: bytes) -> Boot:
    header, reader, _ = _open(body, ("boot",))
    # Walk order matches encode_boot: the snapshot's segments BEFORE the code sets'.
    snapshot = dec_snapshot(header.get("snapshot"), reader)
    forbidden = tuple(
        _req_str(m, "forbidden module") for m in _req_list(header.get("forbidden"), "forbidden")
    )
    mem_mb = None if header.get("mem_mb") is None else _req_int(header.get("mem_mb"), "mem_mb")
    code_sets = dec_code_sets(header.get("code_sets"), reader)
    broker = _req_bool(header.get("broker"), "boot broker")
    reader.finish()
    return Boot(
        snapshot=snapshot,
        forbidden=forbidden,
        mem_mb=mem_mb,
        code_sets=code_sets,
        broker=broker,
    )


@dataclass(frozen=True)
class GraphShape:
    """The names one loaded graph declares, and how its inbounds are bound (vault BACKLOG #2587).

    The worker runs the engine's config again, from the snapshot the engine sends it (vault
    BACKLOG #2596), in its own process and under an allowlisted environment, so its graph can
    differ from the engine's. It reports this in its ``ready`` frame
    and the engine compares (:func:`messagefoundry.pipeline.sandbox.graph_differences`).

    ``bindings`` maps an inbound to its Router, for the inbounds the process holds. An engine shard
    holds only its own, so ``inbound`` carries every inbound NAME in the deployment beside it.
    ``accepts`` is the Handlers that declare an ``accepts=`` predicate. Names alone cannot tell
    apart two graphs whose function of one name does different things, so ``code_digest``
    carries a digest of the config modules' bytes as the load read them
    (:func:`messagefoundry.config.wiring.config_code_digest`, vault BACKLOG #2724). It is None for a
    graph built in code or a module that could not be read, and the comparison then skips it."""

    bindings: Mapping[str, str]
    inbound: frozenset[str]
    routers: frozenset[str]
    handlers: frozenset[str]
    accepts: frozenset[str]
    outbound: frozenset[str]
    code_digest: str | None = None


#: The name sets of a :class:`GraphShape`, as its fields and its wire keys.
_SHAPE_SETS: Final = ("inbound", "routers", "handlers", "accepts", "outbound")


def _dec_names(node: Any, what: str) -> frozenset[str]:
    return frozenset(_req_str(name, what) for name in _req_list(node, what))


#: A ``code_digest`` on the wire: a SHA-256 in lower-case hex.
_DIGEST_RE: Final = re.compile(r"[0-9a-f]{64}")


def _dec_digest(node: Any) -> str | None:
    digest = _opt_str(node, "graph code_digest")
    if digest is not None and not _DIGEST_RE.fullmatch(digest):
        raise SandboxCodecError("sandbox graph code_digest must be a SHA-256 in lower-case hex")
    return digest


def encode_ready(shape: GraphShape) -> bytes:
    graph: dict[str, Any] = {key: sorted(getattr(shape, key)) for key in _SHAPE_SETS}
    graph["bindings"] = sorted([name, router] for name, router in shape.bindings.items())
    graph["code_digest"] = shape.code_digest
    return encode_frame(_envelope({"graph": graph}, "ready"), ())


def encode_bootfail(error: str) -> bytes:
    blobs = _Blobs()
    header = _envelope({"error": blobs.ref(error)}, "bootfail")
    return encode_frame(header, blobs.items)


def decode_boot_reply(body: bytes) -> tuple[GraphShape | None, str]:
    """``(graph, error)``: the worker's graph on ``ready``, or ``None`` and why on ``bootfail``.

    ``error`` is type-checked to ``str`` BEFORE the parent interpolates it, so a child-supplied
    object's ``__format__``/``__repr__`` is never invoked in the engine. The graph is rebuilt from
    strings only, for the same reason."""
    header, reader, kind = _open(body, ("ready", "bootfail"))
    if kind == "bootfail":
        error = reader.text(header.get("error"))
        reader.finish()
        return None, error
    graph = _req_obj(header.get("graph"), "graph")
    bindings: dict[str, str] = {}
    for pair in _req_list(graph.get("bindings"), "graph bindings"):
        if len(_req_list(pair, "graph binding")) != 2:
            raise SandboxCodecError("sandbox graph binding must be a pair")
        bindings[_req_str(pair[0], "graph binding")] = _req_str(pair[1], "graph binding")
    shape = GraphShape(
        bindings=bindings,
        **{key: _dec_names(graph.get(key), f"graph {key}") for key in _SHAPE_SETS},
        code_digest=_dec_digest(graph.get("code_digest")),
    )
    reader.finish()
    return shape, ""


def encode_request(
    *,
    request_id: str,
    phase: str,
    name: str,
    payload: object,
    origin: tuple[str | bytes, str] | None,
    run_context: RunContext,
) -> bytes:
    blobs = _Blobs()
    header = _envelope(
        {
            "id": request_id,
            "phase": phase,
            "name": name,
            "payload": enc_payload(payload, origin, blobs),
            "rc": enc_run_context(run_context, blobs),
        },
        "req",
    )
    return encode_frame(header, blobs.items)


@dataclass(frozen=True)
class Request:
    """The decoded dispatch request (child side)."""

    request_id: str
    phase: str
    name: str
    payload: Message | RawMessage
    run_context: RunContext


def decode_request(body: bytes) -> Request:
    header, reader, _ = _open(body, ("req",))
    # Walk order matches encode_request: payload BEFORE rc.
    request_id = _req_str(header.get("id"), "request id")
    phase = _req_str(header.get("phase"), "request phase")
    name = _req_str(header.get("name"), "request name")
    payload = dec_payload(header.get("payload"), reader)
    run_context = dec_run_context(header.get("rc"), reader)
    reader.finish()
    return Request(
        request_id=request_id, phase=phase, name=name, payload=payload, run_context=run_context
    )


def encode_ok(*, request_id: str, phase: str, name: str, result: object) -> bytes:
    blobs = _Blobs()
    header = _envelope(
        {
            "id": request_id,
            "phase": phase,
            "name": name,
            "result": enc_result(phase, result, blobs),
        },
        "ok",
    )
    return encode_frame(header, blobs.items)


#: The ``fail`` kind for a call that ran out of memory. The worker exits after sending it, and the
#: parent reaps it, so the next message gets a fresh worker (vault BACKLOG #3133 part 2).
FAIL_MEMORY: Final = "memory"


def encode_fail(*, request_id: str, phase: str, name: str, kind: str, error: str) -> bytes:
    blobs = _Blobs()
    header = _envelope(
        {"id": request_id, "phase": phase, "name": name, "kind": kind, "error": blobs.ref(error)},
        "fail",
    )
    return encode_frame(header, blobs.items)


@dataclass(frozen=True)
class Response:
    """The decoded dispatch response (parent side)."""

    ok: bool
    result: object
    kind: str
    error: str


def decode_response(body: bytes, *, request_id: str, phase: str, name: str) -> Response:
    """Decode one response frame and check it answers the request the parent actually made.

    The whole ``(id, phase, name)`` triple is bound, so a frame produced for a *different* call can
    never be read as this one's answer. **What this is and is not:** ``request_id`` is a fresh
    :func:`secrets.token_hex` the parent mints per dispatch and reveals only inside that dispatch's
    request frame, so a frame written *before* the request — by the previous Handler, or by a grandchild
    that inherited fd 1 and outlived ``proc.kill()`` — cannot carry a matching id. It is **not** a
    defence against the code executing the current request: that code is handed the id, and it could
    equally just replace its sibling in the child's own registry. Confining one Handler from another
    inside a shared worker is not a boundary this seam draws (``mode=off`` does not draw it either);
    what it draws is the address-space boundary to the ENGINE, and the non-executing grammar below.
    :meth:`sandbox.SandboxSession.dispatch` supplies the other half — an unsolicited frame queued
    before or after a dispatch is fatal to the worker — so a pre-staged answer has no window at all."""
    header, reader, kind = _open(body, ("ok", "fail"))
    return _answer(header, reader, kind, request_id=request_id, phase=phase, name=name)


def _answer(
    header: dict[str, Any], reader: _Reader, kind: str, *, request_id: str, phase: str, name: str
) -> Response:
    """The ``ok``/``fail`` body of :func:`decode_response`, on a frame already opened."""
    _check_binding(header, request_id, phase, name)
    if kind == "ok":
        if "result" not in header:
            raise SandboxCodecError("sandbox 'ok' frame carries no result")
        result = dec_result(phase, header["result"], reader)
        reader.finish()
        return Response(ok=True, result=result, kind="", error="")
    fail_kind = header.get("kind")
    if fail_kind not in ("denied", "error", FAIL_MEMORY):
        raise SandboxCodecError(f"unknown sandbox failure kind {fail_kind!r}")
    error = reader.text(header.get("error"))
    reader.finish()
    return Response(ok=False, result=None, kind=fail_kind, error=error)


def _check_binding(header: dict[str, Any], request_id: str, phase: str, name: str) -> None:
    """Refuse a frame whose ``(id, phase, name)`` is not the dispatch's (see :func:`decode_response`)."""
    if _req_str(header.get("id"), "response id") != request_id:
        raise SandboxCodecError(
            f"sandbox response correlation mismatch (expected request {request_id!r})"
        )
    if _req_str(header.get("phase"), "response phase") != phase:
        raise SandboxCodecError(f"sandbox response phase mismatch (expected {phase!r})")
    if _req_str(header.get("name"), "response name") != name:
        raise SandboxCodecError(f"sandbox response name mismatch (expected {name!r})")


# --- the lookup broker (mode=isolated, ADR 0147) ------------------------------
# While a Handler runs at mode=isolated, the worker may write ``lookup`` frames before its answer: one
# per db_lookup/fhir_lookup call, each answered by one ``lookupok``/``lookupfail`` frame from the
# parent before the worker writes anything else. Each carries the dispatch's ``(id, phase, name)``
# triple, so it is bound to the dispatch in flight (ADR 0147 AC-6), and a ``seq`` that starts at 1 per
# dispatch and rises by one, so a reply cannot be taken for another call's.

#: The two lookup kinds a ``lookup`` frame may name.
LOOKUP_DB: Final = "db"
LOOKUP_FHIR: Final = "fhir"


@dataclass(frozen=True)
class LookupRequest:
    """One decoded ``lookup`` frame (parent side). ``target`` is the statement of a db lookup or the
    query of a fhir one; ``params`` is rebuilt as the in-process call would have received it."""

    seq: int
    kind: str
    connection: str
    target: str
    params: Any


def _enc_fhir_params(params: object, blobs: _Blobs) -> Any:
    """A ``fhir_lookup`` ``params`` mapping in its own small grammar: ``[key, is_list, items]`` per
    key, each item ``{"s": str}``, ``{"k": [system, code]}``, ``{"r": raw}``, or ``{"x": type name}``
    for a value of any other kind, which arrives as a
    :class:`~messagefoundry.fhirsearch.ForeignSearchValue`. Values are not screened here: the
    parent's executor judges each one, after its own "unavailable here" and connection checks. A
    key that is not a ``str``, and ``params`` that is not a mapping, are still refused here, in the
    worker, before those checks."""
    if params is None:
        return None
    if not isinstance(params, Mapping):
        raise SandboxCodecError(
            f"fhir_lookup params must be a mapping, not {type(params).__name__}"
        )
    out: list[Any] = []
    for key, value in params.items():
        if not isinstance(key, str):
            raise SandboxCodecError("a fhir_lookup params key must be a str")
        is_list = isinstance(value, list)
        items: list[Any] = []
        for one in value if is_list else [value]:
            if isinstance(one, str):
                items.append({"s": blobs.ref(one)})
            elif isinstance(one, FhirToken):
                items.append({"k": [blobs.ref(one.system), blobs.ref(one.code)]})
            elif isinstance(one, FhirRaw):
                items.append({"r": blobs.ref(one.value)})
            else:
                # Any other kind crosses by its type name alone, never its value, so the engine's
                # executor refuses it with the words it uses at mode=off, after its own checks.
                items.append({"x": blobs.ref(type(one).__name__)})
        out.append([key, is_list, items])
    return out


def _dec_fhir_params(node: Any, reader: _Reader) -> dict[str, Any] | None:
    if node is None:
        return None
    out: dict[str, Any] = {}
    for entry in _req_list(node, "fhir_lookup params"):
        if len(_req_list(entry, "fhir_lookup param")) != 3:
            raise SandboxCodecError("a fhir_lookup param must be [key, is_list, items]")
        key = _req_str(entry[0], "fhir_lookup param key")
        if key in out:
            raise SandboxCodecError(f"fhir_lookup param {key!r} appears twice")
        is_list = _req_bool(entry[1], "fhir_lookup param is_list")
        items: list[Any] = []
        for item in _req_list(entry[2], "fhir_lookup param items"):
            obj = _req_obj(item, "fhir_lookup param item")
            if len(obj) != 1:
                raise SandboxCodecError("a fhir_lookup param item must carry exactly one tag")
            ((tag, arg),) = obj.items()
            if tag == "s":
                items.append(reader.text(arg))
            elif tag == "k":
                pair = _req_list(arg, "FhirToken")
                if len(pair) != 2:
                    raise SandboxCodecError("a FhirToken must be [system, code]")
                items.append(FhirToken(reader.text(pair[0]), reader.text(pair[1])))
            elif tag == "r":
                items.append(FhirRaw(reader.text(arg)))
            elif tag == "x":
                items.append(ForeignSearchValue(reader.text(arg)))
            else:
                raise SandboxCodecError(f"unknown fhir_lookup param tag {tag!r}")
        if not is_list and len(items) != 1:
            raise SandboxCodecError("a single fhir_lookup param must carry exactly one item")
        out[key] = items if is_list else items[0]
    return out


@dataclass(frozen=True)
class PreparedLookup:
    """A ``lookup`` frame's arguments, described but not yet framed. Describing them runs the
    Handler's own code (a ``Mapping`` it passed is read), so the worker does it before it takes its
    broker lock; :func:`encode_prepared_lookup` then frames it with no user code at all."""

    kind: str
    slots: dict[str, Any]
    blobs: tuple[str, ...]


def prepare_lookup(
    *, kind: str, connection: object, target: object, params: object
) -> PreparedLookup:
    """Describe one lookup's arguments. ``target`` is the statement of a db lookup or the query of
    a fhir one. Raises :class:`SandboxCodecError` for an argument outside the grammar, which the
    worker turns into the lookup's own error type, as the in-process call would fail on a bad
    argument."""
    blobs = _Blobs()
    # Segment order IS walk order (see _Reader): connection, then target, then params, the order
    # decode_answer reads them in. Building params first would number its segments ahead of the
    # other two, and any lookup with a long params value and a long statement would not decode.
    conn_ref = blobs.ref(connection)
    target_ref = blobs.ref(target)
    if kind == LOOKUP_DB:
        if params is not None and not isinstance(params, Mapping):
            raise SandboxCodecError(
                f"db_lookup params must be a mapping or None, not {type(params).__name__}"
            )
        enc_params = None if params is None else enc_value(dict(params), blobs)
    elif kind == LOOKUP_FHIR:
        enc_params = _enc_fhir_params(params, blobs)
    else:
        raise SandboxCodecError(f"unknown lookup kind {kind!r}")
    return PreparedLookup(
        kind=kind,
        slots={"connection": conn_ref, "target": target_ref, "params": enc_params},
        blobs=tuple(blobs.items),
    )


def encode_prepared_lookup(
    prepared: PreparedLookup, *, request_id: str, phase: str, name: str, seq: int
) -> bytes:
    """Frame a :class:`PreparedLookup` for the dispatch in flight (child side)."""
    header = _envelope(
        {
            "id": request_id,
            "phase": phase,
            "name": name,
            "seq": seq,
            "kind": prepared.kind,
            **prepared.slots,
        },
        "lookup",
    )
    return encode_frame(header, prepared.blobs)


def encode_lookup(
    *,
    request_id: str,
    phase: str,
    name: str,
    seq: int,
    kind: str,
    connection: object,
    target: object,
    params: object,
) -> bytes:
    """:func:`prepare_lookup` and :func:`encode_prepared_lookup` in one call."""
    prepared = prepare_lookup(kind=kind, connection=connection, target=target, params=params)
    return encode_prepared_lookup(prepared, request_id=request_id, phase=phase, name=name, seq=seq)


def decode_answer(
    body: bytes, *, request_id: str, phase: str, name: str
) -> Response | LookupRequest:
    """:func:`decode_response`, plus the ``lookup`` frame a worker may write mid-dispatch at
    ``mode=isolated``. Only an isolated session calls this; every other one calls
    :func:`decode_response`, which refuses a ``lookup`` frame as an unexpected frame type, so no other
    mode can be talked into brokering a lookup."""
    header, reader, kind = _open(body, ("ok", "fail", "lookup"))
    if kind != "lookup":
        return _answer(header, reader, kind, request_id=request_id, phase=phase, name=name)
    _check_binding(header, request_id, phase, name)
    seq = _req_int(header.get("seq"), "lookup seq")
    lookup_kind = header.get("kind")
    if lookup_kind not in (LOOKUP_DB, LOOKUP_FHIR):
        raise SandboxCodecError(f"unknown lookup kind {lookup_kind!r}")
    # Walk order matches encode_lookup: connection, target, then params.
    connection = reader.text(header.get("connection"))
    target = reader.text(header.get("target"))
    params: Any
    if lookup_kind == LOOKUP_DB:
        node = header.get("params")
        params = None if node is None else dec_value(node, reader)
        if params is not None and not isinstance(params, dict):
            raise SandboxCodecError("db_lookup params must decode to a mapping")
    else:
        params = _dec_fhir_params(header.get("params"), reader)
    reader.finish()
    return LookupRequest(
        seq=seq, kind=lookup_kind, connection=connection, target=target, params=params
    )


def encode_lookup_ok(*, request_id: str, phase: str, name: str, seq: int, result: object) -> bytes:
    """The parent's answer to one ``lookup`` frame: the rows of a db lookup or the dict of a fhir one,
    in the closed value grammar. Raises :class:`SandboxCodecError` for a value outside it."""
    blobs = _Blobs()
    header = _envelope(
        {
            "id": request_id,
            "phase": phase,
            "name": name,
            "seq": seq,
            "result": enc_value(result, blobs),
        },
        "lookupok",
    )
    return encode_frame(header, blobs.items)


def encode_lookup_fail(*, request_id: str, phase: str, name: str, seq: int, error: str) -> bytes:
    """The parent's refusal of one ``lookup`` frame. The worker raises it in the Handler as the
    lookup's own error type, so a Handler that catches the error sees what ``mode=off`` shows it."""
    blobs = _Blobs()
    header = _envelope(
        {"id": request_id, "phase": phase, "name": name, "seq": seq, "error": blobs.ref(error)},
        "lookupfail",
    )
    return encode_frame(header, blobs.items)


def decode_lookup_reply(
    body: bytes, *, request_id: str, phase: str, name: str, seq: int
) -> tuple[bool, object, str]:
    """``(ok, result, error)`` for one ``lookupok``/``lookupfail`` frame (child side), bound to the
    dispatch and to the ``seq`` of the lookup it answers."""
    header, reader, kind = _open(body, ("lookupok", "lookupfail"))
    _check_binding(header, request_id, phase, name)
    if _req_int(header.get("seq"), "lookup reply seq") != seq:
        raise SandboxCodecError(f"sandbox lookup reply is out of sequence (expected {seq})")
    if kind == "lookupfail":
        error = reader.text(header.get("error"))
        reader.finish()
        return False, None, error
    if "result" not in header:
        raise SandboxCodecError("sandbox 'lookupok' frame carries no result")
    result = dec_value(header["result"], reader)
    reader.finish()
    return True, result, ""
