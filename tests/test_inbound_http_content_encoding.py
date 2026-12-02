# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inbound HTTP listener decodes no ``Content-Encoding`` (BACKLOG #5660).

This is intended behaviour, and ``docs/CONNECTIONS.md`` states it in the HTTP listener section. A
partner that compresses its POST body gets that body handled exactly as sent: the listener neither
reads nor refuses the ``Content-Encoding`` header, so what happens next is decided by the inbound's
``content_type`` and ``encoding``. These tests pin at least these outcomes:

- ``hl7v2``, ``json``, ``xml``, ``text`` and ``fhir`` under UTF-8 refuse a gzipped body ``422``
  as a decode error, with one ``ERROR`` row;
- ``text`` under latin-1, which maps every byte, decodes a gzipped body and then refuses it ``422``
  for the NUL bytes in the gzip header; a ``deflate`` body that holds no NUL is committed there as
  its bytes, answered ``202``. So the refusals are not a rule about compression;
- ``binary`` commits the compressed bytes and answers ``202``; ``dicom`` refuses them ``422``, as it
  refuses any body without DICOM magic.

The row as filed expected a ``202`` for single-byte text; for gzip the measurement says otherwise.
The bodies are compressed with the stdlib directly, as a partner would, rather than with the
engine's own helpers. Synthetic, PHI-free payloads only."""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ContentType
from messagefoundry.config.wiring import ConnectionSpec, Http, build_inbound_connection
from messagefoundry.parsing import binary
from messagefoundry.pipeline.ingress_guards import NUL_REJECTED_REASON
from messagefoundry.store.store import MessageStatus, MessageStore
from tests.test_inbound_http_source import _http, _Response, _start_source

_GZIP = {"Content-Encoding": "gzip"}
_HL7 = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||100||DOE^JANE\r"


# Not imported from test_inbound_http_source: a fixture imported by name and then taken as a
# parameter reads to ruff as a redefinition (F811).
@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "http-encoding.db")
    yield s
    await s.close()


def _gzipped(text: str) -> bytes:
    # mtime=0 so the bytes are the same on every run.
    return gzip.compress(text.encode("utf-8"), mtime=0)


async def _rows(store: MessageStore) -> list[Any]:
    cur = await store._db.execute("SELECT id, status, error FROM messages ORDER BY rowid")
    return list(await cur.fetchall())


async def _queued(store: MessageStore) -> int:
    cur = await store._db.execute("SELECT COUNT(*) AS n FROM queue")
    row = await cur.fetchone()
    assert row is not None
    return int(row["n"])


async def _post_each(
    store: MessageStore,
    http: ConnectionSpec,
    content_type: ContentType,
    *bodies: tuple[bytes, dict[str, str] | None],
) -> list[_Response]:
    """POST each body, with its headers, to one listener, in order."""
    ic = build_inbound_connection("IB_HTTP", http, router="r", content_type=content_type)
    src = await _start_source(store, ic)
    try:
        return [
            await _http(src.sockport, body=body, extra_headers=headers) for body, headers in bodies
        ]
    finally:
        await src.stop()


async def _assert_refused(
    store: MessageStore, resp: _Response, reason: str, *, queued: int = 0
) -> None:
    """The answer is a permanent ``422`` naming the newest row, which is ``ERROR`` with ``reason``,
    and the refused body did not reach the ingress stage: ``queued`` counts the bodies accepted
    before it."""
    assert resp.status == 422
    row = (await _rows(store))[-1]
    assert resp.json() == {"error": "message was not accepted", "refused_message_id": row["id"]}
    assert row["status"] == MessageStatus.ERROR.value
    assert str(row["error"]).startswith(f"[refusal kind: permanent] {reason}"), row["error"]
    assert await _queued(store) == queued, "a refused body reached the ingress stage"


@pytest.mark.parametrize(
    ("content_type", "plain"),
    [
        pytest.param(ContentType.HL7V2, _HL7, id="hl7v2"),
        pytest.param(ContentType.JSON, '{"kind": "order"}', id="json"),
        pytest.param(ContentType.XML, "<order kind='synthetic'/>", id="xml"),
        pytest.param(ContentType.TEXT, "synthetic text body", id="text-utf8"),
        pytest.param(ContentType.FHIR, '{"resourceType": "Patient"}', id="fhir"),
    ],
)
async def test_a_gzipped_body_is_refused_422_as_a_decode_error(
    store: MessageStore, content_type: ContentType, plain: str
) -> None:
    """The compressed bytes are not valid UTF-8, so the receipt handler refuses them as a body the
    engine cannot decode. Nothing inflates the body first. The same payload sent plain to the same
    listener is accepted first, so the refusal is the compression's and not the inbound's."""
    plain_resp, gz_resp = await _post_each(
        store,
        Http(port=0),
        content_type,
        (plain.encode("utf-8"), None),
        (_gzipped(plain), _GZIP),
    )
    assert plain_resp.status == 202
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.RECEIVED.value, MessageStatus.ERROR.value]
    await _assert_refused(store, gz_resp, "decode error (utf-8)", queued=1)


async def test_a_gzipped_body_under_latin_1_is_refused_for_its_nul_bytes(
    store: MessageStore,
) -> None:
    """Latin-1 maps every byte to a character, so the compressed bytes do decode. They are still
    refused, because a gzip header with no flags set carries NUL bytes and the engine refuses a NUL
    in a text body."""
    compressed = _gzipped("synthetic text body")
    assert b"\x00" in compressed  # the premise: the stream itself holds a NUL
    [resp] = await _post_each(
        store, Http(port=0, encoding="latin-1"), ContentType.TEXT, (compressed, _GZIP)
    )
    await _assert_refused(store, resp, NUL_REJECTED_REASON)


async def test_a_nul_free_deflate_body_under_latin_1_is_committed_as_its_bytes(
    store: MessageStore,
) -> None:
    """The refusal above is a property of gzip's header, not a rule about compression: a zlib
    stream that holds no NUL decodes under latin-1, passes every text check, and is committed as
    the compressed bytes read as latin-1, answered ``202``. This is why the docs tell a partner to
    stop compressing rather than rely on a refusal."""
    compressed = zlib.compress(b"synthetic " + b"f" * 34 + b" body 1995")
    assert b"\x00" not in compressed  # the premise: this stream holds no NUL
    [resp] = await _post_each(
        store,
        Http(port=0, encoding="latin-1"),
        ContentType.TEXT,
        (compressed, {"Content-Encoding": "deflate"}),
    )
    assert resp.status == 202
    msg = await store.get_message(resp.json()["message_id"])
    assert msg is not None
    assert msg["status"] == MessageStatus.RECEIVED.value
    assert msg["raw"].encode("latin-1") == compressed


async def test_a_gzipped_body_on_a_binary_inbound_is_committed_compressed(
    store: MessageStore,
) -> None:
    """A ``binary`` inbound carries its body as base64 of the bytes received (ADR 0028), so the
    committed message is the gzip stream itself, answered ``202``."""
    compressed = _gzipped("synthetic binary payload")
    [resp] = await _post_each(store, Http(port=0), ContentType.BINARY, (compressed, _GZIP))
    assert resp.status == 202
    msg = await store.get_message(resp.json()["message_id"])
    assert msg is not None
    assert msg["status"] == MessageStatus.RECEIVED.value
    assert binary.decode(msg["raw"]) == compressed


async def test_a_gzipped_body_on_a_dicom_inbound_is_not_committed(store: MessageStore) -> None:
    """``dicom`` is a binary type too, but unlike ``binary`` it does not commit the gzip stream: it
    refuses it as a declared-type mismatch, as it refuses any body without DICOM magic. This pins
    only that the compressed bytes are not accepted there, not anything about compression."""
    [resp] = await _post_each(
        store, Http(port=0), ContentType.DICOM, (_gzipped("synthetic"), _GZIP)
    )
    await _assert_refused(store, resp, "ingress body does not match its declared content type")
