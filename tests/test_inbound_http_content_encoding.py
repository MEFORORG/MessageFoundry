# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inbound HTTP listener decodes no ``Content-Encoding`` (BACKLOG #5660).

This is intended behaviour, and ``docs/CONNECTIONS.md`` states it in the HTTP listener section. A
partner that compresses its POST body gets that body handled exactly as sent: the listener neither
reads nor refuses the ``Content-Encoding`` header, so what happens next is decided by the inbound's
``content_type`` and ``encoding``. These tests pin at least these outcomes for a gzipped body:

- ``hl7v2``, ``json``, ``xml``, ``text`` and ``fhir`` under UTF-8 refuse it ``422`` as a decode
  error, with one ``ERROR`` row;
- ``text`` under a single-byte ``encoding`` decodes it, then refuses it ``422`` for the NUL bytes
  in the gzip header. A coding with no NUL byte would be committed there as its bytes;
- ``binary`` commits the compressed bytes and answers ``202``; ``dicom`` refuses them ``422``,
  since they carry no DICOM magic.

The row as filed expected a ``202`` for single-byte text; the measurement below says otherwise for
gzip. A change to any of these is a decision someone has to make and document, never a drift.
Synthetic, PHI-free payloads only."""

from __future__ import annotations

import gzip
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ContentType
from messagefoundry.config.wiring import Http, build_inbound_connection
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
    cur = await store._db.execute("SELECT status, error FROM messages")
    return list(await cur.fetchall())


async def _post(
    store: MessageStore, http: Http, content_type: ContentType, body: bytes, **headers: str
) -> _Response:
    ic = build_inbound_connection("IB_HTTP", http, router="r", content_type=content_type)
    src = await _start_source(store, ic)
    try:
        return await _http(src.sockport, body=body, extra_headers=headers or None)
    finally:
        await src.stop()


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
    engine cannot decode: a permanent refusal, ``422``, recorded as one ``ERROR`` row. Nothing
    inflates the body first. The same body sent plain is accepted, so the refusal is the
    compression's and not the inbound's."""
    plain_resp = await _post(store, Http(port=0), content_type, plain.encode("utf-8"))
    assert plain_resp.status == 202
    resp = await _post(store, Http(port=0), content_type, _gzipped(plain), **_GZIP)
    assert resp.status == 422
    assert resp.json()["error"] == "message was not accepted"
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.RECEIVED.value, MessageStatus.ERROR.value]
    assert str(rows[1]["error"]).startswith("[refusal kind: permanent] decode error (utf-8)")


async def test_a_gzipped_body_on_a_single_byte_text_inbound_is_refused_for_its_nul_bytes(
    store: MessageStore,
) -> None:
    """Latin-1 maps every byte to a character, so the compressed bytes do decode. They are still
    refused ``422``, because a gzip header with no flags set carries NUL bytes and the engine
    refuses a NUL in a text body. That is a property of gzip, not a rule about compression: a coding
    whose bytes hold no NUL would be committed under this charset as its bytes."""
    compressed = _gzipped("synthetic text body")
    assert b"\x00" in compressed  # the premise: the stream itself holds a NUL
    resp = await _post(
        store, Http(port=0, encoding="latin-1"), ContentType.TEXT, compressed, **_GZIP
    )
    assert resp.status == 422
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.ERROR.value]
    assert str(rows[0]["error"]).startswith(f"[refusal kind: permanent] {NUL_REJECTED_REASON}")


async def test_a_gzipped_body_on_a_binary_inbound_is_committed_compressed(
    store: MessageStore,
) -> None:
    """A ``binary`` inbound carries its body as base64 of the bytes received (ADR 0028), so the
    committed message is the gzip stream itself, answered ``202``."""
    compressed = _gzipped("synthetic binary payload")
    resp = await _post(store, Http(port=0), ContentType.BINARY, compressed, **_GZIP)
    assert resp.status == 202
    msg = await store.get_message(resp.json()["message_id"])
    assert msg is not None
    assert msg["status"] == MessageStatus.RECEIVED.value
    assert binary.decode(msg["raw"]) == compressed


async def test_a_gzipped_body_on_a_dicom_inbound_is_refused_for_its_missing_magic(
    store: MessageStore,
) -> None:
    """``dicom`` is a binary type too, but it checks the body's magic bytes, which a gzip stream
    does not carry: refused ``422`` as a declared-type mismatch."""
    resp = await _post(store, Http(port=0), ContentType.DICOM, _gzipped("synthetic"), **_GZIP)
    assert resp.status == 422
    rows = await _rows(store)
    assert [r["status"] for r in rows] == [MessageStatus.ERROR.value]
    assert "does not match its declared content type" in str(rows[0]["error"])
