# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The inbound HTTP listener decodes no ``Content-Encoding`` (BACKLOG #5660).

This is intended behaviour, and ``docs/CONNECTIONS.md`` states it in the HTTP listener section. A
partner that gzips its POST body gets that body handled exactly as sent: the listener neither reads
nor refuses the ``Content-Encoding`` header, so what happens next is decided by the inbound's
``content_type`` alone. Every text and structured type refuses the body at ingress with ``422`` and
one ``ERROR`` row: the compressed bytes are not UTF-8, and even under a single-byte charset that
maps every byte, the gzip header's NUL bytes are refused. A binary type commits the compressed bytes
as they are and answers ``202``. The row as filed expected a ``202`` for single-byte text too; the
measurement below says otherwise. These tests pin each outcome, so a change to any of them is a
decision someone has to make and document, never a drift. Synthetic, PHI-free payloads only."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from messagefoundry.config.models import ContentType
from messagefoundry.config.wiring import Http, build_inbound_connection
from messagefoundry.parsing import binary
from messagefoundry.store.store import MessageStatus, MessageStore
from tests.test_inbound_http_source import _http, _start_source

_GZIP = {"Content-Encoding": "gzip"}


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "http-encoding.db")
    yield s
    await s.close()


def _gzipped(text: str) -> bytes:
    # mtime=0 so the bytes are the same on every run.
    return gzip.compress(text.encode("utf-8"), mtime=0)


async def _statuses(store: MessageStore) -> list[str]:
    cur = await store._db.execute("SELECT status FROM messages")
    return [row["status"] for row in await cur.fetchall()]


@pytest.mark.parametrize(
    ("content_type", "plain"),
    [
        pytest.param(
            ContentType.HL7V2, "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r", id="hl7v2"
        ),
        pytest.param(ContentType.JSON, '{"kind": "order"}', id="json"),
        pytest.param(ContentType.XML, "<order kind='synthetic'/>", id="xml"),
        pytest.param(ContentType.TEXT, "synthetic text body", id="text-utf8"),
    ],
)
async def test_a_gzipped_body_is_refused_422_where_its_bytes_do_not_decode(
    store: MessageStore, content_type: ContentType, plain: str
) -> None:
    """The compressed bytes are not valid UTF-8, so the receipt handler refuses them as a body the
    engine cannot decode: a permanent refusal, ``422``, recorded as one ``ERROR`` row. Nothing
    inflates the body first."""
    ic = build_inbound_connection("IB_HTTP", Http(port=0), router="r", content_type=content_type)
    src = await _start_source(store, ic)
    try:
        resp = await _http(src.sockport, body=_gzipped(plain), extra_headers=_GZIP)
    finally:
        await src.stop()
    assert resp.status == 422
    assert resp.json()["error"] == "message was not accepted"
    assert await _statuses(store) == [MessageStatus.ERROR.value]


async def test_a_gzipped_body_on_a_binary_inbound_is_committed_compressed(
    store: MessageStore,
) -> None:
    """A binary inbound carries its body as base64 of the bytes received (ADR 0028), so the
    committed message is the gzip stream itself, answered ``202``. A Handler that wants the plain
    payload inflates it."""
    compressed = _gzipped("synthetic binary payload")
    ic = build_inbound_connection(
        "IB_HTTP", Http(port=0), router="r", content_type=ContentType.BINARY
    )
    src = await _start_source(store, ic)
    try:
        resp = await _http(src.sockport, body=compressed, extra_headers=_GZIP)
    finally:
        await src.stop()
    assert resp.status == 202
    msg = await store.get_message(resp.json()["message_id"])
    assert msg is not None
    assert msg["status"] == MessageStatus.RECEIVED.value
    assert binary.decode(msg["raw"]) == compressed


async def test_a_gzipped_body_on_a_single_byte_text_inbound_is_refused_for_its_nul_bytes(
    store: MessageStore,
) -> None:
    """Latin-1 maps every byte to a character, so the compressed bytes do decode. They are still
    refused ``422``: a gzip header with no flags set carries NUL bytes, and the engine refuses a NUL
    in a text body. A single-byte charset therefore does not let a compressed body through either."""
    compressed = _gzipped("synthetic text body")
    assert b"\x00" in compressed  # the premise: the stream itself holds a NUL
    ic = build_inbound_connection(
        "IB_HTTP", Http(port=0), router="r", content_type=ContentType.TEXT
    )
    ic.spec.settings["encoding"] = "latin-1"  # as the codec tests set it, past the factory
    src = await _start_source(store, ic)
    try:
        resp = await _http(src.sockport, body=compressed, extra_headers=_GZIP)
    finally:
        await src.stop()
    assert resp.status == 422
    assert await _statuses(store) == [MessageStatus.ERROR.value]
