# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The dry run applies the live MLLP and TCP delivery checks (vault BACKLOG #2824).

A live MLLP or TCP send refuses a payload holding its frame's own start or end byte (ADR 0205 rule
1) or more than one ``MSH`` segment (ADR 0209), and dead-letters the row. ``dry_run``, which
``messagefoundry check`` and the Test Bench preview through, reported such a payload as delivered.
These tests pin that the preview now reports the refusal instead.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from messagefoundry.config.models import BatchConfig, ConnectorType, ContentType, Validation
from messagefoundry.config.wiring import (
    ConnectionSpec,
    EnvRef,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.parsing import Message, RawMessage
from messagefoundry.pipeline.dryrun import dry_run
from messagefoundry.store import MessageStatus

ADT_A01 = (
    "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260101\r"
    "PID|1||100^^^H^MR||DOE^JANE\r"
)

#: An MLLP end byte (FS, 0x1C) inside an OBX value: a live MLLP send would refuse this payload.
FS_PAYLOAD = ADT_A01 + "OBX|1|TX|||a\x1cb\r"

#: Two messages in one payload: a live MLLP or TCP send refuses it (ADR 0209).
TWO_MSH_PAYLOAD = ADT_A01 + ADT_A01.replace("MSG1", "MSG2")


def _registry(
    payload: str,
    *,
    out_type: ConnectorType = ConnectorType.MLLP,
    out_settings: dict[str, Any] | None = None,
    extra: tuple[str, ...] = (),
    batch: BatchConfig | None = None,
    content_type: ContentType = ContentType.HL7V2,
    simulate: bool = False,
) -> Registry:
    """One inbound of ``content_type`` (MLLP for HL7, FILE otherwise), one outbound ``out`` of
    ``out_type`` (a shadow outbound when ``simulate``), and a Handler sending ``payload`` there and
    ``ADT_A01`` to each name in ``extra`` (each a FILE outbound)."""
    reg = Registry()
    if content_type is ContentType.HL7V2:
        reg.add_inbound(
            InboundConnection(
                "in",
                ConnectionSpec(ConnectorType.MLLP, {"host": "0.0.0.0", "port": 2575}),
                router="r",
                validation=Validation(strict=False, hl7_version="2.5.1"),
            )
        )
    else:
        reg.add_inbound(
            InboundConnection(
                "in", ConnectionSpec(ConnectorType.FILE, {}), router="r", content_type=content_type
            )
        )
    settings = out_settings if out_settings is not None else {"host": "127.0.0.1", "port": 2600}
    reg.add_outbound(
        OutboundConnection(
            "out", ConnectionSpec(out_type, settings), batch=batch, simulate=simulate
        )
    )
    for name in extra:
        reg.add_outbound(
            OutboundConnection(name, ConnectionSpec(ConnectorType.FILE, {"directory": "./out"}))
        )

    def route(msg: Message | RawMessage) -> list[str]:
        return ["h"]

    def handle(msg: Message | RawMessage) -> list[Send]:
        return [Send("out", payload), *(Send(name, ADT_A01) for name in extra)]

    reg.add_router("r", route)
    reg.add_handler("h", handle)
    return reg


def test_mllp_frame_byte_is_refused_in_the_preview() -> None:
    result = dry_run(_registry(FS_PAYLOAD), ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "'out'" in result.error
    assert "MLLP" in result.error
    assert [(d.to, d.refused) for d in result.deliveries] == [("out", True)]


def test_more_than_one_msh_is_refused_on_mllp() -> None:
    result = dry_run(_registry(TWO_MSH_PAYLOAD), ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "more than one MSH" in result.error


def test_more_than_one_msh_is_refused_on_tcp() -> None:
    reg = _registry(
        TWO_MSH_PAYLOAD,
        out_type=ConnectorType.TCP,
        out_settings={"host": "127.0.0.1", "port": 2600, "framing": "stx_etx"},
    )
    result = dry_run(reg, ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "TCP" in result.error


def test_tcp_codec_comes_from_the_outbound_settings() -> None:
    """An STX (0x02) is a frame byte only under the stx_etx codec, so the check reads the
    outbound's own framing, as the live destination does."""
    payload = ADT_A01 + "OBX|1|TX|||a\x02b\r"
    stx = dry_run(
        _registry(
            payload,
            out_type=ConnectorType.TCP,
            out_settings={"host": "127.0.0.1", "port": 2600, "framing": "stx_etx"},
        ),
        ADT_A01,
    )
    assert stx.disposition is MessageStatus.ERROR
    mllp_framed = dry_run(
        _registry(
            payload,
            out_type=ConnectorType.TCP,
            out_settings={"host": "127.0.0.1", "port": 2600, "framing": "mllp"},
        ),
        ADT_A01,
    )
    assert mllp_framed.disposition is MessageStatus.RECEIVED
    assert [d.to for d in mllp_framed.deliveries] == ["out"]


def test_a_non_hl7_inbound_preview_reports_the_refusal() -> None:
    """The non-HL7 dry-run path previews a relayed body toward a TCP outbound the same way."""
    reg = _registry(
        '{"a": "x\x02y"}',
        out_type=ConnectorType.TCP,
        out_settings={"host": "127.0.0.1", "port": 2600, "framing": "stx_etx"},
        content_type=ContentType.JSON,
    )
    result = dry_run(reg, b'{"a": 1}')
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "'out'" in result.error
    assert [(d.to, d.refused) for d in result.deliveries] == [("out", True)]


def test_a_clean_payload_still_previews_as_delivered() -> None:
    result = dry_run(_registry(ADT_A01), ADT_A01)
    assert result.disposition is MessageStatus.RECEIVED
    assert result.error is None
    assert [d.to for d in result.deliveries] == ["out"]


def test_a_sibling_delivery_is_kept_beside_the_refusal() -> None:
    """Live, the refused row dead-letters while a sibling outbound still delivers, and the message
    ends ERROR; the preview lists the sibling and reports the refusal."""
    result = dry_run(_registry(FS_PAYLOAD, extra=("file_out",)), ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert [(d.to, d.refused) for d in result.deliveries] == [
        ("out", True),
        ("file_out", False),
    ]


def test_a_refused_delivery_keeps_its_payload_in_the_preview() -> None:
    """The refused delivery stays in the result, marked refused, so its transformed payload is
    still there for ``--show-phi`` to print, as it was before the frame check refused it."""
    result = dry_run(_registry(FS_PAYLOAD), ADT_A01)
    [refused] = result.deliveries
    assert refused.refused
    assert refused.payload == FS_PAYLOAD


def test_a_shadow_batch_is_not_refused_for_an_envelope_rewrite_it_never_does() -> None:
    """Live, a shadow (simulate) batch checks each member with no rewrite and never rewrites the
    envelope, so a payload only the rewrite refuses is PROCESSED there; the preview agrees. A
    batch is shadow when its own ``simulate`` is set or the service's
    ``[shadow].simulate_all_egress`` is, as live resolves it. The same outbound out of shadow
    rewrites the envelope and refuses it."""
    settings = {"host": "127.0.0.1", "port": 2600, "encoding_characters": "#^~\\&"}
    payload = ADT_A01 + "Z#1|x\r"  # a segment id holding the target field separator
    batch = BatchConfig(max_count=10, max_wait_ms=100)
    shadow = dry_run(_registry(payload, out_settings=settings, batch=batch, simulate=True), ADT_A01)
    assert shadow.disposition is MessageStatus.RECEIVED
    assert shadow.error is None
    shadow_all = dry_run(
        _registry(payload, out_settings=settings, batch=batch), ADT_A01, simulate_all_egress=True
    )
    assert shadow_all.disposition is MessageStatus.RECEIVED
    assert shadow_all.error is None
    live = dry_run(_registry(payload, out_settings=settings, batch=batch), ADT_A01)
    assert live.disposition is MessageStatus.ERROR
    assert live.error is not None
    assert "encoding-character override" in live.error


def test_a_non_framing_outbound_is_not_checked() -> None:
    result = dry_run(
        _registry(FS_PAYLOAD, out_type=ConnectorType.FILE, out_settings={"directory": "./out"}),
        ADT_A01,
    )
    assert result.disposition is MessageStatus.RECEIVED


def test_the_refusal_text_quotes_no_content() -> None:
    result = dry_run(_registry(FS_PAYLOAD), ADT_A01)
    assert result.error is not None
    assert "DOE" not in result.error
    assert "JANE" not in result.error


def test_mllp_encoding_character_rewrite_refusal_is_reported() -> None:
    """A live MLLP send applies its delimiter rewrite before the frame check, and refuses a
    payload the rewrite cannot carry; the preview does the same."""
    reg = _registry(
        "not an HL7 message at all",
        out_settings={"host": "127.0.0.1", "port": 2600, "encoding_characters": "|^~\\&"},
    )
    result = dry_run(reg, ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "encoding-character override" in result.error


def test_a_batched_mllp_outbound_checks_the_member_and_the_envelope_rewrite() -> None:
    """Live, a batch member is checked as it sits in the envelope, with no rewrite, and the send
    then rewrites the whole envelope, so both the frame byte and the rewrite refusal apply."""
    settings = {"host": "127.0.0.1", "port": 2600, "encoding_characters": "|^~\\&"}
    batch = BatchConfig(max_count=10, max_wait_ms=100)
    rewrite = dry_run(
        _registry("not an HL7 message at all", out_settings=settings, batch=batch), ADT_A01
    )
    assert rewrite.disposition is MessageStatus.ERROR
    assert rewrite.error is not None
    assert "encoding-character override" in rewrite.error
    framed = _registry(FS_PAYLOAD, out_settings=settings, batch=batch)
    assert dry_run(framed, ADT_A01).disposition is MessageStatus.ERROR
    clean = _registry(ADT_A01, out_settings=settings, batch=batch)
    assert dry_run(clean, ADT_A01).disposition is MessageStatus.RECEIVED


def test_a_setting_the_constructor_refuses_skips_the_check() -> None:
    """A malformed framing setting fails ``check``'s connector build; the preview does not report
    it as a delivery refusal."""
    reg = _registry(
        FS_PAYLOAD,
        out_settings={"host": "127.0.0.1", "port": 2600, "encoding_characters": "^~"},
    )
    assert dry_run(reg, ADT_A01).disposition is MessageStatus.RECEIVED


def test_an_env_reference_on_a_framing_setting_skips_the_check() -> None:
    """A pure preview has no environment values, so a framing setting that is an env() reference
    leaves the codec unknown, and the preview does not guess it."""
    reg = _registry(
        FS_PAYLOAD,
        out_type=ConnectorType.TCP,
        out_settings={"host": "127.0.0.1", "port": 2600, "framing": EnvRef("TCP_FRAMING")},
    )
    result = dry_run(reg, ADT_A01)
    assert result.disposition is MessageStatus.RECEIVED


def test_an_env_reference_still_leaves_the_more_than_one_msh_refusal() -> None:
    """That refusal reads no setting, so an env()-set charset does not skip it."""
    reg = _registry(
        TWO_MSH_PAYLOAD,
        out_settings={"host": "127.0.0.1", "port": 2600, "encoding": EnvRef("OUT_CHARSET")},
    )
    result = dry_run(reg, ADT_A01)
    assert result.disposition is MessageStatus.ERROR
    assert result.error is not None
    assert "more than one MSH" in result.error


def test_an_unexpected_frame_check_fault_falls_back_to_no_check(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """An exception the frame check does not expect leaves the delivery as main previewed it,
    unchecked, and logs a WARNING naming its type, rather than escaping ``dry_run`` and ending a
    ``check`` run."""
    import messagefoundry.transports.mllp as mllp_mod

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("frame helper fault DOE")

    monkeypatch.setattr(mllp_mod, "check_mllp_frame", _boom)
    with caplog.at_level(logging.WARNING, logger="messagefoundry"):
        result = dry_run(_registry(FS_PAYLOAD), ADT_A01)
    assert result.disposition is MessageStatus.RECEIVED
    assert result.error is None
    assert [(d.to, d.refused) for d in result.deliveries] == [("out", False)]
    assert "RuntimeError" in caplog.text
    assert "DOE" not in caplog.text


def test_a_frame_helper_import_fault_falls_back_to_no_check(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The frame helpers are imported lazily; an import that fails falls back the same way."""
    import sys

    monkeypatch.setitem(sys.modules, "messagefoundry.transports.tcp", None)
    with caplog.at_level(logging.WARNING, logger="messagefoundry"):
        result = dry_run(_registry(FS_PAYLOAD), ADT_A01)
    assert result.disposition is MessageStatus.RECEIVED
    assert [(d.to, d.refused) for d in result.deliveries] == [("out", False)]
    assert "ModuleNotFoundError" in caplog.text


def test_an_unusable_encoding_in_an_unvalidated_registry_does_not_raise() -> None:
    """A hand-built registry skips the load-time charset check; the preview still returns."""
    reg = _registry(
        FS_PAYLOAD, out_settings={"host": "127.0.0.1", "port": 2600, "encoding": "x-no"}
    )
    assert dry_run(reg, ADT_A01).disposition is MessageStatus.RECEIVED
