# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""An operator resubmission meets the ingress guards a sender would meet (BACKLOG #1911).

``POST /uploads/{file_id}/resend`` puts one message from an uploaded file onto a chosen inbound's
ingress stage, and ``POST /messages/{id}/edit-resend`` re-ingresses an edited body on the origin's
channel. Neither passed through the inbound's listener, so neither met its size ceiling (the engine
16 MiB default, or the inbound's own ``max_message_bytes``) or its declared-type sniff. Each test below
drives one guard and was red on the code before this change: the resubmission was committed.

The strict section at the end came later. PR 1490 left strict ``hl7apy`` validation unmirrored, so a
``validation.strict`` inbound's resend admitted a body its listener would NAK (``AR`` since BACKLOG
#5078, ``AE`` before); each refusing test
there was red before the follow-up, and its conformant control was green.

The refusal is a 4xx plus an audit row, and nothing is committed. That keeps count-and-log whole: no
body is accepted and then dropped, because none is accepted.
"""

from __future__ import annotations

import dataclasses
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from messagefoundry.auth import Role
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import ConnectorType, ContentType, Validation
from messagefoundry.config.settings import AuthSettings, EgressSettings, StoreSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.parsing.binary import encode as carry
from messagefoundry.parsing.peek import DEFAULT_MAX_MESSAGE_BYTES
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.ingress_guards import (
    IngressGuardError,
    admit_resubmission,
    admit_resubmitted_body,
)
from messagefoundry.store.base import Row
from messagefoundry.store.store import MessageStore, Stage
from tests._admin_account import create_local_user_chosen
from tests._bound_proof import reproving_transport

PW = "Correct-Horse-Battery-Staple-9"


ADT = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN123^^^H^MR||DOE^JANE\r"
EDITED = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||200^^^H^MR||DOE^JOHN\r"
TRANSFORMED = "MSH|^~\\&|MEFOR|RF|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rZXF|sent\r"
#: A unique marker inside a refused body. It must reach neither the 4xx detail nor any audit row.
PHI_MARKER = "MRN7777SECRET"


def _inbound(
    tmp_path: Path,
    *,
    content_type: ContentType = ContentType.HL7V2,
    max_message_bytes: int | None = None,
    strict: bool = False,
) -> InboundConnection:
    (tmp_path / "in").mkdir(exist_ok=True)
    return InboundConnection(
        "in1",
        ConnectionSpec(
            ConnectorType.FILE,
            {"directory": str(tmp_path / "in"), "pattern": "*.hl7", "poll_seconds": 0.05},
        ),
        router="r",
        content_type=content_type,
        max_message_bytes=max_message_bytes,
        validation=Validation(strict=strict, hl7_version="2.5.1" if strict else None),
    )


def _registry(tmp_path: Path, ic: InboundConnection) -> Registry:
    for d in ("o1", "o2"):
        (tmp_path / d).mkdir(exist_ok=True)
    reg = Registry()
    reg.add_inbound(ic)
    reg.add_outbound(
        OutboundConnection(
            "OB1", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path / "o1")})
        )
    )
    reg.add_outbound(
        OutboundConnection(
            "OB2", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path / "o2")})
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: Send("OB1", m))
    return reg


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = await Engine.create(
        tmp_path / "guards.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        yield e
    finally:
        await e.stop()


async def _operator(engine: Engine) -> AuthService:
    # The shipped default: the action-bound proof is on, and reproving_transport re-proves for it
    # as a JSON client does (vault BACKLOG #3241). tests/test_bound_step_up_injection.py
    # pins the gate itself.
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    uid = await create_local_user_chosen(
        service,
        username="op",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="test",
    )
    user = await service.store.get_user(uid)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid,
        password_hash=user.password_hash,
        must_change_password=False,
        password_generated=False,
        audits=(),  # a test's direct store write, not an audited flow: no row, as on main
    )
    await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
    return service


async def _login(c: httpx.AsyncClient) -> dict[str, str]:
    r = await c.post("/auth/login", json={"username": "op", "password": PW, "provider": "local"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


async def _message_count(engine: Engine, channel: str) -> int:
    return len(
        await engine.store.list_messages(channel_id=channel, limit=1000, allowed_channels=None)
    )


async def _actions(engine: Engine, action: str) -> list[Row]:
    return [a for a in await engine.store.list_audit() if a["action"] == action]


async def _upload_then_resend(
    engine: Engine,
    tmp_path: Path,
    body: str,
    *,
    max_upload_bytes: int = 1_000_000,
) -> httpx.Response:
    """Upload ``body`` as a one-message ``.hl7`` file and resend message 0 into ``in1``."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    await engine.start()
    service = await _operator(engine)
    settings = StoreSettings(
        uploads_dir=str(tmp_path / "uploads"), max_upload_bytes=max_upload_bytes
    )
    app = create_app(engine, auth=service, store_settings=settings)
    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app), base_url="http://t"
    ) as c:
        h = await _login(c)
        up = await c.post("/uploads", files={"file": ("m.hl7", body, "text/plain")}, headers=h)
        assert up.status_code == 200, up.text
        fid = up.json()["file_id"]
        return await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "in1"}, headers=h)


# --- /uploads/{file_id}/resend ----------------------------------------------------------------------


async def test_upload_resend_over_the_engine_ceiling_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    # The headline case: [store].max_upload_bytes defaults to 25 MiB, above the 16 MiB ingress ceiling,
    # so one upload could carry a single message no listener would take.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    big = f"MSH|^~\\&|S|F|R|RF|20260101||ORU^R01|BIG|P|2.5.1\rOBX|1|TX|||{'A' * DEFAULT_MAX_MESSAGE_BYTES}\r"
    r = await _upload_then_resend(engine, tmp_path, big, max_upload_bytes=20 * 1024 * 1024)
    assert r.status_code == 413, r.text
    assert await _message_count(engine, "in1") == 0  # nothing committed
    rejected = await _actions(engine, "upload.resend_reject")
    assert len(rejected) == 1 and "exceeds max size" in str(rejected[0]["detail"])
    assert not await _actions(engine, "upload.resend")


async def test_upload_resend_over_the_inbounds_own_ceiling_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    # An inbound configured BELOW the default must hold that line too.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, max_message_bytes=len(ADT) - 1)))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 413, r.text
    assert await _message_count(engine, "in1") == 0


async def test_upload_resend_to_an_inbound_of_another_declared_type_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    # An HL7 message injected into a JSON inbound: the listener's sniff would dead-letter it.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, content_type=ContentType.JSON)))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 415, r.text
    assert "'json'" in r.json()["detail"]
    assert await _message_count(engine, "in1") == 0
    assert len(await _actions(engine, "upload.resend_reject")) == 1


async def test_upload_resend_that_fits_is_still_injected(engine: Engine, tmp_path: Path) -> None:
    # The control: the same route and inbound shape admit a body that fits, so a red above is the guard.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, max_message_bytes=len(ADT))))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 200, r.text
    assert await _message_count(engine, "in1") == 1


# --- /messages/{id}/edit-resend ---------------------------------------------------------------------


async def _edit_resend(
    engine: Engine, payload: dict[str, object], *, origin_channel: str = "in1"
) -> tuple[str, httpx.Response]:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    await engine.start()
    mid = await engine.store.enqueue_message(
        channel_id=origin_channel, raw=ADT, deliveries=[("OB1", TRANSFORMED)], source_type="file"
    )
    app = create_app(engine, allow_no_auth=True)
    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app), base_url="http://t"
    ) as c:
        return mid, await c.post(f"/messages/{mid}/edit-resend", json=payload)


async def _assert_nothing_committed(engine: Engine, mid: str, r: httpx.Response) -> None:
    assert PHI_MARKER not in r.text
    assert await _message_count(engine, "in1") == 1  # only the origin; no correlated child
    orig = await engine.store.get_message(mid)
    assert orig is not None and orig["raw"] == ADT
    assert not await _actions(engine, "message_edit_resend")
    rejected = await _actions(engine, "message_edit_resend_reject")
    assert len(rejected) == 1
    assert PHI_MARKER not in str(rejected[0]["detail"])


async def test_edit_resend_reroute_of_a_mistyped_body_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    mid, r = await _edit_resend(
        engine, {"raw": f"not an HL7 message {PHI_MARKER}", "idempotency_key": "k1"}
    )
    # Peek.parse is the HL7 inbound's type check, as it is the listener's, so this is a parse refusal.
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)


async def test_edit_resend_reroute_with_no_inbound_to_guard_with_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    # An origin inbound this engine does not hold (removed, or owned by another engine shard) has no
    # declared type or ceiling to check against, so the re-route fails closed instead of open.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    mid, r = await _edit_resend(
        engine,
        {"raw": f"not an HL7 message {PHI_MARKER}", "idempotency_key": "k1"},
        origin_channel="IB_ELSEWHERE",
    )
    assert r.status_code == 409, r.text
    assert PHI_MARKER not in r.text
    assert await _message_count(engine, "IB_ELSEWHERE") == 1  # only the origin
    assert not await _actions(engine, "message_edit_resend")
    orig = await engine.store.get_message(mid)
    assert orig is not None and orig["raw"] == ADT


async def test_edit_resend_reroute_over_the_inbounds_ceiling_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, max_message_bytes=len(EDITED))))
    mid, r = await _edit_resend(
        engine, {"raw": EDITED + f"NTE|1||{PHI_MARKER}\r", "idempotency_key": "k1"}
    )
    assert r.status_code == 413, r.text
    await _assert_nothing_committed(engine, mid, r)


async def test_edit_resend_reroute_with_a_nul_is_refused(engine: Engine, tmp_path: Path) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    mid, r = await _edit_resend(
        engine, {"raw": EDITED + f"NTE|1||{PHI_MARKER}\x00\r", "idempotency_key": "k1"}
    )
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)


async def test_edit_resend_direct_with_a_nul_is_refused(engine: Engine, tmp_path: Path) -> None:
    # The direct path writes an OUTBOUND row, so there is no inbound type to sniff against; the
    # engine-wide guards (NUL, the 16 MiB default) still hold.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    mid, r = await _edit_resend(
        engine,
        {"raw": EDITED + f"NTE|1||{PHI_MARKER}\x00\r", "idempotency_key": "k1", "to": "OB2"},
    )
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)
    # The direct path's own artifact is an outbound row to OB2; the in1 count cannot see it.
    store = engine.store
    assert isinstance(store, MessageStore)  # the pooled read below is SQLite-specific
    async with store._read() as db:
        cur = await db.execute(
            "SELECT COUNT(*) FROM queue WHERE stage=? AND destination_name=?",
            (Stage.OUTBOUND.value, "OB2"),
        )
        row = await cur.fetchone()
    assert row is not None and row[0] == 0


async def test_edit_resend_direct_past_the_header_form_limit_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    # BACKLOG #5972: an HL7 body on the direct path meets the listeners' document-marker check, so
    # one whose later headers escape the handle marker in more ways than are looked for answers
    # 422 rather than being committed and dead-lettered at the re-attach.
    from messagefoundry.parsing.binary import _LATER_HEADER_FORMS_LIMIT

    headers = "".join(
        f"BHS|:~{chr(0x4E00 + index)}&|A\r" for index in range(_LATER_HEADER_FORMS_LIMIT + 1)
    )
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    mid, r = await _edit_resend(
        engine,
        {"raw": EDITED + f"NTE|1||{PHI_MARKER}\r" + headers, "idempotency_key": "k1", "to": "OB2"},
    )
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)


async def test_upload_resend_into_a_binary_inbound_commits_carriage(
    engine: Engine, tmp_path: Path
) -> None:
    # The listener commits a binary inbound's body as mfb64:v1: carriage; so must the resend.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, content_type=ContentType.BINARY)))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 200, r.text
    row = await engine.store.get_message(r.json()["message_id"])
    assert row is not None and row["raw"].startswith("mfb64:v1:")


async def test_edit_resend_reroute_that_fits_is_still_resubmitted(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, max_message_bytes=len(EDITED))))
    _mid, r = await _edit_resend(engine, {"raw": EDITED, "idempotency_key": "k1"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "resubmitted"


# --- the pure guard ---------------------------------------------------------------------------------


def _ic(content_type: ContentType, max_message_bytes: int | None = None) -> InboundConnection:
    return InboundConnection(
        "in1",
        ConnectionSpec(ConnectorType.MLLP, {"host": "0.0.0.0", "port": 2575}),
        router="r",
        content_type=content_type,
        max_message_bytes=max_message_bytes,
    )


def test_guard_applies_the_hl7_ceiling_per_connection() -> None:
    admit_resubmitted_body(ADT, _ic(ContentType.HL7V2, max_message_bytes=len(ADT)))
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT, _ic(ContentType.HL7V2, max_message_bytes=len(ADT) - 1))
    assert exc.value.phase == "size"


def test_guard_direct_path_refuses_a_body_the_parser_faults_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5972: on the edit-resend direct path (no inbound) a body the re-attach's gate opens
    # on, which the parser faults on, is refused rather than admitted unchecked: the re-attach
    # re-raises such a fault too. A short body the parser refuses as not HL7 is still left to the
    # outbound.
    from messagefoundry.parsing import _builtin_hl7
    from messagefoundry.parsing.binary import DOC_REF_MARKER

    not_hl7 = "not hl7 " + DOC_REF_MARKER
    assert admit_resubmitted_body(not_hl7, None) == not_hl7
    body = EDITED + f"NTE|1||{DOC_REF_MARKER}x\r"

    def _fault(text: str) -> None:
        raise RuntimeError("stand-in parser fault")

    monkeypatch.setattr(_builtin_hl7, "parse", _fault)
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(body, None)
    assert exc.value.phase == "parse"
    assert (
        exc.value.reason == "parse error: HL7PeekError: could not parse HL7 message (RuntimeError)"
    )
    assert exc.value.__cause__ is None and exc.value.__context__ is None
    # A body the gate does not open on never reaches the parser.
    assert admit_resubmitted_body(EDITED, None) == EDITED


def test_guard_direct_path_judges_the_form_limit_on_the_reattach_parse() -> None:
    # BACKLOG #5972: Peek.parse refuses an FHS-led batch, but the delivery re-attach parses it and
    # refuses it for its form count, so the direct path judges the limit on that parse rather than
    # admitting the body to dead-letter.
    from messagefoundry.parsing.binary import _LATER_HEADER_FORMS_LIMIT, DOC_REF_MARKER
    from messagefoundry.parsing.peek import HL7PeekError, Peek
    from messagefoundry.pipeline.ingress_guards import HEADER_FORMS_REFUSED_REASON

    headers = "".join(
        f"BHS|:~{chr(0x4E00 + index)}&|A\r" for index in range(_LATER_HEADER_FORMS_LIMIT + 1)
    )
    note = f"NTE|1||{DOC_REF_MARKER}x\r"
    body = "FHS|^~\\&|APP|FAC\r" + headers + EDITED + note
    with pytest.raises(HL7PeekError):
        Peek.parse(body)  # control: the listeners' parse refuses this shape
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(body, None)
    assert exc.value.phase == "ingest"
    assert exc.value.reason == HEADER_FORMS_REFUSED_REASON
    # Control: within the limit the same shape is still left to the outbound.
    within = body.replace(headers, "BHS|:~X&|A\r")
    assert admit_resubmitted_body(within, None) == within


def test_guard_direct_path_refuses_the_marker_in_an_fhs_or_bhs_led_body() -> None:
    # BACKLOG #5972: Peek.parse refuses a body led by FHS or BHS, but the delivery re-attach parses
    # it and dead-letters one holding the marker under a header it refuses, so the direct path runs
    # the listeners' whole marker check on that parse rather than committing the body. The same
    # body led by MSH is refused at ingest too.
    from messagefoundry.parsing.peek import HL7PeekError, Peek
    from messagefoundry.pipeline.ingress_guards import DOC_REF_MARKER_REFUSED_REASON

    tail = "MSH|^~\\/|A|B\rNTE|1||mfdoc:v1:ref:x\r"
    with pytest.raises(IngressGuardError) as msh_led:
        admit_resubmitted_body(tail, None)
    assert msh_led.value.phase == "ingest"
    assert msh_led.value.reason == DOC_REF_MARKER_REFUSED_REASON
    for lead in ("FHS", "BHS"):
        body = f"{lead}|^~\\/|APP\r" + tail
        with pytest.raises(HL7PeekError):
            Peek.parse(body)  # control: the listeners' parse refuses this shape
        with pytest.raises(IngressGuardError) as exc:
            admit_resubmitted_body(body, None)
        assert exc.value.phase == "ingest"
        assert exc.value.reason == msh_led.value.reason


def test_guard_direct_path_refuses_a_body_past_the_segment_cap_unparsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5972: Message.parse has no segment cap, so a body Peek.parse refuses past its cap is
    # refused on the direct path before that parse, rather than parsed whole on the request.
    from messagefoundry.parsing.binary import DOC_REF_MARKER
    from messagefoundry.parsing.message import Message
    from messagefoundry.parsing.peek import DEFAULT_MAX_SEGMENTS

    calls: list[str] = []
    real_parse = Message.parse

    def _counted(raw: str) -> Message:
        calls.append(raw)
        return real_parse(raw)

    monkeypatch.setattr(Message, "parse", staticmethod(_counted))
    note = f"NTE|1||{DOC_REF_MARKER}x\r"
    head = "FHS|^~\\&|APP|FAC\r" + EDITED + note
    # Peek.parse counts the text after the last segment terminator as one more segment.
    at_cap = head + "ZZZ|1\r" * (DEFAULT_MAX_SEGMENTS - head.count("\r") - 1)
    over = at_cap + "ZZZ|1\r"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(over, None)
    # The size phase, as the re-route answers an over-cap body.
    assert exc.value.phase == "size"
    assert exc.value.reason == (
        f"message exceeds max segments ({DEFAULT_MAX_SEGMENTS + 1} > {DEFAULT_MAX_SEGMENTS})"
    )
    assert exc.value.__cause__ is None and exc.value.__context__ is None
    assert calls == []
    # Control: the same batch at the cap still reaches the re-attach's parse and is admitted.
    assert admit_resubmitted_body(at_cap, None) == at_cap
    assert calls == [at_cap]


def test_guard_direct_path_gives_the_listeners_reason_on_a_body_they_parse() -> None:
    # BACKLOG #5972: a body Peek.parse accepts meets the listeners' check whole and in its order,
    # so one holding the marker under a colliding header and past the form limit is refused for
    # the marker, as the listeners and the re-route refuse it, not for its form count.
    from messagefoundry.parsing.binary import _LATER_HEADER_FORMS_LIMIT, DOC_REF_MARKER
    from messagefoundry.pipeline.ingress_guards import COLLIDING_DOC_REF_MARKER_REFUSED_REASON

    headers = "".join(
        f"BHS|:~{chr(0x4E00 + index)}&|A\r" for index in range(_LATER_HEADER_FORMS_LIMIT + 1)
    )
    body = (
        "MSH|~|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r" + f"NTE|1||{DOC_REF_MARKER}x\r" + headers
    )
    with pytest.raises(IngressGuardError) as direct:
        admit_resubmitted_body(body, None)
    with pytest.raises(IngressGuardError) as routed:
        admit_resubmitted_body(body, _ic(ContentType.HL7V2))
    assert direct.value.phase == routed.value.phase == "ingest"
    assert direct.value.reason == routed.value.reason == COLLIDING_DOC_REF_MARKER_REFUSED_REASON


def test_guard_sniffs_the_declared_type() -> None:
    admit_resubmitted_body('{"a": 1}', _ic(ContentType.JSON))
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT, _ic(ContentType.JSON))
    assert exc.value.phase == "type"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body('{"a": 1}', _ic(ContentType.HL7V2))
    assert exc.value.phase == "parse"  # an HL7 inbound's type check is Peek.parse, not the sniff


def test_guard_sniffs_a_binary_inbound_on_its_bytes() -> None:
    dicom = b"\x00" * 128 + b"DICM" + b"\x02\x00"
    admit_resubmitted_body(carry(dicom), _ic(ContentType.DICOM))
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT, _ic(ContentType.DICOM))
    assert exc.value.phase == "type"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body("mfb64:v1:not base64!", _ic(ContentType.BINARY))
    assert exc.value.phase == "decode"


def test_guard_refuses_text_the_declared_charset_cannot_hold() -> None:
    ic = InboundConnection(
        "in1",
        ConnectionSpec(ConnectorType.MLLP, {"host": "0.0.0.0", "port": 2575, "encoding": "ascii"}),
        router="r",
    )
    admit_resubmitted_body(ADT, ic)
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT.replace("JANE", "JOSÉ"), ic)
    assert exc.value.phase == "decode"
    # The reason names a position, never the character, because it is returned and audited.
    assert "É" not in exc.value.reason and "\\xc9" not in exc.value.reason


def test_guard_without_an_inbound_keeps_the_engine_wide_rules() -> None:
    admit_resubmitted_body("anything at all", None)
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body("a\x00b", None)
    assert exc.value.phase == "decode"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body("A" * (DEFAULT_MAX_MESSAGE_BYTES + 1), None)
    assert exc.value.phase == "size"


def test_guard_applies_the_hl7_segment_cap_peek_parse_applies() -> None:
    from messagefoundry.parsing.peek import DEFAULT_MAX_SEGMENTS

    too_many = ADT + "NTE|1\r" * DEFAULT_MAX_SEGMENTS
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(too_many, _ic(ContentType.HL7V2))
    assert exc.value.phase == "size" and "max segments" in exc.value.reason


@pytest.mark.parametrize(
    "body",
    [
        "FHS|^~\\&|S\r" + ADT,  # a batch header the sniff admits and Peek.parse refuses
        "﻿" + ADT,  # a BOM the sniff strips and Peek.parse does not
        "MSH",  # a bare segment id
    ],
)
def test_guard_refuses_what_peek_parse_refuses_and_the_sniff_admits(body: str) -> None:
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(body, _ic(ContentType.HL7V2))
    assert exc.value.phase == "parse"


@pytest.mark.parametrize("lead", ["\xa0", "\x1c", "\x85"])
def test_guard_admits_what_peek_parse_admits_and_the_sniff_refuses(lead: str) -> None:
    # Peek.parse strips leading whitespace with str.lstrip(); the byte sniff does not. The listener
    # never applies the sniff to HL7, so a body it accepts must stay resendable.
    admit_resubmitted_body(lead + ADT, _ic(ContentType.HL7V2))


def test_guard_refuses_the_document_marker_the_listeners_refuse() -> None:
    # BACKLOG #5099: both listeners refuse a body holding the handle marker under a base64
    # delimiter before the ACK, so a resend of it is refused too, rather than left to delivery.
    from messagefoundry.parsing.binary import DOC_REF_MARKER
    from messagefoundry.pipeline.ingress_guards import DOC_REF_MARKER_REFUSED_REASON
    from tests.test_sender_document_handle import _copy_in_nte_component

    body = _copy_in_nte_component("|", "^~\\/", DOC_REF_MARKER + "x")
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(body, _ic(ContentType.HL7V2))
    assert exc.value.phase == "ingest"
    assert exc.value.reason == DOC_REF_MARKER_REFUSED_REASON
    # Controls: the same body without the marker, and the marker under ordinary delimiters, which
    # the listeners' check does not refuse, are both admitted.
    admit_resubmitted_body(_copy_in_nte_component("|", "^~\\/", "SYNTH"), _ic(ContentType.HL7V2))
    admit_resubmitted_body(
        _copy_in_nte_component("|", "^~\\&", DOC_REF_MARKER + "x"), _ic(ContentType.HL7V2)
    )


async def test_admission_refuses_the_document_marker() -> None:
    from messagefoundry.parsing.binary import DOC_REF_MARKER
    from tests.test_sender_document_handle import _copy_in_nte_component

    body = _copy_in_nte_component("|", "^~\\/", DOC_REF_MARKER + "x")
    with pytest.raises(IngressGuardError) as exc:
        await admit_resubmission(body, _ic(ContentType.HL7V2))
    assert exc.value.phase == "ingest"


def test_guard_answers_a_fault_in_the_parse_as_a_parse_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.pipeline import ingress_guards

    class _FaultingPeek:
        @staticmethod
        def parse(_text: str, **_kwargs: object) -> object:
            raise LookupError("synthetic")

    monkeypatch.setattr(ingress_guards, "Peek", _FaultingPeek)
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT, _ic(ContentType.HL7V2))
    assert exc.value.phase == "parse"
    assert exc.value.reason == "parse error: peek read failed (LookupError)"
    assert exc.value.__cause__ is None and exc.value.__context__ is None
    # The direct path (no inbound) answers the same fault the same way, for a body the gate opens on.
    from messagefoundry.parsing.binary import DOC_REF_MARKER

    with pytest.raises(IngressGuardError) as direct:
        admit_resubmitted_body(ADT + f"NTE|1||{DOC_REF_MARKER}x\r", None)
    assert direct.value.phase == "parse"
    assert direct.value.reason == "parse error: peek read failed (LookupError)"
    assert direct.value.__cause__ is None and direct.value.__context__ is None


def test_guard_answers_a_fault_in_the_marker_read_as_an_ingest_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The marker check runs after the parse, at the ingest phase, and a fault in its header read
    # refuses the body there, as the direct path does (BACKLOG #5972).
    from messagefoundry.pipeline import ingress_guards

    def faulting(_peek: object, _text: str) -> str | None:
        raise IndexError("synthetic")

    monkeypatch.setattr(ingress_guards, "doc_ref_marker_refusal", faulting)
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(ADT, _ic(ContentType.HL7V2))
    assert exc.value.phase == "ingest"
    # The fault's type is recorded, and nothing of its message (#5972).
    assert exc.value.reason == f"{ingress_guards._MARKER_CHECK_FAULT_REASON} (IndexError)"
    assert exc.value.__cause__ is None and exc.value.__context__ is None


def test_guard_direct_path_records_the_type_of_a_marker_read_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # BACKLOG #5972: on the direct path a fault in the marker check over the re-attach's own parse
    # is an ingest refusal naming the fault's type alone.
    from messagefoundry.parsing.binary import DOC_REF_MARKER
    from messagefoundry.pipeline import ingress_guards

    def faulting(_message: object, _text: str) -> str | None:
        raise IndexError("synthetic")

    monkeypatch.setattr(ingress_guards, "_message_marker_refusal", faulting)
    body = "FHS|^~\\&|APP\r" + EDITED + f"NTE|1||{DOC_REF_MARKER}x\r"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(body, None)
    assert exc.value.phase == "ingest"
    assert exc.value.reason == f"{ingress_guards._MARKER_CHECK_FAULT_REASON} (IndexError)"
    assert exc.value.__cause__ is None and exc.value.__context__ is None


def test_guard_stores_canonical_carriage() -> None:
    broken = carry(b"ABCDEFGHIJ")[:15] + "\r\n" + carry(b"ABCDEFGHIJ")[15:]
    assert admit_resubmitted_body(broken, _ic(ContentType.BINARY)) == carry(b"ABCDEFGHIJ")


def test_guard_returns_the_form_the_listener_commits() -> None:
    # HL7 is committed \r-normalized, as the listener's normalize() leaves it.
    assert admit_resubmitted_body(ADT.replace("\r", "\r\n"), _ic(ContentType.HL7V2)) == ADT
    # Another text type is committed verbatim.
    assert admit_resubmitted_body('{"a":\r\n1}', _ic(ContentType.JSON)) == '{"a":\r\n1}'
    # A binary inbound's row is carriage: bare text is carried, carriage is kept as it is.
    assert admit_resubmitted_body("plain", _ic(ContentType.BINARY)) == carry(b"plain")
    assert admit_resubmitted_body(carry(b"x"), _ic(ContentType.BINARY)) == carry(b"x")


def test_guard_holds_a_streaming_inbound_to_the_engine_ceiling() -> None:
    # A streaming inbound raises max_message_bytes to pay for a detach the resend path does not do.
    big = ADT + "NTE|1||" + "A" * DEFAULT_MAX_MESSAGE_BYTES + "\r"
    with pytest.raises(IngressGuardError) as exc:
        admit_resubmitted_body(big, _ic(ContentType.HL7V2, max_message_bytes=64 * 1024 * 1024))
    assert exc.value.phase == "size"


# --- strict hl7apy validation (validation.strict) ---------------------------------------------------
#
# ADT and EDITED above pass Peek.parse and fail hl7apy: ADT^A01 requires EVN and PV1. So an inbound
# with validation.strict set would NAK (AR) either from a sender, and a resend must refuse it too. The
# STRICT_* bodies are the conformant controls, so a red below is the strict check and not the route.

STRICT_ADT = (
    "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r"
    "EVN|A01|20260101\rPID|1||MRN123^^^H^MR||DOE^JANE\rPV1|1|I\r"
)
STRICT_EDITED = STRICT_ADT.replace("DOE^JANE", "DOE^JOHN")
#: Conformant except for one PV1 too many; the reroute body under test, carrying the PHI marker.
STRICT_INVALID_EDIT = STRICT_EDITED + f"PV1|2|{PHI_MARKER}\r"


def _strict_ic(**kwargs: object) -> InboundConnection:
    return dataclasses.replace(
        _ic(ContentType.HL7V2),
        validation=Validation(strict=True, hl7_version="2.5.1"),
        **kwargs,  # type: ignore[arg-type]
    )


async def test_upload_resend_into_a_strict_inbound_refuses_a_strictly_invalid_body(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 422, r.text
    assert "strict-validation failed" in r.json()["detail"]
    assert await _message_count(engine, "in1") == 0  # nothing committed
    rejected = await _actions(engine, "upload.resend_reject")
    assert len(rejected) == 1 and '"phase": "strict"' in str(rejected[0]["detail"])
    assert not await _actions(engine, "upload.resend")


async def test_upload_resend_into_a_strict_inbound_admits_a_conformant_body(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    r = await _upload_then_resend(engine, tmp_path, STRICT_ADT)
    assert r.status_code == 200, r.text
    assert await _message_count(engine, "in1") == 1


async def test_upload_resend_into_a_tolerant_inbound_still_admits_a_strictly_invalid_body(
    engine: Engine, tmp_path: Path
) -> None:
    # Strict runs only where the inbound asks for it, as on the listener.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path)))
    r = await _upload_then_resend(engine, tmp_path, ADT)
    assert r.status_code == 200, r.text


async def test_upload_resend_past_the_strict_timeout_is_refused(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The listener refuses a validate that outruns validation.strict_timeout_s (AR on MLLP once the
    # validate began, AE if the timeout fired before it began; docs/HL7-VALIDATION.md tables it), so
    # the resend refuses it as well, and the request does not wait on it.
    import time

    from messagefoundry.parsing.validate import ValidationResult
    from messagefoundry.pipeline import ingress_guards

    def slow_validate(raw: str, *, expected_version: str | None = None) -> ValidationResult:
        time.sleep(0.5)
        return ValidationResult(True, expected_version, [])

    monkeypatch.setattr(ingress_guards, "validate", slow_validate)
    ic = dataclasses.replace(
        _inbound(tmp_path), validation=Validation(strict=True, strict_timeout_s=0.05)
    )
    engine.add_registry(_registry(tmp_path, ic))
    r = await _upload_then_resend(engine, tmp_path, STRICT_ADT)
    assert r.status_code == 422, r.text
    assert "strict-validation timed out after 0.05s" in r.json()["detail"]
    assert await _message_count(engine, "in1") == 0
    rejected = await _actions(engine, "upload.resend_reject")
    assert len(rejected) == 1 and '"phase": "strict"' in str(rejected[0]["detail"])


async def test_edit_resend_reroute_into_a_strict_inbound_refuses_a_strictly_invalid_body(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    mid, r = await _edit_resend(engine, {"raw": STRICT_INVALID_EDIT, "idempotency_key": "k1"})
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)
    rejected = await _actions(engine, "message_edit_resend_reject")
    assert '"phase": "strict"' in str(rejected[0]["detail"])  # not a parse or decode refusal


async def test_a_strict_refusal_echoes_no_value_hl7apy_quotes(
    engine: Engine, tmp_path: Path
) -> None:
    # hl7apy echoes an unsupported MSH-12 verbatim ("The version <value> is not supported"), and
    # safe_text leaves a bare token alone. The reason is returned and audited, and an auditor may read
    # the audit row without message access, so the reason must not carry that text at all.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    leaky = STRICT_EDITED.replace("|P|2.5.1\r", f"|P|{PHI_MARKER}\r")
    mid, r = await _edit_resend(engine, {"raw": leaky, "idempotency_key": "k1"})
    assert r.status_code == 422, r.text
    await _assert_nothing_committed(engine, mid, r)
    rejected = await _actions(engine, "message_edit_resend_reject")
    assert '"phase": "strict"' in str(rejected[0]["detail"])


async def test_edit_resend_reroute_into_a_strict_inbound_admits_a_conformant_body(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    _mid, r = await _edit_resend(engine, {"raw": STRICT_EDITED, "idempotency_key": "k1"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "resubmitted"


async def test_edit_resend_direct_is_not_strict_validated(engine: Engine, tmp_path: Path) -> None:
    # The direct path writes an OUTBOUND row and meets no inbound, so no listener would validate it.
    engine.add_registry(_registry(tmp_path, _inbound(tmp_path, strict=True)))
    _mid, r = await _edit_resend(engine, {"raw": EDITED, "idempotency_key": "k1", "to": "OB2"})
    assert r.status_code == 200, r.text


async def test_guard_runs_strict_validation_where_the_inbound_sets_it() -> None:
    await admit_resubmission(STRICT_ADT, _strict_ic())
    await admit_resubmission(ADT, _ic(ContentType.HL7V2))  # tolerant: Peek.parse is the whole check
    admit_resubmitted_body(ADT, _strict_ic())  # the synchronous guards alone never run strict
    with pytest.raises(IngressGuardError) as exc:
        await admit_resubmission(ADT, _strict_ic())
    assert exc.value.phase == "strict"
    assert exc.value.reason.startswith("strict-validation failed (1 error)")


async def test_guard_checks_the_inbounds_declared_version() -> None:
    with pytest.raises(IngressGuardError) as exc:
        await admit_resubmission(
            STRICT_ADT,
            dataclasses.replace(
                _ic(ContentType.HL7V2), validation=Validation(strict=True, hl7_version="2.3")
            ),
        )
    assert exc.value.phase == "strict"


async def test_guard_downgrades_strict_over_the_streaming_threshold() -> None:
    # The listener validates only the header of a streaming inbound's body at or over its threshold
    # (#149, ADR 0105), so a body it would admit there must stay resendable. Below it, strict holds.
    await admit_resubmission(ADT, _strict_ic(stream_threshold_bytes=len(ADT)))
    with pytest.raises(IngressGuardError) as exc:
        await admit_resubmission(ADT, _strict_ic(stream_threshold_bytes=len(ADT) + 1))
    assert exc.value.phase == "strict"


@pytest.mark.parametrize("timeout", [float("inf"), 0.0, -1.0])
async def test_guard_accepts_every_timeout_the_listener_accepts(timeout: float) -> None:
    # An unbounded wait (inf) and a disabled backstop (<= 0) both validate un-timed, as on the listener.
    ic = dataclasses.replace(
        _ic(ContentType.HL7V2), validation=Validation(strict=True, strict_timeout_s=timeout)
    )
    await admit_resubmission(STRICT_ADT, ic)
    with pytest.raises(IngressGuardError) as exc:
        await admit_resubmission(ADT, ic)
    assert exc.value.phase == "strict"


def test_the_listener_and_the_resend_share_the_strict_rules() -> None:
    # One rule, two readers: the listener's names are the shared functions, not copies of them.
    from messagefoundry.pipeline import ingress_guards, wiring_runner

    assert wiring_runner._strict_validate_timeout is ingress_guards.strict_validate_timeout
    assert (
        wiring_runner._STRICT_VALIDATE_TIMEOUT_SECONDS
        == ingress_guards.STRICT_VALIDATE_TIMEOUT_SECONDS
    )
    ic = _strict_ic(stream_threshold_bytes=len(ADT))
    for body in (ADT, ADT[:-1]):
        assert wiring_runner.RegistryRunner._streaming_over_threshold(
            None,  # type: ignore[arg-type]
            ic,
            body,
        ) is ingress_guards.streaming_over_threshold(ic, body)


@pytest.mark.parametrize(
    ("body", "refused"),
    [(STRICT_ADT, False), (ADT, True), (STRICT_INVALID_EDIT, True)],
)
async def test_the_resend_and_the_dry_run_agree_on_strict(body: str, refused: bool) -> None:
    # The dry run is the other pure reader of validation.strict; a body one refuses the other must too.
    from messagefoundry.pipeline.dryrun import dry_run
    from messagefoundry.store import MessageStatus

    ic = _strict_ic()
    reg = Registry()
    reg.add_inbound(ic)
    reg.add_router("r", lambda m: [])
    assert (dry_run(reg, body, inbound="in1").disposition is MessageStatus.ERROR) is refused
    if refused:
        with pytest.raises(IngressGuardError):
            await admit_resubmission(body, ic)
    else:
        await admit_resubmission(body, ic)
