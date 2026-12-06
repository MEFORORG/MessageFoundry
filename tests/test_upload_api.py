# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Offline uploaded-logs API — upload/list/browse/resend/delete (BACKLOG #125/#126, ADR 0134).

RBAC + step-up + audit + the DISTINCT inject path (enqueue_ingress, not reingress) + the path-traversal
guard. Postgres/SQL Server parity is CI's job; these run on SQLite."""

from __future__ import annotations

import asyncio
import json
import logging
import tracemalloc
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from messagefoundry import uploads as uploads_mod
from messagefoundry.auth import Role
from messagefoundry.auth.identity import ALL_CHANNELS
from messagefoundry.auth.permissions import (
    BUILTIN_ROLE_PERMISSIONS,
    CUSTOM_ROLE_FORBIDDEN_PERMISSIONS,
    CustomRoleError,
    Permission,
    validate_custom_role_permissions,
)
from messagefoundry.auth.service import AuthService
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.models import ConnectorType
from messagefoundry.config.settings import AuthSettings, EgressSettings, StoreSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    InboundConnection,
    OutboundConnection,
    Registry,
    Send,
)
from messagefoundry.content_type import ContentType
from messagefoundry.parsing.peek import Peek
from messagefoundry.parsing.summary import summarize
from messagefoundry.pipeline import Engine, wiring_runner
from messagefoundry.store import MessageStatus
from messagefoundry.store.crypto import AesGcmCipher, IdentityCipher, generate_key, make_cipher
from messagefoundry.store.store import AuditAppend
from messagefoundry.uploads import UploadStore
from tests._admin_account import create_local_user_chosen
from tests._bound_proof import reproving_transport
from tests._deadline_capture import DeadlineCapture, capture_deadlines, expect_cut_off
from tests._log_absence import assert_capture_sees
from tests._upload_root import upload_entries
from tests.test_uploads_strict_ciphertext import _BREAKS

PW = "Correct-Horse-Battery-Staple-9"


ADT = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN123^^^H^MR||DOE^JANE\r"
ADT2 = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A04|MSG2|P|2.5.1\rPID|1||MRN999\r"
BATCH = ADT + ADT2


@pytest.fixture
async def engine(tmp_path: Path) -> AsyncIterator[Engine]:
    e = await Engine.create(
        tmp_path / "up.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        yield e
    finally:
        await e.stop()


def _uploads_settings(tmp_path: Path) -> StoreSettings:
    return StoreSettings(uploads_dir=str(tmp_path / "uploads"), max_upload_bytes=1_000_000)


def _keyed_store(root: Path, *, max_files_per_user: int = 100) -> UploadStore:
    """A store over ``root`` under a fresh key: the engine here is keyless, so swapping this in for
    the app's own store is "the key is now enabled" for every upload already on disk."""
    return UploadStore(
        root,
        make_cipher(generate_key(), write_v2=True),
        max_bytes=10**6,
        max_files_per_user=max_files_per_user,
    )


async def _make_user(engine: Engine, role: Role, *, name: str) -> AuthService:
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
        username=name,
        password=PW,
        display_name=None,
        email=None,
        roles=[role.value],
        actor="test",
    )
    user = await service.store.get_user(uid)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid, password_hash=user.password_hash, must_change_password=False, password_generated=False
    )
    # BACKLOG #1152: an unset channel scope now denies. This file exercises the OWNER axis (ASVS
    # 8.2.2 on uploaded files, which carry no channel), so grant the estate explicitly and leave the
    # channel axis to tests/test_channel_rbac.py — otherwise upload RESEND, whose target inbound IS
    # channel-checked, would fail here for a reason the file is not about.
    await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
    return service


async def _add_user(service: AuthService, role: Role, *, name: str) -> str:
    """Add a SECOND user to an existing AuthService (the cross-operator tests need two principals on
    one app) and return its user_id. Mirrors _make_user's must-change-password clearing, which every
    route depends on."""
    uid = await create_local_user_chosen(
        service,
        username=name,
        password=PW,
        display_name=None,
        email=None,
        roles=[role.value],
        actor="test",
    )
    user = await service.store.get_user(uid)
    assert user is not None and user.password_hash is not None
    await service.store.set_password(
        uid, password_hash=user.password_hash, must_change_password=False, password_generated=False
    )
    # BACKLOG #1152: an unset channel scope now denies. This file exercises the OWNER axis (ASVS
    # 8.2.2 on uploaded files, which carry no channel), so grant the estate explicitly and leave the
    # channel axis to tests/test_channel_rbac.py — otherwise upload RESEND, whose target inbound IS
    # channel-checked, would fail here for a reason the file is not about.
    await service.set_channel_scope(uid, [ALL_CHANNELS], actor="test")
    return uid


async def _login(c: httpx.AsyncClient, name: str) -> dict[str, str]:
    r = await c.post("/auth/login", json={"username": name, "password": PW, "provider": "local"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _running_registry(tmp_path: Path) -> Registry:
    (tmp_path / "in").mkdir(exist_ok=True)
    (tmp_path / "o1").mkdir(exist_ok=True)
    reg = Registry()
    reg.add_inbound(
        InboundConnection(
            "in1",
            ConnectionSpec(
                ConnectorType.FILE,
                {"directory": str(tmp_path / "in"), "pattern": "*.hl7", "poll_seconds": 0.05},
            ),
            router="r",
        )
    )
    reg.add_outbound(
        OutboundConnection(
            "OB1", ConnectionSpec(ConnectorType.FILE, {"directory": str(tmp_path / "o1")})
        )
    )
    reg.add_router("r", lambda m: ["h"])
    reg.add_handler("h", lambda m: Send("OB1", m))
    return reg


async def test_routes_503_when_unconfigured(engine: Engine, tmp_path: Path) -> None:
    # No [store].uploads_dir → the whole subsystem is disabled (no PHI-at-rest surface).
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    transport = reproving_transport(PW, app=create_app(engine, allow_no_auth=True))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.get("/uploads")
        assert r.status_code == 503


async def test_upload_list_browse_roundtrip(engine: Engine, tmp_path: Path) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post(
            "/uploads", files={"file": ("acme.hl7", BATCH, "application/octet-stream")}, headers=h
        )
        assert up.status_code == 200, up.text
        fid = up.json()["file_id"]
        assert up.json()["message_count"] == 2

        lst = await c.get("/uploads", headers=h)
        assert lst.status_code == 200
        assert [f["file_id"] for f in lst.json()["files"]] == [fid]

        # browse: no filter → both messages, metadata only (never a body).
        br = await c.get(f"/uploads/{fid}/messages", headers=h)
        assert br.status_code == 200, br.text
        body = br.json()
        assert body["total_messages"] == 2 and body["matched"] == 2
        assert {m["message_type"] for m in body["messages"]} == {"ADT^A01", "ADT^A04"}
        assert "PID" not in br.text and "MRN123" not in br.text  # no decrypted body leaks

        # content-search filter on a PHI-shaped needle → the audit records the SHAPE, never the value.
        # The needle rides the body (BACKLOG #1184), so this is the POST sibling of the browse above.
        f = await c.post(f"/uploads/{fid}/messages/search", json={"content": "MRN123"}, headers=h)
        assert f.status_code == 200 and f.json()["matched"] == 1

    audits = await engine.store.list_audit()
    browse = [a for a in audits if a["action"] == "upload.browse"]
    assert browse, "browse must be audited"
    joined = " ".join(str(a["detail"] or "") for a in browse)
    assert "MRN123" not in joined  # needle value never audited
    assert "digits" in joined or "alnum" in joined  # the needle SHAPE is


async def test_uploads_listing_is_paged(engine: Engine, tmp_path: Path) -> None:
    """BACKLOG #1152: GET /uploads is paged, and ``total`` still counts the whole visible set.

    The route was pageless, so one response carried every file an install had ever accumulated.
    Asserted here: the window is honoured, ``total`` is NOT the window, the pages partition the set
    with no overlap and no gap, and a second request for the same window returns the same page --
    which is what the total sort order in ``UploadStore.list_files`` exists to guarantee, since these
    five uploads land close enough together to tie on ``uploaded_at``."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        for n in range(5):
            up = await c.post(
                "/uploads", files={"file": (f"f{n}.hl7", ADT, "text/plain")}, headers=h
            )
            assert up.status_code == 200, up.text

        first = (await c.get("/uploads", params={"limit": 2, "offset": 0}, headers=h)).json()
        assert first["total"] == 5  # the whole visible set, not the page
        assert len(first["files"]) == 2
        assert first["limit"] == 2 and first["offset"] == 0  # the window, as applied
        second = (await c.get("/uploads", params={"limit": 2, "offset": 2}, headers=h)).json()
        third = (await c.get("/uploads", params={"limit": 2, "offset": 4}, headers=h)).json()
        assert len(third["files"]) == 1  # the short tail page
        ids = [f["file_id"] for page in (first, second, third) for f in page["files"]]
        assert len(ids) == 5 and len(set(ids)) == 5  # partitions: no overlap, no gap

        # Stable: the same window twice is the same page.
        again = (await c.get("/uploads", params={"limit": 2, "offset": 2}, headers=h)).json()
        assert [f["file_id"] for f in again["files"]] == [f["file_id"] for f in second["files"]]

        # Past the end is empty, not an error; the bounds are enforced by the route, not the caller.
        assert (await c.get("/uploads", params={"offset": 500}, headers=h)).json()["files"] == []
        assert (await c.get("/uploads", params={"limit": 0}, headers=h)).status_code == 422
        assert (await c.get("/uploads", params={"limit": 501}, headers=h)).status_code == 422
        assert (await c.get("/uploads", params={"offset": -1}, headers=h)).status_code == 422

    # The audit records the window alongside the unchanged whole-set count -- and no filename.
    listings = [a for a in await engine.store.list_audit() if a["action"] == "upload.list"]
    details = [json.loads(str(a["detail"])) for a in listings]
    # Selected by its window, not by position: list_audit is newest-first, so an index would pin the
    # LAST request in this test rather than the first page.
    page_one = [d for d in details if d["limit"] == 2 and d["offset"] == 0]
    assert page_one, details
    assert page_one[0]["count"] == 5  # unchanged meaning: the whole visible set
    assert page_one[0]["returned"] == 2  # the window
    assert "f0.hl7" not in " ".join(str(a["detail"] or "") for a in listings)


async def test_upload_denied_for_viewer(engine: Engine, tmp_path: Path) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.VIEWER, name="vw")  # no files:* permissions
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "vw")
        up = await c.post("/uploads", files={"file": ("x.hl7", ADT, "text/plain")}, headers=h)
        assert up.status_code == 403
        lst = await c.get("/uploads", headers=h)
        assert lst.status_code == 403


async def test_upload_rejects_disallowed_extension(engine: Engine, tmp_path: Path) -> None:
    # ASVS 5.2.2: a non-text extension is refused with HTTP 400 + a metadata-only upload.reject audit;
    # nothing is written. Covers POST /uploads (which also backs POST /ui/uploaded-logs/upload).
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post(
            "/uploads", files={"file": ("evil.png", BATCH, "application/octet-stream")}, headers=h
        )
        assert up.status_code == 400, up.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []  # not written
    rej = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject"]
    assert len(rej) == 1
    detail = rej[0]["detail"] or ""
    # Vault BACKLOG #2619: the reason only. The name is operator-chosen and the audit is plaintext.
    assert json.loads(detail) == {
        "reason": "has a disallowed extension; permitted: .hl7, .hl7v2, .txt, .xml"
    }
    assert "evil" not in detail


async def test_upload_rejects_content_extension_mismatch(engine: Engine, tmp_path: Path) -> None:
    # ASVS 5.2.2: a non-HL7 TEXT body under a .hl7 name passes the 14.2.8 text-only gate but fails the HL7
    # header sniff → HTTP 400 + a metadata-only upload.reject audit, nothing written. (A binary CONTAINER
    # under .hl7 is instead caught earlier by the 14.2.8 text-only 415 gate — see the 415 tests below.)
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        not_hl7 = b"this is a plain text line, not an HL7 message\n"
        up = await c.post("/uploads", files={"file": ("x.hl7", not_hl7, "text/plain")}, headers=h)
        assert up.status_code == 400, up.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []
    assert any(a["action"] == "upload.reject" for a in await engine.store.list_audit())


async def test_upload_accepts_txt_and_xml(engine: Engine, tmp_path: Path) -> None:
    # ASVS 5.2.2: the accepted text formats flow through unchanged (a plain .txt and a leading-'<' .xml).
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        t = await c.post(
            "/uploads",
            files={"file": ("log.txt", b"a plain diagnostic line\n", "text/plain")},
            headers=h,
        )
        assert t.status_code == 200, t.text
        assert t.json()["content_type"] == "text"
        x = await c.post(
            "/uploads",
            files={"file": ("d.xml", b"<root><child/></root>", "application/xml")},
            headers=h,
        )
        assert x.status_code == 200, x.text
        assert x.json()["content_type"] == "xml"


async def test_upload_rejects_binary_container_415(engine: Engine, tmp_path: Path) -> None:
    # ASVS 14.2.8: a metadata-bearing binary container (JPEG/PDF/ZIP incl. DOCX) is refused with HTTP 415
    # BEFORE anything is written, even under a permitted text extension. The magic
    # bytes are sent as BYTES so they survive multipart encoding; the audit records the shape, never a body.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    containers = [
        ("shot.txt", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01 rest of jpeg"),  # JPEG
        ("doc.txt", b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF"),  # PDF
        (
            "bundle.hl7",
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00 [Content_Types].xml word/",
        ),  # ZIP / DOCX
    ]
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        for name, blob in containers:
            up = await c.post("/uploads", files={"file": (name, blob, "text/plain")}, headers=h)
            assert up.status_code == 415, (name, up.status_code, up.text)
        assert (await c.get("/uploads", headers=h)).json()["files"] == []  # nothing written
    rej = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject"]
    assert len(rej) == len(containers)
    joined = " ".join(str(a["detail"] or "") for a in rej)
    # Vault BACKLOG #2619: no file name is recorded, only the reason.
    assert {k for a in rej for k in json.loads(str(a["detail"]))} == {"reason"}
    assert "shot" not in joined and "doc.txt" not in joined and "bundle" not in joined
    # Never any body bytes in the audit (only a MIME-family reason).
    assert "JFIF" not in joined and "endobj" not in joined and "Content_Types" not in joined


async def test_upload_rejects_nul_body_415(engine: Engine, tmp_path: Path) -> None:
    # ASVS 14.2.8: a NUL-bearing body that is not a recognized container is still refused 415 as non-text.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post(
            "/uploads",
            files={"file": ("log.txt", b"looks textual\x00then a NUL byte", "text/plain")},
            headers=h,
        )
        assert up.status_code == 415, up.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []
    assert any(a["action"] == "upload.reject" for a in await engine.store.list_audit())


async def test_upload_rejects_a_nul_past_the_first_8_kib_415(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #5551: a NUL past the 8 KiB the route used to sample, in an .hl7 whose header
    passes the sniff, is refused 415 by save()'s whole-body check, and nothing is stored."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    body = b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5.1\rPID|1\r" + b"x" * 9000 + b"\x00tail"
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post("/uploads", files={"file": ("late.hl7", body, "text/plain")}, headers=h)
        assert up.status_code == 415, up.text
        assert "NUL" in up.json()["detail"]
        assert "late.hl7" not in up.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []
    rej = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject"]
    assert len(rej) == 1 and "late" not in str(rej[0]["detail"])


async def test_upload_text_formats_pass_text_only_gate(engine: Engine, tmp_path: Path) -> None:
    # ASVS 14.2.8: the permitted text fixtures are UNCHANGED by the text-only 415 gate — a valid .hl7,
    # a plain .txt and a leading-'<' .xml all still upload (200).
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        for name, blob in (
            ("acme.hl7", BATCH.encode()),
            ("note.txt", b"a plain diagnostic line\n"),
            ("d.xml", b"<root><child/></root>"),
        ):
            up = await c.post("/uploads", files={"file": (name, blob, "text/plain")}, headers=h)
            assert up.status_code == 200, (name, up.text)


async def test_upload_parse_runs_in_a_worker_thread(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5522: the multipart parse walks a body of up to ``[store].max_upload_bytes`` part by
    part, so it runs on the parser's own executor, not on the event-loop thread. The parser is
    wrapped to record the thread it ran on; the test body runs on the loop, so its thread is the one
    to avoid. The upload must still succeed, which shows the wrapper was reached on the real path.

    This pins where the per-part Python work runs, not that the loop never stalls; what still holds
    the loop is stated once, in ``multipart.parse_upload_off_loop``."""
    pytest.importorskip("psutil")
    import threading

    from messagefoundry.api import create_app, multipart

    real_parse = multipart.parse_single_file_upload
    loop_thread = threading.get_ident()
    seen: list[int] = []

    def parse(*args: Any, **kwargs: Any) -> multipart.FilePart:
        seen.append(threading.get_ident())
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(multipart, "parse_single_file_upload", parse)

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post(
            "/uploads", files={"file": ("acme.hl7", BATCH, "application/octet-stream")}, headers=h
        )
        assert up.status_code == 200, up.text
    assert len(seen) == 1
    assert seen[0] != loop_thread, "the multipart parse ran on the event-loop thread"


async def test_concurrent_upload_parses_hold_at_most_two_threads(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5522: the parser's executor bounds the threads upload parses take, so it runs
    at most two at once. Four uploads are sent together. Each parse waits until a second one is
    running (or a generous timeout passes), which makes the overlap certain rather than a matter of
    timing, then lingers so a third would be seen if the bound let one in. The most that ever ran
    together must be exactly two, and every upload must succeed."""
    pytest.importorskip("psutil")
    import threading
    import time

    from messagefoundry.api import create_app, multipart

    real_parse = multipart.parse_single_file_upload
    lock = threading.Lock()
    two_running = threading.Event()
    running = 0
    peak = 0

    def parse(*args: Any, **kwargs: Any) -> multipart.FilePart:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
            if running >= 2:
                two_running.set()
        try:
            two_running.wait(timeout=10)
            time.sleep(0.2)
            return real_parse(*args, **kwargs)
        finally:
            with lock:
                running -= 1

    monkeypatch.setattr(multipart, "parse_single_file_upload", parse)

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ups = await asyncio.gather(
            *(
                c.post(
                    "/uploads",
                    files={"file": (f"f{i}.hl7", BATCH, "application/octet-stream")},
                    headers=h,
                )
                for i in range(4)
            )
        )
    assert [u.status_code for u in ups] == [200] * 4, [u.text for u in ups]
    assert peak == 2, f"{peak} upload parses ran at once; the bound is 2"


async def test_the_new_multipart_caps_answer_400_and_413(engine: Engine, tmp_path: Path) -> None:
    """BACKLOG #5522: through the route, too many parts is a 400 (the base ``MultipartError``) and an
    oversized text field is a 413 (``MultipartTooLargeError``). A truncated body (#5787) is a 400.
    Nothing is stored in any case."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app, multipart

    def body_of(parts: list[bytes]) -> bytes:
        return b"".join(b"--B\r\n" + part + b"\r\n" for part in parts) + b"--B--\r\n"

    file_part = (
        b'Content-Disposition: form-data; name="file"; filename="a.hl7"\r\n\r\n' + BATCH.encode()
    )

    def field(i: int, size: int) -> bytes:
        return f'Content-Disposition: form-data; name="f{i}"\r\n\r\n'.encode() + b"v" * size

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = {**await _login(c, "op"), "Content-Type": "multipart/form-data; boundary=B"}
        many = body_of([file_part] + [field(i, 1) for i in range(multipart._MAX_PARTS)])
        r = await c.post("/uploads", content=many, headers=h)
        assert r.status_code == 400, r.text
        assert "more parts than the limit" in r.json()["detail"], r.text
        big = body_of([file_part, field(0, multipart._MAX_FIELD_BYTES + 1)])
        r = await c.post("/uploads", content=big, headers=h)
        assert r.status_code == 413, r.text
        assert "multipart text field is" in r.json()["detail"], r.text
        # BACKLOG #5787: a truncated upload, cut before its close marker, is a 400 too.
        truncated = body_of([file_part])[: -len(b"--\r\n") - 1]
        r = await c.post("/uploads", content=truncated, headers=h)
        assert r.status_code == 400, r.text
        assert "no closing boundary delimiter" in r.json()["detail"], r.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []


async def test_upload_over_quota_rejected_409_and_audited(engine: Engine, tmp_path: Path) -> None:
    # ASVS 5.2.4: with a file-count cap of 1, the second upload is refused HTTP 409 + a metadata-only
    # upload.reject_quota audit; the store still holds exactly one file.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    settings = StoreSettings(
        uploads_dir=str(tmp_path / "uploads"),
        max_upload_bytes=1_000_000,
        max_upload_files_per_user=1,
    )
    app = create_app(engine, auth=service, store_settings=settings)
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        first = await c.post(
            "/uploads", files={"file": ("a.hl7", ADT, "application/octet-stream")}, headers=h
        )
        assert first.status_code == 200, first.text
        second = await c.post(
            "/uploads", files={"file": ("b.hl7", ADT2, "application/octet-stream")}, headers=h
        )
        assert second.status_code == 409, second.text
        assert len((await c.get("/uploads", headers=h)).json()["files"]) == 1  # only the first
    rej = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject_quota"]
    assert len(rej) == 1
    detail = rej[0]["detail"] or ""
    assert set(json.loads(detail)) == {"reason"}  # no file name (vault BACKLOG #2619)
    assert "b.hl7" not in detail
    assert "MSH" not in detail and "MRN" not in detail  # never any body content


async def test_an_account_name_past_the_sidecar_bound_answers_400_with_nothing_stored(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # BACKLOG #5387: the sidecar reader refuses a name past its bound, so the save refuses it first.
    # Before, the upload was stored, then hidden from its owner and unbilled by the quota. The bound
    # is lowered here, because local login caps a username well below the shipped one; a directory
    # account is not capped there.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    name = "op-long-name"
    monkeypatch.setitem(uploads_mod._MAX_SIDECAR_TEXT, "uploader", len(name) - 1)  # noqa: SLF001
    service = await _make_user(engine, Role.OPERATOR, name=name)
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, name)
        resp = await c.post(
            "/uploads", files={"file": ("a.hl7", ADT, "application/octet-stream")}, headers=h
        )
        assert resp.status_code == 400, resp.text
        assert name not in resp.text
        assert (await c.get("/uploads", headers=h)).json()["files"] == []
    assert not list((tmp_path / "uploads").glob("*.meta"))
    rej = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject"]
    assert len(rej) == 1 and name not in (rej[0]["detail"] or "")


async def test_browse_and_delete_path_traversal_404(engine: Engine, tmp_path: Path) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        # A path-traversal-shaped id never resolves to a file, and no filesystem touch happens.
        # WHICH refusal you get depends on how far the value gets, and both are asserted so that a
        # later widening of the id rule cannot pass silently:
        #   * an encoded slash decodes to a path separator, so the router finds no matching route (404);
        #   * anything else that is not 32 lowercase hex is refused by the file-id rule the request
        #     edge now carries (422, BACKLOG #1108) rather than by the store's own guard.
        r = await c.get("/uploads/..%2f..%2fetc/messages", headers=h)
        assert r.status_code == 404, r.status_code
        for bad in ("abc", "0" * 31, "0" * 33, ("0" * 31) + "G"):
            r = await c.get(f"/uploads/{bad}/messages", headers=h)
            assert r.status_code == 422, (bad, r.status_code)
        # A well-formed but non-existent id gets past the shape rule and is 404 — the control that
        # proves the loop above is measuring the shape and not simply refusing everything.
        r = await c.delete(f"/uploads/{'0' * 32}", headers=h)
        assert r.status_code == 404


async def test_delete_confirm_audits(engine: Engine, tmp_path: Path) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("x.hl7", ADT, "text/plain")}, headers=h)
        ).json()["file_id"]
        d = await c.delete(f"/uploads/{fid}", headers=h)
        assert d.status_code == 200 and d.json()["deleted"] is True
        # gone from the listing
        assert (await c.get("/uploads", headers=h)).json()["files"] == []
    assert any(a["action"] == "upload.delete" for a in await engine.store.list_audit())


async def test_no_upload_audit_row_carries_the_file_name(engine: Engine, tmp_path: Path) -> None:
    """Vault BACKLOG #2619. ``audit_log.detail`` is plaintext and kept, so a name chosen to carry a
    patient identifier must reach no upload row: not create, delete, or either reject. The listing
    is the control: it still shows the name, so the name did reach the engine."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    name = "MRN_SYNTH_0001.hl7"
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post("/uploads", files={"file": (name, ADT, "text/plain")}, headers=h)
        assert up.status_code == 200, up.text
        fid = up.json()["file_id"]
        listed = (await c.get("/uploads", headers=h)).json()["files"]
        assert [f["filename"] for f in listed] == [name]
        mismatch = await c.post(
            "/uploads", files={"file": (name, b"plain text, not HL7\n", "text/plain")}, headers=h
        )
        assert (
            mismatch.status_code == 400 and "MRN_SYNTH_0001" in mismatch.text
        )  # told to the uploader
        assert (await c.delete(f"/uploads/{fid}", headers=h)).status_code == 200
    rows = [a for a in await engine.store.list_audit() if str(a["action"]).startswith("upload.")]
    assert {a["action"] for a in rows} >= {"upload.create", "upload.reject", "upload.delete"}
    for row in rows:
        assert "MRN_SYNTH_0001" not in str(row["detail"] or ""), row
    by_action = {a["action"]: json.loads(str(a["detail"])) for a in rows}
    assert set(by_action["upload.create"]) == {"file_id", "size", "message_count"}
    assert by_action["upload.reject"] == {
        "reason": "is not HL7 (no MSH/FHS/BHS header) despite its extension"
    }
    assert set(by_action["upload.delete"]) == {"file_id", "size"}


async def test_resend_injects_via_enqueue_ingress(engine: Engine, tmp_path: Path) -> None:
    # AC-4: resend to a RUNNING inbound injects a fresh RECEIVED message on that channel (the distinct
    # inject path — enqueue_ingress, NOT reingress, which would 404 with no origin row).
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
        ).json()["file_id"]
        r = await c.post(f"/uploads/{fid}/resend", json={"index": 1, "to": "in1"}, headers=h)
        assert r.status_code == 200, r.text
        mid = r.json()["message_id"]
        assert r.json()["status"] == "injected"

    row = await engine.store.get_message(mid)
    assert row is not None
    assert row["channel_id"] == "in1"
    assert row["source_type"] == "upload"
    # It entered at the ingress stage as a genuine receipt (RECEIVED or already routed by the worker).
    assert row["status"] in (
        MessageStatus.RECEIVED.value,
        MessageStatus.ROUTED.value,
        MessageStatus.PROCESSED.value,
    )
    [audit] = [a for a in await engine.store.list_audit() if a["action"] == "upload.resend"]
    # Vault BACKLOG #2615: the origin, the operator and the digest field. This engine is keyless,
    # so the digest is null, never a plain hash.
    assert (row["origin"], row["origin_actor"]) == ("operator_upload", "op")
    detail = json.loads(str(audit["detail"]))
    assert detail["origin"] == "operator_upload" and detail["body_digest"] is None


async def test_resend_by_a_padded_username_is_refused_403_with_nothing_injected(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #6589. A directory may hand back a name with surrounding whitespace, which the
    local username rule never sees, and the store refuses such an ``origin_actor``. The route
    refuses first, as a 403, so the resend is not a 500 and nothing is injected. The name is
    padded by a store write after sign-in, as a directory rename would do it. Control: the same
    resend before the rename injects."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    service = await _make_user(engine, Role.OPERATOR, name="pad")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "pad")
        fid = (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
        ).json()["file_id"]
        ok = await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "in1"}, headers=h)
        assert ok.status_code == 200, ok.text
        user = await engine.store.get_user_by_username("pad")
        assert user is not None
        assert await engine.store.set_user_username(
            user.id, "pad ", expected_username="pad", audits=()
        )
        before = int(await engine.store.count_messages(channel_id="in1", allowed_channels=None))
        r = await c.post(f"/uploads/{fid}/resend", json={"index": 1, "to": "in1"}, headers=h)
        assert r.status_code == 403, r.text
        assert "surrounding whitespace" in r.json()["detail"]
        # Told apart from the channel denial's 403, which carries no code.
        assert r.headers["X-Refusal-Code"] == "username_unusable"
    after = int(await engine.store.count_messages(channel_id="in1", allowed_channels=None))
    assert after == before
    # The refusal is audited, as main audits the resend it refuses (BACKLOG #6589): exactly one
    # reject row naming the acting user and the reason, and no second resend row.
    [reject] = await engine.store.list_audit(action="upload.resend_reject")
    assert reject["actor"] == "pad "
    assert reject["channel_id"] == "in1"
    detail = json.loads(str(reject["detail"]))
    assert (detail["phase"], detail["file_id"], detail["index"]) == ("origin_actor", fid, 1)
    assert "surrounding whitespace" in detail["reason"]
    assert len(await engine.store.list_audit(action="upload.resend")) == 1


async def test_resend_unknown_and_not_running_inbound(engine: Engine, tmp_path: Path) -> None:
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    engine.add_registry(
        _running_registry(tmp_path)
    )  # registered but engine NOT started → not running
    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
        ).json()["file_id"]
        # registered-but-not-running → 409
        r = await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "in1"}, headers=h)
        assert r.status_code == 409, r.text
        # unregistered inbound → 404
        r = await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "nope"}, headers=h)
        assert r.status_code == 404


async def test_engine_inject_message_creates_received(engine: Engine) -> None:
    # The distinct inject primitive at the engine level: a fresh RECEIVED message + ingress row, NO origin.
    # The audit is required, and its row commits with the message (BACKLOG #2624).
    mid = await engine.inject_message(
        channel_id="in1",
        raw=ADT,
        source_type="upload",
        audit=lambda new_mid: AuditAppend("upload.resend", actor="op", detail=new_mid),
        actor="op",
    )
    row = await engine.store.get_message(mid)
    assert row is not None
    assert row["channel_id"] == "in1"
    assert (row["origin"], row["origin_actor"]) == ("operator_upload", "op")  # vault BACKLOG #2615
    assert row["status"] == MessageStatus.RECEIVED.value
    assert row["source_type"] == "upload"
    [audit] = await engine.store.list_audit(action="upload.resend")
    assert (audit["actor"], audit["detail"]) == ("op", mid)


async def _inject_fields(
    engine: Engine, raw: str, *, channel_id: str = "in1"
) -> tuple[object, object, object]:
    """Inject ``raw`` and read back the three peek columns of its stored row (BACKLOG #5707)."""
    mid = await engine.inject_message(
        channel_id=channel_id,
        raw=raw,
        source_type="upload",
        audit=lambda new_mid: AuditAppend("upload.resend", actor="op", detail=new_mid),
        actor="op",
    )
    row = await engine.store.get_message(mid)
    assert row is not None
    return row["control_id"], row["message_type"], row["summary"]


#: Peak traced allocation the inject label read may reach on the bodies below (BACKLOG #5707).
_INJECT_READ_PEAK_BOUND = 4_000_000


async def _peak_of_field_read(engine: Engine, raw: str) -> int:
    """Peak bytes traced while the runner reads the labels for ``raw`` on ``in1``."""
    runner = engine.registry_runner
    assert runner is not None
    tracemalloc.start()
    try:
        await runner.ingress_fields_for("in1", raw)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


async def test_inject_records_hl7_fields(engine: Engine, tmp_path: Path) -> None:
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    control_id, message_type, summary = await _inject_fields(engine, ADT)
    assert (control_id, message_type) == ("MSG1", "ADT^A01")
    # The listener's own summary, so an injected row reads as a received one does.
    assert summary == summarize(Peek.parse(ADT))
    assert summary


async def test_inject_of_malformed_hl7_still_stores_with_no_fields(
    engine: Engine, tmp_path: Path
) -> None:
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _inject_fields(engine, "this is not HL7") == (None, None, None)


async def test_inject_on_a_non_hl7_inbound_records_its_content_type(
    engine: Engine, tmp_path: Path
) -> None:
    reg = _running_registry(tmp_path)
    reg.inbound["in1"] = replace(reg.inbound["in1"], content_type=ContentType.JSON)
    engine.add_registry(reg)
    await engine.start()
    # HL7-shaped on purpose: a JSON inbound must not peek it, so no control id or summary appears.
    assert await _inject_fields(engine, ADT) == (None, "json", None)


async def test_inject_peek_honours_the_inbounds_own_ceiling(engine: Engine, tmp_path: Path) -> None:
    # peek_max_bytes, not the parser's default: at the default this body would yield all three.
    reg = _running_registry(tmp_path)
    reg.inbound["in1"] = replace(reg.inbound["in1"], max_message_bytes=len(ADT) - 1)
    engine.add_registry(reg)
    await engine.start()
    assert await _inject_fields(engine, ADT) == (None, None, None)


async def test_inject_to_an_unknown_channel_still_stores(engine: Engine, tmp_path: Path) -> None:
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _inject_fields(engine, ADT, channel_id="nope") == (None, None, None)


async def test_inject_with_no_runner_still_stores(engine: Engine) -> None:
    assert engine.registry_runner is None
    assert await _inject_fields(engine, ADT) == (None, None, None)


@pytest.mark.parametrize(
    ("control_id", "message_type", "expected"),
    [
        ("C" * 256, "ADT^A01", ("C" * 256, "ADT^A01")),
        ("C" * 257, "ADT^A01", (None, "ADT^A01")),
        ("MSG1", "A" * 64, ("MSG1", "A" * 64)),
        ("MSG1", "A" * 65, ("MSG1", None)),
        # SQL Server counts UTF-16 units: 128 astral characters are 256 units, 129 are 258.
        ("\U0001f600" * 128, "ADT^A01", ("\U0001f600" * 128, "ADT^A01")),
        ("\U0001f600" * 129, "ADT^A01", (None, "ADT^A01")),
    ],
)
async def test_inject_drops_a_label_too_wide_for_the_narrowest_store_column(
    engine: Engine,
    tmp_path: Path,
    control_id: str,
    message_type: str,
    expected: tuple[str | None, str | None],
) -> None:
    # NVARCHAR(256) and NVARCHAR(64) on SQL Server: a wider label would fail the whole insert there.
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    body = f"MSH|^~\\&|S|F|R|RF|20260101||{message_type}|{control_id}|P|2.5.1\rPID|1||MRN1\r"
    stored_control, stored_type, _ = await _inject_fields(engine, body)
    assert (stored_control, stored_type) == expected


async def test_inject_stores_a_summary_an_escape_decoded_to_nul_escaped(
    engine: Engine, tmp_path: Path
) -> None:
    # The body holds no NUL, so the guard admits it; the unescape makes one, which a keyless
    # Postgres store would refuse at bind. summarize writes it as its \u0000 escape (vault BACKLOG
    # #2823), so the summary is stored rather than dropped.
    body = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||AB\\X00\\CD^^^H^MR\r"
    summary = summarize(Peek.parse(body))
    assert "\x00" not in summary
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", summary)


async def test_inject_keeps_a_summary_its_control_escapes_would_lift_past_the_cap(
    engine: Engine, tmp_path: Path
) -> None:
    # 1,000 SOH controls: about 1,004 characters before the escape, under the 4,096 cap, and
    # about 6,000 after it. The cap is held on the unescaped length, so the summary is stored, each
    # control written as the placeholder U+FFFD, rather than dropped to None.
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||\\X{'01' * 1000}\\^^^H^MR\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    _control_id, _message_type, summary = await _inject_fields(engine, body)
    assert summary == "MRN " + "�" * 1000


async def test_inject_drops_a_summary_escapes_expanded_and_keeps_the_other_labels(
    engine: Engine, tmp_path: Path
) -> None:
    # A 64 KB body whose \.in512\ escapes would expand its summary to about 16 million characters,
    # held four bytes wide by the one astral character. The cost is what this pins: a cap applied
    # after the summary is built stores the same None at a peak near 132 MB.
    body = (
        "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r"
        f"PID|1||\U0001f600{'\\.in512\\' * 8000}^^^H^MR\r"
    )
    assert len(body) == 64_065
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _peak_of_field_read(engine, body) < _INJECT_READ_PEAK_BOUND
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", None)


async def test_inject_reads_an_escaped_control_id_raw_as_the_listener_does(
    engine: Engine, tmp_path: Path
) -> None:
    # A whole-field read unescapes nothing, so escapes here cost no memory and lose no label.
    control_id = "A\\.in512\\B"
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|{control_id}|P|2.5.1\rPID|1||MRN1\r"
    assert Peek.parse(body).control_id == control_id
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _inject_fields(engine, body) == (control_id, "ADT^A01", "MRN MRN1")


async def test_inject_of_an_expanding_control_id_costs_no_expansion(
    engine: Engine, tmp_path: Path
) -> None:
    # Too wide for its column, so it is dropped; the type and summary do not depend on it.
    body = (
        f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|\U0001f600{'\\.in512\\' * 8000}|P|2.5.1\r"
        "PID|1||MRN1\r"
    )
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _peak_of_field_read(engine, body) < _INJECT_READ_PEAK_BOUND
    assert await _inject_fields(engine, body) == (None, "ADT^A01", "MRN MRN1")


async def test_inject_bound_reads_the_messages_own_escape_character(
    engine: Engine, tmp_path: Path
) -> None:
    # MSH-2 names # as the escape: a bound that assumed a backslash would see no escape here.
    body = (
        "MSH|^~#&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r"
        f"PID|1||\U0001f600{'#.in512#' * 2000}^^^H^MR\r"
    )
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _peak_of_field_read(engine, body) < _INJECT_READ_PEAK_BOUND
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", None)


async def test_inject_does_not_split_a_segment_of_very_many_fields(
    engine: Engine, tmp_path: Path
) -> None:
    # A field read splits its whole segment, so this PID must be refused from its unsplit line.
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID{'|' * 500_000}\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _peak_of_field_read(engine, body) < _INJECT_READ_PEAK_BOUND
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", None)


@pytest.mark.parametrize("filler", ["X", "中", "\U0001f600"], ids=["latin", "cjk", "astral"])
async def test_inject_at_the_largest_summarized_source_stays_within_the_bound(
    engine: Engine, tmp_path: Path, filler: str
) -> None:
    # The dearest read the gate admits: one escaped leaf filling the limit. Above Latin-1, unescape
    # holds a separate string per character. The summary is over the cap and is dropped.
    limit = wiring_runner._SUMMARY_MAX_SOURCE_CHARS
    pid3 = "\\H\\" + filler * (limit - len("ADT^A01") - len("\\H\\") - len("^^^H^MR")) + "^^^H^MR"
    assert len("ADT^A01") + len(pid3) == limit
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||{pid3}\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _peak_of_field_read(engine, body) < _INJECT_READ_PEAK_BOUND
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", None)


@pytest.mark.parametrize(("over", "kept"), [(0, True), (1, False)])
async def test_inject_summary_source_limit_is_exact(
    engine: Engine, tmp_path: Path, over: int, kept: bool
) -> None:
    # The padding is a component the summary does not read, so only the limit can drop it.
    limit = wiring_runner._SUMMARY_MAX_SOURCE_CHARS
    pid3 = "MRN1^" + "Z" * (limit + over - len("ADT^A01") - len("MRN1^"))
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||{pid3}\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    expected = "MRN MRN1" if kept else None
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", expected)


@pytest.mark.parametrize(("over", "kept"), [(0, True), (1, False)])
async def test_inject_summary_source_total_limit_is_exact_with_every_line_under_it(
    engine: Engine, tmp_path: Path, over: int, kept: bool
) -> None:
    # BACKLOG #8411: the total limb alone. Each of the PID and OBR lines is about half the limit, so
    # the per-line limb admits both; only their fields' sum, MSH-9 included, can drop the summary.
    # The padding is a component the summary does not read, so its value cannot drop it either.
    limit = wiring_runner._SUMMARY_MAX_SOURCE_CHARS
    pad = (limit - len("ADT^A01") - len("MRN1^") - len("ACC12^")) // 2
    pid3 = "MRN1^" + "Z" * pad
    obr3 = "ACC12^" + "Z" * (limit - len("ADT^A01") - len(pid3) - len("ACC12^") + over)
    assert len("ADT^A01") + len(pid3) + len(obr3) == limit + over
    pid, obr = f"PID|1||{pid3}", f"OBR|1||{obr3}"
    assert max(len(pid), len(obr)) < limit
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\r{pid}\r{obr}\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    expected = "MRN MRN1" if kept else None
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", expected)


@pytest.mark.parametrize(
    ("escapes", "kept"),
    [
        ("\\.in512\\\\.in512\\", True),  # 2 x 512 x 4 = 4096 added: exactly the cap
        ("\\.in512\\\\.in512\\\\.sk1\\", False),  # one character more
    ],
)
async def test_inject_summary_escape_growth_limit_is_exact(
    engine: Engine, tmp_path: Path, escapes: str, kept: bool
) -> None:
    # In a PID-3 component the summary does not read, so the value alone cannot drop it.
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN1^{escapes}\r"
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    expected = "MRN MRN1" if kept else None
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", expected)


async def test_inject_keeps_the_summary_of_a_large_body_with_escapes_elsewhere(
    engine: Engine, tmp_path: Path
) -> None:
    # An embedded-document ORU: size and escapes outside the summary's fields must not cost it.
    body = (
        "MSH|^~\\&|S|F|R|RF|20260101||ORU^R01|MSG1|P|2.5.1\r"
        "PID|1||MRN1||TESTPATIENT^ALPHA\rORC|RE|ORD1\rOBR|1|ORD1|ACC1\r"
        f"NTE|1||{'\\.in512\\' * 100}\rOBX|1|ED|DOC||^^^Base64^{'QUJD' * 100_000}\r"
    )
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    assert await _inject_fields(engine, body) == (
        "MSG1",
        "ORU^R01",
        summarize(Peek.parse(body)),
    )
    assert summarize(Peek.parse(body)).startswith("MRN MRN1")


@pytest.mark.parametrize(("mrn_chars", "kept"), [(4092, True), (4093, False)])
async def test_inject_summary_cap_is_exact(
    engine: Engine, tmp_path: Path, mrn_chars: int, kept: bool
) -> None:
    # "MRN " plus the value, so 4092 characters make a summary of exactly the 4096 cap.
    body = f"MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||{'X' * mrn_chars}^^^H^MR\r"
    derived = summarize(Peek.parse(body))
    assert len(derived) == mrn_chars + 4
    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    expected = derived if kept else None
    assert await _inject_fields(engine, body) == ("MSG1", "ADT^A01", expected)


async def test_inject_survives_a_peek_fault_and_logs_no_body(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # RuntimeError is outside PEEK_READ_FAULTS, and its text carries the body, as a fault's may.
    def fault(peek: Peek, *, limit: int | None = None) -> str:
        raise RuntimeError(f"fault over {ADT}")

    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    monkeypatch.setattr(wiring_runner, "summarize", fault)
    with caplog.at_level(logging.DEBUG, logger="messagefoundry"):
        assert await _inject_fields(engine, ADT) == (None, None, None)
    # The positive control: the capture did see this fault's line, by its type name alone.
    assert "RuntimeError" in caplog.text
    assert "fault over" not in caplog.text
    assert "MRN123" not in caplog.text


async def test_browse_requires_step_up_and_audits_shape(engine: Engine, tmp_path: Path) -> None:
    # ADR 0134 AC-6: the browse route (decrypts PHI) is step-up gated + records the needle SHAPE, never
    # the value. A fresh login is within the window (200 + shape audit); a back-dated step-up is refused
    # (403 + X-Step-Up-Required), mirroring the content-search guard test.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        login = await c.post(
            "/auth/login", json={"username": "op", "password": PW, "provider": "local"}
        )
        token = login.json()["token"]
        h = {"Authorization": f"Bearer {token}"}
        fid = (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
        ).json()["file_id"]

        # Fresh login is within the step-up window → browse works, with a PHI-shaped needle. The
        # needle-bearing shape is the POST (BACKLOG #1184); the step-up gate is identical on both.
        ok = await c.post(f"/uploads/{fid}/messages/search", json={"content": "MRN123"}, headers=h)
        assert ok.status_code == 200, ok.text
        assert ok.json()["matched"] == 1

        # Back-date the step-up window → the next browse is refused BEFORE any decrypt/scan.
        await service.store.mark_session_reauthed(hash_token(token), now=0.0)
        blocked = await c.post(
            f"/uploads/{fid}/messages/search", json={"content": "MRN123"}, headers=h
        )
        assert blocked.status_code == 403
        assert blocked.headers.get("X-Step-Up-Required") == "1"

    # The successful browse recorded the needle SHAPE (digits), never the MRN-shaped value.
    browse = [a for a in await engine.store.list_audit() if a["action"] == "upload.browse"]
    assert browse, "browse must be audited"
    joined = " ".join(str(a["detail"] or "") for a in browse)
    assert "MRN123" not in joined and "alnum" in joined


# --- object-level authorization: owner-only uploaded files (ASVS 8.2.2, BACKLOG #1152) --------------


def test_cross_operator_override_is_granted_to_administrator_only() -> None:
    # The override is the ONLY way past owner-only, so which roles hold it IS the control. Administrator
    # gets it for free (the role is literally frozenset(Permission)); no other built-in role may.
    granting = {
        role
        for role, perms in BUILTIN_ROLE_PERMISSIONS.items()
        if Permission.FILES_ACCESS_ANY in perms
    }
    assert granting == {Role.ADMINISTRATOR}, granting
    assert Permission.FILES_ACCESS_ANY not in BUILTIN_ROLE_PERMISSIONS[Role.OPERATOR]


def test_the_override_cannot_be_minted_onto_a_custom_role() -> None:
    # Walking BUILTIN_ROLE_PERMISSIONS above is NOT enough to make "Administrator only" true: the
    # custom-role builder is a second minting path over the same catalogue (ADR 0045), so unless the
    # override is carved out there, an admin could mint `custom:` with it and hand every operator's
    # uploaded PHI to a non-administrator while docs/SECURITY.md says the grant is admin-only.
    assert Permission.FILES_ACCESS_ANY in CUSTOM_ROLE_FORBIDDEN_PERMISSIONS
    with pytest.raises(CustomRoleError):
        validate_custom_role_permissions([Permission.FILES_ACCESS_ANY.value])
    # Carved out on its own, not by poisoning the whole set: browse+delete stay mintable.
    assert validate_custom_role_permissions(
        [Permission.FILES_BROWSE.value, Permission.FILES_DELETE.value]
    ) == [Permission.FILES_BROWSE, Permission.FILES_DELETE]
    with pytest.raises(CustomRoleError):
        validate_custom_role_permissions(
            [Permission.FILES_BROWSE.value, Permission.FILES_ACCESS_ANY.value]
        )


async def test_uploaded_files_are_owner_only_across_operators(
    engine: Engine, tmp_path: Path
) -> None:
    # ASVS 8.2.2: a file belongs to the operator who uploaded it. A SECOND operator holding the SAME
    # files:* permissions must not see it in the listing, browse it (the matched/scanned counts are a
    # content oracle over another operator's decrypted PHI), resend it into an inbound they can reach
    # (a two-step path to the body), or delete it. Every denial is a 404 — the same answer as an absent
    # id — so the by-id routes cannot enumerate another operator's file ids.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    engine.add_registry(_running_registry(tmp_path))
    await engine.start()  # so a resend denial is the OWNER check, not "inbound not running" (409)
    service = await _make_user(engine, Role.OPERATOR, name="op")
    op2_id = await _add_user(service, Role.OPERATOR, name="op2")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h1 = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h1)
        ).json()["file_id"]

        h2 = await _login(c, "op2")
        lst = await c.get("/uploads", headers=h2)
        assert lst.status_code == 200
        # Whole-response equality on purpose: it says nothing ELSE is in the body either. The window
        # fields are the caller's own echo (BACKLOG #1152), so they carry no other operator's data.
        assert lst.json() == {"total": 0, "files": [], "scope": "own", "limit": 50, "offset": 0}
        assert (await c.get(f"/uploads/{fid}/messages", headers=h2)).status_code == 404
        rs = await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "in1"}, headers=h2)
        assert rs.status_code == 404, rs.text
        assert (await c.delete(f"/uploads/{fid}", headers=h2)).status_code == 404

        # The owner is unaffected on every route.
        assert [f["file_id"] for f in (await c.get("/uploads", headers=h1)).json()["files"]] == [
            fid
        ]
        assert (await c.get(f"/uploads/{fid}/messages", headers=h1)).status_code == 200
        own = await c.post(f"/uploads/{fid}/resend", json={"index": 0, "to": "in1"}, headers=h1)
        assert own.status_code == 200, own.text
        assert (await c.delete(f"/uploads/{fid}", headers=h1)).status_code == 200

    denied = [a for a in await engine.store.list_audit() if a["action"] == "upload.denied"]
    assert {json.loads(str(a["detail"]))["operation"] for a in denied} == {
        "browse",
        "resend",
        "delete",
    }
    assert {a["actor"] for a in denied} == {"op2"}
    joined = " ".join(str(a["detail"] or "") for a in denied)
    assert fid in joined  # the denial names the object it refused
    # ...and the PRINCIPAL it refused, by the immutable id, because the actor column's username is the
    # very value this control established is not an identity (see the recycled-username test below).
    assert {json.loads(str(a["detail"]))["actor_user_id"] for a in denied} == {op2_id}
    # ...and nothing else: the detail carries exactly those four keys, so no filename, no owner
    # username and no body content can ride along (the audit log is not a PHI sink).
    for row in denied:
        assert set(json.loads(str(row["detail"]))) == {
            "file_id",
            "operation",
            "reason",
            "actor_user_id",
        }
    assert "acme.hl7" not in joined and "MSH" not in joined and "MRN123" not in joined


async def test_administrator_override_reaches_another_operators_upload(
    engine: Engine, tmp_path: Path
) -> None:
    # ASVS 8.2.2: files:access_any is the explicit cross-operator override. It restores the oversight
    # path owner-only otherwise closes (reviewing or cleaning up a departed operator's uploads), and an
    # administrator holds it with no extra grant because the role is the whole catalogue.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h1 = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h1)
        ).json()["file_id"]

        ha = await _login(c, "root")
        lst = await c.get("/uploads", headers=ha)
        assert lst.status_code == 200
        assert [(f["file_id"], f["uploader"]) for f in lst.json()["files"]] == [(fid, "op")]
        assert (await c.get(f"/uploads/{fid}/messages", headers=ha)).status_code == 200
        assert (await c.delete(f"/uploads/{fid}", headers=ha)).status_code == 200

    # An allowed cross-operator access is not a denial: nothing is recorded as upload.denied, and the
    # listing audit says which scope the count was taken over.
    audits = await engine.store.list_audit()
    assert not [a for a in audits if a["action"] == "upload.denied"]
    scopes = {json.loads(str(a["detail"]))["scope"] for a in audits if a["action"] == "upload.list"}
    assert scopes == {"any_owner"}


async def test_upload_with_no_owner_id_is_reachable_only_with_the_override(
    engine: Engine, tmp_path: Path
) -> None:
    # FAIL CLOSED on a sidecar carrying no owner id. save() refuses to write one, but UploadStore's
    # tolerant sidecar loader yields uploader_id == "" when the key is absent, and a hand-placed sidecar
    # can be in that state because with no configured key the cipher is the identity cipher and the
    # sidecar is plaintext JSON on disk. Such a file matches NOBODY: it disappears for every operator —
    # including the one who originally uploaded it — and only files:access_any reaches it. Note the
    # DISPLAY name survives here: stripping it is not what makes the file unreachable, which is the
    # whole point of keying authorization on the id. Synthetic HL7 only.
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h1 = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h1)
        ).json()["file_id"]

        sidecar = tmp_path / "uploads" / f"{fid}.meta"
        stored = json.loads(sidecar.read_text(encoding="utf-8"))
        assert stored.pop("uploader_id")  # plaintext under the identity cipher
        assert stored["uploader"] == "op"  # the display label is deliberately left in place
        sidecar.write_text(json.dumps(stored), encoding="utf-8")

        assert (await c.get("/uploads", headers=h1)).json() == {
            "total": 0,
            "files": [],
            "scope": "own",
            "limit": 50,
            "offset": 0,
        }
        assert (await c.get(f"/uploads/{fid}/messages", headers=h1)).status_code == 404
        assert (await c.delete(f"/uploads/{fid}", headers=h1)).status_code == 404

        ha = await _login(c, "root")
        lst = await c.get("/uploads", headers=ha)
        assert [(f["file_id"], f["uploader"]) for f in lst.json()["files"]] == [(fid, "op")]
        assert lst.json()["scope"] == "any_owner"  # the override holder's listing says so
        assert (await c.get(f"/uploads/{fid}/messages", headers=ha)).status_code == 200
        assert (await c.delete(f"/uploads/{fid}", headers=ha)).status_code == 200


async def test_a_recreated_username_cannot_reach_the_departed_operators_upload(
    engine: Engine, tmp_path: Path
) -> None:
    """ASVS 8.2.2: ownership keys on the IMMUTABLE account id, never on the username.

    A username is unique among live accounts but it is reusable: ``delete_user`` frees it and
    ``create_local_user`` takes it back, minting a DIFFERENT ``user_id``. Keying on the name would
    hand that new principal — which holds no ``files:access_any`` — the departed operator's uploaded
    PHI: 200 on the listing, 200 on the decrypting browse, 200 on delete, and no ``upload.denied``
    row, because the engine would consider it the owner. Synthetic HL7 only.

    SCOPE OF THIS TEST, stated so a green is not over-read. It pins the LOCAL delete-and-recreate
    path, where a new ``user_id`` is genuinely minted. The DEFAULT AD path — a ``sAMAccountName``
    recycled in the directory with the MessageFoundry row left in place — is NOT covered here: it
    used to adopt the surviving row and RE-BIND its ``user_id``, and since BACKLOG #1471
    ``_upsert_ad_user`` resolves by the directory's immutable id and refuses that pairing instead.
    That decision is tested in ``tests/test_ad_directory_identity.py``, by
    ``test_a_recycled_sam_account_name_does_not_adopt_the_departed_operators_row``.
    """
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    departed = await service.store.get_user_by_username("op")
    assert departed is not None
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h1 = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h1)
        ).json()["file_id"]

        # The operator leaves; the name is recycled onto a brand-new account.
        await service.delete_user(departed.id, actor="test")
        successor = await _add_user(service, Role.OPERATOR, name="op")
        assert successor != departed.id, "the premise: same username, different account"

        h2 = await _login(c, "op")
        assert (await c.get("/uploads", headers=h2)).json() == {
            "total": 0,
            "files": [],
            "scope": "own",
            "limit": 50,
            "offset": 0,
        }
        assert (await c.get(f"/uploads/{fid}/messages", headers=h2)).status_code == 404
        assert (await c.delete(f"/uploads/{fid}", headers=h2)).status_code == 404

    denied = [a for a in await engine.store.list_audit() if a["action"] == "upload.denied"]
    assert {json.loads(str(a["detail"]))["operation"] for a in denied} == {"browse", "delete"}
    # The audit's actor COLUMN names the username, which here is the same string for both accounts —
    # so on that column alone the successor's denials are indistinguishable from anything the departed
    # operator ever did. This is the scenario that makes the point: the row therefore also carries the
    # acting user_id, and it names the SUCCESSOR, not the account that owns the file.
    assert {a["actor"] for a in denied} == {"op"}
    actor_ids = {json.loads(str(a["detail"]))["actor_user_id"] for a in denied}
    assert actor_ids == {successor}
    assert departed.id not in actor_ids


async def test_the_prune_audit_row_names_the_system_not_the_pruned_files_owner(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #1224: the save-time retention sweep is automated and owner-blind.

    The defect this reds on is a CROSS-OWNER one, and it is structural rather than incidental:
    ``prune_expired()`` is deliberately unscoped, so the operator whose upload happens to trigger the
    sweep is in general NOT the owner of what it prunes. The old row paired the pruned file's owner as
    ``actor`` with the TRIGGERING operator's address as ``client`` -- asserting that op deleted their
    own file from op2's host, which is true of neither of them.

    A test that only checked the actor string would pass a fix that left ``client`` in place, so the
    NULL client is asserted too.
    """
    import dataclasses
    import time

    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.OPERATOR, name="op2")
    settings = StoreSettings(
        uploads_dir=str(tmp_path / "uploads"),
        max_upload_bytes=1_000_000,
        uploads_retention_days=30,
    )
    app = create_app(engine, auth=service, store_settings=settings)
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h1 = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h1)
        ).json()["file_id"]

        # Age op's file past the window by rewriting its sidecar (re-encrypted under the same cipher
        # + file_id AAD), so the NEXT upload's opportunistic sweep collects it.
        us = app.state.upload_store
        meta = next(m for m in await us.list_files() if m.file_id == fid)
        aged = dataclasses.replace(meta, uploaded_at=time.time() - 31 * 86_400)
        (tmp_path / "uploads" / f"{fid}.meta").write_text(
            us._encrypt_meta(aged),  # noqa: SLF001 -- mirrors tests/test_uploads.py's backdating
            encoding="utf-8",
        )

        # A DIFFERENT operator uploads. Their save-time sweep prunes op's aged file.
        h2 = await _login(c, "op2")
        assert (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h2)
        ).status_code == 200

    rows = [a for a in await engine.store.list_audit() if a["action"] == "upload.prune"]
    assert len(rows) == 1, f"expected exactly one prune row, got {rows}"
    row = rows[0]

    assert row["actor"] == "system", (
        "the sweep is automated and owner-blind; naming the pruned file's uploader attributes an "
        "action they did not take"
    )
    assert not row["client"], (
        "no address is in scope once the actor is the system principal -- stamping the TRIGGERING "
        "operator's address here is the half that made the row a false attribution"
    )
    # The owner is not lost: it survives as data, which is where it belongs -- and it is recorded
    # BOTH ways. The username is what a human reads; the immutable uploader_id is what still
    # identifies the account after the name is reassigned, which matters because this row outlives
    # the file it describes.
    detail = json.loads(str(row["detail"]))
    assert detail["file_id"] == fid
    assert detail["uploader"] == "op"
    assert detail["uploader_id"] and detail["uploader_id"] != "op", (
        "the prune row must carry the immutable owner key, not only the reassignable username"
    )


async def test_a_deadline_mid_sweep_still_writes_a_prune_row_per_deleted_file(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #2261, end to end. The request deadline cancels POST /uploads while its save-time
    sweep is parked mid-pass. The response is the deadline's 503, and every file the sweep removed
    has an ``upload.prune`` row. Red before the fix: the deleted files had no row at all, and the
    sweep ran on to delete every aged file."""
    import dataclasses
    import threading
    import time

    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    settings = StoreSettings(
        uploads_dir=str(tmp_path / "uploads"),
        max_upload_bytes=1_000_000,
        uploads_retention_days=30,
    )
    app = create_app(engine, auth=service, store_settings=settings)
    us = app.state.upload_store
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        aged: set[str] = set()
        for i in range(4):
            r = await c.post(
                "/uploads", files={"file": (f"f{i}.hl7", BATCH, "text/plain")}, headers=h
            )
            assert r.status_code == 200, r.text
            aged.add(r.json()["file_id"])
        for meta in await us.list_files():
            old = dataclasses.replace(meta, uploaded_at=time.time() - 31 * 86_400)
            (tmp_path / "uploads" / f"{meta.file_id}.meta").write_text(
                us._encrypt_meta(old),  # noqa: SLF001 -- mirrors tests/test_uploads.py's backdating
                encoding="utf-8",
            )

        # Park the sweep's thread before its second aged pair until the pass is told to stop.
        loop = asyncio.get_running_loop()
        aborts: list[threading.Event] = []
        parked = threading.Event()
        real_prune, real_paths = us.prune_expired, us._paths
        seen = 0

        async def _prune(**kwargs: Any) -> Any:
            aborts.append(kwargs.get("abort") or threading.Event())
            return await real_prune(**kwargs)

        def _paths(file_id: str) -> tuple[Path, Path]:
            nonlocal seen
            if file_id in aged:
                seen += 1
                if seen == 2:
                    parked.set()
                    loop.call_soon_threadsafe(capture.fire)
                    aborts[-1].wait(timeout=5)
            return real_paths(file_id)

        us.prune_expired = _prune
        us._paths = _paths
        # The middleware's own deadline, fired by the parked sweep (tests/_deadline_capture.py).
        capture = capture_deadlines(monkeypatch, app)
        upload = asyncio.ensure_future(
            c.post("/uploads", files={"file": ("new.hl7", BATCH, "text/plain")}, headers=h)
        )
        await asyncio.wait([upload])
        assert parked.is_set(), "the sweep never reached its second aged pair"
        await expect_cut_off(capture, upload)

    deleted = aged - {m.file_id for m in await us.list_files()}
    rows = await engine.store.list_audit(action="upload.prune")
    assert sorted(json.loads(str(a["detail"]))["file_id"] for a in rows) == sorted(deleted)
    assert len(deleted) == 2, f"expected the sweep to stop after its second pair, got {deleted}"


async def test_an_upload_wakes_the_retention_runner_instead_of_sweeping_inline(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #3184 item 4. Where a retention runner is running, the upload route wakes it and
    returns, so the sweep is never on the request path or under its deadline. The runner's sweep
    still prunes the aged file and writes its row. Red before the fix: the route swept inline."""
    import dataclasses
    import time

    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.api.app import _record_upload_prune
    from messagefoundry.uploads import UploadedFileMeta, UploadRetentionRunner

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    us = app.state.upload_store
    inline: list[object] = []

    async def _inline(audit: Any) -> Any:
        inline.append(audit)
        raise AssertionError("the route swept on the request path")

    us.prune_on_save = _inline

    async def _audit(meta: UploadedFileMeta) -> None:
        await _record_upload_prune(engine.store, meta)

    runner = UploadRetentionRunner(us, audit=_audit, interval_seconds=3600)
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        assert r.status_code == 200, r.text
        assert inline, "control: with no runner running, the route sweeps inline"
        inline.clear()
        aged = r.json()["file_id"]
        meta = next(m for m in await us.list_files() if m.file_id == aged)
        (tmp_path / "uploads" / f"{aged}.meta").write_text(
            us._encrypt_meta(dataclasses.replace(meta, uploaded_at=time.time() - 31 * 86_400)),
            encoding="utf-8",
        )
        runner.start()
        try:
            # The runner's first sweep may already have taken the file; either way the upload must
            # not sweep inline, and the row must land from the runner.
            r = await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
            assert r.status_code == 200, r.text
            rows: list[Any] = []
            deadline = time.monotonic() + 10.0
            while not rows and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
                rows = list(await engine.store.list_audit(action="upload.prune"))
        finally:
            await runner.stop()
    assert not inline, "the route swept inline although a runner was running"
    assert [json.loads(str(a["detail"]))["file_id"] for a in rows] == [aged]


async def test_a_prune_failure_of_any_kind_never_fails_the_upload(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #2261. The route caught only OSError around the sweep, so anything else the prune
    raised failed an upload that had already been stored and audited."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))

    async def _boom(**_: Any) -> Any:
        raise RuntimeError("a sidecar the scan could not read")

    app.state.upload_store.prune_expired = _boom
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        assert r.status_code == 200, r.text
    assert await engine.store.list_audit(action="upload.create")


# --- BACKLOG #1184 (ASVS 14.2.1): the PHI needle is off the query string --------------------------


async def test_uploaded_browse_moves_the_needle_into_a_post_body(
    engine: Engine, tmp_path: Path
) -> None:
    """The uploaded-log browse filter may no longer take the needle on the URL.

    Three assertions, in one run so they share a fixture: a needle on the GET query string no longer
    filters (it selects nothing, so the whole file comes back); ``field_path`` on the SAME GET still
    filters (the positive control -- without it, an unreachable route would look identical); and the
    POST variant filters with the needle in the request BODY, absent from the resolved URL."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        fid = (
            await c.post("/uploads", files={"file": ("b.hl7", BATCH, "text/plain")}, headers=h)
        ).json()["file_id"]

        stale = await c.get(f"/uploads/{fid}/messages", params={"content": "MRN123"}, headers=h)
        assert stale.status_code == 200, stale.text
        assert stale.json()["matched"] == 2, (
            "a query-string needle still filtered the browse: "
            f"matched={stale.json()['matched']} of {stale.json()['total_messages']}"
        )

        # PID-5, not PID-3: BOTH fixtures carry PID-3, so "matched == 2" is exactly what an
        # UNFILTERED browse returns and the assertion could not tell a working field_path from
        # a dropped one. ADT2 has no PID-5, so this discriminates at 1 -- deleting the
        # field_path forward in app.py now reds here instead of passing silently.
        control = await c.get(f"/uploads/{fid}/messages", params={"field_path": "PID-5"}, headers=h)
        assert control.status_code == 200, control.text
        assert control.json()["matched"] == 1, (
            "field_path must still filter on the URL-safe GET; 2 means it was dropped and the "
            f"browse returned everything: {control.json()}"
        )

        r = await c.post(f"/uploads/{fid}/messages/search", headers=h, json={"content": "MRN123"})
        assert r.status_code == 200, r.text
        assert r.json()["matched"] == 1
        assert "MRN123" not in str(r.request.url), f"the needle rode the URL: {r.request.url}"
        assert b"MRN123" in r.request.content  # control: it really was sent, in the body

    browse = [a for a in await engine.store.list_audit() if a["action"] == "upload.browse"]
    joined = " ".join(str(a["detail"] or "") for a in browse)
    assert "MRN123" not in joined  # the needle value is still never audited


async def test_the_RUNNER_prune_audit_row_also_names_the_system(tmp_path: Path) -> None:
    """BACKLOG #1224, THE SECOND SITE -- the one the suite could not see.

    Two code paths prune expired uploads and BOTH audit as ``actor="system"``: the save-time sweep
    inside ``upload_file`` (guarded by the sibling test above) and the background
    ``UploadRetentionRunner`` wired in ``create_managed_app``'s lifespan. Only the first had a test.

    **MEASURED, WHICH IS WHY THIS EXISTS.** Reverting the lifespan closure to
    ``actor=meta.uploader`` left the ENTIRE suite green -- 13578 passed, byte-identical to baseline --
    while the same mutation on the request-path site reddened exactly one test. So the runner's
    attribution was unguarded, and the item's own scope names a test for it as the open limb.

    **WHY THE SUITE MISSED IT, and it is not that nothing drives a lifespan.** Tests DO construct the
    real closure and DO reach ``run_once`` -- ``tests/test_asvs_gcm_invocation_bound.py`` enters a
    managed app's lifespan. It prunes ZERO files, because nothing in those fixtures is aged, so the
    loop body carrying ``actor="system"`` never executes. **A path that runs but never enters its
    branch is invisible to coverage-by-execution**, which is the same green-and-blind shape the
    surrounding items are about.

    **THE FILE IS AGED BEFORE ANY APP RUNS.** With no auth configured, as here, the lifespan starts the
    runner with no ``await`` before it yields, so the startup sweep runs in a worker thread alongside
    the lifespan body. A file aged
    inside a lifespan can be deleted by that app's own sweep, and the lifespan exit used to cancel the
    task before it audited: no row, and nothing left for a later app to prune. BACKLOG #2065 fixed
    that, and ``tests/test_uploads.py`` pins it. The file is still aged through a bare store with no
    runner, and exactly ONE lifespan runs, so this test stays about attribution alone.
    """
    import dataclasses
    import time

    pytest.importorskip("psutil")
    from messagefoundry.api import create_managed_app
    from messagefoundry.store.base import open_store

    uploads = tmp_path / "runner-uploads"
    settings = StoreSettings(
        path=str(tmp_path / "runner.db"),
        encryption_key=generate_key(),
        uploads_dir=str(uploads),
        max_upload_bytes=1_000_000,
        # Not the UploadStore default of 30, so a lifespan that dropped the knob would prune nothing.
        uploads_retention_days=7,
    )

    # PREPARE -- no app, so no retention runner. Save under the store key the app will read with, then
    # age the sidecar past the retention window.
    store = await open_store(settings, create=True)
    try:
        us = UploadStore(
            uploads,
            store.cipher(),
            max_bytes=settings.max_upload_bytes,
            retention_days=settings.uploads_retention_days,
        )
        meta = await us.save(
            data=BATCH.encode(), filename="acme.hl7", uploader="op", uploader_id="u-1"
        )
        aged = dataclasses.replace(
            meta, uploaded_at=time.time() - (settings.uploads_retention_days + 1) * 86_400
        )
        sidecar = uploads / f"{meta.file_id}.meta"
        sidecar.write_text(
            us._encrypt_meta(aged),  # noqa: SLF001 -- mirrors the sibling test's backdating
            encoding="utf-8",
        )
    finally:
        await store.close()

    # PRUNE -- one app over the same db and uploads dir. Its startup sweep finds the aged file and
    # calls the REAL _audit_upload_prune closure.
    app = create_managed_app(
        store_settings=settings,
        poll_interval=0.05,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    rows: list[Any] = []
    async with app.router.lifespan_context(app):
        assert app.state.upload_store is not None, "[store].uploads_dir was set -- must be wired"
        # The lifespan does not await the sweep task, so poll; the loop exits as soon as the row lands.
        deadline = time.monotonic() + 15.0
        while not rows and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
            rows = list(await app.state.engine.store.list_audit(action="upload.prune"))
    assert not sidecar.exists(), "the runner's sweep left the aged file"

    assert len(rows) == 1, (
        f"the runner's sweep should have pruned exactly the aged file, got {rows}"
    )
    assert rows[0]["actor"] == "system", (
        "the retention runner has no operator and no request behind it; naming the pruned file's "
        "uploader attributes an automated deletion to someone who did not perform it"
    )
    assert not rows[0]["client"], "no address is in scope once the actor is the system principal"
    detail = json.loads(str(rows[0]["detail"]))
    assert detail["file_id"] == meta.file_id
    assert detail["uploader"] == "op", (
        "the owner must survive as DATA in detail -- dropping it would trade a false attribution "
        "for an unreadable row"
    )
    assert detail["uploader_id"] == "u-1", "the immutable owner key must survive with the username"


async def test_a_refused_plaintext_upload_answers_423_and_hides_it_from_non_owners(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #1169, owner ruling 2026-09-23: a keyed store refuses a plaintext upload until
    ``rotate-key`` seals it. The routes used to let that CipherError fall through to a bare 500.

    * A refused SIDECAR hides the owner, so ownership cannot be checked. Everyone but an override
      holder gets the same 404 as an absent id, and the override holder gets 423 with the fix.
    * A refused BODY behind a readable sidecar reaches the owner as 423 on browse and on resend.
      A reseal that crashes part way does not leave that shape, because it seals the body first.
      A reseal that SKIPS an unreadable body leaves a plaintext sidecar too (BACKLOG #2322), but
      still re-seals one under a retired key, so dropping that key afterwards can. So can a body
      swapped in behind a real sidecar. Not 409: resend already spends 409 on "inbound not
      running".
    * No body names the file."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    engine.add_registry(_running_registry(tmp_path))
    await engine.start()
    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    root = tmp_path / "uploads"
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ha = await _login(c, "root")
        fids = [
            (
                await c.post(
                    "/uploads", files={"file": (f"acme{i}.hl7", BATCH, "text/plain")}, headers=h
                )
            ).json()["file_id"]
            for i in range(2)
        ]  # the test engine is keyless, so both are plaintext uploads
        plain = app.state.upload_store
        keyed = _keyed_store(root)
        # The second upload: seal only its sidecar, the shape a body swapped in behind it leaves.
        half = fids[1]
        (root / f"{half}.meta").write_text(
            keyed._encrypt_meta(await plain.get_meta(half)),  # noqa: SLF001
            encoding="utf-8",
        )
        app.state.upload_store = keyed  # the key is now enabled

        refused = fids[0]
        for r in (
            await c.get(f"/uploads/{refused}/messages", headers=h),
            await c.delete(f"/uploads/{refused}", headers=h),
        ):
            assert r.status_code == 404, r.text  # the owner is unreadable: no existence oracle
        for r in (
            await c.get(f"/uploads/{refused}/messages", headers=ha),
            await c.delete(f"/uploads/{refused}", headers=ha),
            await c.get(f"/uploads/{half}/messages", headers=h),
            await c.post(f"/uploads/{half}/resend", json={"index": 0, "to": "in1"}, headers=h),
        ):
            assert r.status_code == 423, r.text
            assert "rotate-key" in r.text and "acme" not in r.text
        # BACKLOG #2322: the override DELETE above reaches UploadStore.delete, which must refuse a
        # body rotate-key can seal and remove nothing.
        assert (root / f"{refused}.meta").exists() and (root / f"{refused}.blob").exists()
        assert [f["file_id"] for f in (await c.get("/uploads", headers=h)).json()["files"]] == [
            half
        ]


#: The damaged 423's text (BACKLOG #5388). It promises no removal, because at least a directory in
#: a part's place is kept by the prune and refused by the delete.
_DAMAGED_TEXT = (
    "this uploaded file is damaged, so it was not read and is not served. No key and no command "
    "repairs it. An operator may try to delete it, and the delete may be refused too"
)


async def test_a_damaged_sidecar_answers_a_handled_error_not_a_500(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #5388: a sidecar that is not UTF-8, or not the metadata JSON, used to raise an
    uncaught error from get_meta and delete, so its routes answered 500. It is now refused like an
    unreadable one: 404 for the owner, whose ownership cannot be read, and 423 for an override
    holder, with the file left on disk."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    root = tmp_path / "uploads"
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ha = await _login(c, "root")
        for raw in (b"\xff\xfe not utf-8", b"[" * 100_000):
            fid = (
                await c.post("/uploads", files={"file": ("x.hl7", ADT, "text/plain")}, headers=h)
            ).json()["file_id"]
            (root / f"{fid}.meta").write_bytes(raw)
            for headers, status in ((h, 404), (ha, 423)):
                for r in (
                    await c.get(f"/uploads/{fid}/messages", headers=headers),
                    await c.delete(f"/uploads/{fid}", headers=headers),
                ):
                    assert r.status_code == status, r.text
                    if status == 423:
                        # Its own text: rotate-key repairs nothing here (BACKLOG #5388).
                        assert r.json()["detail"] == _DAMAGED_TEXT
            assert (root / f"{fid}.meta").exists()
        # A damaged body, under a sound sidecar, answers the damaged 423 to its own owner too, and
        # a directory in place of the body does not answer a 500.
        for damage in ("bytes", "dir"):
            fid = (
                await c.post("/uploads", files={"file": ("x.hl7", ADT, "text/plain")}, headers=h)
            ).json()["file_id"]
            blob = root / f"{fid}.blob"
            if damage == "bytes":
                blob.write_bytes(b"not base64!")
            else:
                blob.unlink()
                blob.mkdir()
            r = await c.get(f"/uploads/{fid}/messages", headers=h)
            assert r.status_code == 423, r.text
            assert r.json()["detail"] == _DAMAGED_TEXT
            if damage == "dir":
                # The delete refuses a directory body, which is why the text promises no removal.
                r = await c.delete(f"/uploads/{fid}", headers=h)
                assert r.status_code == 423, r.text
                assert r.json()["detail"] == _DAMAGED_TEXT
                assert blob.is_dir() and (root / f"{fid}.meta").exists()


@_BREAKS
async def test_an_override_holder_deletes_an_upload_rotate_key_cannot_seal(
    engine: Engine,
    tmp_path: Path,
    break_body: Callable[[Path], None],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """BACKLOG #2322: on a keyed store, a plaintext sidecar over a missing or non-text body is
    refused on every read, and ``rotate-key`` never seals it.

    * The owner, who lacks FILES_ACCESS_ANY, still gets 404 and removes nothing.
    * An override holder deletes it: both files go, and one ``upload.delete`` row names its id
      and no owner, because the engine cannot verify the plaintext one. The sidecar is decrypted
      once, so the delete raises one cipher WARNING, not two."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    root = tmp_path / "uploads"
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ha = await _login(c, "root")
        r = await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]  # the test engine is keyless, so this is a plaintext upload
        blob, sidecar = root / f"{fid}.blob", root / f"{fid}.meta"
        break_body(blob)
        had_body = blob.exists()
        # The key is now enabled. The refusal hook is what raises the upload-cipher alert in the
        # engine, so counting its calls counts the alerts (BACKLOG #3240).
        cipher = make_cipher(generate_key(), write_v2=True)
        assert isinstance(cipher, AesGcmCipher)
        alerts: list[tuple[str, str]] = []
        cipher.set_refusal_hook(lambda table, column: alerts.append((table, column)))
        app.state.upload_store = UploadStore(root, cipher, max_bytes=10**6)

        r = await c.delete(f"/uploads/{fid}", headers=h)
        assert r.status_code == 404, r.text  # the owner is unreadable: no existence oracle
        assert sidecar.exists() and blob.exists() == had_body, (
            "a caller without FILES_ACCESS_ANY removed part of the upload"
        )

        caplog.clear()
        alerts.clear()
        with caplog.at_level(logging.WARNING, logger="messagefoundry.store.crypto"):
            r = await c.delete(f"/uploads/{fid}", headers=ha)
        assert r.status_code == 200, r.text
        assert r.json() == {"file_id": fid, "filename": "", "deleted": True}
        refusals = [m for m in caplog.messages if m.startswith("refused an unmarked value")]
        assert len(refusals) == 1, refusals
        assert alerts == [("uploaded_file", "meta")], alerts
        assert not sidecar.exists() and not blob.exists(), "the delete left a file behind"

    rows = [a for a in await engine.store.list_audit() if a["action"] == "upload.delete"]
    assert len(rows) == 1, rows
    assert rows[0]["actor"] == "root"
    detail = json.loads(str(rows[0]["detail"]))
    assert detail["file_id"] == fid
    # No file name (vault BACKLOG #2619). A body already missing was not removed by this call,
    # so its row says so (BACKLOG #5388 added item 3).
    assert set(detail) - {"body_removed"} == {"file_id", "size"}
    # The key is there exactly when the body was already missing (r5 item 7; the r4 form could
    # not fail).
    assert ("body_removed" in detail) is (not had_body)
    assert detail.get("body_removed") in (None, False)
    assert "acme" not in str(rows[0]["detail"])


# --- vault BACKLOG #3178: the upload.create and upload.delete rows outlive the request -------------


def _park_audit(
    engine: Engine, app: Any, action: str, monkeypatch: pytest.MonkeyPatch
) -> DeadlineCapture:
    """Fire the request deadline while ``record_audit`` writes ``action``, and hold that write until
    the returned capture's ``held`` block ends (``tests/_deadline_capture.py``). Every other row
    writes through."""
    real = engine.store.record_audit
    capture = capture_deadlines(monkeypatch, app)

    async def _parked(name: str, **kwargs: Any) -> Any:
        if name == action:
            await capture.cut_off()
        return await real(name, **kwargs)

    monkeypatch.setattr(engine.store, "record_audit", _parked)
    return capture


async def test_a_deadline_during_the_create_row_still_writes_it(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red before #3178: the deadline cancelled the route inside its ``upload.create`` write, so
    the stored file had no row saying who created it."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app), base_url="http://t"
    ) as c:
        h = await _login(c, "op")
        capture = _park_audit(engine, app, "upload.create", monkeypatch)
        outliving = app.state.outliving_operations
        async with capture.held():
            await expect_cut_off(
                capture,
                c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h),
            )
            # Cut off inside the row's write, with the file already stored.
            assert outliving.inflight == ["upload.create audit"]
            assert len(await app.state.upload_store.list_files()) == 1
    [stored] = await app.state.upload_store.list_files()
    [row] = await engine.store.list_audit(action="upload.create")
    assert row["actor"] == "op" and json.loads(str(row["detail"]))["file_id"] == stored.file_id


@pytest.mark.parametrize("removal_refused", [False, True])
async def test_a_create_row_that_fails_removes_the_stored_file(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, removal_refused: bool
) -> None:
    """A row that cannot be written leaves no file behind it, rather than a file with no row.

    The removal's ``upload.delete`` row says the file is gone (vault BACKLOG #3740 item 2), so a
    removal the filesystem refused writes none, and the file is still stored. The stub stands in
    for the refusal's answer only; its ERROR line is tests/test_uploads.py's subject."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    us = app.state.upload_store
    if removal_refused:
        # As _discard_cancelled_sync answers when an unlink raises OSError.
        monkeypatch.setattr(us, "_discard_cancelled_sync", lambda _file_id: False)
    real = engine.store.record_audit

    async def _failing(name: str, **kwargs: Any) -> Any:
        if name == "upload.create":
            raise RuntimeError("the audit log refused the row")
        return await real(name, **kwargs)

    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        monkeypatch.setattr(engine.store, "record_audit", _failing)
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
    assert r.status_code == 500
    deleted = await engine.store.list_audit(action="upload.delete")
    if removal_refused:
        assert len(await us.list_files()) == 1
        assert deleted == []
    else:
        assert await us.list_files() == []
        assert not upload_entries(tmp_path / "uploads")
        assert [row["actor"] for row in deleted] == ["system"]


async def test_a_deadline_during_the_delete_row_still_writes_it(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red before #3178: the file was already unlinked when the deadline cancelled the route in
    its ``upload.delete`` write, so a removed file had no row saying who removed it."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app), base_url="http://t"
    ) as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]
        capture = _park_audit(engine, app, "upload.delete", monkeypatch)
        outliving = app.state.outliving_operations
        async with capture.held():
            await expect_cut_off(capture, c.delete(f"/uploads/{fid}", headers=h))
            # Cut off inside the row's write, with the file already removed.
            assert outliving.inflight == ["upload delete"]
            assert await app.state.upload_store.list_files() == []
    assert await app.state.upload_store.list_files() == []
    [row] = await engine.store.list_audit(action="upload.delete")
    assert row["actor"] == "op" and json.loads(str(row["detail"]))["file_id"] == fid


# --- vault BACKLOG #3740 items 1 and 2: the shutdown drain, and a create row that raised ----------


async def _drain_while_parked(
    app: Any, request: Any, parked: asyncio.Event, *, label: str, grace: float
) -> None:
    """Send ``request`` and let a shutdown drain cancel its outliving operation, ``label``, once
    ``parked`` is set. The route then ends in the drain's cancellation, so its outcome is not read."""
    outliving = app.state.outliving_operations
    sent = asyncio.ensure_future(request)
    try:
        await asyncio.wait_for(parked.wait(), 5.0)
        assert await outliving.drain(timeout=0.0, grace=grace) == [label]
    finally:
        await asyncio.gather(sent, return_exceptions=True)


async def _settle_unlanded_rows() -> None:
    """Let the row writes a drain left running end, so none outlives the test. Only this loop's:
    a write an earlier test's closed loop left in the set never ends."""
    from messagefoundry.api.app import _UNLANDED_ROW_WRITES

    loop = asyncio.get_running_loop()
    mine = {task for task in _UNLANDED_ROW_WRITES if task.get_loop() is loop}
    if mine:
        await asyncio.wait(mine, timeout=2.0)


@pytest.mark.parametrize("cut", ["after_unlink", "in_row"])
async def test_a_shutdown_drain_does_not_cut_a_delete_row_short(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cut: str
) -> None:
    """Red before vault BACKLOG #3740 item 1: the drain's cancellation landed between the unlink
    and its row, or inside the row's write, and the removed file had no ``upload.delete`` row.
    The row now lands within the drain's grace."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    us = app.state.upload_store
    parked = asyncio.Event()
    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]
        if cut == "after_unlink":
            real_delete = us.delete

            async def _slow_delete(*args: Any, **kwargs: Any) -> Any:
                removed = await real_delete(*args, **kwargs)
                parked.set()
                await asyncio.sleep(0.05)  # the drain's cancel lands here, with the file removed
                return removed

            monkeypatch.setattr(us, "delete", _slow_delete)
        else:
            real_audit = engine.store.record_audit

            async def _slow_audit(name: str, **kwargs: Any) -> Any:
                if name == "upload.delete":
                    parked.set()
                    await asyncio.sleep(0.05)  # the drain's cancel lands here, inside the write
                return await real_audit(name, **kwargs)

            monkeypatch.setattr(engine.store, "record_audit", _slow_audit)
        await _drain_while_parked(
            app, c.delete(f"/uploads/{fid}", headers=h), parked, label="upload delete", grace=5.0
        )
    assert await us.list_files() == []
    [row] = await engine.store.list_audit(action="upload.delete")
    assert row["actor"] == "op" and json.loads(str(row["detail"]))["file_id"] == fid


async def test_a_delete_row_the_drain_leaves_unlanded_logs_its_file_id(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Red before vault BACKLOG #3740 item 1: a row still being written when the drain's grace ran
    out was lost with no log line. It is now logged at ERROR, naming the removed file's id, when
    the write ends without landing, as on the store engine.stop() closes."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    parked, release = asyncio.Event(), asyncio.Event()
    real_audit = engine.store.record_audit

    async def _held_audit(name: str, **kwargs: Any) -> Any:
        if name == "upload.delete":
            parked.set()
            await release.wait()
            raise RuntimeError("PROBE: the store is closed")
        return await real_audit(name, **kwargs)

    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]
        monkeypatch.setattr(engine.store, "record_audit", _held_audit)
        try:
            await _drain_while_parked(
                app,
                c.delete(f"/uploads/{fid}", headers=h),
                parked,
                label="upload delete",
                grace=0.3,
            )
        finally:
            release.set()  # the write left running now meets the closed store
            await _settle_unlanded_rows()
    [lost] = [r for r in caplog.records if "after its operation was cancelled" in r.getMessage()]
    assert "action=upload.delete actor=op" in lost.getMessage()
    assert fid in lost.getMessage()
    assert "a.hl7" not in lost.getMessage()  # the file name is not logged (vault BACKLOG #2619)


async def test_a_drained_delete_the_store_refused_logs_no_lost_row(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vault BACKLOG #3740 item 1: a delete refused as missing removed nothing, so a drain cancel
    that lands while it runs owes no row and must not log one as lost."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.uploads import UploadNotFoundError

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    us = app.state.upload_store
    parked = asyncio.Event()

    async def _refused(file_id: str, **_kwargs: Any) -> Any:
        parked.set()
        await asyncio.sleep(0.05)  # the drain's cancel lands here
        raise UploadNotFoundError(file_id)

    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]
        monkeypatch.setattr(us, "delete", _refused)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
            await _drain_while_parked(
                app,
                c.delete(f"/uploads/{fid}", headers=h),
                parked,
                label="upload delete",
                grace=5.0,
            )
            await asyncio.sleep(0.1)  # time for a done callback to have logged, had it
    assert_capture_sees(caplog, "messagefoundry.api.app")
    assert not [rec for rec in caplog.records if "Lost row" in rec.getMessage()]
    assert await engine.store.list_audit(action="upload.delete") == []


@pytest.mark.parametrize("ending", ["raised", "drained"])
async def test_a_create_row_that_committed_then_raised_has_a_delete_row(
    engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    """Red before vault BACKLOG #3740 item 2: the ``upload.create`` row committed and then its
    call raised, by an error or the shutdown drain's cancellation, so the file its row names was
    removed with no row saying so. The removal now writes an ``upload.delete`` row, attributed to
    the system since no operator asked for it, with the owner and the reason as data."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    parked = asyncio.Event()
    real_audit = engine.store.record_audit

    async def _committed_then_raised(name: str, **kwargs: Any) -> None:
        await real_audit(name, **kwargs)
        if name == "upload.create":
            if ending == "raised":
                raise RuntimeError("PROBE: raised after the row committed")
            parked.set()
            await asyncio.sleep(0.05)  # the drain's cancel lands here, with the row committed

    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        monkeypatch.setattr(engine.store, "record_audit", _committed_then_raised)
        upload = c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
        if ending == "raised":
            assert (await upload).status_code == 500
        else:
            await _drain_while_parked(app, upload, parked, label="upload.create audit", grace=5.0)
    assert await app.state.upload_store.list_files() == []
    [created] = await engine.store.list_audit(action="upload.create")
    fid = json.loads(str(created["detail"]))["file_id"]
    [row] = await engine.store.list_audit(action="upload.delete")
    assert row["actor"] == "system" and row["client"] is None
    detail = json.loads(str(row["detail"]))
    assert detail["file_id"] == fid and detail["uploader"] == "op"
    assert detail["reason"] == "upload.create row failed"
    assert "a.hl7" not in str(row["detail"])


async def test_a_removal_row_that_fails_is_logged_by_file_id(
    engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vault BACKLOG #3740 item 2: when the removal's own ``upload.delete`` row fails too, the
    loss is an ERROR line naming the file id and the lost row, and the create row's failure is
    still what the request answers."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    real_audit = engine.store.record_audit

    async def _both_fail(name: str, **kwargs: Any) -> None:
        if name in {"upload.create", "upload.delete"}:
            raise RuntimeError(f"PROBE: the audit log refused {name}")
        await real_audit(name, **kwargs)

    async with httpx.AsyncClient(
        transport=reproving_transport(PW, app=app, raise_app_exceptions=False),
        base_url="http://t",
    ) as c:
        h = await _login(c, "op")
        monkeypatch.setattr(engine.store, "record_audit", _both_fail)
        with caplog.at_level(logging.ERROR, logger="messagefoundry.api.app"):
            r = await c.post("/uploads", files={"file": ("a.hl7", BATCH, "text/plain")}, headers=h)
    assert r.status_code == 500
    assert await app.state.upload_store.list_files() == []
    [lost] = [rec for rec in caplog.records if "upload.delete row for its removal" in rec.message]
    assert "Lost row: action=upload.delete actor=system" in lost.message
    assert "may still be stored" not in lost.message  # the removal answered
    assert "a.hl7" not in lost.message
    assert lost.exc_info is not None and "upload.delete" in str(lost.exc_info[1])


async def test_a_removal_cancelled_while_its_thread_runs_still_reports_the_pair_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vault BACKLOG #3740 item 2: the removal waits out its thread when it is cancelled, as by a
    straggler drain. Its answer was dropped there, so a pair that was gone read as kept, and the
    caller wrote no ``upload.delete`` row for it."""
    import threading

    store = UploadStore(tmp_path / "uploads", IdentityCipher(), max_bytes=4096)
    meta = await store.save(data=b"x\n", filename="a.txt", uploader="op", uploader_id="u-op")
    started, go = threading.Event(), threading.Event()
    real = store._discard_cancelled_sync

    def _slow(file_id: str) -> bool:
        started.set()
        go.wait(5.0)
        return real(file_id)

    monkeypatch.setattr(store, "_discard_cancelled_sync", _slow)
    removal = asyncio.ensure_future(store._discard_under_lock(meta.file_id))
    await asyncio.to_thread(started.wait, 5.0)
    removal.cancel()
    await asyncio.sleep(0)
    go.set()
    assert await asyncio.wait_for(removal, 5.0) is True
    assert await store.list_files() == []
    # A pair something else already removed, such as an operator's delete, owes no second row.
    assert real(meta.file_id) is False


@_BREAKS
async def test_a_409_names_the_unreadable_uploads_it_bills_and_never_their_names(
    engine: Engine, tmp_path: Path, break_body: Callable[[Path], None]
) -> None:
    """BACKLOG #3183: an upload ``rotate-key`` cannot seal bills its uploader's quota but is never
    listed, so an uploader at the cap was refused over files they could not see. The 409 now says
    how many it billed that way and how many bytes they hold. It names no file, and neither does
    the ``upload.reject_quota`` audit row that keeps the same text: the name sits in a plaintext
    sidecar nobody can verify, and an operator may have chosen it to hold a patient identifier."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    root = tmp_path / "uploads"
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        r = await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]  # the test engine is keyless, so this is a plaintext upload
        blob = root / f"{fid}.blob"
        break_body(blob)
        on_disk = blob.stat().st_size if blob.exists() else 0
        # The key is now enabled, and the uploader is at a one-file cap.
        app.state.upload_store = _keyed_store(root, max_files_per_user=1)

        assert (await c.get("/uploads", headers=h)).json()["files"] == []
        r = await c.post("/uploads", files={"file": ("b.hl7", ADT2, "text/plain")}, headers=h)
        assert r.status_code == 409, r.text
        assert f"are not listed: 1, holding {on_disk} bytes" in r.text
        assert "acme" not in r.text and fid not in r.text

    rows = [a for a in await engine.store.list_audit() if a["action"] == "upload.reject_quota"]
    assert len(rows) == 1, rows
    reason = json.loads(str(rows[0]["detail"]))["reason"]
    assert f"holding {on_disk} bytes" in reason
    assert "acme" not in reason and fid not in reason


async def test_a_refused_upload_read_through_a_route_alerts_without_promising_a_seal(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #3183, route level: a by-id read of a plaintext upload on a keyed store reaches the
    ``upload-cipher`` alert through ``store_cipher_refusal_forwarder``. The test installs that
    forwarder on the swapped-in store's cipher itself, so it does not prove ``serve`` wires it.
    The reason offers ``rotate-key``, names what is left when that fails, and names no file."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app
    from messagefoundry.pipeline.alerts import UPLOAD_CIPHER_SUBJECT, store_cipher_refusal_forwarder

    class _Sink:
        def __init__(self) -> None:
            self.reasons: list[tuple[str, str]] = []

        def integrity_drift(self, name: str, *, reason: str, drift_count: int) -> None:
            self.reasons.append((name, reason))

    service = await _make_user(engine, Role.OPERATOR, name="op")
    await _add_user(service, Role.ADMINISTRATOR, name="root")
    root = tmp_path / "uploads"
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    sink = _Sink()
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        ha = await _login(c, "root")
        r = await c.post("/uploads", files={"file": ("acme.hl7", BATCH, "text/plain")}, headers=h)
        fid = r.json()["file_id"]  # the test engine is keyless, so this is a plaintext upload
        keyed = _keyed_store(root)
        keyed._cipher.set_refusal_hook(  # type: ignore[attr-defined]
            store_cipher_refusal_forwarder(sink, asyncio.get_running_loop())  # type: ignore[arg-type]
        )
        app.state.upload_store = keyed  # the key is now enabled

        r = await c.get(f"/uploads/{fid}/messages", headers=ha)
        assert r.status_code == 423, r.text
        await asyncio.sleep(0)  # an off-loop refusal hops onto the loop to alert

    assert sink.reasons, "the by-id read raised no upload-cipher alert"
    for name, reason in sink.reasons:
        assert name == UPLOAD_CIPHER_SUBJECT
        assert "may seal it" in reason and "with the engine stopped" in reason
        assert "unsealed for good, an operator may delete it" in reason
        assert "docs/PHI.md section 3 names at least some kinds neither can remove" in reason
        assert "until" not in reason and "acme" not in reason and fid not in reason


async def test_a_lone_field_value_on_an_upload_browse_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    """BACKLOG #6700: browse_uploaded_file ran make_spec only beside content or field_path, so a
    lone field_value was dropped and the whole file came back as though filtered. Control: beside a
    field path the same value filters to the one matching message."""
    pytest.importorskip("psutil")
    from messagefoundry.api import create_app

    service = await _make_user(engine, Role.OPERATOR, name="op")
    app = create_app(engine, auth=service, store_settings=_uploads_settings(tmp_path))
    transport = reproving_transport(PW, app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        h = await _login(c, "op")
        up = await c.post(
            "/uploads", files={"file": ("acme.hl7", BATCH, "application/octet-stream")}, headers=h
        )
        assert up.status_code == 200, up.text
        fid = up.json()["file_id"]
        lone = await c.post(
            f"/uploads/{fid}/messages/search", json={"field_value": "MRN123"}, headers=h
        )
        assert lone.status_code == 400, lone.text
        assert "field_value needs an HL7 field path" in lone.json()["detail"]
        ok = await c.post(
            f"/uploads/{fid}/messages/search",
            json={"field_path": "PID-3", "field_value": "MRN123"},
            headers=h,
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["matched"] == 1
        # A blank field_value is not a needle, so the browse stays an unfiltered one.
        blank = await c.post(
            f"/uploads/{fid}/messages/search", json={"field_value": "   "}, headers=h
        )
        assert blank.status_code == 200, blank.text
        assert blank.json()["matched"] == 2
        # A content of only spaces is refused, as on origin/main: it must not browse the whole
        # file as though it had filtered it.
        spaces = await c.post(f"/uploads/{fid}/messages/search", json={"content": "   "}, headers=h)
        assert spaces.status_code == 400, spaces.text
