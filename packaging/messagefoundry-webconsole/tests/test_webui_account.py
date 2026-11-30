# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""/ui self-service account: change password and the TOTP MFA lifecycle, BACKLOG #75 phase 4, and its
review-driven regressions."""

from __future__ import annotations

import inspect
import time

import httpx
import pytest
from _ui_clients import HEADERLESS_UI_REQUEST, create_local_user_chosen
from _webui_support import (
    PW,
    _add,
    _client,
    _cookie_login,
    _mint_action,
    _service,
    _uid,
)

from messagefoundry.api import create_app
from messagefoundry.api.security import is_route_gate
from messagefoundry.auth import Role, totp
from messagefoundry.auth.service import (
    STEP_UP_ACTION_MFA_CONFIRM,
    AuthService,
    EnrolmentCodeRefused,
)
from messagefoundry.auth.tokens import hash_token
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry_webconsole.routes import account as account_routes

# --- L4b: self-service account (change password + TOTP MFA lifecycle), #75 phase 4 -----------------
#
# Change-password has NO step-up gate (the current password in the body IS the proof) and its POST is
# in neither continuation registry. MFA enroll/disable are body-less auto_retry actions gated by the
# password-only require_ui_reauth_only (an MFA gate would deadlock first enrollment); the confirm-code
# POST (/verify) is body-carrying with a standalone GET form (/confirm) as its unlock re-entry point.

NEW_PW = "another-strong-test-passphrase"
#: Sent as a program would: no Sec-Fetch-Site, no Origin, so the origin check refuses it.
HEADERLESS = {HEADERLESS_UI_REQUEST: True}


async def _opt_out_service(engine: Engine) -> AuthService:
    """The suite's service under ``[auth].require_action_step_up = false``."""
    service = AuthService(
        engine.store,
        AuthSettings(
            require_mfa=False,
            require_action_step_up=False,
            admin_write_min_interval_seconds=0,
            mfa_verify_min_elapsed_seconds=0,
        ),
    )
    await service.initialize()
    return service


async def _refuse_enrolment_code(*_args: object, **_kwargs: object) -> None:
    """A ``confirm_mfa_enrollment`` stand-in that refuses the enrolment code (ADR 0207)."""
    raise EnrolmentCodeRefused


async def test_account_page_renders(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.get("/ui/account")
        assert r.status_code == 200
        assert "Signed in as op" in r.text
        assert "Not enrolled" in r.text  # MFA posture
        assert 'href="/ui/account/password"' in r.text
        assert 'href="/ui/account"' in r.text  # the nav entry
        # Anonymous → login.
        c.cookies.clear()
        assert (await c.get("/ui/account")).status_code == 303


async def test_password_change_roundtrip(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": NEW_PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/login?e=pwchanged"
        assert 'mf_session=""' in r.headers.get("set-cookie", "")  # cookie cleared
        # Every session was revoked server-side — the old cookie no longer works.
        c.cookies.clear()
        assert (await _cookie_login(c, "op")).headers[
            "location"
        ] == "/ui/login?e=bad"  # old PW dead
        r = await c.post("/ui/login", data={"username": "op", "password": NEW_PW})
        assert r.headers["location"] == "/ui"  # new password signs in


async def test_password_change_wrong_current_rerenders(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post(
            "/ui/account/password",
            data={
                "current_password": "not-the-password-at-all",
                "new_password": NEW_PW,
                "new_password2": NEW_PW,
            },
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 403
        assert "current password is incorrect" in r.text
        assert NEW_PW not in r.text  # passwords are never echoed back
        # Unchanged: the old password still logs in.
        c.cookies.clear()
        assert (await _cookie_login(c, "op")).headers["location"] == "/ui"


async def test_password_change_policy_and_mismatch(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": "short", "new_password2": "short"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "password must" in r.text
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": "different"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "do not match" in r.text
        # Neither attempt changed anything.
        c.cookies.clear()
        assert (await _cookie_login(c, "op")).headers["location"] == "/ui"


async def test_password_change_rejects_cross_site(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": NEW_PW},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert r.status_code == 403


async def test_must_change_account_is_confined_to_rotation(engine: Engine) -> None:
    # A must-change account: login lands on the rotation page, every other /ui route bounces back
    # there, and completing the rotation releases it (browser-only — no desktop console needed).
    service = await _service(engine)
    await create_local_user_chosen(
        service,
        username="fresh",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )  # create_local_user leaves must_change_password=True
    async with _client(engine, service) as c:
        r = await _cookie_login(c, "fresh")
        assert r.headers["location"] == "/ui/account/password"  # login → rotation page
        for path in ("/ui", "/ui/account", "/ui/messages"):
            r = await c.get(path)
            assert r.status_code == 303, path
            assert r.headers["location"] == "/ui/account/password", path
        r = await c.get("/ui/account/password")
        assert r.status_code == 200
        assert "must be changed before you can continue" in r.text  # the forced variant
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": NEW_PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/login?e=pwchanged"
        c.cookies.clear()
        r = await c.post("/ui/login", data={"username": "fresh", "password": NEW_PW})
        assert r.headers["location"] == "/ui"  # released
        assert (await c.get("/ui")).status_code == 200


async def test_mfa_enroll_confirm_disable_lifecycle(engine: Engine) -> None:

    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # 7.5.1: the login window no longer unlocks a factor bind — enroll needs a fresh action grant.
        assert (
            await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        ).status_code == 303
        await _mint_action(c, "/ui/account/mfa/enroll")
        # Enroll: stages a secret and renders it once. The enroll proof is spent, so the page posts
        # a code-less Continue to the confirm gate in place of a code form that would drop the code
        # (BACKLOG #5931).
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        assert "Secret:" in r.text and "otpauth://" in r.text
        assert 'action="/ui/account/mfa/verify"' in r.text and 'name="code"' not in r.text
        uid = await _uid(service, "op")
        secret = await service.store.get_totp_secret(uid)
        # The staged secret is what the page shows: the bare key, without the parameters the cell
        # also records (BACKLOG #3422).
        assert secret and totp.parse_enrolment(secret)[0] in r.text
        # Confirm with a live code → recovery codes shown once; MFA active. Needs the MFA_CONFIRM grant.
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200
        assert "Recovery codes" in r.text or "MFA is active" in r.text
        assert "shown once" in r.text
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled
        r = await c.get("/ui/account")
        assert "Enabled" in r.text and "recovery code(s) remaining" in r.text
        # Disable: full step-up bound to MFA_DISABLE. The session is MFA-verified (confirm marked it),
        # so the reauth is password-only (no code demand, core.py:610), then the grant lets it through.
        assert (
            await c.post("/ui/account/mfa/disable", headers={"Sec-Fetch-Site": "same-origin"})
        ).status_code == 303
        await _mint_action(c, "/ui/account/mfa/disable")
        r = await c.post("/ui/account/mfa/disable", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303 and r.headers["location"] == "/ui/account?m=mfa_off"
        user = await service.store.get_user(uid)
        assert user is not None and not user.totp_enabled
        assert "MFA disabled." in (await c.get("/ui/account?m=mfa_off")).text


async def test_mfa_verify_wrong_code_and_no_enrollment(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # No enrollment staged yet → back to the account page with the service's message (mint the
        # MFA_CONFIRM grant first, else the verify bounces to reauth before reaching its body).
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "no enrollment in progress" in r.text
        # Stage one, then a wrong (non-numeric) code re-renders the confirm form; MFA stays off.
        await _mint_action(c, "/ui/account/mfa/enroll")
        await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "badcod"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "Invalid code." in r.text
        uid = await _uid(service, "op")
        user = await service.store.get_user(uid)
        assert user is not None and not user.totp_enabled


async def test_a_driver_value_error_on_the_console_confirm_is_not_shown_on_the_page(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED when: the console's confirm renders a bare ``ValueError``, such as aiosqlite's closed
    connection, on the account page as a 400 with the driver's text (BACKLOG #8156 items 12, 15).
    It goes to the engine's generic 500 instead. The service's own refusals are subclasses, and
    ``test_mfa_verify_wrong_code_and_no_enrollment`` pins that they still render with a 400."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)

    async def closed_connection(*_args: object, **_kwargs: object) -> None:
        raise ValueError("no active connection")

    app = create_app(engine, auth=service, serve_ui=True, webauthn_rp_from_request=True)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        await _cookie_login(c, "op")
        monkeypatch.setattr(service, "confirm_mfa_enrollment", closed_connection)
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 500, r.text
        assert "no active connection" not in r.text


async def test_mfa_confirm_form_is_unlock_reentry(engine: Engine) -> None:
    # The standalone GET confirm form never re-shows the secret, and the L4b actions sit in the
    # right continuation registries (password POST in NEITHER).
    from messagefoundry_webconsole import is_safe_ui_action, is_unlock_action

    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    create_app(engine, auth=service, serve_ui=True)
    assert is_safe_ui_action("/ui/account/mfa/enroll")
    assert is_safe_ui_action("/ui/account/mfa/disable")
    assert is_unlock_action("/ui/account/mfa/confirm")
    assert not is_safe_ui_action("/ui/account/mfa/confirm")
    assert not is_unlock_action("/ui/account/mfa/verify")
    assert not is_safe_ui_action("/ui/account/password")
    assert not is_unlock_action("/ui/account/password")
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        uid = await _uid(service, "op")
        secret = await service.store.get_totp_secret(uid)
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200
        assert secret is not None and secret not in r.text  # the secret is never re-shown
        assert 'action="/ui/account/mfa/verify"' in r.text
        # Nor on the code-form variant, which the page renders once the confirm proof is held.
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and 'name="code"' in r.text
        assert secret not in r.text


async def test_first_enrolment_code_is_accepted_after_the_confirm_reauth(engine: Engine) -> None:
    """BACKLOG #5931: the operator's FIRST code turns TOTP on, after the confirm re-auth the enroll
    page sends them to.

    RED when: the enroll page renders the code form while the session holds no MFA_CONFIRM grant,
    so the code posts into the confirm gate, which 303s to re-auth and drops it. Driven through the
    page's own Continue button, with no test-side continuation, so the gate's refusal of that
    code-less post is what issued it."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and "Secret:" in r.text
        assert 'name="code"' not in r.text  # nowhere to type a code the gate would drop
        assert 'action="/ui/account/mfa/verify"' in r.text and ">Continue<" in r.text
        r = await c.post("/ui/account/mfa/verify", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        # The re-auth page continues (a password form, not the open-it-from-the-console page).
        r = await c.get("/ui/reauth", params={"next": "/ui/account/mfa/confirm"})
        assert r.status_code == 200 and 'name="password"' in r.text
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/account/mfa/confirm", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/account/mfa/confirm"
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and 'action="/ui/account/mfa/verify"' in r.text
        # The confirm page carries the code field itself, not only a form posting to verify.
        assert 'name="code"' in r.text
        uid = await _uid(service, "op")
        secret = await service.store.get_totp_secret(uid)
        assert secret is not None
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "shown once" in r.text
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled


async def test_enrolment_still_takes_two_separate_single_use_proofs(engine: Engine) -> None:
    """BACKLOG #5931 keeps ADR 0077's two proofs: one for enroll, one for confirm, each spent once.

    RED when: either proof is skipped. Enroll without its grant must re-auth; a valid code after
    only the ENROLL proof must re-auth, so the enroll proof never covers the confirm; and a confirm
    proof a refused code spent must not carry a second code."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    uid = await _uid(service, "op")
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # Proof 1 is required: no enroll grant, no staged secret.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        secret = await service.store.get_totp_secret(uid)
        assert secret is not None
        # Proof 2 is required: a valid code with only the enroll proof spent is refused at the gate.
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        user = await service.store.get_user(uid)
        assert user is not None and not user.totp_enabled
        # Proof 2 is single-use: a refused code spends it, and the re-rendered page offers the
        # Continue to a fresh re-auth rather than taking a code the gate would drop.
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "badcod"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "Invalid code." in r.text
        assert ">Continue<" in r.text and 'name="code"' not in r.text
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        user = await service.store.get_user(uid)
        assert user is not None and not user.totp_enabled


async def test_a_refused_enrolment_code_rerenders_the_continue_under_the_default(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0207's refusal re-render on the verify route, under the default action binding: a 400
    carrying the refusal, and the Continue to a fresh re-auth in the form's place, because the gate
    spent the confirm proof before the service refused the enrolment code (BACKLOG #5931).

    RED when: the refusal branch renders the code form while no confirm proof is held, so the next
    code would post into a gate that drops it, or the refusal is not answered on the confirm page."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        monkeypatch.setattr(service, "confirm_mfa_enrollment", _refuse_enrolment_code)
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456", "enrolment_code": "not-the-code"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400
        assert "Confirm enrollment" in r.text and "needs a one-time enrolment code" in r.text
        assert ">Continue<" in r.text and 'name="code"' not in r.text
        assert 'name="enrolment_code"' not in r.text


async def test_a_refused_enrolment_code_rerenders_both_fields_under_the_opt_out(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under ``[auth].require_action_step_up = false`` no proof was spent, so the refusal re-render
    keeps the code form, and with it the enrolment-code field, for a retry (ADR 0207, BACKLOG
    #5931).

    RED when: the refusal branch drops the enrolment-code field or the code form."""
    service = await _opt_out_service(engine)
    await _add(service, "op", Role.OPERATOR)

    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        monkeypatch.setattr(service, "confirm_mfa_enrollment", _refuse_enrolment_code)
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456", "enrolment_code": "not-the-code"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and "needs a one-time enrolment code" in r.text
        assert "Confirm enrollment" in r.text
        assert 'name="code"' in r.text and 'name="enrolment_code"' in r.text
        assert ">Continue<" not in r.text


async def test_the_confirm_page_offers_continue_while_no_confirm_proof_is_held(
    engine: Engine,
) -> None:
    """BACKLOG #5931 closing step 1: the confirm GET, reached with a fresh session window but no
    confirm proof held (here Back after a refused code spent it), offers the Continue to a fresh
    re-auth rather than a code form whose code the gate would drop. Once the re-auth mints the
    proof, the same page carries the code form.

    RED when: the confirm GET renders the code form without peeking the confirm proof."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "badcod"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400  # the refused code spent the confirm proof
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and "Confirm enrollment" in r.text
        assert ">Continue<" in r.text and 'name="code"' not in r.text
        assert "To enter a code" in r.text and "try a code again" not in r.text
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and 'name="code"' in r.text and ">Continue<" not in r.text


async def test_the_confirm_page_keeps_the_code_form_under_the_opt_out_while_binding_is_blocked(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under ``[auth].require_action_step_up = false`` the confirm GET keeps main's code form even
    when the factor-binding refusal blocks the confirm proof, as for an MFA-pending session on an
    account that holds a factor (BACKLOG #5931). There the code-less Continue's post is not sent to
    the re-auth, so once the block cleared it would be checked as a wrong code.

    RED when: the confirm GET decides the form from the proof peek alone under the opt-out."""
    service = await _opt_out_service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200

        async def blocked(_token: str | None, _action: str) -> bool:
            return True

        monkeypatch.setattr(service, "factor_binding_is_blocked", blocked)
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and 'name="code"' in r.text and ">Continue<" not in r.text


async def test_empty_code_continue_with_a_held_grant_spends_nothing(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #5931 (Lander hold on PR 2933): the code-less Continue posted while the confirm grant
    is already held, from another tab or after Back, goes to the re-auth. It spends no grant, checks
    no code, writes no ``auth.mfa_failed`` row and draws no ``allow_reauth_attempt``.

    RED when: the empty code reaches the confirm gate or ``confirm_mfa_enrollment``. The gate would
    spend the held grant, the check of ``""`` would write a false ``auth.mfa_failed`` row and draw
    the per-actor attempt budget. A real code posted after the empty ones still finds the grant."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    uid = await _uid(service, "op")
    charged: list[str] = []
    allow = service.allow_reauth_attempt

    def counting_allow(actor: str) -> bool:
        charged.append(actor)
        return allow(actor)

    monkeypatch.setattr(service, "allow_reauth_attempt", counting_allow)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and ">Continue<" in r.text
        secret = await service.store.get_totp_secret(uid)
        assert secret is not None
        await _mint_action(c, "/ui/account/mfa/confirm")  # the grant is now held
        charged.clear()
        for data in ({}, {"code": ""}, {"code": "   "}):
            r = await c.post(
                "/ui/account/mfa/verify", data=data, headers={"Sec-Fetch-Site": "same-origin"}
            )
            assert r.status_code == 303
            assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        assert await engine.store.list_audit(action="auth.mfa_failed", limit=50) == []
        assert charged == []
        # The grant was not spent: the first real code still turns TOTP on with no new re-auth.
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "shown once" in r.text
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled


def test_the_empty_code_check_is_the_verify_gates_own_hook(engine: Engine) -> None:
    """RED when: the empty-code check runs anywhere but inside the verify gate, as its
    ``before_spend`` hook (BACKLOG #5931). A check ahead of the gate needs its own copy of the
    gate's base, which can drift from it, and resolves the session a second time."""
    app = create_app(engine, auth=None, serve_ui=True, webauthn_rp_from_request=True)
    route = next(
        r
        for r in app.routes
        if getattr(r, "path", None) == "/ui/account/mfa/verify"
        and "POST" in getattr(r, "methods", ())
    )
    calls = [d.call for d in route.dependant.dependencies]  # type: ignore[attr-defined]
    gates = [c for c in calls if is_route_gate(c)]
    assert len(gates) == 1
    # The endpoint itself declares the service and the gate and nothing else, read off its own
    # parameters, so a dependency from any module ahead of the gate is caught.
    declared = [
        p.default.dependency
        for p in inspect.signature(route.endpoint).parameters.values()  # type: ignore[attr-defined]
        if hasattr(p.default, "dependency")
    ]
    assert declared == [account_routes._service, gates[0]], declared
    gate_vars = inspect.getclosurevars(gates[0]).nonlocals
    assert gate_vars["action"] == STEP_UP_ACTION_MFA_CONFIRM
    assert gate_vars["before_spend"] is account_routes._no_code_posted
    assert gate_vars["continuation"](None) == "/ui/account/mfa/confirm"


async def test_a_verify_post_resolves_its_session_once(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One verify post resolves its session once, with a code or without (BACKLOG #5931).

    RED when: a check ahead of the gate probes the session before the gate's base resolves it
    again."""
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200
        resolved: list[bool] = []
        real = service.identity_for_token

        async def counting(token: str | None, *, activity: bool = True) -> object:
            resolved.append(activity)
            return await real(token, activity=activity)

        monkeypatch.setattr(service, "identity_for_token", counting)
        for data, answer in (({"code": ""}, 303), ({"code": "badcod"}, 400)):
            await _mint_action(c, "/ui/account/mfa/confirm")
            resolved.clear()
            r = await c.post(
                "/ui/account/mfa/verify", data=data, headers={"Sec-Fetch-Site": "same-origin"}
            )
            assert r.status_code == answer, data
            assert len(resolved) == 1, (data, resolved)


async def test_an_empty_code_from_a_dead_cookie_gets_the_gates_login_redirect(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cookie that signs nothing in gets the gate's login redirect for an empty code exactly as
    for a real one, never the origin 403, and the check reads no body for it: the session is
    resolved before the body or the origin (the console's sign-in-before-body order, BACKLOG
    #5931).

    RED when: the empty-code check checks the origin before the session (a 403), or reads the body
    before it (the form parser is called)."""
    service = await _service(engine)
    parsed: list[str] = []
    form_pairs = account_routes._form_pairs

    async def counting_form_pairs(request: object) -> list[tuple[str, str]]:
        parsed.append("body")
        return await form_pairs(request)  # type: ignore[arg-type]

    monkeypatch.setattr(account_routes, "_form_pairs", counting_form_pairs)
    async with _client(engine, service) as c:
        c.cookies.set("mf_session", "not-a-session-token")
        for data in ({"code": "123456"}, {"code": ""}, {}):
            r = await c.post("/ui/account/mfa/verify", data=data, extensions=HEADERLESS)
            assert r.status_code == 303, data
            # "expired" names a presented cookie that resolved to nothing, not an absent one.
            assert r.headers["location"] == "/ui/login?e=expired", data
    assert parsed == []


async def test_an_empty_code_from_a_must_change_session_gets_its_confinement(
    engine: Engine,
) -> None:
    """A must-change session posting an empty code with no Origin is sent to its change-password
    page, as the gate sends it for a real code, not refused by the origin check first (BACKLOG
    #5931).

    RED when: the empty-code check runs the origin check before the gate's base."""
    service = await _service(engine)
    await create_local_user_chosen(
        service,
        username="fresh",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.VIEWER.value],
        actor="test",
    )  # create_local_user leaves must_change_password=True
    async with _client(engine, service) as c:
        r = await _cookie_login(c, "fresh")
        assert r.headers["location"] == "/ui/account/password"
        for data in ({"code": "123456"}, {"code": ""}, {}):
            r = await c.post("/ui/account/mfa/verify", data=data, extensions=HEADERLESS)
            assert r.status_code == 303, data
            assert r.headers["location"] == "/ui/account/password", data


async def test_an_empty_code_under_the_opt_out_is_checked_as_before(engine: Engine) -> None:
    """Under ``[auth].require_action_step_up = false`` there is no grant to spend, so an empty code
    is not sent to the re-auth: the route checks it and answers "Invalid code." as main does
    (BACKLOG #5931)."""
    service = await _opt_out_service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and 'name="code"' in r.text
        r = await c.post(
            "/ui/account/mfa/verify", data={"code": ""}, headers={"Sec-Fetch-Site": "same-origin"}
        )
        assert r.status_code == 400 and "Invalid code." in r.text and 'name="code"' in r.text


async def test_enroll_page_keeps_the_code_form_under_the_opt_out(engine: Engine) -> None:
    """Under ``[auth].require_action_step_up = false`` the confirm gate is the session window, which
    the enroll re-auth left fresh, so the enroll page keeps its code form and the first code turns
    TOTP on with no second re-auth (BACKLOG #5931)."""
    service = await _opt_out_service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and 'name="code"' in r.text
        uid = await _uid(service, "op")
        secret = await service.store.get_totp_secret(uid)
        assert secret is not None
        # The confirm page keeps the form too: under the opt-out the window is the proof.
        r = await c.get("/ui/account/mfa/confirm")
        assert r.status_code == 200 and 'name="code"' in r.text and ">Continue<" not in r.text
        # A wrong code keeps the form too: the window still holds, so no re-auth is owed.
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "badcod"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 400 and 'name="code"' in r.text
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "shown once" in r.text


async def test_stale_reauth_only_bounces_to_reauth(engine: Engine) -> None:
    # require_ui_reauth_only_action under a stale window: enroll (body-less) carries its own path;
    # the body-carrying verify maps to its unlock confirm form via reauth_next.
    #
    # NOT the require_mfa=False shape of the step-up twins (BACKLOG #1850), and the _action suffix
    # in that factory name is the load-bearing part. Its base passes allow_mfa_pending=True
    # precisely so an un-enrolled account can reach the route that enrolls it -- there is no MFA leg
    # to take out, and require_mfa=False would pin nothing here. Under ADR 0077 the gate reads
    # has_action_step_up, never has_recent_step_up, so the negative window is load-bearing only
    # through the GRANT's TTL, which _grant_action_step_up sets to now + step_up_max_age_seconds.
    # So each lane below is driven TWICE (BACKLOG #1851): an ungranted arm, which bounces under
    # every window and therefore measures the window not at all, and a minted arm, which bounces
    # only because the negative window expired the grant on its way out of the mint.
    service = AuthService(
        engine.store, AuthSettings(admin_write_min_interval_seconds=0, step_up_max_age_seconds=-1)
    )
    await service.initialize()
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # Arm 1, ungranted and window-independent, kept when the minted arm was added. The ENROLL
        # half of it is driven independently by test_require_mfa_unenrolled_can_enroll_end_to_end
        # under a DEFAULT window -- which is also the proof that the -1 above changed nothing here
        # before arm 2 existed. The VERIFY half is why this arm stays: every other verify POST in
        # this file mints a grant first, to get past this very refusal. That is a census of the
        # file, not a proof about the suite, so re-measure before deleting the arm.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"
        # Arm 2: a grant IS minted, and the negative window has already expired it. Not read back
        # with has_action_step_up -- that read POPS the grant (single-use), so checking it here
        # would consume what the route must find and the gate would go untested. The re-auth
        # response is the non-destructive evidence instead: 200 plus the auto-submit form for a
        # body-less auto_retry action, 303 to the target for an unlock one. BOTH halves are
        # asserted, because a WRONG password also answers 200 -- pages.reauth carrying an error.
        minted = await _mint_action(c, "/ui/account/mfa/enroll")
        assert minted.status_code == 200
        assert 'action="/ui/account/mfa/enroll"' in minted.text
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"
        # The verify lane, both arms again. Its grant binds to the REGISTERED confirm action, never
        # to the body-carrying verify path -- deliberately not a continuation, so /ui/reauth would
        # mint nothing for it. That is the same mapping reauth_next applies to the refusal.
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        minted = await _mint_action(c, "/ui/account/mfa/confirm")
        assert minted.status_code == 303
        assert minted.headers["location"] == "/ui/account/mfa/confirm"
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        # The change-password POST has NO step-up gate, but under require_mfa this account holds no
        # TOTP, so it is sent to enrol first (ADR 0197 Amendment A, AC-A3) -- not refused by the
        # stale window, which it never reaches.
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": NEW_PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/account?m=enroll_first"


async def test_reauth_never_demands_code_from_unenrolled_user(engine: Engine) -> None:
    # The deadlock fix, half 1: a require_mfa deployment with an UNENROLLED user under a stale
    # window — the reauth page must ask for the password only (the user has no authenticator yet),
    # and a password-only re-auth must unlock the enroll action. (The -1 window keeps step-up
    # permanently stale, so the enroll completion itself is the next test, under a normal window.)
    service = AuthService(engine.store, AuthSettings(require_mfa=True, step_up_max_age_seconds=-1))
    await service.initialize()
    await _add(service, "boss", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "boss")
        # Stale window → enroll bounces to reauth (issuing the continuation, vault BACKLOG #2764);
        # the form must NOT demand a TOTP code.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"
        r = await c.get("/ui/reauth", params={"next": "/ui/account/mfa/enroll"})
        assert r.status_code == 200
        assert 'name="password"' in r.text
        assert 'name="code"' not in r.text  # nothing to type — no authenticator exists yet
        # Password-only re-auth unlocks the body-less enroll action (auto-submit page).
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/account/mfa/enroll", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "data-autosubmit" in r.text


async def test_require_mfa_unenrolled_can_enroll_end_to_end(engine: Engine) -> None:
    # The deadlock fix, half 2 — the TRUE production flow: under require_mfa an MFA-pending session
    # deliberately gets NO step-up freshness from login (WP-14: a stolen pre-MFA token must not bind
    # an attacker's authenticator), so browser enrollment goes login → enroll → reauth (password
    # ONLY, no impossible code demand) → auto-retried enroll → confirm — completing end-to-end.

    service = AuthService(
        engine.store,
        AuthSettings(
            admin_write_min_interval_seconds=0, mfa_verify_min_elapsed_seconds=0, require_mfa=True
        ),
    )
    await service.initialize()
    await _add(service, "boss", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "boss")
        # The MFA-pending session has no step-up freshness → enroll bounces to reauth.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"
        # The reauth form asks for the password ONLY (no authenticator exists yet — the fix).
        r = await c.get("/ui/reauth", params={"next": "/ui/account/mfa/enroll"})
        assert r.status_code == 200 and 'name="code"' not in r.text
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/account/mfa/enroll", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "data-autosubmit" in r.text  # auto-retry the enroll
        # The re-POSTed enroll now succeeds inside the refreshed window.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and "Secret:" in r.text
        uid = await _uid(service, "boss")
        secret = await service.store.get_totp_secret(uid)
        assert secret is not None
        # Confirm needs its OWN grant (MFA_CONFIRM) — a second password re-proof, the exact enroll→
        # confirm two-reauth friction ADR 0077 accepts. The staged-but-unconfirmed secret keeps
        # mfa.enabled False, so this reauth stays password-only (no impossible code demand).
        await _mint_action(c, "/ui/account/mfa/confirm")
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": _totp_not_near_a_step_boundary(secret)},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 200 and "shown once" in r.text
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled


async def test_ui_factor_bind_is_single_use(engine: Engine) -> None:
    # 7.5.1: a /ui factor-action grant is single-use — after one enroll bind consumes it, a second
    # enroll POST re-prompts (303 to reauth) rather than riding the login window.
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _mint_action(c, "/ui/account/mfa/enroll")
        assert (
            await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        ).status_code == 200  # consumes the grant
        # The grant is spent → a second enroll bounces to reauth (the login window never unlocks it).
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/enroll"


async def test_ui_factor_bind_opt_out_uses_window(engine: Engine) -> None:
    # 7.5.1 opt-out: with [auth].require_action_step_up=False the /ui twins fall back to the session
    # window, so a fresh login unlocks the enroll bind directly (byte-identical to pre-amendment /ui).
    service = AuthService(
        engine.store, AuthSettings(require_mfa=False, require_action_step_up=False)
    )
    await service.initialize()
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 200 and "Secret:" in r.text


@pytest.mark.parametrize("action_step_up", (True, False), ids=("enforced", "opted-out"))
async def test_ui_factor_bind_needs_the_existing_factor_whatever_the_knob_says(
    engine: Engine, action_step_up: bool
) -> None:
    """The /ui twin of the engine's 6.3.3 factor-binding refusal.

    RED when: the ``factor_binding_is_blocked`` refusal leaves ``_ui_action_step_up_ok``. The
    ``opted-out`` arm is the regression that matters: under
    ``[auth].require_action_step_up = false`` this lane's whole gate is the session window, so a
    refreshed window alone would let an MFA-pending session bind a NEW factor on an account that
    already holds one -- and the confirm ceremony then promotes it to MFA-satisfied.

    The window is stamped directly rather than staged through a ceremony, because the reachable
    chain crosses planes and the crossing is not what this test is about: /ui and the JSON API share
    one session store, so somebody holding the password signs in at /ui, replays that same session
    token as a Bearer to ``POST /me/reauth`` (MFA-exempt, and purpose-less so the mint-time guard
    never fires), and comes back to the cookie lane with the window fresh. What this pins is that
    the /ui gate must not open on a fresh window alone, however the window got there.

    The victim holds a PASSKEY rather than a TOTP secret for the reason the JSON twin gives: against
    a TOTP holder the enroll route refuses on its own with a 400, so a 303 assertion would grade a
    gate that is wide open. Measured against the unfixed code, the opted-out arm stages a secret and
    returns **200** on the TOTP enroll lane.
    """
    from messagefoundry.store.store import WebAuthnCredential

    service = AuthService(
        engine.store, AuthSettings(require_mfa=False, require_action_step_up=action_step_up)
    )
    await service.initialize()
    await _add(service, "vic", Role.OPERATOR)

    # The victim really holds a factor, so the enrollment deadlock carve-out does not cover them.
    uid = await _uid(service, "vic")
    await engine.store.add_webauthn_credential(
        WebAuthnCredential(
            credential_id_hash="ui-vic-passkey-hash",
            credential_id="ui-vic-passkey-id-b64url",
            user_id=uid,
            rp_id="t",
            public_key="cose-public-key-b64url",
            sign_count=0,
            transports=None,
            device_type="multi_device",
            backed_up=True,
            label="yubikey",
            aaguid="aaguid-0000",
            created_at=1000.0,
            last_used_at=None,
        )
    )
    assert await service.store.has_webauthn_credentials(uid) is True

    async with _client(engine, service) as c:
        r = await _cookie_login(c, "vic")  # the attacker knows the password and nothing else
        assert r.status_code == 303
        tok = c.cookies.get("mf_session")
        assert tok is not None
        await service.store.mark_session_reauthed(hash_token(tok))
        # The positive controls. Without them a refusal for some OTHER reason -- a stale window, a
        # spent grant -- would read as this guard working and the opted-out arm would pass anyway.
        assert await service.has_recent_step_up(tok) is True
        assert await service.mfa_satisfied(tok) is False

        for path, continuation in (
            ("/ui/account/mfa/enroll", "/ui/account/mfa/enroll"),
            ("/ui/account/webauthn/enroll", "/ui/account/webauthn/enroll"),
        ):
            r = await c.post(path, headers={"Sec-Fetch-Site": "same-origin"})
            assert r.status_code == 303, f"{path} bound a factor on the password alone"
            assert r.headers["location"] == f"/ui/reauth?next={continuation}"
        # The confirm lane is refused on its own, not merely starved of a staged secret.
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "000000"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/confirm"
        # No promotion happened: the session is still behind the 6.3.3 gate.
        assert await service.mfa_satisfied(tok) is False


# --- L4b review-driven regressions (adversarial review: 2 behavior bugs + coverage gaps) -----------


async def _enroll_mfa(c: httpx.AsyncClient, service: AuthService, username: str) -> str:
    """Enroll + confirm TOTP for `username` via the /ui flow; return the secret (for later codes).

    7.5.1 (ADR 0077): each factor bind now needs its own single-use action grant — mint MFA_ENROLL
    before enroll and MFA_CONFIRM before verify (the login window no longer unlocks factor binding)."""

    await _mint_action(c, "/ui/account/mfa/enroll")
    r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 200, r.text
    uid = await _uid(service, username)
    secret = await service.store.get_totp_secret(uid)
    assert secret is not None
    await _mint_action(c, "/ui/account/mfa/confirm")
    r = await c.post(
        "/ui/account/mfa/verify",
        data={"code": _totp_not_near_a_step_boundary(secret)},
        headers={"Sec-Fetch-Site": "same-origin"},
    )
    assert r.status_code == 200, r.text
    return secret


def _totp_not_near_a_step_boundary(secret: str, *, margin: float = 3.0) -> str:
    """A TOTP code with enough of its step left to survive the round trip.

    ``[auth].totp_skew_steps`` defaults to **0** — strict current-step only, deliberately, so that
    tolerating a fast-clock code cannot advance the single-use high-water mark (SEC-014). That makes
    every ``totp(secret)`` computed near a step boundary a race: the code is minted in step N and
    verified in step N+1, and the server correctly rejects it (400). It is not a product defect, but
    it makes any test that enrolls MFA fail a few percent of the time — which is how it blocked PRs
    that touch nothing near auth.

    Waiting out the remaining sliver of the step (never more than ``margin`` seconds) makes the helper
    deterministic without widening the product's replay window.
    """
    from messagefoundry.auth import totp as _totp_mod

    period = _totp_mod.DEFAULT_PERIOD
    remaining = period - (time.time() % period)
    if remaining < margin:
        time.sleep(remaining + 0.05)
    return _totp_mod.totp(secret)


async def test_reauth_confines_must_change_session(engine: Engine) -> None:
    # Review bug [0]: /ui/reauth (GET+POST) must mirror require_ui's must-change confinement — the JSON
    # /me/reauth twin refuses a must-change session, so the /ui gate must not be weaker.
    service = await _service(engine)
    await create_local_user_chosen(
        service,
        username="fresh",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.OPERATOR.value],
        actor="test",
    )  # must_change_password stays True
    async with _client(engine, service) as c:
        await _cookie_login(c, "fresh")
        r = await c.get("/ui/reauth", params={"next": "/ui/messages/M1/replay"})
        assert r.status_code == 303 and r.headers["location"] == "/ui/account/password"
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/messages/M1/replay", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/account/password"


async def test_required_unenrolled_full_stepup_routes_to_enroll_not_loop(engine: Engine) -> None:
    # Review bug [1]: under require_mfa an unenrolled user hitting a FULL-step-up action must be sent to
    # enroll — never a password form that "accepts" the credential then bounces straight back forever.
    service = AuthService(engine.store, AuthSettings(require_mfa=True))
    await service.initialize()
    await _add(service, "boss", Role.ADMINISTRATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "boss")
        # A full-step-up admin form (L4a) → require_ui_step_up bounces to /ui/reauth...
        r = await c.get("/ui/users/new")
        assert r.status_code == 303 and r.headers["location"] == "/ui/reauth?next=/ui/users/new"
        # ...and /ui/reauth sends an unenrolled required user to enroll, not a looping password form.
        r = await c.get("/ui/reauth", params={"next": "/ui/users/new"})
        assert r.status_code == 303 and r.headers["location"] == "/ui/account?m=enroll_first"
        # The POST does the same BEFORE consuming a rate-limit token (no correct-password → 429 loop).
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/users/new", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/account?m=enroll_first"
        assert "enroll an authenticator" in (await c.get("/ui/account?m=enroll_first")).text
        # But the enrollment path (step_up=False) is NOT diverted — password-only reauth still unlocks it.
        r = await c.get("/ui/reauth", params={"next": "/ui/account/mfa/enroll"})
        assert r.status_code == 200 and 'name="code"' not in r.text


async def test_reauth_demands_code_from_enrolled_unverified_session(engine: Engine) -> None:
    # WP-14 positive case: an ENROLLED-but-unverified session must still get the TOTP code demand
    # (the enrolled-aware condition must not have weakened the code requirement).
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, mfa_verify_min_elapsed_seconds=0),
    )
    await service.initialize()
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _enroll_mfa(c, service, "op")
        # A fresh login is enrolled but NOT MFA-verified (login leaves the 2nd factor pending).
        c.cookies.clear()
        await _cookie_login(c, "op")
        r = await c.get("/ui/reauth", params={"next": "/ui/messages/M1/replay"})
        assert r.status_code == 200
        assert 'name="password"' in r.text and 'name="code"' in r.text  # BOTH factors demanded


async def test_disable_mfa_enforces_full_stepup_when_stale(engine: Engine) -> None:
    # Disable is require_ui_step_up (full step-up incl. MFA), matching the JSON DELETE /me/mfa: an
    # enrolled-but-unverified session is bounced to /ui/reauth, and MFA stays on until re-verified.
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, mfa_verify_min_elapsed_seconds=0),
    )
    await service.initialize()
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _enroll_mfa(c, service, "op")
        uid = await _uid(service, "op")
        c.cookies.clear()  # a fresh (enrolled, MFA-unverified) session
        await _cookie_login(c, "op")
        r = await c.post("/ui/account/mfa/disable", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303
        assert r.headers["location"] == "/ui/reauth?next=/ui/account/mfa/disable"
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled  # still on — the gate held


async def test_disabling_the_LAST_factor_renders_the_page_not_raw_json(engine: Engine) -> None:
    """BACKLOG #1022: this route DELEGATES to the JSON handler, so its refusal arrives as an
    HTTPException -- and without a translation here FastAPI renders that as a bare ``{"detail": ...}``
    into a browser form navigation. Every sibling refusal in this module answers with the account page
    carrying the message; this one did not, so adding the guard to the service made the console worse
    at exactly the moment it started refusing. The remedy is the operator's to act on (enroll another
    factor first), so it has to reach somewhere they can read it.
    """
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, mfa_verify_min_elapsed_seconds=0),
    )  # default posture: require_mfa=True
    await service.initialize()
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        await _enroll_mfa(c, service, "op")
        uid = await _uid(service, "op")
        await _mint_action(c, "/ui/account/mfa/disable")
        r = await c.post("/ui/account/mfa/disable", headers={"Sec-Fetch-Site": "same-origin"})

        assert r.status_code == 400, r.text
        # THE ASSERTION THAT DISCRIMINATES: a raw JSON refusal is also a 400, so the status code
        # alone would pass against the defect. What distinguishes them is the body being a page.
        assert "<html" in r.text.lower(), f"refusal did not render as HTML:\n{r.text[:300]}"
        assert "last second factor" in r.text
        user = await service.store.get_user(uid)
        assert user is not None and user.totp_enabled  # refused, and nothing was stripped


async def test_mfa_posts_reject_cross_site(engine: Engine) -> None:
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # 7.5.1 consume-before-CSRF (ADR 0077): even WITH a fresh action grant, a cross-site POST is
        # rejected by the in-body assert_same_origin (403) — the grant is consumed harmlessly, never a
        # bypass. Minting the grant first keeps this a real assert_same_origin test (not a no-grant 303).
        for path, mint_next in (
            ("/ui/account/mfa/enroll", "/ui/account/mfa/enroll"),
            ("/ui/account/mfa/verify", "/ui/account/mfa/confirm"),
            ("/ui/account/mfa/disable", "/ui/account/mfa/disable"),
        ):
            await _mint_action(c, mint_next)
            r = await c.post(path, headers={"Sec-Fetch-Site": "cross-site"})
            assert r.status_code == 403, path
        uid = await _uid(service, "op")
        assert await service.store.get_totp_secret(uid) is None  # nothing staged


async def test_must_change_confinement_on_posts_and_reauth_continuation(engine: Engine) -> None:
    # Confinement covers POSTs and the /ui/reauth-driven continuation, not just GETs.
    service = await _service(engine)
    await create_local_user_chosen(
        service,
        username="fresh",
        password=PW,
        display_name=None,
        email=None,
        roles=[Role.ADMINISTRATOR.value],
        actor="test",
    )
    async with _client(engine, service) as c:
        await _cookie_login(c, "fresh")
        # A state-changing POST is bounced, not executed.
        r = await c.post("/ui/account/mfa/enroll", headers={"Sec-Fetch-Site": "same-origin"})
        assert r.status_code == 303 and r.headers["location"] == "/ui/account/password"
        uid = await _uid(service, "fresh")
        assert await service.store.get_totp_secret(uid) is None
        # Even the reauth continuation can't be used to slip past confinement.
        r = await c.post(
            "/ui/reauth",
            data={"next": "/ui/account/mfa/enroll", "password": PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 303 and r.headers["location"] == "/ui/account/password"


async def test_l4b_rate_limit_paths(engine: Engine) -> None:
    # The 429 contracts: change-password re-raises the JSON 429 (not a 400 HTML re-render); mfa/verify
    # raises _rate_limited. A throttle must never mutate state.
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)

    def _deny(_actor: str) -> bool:
        return False

    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        # 7.5.1: mint the MFA_CONFIRM grant BEFORE denying (the mint itself consults the ceremony
        # limiter) so the throttled verify reaches its in-body rate-limit check instead of bouncing
        # to reauth.
        await _mint_action(c, "/ui/account/mfa/confirm")
        # These are POST-session ceremonies: they draw on the per-ACTOR budget, NOT the shared
        # unauthenticated sign-in budget (allow_login_attempt) they used to consume.
        service.allow_reauth_attempt = _deny  # type: ignore[method-assign]
        r = await c.post(
            "/ui/account/password",
            data={"current_password": PW, "new_password": NEW_PW, "new_password2": NEW_PW},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 429
        r = await c.post(
            "/ui/account/mfa/verify",
            data={"code": "123456"},
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        assert r.status_code == 429
        uid = await _uid(service, "op")
        user = await service.store.get_user(uid)
        assert user is not None and not user.totp_enabled  # nothing activated


async def test_account_cookie_not_accepted_on_json_routes(engine: Engine) -> None:
    # The /ui cookie must never authorize the JSON self-service routes (bearer-header only).
    service = await _service(engine)
    await _add(service, "op", Role.OPERATOR)
    async with _client(engine, service) as c:
        await _cookie_login(c, "op")
        assert (
            await c.post("/me/password", json={"current_password": PW, "new_password": NEW_PW})
        ).status_code == 401
        assert (await c.post("/me/mfa/enroll")).status_code == 401
        assert (await c.post("/me/mfa/confirm", json={"code": "123456"})).status_code == 401
        assert (await c.delete("/me/mfa")).status_code == 401
