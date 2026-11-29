# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5931 step 3: the TOTP enroll page states the ADR 0207 enrolment code before the re-auth.

Under the default action binding the enroll page carries the code-less Continue to the confirm
re-auth, and the enrolment-code field first appears on the confirm form after it. The field cannot
ride the Continue: that post carries no TOTP code, so the verify gate sends it to the re-auth
unread. So the enroll page states the notice instead, and says the confirm form will ask for the
code. Before this, a directory operator learnt the code was owed only after the second re-auth.
"""

from __future__ import annotations

import pytest
from _ui_clients import SAME_ORIGIN, cookie_login, mint_bound_proof, provision, ui_client

from messagefoundry.auth.service import AuthService
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry_webconsole._html import text
from messagefoundry_webconsole.pages.account import ENROLMENT_CODE_NOTICE, mfa_enroll_page

#: The notice as a page carries it, escaped.
_NOTICE = str(text(ENROLMENT_CODE_NOTICE))


@pytest.mark.parametrize("owed", [True, False], ids=["owed", "control-not-owed"])
async def test_the_enroll_page_states_an_owed_enrolment_code_before_the_reauth(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, owed: bool
) -> None:
    """RED on main for ``owed``: the route read the requirement only for the code form, so the
    Continue page said nothing of the code. The page still holds no field to type either code
    into, since the Continue would drop it. Control: a session that owes no code sees no
    notice."""
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    await provision(service, "op", ["operator"])

    async def required(token: str | None, identity: object) -> bool:
        return owed

    monkeypatch.setattr(service, "enrolment_code_required", required)
    async with ui_client(engine, service) as c:
        await cookie_login(c, "op")
        await mint_bound_proof(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers=SAME_ORIGIN)
    assert r.status_code == 200, r.text
    assert ">Continue<" in r.text and 'name="code"' not in r.text
    assert 'name="enrolment_code"' not in r.text
    assert (_NOTICE in r.text) is owed
    assert ("and your enrolment code" in r.text) is owed


@pytest.mark.parametrize("owed", [True, False], ids=["owed", "control-not-owed"])
async def test_the_confirm_page_continue_states_an_owed_enrolment_code(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, owed: bool
) -> None:
    """The confirm form's own Continue, shown with no confirm proof held (after Back, or a restart),
    states the notice too. RED on main for ``owed``."""
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    await provision(service, "op", ["operator"])

    async def required(token: str | None, identity: object) -> bool:
        return owed

    monkeypatch.setattr(service, "enrolment_code_required", required)
    async with ui_client(engine, service) as c:
        await cookie_login(c, "op")
        r = await c.get("/ui/account/mfa/confirm")
    assert r.status_code == 200, r.text
    assert ">Continue<" in r.text and 'name="code"' not in r.text
    assert (_NOTICE in r.text) is owed


def test_both_enroll_pages_state_the_notice_and_only_the_code_form_has_the_field() -> None:
    """The notice's guidance (ask an Administrator in person) is on the page whichever form
    renders; the field is on the code form only. Control: neither, with no code owed."""
    form = str(mfa_enroll_page("S", "otpauth://x", enrolment_code=True, code_form=True))
    cont = str(mfa_enroll_page("S", "otpauth://x", enrolment_code=True, code_form=False))
    none = str(mfa_enroll_page("S", "otpauth://x", enrolment_code=False, code_form=False))
    assert 'name="enrolment_code"' in form and "and your enrolment code" not in form
    assert _NOTICE in form
    assert _NOTICE not in none and "enrolment code" not in none  # control
    assert _NOTICE in cont and 'name="enrolment_code"' not in cont


class _Outage(Exception):
    """Stands in for a Vault Transit outage, a plain ``Exception`` outside the refusal set."""


@pytest.mark.parametrize("code_form", [False, True], ids=["continue", "code-form"])
@pytest.mark.parametrize(
    "fault", [_Outage("stand-in"), RuntimeError("stand-in")], ids=["outage", "store-refusal"]
)
async def test_a_failed_notice_read_on_the_enroll_page_keeps_the_staged_secret(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, fault: Exception, code_form: bool
) -> None:
    """The secret is staged before the page reads whether a code is owed, and is shown only here.
    So a failed read states no notice and no field rather than losing the page, on the Continue
    page and, with a confirm proof held, on the code form, which answered 500 before. The
    control for the read working is the first test above."""
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    await provision(service, "op", ["operator"])

    async def failing(token: str | None, identity: object) -> bool:
        raise fault

    monkeypatch.setattr(service, "enrolment_code_required", failing)
    async with ui_client(engine, service) as c:
        await cookie_login(c, "op")
        await mint_bound_proof(c, "/ui/account/mfa/enroll")
        if code_form:
            await mint_bound_proof(c, "/ui/account/mfa/confirm")
        r = await c.post("/ui/account/mfa/enroll", headers=SAME_ORIGIN)
    assert r.status_code == 200, r.text
    assert "Secret:" in r.text
    assert (">Continue<" in r.text) is not code_form
    assert ('name="code"' in r.text) is code_form
    assert 'name="enrolment_code"' not in r.text
    assert _NOTICE not in r.text and "stand-in" not in r.text


async def test_the_enroll_code_form_carries_the_field_when_the_read_works(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the code-form fault case above: with a confirm proof held and the read
    working, the enroll page's code form carries the field for an owed code."""
    service = AuthService(
        engine.store,
        AuthSettings(admin_write_min_interval_seconds=0, require_mfa=False),
    )
    await service.initialize()
    await provision(service, "op", ["operator"])

    async def required(token: str | None, identity: object) -> bool:
        return True

    monkeypatch.setattr(service, "enrolment_code_required", required)
    async with ui_client(engine, service) as c:
        await cookie_login(c, "op")
        await mint_bound_proof(c, "/ui/account/mfa/enroll")
        await mint_bound_proof(c, "/ui/account/mfa/confirm")
        r = await c.post("/ui/account/mfa/enroll", headers=SAME_ORIGIN)
    assert r.status_code == 200, r.text
    assert 'name="code"' in r.text and 'name="enrolment_code"' in r.text


@pytest.mark.parametrize("bound", [True, False], ids=["default", "opt-out"])
@pytest.mark.parametrize(
    "fault", [_Outage("stand-in"), RuntimeError("stand-in")], ids=["outage", "store-refusal"]
)
async def test_a_failed_proof_read_on_the_enroll_page_keeps_the_page(
    engine: Engine, monkeypatch: pytest.MonkeyPatch, fault: Exception, bound: bool
) -> None:
    """Whether a confirm proof is held is a store read too, made after the secret is staged. A
    failure there used to escape as a 500 and lose the page. Now the page answers as the confirm
    GET does with no proof held: the Continue, whose re-auth makes every check again, or under
    the ``require_action_step_up`` opt-out, where the Continue's empty post would be checked as
    a wrong code, the code form. Control: the first test above."""
    from messagefoundry_webconsole.routes import account as account_routes

    service = AuthService(
        engine.store,
        AuthSettings(
            admin_write_min_interval_seconds=0, require_mfa=False, require_action_step_up=bound
        ),
    )
    await service.initialize()
    await provision(service, "op", ["operator"])

    async def failing(request: object) -> bool:
        raise fault

    monkeypatch.setattr(account_routes, "_confirm_proof_held", failing)
    async with ui_client(engine, service) as c:
        await cookie_login(c, "op")
        await mint_bound_proof(c, "/ui/account/mfa/enroll")
        r = await c.post("/ui/account/mfa/enroll", headers=SAME_ORIGIN)
    assert r.status_code == 200, r.text
    assert "Secret:" in r.text and "stand-in" not in r.text
    assert (">Continue<" in r.text) is bound
    assert ('name="code"' in r.text) is not bound
