# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5559 added items 4 and 7: a refused account read on a console user page answers a page.

Before this, a 423 or a 503 from the checked account read escaped the route as FastAPI's JSON body,
a raw ``{"detail": ...}`` sent to a browser, on the detail page, the federated identity screen and
its unlink confirmation, the channel-scope save, and every action's re-render. And only the
delete's re-render kept the action's own refusal when that read failed: on every other re-render
path the read's 423 or 503 replaced it, so the operator never saw why the action was refused.

Now each answers a console page with the same status, a 503 keeping its ``Retry-After``, and a
re-render keeps the action's own refusal and status. A 404 still answers as before. Each test
names a control.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from _ui_clients import SAME_ORIGIN, cookie_login, mint_bound_proof
from _webui_support import _client
from fastapi import HTTPException
from test_ui_user_seal import _PLANTED, _setup, _tamper, keyed  # noqa: F401  (fixture)

from messagefoundry.auth.service import USER_SEAL_REFUSED, LastAdministratorRefused
from messagefoundry.pipeline import Engine
from messagefoundry.store.row_seal import TransitSealUnavailableError


def _is_page(r: httpx.Response) -> bool:
    return r.headers.get("content-type", "").startswith("text/html")


async def _outage(user_id: str) -> None:
    raise TransitSealUnavailableError()


@pytest.mark.parametrize(
    ("method", "suffix"),
    [
        ("get", ""),
        ("get", "/federated-identity"),
        ("get", "/federated-identity/unlink-confirm"),
        ("post", "/channel-scope"),
    ],
    ids=["detail", "federated", "unlink-confirm", "scope-save"],
)
async def test_a_record_that_fails_its_seal_answers_423_as_a_page(
    keyed: tuple[Engine, Path],  # noqa: F811
    method: str,
    suffix: str,
) -> None:
    """RED on main: each answered the 423 as ``application/json``. The status, and that nothing
    of the planted row is shown, are unchanged. Control: the same page of an intact account."""
    engine, path = keyed
    service, _alerts, intact, victim = await _setup(engine)
    _tamper(path, victim)
    form = {"scope_mode": "bogus"}
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        kw = {"data": form, "headers": SAME_ORIGIN} if method == "post" else {}
        r = await getattr(c, method)(f"/ui/users/{victim}{suffix}", **kw)
        ok = await getattr(c, method)(f"/ui/users/{intact}{suffix}", **kw)
    assert r.status_code == 423 and _is_page(r), r.headers
    assert USER_SEAL_REFUSED in r.text and f"Account {victim}" in r.text
    assert _PLANTED not in r.text and "victim" not in r.text
    assert ok.status_code in (200, 400) and _is_page(ok) and "intact" in ok.text  # control


async def test_an_unavailable_read_answers_503_as_a_page_with_its_retry_after(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED on main: the detail page answered the Vault Outage 503 as JSON. The page keeps the
    status and the ``Retry-After`` the read's refusal carries. Control: the 404 for an account
    that does not exist still answers as before."""
    engine, _path = keyed
    service, _alerts, intact, _victim = await _setup(engine)
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        missing = await c.get("/ui/users/no-such-account")
        monkeypatch.setattr(service, "checked_user", _outage)
        r = await c.get(f"/ui/users/{intact}")
    assert r.status_code == 503 and _is_page(r)
    assert r.headers.get("retry-after")
    assert str(TransitSealUnavailableError()) in r.text
    assert missing.status_code == 404 and not _is_page(missing)  # control


async def test_a_refused_update_keeps_its_own_refusal_when_the_page_read_is_unavailable(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED on main: the update's own refusal (an attempt to clear the notification address) was
    replaced by the page read's 503 JSON. Now the refusal and its 400 are the answer, as a page
    that also says the account could not be shown. Control: the same refusal with the read
    working renders the detail page."""
    engine, _path = keyed
    service, _alerts, intact, _victim = await _setup(engine)
    refusal = "the notification address can be changed but not cleared"
    form = {"notify_email": "", "notify_email_shown": "old@example.org"}
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        # The update's gate is action-bound; the detail page mints its grant.
        await mint_bound_proof(c, f"/ui/users/{intact}")
        ok = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
        monkeypatch.setattr(service, "checked_user", _outage)
        await mint_bound_proof(c, f"/ui/users/{intact}")
        r = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
    assert ok.status_code == 400 and refusal in ok.text and "User: intact" in ok.text  # control
    assert r.status_code == 400 and _is_page(r)
    assert refusal in r.text and "could not be shown" in r.text
    assert "retry-after" not in r.headers


async def test_a_refused_update_keeps_its_own_refusal_when_the_page_read_fails_in_the_store(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A store refusal from the re-render's read (a ``RuntimeError``, as the acquire timeout is)
    carries no status. It used to escape as a 500 and replace the update's own refusal; now the
    refusal and its 400 are the answer. Control: the 503 case above."""
    engine, _path = keyed
    service, _alerts, intact, _victim = await _setup(engine)
    refusal = "the notification address can be changed but not cleared"
    form = {"notify_email": "", "notify_email_shown": "old@example.org"}

    async def refused_store(user_id: str) -> None:
        raise RuntimeError("stand-in: the store refused")

    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        monkeypatch.setattr(service, "checked_user", refused_store)
        await mint_bound_proof(c, f"/ui/users/{intact}")
        r = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
    assert r.status_code == 400 and _is_page(r)
    assert refusal in r.text and "stand-in" not in r.text


async def test_a_refused_update_keeps_its_own_refusal_when_the_role_list_fails_in_the_store(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The re-render also reads the role list, and a store refusal from that read (a
    ``RuntimeError``, as the acquire timeout is) used to escape as a 500 and replace the update's
    own refusal. Now the refusal and its 400 are the answer, as a page. Control: the same refusal
    with the role list working renders the detail page."""
    engine, _path = keyed
    service, _alerts, intact, _victim = await _setup(engine)
    refusal = "the notification address can be changed but not cleared"
    form = {"notify_email": "", "notify_email_shown": "old@example.org"}

    async def refused_store() -> None:
        raise RuntimeError("stand-in: the store refused")

    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        await mint_bound_proof(c, f"/ui/users/{intact}")
        ok = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
        await mint_bound_proof(c, f"/ui/users/{intact}")
        monkeypatch.setattr(service, "list_custom_roles", refused_store)
        r = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
    assert ok.status_code == 400 and refusal in ok.text and "User: intact" in ok.text  # control
    assert r.status_code == 400 and _is_page(r)
    assert refusal in r.text and "stand-in" not in r.text
    # The refused page, not a detail page with no roles to save.
    assert "could not be shown" in r.text and "User: intact" not in r.text


async def test_a_refused_federated_link_keeps_its_own_refusal_when_the_page_read_is_unavailable(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED on main: a link post with no shown pair is refused as stale (409), and the screen's
    read 503 replaced it with JSON. Control: the same post with the read working answers the 409
    on the screen."""
    engine, _path = keyed
    service, _alerts, intact, _victim = await _setup(engine)
    target = f"/ui/users/{intact}/federated-identity"
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        await mint_bound_proof(c, target)
        ok = await c.post(f"{target}/link", data={"subject": "s"}, headers=SAME_ORIGIN)
        monkeypatch.setattr(service, "checked_user", _outage)
        await mint_bound_proof(c, target)
        r = await c.post(f"{target}/link", data={"subject": "s"}, headers=SAME_ORIGIN)
    assert ok.status_code == 409 and "The link changed" in ok.text  # control
    assert r.status_code == 409 and _is_page(r) and "The link changed" in r.text


async def test_an_update_refused_for_the_seal_keeps_its_423_as_a_page(
    keyed: tuple[Engine, Path],  # noqa: F811
) -> None:
    """The update's own checked read refuses a tampered record with 423, and the re-render's read
    refuses it again. RED on main: answered as JSON. The answer keeps the 423 and shows the
    refusal once. Control: the same update of an intact account redirects."""
    engine, path = keyed
    service, _alerts, intact, victim = await _setup(engine)
    _tamper(path, victim)
    form = {"display_name": "x"}
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        await mint_bound_proof(c, f"/ui/users/{intact}")
        ok = await c.post(f"/ui/users/{intact}/update", data=form, headers=SAME_ORIGIN)
        await mint_bound_proof(c, f"/ui/users/{victim}")
        r = await c.post(f"/ui/users/{victim}/update", data=form, headers=SAME_ORIGIN)
    assert ok.status_code == 303  # control
    assert r.status_code == 423 and _is_page(r)
    assert r.text.count(USER_SEAL_REFUSED) == 1
    assert _PLANTED not in r.text


async def test_a_role_change_refused_for_the_seal_answers_a_423_page(
    keyed: tuple[Engine, Path],  # noqa: F811
) -> None:
    """docs/SECURITY.md: the console's ``POST /ui/users/{user_id}/roles`` refused with the seal's
    423 answers a 423 page showing its text, not a 400 page. Control: the same role change of an
    intact account redirects."""
    engine, path = keyed
    service, _alerts, intact, victim = await _setup(engine)
    _tamper(path, victim)
    form = {"roles": "viewer"}
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        await mint_bound_proof(c, f"/ui/users/{intact}")
        ok = await c.post(f"/ui/users/{intact}/roles", data=form, headers=SAME_ORIGIN)
        await mint_bound_proof(c, f"/ui/users/{victim}")
        r = await c.post(f"/ui/users/{victim}/roles", data=form, headers=SAME_ORIGIN)
    assert ok.status_code == 303  # control
    assert r.status_code == 423 and _is_page(r)
    assert r.text.count(USER_SEAL_REFUSED) == 1
    assert _PLANTED not in r.text


async def test_a_refused_delete_answers_its_refusal_as_a_page(
    keyed: tuple[Engine, Path],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RED on main: the delete of a failing list row, refused, answered FastAPI's JSON 400. The
    status and the refusal are unchanged (``test_ui_user_seal.py`` pins them); the body is now a
    console page."""
    engine, path = keyed
    service, _alerts, _intact, victim = await _setup(engine)
    _tamper(path, victim)
    refusal = "stand-in: this would leave no enabled administrator"

    async def refused(user_id: str, *, actor: str) -> None:
        raise LastAdministratorRefused(refusal)

    monkeypatch.setattr(service, "delete_user", refused)
    async with _client(engine, service) as c:
        await cookie_login(c, "root")
        r = await c.post(f"/ui/users/{victim}/delete", headers=SAME_ORIGIN)
    assert r.status_code == 400 and _is_page(r) and refusal in r.text
    assert _PLANTED not in r.text


def test_a_read_refused_with_the_actions_own_text_shows_it_once() -> None:
    """When the action and the page read refuse with the same text, the page states it once. The
    read's headers ride on the read's own answer, and on one the action refused with the same
    text and status; never beside a different refusal, which they do not describe."""
    from messagefoundry_webconsole.routes.admin import _refused_page

    read = HTTPException(503, "busy", headers={"Retry-After": "5"})
    same = _refused_page("u1", read, action_error="busy", action_status=503)
    other = _refused_page("u1", read, action_error="nope", action_status=400)
    plain = _refused_page("u1", read)
    assert bytes(same.body).decode().count("busy") == 1
    assert same.status_code == 503 and same.headers.get("retry-after") == "5"
    assert other.status_code == 400 and "retry-after" not in other.headers
    assert plain.status_code == 503 and plain.headers.get("retry-after") == "5"
