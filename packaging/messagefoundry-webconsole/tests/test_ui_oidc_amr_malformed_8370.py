# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8370: an id_token whose ``amr`` is present but is not an array of strings, through the
real console sign-in and step-up legs.

Each token here is signed with a key made for this file and verified for real; only the token
endpoint's answer is replaced. Every value is invented. The ``amr`` shapes cover each malformed type,
with the MFA gate on and off, and with and without a returned ``acr`` that matches
``oidc_required_acr_values``. In every case the token is refused as ``claim_amr_malformed``:

- sign-in sends the browser to ``/ui/login?e=oidc_claim_malformed``, whose fixed message names no
  account; step-up keeps its own generic message;
- one WARNING carries the fixed remedy, exactly once. The WARNING-or-higher records logged during
  the refused return, and the redirect or page it answers with, are checked for four invented
  values the token carries: the marker inside some malformed ``amr`` values, the ``sub``, the
  username claim and the ``acr``. Those are the only checks for token text;
- the only new audit row is one ``auth.login_failed`` or ``auth.reauth`` row with that reason, and
  the user row and the user's active-session list are unchanged. No other stored state is checked;
- a new attempt with a well-formed ``amr`` then succeeds.

Absent, empty and well-formed ``amr`` values are the near neighbours: they keep their own outcomes.
"""

from __future__ import annotations

import base64
import html
import json
import logging
import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit
from uuid import uuid4

import httpx
import pytest
from _ui_clients import SAME_ORIGIN, idp_url
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from messagefoundry.api import create_app
from messagefoundry.auth import oidc as _oidc
from messagefoundry.auth.ldap import AdPrincipal, DirectoryAnswer, DirectoryBind
from messagefoundry.auth.service import AuthService
from messagefoundry.config.models import SignatureAlgorithm
from messagefoundry.config.settings import AuthSettings
from messagefoundry.pipeline import Engine
from messagefoundry.transports.signing import CompactJwtSigner

#: The fixed remedy every refusal of this kind logs once (hold item 1).
REMEDY = (
    "id_token refused: amr is not an array of strings. At the identity provider, send amr as an "
    "array of strings. Leave it out only if oidc_require_mfa_claim is off, or the returned acr "
    "matches oidc_required_acr_values."
)
#: The fixed sign-in message (hold item 2).
SIGN_IN_MESSAGE = (
    "Your identity provider sent sign-in details this system can't accept. Ask your "
    "administrator to check the identity provider's settings."
)
#: Step-up's own generic message, which this change leaves as it was.
STEP_UP_MESSAGE = "The identity provider could not confirm it's you."

_SUB = "S-1-5-21-zz8370"
_USERNAME_CLAIM = "jdoe@corp.example"
_ACR = "urn:example:acr:zz8370-strong"
#: An invented string placed inside some of the malformed amr values below; not every one carries
#: it (the number and null shapes cannot). Finding it where it is checked shows that value echoed.
_MARK = "zz8370-amr-marker"
_CROSS_SITE_NAV = {
    "Sec-Fetch-Site": "cross-site",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
}
_NEXT = "/ui/config/reload"

_MALFORMED_AMR = [
    pytest.param([_MARK, 7, "mfa"], id="number-element"),
    pytest.param(["mfa", None, _MARK], id="null-element"),
    pytest.param(["mfa", [_MARK]], id="nested-array"),
    pytest.param(["mfa", {"m": _MARK}], id="object-element"),
    pytest.param(["mfa", True, _MARK], id="boolean-element"),
    pytest.param(_MARK, id="bare-string"),
    pytest.param({"mfa": _MARK}, id="object"),
    pytest.param(5, id="number"),
    pytest.param(None, id="null"),
]
_GATE = pytest.mark.parametrize("require_mfa_claim", [True, False], ids=["gate-on", "gate-off"])
_ACR_MATCH = pytest.mark.parametrize("acr_matches", [True, False], ids=["acr-match", "no-acr"])

_PRINCIPAL = AdPrincipal(
    username="jdoe",
    display_name="J Doe",
    email="j@x",
    dn="CN=jdoe,DC=x",
    groups=frozenset({"cn=mf-admins,dc=x"}),
    directory_object_id="guid-jdoe",
)


class _FakeLdap:
    def authenticate(self, username: str, password: str, **_: object) -> DirectoryBind:
        if username != "jdoe":
            return DirectoryBind(DirectoryAnswer.NOT_FOUND)
        return DirectoryBind(DirectoryAnswer.FOUND, _PRINCIPAL)

    def resolve_principal(
        self, username: str, *, object_id: str | None = None
    ) -> AdPrincipal | None:
        return _PRINCIPAL if username == "jdoe" else None


@pytest.fixture(scope="module")
def idp_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.fixture(autouse=True)
def _no_pad(monkeypatch: pytest.MonkeyPatch) -> None:
    """The sign-in leg pads each failure to a deadline; nothing here measures timing."""

    async def _skip(_deadline: float) -> None:
        return None

    monkeypatch.setattr("messagefoundry.auth.service._sleep_until", _skip)


def _b64u_uint(v: int) -> str:
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwks(key: rsa.RSAPrivateKey) -> bytes:
    nums = key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": "k1",
        "use": "sig",
        "alg": "RS256",
        "n": _b64u_uint(nums.n),
        "e": _b64u_uint(nums.e),
    }
    return json.dumps({"keys": [jwk]}).encode()


def _mint(key: rsa.RSAPrivateKey, *, nonce: str, auth_time: float, **over: Any) -> str:
    """A signed id_token. ``amr`` is left out when ``over`` maps it to ``_ABSENT``."""
    now = time.time()
    claims: dict[str, Any] = {
        "iss": "https://idp.example",
        "aud": "mefor-console",
        "sub": _SUB,
        "exp": now + 600,
        "iat": now,
        "auth_time": auth_time,
        "nonce": nonce,
        "preferred_username": _USERNAME_CLAIM,
        "amr": ["pwd", "mfa"],
    }
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not _ABSENT}
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return CompactJwtSigner(
        private_key=pem,
        algorithm=SignatureAlgorithm.RS256,
        key_id="k1",
        setting="test_idp_signing_key",
    ).sign(claims)


_ABSENT = object()


def _settings(*, require_mfa_claim: bool, acr_matches: bool) -> AuthSettings:
    extra: dict[str, object] = {}
    if acr_matches:
        extra["oidc_required_acr_values"] = [_ACR]
    return AuthSettings(  # type: ignore[arg-type]
        **extra,
        oidc_require_mfa_claim=require_mfa_claim,
        oidc_callback_min_elapsed_seconds=0,
        require_mfa=False,
        ad_enabled=True,
        ad_server="ldaps://x",
        ad_user_search_base="DC=x",
        ad_bind_dn="CN=svc,DC=x",
        ad_bind_password="x",
        ad_domain="corp.example",
        oidc_enabled=True,
        oidc_issuer="https://idp.example",
        oidc_client_id="mefor-console",
        oidc_client_secret="shhh",
        oidc_authorization_endpoint="https://idp.example/authorize",
        oidc_token_endpoint="https://idp.example/token",
        oidc_jwks_uri="https://idp.example/jwks",
        oidc_allowed_endpoints=["idp.example"],
    )


async def _service(
    engine: Engine, key: rsa.RSAPrivateKey, *, require_mfa_claim: bool, acr_matches: bool
) -> tuple[AuthService, str]:
    service = AuthService(  # type: ignore[arg-type]
        engine.store,
        _settings(require_mfa_claim=require_mfa_claim, acr_matches=acr_matches),
        ldap=_FakeLdap(),
    )
    jwks = _jwks(key)
    service._oidc_jwks = _oidc.JwksCache(lambda: jwks)
    await service.initialize()
    await service.set_ad_group_map([("cn=mf-admins,dc=x", "administrator")], actor="admin")
    user_id = uuid4().hex
    await service.store.create_user(
        user_id=user_id,
        username="jdoe",
        auth_provider="ad",
        directory_object_id="guid-jdoe",
        password_generated=False,
        audits=(),
    )
    await service.bind_federated_subject(
        user_id, _SUB, expected_issuer=None, expected_subject=None, actor="admin"
    )
    return service, user_id


def _client(engine: Engine, service: AuthService) -> httpx.AsyncClient:
    app = create_app(engine, auth=service, serve_ui=True, public_origin="https://ops.example")
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


def _token_answers(monkeypatch: pytest.MonkeyPatch, id_token: str) -> None:
    """The token endpoint's answer. Everything after it, the claim ladder included, is real."""
    monkeypatch.setattr(_oidc, "exchange_code", lambda **_kw: {"id_token": id_token})


def _query(location: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(location).query))


async def _callback(c: httpx.AsyncClient, state: str) -> httpx.Response:
    c.cookies.delete("mf_session")  # SameSite=Strict: withheld on the IdP's cross-site return
    return await c.get(
        "/ui/oidc/callback?code=authcode&state=" + quote(state),
        headers=_CROSS_SITE_NAV,
        follow_redirects=False,
    )


async def _audit_rows(engine: Engine) -> list[tuple[str, dict[str, Any]]]:
    rows = await engine.store.list_audit(limit=1000)
    return [(str(r["action"]), json.loads(r["detail"] or "{}")) for r in rows]


def _remedy_count(caplog: pytest.LogCaptureFixture) -> int:
    return sum(r.getMessage().count(REMEDY) for r in caplog.records)


def _assert_no_token_text(caplog: pytest.LogCaptureFixture, *texts: str) -> None:
    for record in caplog.records:
        message = record.getMessage()
        for needle in (_MARK, _SUB, _USERNAME_CLAIM, _ACR):
            assert needle not in message, (needle, message)
    for text in texts:
        for needle in (_MARK, _SUB, _USERNAME_CLAIM, _ACR):
            assert needle not in text, needle


def _extra_claims(acr_matches: bool) -> dict[str, Any]:
    return {"acr": _ACR} if acr_matches else {}


# --- sign-in -----------------------------------------------------------------------------------


@pytest.mark.parametrize("amr", _MALFORMED_AMR)
@_GATE
@_ACR_MATCH
async def test_sign_in_refuses_a_malformed_amr_and_shows_the_fixed_message(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    idp_key: rsa.RSAPrivateKey,
    amr: Any,
    require_mfa_claim: bool,
    acr_matches: bool,
) -> None:
    service, user_id = await _service(
        engine, idp_key, require_mfa_claim=require_mfa_claim, acr_matches=acr_matches
    )
    user_before = await engine.store.get_user(user_id)
    async with _client(engine, service) as c:
        start = await c.post("/ui/oidc/start", follow_redirects=False)
        params = _query(idp_url(start))
        _token_answers(
            monkeypatch,
            _mint(
                idp_key,
                nonce=params["nonce"],
                auth_time=time.time(),
                amr=amr,
                **_extra_claims(acr_matches),
            ),
        )
        audits_before = await _audit_rows(engine)
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            r = await _callback(c, params["state"])

        assert r.status_code == 303, r.text
        # Fails unless the console allows the new code: an unlisted reason collapses to oidc_failed.
        assert r.headers["location"] == "/ui/login?e=oidc_claim_malformed"
        assert "mf_session=" not in r.headers.get("set-cookie", "")
        assert _remedy_count(caplog) == 1
        assert [rec.levelno for rec in caplog.records if REMEDY in rec.getMessage()] == [
            logging.WARNING
        ]
        _assert_no_token_text(caplog, r.headers["location"])

        audits_after = await _audit_rows(engine)
        new_rows = audits_after[: len(audits_after) - len(audits_before)]
        assert [(action, detail.get("reason")) for action, detail in new_rows] == [
            ("auth.login_failed", "claim_amr_malformed")
        ], new_rows
        assert await engine.store.get_user(user_id) == user_before
        assert await engine.store.list_sessions(user_id) == []

        page = await c.get("/ui/login?e=oidc_claim_malformed")
        text = html.unescape(page.text)
        assert SIGN_IN_MESSAGE in text
        assert "password" not in SIGN_IN_MESSAGE
        _assert_no_token_text(caplog, text)

        # A new attempt with a well-formed amr signs in, every other check passing.
        retry = await c.post("/ui/oidc/start", follow_redirects=False)
        retry_params = _query(idp_url(retry))
        _token_answers(
            monkeypatch,
            _mint(
                idp_key,
                nonce=retry_params["nonce"],
                auth_time=time.time(),
                **_extra_claims(acr_matches),
            ),
        )
        ok = await _callback(c, retry_params["state"])
        assert ok.status_code == 200, ok.headers
        assert "mf_session=" in ok.headers.get("set-cookie", "")


@pytest.mark.parametrize(
    ("amr", "require_mfa_claim", "acr_matches", "location"),
    [
        # Absent and empty carry no MFA value: the gate refuses them for that, as before.
        pytest.param(_ABSENT, True, False, "/ui/login?e=sso_mfa_required", id="absent-gate-on"),
        pytest.param([], True, False, "/ui/login?e=sso_mfa_required", id="empty-gate-on"),
        pytest.param(_ABSENT, True, True, None, id="absent-gate-on-acr"),
        pytest.param([], True, True, None, id="empty-gate-on-acr"),
        pytest.param(_ABSENT, False, False, None, id="absent-gate-off"),
        pytest.param([], False, False, None, id="empty-gate-off"),
        pytest.param(["pwd", "mfa"], True, False, None, id="valid-gate-on"),
        pytest.param(["pwd"], True, False, "/ui/login?e=sso_mfa_required", id="no-mfa-gate-on"),
        pytest.param(["pwd"], False, False, None, id="no-mfa-gate-off"),
    ],
)
async def test_sign_in_keeps_the_outcome_of_an_absent_empty_or_well_formed_amr(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    idp_key: rsa.RSAPrivateKey,
    amr: Any,
    require_mfa_claim: bool,
    acr_matches: bool,
    location: str | None,
) -> None:
    service, _user_id = await _service(
        engine, idp_key, require_mfa_claim=require_mfa_claim, acr_matches=acr_matches
    )
    async with _client(engine, service) as c:
        start = await c.post("/ui/oidc/start", follow_redirects=False)
        params = _query(idp_url(start))
        _token_answers(
            monkeypatch,
            _mint(
                idp_key,
                nonce=params["nonce"],
                auth_time=time.time(),
                amr=amr,
                **_extra_claims(acr_matches),
            ),
        )
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            r = await _callback(c, params["state"])
        if location is None:
            assert r.status_code == 200, r.headers
            assert "mf_session=" in r.headers.get("set-cookie", "")
        else:
            assert r.status_code == 303 and r.headers["location"] == location
        assert _remedy_count(caplog) == 0


# --- step-up -----------------------------------------------------------------------------------


async def _signed_in(
    c: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    key: rsa.RSAPrivateKey,
    *,
    acr_matches: bool,
) -> str:
    start = await c.post("/ui/oidc/start", headers=SAME_ORIGIN, follow_redirects=False)
    params = _query(idp_url(start))
    _token_answers(
        monkeypatch,
        _mint(key, nonce=params["nonce"], auth_time=time.time() - 30, **_extra_claims(acr_matches)),
    )
    r = await _callback(c, params["state"])
    assert r.status_code == 200, r.headers
    token = c.cookies.get("mf_session")
    assert token
    return token


@pytest.mark.parametrize("amr", _MALFORMED_AMR)
@_GATE
@_ACR_MATCH
async def test_step_up_refuses_a_malformed_amr_and_keeps_its_message(
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    idp_key: rsa.RSAPrivateKey,
    amr: Any,
    require_mfa_claim: bool,
    acr_matches: bool,
) -> None:
    service, user_id = await _service(
        engine, idp_key, require_mfa_claim=require_mfa_claim, acr_matches=acr_matches
    )
    async with _client(engine, service) as c:
        token = await _signed_in(c, monkeypatch, idp_key, acr_matches=acr_matches)
        start = await c.post(
            "/ui/reauth/oidc", data={"next": _NEXT}, headers=SAME_ORIGIN, follow_redirects=False
        )
        params = _query(idp_url(start))
        _token_answers(
            monkeypatch,
            _mint(
                idp_key,
                nonce=params["nonce"],
                auth_time=time.time(),
                amr=amr,
                **_extra_claims(acr_matches),
            ),
        )
        # Read after the start leg, which uses the session, so only the refused return is compared.
        user_before = await engine.store.get_user(user_id)
        sessions_before = await engine.store.list_sessions(user_id)
        audits_before = await _audit_rows(engine)
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            r = await _callback(c, params["state"])

        assert r.status_code == 403, r.text
        text = html.unescape(r.text)
        assert STEP_UP_MESSAGE in text
        assert SIGN_IN_MESSAGE not in text
        assert 'name="password"' not in r.text
        assert _remedy_count(caplog) == 1
        assert [rec.levelno for rec in caplog.records if REMEDY in rec.getMessage()] == [
            logging.WARNING
        ]
        _assert_no_token_text(caplog, text)

        audits_after = await _audit_rows(engine)
        new_rows = audits_after[: len(audits_after) - len(audits_before)]
        assert [
            (action, detail.get("reason"), detail.get("ok")) for action, detail in new_rows
        ] == [("auth.reauth", "claim_amr_malformed", False)], new_rows
        assert await engine.store.get_user(user_id) == user_before
        assert await engine.store.list_sessions(user_id) == sessions_before
        assert await service.identity_for_token(token) is not None
        assert not await service.has_recent_step_up(token)

        # A new step-up with a well-formed amr succeeds, every other check passing.
        c.cookies.set("mf_session", token)
        retry = await c.post(
            "/ui/reauth/oidc", data={"next": _NEXT}, headers=SAME_ORIGIN, follow_redirects=False
        )
        retry_params = _query(idp_url(retry))
        _token_answers(
            monkeypatch,
            _mint(
                idp_key,
                nonce=retry_params["nonce"],
                auth_time=time.time() + 1,
                **_extra_claims(acr_matches),
            ),
        )
        ok = await _callback(c, retry_params["state"])
        assert ok.status_code == 200, ok.text
        new = c.cookies.get("mf_session")
        assert new and await service.has_recent_step_up(new)
