# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""OAuth2 ``client_secret_basic`` encodes the client id and secret first (vault BACKLOG #7015).

RFC 6749 section 2.3.1 says the client id and the client password are each form-encoded before
they become the HTTP Basic user and password. Before this fix ``_grant`` joined them as written, so
a client id holding ``:`` split at the wrong place on any server (RFC 7617: the user part ends at
the first colon), and a server that decodes per section 2.3.1 read a ``%`` or ``+`` in either value
as something else. The rule and what is sent unchanged are recorded on
``with_oauth2_client_credentials``. Every credential here is synthetic.
"""

from __future__ import annotations

import base64
import string
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message

import pytest

from messagefoundry.redaction import safe_exc, safe_text
from messagefoundry.transports.base import DeliveryError
from messagefoundry.transports.http_auth import (
    _BASIC_ENCODING_HINT,
    HttpAuthError,
    OAuth2ClientCredentialsProvider,
)

_TOKEN_URL = "https://auth.example.invalid/token"
# What an encoded half may hold: the characters left as written, and percent escapes.
_ENCODED = frozenset(string.ascii_letters + string.digits + "-._~%")


def _basic_pair(client_id: str, client_secret: str) -> tuple[str, str]:
    """The (user, password) the Basic header carries, split as RFC 7617 splits it."""
    provider = OAuth2ClientCredentialsProvider(
        token_url=_TOKEN_URL, client_id=client_id, client_secret=client_secret
    )
    _, headers = provider._grant()
    scheme, _, token = headers["Authorization"].partition(" ")
    assert scheme == "Basic"
    user, sep, password = base64.b64decode(token).decode("latin-1").partition(":")
    assert sep == ":"
    return user, password


@pytest.mark.parametrize(
    ("client_id", "client_secret"),
    [
        ("tenant:client", "synthetic-secret"),
        ("synthetic-client", "pass:word"),
        ("client id", "secret with space"),
        ("a%41b", "x+y&z=w"),
        ("cliént", "sécret"),
        ("id/with^odd|chars", "Ab+c/d=="),
    ],
)
def test_the_server_decodes_back_exactly_what_was_configured(
    client_id: str, client_secret: str
) -> None:
    user, password = _basic_pair(client_id, client_secret)
    # A server following section 2.3.1 form-decodes each half, and some servers percent-decode
    # instead; either must get the configured values back.
    for decode in (urllib.parse.unquote_plus, urllib.parse.unquote):
        assert decode(user) == client_id
        assert decode(password) == client_secret
    # Each half is encoded ASCII with no space, colon or plus left to misread.
    assert set(user) <= _ENCODED and set(password) <= _ENCODED


def test_an_id_and_secret_of_unencoded_characters_are_sent_unchanged() -> None:
    # The common case is byte-identical to the header the provider sent before the fix.
    assert _basic_pair("cid-1.A_b~", "s3cr3t") == ("cid-1.A_b~", "s3cr3t")


class _Reply:
    def read(self, amt: int = -1) -> bytes:
        return b'{"access_token":"AT","expires_in":3600}'

    def __enter__(self) -> _Reply:
        return self

    def __exit__(self, *a: object) -> None:
        return None


class _Opener:
    def __init__(self) -> None:
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> _Reply:
        self.requests.append(req)
        return _Reply()


def _minted_request(auth_style: str) -> urllib.request.Request:
    provider = OAuth2ClientCredentialsProvider(
        token_url=_TOKEN_URL,
        client_id="tenant:client",
        client_secret="x+y&z=w",
        auth_style=auth_style,
    )
    opener = _Opener()
    provider._opener = opener  # type: ignore[assignment]
    assert provider.access_token() == "AT"
    (req,) = opener.requests
    return req


def test_the_request_on_the_wire_carries_the_encoded_header() -> None:
    req = _minted_request("basic")
    token = req.get_header("Authorization", "").removeprefix("Basic ")
    assert base64.b64decode(token) == b"tenant%3Aclient:x%2By%26z%3Dw"


def test_the_post_style_still_reads_back_as_configured() -> None:
    req = _minted_request("post")
    assert isinstance(req.data, bytes)
    form = urllib.parse.parse_qs(req.data.decode("ascii"), strict_parsing=True)
    assert form["client_id"] == ["tenant:client"]
    assert form["client_secret"] == ["x+y&z=w"]
    assert req.get_header("Authorization") is None


class _RefusingOpener:
    """A token endpoint that refuses every grant with ``status``."""

    def __init__(self, status: int) -> None:
        self.status = status

    def open(self, req: urllib.request.Request, timeout: float | None = None) -> _Reply:
        raise urllib.error.HTTPError(req.full_url, self.status, "refused", Message(), None)


def _refused(
    client_id: str,
    client_secret: str,
    status: int,
    auth_style: str = "basic",
    token_url: str = _TOKEN_URL,
) -> DeliveryError:
    provider = OAuth2ClientCredentialsProvider(
        token_url=token_url,
        client_id=client_id,
        client_secret=client_secret,
        auth_style=auth_style,
    )
    provider._opener = _RefusingOpener(status)  # type: ignore[assignment]
    with pytest.raises(DeliveryError) as caught:
        provider.access_token()
    assert type(caught.value) is DeliveryError  # still the retryable base, not a new kind
    return caught.value


def _refusal(client_id: str, client_secret: str, status: int, auth_style: str = "basic") -> str:
    return str(_refused(client_id, client_secret, status, auth_style))


@pytest.mark.parametrize("status", [400, 401, 403])
@pytest.mark.parametrize(
    ("client_id", "client_secret"),
    [("tenant:client", "synthetic-secret"), ("synthetic-client", "x+y&z=w")],
)
def test_a_refused_encoded_credential_names_post_and_the_encoding(
    client_id: str, client_secret: str, status: int
) -> None:
    # BACKLOG #7015: encoding changed a half, so the refusal names the post style and that fact.
    message = _refusal(client_id, client_secret, status)
    # The origin and the status come first, then the hint and the fact, then the path.
    assert message == (
        f"OAuth2 token endpoint https://auth.example.invalid returned HTTP {status}; "
        'if it does not percent-decode Basic, set auth_style (oauth2_auth_style) to "post"; '
        "basic encoding changed the id or secret; path /token"
    )
    # Neither value is named, as written or encoded.
    for value in (client_id, client_secret):
        assert value not in message
        assert urllib.parse.quote(value, safe="") not in message


@pytest.mark.parametrize(
    ("client_id", "client_secret", "status", "auth_style"),
    [
        # Negative control: halves the encoding left unchanged get the plain refusal.
        ("synthetic-client", "synthetic-secret", 401, "basic"),
        ("synthetic-client", "synthetic-secret", 400, "basic"),
        # A status that is no client refusal, and the post style, get no hint either.
        ("tenant:client", "x+y&z=w", 500, "basic"),
        ("tenant:client", "x+y&z=w", 401, "post"),
    ],
)
def test_no_hint_where_the_encoding_changed_nothing_or_cannot_be_the_cause(
    client_id: str, client_secret: str, status: int, auth_style: str
) -> None:
    message = _refusal(client_id, client_secret, status, auth_style)
    assert f"returned HTTP {status}" in message
    assert "oauth2_auth_style" not in message


def _stored(exc: DeliveryError) -> str:
    """What the store keeps as a last_error or a connection event reason: safe_text over the
    class-prefixed safe_exc rendering, so cut to 200 characters twice."""
    return safe_text(safe_exc(exc))


def _shown_head(token_url: str) -> str:
    """The origin, the status and the whole hint, as the hinted refusal starts. Every URL this is
    given has a lowercase DNS host and no userinfo, port or digit run, so its netloc is what the
    redactor renders."""
    origin = "https://" + str(urllib.parse.urlsplit(token_url).netloc)
    return (
        f"DeliveryError: OAuth2 token endpoint {origin} returned HTTP 401; {_BASIC_ENCODING_HINT}"
    )


@pytest.mark.parametrize(
    ("token_url", "rendered"),
    [
        # No path: nothing follows the fact.
        ("https://auth.example.invalid", "https://auth.example.invalid returned HTTP 401; "),
        # An '@' after the authority withholds the host, which renders as <redacted>, with no path.
        ("https://auth.example.invalid/token?x=a@b.c", "https://<redacted> returned HTTP 401; "),
    ],
)
def test_a_url_with_no_path_or_a_withheld_host_ends_at_the_fact(
    token_url: str, rendered: str
) -> None:
    message = str(_refused("tenant:client", "s", 401, token_url=token_url))
    assert message.startswith(f"OAuth2 token endpoint {rendered}{_BASIC_ENCODING_HINT}; ")
    assert message.endswith("; basic encoding changed the id or secret")
    assert "path" not in message.split(_BASIC_ENCODING_HINT, 1)[1]


@pytest.mark.parametrize(
    "token_url",
    [
        # Entra-style, with a tenant GUID in the path.
        "https://login.partner.example.invalid/00000000-0000-0000-0000-000000000000/oauth2/v2.0/token",
        # Keycloak-style.
        "https://sso.partner.example.invalid/realms/partner-realm/protocol/openid-connect/token",
        # A long, B2C-style path: the path comes last, so its length cuts only the path.
        "https://partnertenant.b2clogin.example.invalid/partnertenant.onmicrosoft.example.invalid/"
        "b2c_1a_signup_signin_policy/oauth2/v2.0/token",
    ],
)
def test_the_origin_status_and_whole_hint_survive_the_stored_error_bound(token_url: str) -> None:
    exc = _refused("tenant:client", "synthetic-secret", 401, token_url=token_url)
    for shown in (safe_exc(exc), _stored(exc)):
        assert shown.startswith(_shown_head(token_url))


def test_the_whole_hint_survives_an_origin_of_up_to_61_characters() -> None:
    # The edge the comment on _CLIENT_REFUSED_STATUSES states, with a path long enough to be cut.
    # One more character of origin cuts the hint from the stored record.
    host = "h" * (61 - len("https://") - len(".invalid")) + ".invalid"
    path = "/" + "p" * 120
    assert len(f"https://{host}") == 61
    at_edge = f"https://{host}{path}"
    assert _stored(_refused("tenant:client", "s", 401, token_url=at_edge)).startswith(
        _shown_head(at_edge)
    )
    past_edge = f"https://h{host}{path}"
    assert not _stored(_refused("tenant:client", "s", 401, token_url=past_edge)).startswith(
        _shown_head(past_edge)
    )


def test_the_encoded_halves_count_against_the_header_length_limit() -> None:
    # 1500 two-byte characters: the raw Basic header would fit under the 8192-character limit, the
    # percent-encoded one (six characters a character, then base64) does not, so the build refuses.
    secret = "é" * 1500
    raw = base64.b64encode(f"cid:{secret}".encode()).decode("ascii")
    assert len("Basic " + raw) < 8192
    with pytest.raises(HttpAuthError, match=r"grant headers\): .*'Authorization'"):
        OAuth2ClientCredentialsProvider(token_url=_TOKEN_URL, client_id="cid", client_secret=secret)
    # The post style sends no Authorization header, so the same secret builds.
    OAuth2ClientCredentialsProvider(
        token_url=_TOKEN_URL, client_id="cid", client_secret=secret, auth_style="post"
    )
