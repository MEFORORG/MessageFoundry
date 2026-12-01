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
import urllib.parse
import urllib.request

import pytest

from messagefoundry.transports.http_auth import OAuth2ClientCredentialsProvider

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
