# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""What the HTTP family's refusals and log lines print of a URL (vault BACKLOG #4784).

A URL can carry a credential in shapes the URL-credential screen lets through, so a refusal must
print only a host that reads as a host. The shapes stay in this file. Every value is synthetic;
``tokhead`` and ``usrname`` stand in for the credential part a printed host would leak.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from messagefoundry.config.tls_policy import HopPosture, InsecureHopRefused, active_hop_posture
from messagefoundry.transports.rest import (
    HOST_WITHHELD,
    InsecureHopGuard,
    _redact_url,
    refuse_cleartext_credential_hop,
    refuse_cleartext_egress,
    refuse_unrevoked_verified_hop,
    refuse_verify_off,
    url_host_label,
)

_ENFORCING = HopPosture(enforcing=True)

#: A host head that is really a token: the '@' after the authority puts the real host in the path,
#: so urlsplit reads the head as the host. The URL-credential screen passes this shape.
_TOKEN_HEAD = "http://tokhead/tail@partner.example.test/x"


# --- item 3: a port that is not a number ---------------------------------------------------------


def test_a_host_with_a_port_that_is_not_a_number_is_withheld() -> None:
    """``https://usrname:pw`` reads the user name as the host and the password as the port. Red on
    main, which printed the host whenever there was no '@'."""
    assert url_host_label("https://usrname:notaport/x") == HOST_WITHHELD
    assert "usrname" not in _redact_url("https://usrname:notaport/x")
    # CONTROL: a numeric port prints the host, as before.
    assert url_host_label("https://partner.example.test:8443/x") == "partner.example.test"
    assert _redact_url("https://partner.example.test:8443/x") == (
        "https://partner.example.test:8443/x"
    )


# --- item 4 and item 5: a positive host grammar --------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://usrname%253Atokhead/x",  # double-encoded ':' is not a host character
        "https://usrname%2540tokhead/x",  # double-encoded '@'
        "https://[v1.tokhead]/x",  # IPvFuture: not an IPv6 address
        "https://tokhead~x/x",  # a character no host name holds
        "https://partner.example.test\ttokhead/x",  # urlsplit deletes the tab and joins the two
    ],
)
def test_a_host_outside_the_host_grammar_is_withheld(url: str) -> None:
    """The label prints a host only when it is a host name or an IP address. Red on main, which
    withheld only the shapes its deny list named and printed these verbatim."""
    assert url_host_label(url) == HOST_WITHHELD
    assert "tokhead" not in _redact_url(url)


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://partner.example.test/x", "partner.example.test"),
        ("https://partner_svc.internal:8443/x", "partner_svc.internal"),
        ("http://10.0.0.5/x", "10.0.0.5"),
        ("https://[2001:db8::1]:8443/x", "2001:db8::1"),
        ("https://LOCALHOST/x", "localhost"),
    ],
)
def test_a_host_inside_the_grammar_still_prints(url: str, host: str) -> None:
    """CONTROL for the grammar: ordinary hosts, an underscore, IPv4 and IPv6 still print."""
    assert url_host_label(url) == host
    assert host in _redact_url(url)


def test_an_ipv6_host_keeps_its_brackets_in_the_redacted_url() -> None:
    """Without them the port reads as a ninth address group."""
    assert _redact_url("https://[2001:db8::1]:8443/x") == "https://[2001:db8::1]:8443/x"


# --- item 2: a user name read as the scheme ------------------------------------------------------


def test_a_user_name_read_as_the_scheme_is_not_printed() -> None:
    """With no ``//``, ``usrname:pw@host`` splits with ``usrname`` as the scheme. Red on main, whose
    withheld branch printed that scheme."""
    assert _redact_url("usrname:pw@proxy.example.test:3128") == "<redacted>"
    # CONTROL: an http(s) scheme still prints on the withheld branch.
    assert _redact_url("https://partner.example.test/users/@me") == "https://<redacted>"


# --- item 1: the insecure-hop refusals ----------------------------------------------------------


def _refusal(refuse: Callable[[str], object], url: str) -> str:
    with active_hop_posture(_ENFORCING), pytest.raises(InsecureHopRefused) as exc:
        refuse(url)
    return str(exc.value)


@pytest.mark.parametrize(
    "refuse",
    [
        lambda url: refuse_cleartext_egress("http", url, connection="OB"),
        lambda url: refuse_cleartext_credential_hop(
            "http", url, credential="bearer token", connection="OB"
        ),
        lambda url: refuse_verify_off(
            "https",
            url.replace("http://", "https://"),
            connector="REST",
            connection="OB",
            credentials=(),
        ),
    ],
    ids=["cleartext-egress", "cleartext-credential", "verify-off"],
)
def test_an_insecure_hop_refusal_never_prints_a_token_head(
    refuse: Callable[[str], object],
) -> None:
    """Each refusal printed the raw host, the token head for this shape. Red on main."""
    text = _refusal(refuse, _TOKEN_HEAD)
    assert "tokhead" not in text
    assert HOST_WITHHELD in text
    # CONTROL: an ordinary off-box host is still named.
    assert "partner.example.test" in _refusal(refuse, "http://partner.example.test/x")


def test_the_send_time_refusal_never_prints_a_token_head() -> None:
    """The send-time re-check printed the raw host beside the redacted URL. Red on main."""
    guard = InsecureHopGuard(posture=_ENFORCING, attested=False, cell="HTTP cleartext egress")
    with pytest.raises(InsecureHopRefused) as exc:
        guard.assert_send_url(_TOKEN_HEAD)
    assert "tokhead" not in str(exc.value)
    with pytest.raises(InsecureHopRefused) as plain:
        guard.assert_send_url("http://partner.example.test/x")
    assert "partner.example.test" in str(plain.value)


def test_the_revocation_refusal_never_prints_a_token_head() -> None:
    """The verified-hop revocation refusal printed the host it decided on. Red before review round
    d6e2cb1651's repair."""

    def refuse(url: str) -> None:
        refuse_unrevoked_verified_hop(
            "https", url, connector="REST destination", opener=None, connection="OB"
        )

    text = _refusal(refuse, _TOKEN_HEAD.replace("http://", "https://"))
    assert "tokhead" not in text
    assert HOST_WITHHELD in text
    # CONTROL: an ordinary host is still named.
    assert "partner.example.test" in _refusal(refuse, "https://partner.example.test/x")
