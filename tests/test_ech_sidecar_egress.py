# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``[egress].allowed_ech_sidecar`` gate on a REST connection's ECH sidecar (BACKLOG #5528).

An ``ech_egress`` REST connection sends every request, body and credential headers included, to its
loopback ``ech_sidecar``, and on a SMART or OAuth2 connection the token-endpoint POST takes the same
hop (ADR 0139). Before this gate the egress check read only the upstream ``url``, so a connection
could name any loopback port as its sidecar, and a deploying site's connection would have sent PHI
and credentials to whatever listened there.

The list is deny-by-default on its own terms, as ``allowed_proxy`` is (ADR 0126): an empty list
refuses an ECH connection even under ``[security].block_unlisted_outbound = false``. Each entry is
``host:port``, and an entry with no port is refused at load rather than read as any port.
"""

from __future__ import annotations

import logging
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from messagefoundry.config.models import ConnectorType, Destination
from messagefoundry.config.settings import (
    EgressSettings,
    ServiceSettings,
    load_settings,
    pinned_host_port,
)
from messagefoundry.config.wiring import WiringError
from messagefoundry.transports.egress import (
    check_egress_allowed,
    ech_sidecar_dialled,
    http_dial_port,
)
from messagefoundry.transports.rest import RestDestination
from messagefoundry.urlscreen import HTTP_DEFAULT_PORTS
from tests._egress_policy import permitting

_PARTNER = "https://partner.example.org/api"


def _ech(sidecar: str, **extra: Any) -> Destination:
    return Destination(
        name="OB_ECH",
        type=ConnectorType.REST,
        settings={"url": _PARTNER, "ech_egress": True, "ech_sidecar": sidecar, **extra},
    )


def _egress(*sidecars: str, deny_by_default: bool = True) -> EgressSettings:
    return EgressSettings(
        allowed_http=["partner.example.org"],
        allowed_ech_sidecar=list(sidecars),
        deny_by_default=deny_by_default,
    )


def test_an_unlisted_sidecar_port_is_refused() -> None:
    """The finding itself: before the gate this returned with no error, so a sidecar at any loopback
    port, here a cache's, would have received the request body and its credential headers."""
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://127.0.0.1:6379"), _egress("127.0.0.1:8123"))


def test_an_empty_list_refuses_even_under_the_allow_any_opt_out() -> None:
    """Deny-by-default on its own terms, like allowed_proxy: the opt-out that makes an empty
    destination list allow any host does not open the sidecar hop."""
    wide_open = EgressSettings(deny_by_default=False)
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar is empty"):
        check_egress_allowed(_ech("http://127.0.0.1:8123"), wide_open)


def test_a_listed_sidecar_is_permitted() -> None:
    check_egress_allowed(_ech("http://127.0.0.1:8123"), _egress("127.0.0.1:8123"))
    check_egress_allowed(_ech("https://localhost:8443/"), _egress("LOCALHOST:8443"))
    check_egress_allowed(
        _ech("http://127.0.0.1:8123"), _egress("127.0.0.1:8123", deny_by_default=False)
    )


def test_the_port_must_match_and_the_host_must_match() -> None:
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://127.0.0.1:8124"), _egress("127.0.0.1:8123"))
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://localhost:8123"), _egress("127.0.0.1:8123"))


def test_a_url_with_no_port_is_judged_at_the_port_urllib_dials() -> None:
    """urllib dials 80 for http and 443 for https when the URL names no port, so that is the port
    the gate compares; a URL with no port is not a wildcard either."""
    check_egress_allowed(_ech("http://127.0.0.1"), _egress("127.0.0.1:80"))
    check_egress_allowed(_ech("https://127.0.0.1/"), _egress("127.0.0.1:443"))
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://127.0.0.1"), _egress("127.0.0.1:443"))


def test_a_sidecar_port_urllib_cannot_read_is_refused_in_fixed_words() -> None:
    with pytest.raises(WiringError, match=r"not a number from 0 to 65535") as caught:
        check_egress_allowed(_ech("http://127.0.0.1:99999"), _egress("127.0.0.1:8123"))
    assert "99999" not in str(caught.value)
    # Leading zeros pass the credential screen's port check, then break int() past 4300 digits.
    long_port = "0" * 5000 + "8123"
    with pytest.raises(WiringError, match=r"cannot be read as a number") as caught:
        check_egress_allowed(_ech(f"http://127.0.0.1:{long_port}"), _egress("127.0.0.1:8123"))
    assert long_port not in str(caught.value)


def test_the_shared_test_policy_lists_no_sidecar_it_cannot_list() -> None:
    port_zero = {"ech_egress": True, "ech_sidecar": "http://127.0.0.1:0"}
    assert permitting(port_zero).allowed_ech_sidecar == []
    ipv6 = {"ech_egress": True, "ech_sidecar": "http://[::1]"}
    assert permitting(ipv6).allowed_ech_sidecar == ["[::1]:80"]


def test_a_bracketed_ipv6_loopback_entry_matches() -> None:
    check_egress_allowed(_ech("http://[::1]:8123"), _egress("[::1]:8123"))
    # One address, two spellings: compared as an address on both sides.
    check_egress_allowed(_ech("http://[0:0:0:0:0:0:0:1]:8123"), _egress("[::1]:8123"))
    check_egress_allowed(_ech("http://[::1]:8123"), _egress("[0:0:0:0:0:0:0:1]:8123"))
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://[::1]:8124"), _egress("[::1]:8123"))


@pytest.mark.parametrize(
    "entry",
    [
        "127.0.0.1",  # no port: every other [egress] list reads this as any port; this one refuses
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:http",
        ":8123",
        "::1:8123",  # an unbracketed IPv6 literal cannot be split unambiguously
        "http://127.0.0.1:8123",
        "127.0.0.1:" + "1" * 5000,  # past int()'s digit limit: refused, not a stray ValueError
        # Entries no sidecar could ever match, so an operator is not told the sidecar is listed:
        "10.0.0.5:8123",  # the resolver refuses a sidecar off this machine
        "user@127.0.0.1:8123",
        "[127.0.0.1]:8123",  # urlsplit refuses a bracketed IPv4 literal in a URL
        "[::1%31]:8123",  # a zone ID: urllib decodes it before it dials, so this is ::11
    ],
)
def test_an_entry_that_is_not_host_and_port_is_refused_at_load(entry: str) -> None:
    with pytest.raises(ValidationError, match=r"allowed_ech_sidecar") as caught:
        EgressSettings(allowed_ech_sidecar=[entry])
    # The refusal names the entry by its position, never by its text: an operator who pasted a
    # sidecar URL with a credential in it would otherwise find it in the error.
    assert "entry 1 " in str(caught.value)


def test_the_entry_position_skips_blank_entries() -> None:
    with pytest.raises(ValidationError, match=r"entry 2 \(counting non-blank entries\)"):
        EgressSettings(allowed_ech_sidecar=["127.0.0.1:8123", "", "bad"])


def test_a_portless_entry_built_unvalidated_still_does_not_wildcard() -> None:
    """The gate reads only entries that pin a port, so a list that skipped validation (a
    ``model_construct``) still cannot admit a sidecar at any port."""
    unvalidated = EgressSettings.model_construct(
        allowed_http=["partner.example.org"], allowed_ech_sidecar=["127.0.0.1"]
    )
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://127.0.0.1:6379"), unvalidated)


def test_the_list_reads_a_comma_separated_env_value() -> None:
    parsed = EgressSettings(allowed_ech_sidecar="127.0.0.1:8123, localhost:9000")  # type: ignore[arg-type]
    assert parsed.allowed_ech_sidecar == ["127.0.0.1:8123", "localhost:9000"]


def test_a_connection_without_ech_egress_is_not_gated() -> None:
    plain = Destination(name="OB_PLAIN", type=ConnectorType.REST, settings={"url": _PARTNER})
    check_egress_allowed(plain, EgressSettings(allowed_http=["partner.example.org"]))
    # ech_sidecar alone, with ech_egress off, is never dialled, so it is not judged either.
    idle = Destination(
        name="OB_IDLE",
        type=ConnectorType.REST,
        settings={"url": _PARTNER, "ech_sidecar": "http://127.0.0.1:6379"},
    )
    check_egress_allowed(idle, EgressSettings(allowed_http=["partner.example.org"]))


def test_a_sidecar_the_resolver_refuses_is_refused_by_the_gate() -> None:
    """The gate reads the sidecar through the resolver the connector dials from, so a value the
    build would refuse is refused here too, before any list is read."""
    with pytest.raises(WiringError, match=r"loopback"):
        check_egress_allowed(_ech("http://sidecar.example.org:8123"), _egress("127.0.0.1:8123"))
    with pytest.raises(WiringError, match=r"ech_sidecar is empty"):
        check_egress_allowed(_ech(""), _egress("127.0.0.1:8123"))


def test_a_sidecar_url_with_a_credential_is_refused_and_not_echoed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """urllib would hand ``user:pw@host`` to http.client as the host, so the hop the gate would
    judge is not the hop dialled. Refused, and no part of the value reaches the error or the log."""
    sidecar = "http://svc:s3cr3t-token@127.0.0.1:8123"
    with caplog.at_level(logging.WARNING), pytest.raises(WiringError) as caught:
        check_egress_allowed(_ech(sidecar), _egress("127.0.0.1:8123"))
    assert "s3cr3t" not in str(caught.value)
    assert "s3cr3t" not in caplog.text
    assert caught.value.__context__ is None or "s3cr3t" not in str(caught.value.__context__)
    # The remedy is the sidecar's own configuration: a credential on the connection would ride
    # every request through the sidecar to the partner.
    assert "sidecar's own configuration" in str(caught.value)
    assert "egress denied" in caplog.text


def _gate(sidecar: str) -> None:
    check_egress_allowed(_ech(sidecar), _egress("127.0.0.1:8123"))


def _direct(sidecar: str) -> None:
    RestDestination(_ech(sidecar))


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
@pytest.mark.parametrize(
    "sidecar",
    [
        # NFKC turns the fullwidth solidus into '/', so urlsplit refuses the netloc.
        "http://svc:s3cr3t-token／q@127.0.0.1:8123",
        "http://svc:s3cr3t-token@127.0.0.1:8123",
        "http://127.0.0.1:s3cr3t-token",
    ],
)
def test_a_sidecar_refusal_never_points_a_credential_at_the_connection(
    build: Any, sidecar: str
) -> None:
    """A credential written into the sidecar URL is the sidecar's, and the connection's
    basic_user or bearer_token would carry it on through the sidecar to the partner. So no
    sidecar refusal tells the operator to put it there, the unparseable shape included. The
    refusal lives in the resolver the connector dials from, so a RestDestination built without
    the egress gate refuses too."""
    with pytest.raises(ValueError) as caught:
        build(sidecar)
    message = str(caught.value)
    assert "s3cr3t" not in message
    assert "basic_user" not in message
    assert "bearer_token" not in message
    assert "sidecar's own configuration" in message


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
def test_a_sidecar_host_with_a_zone_id_is_refused(build: Any) -> None:
    """urlsplit keeps ``%31`` encoded, so ``::1%31`` reads as loopback, and an entry spelled the
    same way compared equal. urllib decodes it before it dials, and dials ``::11``, which is not
    this machine. So a '%' in the sidecar's host is refused, on both paths."""
    with pytest.raises(ValueError, match=r"loopback"):
        build("http://[::1%31]:8123")


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
@pytest.mark.parametrize("sidecar", ["http://127.0.0.1\t:8123", "http://127.0.0.1:81\n23"])
def test_a_sidecar_with_a_control_character_is_refused(build: Any, sidecar: str) -> None:
    """urlsplit deletes the tab or newline and urllib keeps it, so the gate admitted port 8123
    while every dial failed. Refused, on both paths."""
    with pytest.raises(ValueError, match=r"control character"):
        build(sidecar)


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
@pytest.mark.parametrize(
    "sidecar",
    [
        "http://127.0.0.1:8123?access_token=abc-tok",
        "http://127.0.0.1:8123/svc?access_token=abc-tok",
        "http://127.0.0.1:8123#abc-tok",
        "http://127.0.0.1:8123/?",
        "http://127.0.0.1:8123#",
    ],
)
def test_a_sidecar_with_a_query_or_fragment_is_refused(build: Any, sidecar: str) -> None:
    """Each request is the sidecar URL with the upstream path appended, so a query put the real
    path inside it and sent the query's token to the sidecar on every request, and a fragment
    sent every request to ``/``. The gate admitted both. Refused anywhere, as ``parse_proxy_url``
    refuses them for a forward proxy, in fixed words that quote no part of the value."""
    with pytest.raises(ValueError, match=r"query or a fragment") as caught:
        build(sidecar)
    assert "abc-tok" not in str(caught.value)


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
def test_a_sidecar_with_a_non_ascii_character_is_refused(build: Any) -> None:
    """http.client encodes the request line as ASCII, so a non-ASCII sidecar path would fail every
    send of a connection the gate admitted. Refused, on both paths, quoting nothing."""
    with pytest.raises(ValueError, match=r"non-ASCII") as caught:
        build("http://127.0.0.1:8123/svc-é")
    assert "svc-" not in str(caught.value)


@pytest.mark.parametrize("build", [_gate, _direct], ids=["egress-gate", "direct-build"])
def test_a_sidecar_with_a_bad_scheme_is_refused_without_its_path(build: Any) -> None:
    """The scheme refusal quotes no part of the value: a sidecar path can carry a token."""
    with pytest.raises(ValueError, match=r"http\(s\)://") as caught:
        build("ftp://127.0.0.1/svc-token-abc123")
    assert "svc-token" not in str(caught.value)


def test_a_sidecar_at_port_0_is_refused_in_its_own_words() -> None:
    """No entry can list port 0, so "not in the allowlist" would send the operator looking for an
    entry to add. Refused in fixed words, before the list is read, empty or not."""
    for egress in (_egress("127.0.0.1:8123"), _egress()):
        with pytest.raises(WiringError, match=r"names port 0") as caught:
            check_egress_allowed(_ech("http://127.0.0.1:0"), egress)
        assert "not in the" not in str(caught.value)
        assert "is empty" not in str(caught.value)


@pytest.mark.parametrize(
    ("port", "match"),
    [("0", "names port 0"), ("0" * 5000 + "8123", "cannot be read as a number")],
    ids=["zero", "too-long"],
)
def test_a_direct_build_refuses_a_port_the_gate_refuses(port: str, match: str) -> None:
    """Row #5528 items 1, 11 and 20: port 0 and a port too long to read were refused only at the
    gate, so a directly built connector, which skips the gate, accepted them."""
    with pytest.raises(ValueError, match=match) as caught:
        RestDestination(_ech(f"http://127.0.0.1:{port}"))
    if match != "names port 0":
        assert port not in str(caught.value)


def test_an_ipv4_mapped_sidecar_matches_its_ipv4_entry() -> None:
    """Row #5528 items 5 and 12: both spellings are loopback, and the mapped one can reach no
    listener but its IPv4 address, so an entry for that address lists it."""
    check_egress_allowed(_ech("http://[::ffff:127.0.0.1]:8123"), _egress("127.0.0.1:8123"))
    check_egress_allowed(_ech("http://127.0.0.1:8123"), _egress("[::ffff:127.0.0.1]:8123"))
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://[::ffff:127.0.0.1]:8124"), _egress("127.0.0.1:8123"))


def test_http_dial_port_refuses_a_scheme_it_has_no_default_for() -> None:
    assert http_dial_port("HTTP", None) == 80
    assert http_dial_port("https", 8443) == 8443
    with pytest.raises(ValueError, match=r"only an http or https URL"):
        http_dial_port("ftp", None)
    with pytest.raises(ValueError, match=r"only an http or https URL"):
        http_dial_port("ftp", 21)


def test_an_unlisted_refusal_names_the_host_and_never_the_url(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING), pytest.raises(WiringError) as caught:
        check_egress_allowed(_ech("http://127.0.0.1:6379/private-path"), _egress("127.0.0.1:8123"))
    assert "'127.0.0.1'" in str(caught.value)
    assert "private-path" not in str(caught.value)
    assert "private-path" not in caplog.text
    assert "egress denied" in caplog.text


def test_a_listed_sidecar_does_not_satisfy_the_destination_gate() -> None:
    """The sidecar list gates the hop, never the destination: an ECH connection whose upstream is
    not in allowed_http is still refused."""
    egress = EgressSettings(
        allowed_http=["other.example.org"], allowed_ech_sidecar=["127.0.0.1:8123"]
    )
    with pytest.raises(WiringError, match=r"allowed_http"):
        check_egress_allowed(_ech("http://127.0.0.1:8123"), egress)


@pytest.mark.parametrize(
    ("sidecar", "match"), [("http://sidecar.example.org:8123", "loopback"), ("", "is empty")]
)
def test_the_connector_still_refuses_a_bad_sidecar_on_its_own(sidecar: str, match: str) -> None:
    """A control. build_destination now runs the gate before the builder, so the tests that build
    through it are refused by the gate first. This pins the connector's own refusal, built
    directly, so it cannot go away unseen behind the gate."""
    with pytest.raises(ValueError, match=match):
        RestDestination(_ech(sidecar))


# --- the environment variable, through the real loader -----------------------------------------


def _load_env(tmp_path: Path, value: str) -> ServiceSettings:
    cfg = tmp_path / "messagefoundry.toml"
    cfg.write_text("", encoding="utf-8")
    return load_settings(config_path=cfg, environ={"MEFOR_EGRESS_ALLOWED_ECH_SIDECAR": value})


def test_the_env_variable_reaches_the_list_through_the_loader(tmp_path: Path) -> None:
    """``MEFOR_EGRESS_ALLOWED_ECH_SIDECAR`` is read comma-separated by ``load_settings``, as the
    settings comment and CONFIGURATION.md say, and the loaded list gates the hop."""
    settings = _load_env(tmp_path, "127.0.0.1:8123,[::1]:9000")
    assert settings.egress.allowed_ech_sidecar == ["127.0.0.1:8123", "[::1]:9000"]
    egress = settings.egress.model_copy(update={"allowed_http": ["partner.example.org"]})
    check_egress_allowed(_ech("http://127.0.0.1:8123"), egress)
    with pytest.raises(WiringError, match=r"allowed_ech_sidecar"):
        check_egress_allowed(_ech("http://127.0.0.1:6379"), egress)


def test_an_env_entry_with_no_port_is_refused_at_load(tmp_path: Path) -> None:
    """The load-time validator runs on the environment's value too, not only on the file's."""
    with pytest.raises(ValueError, match=r"allowed_ech_sidecar"):
        _load_env(tmp_path, "127.0.0.1")


# --- BACKLOG #5528 items 7, 9, 14, 18, 21, 22, 23 and 30(a) (batch 20029) ------------------------


def test_an_unlisted_refusal_names_a_loopback_host_behind_an_encoded_at() -> None:
    """Items 7 and 21: the refusal printed the host through url_host_label, which withholds it
    with a credential note when the path holds an encoded '@'. The resolver has already read that
    host as loopback, so the refusal names it."""
    with pytest.raises(WiringError) as caught:
        check_egress_allowed(_ech("http://127.0.0.1:6379/a%40b"), _egress("127.0.0.1:8123"))
    text = str(caught.value)
    assert "host '127.0.0.1' at port 6379 is not in" in text
    assert "a%40b" not in text


def test_the_gate_reads_the_sidecar_without_urllibs_split_cache() -> None:
    """Item 30(a): the refusal path read the sidecar through the cached urlsplit, so a refused
    sidecar URL became a key in urllib's process-wide cache."""
    cached = urllib.parse.urlsplit
    cached.cache_clear()  # type: ignore[attr-defined]
    egress = _egress("127.0.0.1:8123")
    with pytest.raises(WiringError):
        check_egress_allowed(_ech("http://127.0.0.1:6380/cache-probe-a"), egress)
    size = cached.cache_info().currsize  # type: ignore[attr-defined]
    # A second, different sidecar URL: the partner URL's split is a hit, so any new key is the
    # sidecar's, however the code that split it bound the cached function.
    with pytest.raises(WiringError):
        check_egress_allowed(_ech("http://127.0.0.1:6380/cache-probe-b"), egress)
    assert cached.cache_info().currsize == size  # type: ignore[attr-defined]
    # Positive control for the probe: a cached split of a new sidecar URL does add a key.
    cached("http://127.0.0.1:6380/cache-probe-c")
    assert cached.cache_info().currsize == size + 1  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        ("sidecar.example.org:8123", "a host that is not this machine's loopback"),
        ("10.0.0.5:8123", "a host that is not this machine's loopback"),
        (":8123", "names no host, or"),
        ("127.0.0.1:0", "names no port from 1 to 65535"),
        ("127.0.0.1:99999", "names no port from 1 to 65535"),
        ("127.0.0.1", "names no port from 1 to 65535"),
        # A non-ASCII space (U+00A0) beside the port is refused, not stripped as ASCII space is.
        ("127.0.0.1:\u00a08123", "names no port from 1 to 65535"),
        ("\u00a0127.0.0.1:8123", "a host that is not this machine's loopback"),
        ("[127.0.0.1]:8123", "puts a host that is not an IPv6 address in brackets"),
        ("::1:8123", "has a ':' in its host"),
        ("http://127.0.0.1:8123", "has a ':' in its host"),
    ],
)
def test_the_load_refusal_names_which_half_of_the_entry_is_wrong(entry: str, reason: str) -> None:
    """Item 14: the refusal said "is not a loopback 'host:port'" even when the host was loopback
    and only the port was wrong."""
    with pytest.raises(ValidationError) as caught:
        EgressSettings(allowed_ech_sidecar=[entry])
    assert reason in str(caught.value)


def test_space_around_the_entrys_port_is_read_as_around_its_host() -> None:
    """Item 22: whitespace was stripped around the host but not the port, so ``127.0.0.1: 8123``
    was refused while ``127.0.0.1 :8123`` loaded."""
    assert pinned_host_port("127.0.0.1: 8123") == pinned_host_port("127.0.0.1 :8123")
    assert pinned_host_port("127.0.0.1: 8123") == ("127.0.0.1", 8123)
    check_egress_allowed(_ech("http://127.0.0.1:8123"), _egress("127.0.0.1 : 8123"))


def test_one_default_port_table() -> None:
    """Item 9: the egress gate, the settings origin check and the wiring origin reader each held
    their own copy of the http/https default-port table."""
    from messagefoundry.config import settings, tls_probe, wiring
    from messagefoundry.transports import egress

    assert dict(HTTP_DEFAULT_PORTS) == {"http": 80, "https": 443}
    for module in (settings, wiring, egress, tls_probe):
        assert module.HTTP_DEFAULT_PORTS is HTTP_DEFAULT_PORTS, module.__name__
        assert not hasattr(module, "_HTTP_DEFAULT_PORTS"), module.__name__
        assert not hasattr(module, "_DEFAULT_PORTS"), module.__name__


@pytest.mark.parametrize(
    ("sidecar", "dialled"),
    [
        ("http://127.0.0.1:8123", ("127.0.0.1", 8123)),
        ("http://127.0.0.1", ("127.0.0.1", 80)),
        ("https://LOCALHOST/svc", ("localhost", 443)),
        ("http://[0:0:0:0:0:0:0:1]:8123", ("::1", 8123)),
        ("http://[::ffff:127.0.0.1]:8123", ("127.0.0.1", 8123)),
        ("http://sidecar.example.org:8123", None),
        ("ftp://127.0.0.1:8123", None),
        ("http://127.0.0.1:notaport", None),
    ],
)
def test_the_dialled_sidecar_address_is_derived_once(
    sidecar: str, dialled: tuple[str, int] | None
) -> None:
    """Items 18 and 23: the gate built ``[host]:port`` by hand and parsed it back, and the test
    policy re-derived the same address. Both now read ech_sidecar_dialled, which never raises."""
    assert ech_sidecar_dialled(sidecar) == dialled
