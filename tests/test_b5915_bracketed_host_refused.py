# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A connection ``host``, an inbound ``bind_address``, ``[inbound].bind_host`` and
``[logging].forward_host`` written in brackets are refused (BACKLOG #5915 step 8, a fail-closed
tightening).

Brackets belong to a URL and to an ``[egress]`` allowlist entry. A bracketed host setting matches
no allowlist entry, and resolvers disagree on it: glibc resolves ``[::1]`` to nothing, while
Windows reads it as ``::1``. On origin/main such a host was refused as "not in the allowlist" when
a list was set, for a reason that did not name the brackets, and loaded with no list in force. The
brackets are not stripped; the refusal names the cause and the remedy, and never quotes the value.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import EgressSettings, InboundSettings, LoggingSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.config.wiring import WiringError, load_config
from messagefoundry.hostlist import host_is_bracketed
from messagefoundry.pipeline.wiring_runner import build_check_registry
from messagefoundry.transports.egress import check_egress_allowed, check_source_allowed

# The last two are the full-width brackets U+FF3B and U+FF3D, which the "idna" codec the socket
# layer applies folds to ASCII brackets (code review round 1).
_BRACKETED = [
    "[::1]",
    "[fe80::1]",
    "[2001:db8::5]",
    "[db.example.org]",
    "::1]",
    "[::1",
    "\uff3b2001:db8::5\uff3d",
    "\uff3b::1\uff3d",
    # Code review round 2: text the "idna" codec refuses is still read in its folded form.
    "\uff3b::1\uff3d..",
]
_LOADS = ["::1", "fe80::1", "2001:db8::5", "0:0:0:0:0:0:0:1", "db.example.org", "127.0.0.1"]

_OPEN = EgressSettings(deny_by_default=False)


def _dest(conn_type: ConnectorType, host: str, **extra: Any) -> Destination:
    return Destination(name="OB_V6", type=conn_type, settings={"host": host, "port": 2575, **extra})


def test_the_predicate_reads_the_folded_form() -> None:
    assert all(host_is_bracketed(h) for h in _BRACKETED)
    assert not any(host_is_bracketed(h) for h in _LOADS)


# --- connection host, at the build seam ---------------------------------------------------------


@pytest.mark.parametrize("host", _BRACKETED)
@pytest.mark.parametrize(
    ("conn_type", "egress"),
    [
        (ConnectorType.MLLP, _OPEN),
        (ConnectorType.MLLP, EgressSettings(allowed_mllp=["[::1]:2575"])),
        (ConnectorType.TCP, EgressSettings(allowed_tcp=["[::1]"])),
        (ConnectorType.X12, _OPEN),
        (ConnectorType.DIMSE, _OPEN),
        (ConnectorType.REMOTEFILE, _OPEN),
    ],
)
def test_a_bracketed_destination_host_is_refused_naming_the_remedy(
    host: str, conn_type: ConnectorType, egress: EgressSettings
) -> None:
    with pytest.raises(WiringError) as ei:
        check_egress_allowed(_dest(conn_type, host), egress)
    text = str(ei.value)
    assert "outbound 'OB_V6'" in text
    assert "written in brackets" in text
    assert "bare, such as '::1'" in text
    # The value is never quoted. "::1" is the remedy's own example, so only the other hosts
    # can show it.
    inner = host.strip("[]\uff3b\uff3d")
    assert inner == "::1" or inner not in text


@pytest.mark.parametrize("conn_type", [ConnectorType.EMAIL, ConnectorType.DIRECT])
def test_a_bracketed_relay_host_is_refused_before_its_allowlist(conn_type: ConnectorType) -> None:
    egress = EgressSettings(allowed_smtp=["[::1]"], allowed_direct=["[::1]"])
    with pytest.raises(WiringError, match="written in brackets"):
        check_egress_allowed(_dest(conn_type, "[::1]"), egress)


def test_a_bracketed_dialling_source_host_is_refused() -> None:
    source = Source(type=ConnectorType.REMOTEFILE, settings={"host": "[::1]", "port": 22})
    with pytest.raises(WiringError, match=r"inbound 'IB_V6': its host is written in brackets"):
        check_source_allowed(source, "IB_V6", _OPEN)


@pytest.mark.parametrize("host", _LOADS)
def test_an_unbracketed_ipv6_or_named_host_still_loads(host: str) -> None:
    """The negative control: an unbracketed IPv6 literal and a name pass this check, under the
    opt-out and against a bracketed allowlist entry, which is the form that names them."""
    check_egress_allowed(_dest(ConnectorType.MLLP, host), _OPEN)
    check_source_allowed(
        Source(type=ConnectorType.REMOTEFILE, settings={"host": host, "port": 22}), "IB", _OPEN
    )
    if ":" in host:
        check_egress_allowed(
            _dest(ConnectorType.MLLP, host), EgressSettings(allowed_mllp=[f"[{host}]:2575"])
        )


# --- connection host, through config load and the build check ---------------------------------

_MODULE = """
from messagefoundry import MLLP, env, outbound

outbound("OB_V6", MLLP(host={host}, port=2575))
"""


def _build_check(tmp_path: Path, host_expr: str, env_values: dict[str, Any]) -> None:
    (tmp_path / "ob_v6.py").write_text(_MODULE.format(host=host_expr), encoding="utf-8")
    registry = load_config(tmp_path, allow_empty=True)
    # A non-enforcing posture, as serve stamps at [security].enforcement = warn: unstamped, an off-box cleartext hop is refused at construction (BACKLOG #4527).
    build_check_registry(
        registry,
        inbound_bind_host="127.0.0.1",
        env_values=env_values,
        egress=_OPEN,
        posture=HopPosture(enforcing=False),
    )


def test_the_build_check_refuses_a_bracketed_literal_host(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="written in brackets"):
        _build_check(tmp_path, "'[::1]'", {})


def test_the_build_check_refuses_a_bracketed_host_an_env_value_supplies(tmp_path: Path) -> None:
    with pytest.raises(WiringError, match="written in brackets"):
        _build_check(tmp_path, "env('ob_host')", {"ob_host": "[::1]"})


@pytest.mark.parametrize("host", ["::1", "mllp.example.org"])
def test_the_build_check_passes_an_unbracketed_host(tmp_path: Path, host: str) -> None:
    _build_check(tmp_path, repr(host), {})


# --- a listener's bind address, at load ---------------------------------------------------------

_LISTENER_MODULE = """
from messagefoundry import MLLP, inbound, router

inbound("IB_V6", MLLP(port=0), router="r", bind_address={bind!r})


@router("r")
def r(msg):
    return []
"""


@pytest.mark.parametrize("bind", ["[::1]", "\uff3b::1\uff3d"])
def test_config_load_refuses_a_bracketed_bind_address(tmp_path: Path, bind: str) -> None:
    (tmp_path / "ib_v6.py").write_text(_LISTENER_MODULE.format(bind=bind), encoding="utf-8")
    with pytest.raises(WiringError, match="bind_address is written in brackets"):
        load_config(tmp_path, allow_empty=True)


def test_config_load_passes_an_unbracketed_bind_address(tmp_path: Path) -> None:
    (tmp_path / "ib_v6.py").write_text(_LISTENER_MODULE.format(bind="::1"), encoding="utf-8")
    registry = load_config(tmp_path, allow_empty=True)
    build_check_registry(registry, inbound_bind_host="127.0.0.1", env_values={}, egress=_OPEN)


@pytest.mark.parametrize("host", _BRACKETED)
def test_a_bracketed_inbound_bind_host_is_refused_at_load(host: str) -> None:
    with pytest.raises(ValidationError, match=r"\[inbound\]\.bind_host is written in brackets"):
        InboundSettings(bind_host=host)


@pytest.mark.parametrize("host", ["::1", "0.0.0.0", "::", "127.0.0.1", "eng1.corp.test"])
def test_an_unbracketed_inbound_bind_host_still_loads(host: str) -> None:
    assert InboundSettings(bind_host=host).bind_host == host


# --- [logging].forward_host ---------------------------------------------------------------------


# The codec-refused case is left out: forward_host's own encoding check refuses it first.
@pytest.mark.parametrize("host", [h for h in _BRACKETED if not h.endswith("..")])
def test_a_bracketed_forward_host_is_refused_at_load(host: str) -> None:
    with pytest.raises(ValidationError) as ei:
        LoggingSettings(forward_host=host)
    text = str(ei.value)
    assert "[logging].forward_host is written in brackets" in text
    assert "bare, such as '::1'" in text


def test_a_bracketed_forward_host_is_refused_with_forwarding_off() -> None:
    with pytest.raises(ValidationError, match="written in brackets"):
        LoggingSettings(forward_host="[::1]", forward_enabled=False)


@pytest.mark.parametrize("host", _LOADS)
def test_an_unbracketed_forward_host_still_loads(host: str) -> None:
    assert LoggingSettings(forward_host=host).forward_host == host
