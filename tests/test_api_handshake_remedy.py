# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The API's failed-handshake WARNING names the operator's remedy where it has one.

Two failures have a remedy the operator can apply (BACKLOG #8725, #8726):

- a client refused by the API's default TLS 1.3 floor: the line names
  ``[api].tls_min_version = "1.2"``;
- at a 1.2 floor, a TLS 1.2 client that does not offer secp384r1, refused by the minted P-384
  placeholder: the line says the curve may be the cause, and names an operator certificate or
  secp384r1 as the fix.

The positive rows run a real in-memory handshake against the listener's own context serving the
pair the engine's first-run path mints, so the cause in the line is the one OpenSSL reports. The
controls show each remedy withheld where it does not apply. All material is synthetic.
"""

from __future__ import annotations

import logging
import ssl
from pathlib import Path

import pytest

from messagefoundry import pki
from messagefoundry.api import tls as api_tls
from messagefoundry.api_tls_source import GENERATED_CERT_NAME
from messagefoundry.apiclient.client import _build_verify_context
from messagefoundry.config.settings import ApiSettings
from tests._crl_pki import throwaway_ca
from tests.test_minted_cert_p384 import _HOST, _handshake, _mint_through_the_engine
from tests.test_tls_handshake_failures import _api_records, _Collect


def _failed_line(
    tmp_path: Path,
    *,
    floor: str,
    client_group: str | None,
    p384_placeholder: bool | None = None,
) -> str:
    """Serve the minted pair at ``floor``, fail one TLS 1.2-only handshake, and return the WARNING
    it logged. ``p384_placeholder`` defaults to what serve would pass for that pair."""
    serving = _mint_through_the_engine(tmp_path, floor)
    assert serving.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    if p384_placeholder is None:
        # serve passes the pre-mint settings, whose tls_cert_file is unset, and the served path.
        pre_mint = ApiSettings(tls_min_version=floor)
        p384_placeholder = api_tls.serves_p384_placeholder(pre_mint, serving.tls_cert_file)
    record = api_tls.ApiHandshakeRecord(server, p384_placeholder=p384_placeholder)
    client = _build_verify_context(serving.tls_cert_file, None, None)
    client.maximum_version = ssl.TLSVersion.TLSv1_2
    if client_group is not None:
        client.set_ecdh_curve(client_group)
    collect = _Collect()
    tls_log = logging.getLogger("messagefoundry.api.tls")
    tls_log.addHandler(collect)
    try:
        with pytest.raises(ssl.SSLError):
            _handshake(client, server)
        record.close()
    finally:
        tls_log.removeHandler(collect)
    lines = _api_records(collect.records)
    assert len(lines) == 1, [r.getMessage() for r in collect.records]
    return lines[0]


_FLOOR_REMEDY = '[api].tls_min_version = "1.2"'
_CURVE_PARTS = ("P-384", "[api].tls_cert_file", "offer secp384r1")


def test_a_tls12_client_at_the_1_3_floor_is_told_the_1_2_remedy(tmp_path: Path) -> None:
    line = _failed_line(tmp_path, floor="1.3", client_group=None)
    assert "last cause SSLError UNSUPPORTED_PROTOCOL" in line, line
    assert _FLOOR_REMEDY in line, line
    assert "P-384" not in line, line


@pytest.mark.parametrize(("override", "named"), [(None, True), (False, False)])
def test_a_tls12_client_without_secp384r1_is_told_the_curve_may_be_the_cause(
    tmp_path: Path, override: bool | None, named: bool
) -> None:
    """A TLS 1.2 client offering only secp256r1, refused by the P-384 placeholder at a 1.2 floor.
    The ``False`` row is the control: with no P-384 placeholder served, no curve note is added."""
    line = _failed_line(tmp_path, floor="1.2", client_group="prime256v1", p384_placeholder=override)
    assert "last cause SSLError NO_SHARED_CIPHER" in line, line
    for part in _CURVE_PARTS:
        assert (part in line) is named, (part, line)
    assert _FLOOR_REMEDY not in line, line


@pytest.mark.parametrize(
    ("reason", "floor_tls13", "p384_placeholder"),
    [
        # Below a 1.2 floor no setting admits the client, so no floor remedy there.
        (
            "1 failed handshake(s) since the last report; last cause SSLError UNSUPPORTED_PROTOCOL",
            False,
            True,
        ),
        # At the 1.3 floor a TLS 1.2 client never reaches cipher selection, so a NO_SHARED_CIPHER
        # there is a TLS 1.3 suite mismatch, not the curve.
        (
            "1 failed handshake(s) since the last report; last cause SSLError NO_SHARED_CIPHER",
            True,
            True,
        ),
        # The client's own protocol_version alert comes after the server chose a version the
        # client offered, so lowering the floor cannot change it.
        (
            "1 failed handshake(s) since the last report; last cause SSLError "
            "TLSV1_ALERT_PROTOCOL_VERSION",
            True,
            True,
        ),
        # A cause with no mnemonic names nothing.
        ("1 failed handshake(s) since the last report; last cause SSLError", True, True),
    ],
    ids=[
        "protocol-at-1.2-floor",
        "no-shared-cipher-at-1.3-floor",
        "client-protocol-alert",
        "no-mnemonic",
    ],
)
def test_no_remedy_where_it_cannot_apply(
    reason: str, floor_tls13: bool, p384_placeholder: bool
) -> None:
    remedy = api_tls._handshake_remedy(
        reason, floor_tls13=floor_tls13, p384_placeholder=p384_placeholder
    )
    assert remedy == ""


def test_the_p384_placeholder_is_read_from_the_served_certificate(tmp_path: Path) -> None:
    """Only the engine's own P-384 mint counts. Controls: an operator certificate, and a P-256
    certificate at the generated path, as an earlier version's mint would be."""
    serving = _mint_through_the_engine(tmp_path / "mint", "1.2")
    assert serving.tls_cert_file is not None
    pre_mint = ApiSettings()
    assert api_tls.serves_p384_placeholder(pre_mint, serving.tls_cert_file) is True
    # The same P-384 file named by the operator is the operator's certificate.
    assert api_tls.serves_p384_placeholder(serving, serving.tls_cert_file) is False
    older = tmp_path / "older" / GENERATED_CERT_NAME
    older.parent.mkdir()
    _, p256 = throwaway_ca(_HOST)
    older.write_bytes(pki.cert_to_pem(p256))
    assert pki.ec_curve_name(older.read_bytes()) == "secp256r1"
    assert api_tls.serves_p384_placeholder(pre_mint, str(older)) is False
    assert api_tls.serves_p384_placeholder(pre_mint, str(tmp_path / "missing.pem")) is False
    garbage = tmp_path / "garbage.pem"
    garbage.write_bytes(b"not a certificate")
    assert api_tls.serves_p384_placeholder(pre_mint, str(garbage)) is False
