# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The API's failed-handshake WARNING names the operator's remedy where it has one.

Two failures have a remedy the operator can apply (BACKLOG #8725, #8726):

- a client below the API's default TLS 1.3 floor: the line names ``[api].tls_min_version = "1.2"``;
- a TLS 1.2 client that does not offer secp384r1, refused by the minted P-384 placeholder: the line
  says the curve may be the cause, and names an operator certificate or secp384r1 as the fix.

Each runs a real in-memory handshake against the listener's own context serving the pair the
engine's first-run path mints, so the cause in the line is the one OpenSSL reports. Each has a
control where the remedy does not apply and the line carries none. All material is synthetic.
"""

from __future__ import annotations

import logging
import ssl
from pathlib import Path

import pytest

from messagefoundry.api import tls as api_tls
from messagefoundry.apiclient.client import _build_verify_context
from tests.test_minted_cert_p384 import _handshake, _mint_through_the_engine
from tests.test_tls_handshake_failures import _api_records, _Collect


def _failed_line(
    tmp_path: Path,
    *,
    floor: str,
    client_max: ssl.TLSVersion,
    client_group: str | None,
    tls_min_version: str,
    placeholder: bool,
) -> str:
    """Serve the minted pair at ``floor``, fail one handshake, and return the WARNING it logged."""
    serving = _mint_through_the_engine(tmp_path, floor)
    assert serving.tls_cert_file is not None
    server = api_tls.build_api_ssl_context(serving)
    record = api_tls.ApiHandshakeRecord(
        server, tls_min_version=tls_min_version, placeholder=placeholder
    )
    client = _build_verify_context(serving.tls_cert_file, None, None)
    client.maximum_version = client_max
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


@pytest.mark.parametrize(("tls_min_version", "named"), [("1.3", True), ("1.2", False)])
def test_a_client_below_the_floor_is_told_the_1_2_remedy(
    tmp_path: Path, tls_min_version: str, named: bool
) -> None:
    """A TLS 1.2-only client against the 1.3 floor. The 1.2 row is the control: the remedy is
    named only at the 1.3 floor, since below a 1.2 floor no setting admits the client."""
    line = _failed_line(
        tmp_path,
        floor="1.3",
        client_max=ssl.TLSVersion.TLSv1_2,
        client_group=None,
        tls_min_version=tls_min_version,
        placeholder=True,
    )
    assert "UNSUPPORTED_PROTOCOL" in line or "TLSV1_ALERT_PROTOCOL_VERSION" in line, line
    assert (_FLOOR_REMEDY in line) is named, line
    assert "P-384" not in line, line


@pytest.mark.parametrize(("placeholder", "named"), [(True, True), (False, False)])
def test_a_tls12_client_without_secp384r1_is_told_the_curve_may_be_the_cause(
    tmp_path: Path, placeholder: bool, named: bool
) -> None:
    """A TLS 1.2 client offering only secp256r1, refused by the P-384 placeholder. The
    ``placeholder=False`` row is the control: an operator certificate's curve is the operator's,
    so no P-384 note is added."""
    line = _failed_line(
        tmp_path,
        floor="1.2",
        client_max=ssl.TLSVersion.TLSv1_2,
        client_group="prime256v1",
        tls_min_version="1.2",
        placeholder=placeholder,
    )
    assert "last cause SSLError NO_SHARED_CIPHER" in line, line
    for part in ("P-384", "[api].tls_cert_file", "offer secp384r1"):
        assert (part in line) is named, (part, line)
    assert _FLOOR_REMEDY not in line, line
