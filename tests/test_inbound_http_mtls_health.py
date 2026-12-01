# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``intake_auth_health = "allow"`` cannot mean anything under ``mtls_subject`` (BACKLOG #6979).

Under ``mtls_subject`` the client certificate is required by the TLS handshake and its subject is
checked at accept by ``_authorize_peer_cert``, before a request byte is read, so before the listener
knows a request is a ``GET``/``HEAD`` probe. A probe with no listed certificate was refused like any
other request, and the ``"allow"`` an operator set to let a load balancer's probe through did nothing.
Making it work would mean asking for the certificate optionally at the handshake, which would weaken
client-certificate verification for every request; that is not done. The combination is refused
instead, by the ``Http()`` factory and by the listener when it is built, naming both settings."""

from __future__ import annotations

import inspect
from typing import Any, Literal

import pytest

from messagefoundry.config.models import ConnectorType, Source
from messagefoundry.config.wiring import Http, WiringError, env
from messagefoundry.transports.http_listener import HttpSource

_SUBJECTS = {"CN=Partner CA": ["CN:partner.example"]}


def _mtls(**over: Any) -> dict[str, Any]:
    settings: dict[str, Any] = {
        "port": 8443,
        "tls": True,
        "tls_cert_file": "/tmp/server.pem",
        "tls_key_file": "/tmp/server.key",
        "tls_ca_file": "/tmp/ca.pem",
        "intake_auth": "mtls_subject",
        "intake_client_subjects": _SUBJECTS,
    }
    settings.update(over)
    return settings


def test_the_factory_refuses_allow_under_mtls_subject() -> None:
    with pytest.raises(WiringError, match="intake_auth_health.*mtls_subject"):
        Http(**_mtls(intake_auth_health="allow"))
    # A more basic fault is reported first, so the stated reason is never about a handshake the
    # configuration does not have.
    with pytest.raises(WiringError, match="needs tls=True and tls_ca_file"):
        Http(**_mtls(intake_auth_health="allow", tls_ca_file=None))
    Http(**_mtls())  # "require", the default, still builds
    Http(**_mtls(intake_auth_health="require"))


def test_the_listener_refuses_allow_under_mtls_subject_when_built() -> None:
    """A ``Source`` built some way other than the factory is refused too, before any socket and
    before the TLS build, so a certificate path that does not exist is not what it reports. The
    refusal names the connection and the remedy."""
    settings = {**_mtls(intake_auth_health="allow"), "host": "127.0.0.1", "port": 0}
    settings["tls_cert_file"] = "/nonexistent/synthetic.pem"
    with pytest.raises(ValueError, match="intake_auth_health.*mtls_subject") as caught:
        HttpSource(Source(type=ConnectorType.HTTP, name="IB_MTLS", settings=settings))
    assert "IB_MTLS" in str(caught.value)
    assert "remove intake_auth_health" in str(caught.value)


@pytest.mark.parametrize("mode", ["api_key", "bearer"])
def test_allow_still_builds_under_the_header_modes(mode: Literal["api_key", "bearer"]) -> None:
    """There the credential is read from a header, after the method is known, so the exemption
    is real (ADR 0154 D6)."""
    Http(
        port=8080, intake_auth=mode, intake_api_key=env("synthetic_key"), intake_auth_health="allow"
    )
    HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "port": 0,
                "intake_auth": mode,
                "intake_api_key": "synthetic-key",
                "intake_auth_health": "allow",
            },
        )
    )


def test_the_certificate_check_takes_no_request_to_exempt() -> None:
    """Why ``allow`` cannot be honoured there, pinned so the refusal's premise has a control:
    ``_authorize_peer_cert`` takes the connection and the peer and no request, so it has no method
    to exempt; ``_on_client`` calls it before ``_serve_one`` reads the head; and a connection with
    no certificate is refused. If a change gives the check a request, or moves it after the head
    is read, this fails and the refusal should be revisited rather than kept."""
    params = list(inspect.signature(HttpSource._authorize_peer_cert).parameters)
    assert params == ["self", "writer", "peer_host"]
    on_client = inspect.getsource(HttpSource._on_client)
    assert "self._authorize_peer_cert(" in on_client and "self._serve_one(" in on_client
    assert on_client.index("self._authorize_peer_cert(") < on_client.index("self._serve_one(")
    source = HttpSource(
        Source(
            type=ConnectorType.HTTP,
            settings={
                "port": 0,
                "intake_auth": "mtls_subject",
                "intake_client_subjects": _SUBJECTS,
            },
        )
    )

    class _NoCert:
        def get_extra_info(self, name: str) -> None:
            return None

    refusal = source._authorize_peer_cert(_NoCert(), "127.0.0.1")  # type: ignore[arg-type]
    assert refusal is not None and refusal.status == 401
