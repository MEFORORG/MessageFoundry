# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The SFTP client refuses a weak server host key and proposes only approved host-key algorithms
(BACKLOG #4648).

Before this, ``_SftpClient._dial`` ran the host key at paramiko's defaults: no size floor, no
allow-list. A server whose ``known_hosts`` entry was an RSA-1024 key completed the handshake and
the login. The real-handshake test below starts a loopback SSH server with that key and pins the
refusal, with a stock paramiko client against the same server as the control. The refusal comes
after the key exchange and before any credential is sent.

The key-exchange allow-list is a separate, demand-gated knob and is not built here.
"""

from __future__ import annotations

import socket
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.transports import remotefile
from messagefoundry.transports.remotefile import (
    _APPROVED_SFTP_HOST_KEYS,
    _SFTP_MIN_RSA_BITS,
    _disabled_sftp_host_keys,
    _refuse_weak_host_key,
    _RemoteError,
    _SftpClient,
)


def _real_paramiko() -> Any:
    return pytest.importorskip(
        "paramiko",
        reason="the [sftp] extra is not installed, so no real SSH handshake can run here.",
    )


@pytest.fixture(autouse=True)
def _isolated_ssh_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``_dial`` always loads the account's ``~/.ssh/known_hosts``; point it at an empty home."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("MEFOR_ALLOW_INSECURE_TLS", raising=False)


def _server(paramiko: Any, host_key: Any) -> tuple[int, list[str], threading.Thread]:
    """A one-connection loopback SSH server presenting ``host_key``. Returns its port, a list it
    appends each authentication attempt to, and its thread."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]
    attempts: list[str] = []

    class _Server(paramiko.ServerInterface):  # type: ignore[misc]
        def get_allowed_auths(self, username: str) -> str:
            return "password"

        def check_auth_password(self, username: str, password: str) -> int:
            attempts.append("password")
            return int(paramiko.AUTH_SUCCESSFUL)

    def serve() -> None:
        with listener:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with paramiko.Transport(conn) as transport:
                transport.add_server_key(host_key)
                try:
                    transport.start_server(server=_Server())
                except (paramiko.SSHException, EOFError, OSError):
                    return
                while transport.is_active():
                    transport.join(0.05)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, attempts, thread


def _known_hosts(tmp_path: Path, port: int, host_key: Any) -> Path:
    path = tmp_path / "known_hosts"
    path.write_text(
        f"[127.0.0.1]:{port} {host_key.get_name()} {host_key.get_base64()}\n", encoding="ascii"
    )
    return path


def _connect(
    paramiko: Any, host_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[list[str], _RemoteError | None]:
    """Run the production ``_SftpClient._connect`` against a server presenting ``host_key``, named
    in ``known_hosts`` so the RejectPolicy accepts it. Returns the server's auth attempts and the
    connector's refusal, if any."""
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    port, attempts, thread = _server(paramiko, host_key)
    error: _RemoteError | None = None
    try:
        client = _SftpClient(
            {
                "host": "127.0.0.1",
                "port": port,
                "username": "u",
                "password": "p",
                "known_hosts": str(_known_hosts(tmp_path, port, host_key)),
                "connect_timeout": 10,
            },
            name="OB_SFTP",
        )
        try:
            client._connect().close()
        except _RemoteError as exc:
            error = exc
    finally:
        thread.join(10)
    assert not thread.is_alive(), "the loopback SSH server did not shut down"
    return attempts, error


def _stock_connect(paramiko: Any, host_key: Any, tmp_path: Path) -> str:
    """The CONTROL: a stock paramiko client with the same known_hosts entry and no floor."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    port, _attempts, thread = _server(paramiko, host_key)
    try:
        client = paramiko.SSHClient()
        try:
            client.get_host_keys().load(str(_known_hosts(tmp_path, port, host_key)))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(
                "127.0.0.1",
                port=port,
                username="u",
                password="p",
                timeout=10,
                allow_agent=False,
                look_for_keys=False,
            )
            return str(client.get_transport().get_remote_server_key().get_bits())
        finally:
            client.close()  # on failure too, so the server thread ends and the real error leads
    finally:
        thread.join(10)
        assert not thread.is_alive(), "the loopback SSH server did not shut down"


def test_an_rsa_1024_host_key_is_refused_before_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paramiko = _real_paramiko()
    weak = paramiko.RSAKey.generate(bits=1024)
    # CONTROL: a stock client completes the login against this very server, so the refusal below
    # is the floor's doing and not a server that cannot handshake.
    assert _stock_connect(paramiko, weak, tmp_path / "control") == "1024"
    attempts, error = _connect(paramiko, weak, tmp_path, monkeypatch)
    assert error is not None, "an RSA-1024 server host key was accepted"
    message = str(error)
    assert "RSA-1024" in message
    assert f"{_SFTP_MIN_RSA_BITS}-bit floor" in message  # names the cause
    assert "Ed25519" in message  # names the remedy
    assert "OB_SFTP" in message
    assert error.permanent and error.config_fault and not error.credential_fault
    # Checked after the key exchange and before authentication: the server never saw the password.
    assert attempts == []


@pytest.mark.parametrize(
    "make_key",
    [
        pytest.param(lambda p: p.RSAKey.generate(bits=2048), id="rsa-2048"),
        pytest.param(lambda p: p.ECDSAKey.generate(), id="ecdsa-p256"),
        pytest.param(lambda p: p.ECDSAKey.generate(bits=384), id="ecdsa-p384"),
    ],
)
def test_an_approved_host_key_still_logs_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make_key: Any
) -> None:
    paramiko = _real_paramiko()
    attempts, error = _connect(paramiko, make_key(paramiko), tmp_path, monkeypatch)
    assert error is None
    assert attempts == ["password"]


def test_the_host_key_allow_list_is_passed_on_every_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``disabled_algorithms`` carries a ``keys`` entry (PLURAL, the key paramiko reads) that denies
    every host-key algorithm the library offers outside the allow-list, and a transport factory that
    checks the floor."""
    calls: list[dict[str, Any]] = []

    class _Client:
        def load_system_host_keys(self) -> None:
            pass

        def get_host_keys(self) -> Any:
            return SimpleNamespace(
                load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: None
            )

        def set_missing_host_key_policy(self, _policy: Any) -> None:
            pass

        def connect(self, **kwargs: Any) -> None:
            calls.append(kwargs)

        def get_transport(self) -> Any:
            # An approved key, so the backstop in _dial passes and the kwargs can be read.
            return SimpleNamespace(get_remote_server_key=lambda: _key("ssh-ed25519", 256))

    offered = ("ssh-ed25519", "rsa-sha2-256", "ssh-rsa", "ssh-dss", "made-up-future-alg")
    fake = SimpleNamespace(
        Transport=SimpleNamespace(
            _preferred_keys=offered, _preferred_macs=(), _preferred_ciphers=()
        ),
        AutoAddPolicy=lambda: None,
        RejectPolicy=lambda: None,
    )
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    client._dial(fake, _Client())
    (kwargs,) = calls
    assert kwargs["disabled_algorithms"]["keys"] == ["ssh-rsa", "ssh-dss", "made-up-future-alg"]
    # The factory passed is the floored one: its transport refuses a weak key.
    fake.Transport = _WeakKeyTransport
    transport = kwargs["transport_factory"](object(), disabled_algorithms={})
    with pytest.raises(_RemoteError, match="RSA-1024"):
        transport.start_client(timeout=5)


def test_the_installed_paramiko_offers_only_approved_host_key_algorithms() -> None:
    """Against the installed paramiko the deny list is empty because every name it offers is
    approved, not because it offers none. The fake-driven test above shows the deny list
    discriminates."""
    real = _real_paramiko()
    offered = set(real.Transport._preferred_keys)
    assert offered, "paramiko offered no host-key algorithm: an empty deny list would prove nothing"
    assert offered <= _APPROVED_SFTP_HOST_KEYS
    assert _disabled_sftp_host_keys(real) == []


def _key(kind: str, bits: int) -> Any:
    return SimpleNamespace(get_name=lambda: kind, get_bits=lambda: bits)


class _WeakKeyTransport:
    """Stands in for ``paramiko.Transport``: a key exchange that yields an RSA-1024 host key."""

    def __init__(self, sock: Any, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.started = False

    def start_client(self, event: Any = None, timeout: Any = None) -> None:
        self.started = True

    def get_remote_server_key(self) -> Any:
        return _key("ssh-rsa", 1024)


@pytest.mark.parametrize(
    ("kind", "bits", "refused"),
    [
        ("ssh-rsa", 1024, True),
        ("ssh-rsa", _SFTP_MIN_RSA_BITS - 1, True),
        ("ssh-rsa", _SFTP_MIN_RSA_BITS, False),
        ("ssh-ed25519", 256, False),
        ("ecdsa-sha2-nistp256", 256, False),
        ("ecdsa-sha2-nistp521", 521, False),
        # A type the floor table does not name is refused, whatever its size.
        ("ssh-dss", 2048, True),
    ],
)
def test_the_floor_runs_without_paramiko(kind: str, bits: int, refused: bool) -> None:
    """The floor itself, on a stand-in key, so it is checked where the [sftp] extra is absent."""
    if refused:
        with pytest.raises(_RemoteError) as caught:
            _refuse_weak_host_key(_key(kind, bits), connection="OB_SFTP")
        assert caught.value.permanent and caught.value.config_fault
        assert "OB_SFTP" in str(caught.value)
    else:
        _refuse_weak_host_key(_key(kind, bits), connection="OB_SFTP")


def test_the_transport_factory_checks_the_key_when_start_client_returns() -> None:
    """The factory's transport runs the key exchange, then the floor, before ``connect`` can go on
    to authenticate. Driven with a stand-in transport, so it runs without paramiko."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    floored: list[bool] = []
    factory = client._floored_transport(
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: None
    )
    transport = factory(object(), disabled_algorithms={"keys": []})
    assert transport.kwargs == {"disabled_algorithms": {"keys": []}}
    with pytest.raises(_RemoteError, match="RSA-1024"):
        transport.start_client(timeout=5)
    assert transport.started  # the key exchange ran first; the floor reads its result


def test_the_backstop_refuses_when_the_factory_check_never_ran() -> None:
    """A paramiko that never calls the factory's ``start_client`` cannot let the floor fail open:
    ``_dial`` reads the server key after ``connect`` and refuses it there."""

    class _Client:
        def load_system_host_keys(self) -> None:
            pass

        def get_host_keys(self) -> Any:
            return SimpleNamespace(
                load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: None
            )

        def set_missing_host_key_policy(self, _policy: Any) -> None:
            pass

        def connect(self, **kwargs: Any) -> None:
            pass  # never builds a transport through the factory

        def get_transport(self) -> Any:
            return _WeakKeyTransport(object())

    fake = SimpleNamespace(
        Transport=SimpleNamespace(_preferred_keys=(), _preferred_macs=(), _preferred_ciphers=()),
        AutoAddPolicy=lambda: None,
        RejectPolicy=lambda: None,
    )
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    with pytest.raises(_RemoteError, match="RSA-1024") as caught:
        client._dial(fake, _Client())
    # The login happened before the backstop, and the text says so rather than claim otherwise.
    assert "WAS sent" in str(caught.value)
    assert "no credential was sent" not in str(caught.value)


def test_a_known_hosts_mismatch_is_reported_as_a_mismatch_not_a_weak_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """known_hosts pins one key and the server presents another, a weak one. paramiko's mismatch
    refusal must surface, since the server may be an impersonator, not the floor's advice to edit
    known_hosts. Still before login."""
    paramiko = _real_paramiko()
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    weak = paramiko.RSAKey.generate(bits=1024)
    port, attempts, thread = _server(paramiko, weak)
    try:
        client = _SftpClient(
            {
                "host": "127.0.0.1",
                "port": port,
                "username": "u",
                "password": "p",
                "known_hosts": str(_known_hosts(tmp_path, port, paramiko.ECDSAKey.generate())),
                "connect_timeout": 10,
            },
            name="OB_SFTP",
        )
        with pytest.raises(_RemoteError) as caught:
            client._connect()
    finally:
        thread.join(10)
    assert "does not match" in str(caught.value)
    assert "floor" not in str(caught.value)
    assert attempts == []
