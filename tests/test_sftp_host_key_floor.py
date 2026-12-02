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

import io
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
    """A one-connection loopback SSH server holding ``host_key``, or each key in a list of them,
    and accepting a password or any public key. Returns its port, a list it appends each
    authentication attempt to, and its thread."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    port = listener.getsockname()[1]
    attempts: list[str] = []

    class _Server(paramiko.ServerInterface):  # type: ignore[misc]
        def get_allowed_auths(self, username: str) -> str:
            return "password,publickey"

        def check_auth_password(self, username: str, password: str) -> int:
            attempts.append("password")
            return int(paramiko.AUTH_SUCCESSFUL)

        def check_auth_publickey(self, username: str, key: Any) -> int:
            attempts.append("publickey")
            return int(paramiko.AUTH_SUCCESSFUL)

    def serve() -> None:
        with listener:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with paramiko.Transport(conn) as transport:
                for key in host_key if isinstance(host_key, list) else [host_key]:
                    transport.add_server_key(key)
                try:
                    transport.start_server(server=_Server())
                except (paramiko.SSHException, EOFError, OSError):
                    return
                while transport.is_active():
                    transport.join(0.05)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, attempts, thread


def _ed25519(paramiko: Any) -> Any:
    """A fresh Ed25519 host key. paramiko cannot generate one, so cryptography does."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    return paramiko.Ed25519Key.from_private_key(io.StringIO(pem.decode("ascii")))


def _known_hosts(tmp_path: Path, port: int, *host_keys: Any) -> Path:
    """A known_hosts file naming each of ``host_keys`` for the server, one line each, in order."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "known_hosts"
    path.write_text(
        "".join(f"[127.0.0.1]:{port} {k.get_name()} {k.get_base64()}\n" for k in host_keys),
        encoding="ascii",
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
        pytest.param(lambda p: p.ECDSAKey.generate(bits=521), id="ecdsa-p521"),
        # The first remedy every refusal names, so its pass is checked on a real handshake, not on
        # a stand-in that reports whatever bits the table wants.
        pytest.param(_ed25519, id="ed25519"),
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
            # known_hosts names the weak key, so the factory below is the check that judges it.
            return SimpleNamespace(
                load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: {"ssh-rsa": _WEAK_RSA}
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


#: One stand-in RSA-1024 key, so a known_hosts stand-in can name the very key a transport presents.
_WEAK_RSA = _key("ssh-rsa", 1024)


class _WeakKeyTransport:
    """Stands in for ``paramiko.Transport``: a key exchange that yields an RSA-1024 host key."""

    def __init__(self, sock: Any, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.started = False

    def start_client(self, event: Any = None, timeout: Any = None) -> None:
        self.started = True

    def get_remote_server_key(self) -> Any:
        return _WEAK_RSA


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
            _refuse_weak_host_key(_key(kind, bits), connection="OB_SFTP", check="known")
        assert caught.value.permanent and caught.value.config_fault
        assert "OB_SFTP" in str(caught.value)
    else:
        _refuse_weak_host_key(_key(kind, bits), connection="OB_SFTP", check="known")


def test_the_transport_factory_checks_the_key_when_start_client_returns() -> None:
    """The factory's transport runs the key exchange, then the floor, before ``connect`` can go on
    to authenticate. Driven with a stand-in transport, so it runs without paramiko."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    floored: list[bool] = []
    factory = client._floored_transport(
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: {"ssh-rsa": _WEAK_RSA}
    )
    transport = factory(object(), disabled_algorithms={"keys": []})
    assert transport.kwargs == {"disabled_algorithms": {"keys": []}}
    with pytest.raises(_RemoteError, match="RSA-1024") as caught:
        transport.start_client(timeout=5)
    assert transport.started  # the key exchange ran first; the floor reads its result
    assert "Delete or replace the weak line" in str(caught.value)


@pytest.mark.parametrize(
    "known",
    [
        pytest.param(None, id="unknown-host"),
        pytest.param({"ssh-rsa": _key("ssh-rsa", 1024)}, id="known-hosts-names-another-key"),
        pytest.param(
            {"ssh-ed25519": _key("ssh-ed25519", 256)}, id="known-hosts-names-another-type"
        ),
    ],
)
def test_the_transport_factory_leaves_a_key_known_hosts_does_not_match_alone(known: Any) -> None:
    """Only a key a known_hosts line matches is judged in the factory. Any other key is connect's
    to refuse as a mismatch, or the missing-key policy's to judge, since the factory cannot know
    which policy will see it. Nothing is appended, so the backstop stays armed."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    floored: list[bool] = []
    factory = client._floored_transport(
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: known
    )
    transport = factory(object())
    transport.start_client(timeout=5)
    assert floored == []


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
    assert not thread.is_alive(), "the loopback SSH server did not shut down"
    assert "does not match" in str(caught.value)
    assert "floor" not in str(caught.value)
    assert attempts == []


# --- a key known_hosts does NOT name: the missing-key policy decides first (BACKLOG #4648) --------


def _connect_as(
    paramiko: Any,
    host_keys: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    login: str,
    known_hosts_keys: tuple[Any, ...] = (),
    escape: bool = False,
) -> tuple[_SftpClient, list[str], _RemoteError | None]:
    """Run the production ``_SftpClient._connect`` against a server holding ``host_keys``.

    ``login`` is ``password``, which never takes the escape, or ``key``, a key-only login that
    takes it when ``escape`` is set. ``known_hosts_keys`` are the lines a ``known_hosts`` file names
    for the server, in order; with none, no file is named, so the server's key is unknown. Returns
    the client, the server's auth attempts and the connector's refusal, if any."""
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    monkeypatch.setattr(remotefile, "weakened_tls_escape_permitted_here", lambda: escape)
    port, attempts, thread = _server(paramiko, host_keys)
    settings: dict[str, Any] = {
        "host": "127.0.0.1",
        "port": port,
        "username": "u",
        "connect_timeout": 10,
    }
    if login == "password":
        settings["password"] = "p"
    else:
        pem = io.StringIO()
        paramiko.RSAKey.generate(bits=2048).write_private_key(pem)
        settings["private_key"] = pem.getvalue()
    error: _RemoteError | None = None
    try:
        # Inside the try, so a refused build still joins the server thread.
        if known_hosts_keys:
            settings["known_hosts"] = str(_known_hosts(tmp_path, port, *known_hosts_keys))
        client = _SftpClient(settings, name="OB_SFTP")
        try:
            client._connect().close()
        except _RemoteError as exc:
            error = exc
    finally:
        thread.join(10)
    assert not thread.is_alive(), "the loopback SSH server did not shut down"
    return client, attempts, error


def test_an_unknown_weak_key_under_the_escape_is_refused_and_never_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The escape accepts an unknown key and pins it for later logins. The floor runs before the
    pin, so a weak key is refused before login and nothing is pinned, and the text does not send
    the operator to a known_hosts line that does not exist."""
    paramiko = _real_paramiko()
    client, attempts, error = _connect_as(
        paramiko,
        paramiko.RSAKey.generate(bits=1024),
        tmp_path,
        monkeypatch,
        login="key",
        escape=True,
    )
    assert client._accept_unknown is True  # the escape really was in effect
    assert error is not None, "an unknown RSA-1024 key was accepted under the escape"
    message = str(error)
    assert "RSA-1024" in message and "OB_SFTP" in message
    assert "was not pinned" in message
    assert "weak line" not in message  # no known_hosts line holds this key
    assert error.permanent and error.config_fault and not error.credential_fault
    assert attempts == []
    assert client._escape_key is None


def test_an_unknown_strong_key_under_the_escape_is_pinned_and_logs_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above, and the backstop's: the policy wrapper's check counts, so
    an escape login of a strong unknown key is not refused after the fact."""
    paramiko = _real_paramiko()
    strong = paramiko.ECDSAKey.generate()
    client, attempts, error = _connect_as(
        paramiko, strong, tmp_path, monkeypatch, login="key", escape=True
    )
    assert error is None
    assert attempts == ["publickey"]
    assert client._escape_key is not None and client._escape_key[1] == strong


@pytest.mark.parametrize(
    ("login", "refusal"),
    [
        # A password login never takes the escape: _RefuseUnknownHostKey.
        pytest.param("password", "with no escape", id="password-login"),
        # A key-only login with no escape: paramiko's RejectPolicy.
        pytest.param("key", "not found in known_hosts", id="key-login-no-escape"),
    ],
)
def test_an_unknown_weak_key_gets_the_unknown_host_refusal_not_the_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, login: str, refusal: str
) -> None:
    """The server may be an impersonator, so the unknown-host refusal is the one that must surface,
    not a configuration fault telling the operator to edit known_hosts."""
    paramiko = _real_paramiko()
    _client, attempts, error = _connect_as(
        paramiko, paramiko.RSAKey.generate(bits=1024), tmp_path, monkeypatch, login=login
    )
    assert error is not None
    message = str(error)
    assert refusal in message, message
    assert "floor" not in message
    assert not error.config_fault and not error.credential_fault
    assert attempts == []


def test_a_weak_known_hosts_line_above_a_strong_one_is_refused_with_the_line_to_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """paramiko asks the server first for the type of the first known_hosts line for the host. A
    server holding both an RSA-1024 and an ECDSA key, named in that order, presents the weak one,
    and the refusal is kept; its remedy names the line to delete or replace."""
    paramiko = _real_paramiko()
    weak, strong = paramiko.RSAKey.generate(bits=1024), paramiko.ECDSAKey.generate()
    _client, attempts, error = _connect_as(
        paramiko,
        [weak, strong],
        tmp_path,
        monkeypatch,
        login="password",
        known_hosts_keys=(weak, strong),
    )
    assert error is not None, "the weak key the first known_hosts line names was accepted"
    message = str(error)
    assert "RSA-1024" in message
    assert "Delete or replace the weak line" in message and "~/.ssh/known_hosts" in message
    assert "not OpenSSH's system-wide ssh_known_hosts" in message
    assert "stronger key" in message
    assert error.config_fault
    assert attempts == []


def test_the_strong_line_alone_logs_in_against_the_same_two_key_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above: with the weak line deleted, the remedy it names, the same
    server presents its ECDSA key and the login completes."""
    paramiko = _real_paramiko()
    weak, strong = paramiko.RSAKey.generate(bits=1024), paramiko.ECDSAKey.generate()
    _client, attempts, error = _connect_as(
        paramiko,
        [weak, strong],
        tmp_path,
        monkeypatch,
        login="password",
        known_hosts_keys=(strong,),
    )
    assert error is None
    assert attempts == ["password"]


# --- the policy wrapper and the backstop, without paramiko ---------------------------------------


def test_the_floor_runs_before_the_escape_policy_pins_and_counts_for_the_backstop() -> None:
    pinned: list[Any] = []
    floored: list[bool] = []
    policy = remotefile._FloorBeforeAccept(
        remotefile._PinEscapeHostKey(lambda name, key: pinned.append(key)),
        connection="OB_SFTP",
        floored=floored,
    )
    with pytest.raises(_RemoteError, match="was not pinned"):
        policy.missing_host_key(object(), "h", _WEAK_RSA)
    assert pinned == [] and floored == []
    strong = _key("ssh-ed25519", 256)
    policy.missing_host_key(object(), "h", strong)
    assert pinned == [strong] and floored == [True]


def test_an_escape_login_whose_policy_checked_the_key_does_not_trip_the_backstop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connect that judged an unknown key through the escape's policy, and never through the
    factory, must not be refused by the backstop. The client below has no transport, so the
    backstop, had it run, would refuse."""

    class _Client:
        policy: Any = None

        def load_system_host_keys(self) -> None:
            pass

        def get_host_keys(self) -> Any:
            return SimpleNamespace(
                load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: None
            )

        def set_missing_host_key_policy(self, policy: Any) -> None:
            self.policy = policy

        def connect(self, **kwargs: Any) -> None:
            self.policy.missing_host_key(self, "sftp.example.invalid", _key("ssh-ed25519", 256))

        def get_transport(self) -> Any:
            return None

    fake = SimpleNamespace(
        Transport=SimpleNamespace(_preferred_keys=(), _preferred_macs=(), _preferred_ciphers=()),
        AutoAddPolicy=lambda: None,
        RejectPolicy=lambda: None,
    )
    monkeypatch.setattr(remotefile, "weakened_tls_escape_permitted_here", lambda: True)
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    assert client._accept_unknown is True
    client._dial(fake, _Client())
    assert client._escape_key is not None


def test_a_session_with_no_transport_is_a_configuration_fault_that_says_the_credential_went() -> (
    None
):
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
            pass

        def get_transport(self) -> Any:
            return None

    fake = SimpleNamespace(
        Transport=SimpleNamespace(_preferred_keys=(), _preferred_macs=(), _preferred_ciphers=()),
        AutoAddPolicy=lambda: None,
        RejectPolicy=lambda: None,
    )
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    with pytest.raises(_RemoteError) as caught:
        client._dial(fake, _Client())
    assert caught.value.permanent and caught.value.config_fault
    assert "has already been sent" in str(caught.value)


def test_a_weak_key_only_the_system_known_hosts_names_is_refused_before_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_known_keys reads the system known_hosts first, as connect does. Without that branch, a weak
    key named only there would pass the factory and be refused by the backstop, after the password
    had been sent. The autouse fixture points the system file at an empty home; this test writes
    the server's line into it and names no known_hosts setting."""
    paramiko = _real_paramiko()
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    weak = paramiko.RSAKey.generate(bits=1024)
    port, attempts, thread = _server(paramiko, weak)
    _known_hosts(tmp_path / "home" / ".ssh", port, weak)
    try:
        client = _SftpClient(
            {
                "host": "127.0.0.1",
                "port": port,
                "username": "u",
                "password": "p",
                "connect_timeout": 10,
            },
            name="OB_SFTP",
        )
        with pytest.raises(_RemoteError) as caught:
            client._connect()
    finally:
        thread.join(10)
    assert not thread.is_alive(), "the loopback SSH server did not shut down"
    message = str(caught.value)
    assert "RSA-1024" in message and "before login" in message, message
    assert "WAS sent" not in message
    assert attempts == []


@pytest.mark.parametrize(
    ("port", "looked_up"),
    [(22, "sftp.example.invalid"), (2222, "[sftp.example.invalid]:2222")],
)
def test_known_keys_looks_the_host_up_by_the_name_connect_uses(port: int, looked_up: str) -> None:
    """connect looks a host up bare on port 22 and as [host]:port otherwise; _known_keys must ask
    for the same name, in the system file first, or the factory never sees a known key."""
    asked: list[tuple[str, str]] = []

    def _store(label: str, found: Any) -> Any:
        def get(name: str) -> Any:
            asked.append((label, name))
            return found

        return SimpleNamespace(get=get)

    keys = {"ssh-ed25519": _key("ssh-ed25519", 256)}
    client_stub = SimpleNamespace(
        _system_host_keys=_store("system", None), get_host_keys=lambda: _store("own", keys)
    )
    client = _SftpClient(
        {"host": "sftp.example.invalid", "port": port, "remote_dir": "/in"}, name="OB_SFTP"
    )
    assert client._known_keys(client_stub) is keys
    assert asked == [("system", looked_up), ("own", looked_up)]
