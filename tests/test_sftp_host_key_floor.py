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


def _server(
    paramiko: Any, host_key: Any, *more_keys: Any
) -> tuple[int, list[str], threading.Thread]:
    """A one-connection loopback SSH server presenting ``host_key`` (and ``more_keys``, which it
    also holds). It accepts any password or public key. Returns its port, a list it appends each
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
                for key in (host_key, *more_keys):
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
    seen: list[bool] = []
    real = remotefile._refuse_weak_host_key

    def _spy(key: Any, *, connection: str, after_login: bool = False, known: bool = True) -> None:
        seen.append(after_login)
        real(key, connection=connection, after_login=after_login, known=known)

    monkeypatch.setattr(remotefile, "_refuse_weak_host_key", _spy)
    attempts, error = _connect(paramiko, make_key(paramiko), tmp_path, monkeypatch)
    assert error is None
    assert attempts == ["password"]
    # The factory judged the known key before login; the after-login backstop never ran.
    assert seen == [False]


def test_the_host_key_allow_list_is_passed_on_every_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``disabled_algorithms`` carries a ``keys`` entry (PLURAL, the key paramiko reads) that denies
    every host-key algorithm the library offers outside the allow-list, and a transport factory that
    checks the floor."""
    calls: list[dict[str, Any]] = []

    class _Client:
        _system_host_keys = None  # read by _known_keys, as on a paramiko SSHClient

        def load_system_host_keys(self) -> None:
            pass

        def get_host_keys(self) -> Any:
            # known_hosts holds the weak key, so the factory judges it (BACKLOG #4648).
            return SimpleNamespace(
                load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: {"ssh-rsa": _WEAK}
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


#: The one RSA-1024 stand-in key, so a known_hosts stand-in can hold the very key presented.
_WEAK = _key("ssh-rsa", 1024)


class _WeakKeyTransport:
    """Stands in for ``paramiko.Transport``: a key exchange that yields an RSA-1024 host key."""

    def __init__(self, sock: Any, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.started = False

    def start_client(self, event: Any = None, timeout: Any = None) -> None:
        self.started = True

    def get_remote_server_key(self) -> Any:
        return _WEAK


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
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: {"ssh-rsa": _WEAK}
    )
    transport = factory(object(), disabled_algorithms={"keys": []})
    assert transport.kwargs == {"disabled_algorithms": {"keys": []}}
    with pytest.raises(_RemoteError, match="RSA-1024"):
        transport.start_client(timeout=5)
    assert transport.started  # the key exchange ran first; the floor reads its result


@pytest.mark.parametrize(
    "known",
    [
        pytest.param(None, id="unknown-host"),
        pytest.param({"ssh-ed25519": _key("ssh-ed25519", 256)}, id="mismatch"),
    ],
)
def test_the_transport_factory_leaves_a_key_known_hosts_does_not_hold(known: Any) -> None:
    """An unknown key is the missing-key policy's, and a mismatch is connect's; the factory judges
    neither, so neither reads as a weak-key configuration fault (BACKLOG #4648)."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    floored: list[bool] = []
    factory = client._floored_transport(
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: known
    )
    factory(object()).start_client(timeout=5)
    assert floored == []


class _NoFactoryClient:
    """Stands in for ``paramiko.SSHClient``: ``connect`` never builds a transport through the
    factory, so ``_dial``'s after-login backstop is what judges the key. ``get_transport`` returns
    ``transport``."""

    def __init__(self, transport: Any) -> None:
        self._transport = transport

    def load_system_host_keys(self) -> None:
        pass

    def get_host_keys(self) -> Any:
        return SimpleNamespace(load=lambda _p: None, lookup=lambda _n: None, get=lambda _n: None)

    def set_missing_host_key_policy(self, _policy: Any) -> None:
        pass

    def connect(self, **kwargs: Any) -> None:
        pass  # never builds a transport through the factory

    def get_transport(self) -> Any:
        return self._transport


_FAKE_PARAMIKO = SimpleNamespace(
    Transport=SimpleNamespace(_preferred_keys=(), _preferred_macs=(), _preferred_ciphers=()),
    AutoAddPolicy=lambda: None,
    RejectPolicy=lambda: None,
    SSHException=Exception,
)


def _backstop_client(monkeypatch: pytest.MonkeyPatch, *, password: bool, key: bool) -> _SftpClient:
    """An ``_SftpClient`` whose login uses a password, a key, both, or neither. The key is a
    stand-in returned by ``_load_key``, so this runs without paramiko."""
    settings: dict[str, Any] = {"host": "sftp.example.invalid", "remote_dir": "/in"}
    if password:
        settings["password"] = "p"
    client = _SftpClient(settings, name="OB_SFTP")
    if key:
        monkeypatch.setattr(client, "_load_key", lambda _paramiko: object())
    return client


#: What the after-login text must and must not say, by what the login was configured to send
#: (BACKLOG #4648): a password is said to be sent, and to need rotating, only where one was.
_SENT_CASES = [
    pytest.param(
        False,
        True,
        ("no password is configured, so none was sent", "never the private key"),
        ("WAS sent", "MAY have been sent", "rotate"),
        id="key-only",
    ),
    pytest.param(
        True,
        False,
        ("the password WAS sent to this server; rotate it",),
        ("none was sent", "MAY have been sent"),
        id="password-only",
    ),
    pytest.param(
        True,
        True,
        ("the password MAY have been sent", "rotate it"),
        ("WAS sent", "none was sent"),
        id="key-and-password",
    ),
    pytest.param(
        False,
        False,
        ("no password is configured, so none was sent",),
        ("WAS sent", "MAY have been sent", "rotate", "private key"),
        id="neither",
    ),
]


@pytest.mark.parametrize(("password", "key", "says", "never_says"), _SENT_CASES)
def test_the_backstop_refuses_when_the_factory_check_never_ran(
    monkeypatch: pytest.MonkeyPatch,
    password: bool,
    key: bool,
    says: tuple[str, ...],
    never_says: tuple[str, ...],
) -> None:
    """A paramiko that never calls the factory's ``start_client`` cannot let the floor fail open:
    ``_dial`` reads the server key after ``connect`` and refuses it there. The login happened
    before the backstop, so the text says what it sent, and tells the operator to rotate a
    password only where one was configured (BACKLOG #4648)."""
    client = _backstop_client(monkeypatch, password=password, key=key)
    with pytest.raises(_RemoteError, match="RSA-1024") as caught:
        client._dial(_FAKE_PARAMIKO, _NoFactoryClient(_WeakKeyTransport(object())))
    text = str(caught.value)
    assert "refused only after login" in text
    assert "no credential was sent" not in text
    for words in says:
        assert words in text
    for words in never_says:
        assert words not in text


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


# --- a key known_hosts does not hold (BACKLOG #4648 review) ---------------------------------------


def _client_key_pem(paramiko: Any) -> str:
    """An unencrypted RSA-2048 client key, as a key-only login's ``private_key`` setting."""
    out = io.StringIO()
    paramiko.RSAKey.generate(bits=2048).write_private_key(out)
    return out.getvalue()


def _connect_unknown(
    paramiko: Any,
    host_key: Any,
    monkeypatch: pytest.MonkeyPatch,
    *,
    escape: bool,
    password: bool,
) -> tuple[_SftpClient, list[str], _RemoteError | None]:
    """Run ``_SftpClient._connect`` against a server whose host key no known_hosts holds. With
    ``escape`` the dev escape is permitted; with ``password`` the login sends one, else it is
    key-only. Returns the client, the server's auth attempts, and the connector's refusal."""
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    monkeypatch.setattr(remotefile, "weakened_tls_escape_permitted_here", lambda: escape)
    port, attempts, thread = _server(paramiko, host_key)
    settings: dict[str, Any] = {
        "host": "127.0.0.1",
        "port": port,
        "username": "u",
        "connect_timeout": 10,
    }
    if password:
        settings["password"] = "p"
    else:
        settings["private_key"] = _client_key_pem(paramiko)
    error: _RemoteError | None = None
    try:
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
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The escape accepts an unknown key, so the floor must run before it pins one."""
    paramiko = _real_paramiko()
    client, attempts, error = _connect_unknown(
        paramiko, paramiko.RSAKey.generate(bits=1024), monkeypatch, escape=True, password=False
    )
    assert error is not None, "an unknown RSA-1024 key was accepted by the escape"
    assert "RSA-1024" in str(error) and error.config_fault
    # No known_hosts line exists to delete, so the text names only the server's key.
    assert "No known_hosts holds this key" in str(error)
    assert "delete or replace" not in str(error)
    assert client._escape_key is None, "the weak key was pinned for later logins"
    assert attempts == []


def test_an_unknown_strong_key_under_the_escape_logs_in_with_no_backstop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The escape's policy wrapper records its floor check, so the after-login backstop, whose
    refusal says the credential was sent, has nothing left to do."""
    paramiko = _real_paramiko()
    seen: list[bool] = []
    real = remotefile._refuse_weak_host_key

    def _spy(key: Any, *, connection: str, after_login: bool = False, known: bool = True) -> None:
        seen.append(after_login)
        real(key, connection=connection, after_login=after_login, known=known)

    monkeypatch.setattr(remotefile, "_refuse_weak_host_key", _spy)
    client, attempts, error = _connect_unknown(
        paramiko, paramiko.ECDSAKey.generate(), monkeypatch, escape=True, password=False
    )
    assert error is None
    assert attempts == ["publickey"]
    assert client._escape_key is not None  # the escape pinned the key, as before
    assert seen == [False], "the floor ran once, before login, and the backstop never ran"


@pytest.mark.parametrize(
    ("password", "words"),
    [
        # _RefuseUnknownHostKey, a password login.
        pytest.param(True, "not in known_hosts", id="password-refuse-unknown"),
        # paramiko's RejectPolicy, a key-only login with no escape.
        pytest.param(False, "not found in known_hosts", id="key-only-reject"),
    ],
)
def test_an_unknown_weak_key_under_a_refusing_policy_gets_the_unknown_host_refusal(
    monkeypatch: pytest.MonkeyPatch, password: bool, words: str
) -> None:
    """An impersonator's weak key must read as an unknown host, not as a configuration fault that
    sends the operator to edit known_hosts: the policy's refusal comes first."""
    paramiko = _real_paramiko()
    _client, attempts, error = _connect_unknown(
        paramiko,
        paramiko.RSAKey.generate(bits=1024),
        monkeypatch,
        escape=False,
        password=password,
    )
    assert error is not None
    message = str(error)
    assert words in message
    assert "floor" not in message
    assert not error.config_fault and not error.credential_fault
    assert attempts == []


def test_a_weak_known_hosts_line_above_a_strong_one_is_refused_with_the_line_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """paramiko asks the server for the key type of the first known_hosts line for the host, so a
    weak line above a strong one makes the server present the weak key. The refusal stands, and
    its remedy names the line."""
    paramiko = _real_paramiko()
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    weak, strong = paramiko.RSAKey.generate(bits=1024), paramiko.ECDSAKey.generate()
    port, attempts, thread = _server(paramiko, weak, strong)
    known = tmp_path / "known_hosts"
    known.write_text(
        "".join(
            f"[127.0.0.1]:{port} {key.get_name()} {key.get_base64()}\n" for key in (weak, strong)
        ),
        encoding="ascii",
    )
    try:
        client = _SftpClient(
            {
                "host": "127.0.0.1",
                "port": port,
                "username": "u",
                "password": "p",
                "known_hosts": str(known),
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
    assert "RSA-1024" in message
    assert "delete or replace that line" in message
    assert "system known_hosts" in message
    assert attempts == []


@pytest.mark.parametrize(("password", "key", "says", "never_says"), _SENT_CASES)
def test_the_no_transport_backstop_is_a_config_fault_and_says_what_the_login_sent(
    monkeypatch: pytest.MonkeyPatch,
    password: bool,
    key: bool,
    says: tuple[str, ...],
    never_says: tuple[str, ...],
) -> None:
    client = _backstop_client(monkeypatch, password=password, key=key)
    with pytest.raises(_RemoteError, match="no transport") as caught:
        client._dial(_FAKE_PARAMIKO, _NoFactoryClient(None))
    assert caught.value.permanent and caught.value.config_fault
    text = str(caught.value)
    for words in says:
        assert words in text
    for words in never_says:
        assert words not in text


def test_a_weak_key_only_the_system_known_hosts_holds_is_refused_before_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The factory reads the system known_hosts as connect does, so a key only that file holds is
    floored before any credential is sent, not left to the after-login backstop."""
    paramiko = _real_paramiko()
    monkeypatch.setattr(remotefile, "_import_paramiko", lambda: paramiko)
    weak = paramiko.RSAKey.generate(bits=1024)
    port, attempts, thread = _server(paramiko, weak)
    ssh_dir = tmp_path / "home" / ".ssh"  # the isolated home the autouse fixture points at
    ssh_dir.mkdir()
    (ssh_dir / "known_hosts").write_text(
        f"[127.0.0.1]:{port} {weak.get_name()} {weak.get_base64()}\n", encoding="ascii"
    )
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
    assert "RSA-1024" in str(caught.value)
    assert "no credential was sent" in str(caught.value)
    assert attempts == []


@pytest.mark.parametrize(
    ("port", "name"),
    [
        pytest.param(22, "sftp.example.invalid", id="port-22"),
        pytest.param(2222, "[sftp.example.invalid]:2222", id="other-port"),
    ],
)
def test_known_keys_looks_up_the_name_connect_uses_system_file_first(port: int, name: str) -> None:
    system = {"ssh-ed25519": _key("ssh-ed25519", 256)}
    own = {"ssh-rsa": _WEAK}
    stores = SimpleNamespace(
        _system_host_keys={name: system},
        get_host_keys=lambda: {name: own},
    )
    client = _SftpClient({"host": "sftp.example.invalid", "port": port, "remote_dir": "/in"})
    assert client._known_keys(stores) is system
    stores._system_host_keys = {}
    assert client._known_keys(stores) is own
    stores.get_host_keys = lambda: {}
    assert client._known_keys(stores) is None


def test_the_factory_leaves_a_start_client_with_an_event_to_the_backstop() -> None:
    """With an event, start_client returns before the key exchange, so there is no key to judge:
    the factory records no check, and _dial's backstop runs after connect."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    floored: list[bool] = []
    factory = client._floored_transport(
        SimpleNamespace(Transport=_WeakKeyTransport), floored, lambda: {"ssh-rsa": _WEAK}
    )
    factory(object()).start_client(event=object(), timeout=5)
    assert floored == []


def test_known_keys_refuses_a_paramiko_with_no_system_host_keys() -> None:
    """A paramiko that renamed the private attribute is a classified refusal before login, not a
    bare AttributeError and not a silently unread system known_hosts."""
    client = _SftpClient({"host": "sftp.example.invalid", "remote_dir": "/in"}, name="OB_SFTP")
    with pytest.raises(_RemoteError, match="_system_host_keys") as caught:
        client._known_keys(SimpleNamespace(get_host_keys=lambda: {}))
    assert caught.value.permanent and caught.value.config_fault
    assert "OB_SFTP" in str(caught.value)
