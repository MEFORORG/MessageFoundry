# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""REMOTEFILE client and destination refusals from batch 20060 (BACKLOG #7017, #7018, #7019,
#7020, #7021).

Each row was an unadjudicated claim that a setting or a server reply passed the build and failed
only at dial time, outside the delivery contract. Each test here was seen red against the code
before its fix. All key material is generated in the test; all host names are reserved examples.
"""

from __future__ import annotations

import asyncio
import ftplib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.tls_policy import InsecureHopRefused
from messagefoundry.transports import remotefile
from messagefoundry.transports.base import INSECURE_HOP_REFUSED_CODE, NegativeAckError
from messagefoundry.transports.remotefile import (
    RemoteFileDestination,
    RemoteFileSource,
    _FtpClient,
    _RemoteError,
    _SftpClient,
)
from tests.test_hop_refusal_rawtcp import refuse_guard

_BASE: dict[str, Any] = {"host": "sftp.example.test", "remote_dir": "/in"}


def _destination(**over: Any) -> RemoteFileDestination:
    return RemoteFileDestination(
        Destination(name="OB_RF", type=ConnectorType.REMOTEFILE, settings={**_BASE, **over})
    )


def _source(**over: Any) -> RemoteFileSource:
    return RemoteFileSource(
        Source(name="IB_RF", type=ConnectorType.REMOTEFILE, settings={**_BASE, **over})
    )


# --- BACKLOG #7017: text settings a dial cannot use are refused at build --------------------------


_UNUSABLE_TEXT = [
    pytest.param("host", "   ", "holds whitespace", id="host-whitespace-only"),
    pytest.param("host", " sftp.example.test", "holds whitespace", id="host-leading-space"),
    pytest.param("host", "sftp.example.test\x00", "a NUL", id="host-nul"),
    pytest.param("host", "sftp.example\x01test", "control character", id="host-c0-control"),
    pytest.param("remote_dir", "   ", "is whitespace only", id="remote_dir-whitespace-only"),
    pytest.param("remote_dir", "/in\n", "line break", id="remote_dir-newline"),
    pytest.param("username", "svc\r\nDELE /in/x", "line break", id="username-crlf"),
    pytest.param("password", "synthetic\n", "line break", id="password-trailing-newline"),
    pytest.param("username", "svc\udcff", "undecodable byte", id="username-lone-surrogate"),
]


@pytest.mark.parametrize("host", ["a..example.test", "x" * 64 + ".example.test"])
def test_a_host_the_idna_codec_refuses_is_refused_at_build(host: str) -> None:
    with pytest.raises(ValueError, match="IDNA") as refused:
        _destination(host=host)
    assert "REMOTEFILE host" in str(refused.value) and host not in str(refused.value)


@pytest.mark.parametrize(("key", "value", "why"), _UNUSABLE_TEXT)
@pytest.mark.parametrize("build", [_destination, _source], ids=["destination", "source"])
def test_unusable_text_is_refused_at_build_naming_the_setting(
    build: Any, key: str, value: str, why: str
) -> None:
    with pytest.raises(ValueError, match=why) as refused:
        build(**{key: value})
    text = str(refused.value)
    assert f"REMOTEFILE {key} " in text
    assert "OB_RF" in text or "IB_RF" in text
    assert value.strip() not in text or not value.strip()


def test_usable_text_still_builds() -> None:
    """The control: ordinary values, an empty credential, a space inside a directory name, and a
    TAB in an SFTP password, which SSH carries as it is."""
    _destination(remote_dir="/in box", username="svc", password="p w")
    _destination(username="", password="")
    _destination(username="svc", password="p\tw")


def test_the_port_is_already_read_by_the_shared_port_rule() -> None:
    """The port half of #7017 was met on main before this row (BACKLOG #1650): a bad port is
    refused at build with its value withheld, not read by a raw ``int()``."""
    with pytest.raises(ValueError, match="port") as refused:
        _destination(port="22x")
    assert "22x" not in str(refused.value)


# --- BACKLOG #7018: connect_timeout must be above zero ----------------------------------------------


@pytest.mark.parametrize("value", [0, 0.0, -1, "-5", 10**9], ids=["0", "0.0", "-1", "-5", "huge"])
@pytest.mark.parametrize("protocol", ["sftp", "ftps", "ftp"])
def test_a_connect_timeout_no_socket_can_use_is_refused_at_build(protocol: str, value: Any) -> None:
    settings = {**_BASE, "connect_timeout": value}
    with pytest.raises(ValueError, match="connect_timeout") as refused:
        if protocol == "sftp":
            _SftpClient(settings)
        else:
            _FtpClient(settings, tls=protocol == "ftps")
    assert str(value) not in str(refused.value)


def test_a_positive_connect_timeout_still_builds() -> None:
    assert _SftpClient({**_BASE, "connect_timeout": 0.5})._timeout == 0.5
    assert _FtpClient({**_BASE, "connect_timeout": "7"}, tls=False)._timeout == 7.0


# --- BACKLOG #7019: an MLSD size fact the client cannot read is an unknown size ---------------------


class _Mlsd:
    """An ``ftplib.FTP`` stand-in whose ``MLSD`` answers ``listing``."""

    def __init__(self, listing: list[tuple[str, dict[str, str]]]) -> None:
        self.listing = listing

    def mlsd(self, path: str = "", facts: Any = ()) -> Iterator[tuple[str, dict[str, str]]]:
        return iter(self.listing)

    def quit(self) -> None:
        return None


@pytest.mark.parametrize(
    "size",
    ["", "-1", " 5", "1_000", "١٢", "9" * 5000, "/in/a.hl7"],
    ids=["empty", "negative", "space", "underscore", "arabic-indic", "too-long", "path"],
)
def test_a_bad_mlsd_size_lists_the_file_unsized_and_the_rest_of_the_listing(
    monkeypatch: pytest.MonkeyPatch, size: str
) -> None:
    ftp = _Mlsd(
        [
            ("bad.hl7", {"type": "file", "size": size}),
            ("good.hl7", {"type": "file", "size": "42", "modify": "20260101000000"}),
        ]
    )
    monkeypatch.setattr(_FtpClient, "_connect", lambda self: ftp)
    listed = _FtpClient({**_BASE}, tls=False).list_entries("/in")
    assert [(e.name, e.size, e.size_known) for e in listed] == [
        ("bad.hl7", 0, False),
        ("good.hl7", 42, True),
    ]


def test_a_missing_size_fact_still_lists_unsized(monkeypatch: pytest.MonkeyPatch) -> None:
    ftp = _Mlsd([("a.hl7", {"type": "file"}), ("b.hl7", {"type": "file", "size": "0"})])
    monkeypatch.setattr(_FtpClient, "_connect", lambda self: ftp)
    listed = _FtpClient({**_BASE}, tls=False).list_entries("/in")
    assert [(e.size, e.size_known) for e in listed] == [(0, False), (0, True)]


class _NlstOnly(_Mlsd):
    """A server with no ``MLSD``, whose ``SIZE`` answers ``replies`` by name. ``ftplib``'s own
    ``size`` reads the reply, so its frame is the one :func:`_unreadable_reply` matches."""

    size = ftplib.FTP.size

    def __init__(self, replies: dict[str, str]) -> None:
        super().__init__([])
        self.replies = replies

    def mlsd(self, path: str = "", facts: Any = ()) -> Iterator[tuple[str, dict[str, str]]]:
        raise ftplib.error_perm("500 MLSD not understood")

    def nlst(self, path: str = "") -> list[str]:
        return list(self.replies)

    def voidcmd(self, cmd: str) -> str:
        return "200 ok"

    def sendcmd(self, cmd: str) -> str:
        return self.replies[cmd.removeprefix("SIZE /in/")]


@pytest.mark.parametrize("reply", ["213 abc", "213 -5"], ids=["no-number", "negative"])
def test_an_nlst_size_reply_that_is_no_size_lists_the_file_unsized(
    monkeypatch: pytest.MonkeyPatch, reply: str
) -> None:
    """The NLST fallback's ``SIZE`` read keeps the #7019 rule too: one entry's bad reply does not
    fail the listing."""
    ftp = _NlstOnly({"bad.hl7": reply, "good.hl7": "213 42"})
    monkeypatch.setattr(_FtpClient, "_connect", lambda self: ftp)
    listed = _FtpClient({**_BASE}, tls=False).list_entries("/in")
    assert [(e.name, e.size, e.size_known) for e in listed] == [
        ("bad.hl7", 0, False),
        ("good.hl7", 42, True),
    ]
    # The retrieve and dispose checks read the same reply, and it is unknown there too.
    assert remotefile._ftp_size(ftp, "/in/bad.hl7") is None  # type: ignore[arg-type]


# --- BACKLOG #7020: every key type the build accepts loads, and the rest are refused at build -------


def _pem(key: Any, fmt: serialization.PrivateFormat) -> str:
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption()).decode()


_OPENSSH = serialization.PrivateFormat.OpenSSH
_PKCS8 = serialization.PrivateFormat.PKCS8
_TRADITIONAL = serialization.PrivateFormat.TraditionalOpenSSL

_LOADABLE = {
    "ed25519-openssh": lambda: _pem(ed25519.Ed25519PrivateKey.generate(), _OPENSSH),
    "ed25519-pkcs8": lambda: _pem(ed25519.Ed25519PrivateKey.generate(), _PKCS8),
    "ecdsa-p256-traditional": lambda: _pem(ec.generate_private_key(ec.SECP256R1()), _TRADITIONAL),
    "ecdsa-p384-openssh": lambda: _pem(ec.generate_private_key(ec.SECP384R1()), _OPENSSH),
    "ecdsa-p521-pkcs8": lambda: _pem(ec.generate_private_key(ec.SECP521R1()), _PKCS8),
    "rsa-2048-pkcs8": lambda: _pem(
        rsa.generate_private_key(public_exponent=65537, key_size=2048), _PKCS8
    ),
}


@pytest.mark.parametrize("which", sorted(_LOADABLE))
def test_every_key_type_the_build_accepts_loads_for_the_login(which: str) -> None:
    paramiko = pytest.importorskip("paramiko")
    client = _SftpClient({**_BASE, "username": "svc", "private_key": _LOADABLE[which]()})
    key = client._load_key(paramiko)
    expected = {"ed25519": "ssh-ed25519", "ecdsa": "ecdsa-sha2-nistp", "rsa": "ssh-rsa"}
    assert key.get_name().startswith(expected[which.split("-")[0]])
    assert key.can_sign()


_REFUSED_AT_BUILD = {
    "dsa": lambda: _pem(dsa.generate_private_key(2048), _PKCS8),
    "ecdsa-secp256k1": lambda: _pem(ec.generate_private_key(ec.SECP256K1()), _TRADITIONAL),
}


@pytest.mark.parametrize("which", sorted(_REFUSED_AT_BUILD))
def test_a_key_type_no_login_can_use_is_refused_at_build(which: str) -> None:
    material = _REFUSED_AT_BUILD[which]()
    with pytest.raises(ValueError, match="cannot log in with") as refused:
        _SftpClient({**_BASE, "private_key": material})
    assert "BACKLOG #7020" in str(refused.value)
    assert material.splitlines()[1] not in str(refused.value)


def test_a_key_nothing_can_read_is_a_lane_stopping_configuration_fault() -> None:
    """A key neither ``cryptography`` nor paramiko reads builds (it may be a shape only paramiko
    reads), then is refused at connect as a configuration fault, before login."""
    paramiko = pytest.importorskip("paramiko")
    client = _SftpClient({**_BASE, "private_key": "not a key"})
    with pytest.raises(_RemoteError, match="could not be loaded") as refused:
        client._load_key(paramiko)
    assert refused.value.permanent and refused.value.config_fault
    assert "not a key" not in str(refused.value)


def _paramiko_that_never_dials(monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[bool]]:
    paramiko = pytest.importorskip("paramiko")
    connected: list[bool] = []
    monkeypatch.setattr(paramiko.SSHClient, "connect", lambda self, *a, **k: connected.append(True))
    # The machine's own known_hosts is not under test.
    monkeypatch.setattr(paramiko.SSHClient, "load_system_host_keys", lambda self, *a: None)
    return paramiko, connected


@pytest.mark.parametrize("which", ["named", "system"])
def test_a_known_hosts_line_paramiko_refuses_stops_the_lane(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    """The ``known_hosts`` half of #7020: a line whose key is not base64 raised paramiko's
    ``InvalidHostKey``, which escaped ``_connect`` unclassified, from either file. It is now a
    configuration fault, raised before login, naming neither the path nor the line."""
    paramiko, connected = _paramiko_that_never_dials(monkeypatch)
    path = tmp_path / "known_hosts"
    path.write_text("sftp.example.test ssh-ed25519 A\n", encoding="ascii")
    settings: dict[str, Any] = {**_BASE, "username": "svc"}
    if which == "system":
        monkeypatch.setattr(
            paramiko.SSHClient,
            "load_system_host_keys",
            lambda self, *a: self.get_host_keys().load(str(path)),
        )
    else:
        settings["known_hosts"] = str(path)
    client = _SftpClient(settings, name="OB_RF")
    with pytest.raises(_RemoteError, match="cannot read line 1 of the") as refused:
        client._connect()
    assert refused.value.permanent and refused.value.config_fault
    text = str(refused.value)
    assert "OB_RF" in text and str(path) not in text and "ssh-ed25519 A" not in text
    assert connected == []
    # The fix is to correct the line, never to delete it: deleting an @revoked line would trust
    # its key again.
    assert "Correct" in text and "remove" not in text.lower()


# --- The known_hosts markers paramiko cannot parse (the review of #7020) --------------------------


class _Dialled(Exception):
    """Raised by the stand-in ``connect``, so the test reads what ``_dial`` set up before login."""


def _host_key_line(names: str) -> tuple[str, Any]:
    """A known_hosts line for a fresh Ed25519 key, and that key as paramiko reads a server's."""
    paramiko = pytest.importorskip("paramiko")
    public = ed25519.Ed25519PrivateKey.generate().public_key()
    kind, blob = (
        public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode("ascii")
        .split(" ")
    )
    import base64

    return f"{names} {kind} {blob}", paramiko.PKey.from_type_string(kind, base64.b64decode(blob))


def _dial_until_login(
    monkeypatch: pytest.MonkeyPatch, *, system: str, named: str | None, tmp_path: Path
) -> tuple[Any, dict[str, Any]]:
    """Run the real ``_dial`` on a real ``SSHClient`` up to ``connect``, with ``system`` as the
    system known_hosts text and ``named`` as the known_hosts setting's. Returns paramiko and what
    ``connect`` was called with, the client included."""
    paramiko = pytest.importorskip("paramiko")
    system_path = tmp_path / "system_known_hosts"
    system_path.write_text(system, encoding="ascii")
    monkeypatch.setattr(
        paramiko.SSHClient,
        "load_system_host_keys",
        lambda self, *a: self._system_host_keys.load(str(system_path)),
    )
    seen: dict[str, Any] = {}

    def connect(self: Any, **kwargs: Any) -> None:
        seen.update(kwargs, client=self)
        raise _Dialled

    monkeypatch.setattr(paramiko.SSHClient, "connect", connect)
    settings: dict[str, Any] = {**_BASE, "username": "svc"}
    if named is not None:
        named_path = tmp_path / "known_hosts"
        named_path.write_text(named, encoding="ascii")
        settings["known_hosts"] = str(named_path)
    with pytest.raises(_Dialled):
        _SftpClient(settings, name="OB_RF")._connect()
    return paramiko, seen


class _ServerKeyTransport:
    """Stands in for ``paramiko.Transport``: a key exchange that yields ``key``."""

    key: Any = None

    def __init__(self, sock: Any, **kwargs: Any) -> None:
        pass

    def start_client(self, event: Any = None, timeout: Any = None) -> None:
        pass

    def get_remote_server_key(self) -> Any:
        return self.key


@pytest.mark.parametrize("where", ["named", "system"])
def test_a_cert_authority_line_neither_stops_the_lane_nor_trusts_its_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """A valid ``@cert-authority`` line raised paramiko's ``InvalidHostKey``. paramiko verifies no
    host certificate, so the line is skipped: the dial goes on, and its key is trusted for no
    host. A plain line after it still loads."""
    ca_line, ca_key = _host_key_line("@cert-authority *.example.test")
    plain_line, plain_key = _host_key_line("other.example.test")
    text = f"{ca_line}\n{plain_line}\n"
    _paramiko, seen = _dial_until_login(
        monkeypatch,
        system=text if where == "system" else "",
        named=text if where == "named" else None,
        tmp_path=tmp_path,
    )
    client = seen["client"]
    for store in (client._system_host_keys, client.get_host_keys()):
        assert store.lookup("sftp.example.test") is None
        assert store.lookup("*.example.test") is None
        assert all(ca_key != key for host in store for key in store[host].values())
    held = client._system_host_keys if where == "system" else client.get_host_keys()
    assert held.lookup("other.example.test")["ssh-ed25519"] == plain_key


@pytest.mark.parametrize("where", ["named", "system"])
def test_a_revoked_key_is_refused_before_login_even_where_a_line_trusts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """A valid ``@revoked`` line raised ``InvalidHostKey`` too. It is honoured now: the dial goes
    on, and a server presenting the revoked key is refused before login, even where a plain line
    in either file trusts that key, rather than the line being dropped and the key trusted."""
    trusted, key = _host_key_line("sftp.example.test")
    revoked = "@revoked * " + trusted.split(" ", 1)[1]
    paramiko, seen = _dial_until_login(
        monkeypatch,
        system=f"{revoked}\n" if where == "system" else "",
        named=f"{trusted}\n" + (f"{revoked}\n" if where == "named" else ""),
        tmp_path=tmp_path,
    )
    transport_type = type("_Revoked", (_ServerKeyTransport,), {"key": key})
    monkeypatch.setattr(paramiko, "Transport", transport_type)
    transport = seen["transport_factory"](object())
    with pytest.raises(_RemoteError, match="@revoked") as refused:
        transport.start_client(timeout=5)
    assert refused.value.permanent and not refused.value.config_fault
    assert "OB_RF" in str(refused.value) and "remove" not in str(refused.value).lower()


def test_the_control_a_trusted_key_with_no_revoked_line_passes_the_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusted, key = _host_key_line("sftp.example.test")
    paramiko, seen = _dial_until_login(
        monkeypatch, system="", named=f"{trusted}\n", tmp_path=tmp_path
    )
    monkeypatch.setattr(paramiko, "Transport", type("_Ok", (_ServerKeyTransport,), {"key": key}))
    seen["transport_factory"](object()).start_client(timeout=5)


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("@revokd * ssh-ed25519 AAAA", id="unknown-marker"),
        pytest.param("@revoked * ssh-ed25519 A", id="revoked-key-not-base64"),
    ],
)
def test_a_malformed_marker_line_is_refused_with_correct_never_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: str
) -> None:
    paramiko, connected = _paramiko_that_never_dials(monkeypatch)
    path = tmp_path / "known_hosts"
    path.write_text(f"{line}\n", encoding="ascii")
    client = _SftpClient({**_BASE, "username": "svc", "known_hosts": str(path)}, name="OB_RF")
    with pytest.raises(_RemoteError, match="line 1") as refused:
        client._connect()
    assert refused.value.permanent and refused.value.config_fault
    text = str(refused.value)
    assert "Correct" in text and "remove" not in text.lower() and line not in text
    assert connected == []


# --- A hashed known_hosts name whose salt is unusable (the review of #7020) ------------------------


@pytest.mark.parametrize(
    "salt",
    [
        pytest.param("AAAA", id="short-salt"),
        pytest.param("", id="empty-salt"),
        pytest.param("!!!!", id="salt-not-base64"),
    ],
)
@pytest.mark.parametrize("then", ["alone", "then-a-plain-line"])
def test_a_hashed_name_with_a_bad_salt_is_a_named_configuration_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, salt: str, then: str
) -> None:
    """paramiko's ``hash_host`` asserts a 20-byte salt, so such an entry raised ``AssertionError``
    at load (a later line's duplicate check hashes against it) or at the lookup in ``connect``,
    escaping ``_connect`` unclassified. It is refused at load now, before login, naming the cause."""
    hashed, _ = _host_key_line(f"|1|{salt}|AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    plain, _ = _host_key_line("other.example.test")
    paramiko, connected = _paramiko_that_never_dials(monkeypatch)
    path = tmp_path / "known_hosts"
    path.write_text(hashed + "\n" + (plain + "\n" if then != "alone" else ""), encoding="ascii")
    client = _SftpClient({**_BASE, "username": "svc", "known_hosts": str(path)}, name="OB_RF")
    with pytest.raises(_RemoteError, match="salt") as refused:
        client._connect()
    assert refused.value.permanent and refused.value.config_fault
    assert "line 1" in str(refused.value) and "remove" not in str(refused.value).lower()
    assert connected == []


# --- A key paramiko loads on a curve it cannot sign with (the review of #7020) ---------------------


def test_an_off_nist_ecdsa_key_paramiko_loads_is_refused_not_an_attribute_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Where the build could not read a key, ``_load_key`` tries each paramiko class. ``ECDSAKey``
    loads a secp256k1 key with no curve it knows, so ``get_bits()`` raised a bare
    ``AttributeError``. It is refused as any other key no class can use."""
    paramiko = pytest.importorskip("paramiko")
    material = _pem(ec.generate_private_key(ec.SECP256K1()), _TRADITIONAL)
    # As a key whose shape only paramiko reads would: the build defers it to _load_key.
    monkeypatch.setattr(remotefile, "_sftp_readable_key", lambda _key: None)
    client = _SftpClient({**_BASE, "username": "svc", "private_key": material}, name="OB_RF")
    with pytest.raises(_RemoteError, match="could not be loaded") as refused:
        client._load_key(paramiko)
    assert refused.value.permanent and refused.value.config_fault
    assert material.splitlines()[1] not in str(refused.value)


def test_a_known_hosts_file_that_cannot_be_opened_stays_transient(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a file that cannot be opened is retried, as before, since a share that is down
    for a moment reads the same way."""
    _paramiko, connected = _paramiko_that_never_dials(monkeypatch)
    missing = tmp_path / "absent_known_hosts"
    client = _SftpClient({**_BASE, "username": "svc", "known_hosts": str(missing)})
    with pytest.raises(_RemoteError) as refused:
        client._connect()
    assert refused.value.permanent is False and not refused.value.config_fault
    assert connected == []


def test_a_known_hosts_path_with_a_line_break_is_refused_at_build() -> None:
    with pytest.raises(ValueError, match="REMOTEFILE known_hosts holds a line break"):
        _destination(known_hosts="C:/ssh/known_hosts\n")


# --- BACKLOG #7021: the send-time hop refusal is in the delivery contract ---------------------------


def test_a_send_time_hop_refusal_is_a_configuration_fault_not_a_raw_value_error() -> None:
    """Met on main before this row (BACKLOG #8214 item 22, engine PR 3647); pinned here too, for the
    row. ``tests/test_hop_refusal_rawtcp.py`` holds the parametrized check."""
    dest = _destination(protocol="ftp", host="127.0.0.1")
    dest._hop_guard = refuse_guard()
    with pytest.raises(NegativeAckError) as refused:
        asyncio.run(dest.send("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\r"))
    assert not isinstance(refused.value, InsecureHopRefused)
    assert refused.value.code == INSECURE_HOP_REFUSED_CODE
    assert refused.value.permanent and refused.value.config_fault
