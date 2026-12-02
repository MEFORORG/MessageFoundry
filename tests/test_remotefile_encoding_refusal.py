# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The remote-file connectors refuse an unusable ``encoding`` when they are built (BACKLOG #6400).

Config load already refuses one (``Registry.encoding_problems``), and the first test pins that, so
the load path was never the defect. A spec built past load, by hand, reached the constructors
unchecked: the outbound raised at least a ``TypeError``, ``LookupError`` or ``UnicodeError`` on
every send, and the inbound
recorded each file as an ``ERROR`` row and consumed it. The constructors now refuse a value whose
real type is not ``str``, a ``str`` subclass or ``None``, and one whose plain string value names no
usable text codec, by the probe config load runs. The rule is not load's: at least ``None`` and
empty still read as ``utf-8`` there (vault BACKLOG #3044). On a text content type the inbound also
refuses, at ``validate_startup``, a ``str`` subclass whose ``str()``, which the ingress decode
reads, names no codec; a binary content type never decodes, so it starts."""

from __future__ import annotations

import textwrap
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import ConnectorType, ContentType, Destination, Source
from messagefoundry.config.wiring import Sftp, WiringError, load_config
from messagefoundry.transports import remotefile
from messagefoundry.transports.base import SourceStartupError
from messagefoundry.transports.remotefile import RemoteFileDestination, RemoteFileSource


class _NoClient:
    """Stands in for the SFTP client: these tests never reach the network, only the constructor."""

    tls_context = None


@pytest.fixture(autouse=True)
def _fake_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remotefile, "_make_client", lambda settings, **_: _NoClient())


def _settings(encoding: Any) -> dict[str, Any]:
    settings = dict(Sftp(host="sftp.example.com", remote_dir="/in").settings)
    settings["encoding"] = encoding
    return settings


def _build(direction: str, encoding: Any) -> object:
    if direction == "outbound":
        return RemoteFileDestination(
            Destination(name="OB_RF", type=ConnectorType.REMOTEFILE, settings=_settings(encoding))
        )
    return RemoteFileSource(
        Source(name="IB_RF", type=ConnectorType.REMOTEFILE, settings=_settings(encoding))
    )


_DIRECTIONS = [("outbound", "OB_RF"), ("inbound", "inbound:IB_RF")]

#: Names that are strings but no usable text codec. base64 is a registered codec that str.encode
#: refuses, and "undefined" one that raises UnicodeError rather than LookupError: the probe config
#: load uses catches both.
_UNUSABLE_NAMES = ["not-a-real-codec", "base64", "undefined"]

#: Values that are not strings. Falsy ones are refused too, as load refuses them.
_NON_STRINGS: list[Any] = [1252, True, False, 0, b"utf-8"]


def test_config_load_already_refuses_an_unusable_remote_file_encoding(tmp_path: Path) -> None:
    """The load path: not the defect. A literal naming no codec on a remote-file outbound is refused
    by ``Registry.encoding_problems`` before any connector is built."""
    (tmp_path / "feed.py").write_text(
        textwrap.dedent(
            """
            from messagefoundry import outbound, router, Sftp

            outbound('o', Sftp(host='sftp.example.com', remote_dir='/in',
                               encoding='not-a-real-codec'))

            @router('r')
            def route(msg):
                return []
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(WiringError, match="outbound connection 'o': encoding is not"):
        load_config(tmp_path)


@pytest.mark.parametrize(("direction", "record"), _DIRECTIONS)
@pytest.mark.parametrize("encoding", _UNUSABLE_NAMES)
def test_an_unusable_name_is_refused_at_construction(
    direction: str, record: str, encoding: str
) -> None:
    with pytest.raises(ValueError, match="names no usable text codec") as info:
        _build(direction, encoding)
    message = str(info.value)
    assert f"REMOTEFILE {direction} connection's 'encoding'" in message
    assert record in message  # the connection is named, so an operator knows which one to fix
    assert encoding not in message  # the value is withheld, as the load-time refusal withholds it


@pytest.mark.parametrize(("direction", "record"), _DIRECTIONS)
@pytest.mark.parametrize("encoding", _NON_STRINGS, ids=repr)
def test_a_non_string_is_refused_at_construction(
    direction: str, record: str, encoding: Any
) -> None:
    with pytest.raises(ValueError, match="not a codec name string") as info:
        _build(direction, encoding)
    message = str(info.value)
    assert f"has type {type(encoding).__name__}," in message
    assert record in message


@pytest.mark.parametrize(("direction", "record"), _DIRECTIONS)
def test_the_refusal_comes_before_the_hop_guard(
    monkeypatch: pytest.MonkeyPatch, direction: str, record: str
) -> None:
    """A build refused for its encoding has logged no hop crossing: the check runs before
    ``_validate_common``, whose hop guard is what logs one."""

    def _must_not_run(*_: object, **__: object) -> str:
        raise AssertionError("the hop guard ran before the encoding refusal")

    monkeypatch.setattr(remotefile, "_validate_common", _must_not_run)
    with pytest.raises(ValueError, match="names no usable text codec"):
        _build(direction, "not-a-real-codec")
    # Control: with a usable name the build does reach the patched hop guard.
    with pytest.raises(AssertionError, match="the hop guard ran"):
        _build(direction, "utf-8")


@pytest.mark.parametrize("direction", ["outbound", "inbound"])
@pytest.mark.parametrize("encoding", ["utf-8", "latin-1", "cp1252", None, ""])
def test_a_usable_or_undeclared_encoding_still_builds(direction: str, encoding: Any) -> None:
    """``None`` and empty read as ``utf-8`` on both sides, as before (vault BACKLOG #3044)."""
    built = _build(direction, encoding)
    assert isinstance(built, (RemoteFileDestination, RemoteFileSource))
    assert built._encoding == (encoding or "utf-8")


class _Charset(str, Enum):  # noqa: UP042 -- the mixed form is the case under test, not StrEnum
    """A mixed ``str`` enum: its ``str()`` is ``'_Charset.UTF8'``, its string value ``'utf-8'``."""

    UTF8 = "utf-8"
    LATIN9 = "iso8859-15"  # a usable codec named in no refusal's hint, so its absence is a test
    BOGUS = "not-a-real-codec"


class _StrCharset(StrEnum):
    """A ``StrEnum``: its ``str()`` is its value, ``'utf-8'``."""

    UTF8 = "utf-8"


def test_an_outbound_str_enum_member_builds_with_its_string_value() -> None:
    """Config load accepts a ``str`` subclass, and the outbound encodes with what its constructor
    keeps, so it probes the member's plain string value, not its ``str()``, and keeps that."""
    built = _build("outbound", _Charset.UTF8)
    assert isinstance(built, RemoteFileDestination)
    assert built._encoding == "utf-8"
    assert type(built._encoding) is str


@pytest.mark.parametrize("content_type", [None, ContentType.HL7V2, ContentType.JSON], ids=repr)
async def test_an_inbound_str_enum_member_is_refused_at_start_on_a_text_type(
    content_type: ContentType | None,
) -> None:
    """The ingress decode reads the setting by ``declared_encoding``, which takes its ``str()``
    (``'_Charset.LATIN9'``). On a text content type this inbound would fail every file it picked
    up, so it is refused before it starts. The content type is injected after the build, so the
    refusal is at ``validate_startup``, which the runner calls once it has injected it; ``None``
    reads as ``hl7v2``, as the source reads it."""
    built = _build("inbound", _Charset.LATIN9)
    assert isinstance(built, RemoteFileSource)
    built.content_type = content_type
    with pytest.raises(SourceStartupError, match="names no usable text codec") as info:
        await built.validate_startup()
    message = str(info.value)
    assert "REMOTEFILE inbound connection's 'encoding'" in message
    assert "inbound:IB_RF" in message
    assert "(a _Charset, read by its str())" in message  # the type, so no misspelling hunt
    # The value is withheld: neither the member's name nor its string value appears.
    assert "LATIN9" not in message
    assert "iso8859-15" not in message


@pytest.mark.parametrize("content_type", [ContentType.BINARY, ContentType.DICOM], ids=repr)
async def test_an_inbound_str_enum_member_builds_and_starts_on_a_binary_type(
    content_type: ContentType,
) -> None:
    """A binary content type is never text-decoded: the poll hands its bytes over verbatim and
    ingress carries them as base64, so a polled file never uses the member's ``str()`` as a codec
    name, and the inbound builds and starts as it did before BACKLOG #6400. At least a dry run or
    resubmit of an unmarked text body still encodes with that ``str()`` and is refused, as before."""
    built = _build("inbound", _Charset.LATIN9)
    assert isinstance(built, RemoteFileSource)
    built.content_type = content_type
    await built.validate_startup()


@pytest.mark.parametrize("content_type", [None, ContentType.HL7V2, ContentType.JSON], ids=repr)
async def test_an_inbound_usable_encoding_starts_on_a_text_type(
    content_type: ContentType | None,
) -> None:
    """The start-time refusal fires on a text type only for an unusable name: a plain, usable
    codec name passes ``validate_startup`` there. Without this, a guard mutated to refuse every
    text type would pass the suite."""
    built = _build("inbound", "latin-1")
    assert isinstance(built, RemoteFileSource)
    built.content_type = content_type
    await built.validate_startup()


@pytest.mark.parametrize(("direction", "record"), _DIRECTIONS)
def test_a_str_subclass_whose_plain_value_names_no_codec_is_refused(
    direction: str, record: str
) -> None:
    """Config load probes a ``str`` subclass by its plain string value, so the constructors do the
    same, in either direction, and withhold the value."""
    with pytest.raises(ValueError, match="names no usable text codec") as info:
        _build(direction, _Charset.BOGUS)
    message = str(info.value)
    assert record in message
    assert "not-a-real-codec" not in message
    assert "BOGUS" not in message


class _FakeStr:
    """Claims ``str`` through ``__class__`` without being one, so ``isinstance(x, str)`` is True."""

    @property  # type: ignore[misc]
    def __class__(self) -> type:  # the disguise is the case under test
        return str


@pytest.mark.parametrize(("direction", "record"), _DIRECTIONS)
def test_an_object_that_only_claims_to_be_a_str_is_refused(direction: str, record: str) -> None:
    """Judged by its real type, so the constructor gives it the refusal, never a bare
    ``TypeError``. Config load is not covered here."""
    fake = _FakeStr()
    assert isinstance(fake, str)  # the disguise works, so the test is not vacuous
    with pytest.raises(ValueError, match="not a codec name string") as info:
        _build(direction, fake)
    message = str(info.value)
    assert "has type _FakeStr," in message
    assert record in message


def test_an_inbound_strenum_member_whose_str_is_its_value_builds() -> None:
    """Control: a ``StrEnum`` member's ``str()`` is its value, so the ingress decode can use it and
    the inbound builds; the refusal above is about ``str()``, not about ``str`` subclasses."""
    built = _build("inbound", _StrCharset.UTF8)
    assert isinstance(built, RemoteFileSource)
    assert built._encoding == "utf-8"
