# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Gaps in the generic ODBC remote-path walk that engine PR 2671 added (vault BACKLOG #5197).

Each test names the row's item it pins. Each was red on the code before its fix, except the ones
whose docstring calls them a control. The walk takes its file system as injected callables
(``probe``, ``drive_type``, ``drive_target``, ``cwd``) and reads paths with ``ntpath``, so the
tests run on any platform, apart from the real-reader halves of findings 4, 5 and 9. Every fix
moves a verdict toward ``None`` (could not clear) or ``True`` (leads off the host), with one
exception: turn 2's PR 2738 finding 1 moves a subst drive onto a bare drive (``\\??\\C:``), which
the walk refused for a cause that was not there, to ``False``, where the walk now reads the path
it stands for.

Synthetic paths and host names only.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import logging
import os
import pickle
import re
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, cast

import pytest

from messagefoundry.api.app import _run_connection_test
from messagefoundry.auth import anchor_path
from messagefoundry.auth import trust_anchors as ta
from messagefoundry.auth.anchor_path import DIRECTORY, FILE, LINK, windows_chain
from messagefoundry.config.models import ConnectorType, Destination, Source
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import (
    ConnectionSpec,
    Database,
    DatabasePoll,
    File,
    Registry,
    build_inbound_connection,
    build_outbound_connection,
)
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from messagefoundry.transports import database

_FIXED = 3  # GetDriveTypeW: a fixed disk
_SHARE = r"\\files.test\share"


def _probe(
    links: Mapping[str, str] | None = None, failing: Mapping[str, OSError] | None = None
) -> Callable[[str], tuple[str, str | None]]:
    """A file system where every name is a folder or a ``.pem`` file, except the ``links`` (path to
    stored target) and the ``failing`` paths (path to the error its probe raises)."""
    links = {k.lower(): v for k, v in (links or {}).items()}
    failing = {k.lower(): v for k, v in (failing or {}).items()}

    def probe(part: str) -> tuple[str, str | None]:
        key = part.lower()
        if key in failing:
            raise failing[key]
        if key in links:
            return LINK, links[key]
        return (FILE if key.endswith(".pem") else DIRECTORY), None

    return probe


def _no_cwd() -> str:
    raise AssertionError("the walk must not read the process working directory here")


def _walk(
    path: str,
    links: Mapping[str, str] | None = None,
    *,
    substs: Mapping[str, str] | None = None,
    failing: Mapping[str, OSError] | None = None,
    cwd: str | Callable[[], str] = r"C:\work",
) -> bool | None:
    return database._windows_path_verdict(
        path,
        probe=_probe(links, failing),
        drive_type=lambda _root: _FIXED,
        drive_target=lambda drive: (substs or {}).get(drive.upper()),
        cwd=cwd,
    )


# --- item 9: a rooted, driveless link target -----------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        r"\RPC Control\certlink",  # an object directory an unprivileged account can add links to
        r"\DosDevices\UNC\files.test\share\ca.pem",
        r"\Sessions\1\DosDevices\0000-1\UNC\files.test\share\ca.pem",
        "/Device/Mup/files.test/share/ca.pem",  # forward separators
        r"\other\ca.pem",  # even one that reads as a folder on the link's drive
    ],
)
def test_item_9_a_rooted_driveless_link_target_is_not_cleared(target: str) -> None:
    """Any rooted link target with no drive is unclear, whatever its first name: a list of object
    roots always trails the object namespace. Red with the old name list, which cleared each of
    these as a folder on the link's drive."""
    assert _walk(r"C:\certs\ca.pem", {r"C:\certs\ca.pem": target}) is None


def test_item_9_a_link_to_a_drive_letter_path_is_still_walked() -> None:
    """The control: a link whose target carries its drive is walked as before."""
    assert _walk(r"C:\certs\ca.pem", {r"C:\certs\ca.pem": r"C:\real\ca.pem"}) is False
    assert _walk(r"C:\certs\ca.pem", {r"C:\certs\ca.pem": r"\\?\C:\real\ca.pem"}) is False


# --- item 10: a component ending in a space or a dot ---------------------------------------------


@pytest.mark.parametrize(
    ("path", "links"),
    [
        (r"C:\certs \ca.pem", {}),
        (r"C:\certs.\ca.pem", {}),
        (r"C:\certs\ca.pem.", {}),
        (r"C:\certs\ca.pem", {r"C:\certs\ca.pem": r"C:\other \ca.pem"}),  # inside a link target
    ],
)
def test_item_10_a_component_ending_in_a_space_or_dot_is_not_cleared(
    path: str, links: dict[str, str]
) -> None:
    """Win32 strips a trailing space or dot from a name, so the probe reads another object than
    the text names. Red with the walk probing such a name as written."""
    assert _walk(path, links) is None


def test_item_10_dot_and_dot_dot_are_still_walked() -> None:
    """The control: ``.`` and ``..`` are collapsed before the walk, as Win32 collapses them."""
    assert _walk(r"C:\certs\.\sub\..\ca.pem") is False


# --- items 11 and 14: a subst drive onto a share -------------------------------------------------


def test_item_14_the_query_answer_is_kept_whole() -> None:
    """``QueryDosDeviceW`` answers ``\\??\\UNC\\host\\share`` for a drive substituted onto a share.
    Four characters stripped by hand left ``UNC\\host\\share``, which the walk read as a path with
    no drive. Both readers now keep the whole answer. Red: the helper did not exist."""
    assert anchor_path.subst_target("\\??\\UNC\\files.test\\share") == (
        "\\??\\UNC\\files.test\\share"
    )
    assert anchor_path.subst_target("\\??\\C:\\certs") == "\\??\\C:\\certs"
    assert anchor_path.subst_target("\\Device\\HarddiskVolume3") is None
    assert anchor_path.subst_target("\\Device\\LanmanRedirector\\;Z:0\\files.test\\s") is None


@pytest.mark.parametrize("answer", ["\\??\\UNC\\files.test\\share", "\\??\\unc\\files.test\\s"])
def test_item_11_a_subst_drive_onto_a_share_leads_off_the_host(answer: str) -> None:
    """A subst drive whose target is a share leads off the host, so the verdict is ``True``, not
    "could not tell". Red: the walk answered ``None``, as a share it could not read."""
    assert _walk(r"S:\ca.pem", substs={"S:": answer}) is True


def test_item_11_a_subst_drive_onto_a_local_folder_is_still_walked() -> None:
    """The control: the whole answer for a local folder is walked as the folder."""
    assert _walk(r"S:\ca.pem", substs={"S:": "\\??\\C:\\certs"}) is False
    assert _walk(r"S:\ca.pem", {r"C:\certs": _SHARE}, substs={"S:": "\\??\\C:\\certs"}) is True


# --- item 12: a drive-relative spelling ----------------------------------------------------------


@pytest.mark.parametrize("path", [r"C:ca.pem", r"D:link\ca.pem", "C:", r"\\?\C:ca.pem"])
def test_item_12_a_drive_relative_spelling_is_not_cleared(path: str) -> None:
    """``X:`` with no separator after it is read from that drive's own working directory, which
    is not the process's. The walk does not guess it and does not read the process working
    directory. Red: the old walk joined the spelling to the process working directory."""
    assert _walk(path, cwd=_no_cwd) is None


def test_item_12_a_drive_relative_link_or_subst_target_is_not_cleared() -> None:
    assert _walk(r"C:\certs\ca.pem", {r"C:\certs\ca.pem": "C:other.pem"}) is None
    assert _walk(r"S:\ca.pem", substs={"S:": "\\??\\C:certs"}) is None


def test_item_12_a_relative_or_rooted_spelling_is_still_walked() -> None:
    """The control: a plain relative spelling still joins the working directory."""
    assert _walk("ca.pem") is False
    assert _walk(r"C:\ca.pem", cwd=_no_cwd) is False


def test_items_9_10_and_12_reach_the_anchor_walk_too() -> None:
    """``windows_chain`` is shared with the trust-anchor walk, so it answers a cause there too,
    rather than reading a rooted link target as a folder on the link's drive."""
    _chain, cause = windows_chain("C:ca.pem", _no_cwd, _probe())
    assert cause is not None
    _chain, cause = windows_chain(r"C:\certs \ca.pem", r"C:\work", _probe())
    assert cause is not None
    links = {r"C:\certs": r"\RPC Control\certlink"}
    _chain, cause = windows_chain(r"C:\certs\ca.pem", r"C:\work", _probe(links))
    assert cause is not None and "certs" in cause and "certs" not in cause.kind


# --- item 15: a falsy value that is not text -----------------------------------------------------


def test_item_15_a_falsy_value_is_judged_as_the_text_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    """The build sends ``0`` as ``"0"``, a relative path the driver opens. Red: truthiness left it
    unwalked, unrefused and unread."""
    monkeypatch.setattr(database, "_path_verdict", lambda _p: True)
    assert dict(database.file_keyword_verdicts(0)) == {"0": True}
    assert database.names_another_host(0) is True
    monkeypatch.setattr(database, "_path_verdict", lambda _p: False)
    assert database.driver_file_spellings(0) == ("0",)
    read: list[str] = []

    def reading(path: str, _limit: int) -> bytes:
        read.append(path)
        return b"-----BEGIN CERTIFICATE-----\n"

    monkeypatch.setattr(database, "read_if_regular", reading)
    database._refuse_encrypted_driver_ca({"sslca": 0}, connection="OB_DB_GEN")
    assert read == ["0"]


def test_item_15_the_lane_check_counts_a_falsy_value() -> None:
    settings = {"dialect": "generic", "odbc_params": {"sslca": 0}}
    assert ta._names_lane_sslca(settings) is True
    assert ta._names_lane_sslca({"dialect": "generic", "odbc_params": {"sslca": ""}}) is False


# --- item 8: a padded value on the lane check ----------------------------------------------------


def test_item_8_the_lane_check_refuses_a_padded_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The build refuses a padded value, so the lane check does too, before it walks or stats
    either spelling. Red: the lane check walked both spellings and statted the padded one."""

    def never(_path: str) -> bool | None:
        raise AssertionError("a padded value must be refused before it is walked")

    monkeypatch.setattr(database, "_path_verdict", never)
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"synthetic")
    settings: dict[str, Any] = {
        "dialect": "generic",
        "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
        "server": "db.synthetic.test",
        "odbc_params": {"SSLMODE": "VERIFY_IDENTITY", "SSLCA": f"{ca} "},
    }
    with pytest.raises(ValueError, match="start or end with a space") as refused:
        ta.database_ca_anchor_spec("OB_DB_GEN", settings)
    assert str(tmp_path) not in str(refused.value)


# --- item 22: the cause reaches the operator without the path ------------------------------------


@pytest.mark.parametrize(
    ("walk", "kind"),
    [
        (
            lambda: _walk(r"C:\phi-name\ca.pem", failing={r"C:\phi-name": PermissionError(5, "x")}),
            "could not be read",
        ),
        (
            lambda: _walk(r"C:\phi-name\ca.pem", {r"C:\phi-name": r"\RPC Control\l"}),
            "rooted path with no drive",
        ),
        (lambda: _walk(r"C:\phi-name \ca.pem"), "ends in a space or a dot"),
    ],
)
def test_item_22_the_cause_is_warned_without_the_path(
    caplog: pytest.LogCaptureFixture, walk: Callable[[], bool | None], kind: str
) -> None:
    """The not-cleared cause reaches a WARNING as a path-free class, and the path stays at DEBUG.
    Red: the cause went only to DEBUG, so the operator saw a refusal and no reason."""
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    assert walk() is None
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warned and all("phi-name" not in m for m in warned)
    assert any(kind in m for m in warned)
    debugged = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any("phi-name" in m for m in debugged)


def test_item_22_a_walk_cause_carries_a_path_free_kind() -> None:
    _chain, cause = windows_chain(
        r"C:\phi-name\ca.pem", r"C:\work", _probe(failing={r"C:\phi-name": PermissionError(5, "x")})
    )
    assert isinstance(cause, anchor_path.WalkCause)
    assert "phi-name" in cause and "phi-name" not in cause.kind


# --- review of #5197: spellings the walk read as other objects ----------------------------------


def test_review_a_stream_name_after_a_link_is_not_cleared() -> None:
    """``ntpath.join`` restarts at a remaining ``D:ca.pem``, so after a link the walk read
    ``D:\\ca.pem`` where Windows opens a stream of ``C:\\real\\D``. Red: cleared as ``False``."""
    links = {r"C:\certs\lnk": r"C:\real"}
    assert _walk(r"C:\certs\lnk\D:ca.pem", links) is None
    _chain, cause = windows_chain(r"C:\certs\lnk\D:ca.pem", r"C:\work", _probe(links))
    assert cause is not None


@pytest.mark.parametrize(
    ("path", "links", "substs"),
    [
        # A subst drive behind a forward-slash device prefix skipped the subst lookup: was False.
        (r"C:\certs\ca.pem", {r"C:\certs\ca.pem": "//?/S:/ca.pem"}, {"S:": r"\??\UNC\f.test\s"}),
        ("//?/S:/ca.pem", {}, {"S:": r"\??\C:\certs"}),
        # A local device path in forward slashes read as a share: was True.
        (r"C:\certs\ca.pem", {r"C:\certs\ca.pem": "//./C:/real/ca.pem"}, {}),
        ("//./C:/certs/ca.pem", {}, {}),
    ],
)
def test_review_a_forward_slash_device_prefix_is_not_cleared(
    path: str, links: dict[str, str], substs: dict[str, str]
) -> None:
    """``_strip_win_prefix`` reads backslash prefixes only, and normpath turns these into one
    after it has looked. The walk now names them a device path it does not read."""
    assert _walk(path, links, substs=substs, cwd=_no_cwd) is None


def test_review_a_volume_guid_path_is_still_walked() -> None:
    """The control: a volume GUID path keeps its prefix and is walked, in either separator."""
    assert _walk(r"\\?\Volume{0000}\certs\ca.pem", cwd=_no_cwd) is False
    assert _walk("//?/Volume{0000}/certs/ca.pem", cwd=_no_cwd) is False


def test_review_a_walk_cause_needs_a_kind() -> None:
    """No fallback from ``kind`` to the text, which can name a path. Red: the text was the kind."""
    with pytest.raises(TypeError):
        anchor_path.WalkCause(r"C:\phi-name is a mount point")  # type: ignore[call-arg]
    assert anchor_path.WalkCause.plain("fixed").kind == "fixed"


def test_review_a_working_directory_failure_is_named_as_one(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def gone() -> str:
        raise FileNotFoundError(2, "gone")

    caplog.set_level(logging.WARNING, logger=database.logger.name)
    assert _walk("ca.pem", cwd=gone) is None
    assert any("working directory" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("value", [True, False])
def test_review_the_lane_check_refuses_a_boolean_sslca(
    monkeypatch: pytest.MonkeyPatch, value: bool
) -> None:
    """The build refuses a boolean ``odbc_params`` value before reading its text, so the lane check
    does too, before it walks or stats ``True``. Red: it walked the relative path ``True``."""

    def never(_path: str) -> bool | None:
        raise AssertionError("a boolean must be refused before it is walked")

    monkeypatch.setattr(database, "_path_verdict", never)
    settings: dict[str, Any] = {
        "dialect": "generic",
        "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
        "server": "db.synthetic.test",
        "odbc_params": {"SSLMODE": "VERIFY_IDENTITY", "SSLCA": value},
    }
    with pytest.raises(ValueError, match="must not be a boolean"):
        ta.database_ca_anchor_spec("OB_DB_GEN", settings)


def test_review_a_walk_cause_survives_copy_and_pickle() -> None:
    """A ChainFinding's reason holds a WalkCause, and asdict deep-copies it. Red: str's own
    ``__getnewargs__`` left out the required kind, so each raised TypeError."""
    cause = anchor_path.WalkCause(r"text naming C:\x", "kind")
    for clone in (copy.copy(cause), copy.deepcopy(cause), pickle.loads(pickle.dumps(cause))):
        assert clone == cause and clone.kind == "kind"


def test_review_a_working_directory_with_a_device_prefix_is_still_walked() -> None:
    """A relative path joined to a ``\\\\?\\C:\\...`` working directory is read as ``C:\\...``,
    not refused as a forward-slash device spelling."""
    assert _walk("ca.pem", cwd=r"\\?\C:\work") is False


def test_review_a_drive_target_that_cannot_be_read_ends_the_anchor_walk() -> None:
    """The anchor walk's reader raises for a query it could not read, and the walk answers a cause
    rather than reading the letter as a real volume."""

    def unread(_drive: str) -> str | None:
        raise OSError("the drive S: could not be read")

    _chain, cause = windows_chain(r"S:\ca.pem", r"C:\work", _probe(), drive_target=unread)
    assert cause is not None and "could not be read" in cause.kind
    assert _walk(r"S:\ca.pem") is False  # the control: no subst, a real volume


def test_review_an_empty_sslca_is_left_to_the_build() -> None:
    """An empty value names no file, so the lane check answers no anchor rather than a refusal
    that lane_ca_setting would report against tls_ca_file."""
    settings: dict[str, Any] = {
        "dialect": "generic",
        "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
        "server": "db.synthetic.test",
        "odbc_params": {"SSLMODE": "VERIFY_IDENTITY", "SSLCA": ""},
    }
    assert ta.database_ca_anchor_spec("OB_DB_GEN", settings) is None


# === turn 2 of #5197 =============================================================================

_OUT = "OB_DB_GEN"
_IN = "IB_DB_GEN"
_GENERIC: dict[str, Any] = {
    "dialect": "generic",
    "odbc_driver": "MySQL ODBC 9.1 Unicode Driver",
    "server": "db.synthetic.test",
}


def _generic(**params: object) -> dict[str, Any]:
    return {**_GENERIC, "odbc_params": {"SSLMODE": "VERIFY_IDENTITY", **params}}


# --- PR 2738 finding 1: a subst drive onto a bare drive ------------------------------------------


def test_finding_1_a_subst_drive_onto_a_bare_drive_is_walked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``DefineDosDevice`` can stand a letter for a bare drive (``\\??\\C:``), so ``S:\\ca.pem`` is
    ``C:\\ca.pem``. Red: the walk judged the target ``C:`` alone as drive-relative, refused it and
    warned a cause that was not there."""
    caplog.set_level(logging.WARNING, logger=database.logger.name)
    assert _walk(r"S:\ca.pem", substs={"S:": "\\??\\C:"}) is False
    assert caplog.records == []
    links = {r"C:\ca.pem": _SHARE + r"\ca.pem"}
    assert _walk(r"S:\ca.pem", links, substs={"S:": "\\??\\C:"}) is True
    _chain, cause = windows_chain(
        r"S:\ca.pem",
        _no_cwd,
        _probe(),
        drive_target=lambda d: "\\??\\C:" if d.upper() == "S:" else None,
    )
    assert cause is None


def test_finding_1_a_drive_relative_subst_target_is_still_a_cause() -> None:
    """The control: a target with a drive and no separator before the rest stays a cause."""
    assert _walk(r"S:\ca.pem", substs={"S:": "\\??\\C:certs"}) is None


# --- PR 2738 findings 4, 5 and 9: one QueryDosDeviceW reader -------------------------------------


def test_finding_5_both_walks_read_a_subst_drive_through_one_reader() -> None:
    """Red: database kept its own ``QueryDosDeviceW`` reader, with its own error text."""
    assert vars(database)["query_drive_target"] is anchor_path.query_drive_target
    if sys.platform == "win32":
        assert anchor_path.windows_host_readers().drive_target is anchor_path.query_drive_target


def test_finding_4_a_drive_read_cause_keeps_its_code_and_says_it_once() -> None:
    """The reader's error names the Win32 code in ``strerror``. Red on Windows, with the real
    reader: database's error was one argument, so the cause read "could not be read: the drive S:
    could not be read (winerror 6)", and the path-free kind read only "OSError"."""

    def unread(_drive: str) -> str | None:
        if sys.platform == "win32":
            return anchor_path.query_drive_target("C:\\")  # error 6, as finding 9 measures
        raise OSError(None, "Win32 error 6 (The handle is invalid.)")

    _chain, cause = windows_chain(r"S:\ca.pem", _no_cwd, _probe(), drive_target=unread)
    assert cause is not None
    assert cause.count("could not be read") == 1
    assert re.search(r"Win32 error [0-9]+ ", cause.kind) and "S:" not in cause.kind


def test_finding_9_the_drive_reader_raises_for_a_failed_query() -> None:
    """On Windows the real reader raises for a failed query other than "no such device", and
    answers ``None`` for a real volume. ``C:\\`` is not a device name, and ``QueryDosDeviceW``
    answers it with error 6 (measured on Windows 11, 2026-11-05). Red: the reader did not exist
    outside ``windows_host_readers``, so nothing pinned its raise."""
    if sys.platform != "win32":
        with pytest.raises(OSError):
            anchor_path.query_drive_target("C:")
        return
    with pytest.raises(OSError, match=r"Win32 error [0-9]+ ") as refused:
        anchor_path.query_drive_target("C:\\")
    assert refused.value.strerror is not None and refused.value.strerror.startswith("Win32 error ")
    assert anchor_path.query_drive_target(os.environ.get("SYSTEMDRIVE", "C:")) is None


# --- PR 2738 finding 2: sslkey and sslpassword read by the text sent -----------------------------


def test_finding_2_an_sslkey_of_zero_counts_as_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """The build sends ``SSLKEY=0``, so the key comes from the file ``0``, which its own check
    reads, and ``sslcert`` is not read for a key. Red: truthiness read ``0`` as unset."""
    monkeypatch.setattr(database, "_path_verdict", lambda _p: False)
    read: list[str] = []

    def reading(path: str, _limit: int) -> bytes:
        read.append(path)
        return b"-----BEGIN CERTIFICATE-----\n"

    monkeypatch.setattr(database, "read_if_regular", reading)
    database._refuse_weak_driver_cert({"sslkey": 0, "sslcert": "client.pem"})
    assert read == []
    database._refuse_weak_driver_cert({"sslcert": "client.pem"})  # the control: no sslkey
    assert read == ["client.pem"]


def test_finding_2_an_sslpassword_of_zero_counts_as_given(monkeypatch: pytest.MonkeyPatch) -> None:
    """The build sends ``sslpassword=0``, a passphrase the driver unlocks with, so the wrap check
    is told one was given. Red: truthiness told it none was."""
    monkeypatch.setattr(database, "_path_verdict", lambda _p: False)
    monkeypatch.setattr(database, "read_if_regular", lambda _p, _n: b"synthetic key")
    given: list[bool] = []

    def recording(_data: bytes, **kwargs: Any) -> None:
        given.append(kwargs["passphrase_given"])

    monkeypatch.setattr(database, "refuse_weak_key_wrap", recording)
    database._refuse_weak_driver_key({"sslkey": "client.key", "sslpassword": 0})
    database._refuse_weak_driver_key({"sslkey": "client.key"})  # the control: none given
    assert given == [True, False]


# --- PR 2738 finding 6: one literal check for the build and the lane check ------------------------


@pytest.mark.parametrize("value", [True, "C:\\certs\\ca.pem ", "C:\\certs;\\ca.pem"])
def test_finding_6_the_lane_check_refuses_a_value_with_the_builds_own_text(
    monkeypatch: pytest.MonkeyPatch, value: object
) -> None:
    """The lane check and the build refuse a boolean or a bad literal through one function, so the
    two refusals cannot drift apart. Red: the lane check copied the boolean check with its own
    wording."""
    monkeypatch.setattr(database, "_path_verdict", lambda _p: False)
    settings = _generic(SSLCA=value)
    with pytest.raises(ValueError) as built:
        database._build_odbc_dsn(settings, connection=_OUT)
    with pytest.raises(ValueError) as checked:
        ta.database_ca_anchor_spec(_OUT, settings)
    assert str(checked.value) == str(built.value)


# --- closing step 4, ask item 18: the lane check judges every driver file keyword ----------------


@pytest.mark.parametrize("keyword", ["SSLCAPATH", "SSLCERT", "SSLKEY"])
@pytest.mark.parametrize("verdict", [True, None])
def test_item_18_the_lane_check_refuses_a_driver_path_that_turned_remote(
    monkeypatch: pytest.MonkeyPatch, keyword: str, verdict: bool | None
) -> None:
    """A path the build cleared that later leads off the host, or that the walk can no longer
    clear, is refused at the lane check, as ``sslca`` is. The refusal names the keyword, never the
    path. Red: the lane check judged ``sslca`` only, so these got no refusal."""
    settings = _generic(**{keyword: r"C:\phi-name\client.pem"})
    assert ta.lane_anchor_spec("outbound", _OUT, settings) is None  # cleared at the build
    monkeypatch.setattr(database, "_path_verdict", lambda _p: verdict)
    for direction, name in (("outbound", _OUT), ("inbound", _IN)):
        with pytest.raises(ValueError, match=f"odbc_params {keyword.lower()} must be a") as refused:
            ta.lane_anchor_spec(direction, name, settings)
        assert "phi-name" not in str(refused.value)


@pytest.mark.parametrize("keyword", ["SSLCAPATH", "SSLCERT", "SSLKEY"])
def test_item_18_a_poller_naming_only_another_driver_path_is_lane_checked(keyword: str) -> None:
    """A ``DatabasePoll`` with no ``sslca`` still goes to the lane check when it names another
    driver file, and a refused one names that keyword. Red: the gate counted ``sslca`` only."""
    from messagefoundry.config.models import ConnectorType
    from messagefoundry.pipeline import wiring_runner

    settings = _generic(**{keyword: r"C:\certs\client.pem"})
    assert ta.inbound_lane_reads_ca(ConnectorType.DATABASE, settings)
    assert wiring_runner._refused_setting_keys(settings) == f"odbc_params {keyword.lower()}"
    both = _generic(SSLCA=r"C:\certs\ca.pem", **{keyword: r"C:\certs\client.pem"})
    assert wiring_runner._refused_setting_keys(both) == f"odbc_params sslca or {keyword.lower()}"
    # The controls: no driver file, and a blank one, count for nothing.
    assert not ta.inbound_lane_reads_ca(ConnectorType.DATABASE, _generic())
    assert not ta.inbound_lane_reads_ca(ConnectorType.DATABASE, _generic(**{keyword: ""}))


async def test_item_18_the_real_lane_check_refuses_it_as_a_setting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from messagefoundry.store import MessageStore

    store = await MessageStore.open(tmp_path / "audit.db")
    try:
        check = ta.make_lane_anchor_check(store, enforcing=True)
        monkeypatch.setattr(database, "_path_verdict", lambda _p: True)
        with pytest.raises(ta.AnchorSettingRefused, match="odbc_params sslkey must be a"):
            await check("outbound", _OUT, _generic(SSLKEY=r"C:\certs\client.key"))
    finally:
        await store.close()


@pytest.mark.parametrize("value", [True, " client.key", ""])
def test_item_18_a_value_the_build_refuses_is_not_walked_by_the_lane_check(
    monkeypatch: pytest.MonkeyPatch, value: object
) -> None:
    """A boolean or padded value is refused before any walk, and an empty one is left to the
    build's refusal, as for ``sslca``."""

    def never(_path: str) -> bool | None:
        raise AssertionError("a value the build refuses must not be walked")

    monkeypatch.setattr(database, "_path_verdict", never)
    settings = _generic(SSLKEY=value)
    if value == "":
        assert ta.lane_anchor_spec("outbound", _OUT, settings) is None
        return
    with pytest.raises(ValueError, match="sslkey"):
        ta.lane_anchor_spec("outbound", _OUT, settings)


# --- closing step 4: the entries of an SSLCAPATH folder ------------------------------------------


def _capath(tmp_path: Path, *names: str) -> Path:
    folder = tmp_path / "phi-capath"
    folder.mkdir()
    for name in names:
        (folder / name).write_bytes(b"synthetic")
    return folder


def _entry_verdicts(
    monkeypatch: pytest.MonkeyPatch, verdicts: Mapping[str, bool | None]
) -> list[str]:
    """Stand the probe and ``_path_verdict`` in: an entry named in ``verdicts`` is a link, which
    takes the full walk and gets its verdict there; any other entry is a plain file, and any other
    path walks ``False``. The walk beyond the spelling runs as on Windows. Returns the paths the
    full walk judged."""
    judged: list[str] = []

    def verdict(path: str) -> bool | None:
        judged.append(path)
        return verdicts.get(os.path.basename(path), False)

    def probe(path: str) -> tuple[str, str | None]:
        if os.path.basename(path) in verdicts:
            return LINK, r"C:\elsewhere"
        return FILE, None

    monkeypatch.setattr(database, "_WALKS_BEYOND_SPELLING", True)
    monkeypatch.setattr(database, "_path_verdict", verdict)
    monkeypatch.setattr(database, "_win_probe", probe)
    return judged


@pytest.mark.parametrize("verdict", [True, None])
def test_closing_step_4_an_sslcapath_entry_that_leaves_the_host_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verdict: bool | None
) -> None:
    """A driver opens ``<hash>.0`` in the folder by name, so a link there onto a share leads its CA
    lookup off the host. The build and the lane check refuse it, naming the keyword and never the
    path. Red: no entry was judged."""
    folder = _capath(tmp_path, "0a1b2c3d.0", "readme.txt")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": verdict})
    settings = _generic(SSLCAPATH=str(folder))
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list") as built:
        database._build_odbc_dsn(settings, connection=_OUT)
    with pytest.raises(ValueError, match="sslcapath must name a folder it can list") as checked:
        ta.lane_anchor_spec("outbound", _OUT, settings)
    for refused in (built, checked):
        assert "phi-capath" not in str(refused.value)


def test_closing_step_4_a_local_sslcapath_folder_passes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The control: none leaves the host, so the build and the lane check pass. A plain entry is
    judged by its probe alone, and a link takes the full walk, which clears it here."""
    folder = _capath(tmp_path, "0a1b2c3d.0", "0a1b2c3d.1")
    judged = _entry_verdicts(monkeypatch, {"0a1b2c3d.1": False})
    settings = _generic(SSLCAPATH=str(folder))
    database._build_odbc_dsn(settings, connection=_OUT)
    assert ta.lane_anchor_spec("outbound", _OUT, settings) is None
    walked = sorted(os.path.basename(p) for p in judged if p != str(folder))
    assert walked == ["0a1b2c3d.1", "0a1b2c3d.1"]  # once by the build, once by the lane check


@pytest.mark.parametrize("name", ["a.0:stream", "a.0 ", "a.0."])
def test_closing_step_4_an_entry_the_walk_ends_on_takes_the_full_walk(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """A stream name, or a name ending in a space or a dot, is never cleared by its probe alone.
    The probe would read it as a plain file; the full walk answers a cause. Synthetic names, so no
    folder is listed."""
    walked: list[str] = []
    monkeypatch.setattr(database, "_win_probe", lambda _p: (FILE, None))

    def verdict(path: str) -> bool | None:
        walked.append(path)
        return None

    monkeypatch.setattr(database, "_path_verdict", verdict)
    assert database._capath_entry_clear(rf"C:\capath\{name}", name) is False
    assert walked == [rf"C:\capath\{name}"]


def test_closing_step_4_an_entry_the_probe_cannot_read_takes_the_full_walk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unreadable(_path: str) -> tuple[str, str | None]:
        raise PermissionError(13, "denied")

    monkeypatch.setattr(database, "_win_probe", unreadable)
    monkeypatch.setattr(database, "_path_verdict", lambda _p: None)
    assert database._capath_entry_clear(r"C:\capath\a.0", "a.0") is False


@pytest.mark.parametrize("name", ["NUL", "com1.0", "Aux .pem"])
def test_pr2815_item_15_a_device_named_entry_takes_the_full_walk(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """PR 2815 item 15. The one-lstat shortcut read the walk's name rules from its own copy, so
    the device-name rule the walk gained (vault BACKLOG #5515) did not reach it: the probe read
    ``NUL`` as the device, a plain file, and cleared an entry the walk refuses once the folder
    is reached through a link. It now reads the walk's own rules (``walk_name_cause``). Red under
    origin/main's copy: the shortcut cleared it with no full walk."""
    walked: list[str] = []
    monkeypatch.setattr(database, "_win_probe", lambda _p: (FILE, None))

    def verdict(path: str) -> bool | None:
        walked.append(path)
        return None

    monkeypatch.setattr(database, "_path_verdict", verdict)
    assert database._capath_entry_clear(rf"C:\capath\{name}", name) is False
    assert walked == [rf"C:\capath\{name}"]


@pytest.mark.parametrize(
    ("folder", "cwd"),
    [
        (r"C:\certs\NUL", r"C:\cwd"),
        (r"C:\certs\nul\\", r"C:\cwd"),
        (r"C:\certs\com1.d", r"C:\cwd"),
        # Relative spellings that end on the folder only once joined to the working directory.
        ("..", r"C:\svc\NUL\sub"),
        (r"sub\..\..", r"C:\svc\NUL\sub"),
    ],
)
def test_an_sslcapath_folder_named_like_a_device_is_refused_unlisted(
    monkeypatch: pytest.MonkeyPatch, folder: str, cwd: str
) -> None:
    """The folder's own walk read its last name as the device, since that is where the walk ends,
    but the driver passes through the folder to ``<hash>.0``. Measured on Windows 10.0.26300 (the
    #5515 review): a junction named ``NUL`` walked clear, and only a listing failure refused it.
    A relative spelling is judged by the name the walk ends on, joined to the working directory.
    Red on the #5515 head: the folder was listed (the stub raises), and on this branch's first
    head the relative spellings were listed too."""
    listed: list[str] = []

    def scandir(path: str) -> Any:
        listed.append(path)
        raise AssertionError("a device-named folder must not be listed")

    monkeypatch.setattr(os, "getcwd", lambda: cwd)
    monkeypatch.setattr(os, "scandir", scandir)
    assert database._capath_folder_clear(folder) is False
    assert listed == []


def test_closing_step_4_a_folder_on_an_unreached_share_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Windows raises a share it could not reach (53, 67) as not found. Read as a missing folder,
    the value was cleared with no entry judged. Red: it was left to the driver."""
    folder = _capath(tmp_path, "a.0")
    _entry_verdicts(monkeypatch, {})
    _not_found_at_open(monkeypatch, folder, 53)
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list"):
        database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)


def _not_found_at_open(monkeypatch: pytest.MonkeyPatch, folder: Path, winerror: int | None) -> None:
    """Make the open of ``folder`` raise ``FileNotFoundError`` with ``winerror`` (none if
    ``None``)."""
    real = os.scandir

    def not_found(path: str) -> Any:
        if os.fspath(path) == str(folder):
            # With the path, as a real scandir error carries it, so the leak check can fail.
            exc = FileNotFoundError(2, "not found at open", str(folder))
            if winerror is not None:
                exc.winerror = winerror  # type: ignore[attr-defined]
            raise exc
        return real(path)

    monkeypatch.setattr(os, "scandir", not_found)


@pytest.mark.parametrize("winerror", [161, 206])
def test_hold_6730243614_item_2_another_not_found_code_at_open_is_refused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    winerror: int,
) -> None:
    """CPython raises 161 ERROR_BAD_PATHNAME and 206 ERROR_FILENAME_EXCED_RANGE as not found, where
    a folder may be there, so nothing in it was judged. Refused as an unlistable folder is. Red
    (Lander hold 6730243614, item 2): it was left to the driver, with no entry judged."""
    folder = _capath(tmp_path, "a.0")
    _entry_verdicts(monkeypatch, {})
    _not_found_at_open(monkeypatch, folder, winerror)
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list"):
        database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("an sslcapath folder could not be listed" in m for m in warned)
    assert all("phi-capath" not in m for m in warned)


@pytest.mark.parametrize("winerror", [2, 3, None])
def test_hold_6730243614_item_2_a_missing_folder_code_is_still_left_to_the_driver(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, winerror: int | None
) -> None:
    """Control: 2 and 3, and a not-found with no ``winerror`` (ENOENT off Windows), mean no folder
    is there, so the value is still left to the driver. Green before and after the fix."""
    folder = _capath(tmp_path, "a.0")
    _entry_verdicts(monkeypatch, {})
    _not_found_at_open(monkeypatch, folder, winerror)
    database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)


def test_closing_step_4_the_refusal_fits_a_stored_failure() -> None:
    """A stored failure keeps about the first 200 characters, so the rule must end inside them for
    a connection name of ordinary length. Red: the entry rule ran past 200 and was cut."""
    prefix = "connection 'OB_ACME_LAB_DB'; DATABASE odbc_params value for 'sslcapath' "
    assert len(prefix + database.CAPATH_ENTRY_RULE) <= 200
    assert len(prefix + database.REMOTE_PATH_RULE) <= 200


def test_item_18_a_dialect_that_is_not_text_answers_no_value_on_the_lane_check() -> None:
    """A dialect that is not text answers no value, as before item 18, so the build refuses the
    dialect itself. Red: the lane check refused the keyword as None, before the build ran."""
    settings = {**_generic(SSLKEY=r"C:\certs\client.key"), "dialect": None}
    assert ta.lane_anchor_spec("outbound", _OUT, settings) is None


def test_closing_step_4_a_folder_past_the_entry_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A folder the check would take too long to judge is refused rather than judged in part."""
    folder = _capath(tmp_path, "a.0", "b.0", "c.0")
    _entry_verdicts(monkeypatch, {})
    monkeypatch.setattr(database, "_MAX_CAPATH_ENTRIES", 2)
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list"):
        database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)


def test_closing_step_4_a_folder_that_cannot_be_listed_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    folder = _capath(tmp_path, "a.0")
    _entry_verdicts(monkeypatch, {})

    real = os.scandir

    def denied(path: str) -> Any:
        if os.fspath(path) == str(folder):
            raise PermissionError(13, "denied", str(folder))
        return real(path)

    monkeypatch.setattr(os, "scandir", denied)
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list"):
        database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warned and all("phi-capath" not in m for m in warned)


@pytest.mark.parametrize("raised", [FileNotFoundError, NotADirectoryError, PermissionError])
def test_closing_step_4_a_listing_that_fails_partway_is_refused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    raised: type[OSError],
) -> None:
    """A folder that opens and then fails while it is listed was judged in part. Read as a missing
    folder, the value was cleared with the remaining entries unjudged. Red: a not-found or
    not-a-folder raised partway left it to the driver. The PermissionError case is a control: it
    was refused before the fix too."""
    folder = _capath(tmp_path, "a.0", "b.0")
    _entry_verdicts(monkeypatch, {})
    real = os.scandir

    class Partway:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> Partway:
            return self

        def __exit__(self, *_exc: object) -> None:
            self._inner.close()

        def __iter__(self) -> Iterator[Any]:
            yield next(self._inner)
            raise raised(2, "gone partway", str(folder))

    def partway(path: str) -> Any:
        if os.fspath(path) == str(folder):
            return Partway(real(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", partway)
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list"):
        database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("an sslcapath folder could not be listed: gone partway" in m for m in warned)
    assert all("phi-capath" not in m for m in warned)


def test_closing_step_4_a_missing_folder_or_a_file_is_left_to_the_driver(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Left to the driver, as a missing file is, and said at DEBUG with the keyword and the
    reason, never the path. Red: nothing was logged."""
    _entry_verdicts(monkeypatch, {})
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    single = tmp_path / "phi-ca.pem"
    single.write_bytes(b"synthetic")
    for value in (tmp_path / "phi-absent", single):
        caplog.clear()
        database._build_odbc_dsn(_generic(SSLCAPATH=str(value)), connection=_OUT)
        left = [r for r in caplog.records if "left to the driver" in r.getMessage()]
        assert left and all(r.levelno == logging.DEBUG for r in left)
        for message in (r.getMessage() for r in left):
            assert "sslcapath" in message
            assert "phi-" not in message and str(tmp_path) not in message


def test_closing_step_4_the_entries_are_not_listed_where_only_the_spelling_is_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """On POSIX the check reads nothing beyond the spelling (docs/CONNECTIONS.md), so the folder is
    not listed there."""
    folder = _capath(tmp_path, "a.0")

    real = os.scandir

    def never(path: str) -> Any:
        if os.fspath(path) == str(folder):
            raise AssertionError("the folder must not be listed")
        return real(path)

    monkeypatch.setattr(database, "_WALKS_BEYOND_SPELLING", False)
    monkeypatch.setattr(os, "scandir", never)
    monkeypatch.setattr(database, "_path_verdict", lambda _p: False)
    database._build_odbc_dsn(_generic(SSLCAPATH=str(folder)), connection=_OUT)


@pytest.mark.parametrize("walks", [True, False])
def test_closing_step_4_a_refused_folder_never_reads_as_clear(
    monkeypatch: pytest.MonkeyPatch, walks: bool
) -> None:
    """Given verdicts that refuse the folder itself, the entry judgement answers "refuse" too, on
    its own, rather than finding no spelling to list and answering clear. Red: it answered clear."""
    monkeypatch.setattr(database, "_WALKS_BEYOND_SPELLING", walks)
    folder = r"S:\certs"
    assert database._capath_entries_leave_host(folder, {folder: True}) is True
    assert database._capath_entries_leave_host(folder, {folder: None}) is True


# === engine PR 2815 hold ========================================================================

# --- F1: a walk that finds another host says which check found it ------------------------------


def _unreached(path: str) -> OSError:
    exc = FileNotFoundError(2, "not reached", path)
    exc.winerror = 53  # type: ignore[attr-defined]
    return exc


@pytest.mark.parametrize(
    ("walk", "kind"),
    [
        (
            lambda: _walk(r"C:\phi-name\a.0", {r"C:\phi-name\a.0": _SHARE + r"\ca.pem"}),
            "a link on the path leads to a share",
        ),
        (
            lambda: _walk(r"S:\phi-name\a.0", substs={"S:": "\\??\\UNC\\files.test\\share"}),
            "network share",
        ),
        (
            lambda: database._windows_path_verdict(
                r"Z:\phi-name\a.0",
                probe=_probe(),
                drive_type=lambda _root: database._DRIVE_REMOTE,
                drive_target=lambda _drive: None,
                cwd=r"C:\work",
            ),
            "network drive",
        ),
        (
            lambda: _walk(r"C:\phi-name\a.0", failing={r"C:\phi-name": _unreached(r"C:\phi-name")}),
            "could not reach",
        ),
    ],
)
def test_hold_f1_a_walk_that_finds_another_host_warns_the_check(
    caplog: pytest.LogCaptureFixture, walk: Callable[[], bool | None], kind: str
) -> None:
    """``CAPATH_ENTRY_RULE`` sends the operator to the server log for the check that failed, so
    every arm that refuses logs one: the check's kind at WARNING, the path at DEBUG only. Red: the
    arms that found another host returned ``True`` and logged nothing."""
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    assert walk() is True
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(kind in m for m in warned), warned
    assert all("phi-name" not in m for m in warned)
    debugged = [r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG]
    assert any("phi-name" in m for m in debugged)


def test_hold_f1_an_sslcapath_entry_linked_onto_a_share_is_refused_with_a_logged_check(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The case the hold names: an entry of the folder that links onto a share. Red: refused with
    no line in the log, where the refusal says the log names the check."""
    entry = r"C:\capath\phi-entry.0"
    monkeypatch.setattr(database, "_win_probe", lambda _p: (LINK, _SHARE + r"\ca.pem"))
    monkeypatch.setattr(
        database, "_path_verdict", lambda p: _walk(p, {entry: _SHARE + r"\ca.pem"}, cwd=_no_cwd)
    )
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    assert database._capath_entry_clear(entry, "phi-entry.0") is False
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any("a link on the path leads to a share" in m for m in warned), warned
    assert all("phi-entry" not in m for m in warned)


# --- F2: a serving engine never lists an sslcapath folder on the event loop ---------------------


def _db_spec(folder: Path, statement: str = "INSERT INTO t (a) VALUES (:a)") -> ConnectionSpec:
    return Database(
        server="db.synthetic.test",
        statement=statement,
        dialect="generic",
        odbc_driver="MySQL ODBC 9.1 Unicode Driver",
        odbc_params={"SSLMODE": "VERIFY_IDENTITY", "SSLCAPATH": str(folder)},
    )


def _db_graph(folder: Path, statement: str = "INSERT INTO t (a) VALUES (:a)") -> Registry:
    """One generic DATABASE outbound whose ``sslcapath`` names ``folder``."""
    reg = Registry()
    reg.add_outbound(build_outbound_connection(_OUT, _db_spec(folder, statement)))
    return reg


@pytest.fixture
async def db_store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "hold-f2.db")
    yield s
    await s.close()


def _db_runner(store: MessageStore, reg: Registry) -> RegistryRunner:
    return RegistryRunner(
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )


async def _no_probe(_self: object) -> None:
    """Stands in for a coroutine method the test does not exercise."""
    return None


class _LoopWatch:
    """Each listing of an sslcapath folder, recorded with the thread it ran on and whether a
    coroutine on the event loop ran while it took ``seconds``. A listing on the loop thread holds
    the loop, so the coroutine cannot run during it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, seconds: float = 0.0) -> None:
        self.threads: list[int] = []
        self.loop_ran: list[bool] = []
        self._seconds = seconds
        self._ticks = 0
        real = database._capath_folder_clear

        def listing(folder: str) -> bool:
            self.threads.append(threading.get_ident())
            before = self._ticks
            time.sleep(self._seconds)  # a slow listing, as of a large folder or a slow volume
            self.loop_ran.append(self._ticks > before)
            return real(folder)

        monkeypatch.setattr(database, "_capath_folder_clear", listing)

    @contextlib.asynccontextmanager
    async def ticking(self) -> AsyncIterator[None]:
        """Run a coroutine that counts on the loop while the body runs."""
        stop = asyncio.Event()

        async def tick() -> None:
            while not stop.is_set():
                self._ticks += 1
                await asyncio.sleep(0.005)

        task = asyncio.create_task(tick())
        try:
            yield
        finally:
            stop.set()
            await task


async def test_hold_f2_a_reload_lists_the_folder_off_the_event_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """A reload's build check and its rebuild of the changed lane each list the folder, and
    neither holds the event loop while it does. Red: both listed on the loop thread, and the
    concurrent coroutine did not run during either listing."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    runner = _db_runner(db_store, _db_graph(folder))
    await runner.start()
    try:
        watch = _LoopWatch(monkeypatch, seconds=0.2)
        async with watch.ticking():
            await runner.reload(_db_graph(folder, "INSERT INTO t (b) VALUES (:b)"))
        assert len(watch.threads) == 2, watch.threads  # the build check, then the rebuild
        assert threading.get_ident() not in watch.threads
        assert all(watch.loop_ran), watch.loop_ran
    finally:
        await runner.stop()


async def test_hold_f2_a_connection_test_lists_the_folder_off_the_event_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """The connection test builds a fresh connector, and its listing does not hold the event loop.
    Red: the test built it on the loop thread."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})

    monkeypatch.setattr(database.DatabaseDestination, "test_connection", _no_probe)
    runner = _db_runner(db_store, _db_graph(folder))
    watch = _LoopWatch(monkeypatch, seconds=0.2)
    async with watch.ticking():
        result = await _run_connection_test(runner, _OUT, "outbound")
    assert result.success, result.detail
    assert len(watch.threads) == 1 and threading.get_ident() not in watch.threads
    assert all(watch.loop_ran), watch.loop_ran


async def test_hold_f2_no_lane_start_skips_the_entry_walk(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """The walk runs in the build itself, so no path can build a connector that skips it, even one
    that never awaits ``validate_startup``. A refused entry still fails the lane before it serves,
    with the build's own refusal. Red: a lane start left the walk to ``validate_startup``, so with
    that not awaited the entry was never judged and the lane served."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": True})

    monkeypatch.setattr(database.DatabaseDestination, "validate_startup", _no_probe)
    watch = _LoopWatch(monkeypatch)
    runner = _db_runner(db_store, _db_graph(folder))
    await runner.start()
    try:
        assert watch.threads and threading.get_ident() not in watch.threads
        assert _OUT not in cast(Any, runner)._destinations
        failure = runner.outbound_failed(_OUT)
        assert failure is not None
        assert "'sslcapath' must name a folder it can list" in str(failure)
    finally:
        await runner.stop()


@pytest.mark.parametrize("direction", ["outbound", "inbound"])
async def test_hold_f2_a_build_on_a_running_loop_still_refuses_at_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, direction: str
) -> None:
    """The control: constructing a connector directly judges the entries and refuses in the
    constructor, whatever thread or loop it runs on, as ``messagefoundry check`` and the dry run
    rely on."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": True})
    with pytest.raises(ValueError, match="'sslcapath' must name a folder it can list") as refused:
        _db_connector(direction, folder)
    assert "phi-capath" not in str(refused.value)


def _db_connector(direction: str, folder: Path) -> Any:
    settings = _generic(SSLCAPATH=str(folder))
    if direction == "outbound":
        return database.DatabaseDestination(
            Destination(
                name=_OUT,
                type=ConnectorType.DATABASE,
                settings={**settings, "statement": "INSERT INTO t (a) VALUES (:a)"},
            )
        )
    return database.DatabaseSource(
        Source(
            name=_IN,
            type=ConnectorType.DATABASE,
            settings={**settings, "poll_statement": "SELECT a FROM t"},
        )
    )


async def test_hold_f2_no_runner_build_runs_on_the_event_loop_thread(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """Each of these builds runs on a worker thread: a lane start of an inbound and an outbound,
    a reload's build check, inbound rebind and outbound rebuild, the dry run's build check, and the
    connection test. The next test covers an operator start. Red: each built on the loop thread."""
    from messagefoundry.pipeline import wiring_runner

    built: list[tuple[str, int]] = []
    for name in ("build_source", "build_destination"):
        real = getattr(wiring_runner, name)

        def recording(*args: Any, _real: Any = real, _name: str = name, **kwargs: Any) -> Any:
            built.append((_name, threading.get_ident()))
            return _real(*args, **kwargs)

        monkeypatch.setattr(wiring_runner, name, recording)
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    monkeypatch.setattr(database.DatabaseDestination, "test_connection", _no_probe)
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    reg = _db_graph(folder)
    reg.add_inbound(build_inbound_connection(_IN, File(directory=str(inbox)), router="r"))
    reg.add_router("r", lambda _m: [])
    runner = _db_runner(db_store, reg)
    await runner.start()
    try:
        changed = _db_graph(folder, "INSERT INTO t (b) VALUES (:b)")
        changed.add_inbound(build_inbound_connection(_IN, File(directory=str(inbox)), router="r"))
        changed.add_router("r", lambda _m: [])
        await runner.reload(changed)
        await runner.build_check_off_loop(changed)
        await _run_connection_test(runner, _OUT, "outbound")
    finally:
        await runner.stop()
    kinds = {kind for kind, _thread in built}
    assert kinds == {"build_source", "build_destination"}, built
    assert len(built) == 9, built  # start 2, reload 4 (check 2, rebind, rebuild), dry run 2, test 1
    assert threading.get_ident() not in {thread for _kind, thread in built}


async def test_hold_f2_an_operator_start_of_an_unbuilt_lane_builds_off_the_event_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """An outbound the boot gates left unbuilt is built when an operator starts it, and that
    build lists the folder off the event loop too."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    reg = Registry()
    reg.add_outbound(build_outbound_connection(_OUT, _db_spec(folder), auto_start=False))
    runner = _db_runner(db_store, reg)
    await runner.start()
    try:
        assert _OUT not in cast(Any, runner)._destinations
        watch = _LoopWatch(monkeypatch)
        await runner.start_outbound(_OUT)
        assert _OUT in cast(Any, runner)._destinations
        assert len(watch.threads) == 1 and threading.get_ident() not in watch.threads
    finally:
        await runner.stop()


async def test_hold_f2_a_refused_entry_fails_a_database_inbound_at_its_lane_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore
) -> None:
    """The inbound arm of the lane start: a DATABASE poll whose sslcapath entry leads off the
    host fails its lane with the build's refusal, built off the event loop, and never polls."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": True})
    watch = _LoopWatch(monkeypatch)
    reg = Registry()
    spec = DatabasePoll(
        server="db.synthetic.test",
        poll_statement="SELECT a FROM t",
        dialect="generic",
        odbc_driver="MySQL ODBC 9.1 Unicode Driver",
        odbc_params={"SSLMODE": "VERIFY_IDENTITY", "SSLCAPATH": str(folder)},
    )
    reg.add_inbound(build_inbound_connection(_IN, spec, router="r"))
    reg.add_router("r", lambda _m: [])
    runner = _db_runner(db_store, reg)
    await runner.start()
    try:
        assert watch.threads and threading.get_ident() not in watch.threads
        assert _IN not in cast(Any, runner)._sources
        failure = runner.inbound_failed(_IN)
        assert failure is not None
        assert "'sslcapath' must name a folder it can list" in str(failure)
    finally:
        await runner.stop()


async def test_hold_f2_a_build_its_caller_abandons_is_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A cancellation of the task awaiting a build does not stop the worker thread. What the
    thread builds is closed rather than dropped, as a connector built in place and then cancelled
    is (``_ensure_destination_built``)."""
    from messagefoundry.pipeline import wiring_runner

    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    watch = _LoopWatch(monkeypatch, seconds=0.3)
    closed = asyncio.Event()

    async def close(_self: object) -> None:
        closed.set()

    monkeypatch.setattr(database.DatabaseDestination, "aclose", close)
    task = asyncio.create_task(
        wiring_runner._build_off_loop(None, lambda: _db_connector("outbound", folder))
    )
    # Cancel only once the build thread is running: a build still queued is cancelled and never
    # built, so a fixed sleep would race the executor on a loaded runner.
    async with asyncio.timeout(5):
        while not watch.threads:
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not closed.is_set()
    await asyncio.wait_for(closed.wait(), timeout=5)


def test_hold_5_a_build_the_loop_shutdown_cancels_is_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The loop's shutdown cancel reaches every task: the caller awaiting a build and, before this
    fix, the task that held the build itself. What the thread then builds is closed once it
    finishes. Red (engine PR 2815, Lander hold 6698688363 item 5): the build's own task read as
    cancelled, so the close returned early and the connector was never closed."""
    from messagefoundry.pipeline import wiring_runner

    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    watch = _LoopWatch(monkeypatch, seconds=0.3)
    closed: list[object] = []

    async def close(self: object) -> None:
        closed.append(self)

    monkeypatch.setattr(database.DatabaseDestination, "aclose", close)
    callers: list[asyncio.Task[Any]] = []

    async def main() -> None:
        callers.append(
            asyncio.create_task(
                wiring_runner._build_off_loop(None, lambda: _db_connector("outbound", folder))
            )
        )
        # Return while the thread is still building, so asyncio.run's shutdown cancels the tasks
        # and then waits for the default executor's threads.
        async with asyncio.timeout(5):
            while not watch.threads:
                await asyncio.sleep(0.01)

    asyncio.run(main())
    assert callers[0].cancelled()
    assert len(closed) == 1 and isinstance(closed[0], database.DatabaseDestination)


def test_hold_d_a_build_that_outlives_its_loop_logs_that_it_was_not_closed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A build whose caller was cancelled and whose loop closed before its thread finished cannot
    be closed. That is logged, never dropped silently. Red (Lander hold 6702318430, item D): the
    finished build met asyncio's silent return for a closed loop, and nothing named the leak."""
    from messagefoundry.pipeline import wiring_runner

    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    def slow_build() -> object:
        entered.set()
        release.wait(5)
        try:
            return object.__new__(database.DatabaseDestination)
        finally:
            finished.set()

    caplog.set_level(logging.WARNING, logger=wiring_runner.log.name)
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(wiring_runner._build_off_loop(None, slow_build))
        loop.run_until_complete(asyncio.to_thread(entered.wait, 5))
        task.cancel()
        loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
    finally:
        loop.close()  # shuts the executor down without waiting for the build
    release.set()
    assert finished.wait(5)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not any(
        "may not be closed" in r.getMessage() for r in caplog.records
    ):
        time.sleep(0.01)
    assert any("may not be closed" in r.getMessage() for r in caplog.records)


def test_hold_d_a_build_whose_loop_stopped_unclosed_logs_that_it_was_not_closed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A build whose caller was cancelled and whose loop has stopped, but is not yet closed, when
    its thread finishes: a close queued there would never run. That is logged, never dropped
    silently. Red (Lander hold 6703229134, item 1): the close was queued on the stopped loop, and
    nothing was logged."""
    from messagefoundry.pipeline import wiring_runner

    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    def slow_build() -> object:
        entered.set()
        release.wait(5)
        try:
            return object.__new__(database.DatabaseDestination)
        finally:
            finished.set()

    caplog.set_level(logging.WARNING, logger=wiring_runner.log.name)
    loop = asyncio.new_event_loop()
    try:
        task = loop.create_task(wiring_runner._build_off_loop(None, slow_build))
        loop.run_until_complete(asyncio.to_thread(entered.wait, 5))
        task.cancel()
        loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        release.set()  # the loop is stopped and not closed while the build finishes
        assert finished.wait(5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(
            "may not be closed" in r.getMessage() for r in caplog.records
        ):
            time.sleep(0.01)
        assert any("may not be closed" in r.getMessage() for r in caplog.records)
    finally:
        release.set()
        loop.close()


class _ThreadingWith:
    """``threading`` as wiring_runner sees it, with only ``Thread`` replaced, so a patched thread
    start reaches wiring_runner alone and no other thread a test starts meets it."""

    def __init__(self, thread: type[threading.Thread]) -> None:
        self.Thread = thread

    def __getattr__(self, name: str) -> Any:
        return getattr(threading, name)


@pytest.mark.parametrize("fault", [RuntimeError("can't start new thread"), MemoryError()])
def test_a_fallback_thread_that_cannot_start_is_answered_not_raised(fault: Exception) -> None:
    """A fallback thread that cannot be created, for lack of a thread or of memory, is answered
    with why, so the build runs on the loop and the WARNING names it; it never raises, which
    would strand the build's caller (BACKLOG #5747). The control is a thread that can start,
    which runs the build and answers ``None``."""
    from messagefoundry.pipeline import wiring_runner

    ran = threading.Event()
    assert wiring_runner._start_build_thread(ran.set) is None
    assert ran.wait(5)  # the control: a real thread ran it

    class Failing(threading.Thread):
        def start(self) -> None:
            raise fault

    late: list[bool] = []
    # Patched in wiring_runner alone, so no other thread start meets it.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(wiring_runner, "threading", _ThreadingWith(Failing))
        answer = wiring_runner._start_build_thread(lambda: late.append(True))
    assert answer is fault
    assert late == []


@pytest.mark.parametrize("threads", ["start", "none"])
@pytest.mark.parametrize("fault", ["cancelled", "shut-down"])
async def test_hold_an_executor_fault_on_the_connection_test_builds_off_the_loop(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    db_store: MessageStore,
    caplog: pytest.LogCaptureFixture,
    fault: str,
    threads: str,
) -> None:
    """A connection test whose build the executor cancels, or refuses because it was shut down,
    builds on a thread of its own instead, since the build never began, so its folder listing
    does not hold the event loop, and the test gets its connector. Only when that thread's start
    raises does it build on the loop, which is the control. Red (BACKLOG #5747): the build ran on
    the loop thread whether or not a thread could start. Before that (Lander hold 6730392844, item
    3), the test failed with an executor fault, and (Lander hold 6703229134, item 2) a bare
    RuntimeError escaped as a 500 with no audit row."""
    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.transports.base import DestinationConnector

    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    runner = _db_runner(db_store, _db_graph(folder))
    loop = asyncio.get_running_loop()

    def faulty(_executor: object, _fn: object, *_args: object) -> asyncio.Future[None]:
        if fault == "shut-down":
            raise RuntimeError("Executor shutdown has been called")
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    watch = _LoopWatch(monkeypatch, seconds=0.0 if threads == "none" else 0.2)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(loop, "run_in_executor", faulty)
        if threads == "none":
            patch.setattr(
                wiring_runner, "_start_build_thread", lambda _run: RuntimeError("no thread")
            )
        with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
            async with watch.ticking():
                direction, connector = await asyncio.wait_for(
                    runner.build_test_connector_off_loop(_OUT), timeout=5
                )
    assert direction == "out"
    assert isinstance(connector, DestinationConnector)
    await connector.aclose()
    messages = [
        r.getMessage()
        for r in caplog.records
        if r.name == wiring_runner.log.name and r.levelno == logging.WARNING
    ]
    assert len(watch.threads) == 1, watch.threads
    if threads == "none":
        assert watch.threads == [threading.get_ident()]
        assert any(
            "never began a connector build, so it runs on the event loop, since its thread start "
            "raised (RuntimeError: no thread)" in m
            for m in messages
        ), messages
    else:
        assert threading.get_ident() not in watch.threads
        assert all(watch.loop_ran), watch.loop_ran
        assert any(
            "never began a connector build, so it runs on its own thread" in m for m in messages
        ), messages


@pytest.mark.parametrize("fault", ["refused", "cancelled"])
async def test_a_build_on_its_fallback_thread_whose_caller_is_cancelled_is_closed(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """A build the executor refused at submit, or cancelled while queued, runs on a thread of its
    own. A caller cancelled while that thread builds leaves the build to finish, and what it
    built goes to the abandoned-build close, as a build a worker ran does (BACKLOG #5747)."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    entered, release = threading.Event(), threading.Event()
    handed: list[object] = []
    built = object()

    def build() -> object:
        entered.set()
        release.wait(5)
        return built

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        if fault == "refused":
            raise RuntimeError("can't start new thread")
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    def record(_loop: object, work: Any) -> None:
        handed.append(work.result())

    monkeypatch.setattr(wiring_runner, "_close_abandoned_build", record)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(loop, "run_in_executor", refuse)
        task = asyncio.create_task(wiring_runner._build_off_loop(None, build))
        await asyncio.sleep(0)  # the task reaches its refused submit
    await asyncio.to_thread(entered.wait, 5)
    assert entered.is_set()  # the control: the build began, on a thread, with the loop free
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert task.cancelled()
    release.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not handed:
        await asyncio.sleep(0.01)
    assert handed == [built]


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize("fault", ["refused", "cancelled"])
async def test_a_fallback_thread_whose_start_raised_after_it_began_builds_once(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    fault: str,
    cancel: bool,
) -> None:
    """A thread start can raise after its thread began, at least a ``MemoryError`` while it waits
    for the thread to report in. The fallback thread has then taken the build, so the loop must
    not build it a second time in the same context, and what the thread built still reaches the
    caller, or the abandoned-build close when the caller was cancelled (BACKLOG #5747). Red: on a
    refused submit the loop built it again and the thread's connector was dropped unclosed; on a
    cancelled queue the loop's second run met a running future and logged it CRITICAL."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    entered, release = threading.Event(), threading.Event()
    builds: list[int] = []
    handed: list[object] = []
    started: list[threading.Thread] = []
    built = object()

    def build() -> object:
        builds.append(threading.get_ident())
        if len(builds) == 1:
            entered.set()
            release.wait(5)
        return built

    class StartsThenRaises(threading.Thread):
        def start(self) -> None:
            super().start()
            started.append(self)
            entered.wait(5)  # the thread has taken the build
            raise MemoryError

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        if fault == "refused":
            raise RuntimeError("cannot schedule new futures after shutdown")
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    def record(_loop: object, work: Any) -> None:
        handed.append(work.result())

    monkeypatch.setattr(wiring_runner, "_close_abandoned_build", record)
    with caplog.at_level(logging.WARNING):
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", refuse)
            patch.setattr(wiring_runner, "threading", _ThreadingWith(StartsThenRaises))
            task = asyncio.create_task(wiring_runner._build_off_loop(None, build))
            for _ in range(10):  # the submit, and on a cancelled queue its settle callback
                if started:
                    break
                await asyncio.sleep(0)
        assert started  # the control: the fallback thread began
        if cancel:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            assert task.cancelled()
        release.set()
        if not cancel:
            assert await asyncio.wait_for(task, timeout=5) is built
        await asyncio.to_thread(started[0].join, 5)
        deadline = time.monotonic() + 5
        while cancel and time.monotonic() < deadline and not handed:
            await asyncio.sleep(0.01)
    assert builds == [started[0].ident]  # one build, on the fallback thread
    assert handed == ([built] if cancel else [])
    assert any(
        "so it runs on its own thread, which began although its start raised (MemoryError)"
        in r.getMessage()
        for r in caplog.records
    ), [r.getMessage() for r in caplog.records]
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], caplog.records


@pytest.mark.parametrize("cancel", [False, True])
def test_a_fallback_build_that_finishes_after_its_loop_closed_is_logged_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, cancel: bool
) -> None:
    """A fallback build whose loop closes while it runs can never reach its caller, and nothing
    closes what it built, so it is logged at WARNING once: as undelivered for a caller that was
    not cancelled, and as an abandoned build that may not be closed for one cancelled first,
    with no second WARNING from the fallback thread (BACKLOG #5747). Red: a caller that was not
    cancelled had its connector dropped with no WARNING. The control is that the build began,
    on its thread."""
    from unittest import mock

    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.transports.base import DestinationConnector

    entered, release = threading.Event(), threading.Event()
    built = mock.MagicMock(spec=DestinationConnector)
    threads: list[threading.Thread] = []

    def build() -> object:
        threads.append(threading.current_thread())
        entered.set()
        release.wait(5)
        return built

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        raise RuntimeError("cannot schedule new futures after shutdown")

    loop = asyncio.new_event_loop()
    try:
        monkeypatch.setattr(loop, "run_in_executor", refuse)
        task = loop.create_task(wiring_runner._build_off_loop(None, build))
        loop.run_until_complete(asyncio.sleep(0))  # the task's refused submit
        assert entered.wait(5)  # the control: the build began, off the loop
        if cancel:
            task.cancel()
            loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
            assert task.cancelled()
    finally:
        loop.close()
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        release.set()
        for thread in threads:
            thread.join(5)
    assert [thread.name for thread in threads] == ["connector-build-fallback"]
    messages = [
        r.getMessage()
        for r in caplog.records
        if r.name == wiring_runner.log.name
        and r.levelno == logging.WARNING
        and "MagicMock" in r.getMessage()
    ]
    expected = (
        "a MagicMock built for a cancelled caller may not be closed: its loop is not running"
        if cancel
        else "a MagicMock built on its own thread may not reach its caller or be closed: its "
        "loop is not running"
    )
    assert messages == [expected], messages
    del task  # held until here, so the pending task is not collected while the build runs


@pytest.mark.parametrize("cancel", [False, True])
def test_a_fallback_build_its_caller_took_before_the_loop_closed_is_not_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, cancel: bool
) -> None:
    """A fallback build whose caller took it, or was cancelled and handed it to the abandoned
    build's close, after which the loop closed before the fallback thread read the loop, as at
    the end of ``asyncio.run``, is not logged as one that may not reach its caller (BACKLOG
    #5747). Red: the thread read the loop after delivering the build and logged "may not reach
    its caller" for a build the caller already held (27 of 300 ``asyncio.run`` runs), and, once
    that was fixed, still for a cancelled caller, since it read ``abandoned`` before the loop.
    The window is held open here: the thread's read of the loop waits until the loop has closed.
    The controls are that the caller got the build, or for a cancelled caller that its close
    ran, and that the thread read the loop as closed."""
    from unittest import mock

    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.transports.base import DestinationConnector

    built = mock.MagicMock(spec=DestinationConnector)
    threads: list[threading.Thread] = []
    closed = threading.Event()
    reads: list[bool] = []
    stalling, cancel_queued = threading.Event(), threading.Event()

    def stall() -> None:
        # Holds the loop, so the build's delivery and the cancel below queue up behind it in
        # that order, and the caller is cancelled as it resumes, with the build already set.
        stalling.set()
        assert cancel_queued.wait(5)

    def build() -> object:
        threads.append(threading.current_thread())
        if cancel:
            loop.call_soon_threadsafe(stall)
            assert stalling.wait(5)
        return built

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        raise RuntimeError("cannot schedule new futures after shutdown")

    loop = asyncio.new_event_loop()
    real_is_closed = loop.is_closed
    task: asyncio.Task[object] | None = None

    def is_closed() -> bool:
        # Only the fallback thread's own read after the build is held; asyncio's delivery reads
        # the loop on that thread too, from its own frame.
        if sys._getframe(1).f_code.co_name == "target":
            if cancel:
                assert task is not None
                loop.call_soon_threadsafe(task.cancel)
                cancel_queued.set()
            assert closed.wait(5)
            reads.append(real_is_closed())
            return reads[-1]
        return real_is_closed()

    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        try:
            monkeypatch.setattr(loop, "run_in_executor", refuse)
            monkeypatch.setattr(loop, "is_closed", is_closed)
            task = loop.create_task(wiring_runner._build_off_loop(None, build))
            loop.run_until_complete(asyncio.wait([task], timeout=5))
        finally:
            loop.close()
            closed.set()
        for thread in threads:
            thread.join(5)
    assert task is not None
    if cancel:
        assert task.cancelled()
        built.aclose.assert_called_once()  # the abandoned build's close ran
    else:
        assert task.result() is built
    assert [thread.name for thread in threads] == ["connector-build-fallback"]
    assert reads == [True]
    assert not [r for r in caplog.records if "may not reach its caller" in r.getMessage()], [
        r.getMessage() for r in caplog.records
    ]


def test_a_fallback_build_that_finishes_while_its_loop_is_stopped_is_not_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A fallback build that finishes while its loop is stopped but not closed, as between
    ``asyncio.run``'s last passes, is not logged as one that may not reach its caller: the loop
    runs again, and the caller, cancelled there, takes the build or hands it to the abandoned
    build's close (BACKLOG #5747). Red: the thread logged "may not reach its caller or be closed"
    for a loop that was only stopped. The controls are that the build finished on its thread
    while the loop was stopped, and that the caller took it or its close ran once the loop ran
    again."""
    from unittest import mock

    from messagefoundry.pipeline import wiring_runner
    from messagefoundry.transports.base import DestinationConnector

    built = mock.MagicMock(spec=DestinationConnector)
    threads: list[threading.Thread] = []
    entered, release = threading.Event(), threading.Event()

    def build() -> object:
        threads.append(threading.current_thread())
        entered.set()
        assert release.wait(5)
        return built

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        raise RuntimeError("cannot schedule new futures after shutdown")

    loop = asyncio.new_event_loop()
    with caplog.at_level(logging.WARNING, logger=wiring_runner.log.name):
        try:
            monkeypatch.setattr(loop, "run_in_executor", refuse)
            task = loop.create_task(wiring_runner._build_off_loop(None, build))
            loop.run_until_complete(asyncio.sleep(0))  # the task's refused submit
            assert entered.wait(5)  # the control: the build began, off the loop
            release.set()
            for thread in threads:
                thread.join(5)  # the build finished, with the loop stopped
            assert not loop.is_closed()
            task.cancel()
            loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        finally:
            loop.close()
    assert [thread.name for thread in threads] == ["connector-build-fallback"]
    if task.cancelled():
        built.aclose.assert_called_once()  # the abandoned build's close ran
    else:
        assert task.result() is built  # the delivery ran before the cancel
    assert not [r for r in caplog.records if "may not reach its caller" in r.getMessage()], [
        r.getMessage() for r in caplog.records
    ]


async def test_a_fallback_thread_start_that_raises_a_base_exception_still_builds(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A thread start that raises a BaseException that is not an Exception, before its thread
    began, leaves the build to the loop all the same, so the caller of a build the executor
    cancelled while queued is answered rather than left waiting (BACKLOG #5747). Red: the start
    ran outside the finally that builds it, so the caller waited until its timeout. The fault
    itself goes to the loop's exception handler, which is the control."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    built = object()
    handled: list[BaseException | None] = []

    class Interrupted(BaseException):
        pass

    class Raises(threading.Thread):
        def start(self) -> None:
            raise Interrupted

    def cancelled(_executor: object, _fn: object, *_args: object) -> Any:
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    previous = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: handled.append(ctx.get("exception")))
    try:
        with caplog.at_level(logging.WARNING), pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", cancelled)
            patch.setattr(wiring_runner, "threading", _ThreadingWith(Raises))
            result = await asyncio.wait_for(
                wiring_runner._build_off_loop(None, lambda: built), timeout=5
            )
    finally:
        loop.set_exception_handler(previous)
    assert result is built
    assert [type(exc) for exc in handled] == [Interrupted]
    assert any(
        "never began a connector build, so it runs on the event loop, since its thread start "
        "raised (Interrupted" in r.getMessage()
        for r in caplog.records
    ), [r.getMessage() for r in caplog.records]


@pytest.mark.parametrize("fault", ["refused", "cancelled"])
async def test_a_build_on_the_loop_is_warned_of_before_it_runs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, fault: str
) -> None:
    """A build that runs on the event loop because no thread could start is announced before it
    runs, so a build that stalls or hangs the loop is already explained in the engine log
    (BACKLOG #5747). Red: the WARNING came only once the build was over."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    seen: list[list[str]] = []

    def build() -> object:
        seen.append([r.getMessage() for r in caplog.records])
        return "built"

    def faulty(_executor: object, _fn: object, *_args: object) -> Any:
        if fault == "refused":
            raise RuntimeError("cannot schedule new futures after shutdown")
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    with caplog.at_level(logging.WARNING), pytest.MonkeyPatch.context() as patch:
        patch.setattr(loop, "run_in_executor", faulty)
        patch.setattr(wiring_runner, "_start_build_thread", lambda _run: RuntimeError("no thread"))
        result = await asyncio.wait_for(wiring_runner._build_off_loop(None, build), timeout=5)
    assert result == "built"
    assert len(seen) == 1
    assert any(
        "so it runs on the event loop, since its thread start raised" in m for m in seen[0]
    ), seen


async def test_a_thread_start_that_raises_after_its_thread_began_does_not_claim_no_thread(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A thread start that raises after its thread began, while that thread has not yet taken the
    build, leaves the build to the loop, and the WARNING names the start's fault without saying no
    thread could start, since one did (Lander hold 7252562063). The thread then finds the build
    taken and builds nothing. Red: the WARNING said "since no thread could start"."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    gate = threading.Event()
    started: list[threading.Thread] = []
    builds: list[str] = []

    class BeginsThenRaises(threading.Thread):
        def run(self) -> None:
            gate.wait(5)  # began, but has not claimed the build yet
            super().run()

        def start(self) -> None:
            super().start()
            started.append(self)
            raise MemoryError

    def build() -> object:
        builds.append(threading.current_thread().name)
        return "built"

    def cancelled(_executor: object, _fn: object, *_args: object) -> Any:
        queued: asyncio.Future[None] = loop.create_future()
        queued.cancel()
        return queued

    try:
        with caplog.at_level(logging.WARNING), pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "run_in_executor", cancelled)
            patch.setattr(wiring_runner, "threading", _ThreadingWith(BeginsThenRaises))
            result = await asyncio.wait_for(wiring_runner._build_off_loop(None, build), timeout=5)
    finally:
        gate.set()
    assert started  # the control: a thread began
    await asyncio.to_thread(started[0].join, 5)
    assert result == "built"
    assert builds == [threading.current_thread().name]  # the loop built it, the thread did not
    messages = [r.getMessage() for r in caplog.records]
    assert any(
        "never began a connector build, so it runs on the event loop, since its thread start "
        "raised (MemoryError" in m
        for m in messages
    ), messages
    assert not any("no thread could start" in m for m in messages), messages


async def test_a_refused_build_whose_thread_start_raises_a_base_exception_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On a refused submit, a thread start that raises a BaseException after its thread began
    leaves the caller with that exception while the thread builds, so what the thread builds
    goes to the abandoned-build close rather than being dropped (BACKLOG #5747). Red: nothing
    closed or logged it."""
    from messagefoundry.pipeline import wiring_runner

    loop = asyncio.get_running_loop()
    entered, release = threading.Event(), threading.Event()
    handed: list[object] = []
    started: list[threading.Thread] = []
    builds: list[str] = []
    built = object()

    class Interrupted(BaseException):
        pass

    def build() -> object:
        builds.append(threading.current_thread().name)
        entered.set()
        release.wait(5)
        return built

    class StartsThenRaises(threading.Thread):
        def start(self) -> None:
            super().start()
            started.append(self)
            entered.wait(5)  # the thread has taken the build
            raise Interrupted

    def refuse(_executor: object, _fn: object, *_args: object) -> Any:
        raise RuntimeError("cannot schedule new futures after shutdown")

    def record(_loop: object, work: Any) -> None:
        handed.append(work.result())

    monkeypatch.setattr(wiring_runner, "_close_abandoned_build", record)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(loop, "run_in_executor", refuse)
        patch.setattr(wiring_runner, "threading", _ThreadingWith(StartsThenRaises))
        with pytest.raises(Interrupted):
            await wiring_runner._build_off_loop(None, build)
    assert started  # the control: the thread began
    release.set()
    await asyncio.to_thread(started[0].join, 5)
    assert builds == ["connector-build-fallback"]
    assert handed == [built]


def test_hold_e_an_abandoned_build_that_has_not_started_never_runs() -> None:
    """A caller cancelled while its build still waits in the executor's queue cancels the build,
    so nothing walks a folder or reads a key file for a caller that is gone. Red (Lander hold
    6702318430, item E): the queued build ran to completion and was then closed."""
    from concurrent.futures import ThreadPoolExecutor

    from messagefoundry.pipeline import wiring_runner

    ran: list[bool] = []
    busy, free = threading.Event(), threading.Event()

    def occupy() -> None:
        busy.set()
        free.wait(5)

    def build() -> object:
        ran.append(True)
        return object()

    async def main() -> None:
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        blocker = loop.run_in_executor(None, occupy)
        while not busy.is_set():
            await asyncio.sleep(0.01)
        task = asyncio.create_task(wiring_runner._build_off_loop(None, build))
        await asyncio.sleep(0.05)  # the build is queued behind the busy worker
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()  # the control: the build was queued, and its caller cancelled
        await asyncio.sleep(0.05)
        free.set()
        await blocker

    asyncio.run(main())  # waits for the executor's queue before it returns
    assert ran == []


@pytest.mark.parametrize("worker_alive", [True, False], ids=["in-place", "worker-dead"])
async def test_hold_f2_a_replaced_connector_whose_close_raises_leaves_the_reload_consistent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, db_store: MessageStore, worker_alive: bool
) -> None:
    """A reload rebuild swaps the new connector in, then closes the one it replaced. A close that
    raises leaves the swap standing, as the reload's other outbound reconciles do: the new graph
    and the new connector are live, the old connector is in no mapping, and the reload returns the
    lane whose close failed. Red (engine PR 2815): the close raised into the reload's rollback,
    which put the old graph back while the mapping kept the connector built from the new one.
    Both rebuild sites: a live lane rebuilt in place, and a per-lane lane whose worker is dead."""
    folder = _capath(tmp_path, "0a1b2c3d.0")
    _entry_verdicts(monkeypatch, {"0a1b2c3d.0": False})
    runner = RegistryRunner(
        _db_graph(folder),
        db_store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        claim_mode="pooled" if worker_alive else "per_lane",
    )
    await runner.start()
    stale: database.DatabaseDestination | None = None
    real_close = database.DatabaseDestination.aclose
    try:
        state = cast(Any, runner)
        stale = state._destinations[_OUT]
        if not worker_alive:
            worker = state._workers[_OUT]
            worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await worker

        async def close(self: database.DatabaseDestination) -> None:
            if self is stale:
                raise OSError("synthetic close failure")
            await real_close(self)

        monkeypatch.setattr(database.DatabaseDestination, "aclose", close)
        changed = _db_graph(folder, "INSERT INTO t (b) VALUES (:b)")
        failures = await runner.reload(changed)
        live = state._destinations[_OUT]
        assert runner.registry is changed
        assert live is not stale and isinstance(live, database.DatabaseDestination)
        assert stale not in state._destinations.values()
        assert [name for name, _detail in failures] == [_OUT]
        assert "synthetic close failure" in failures[0][1]
        assert state._failed.get(("outbound", _OUT)) is None
        if not worker_alive:
            assert not state._workers[_OUT].done()  # the rebuild respawned the lane's worker
    finally:
        await runner.stop()
        if stale is not None:
            await real_close(stale)


# --- wave 5: the pre-existing not-found item, and PR 2738 finding 3 ------------------------------


def _not_found(winerror: int | None) -> FileNotFoundError:
    """A ``FileNotFoundError`` as CPython raises it for ``winerror``, or with none (off Windows)."""
    exc = FileNotFoundError(2, "synthetic not found")
    exc.winerror = winerror  # type: ignore[attr-defined]
    return exc


@pytest.mark.parametrize("winerror", [15, 18, 161, 206])
def test_another_not_found_code_on_the_path_is_not_cleared(winerror: int) -> None:
    """Vault BACKLOG #5197, *Pre-existing* item 1. CPython raises these Win32 codes as not found,
    where a name may be there, so the walk stops on them with a cause rather than ending as at a
    missing name. Red on main: each read as the path ending, so the path was cleared."""
    failing: dict[str, OSError] = {r"C:\phi-name": _not_found(winerror)}
    assert _walk(r"C:\phi-name\ca.pem", failing=failing) is None


@pytest.mark.parametrize("winerror", [2, 3, None])
def test_a_missing_name_code_on_the_path_still_ends_the_walk(winerror: int | None) -> None:
    """Control: 2 and 3, the only codes measured on Windows 11 for a missing name, and ENOENT off
    Windows, still end the walk as local text. Green before and after."""
    failing: dict[str, OSError] = {r"C:\phi-name": _not_found(winerror)}
    assert _walk(r"C:\phi-name\ca.pem", failing=failing) is False


def test_a_path_through_a_file_still_ends_the_walk() -> None:
    """Control: ``NotADirectoryError`` still ends the walk, whatever its code."""
    failing: dict[str, OSError] = {r"C:\phi-name": NotADirectoryError(20, "synthetic")}
    assert _walk(r"C:\phi-name\ca.pem", failing=failing) is False


@pytest.mark.parametrize(
    ("winerror", "no_file"),
    [(2, True), (3, True), (None, True), (53, False), (161, False), (206, False)],
)
def test_a_driver_file_read_reads_only_a_missing_name_as_no_file(
    winerror: int | None, no_file: bool
) -> None:
    """Vault BACKLOG #5197, *Pre-existing* item 1, at the read (``_names_no_file``). Red on main:
    161 and 206 read as no file, so a file there was left to the driver unchecked."""
    assert database._names_no_file(_not_found(winerror)) is no_file


def _walk_not_cleared(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every walk logs one synthetic not-cleared cause and answers ``None``, as on Windows."""

    def verdict(path: str, **_inputs: object) -> bool | None:
        database._not_cleared("synthetic cause", path)
        return None

    monkeypatch.setattr(database, "_WALKS_BEYOND_SPELLING", True)
    monkeypatch.setattr(database, "_windows_path_verdict", verdict)


def test_finding_3_the_not_cleared_warning_names_the_connection_and_keyword(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Engine PR 2738 finding 3: the WARNING named neither, so an operator with several connections
    could not tell which setting it was about. Red on main: no connection name in the line."""
    _walk_not_cleared(monkeypatch)
    caplog.set_level(logging.DEBUG, logger=database.logger.name)
    with pytest.raises(ValueError, match="'sslca'"):
        database._build_odbc_dsn(_generic(SSLCA=r"C:\phi-name\ca.pem"), connection=_OUT)
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(_OUT in m and "odbc_params sslca" in m and "synthetic cause" in m for m in warned)
    assert all("phi-name" not in m for m in warned)  # the path stays at DEBUG


def test_finding_3_the_lane_check_warning_names_the_connection_and_keyword(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The same at the lane check, in its refusal's own words."""
    _walk_not_cleared(monkeypatch)
    caplog.set_level(logging.WARNING, logger=database.logger.name)
    with pytest.raises(ValueError, match="sslkey"):
        ta.lane_anchor_spec("outbound", _OUT, _generic(SSLKEY=r"C:\phi-name\client.key"))
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(f"'{_OUT}' odbc_params sslkey" in m for m in warned)


def test_finding_3_a_walk_outside_a_judgement_names_no_setting(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Control: outside a judgement the line is as before, and a judgement's name does not leak
    into a later walk."""
    _walk_not_cleared(monkeypatch)
    caplog.set_level(logging.WARNING, logger=database.logger.name)
    with database.judging_file_keyword("connection 'X'; odbc_params sslca"):
        pass
    assert database.names_another_host(r"C:\phi-name\ca.pem")
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert warned == [
        "DATABASE file keyword path not cleared: synthetic cause (the path, if any, is logged at "
        "DEBUG)"
    ]
