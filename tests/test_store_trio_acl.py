# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The SQLite store trio's DACL in a hardened data directory (ADR 0183 Wave 0b, ADR 0163).

ADR 0183 Wave 0 measured, on hosted windows-2022 and windows-2025 (CI run 36026471545), that the old
re-secure made whichever identity opened a fresh store first its ONLY principal: the operator running
``provision-admin`` locked the NSSM service account out, and the service locked the operator out. The
fix: when the store's directory is HARDENED the way install-service.ps1 leaves it, every open writes
the same explicit, protected DACL -- SYSTEM, Administrators, and the directory's one run-as account --
whoever opens. Anywhere else the owner-only rewrite is unchanged.

Three tiers, each saying what it can and cannot show:

* The SDDL decisions run on every platform, as does the wiring into ``open``. They are pure except
  for a user run-as, whose type the real ``LookupAccountSidW`` decides; those tests install a
  stand-in for ``_lookup_sid_type``.
* The Windows tests drive the real ``icacls`` on real files and skip off Windows, because the
  mechanism is a Windows DACL. A non-elevated user cannot make BUILTIN\\Administrators a directory's
  owner, so those tests pass the grant set directly to the file step and test directory DETECTION on
  the refusing side (a user-owned directory, a junction). They read results back as SDDL through
  ``_read_dacl_sddl``, which needs only READ_CONTROL: once a file carries no entry for its
  non-elevated owner, ``icacls`` itself is refused (measured: exit 5). A separate test checks that
  reader against ``icacls /save`` where both can read.
* One test needs an ELEVATED token: it opens a store end to end in an installer-shaped directory. It
  skips when not elevated. The hosted ``windows-service-smoke`` store-access arms run the same flow
  under the real NSSM service account.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

import messagefoundry.store.store as store_mod
from tests._win_acl import my_sids

_windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="the store trio's DACL is a Windows mechanism (icacls)"
)

#: NT SERVICE\TrustedInstaller: a per-service virtual-account SID present on every Windows host, used
#: as the stand-in for NT SERVICE\MessageFoundry, which exists only once the service is installed.
_TI = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_OTHER_SERVICE = "S-1-5-80-1-2-3-4-5"
_SY, _BA = "S-1-5-18", "S-1-5-32-544"
#: A local user and a gMSA as -ServiceAccount names them: machine- and domain-relative SIDs, RID
#: 1000 or more. Synthetic; neither exists on any host.
_LOCAL_USER = "S-1-5-21-111-222-333-1001"
_GMSA = "S-1-5-21-9-9-9-4455"


def _installer_dir_for(run_as: str, *, owner: str = "BA") -> str:
    """The data directory install-service.ps1 writes for ``run_as``: owned by ``owner``, protected,
    SYSTEM and Administrators full control, the run-as account Modify, inherited by files and
    folders."""
    return f"O:{owner}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{run_as})"


#: The default install's data directory: the run-as is the per-service virtual account.
_INSTALLER_DIR = _installer_dir_for(_TI)


# --- the decisions, on every platform -------------------------------------------------------------


def _grants(sddl: str) -> tuple[str, ...] | None:
    dacl = store_mod._parse_sddl_dacl(sddl)
    return None if dacl is None else store_mod._hardening_verdict(dacl)[0]


def test_the_installers_data_directory_is_hardened() -> None:
    assert _grants(_INSTALLER_DIR) == (_SY, _BA, _TI)


def test_a_localsystem_install_grants_system_and_administrators_only() -> None:
    # -AllowLocalSystem: the directory names no service account, so the trio names none either.
    assert _grants("O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") == (_SY, _BA)


@pytest.mark.parametrize(
    ("label", "sddl"),
    [
        (
            "inheritance still on",
            f"O:BAD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{_TI})",
        ),
        ("BUILTIN\\Users by alias", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"),
        ("BUILTIN\\Users by SID", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;S-1-5-32-545)"),
        ("Everyone", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;WD)"),
        ("Authenticated Users", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FR;;;AU)"),
        (
            "NT SERVICE\\ALL SERVICES",
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-80-0)",
        ),
        (
            "a second service account",
            f"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{_TI})"
            f"(A;OICI;0x1301bf;;;{_OTHER_SERVICE})",
        ),
        (
            "a user-shaped account holding full control, Administrators left out",
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
        ),
        ("CREATOR OWNER", "O:BAD:P(A;OICI;FA;;;SY)(A;OICIIO;FA;;;CO)"),
        ("OWNER RIGHTS", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)"),
        ("owned by a standard user", "O:S-1-5-21-1-2-3-1001D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        (
            "owned by an unnamed service",
            f"O:{_OTHER_SERVICE}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{_TI})",
        ),
        ("no owner read", "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        ("deny entries only", "O:BAD:P(D;OICI;FA;;;WD)"),
        ("a callback ACE", "O:BAD:P(A;OICI;FA;;;SY)(XA;OICI;FA;;;WD;(@User.x == 1))"),
        ("a null DACL", "O:BAD:NO_ACCESS_CONTROL"),
        ("an empty DACL", "O:BAD:P"),
        ("no DACL section", "O:BAG:SY"),
        ("garbage", "not an sddl string"),
        # C1, from the adversarial pass: right principals, wrong rights or inheritance. Each would
        # otherwise have the trio written with FA/Modify the directory never granted.
        (
            "Administrators read-only, service read-only on containers only",
            f"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)(A;CI;FR;;;{_TI})",
        ),
        (
            "Administrators container-inherit-only",
            f"O:BAD:PAI(A;OICI;FA;;;SY)(A;CIIO;FA;;;BA)(A;OICI;0x1301bf;;;{_TI})",
        ),
        (
            "a deny entry in the installer's own shape",
            _INSTALLER_DIR + f"(D;OICI;0x1301bf;;;{_TI})",
        ),
        (
            "Administrators read-only, installer inheritance",
            f"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)(A;OICI;0x1301bf;;;{_TI})",
        ),
        (
            "the service holding full control",
            f"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{_TI})",
        ),
        (
            "Administrators left out",
            f"O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{_TI})",
        ),
        (
            "LocalSystem install granting a different service read-only",
            "O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;S-1-5-80-9-9-9-9-9)",
        ),
    ],
)
def test_a_directory_that_admits_anyone_else_is_not_hardened(
    monkeypatch: pytest.MonkeyPatch, label: str, sddl: str
) -> None:
    # Each row admits (or may admit) a principal beyond SYSTEM, Administrators and one run-as
    # account (a per-service virtual account, or one resolved user account), grants a principal
    # outside the installer's shape, lets an outsider rewrite the directory, or cannot be read with
    # confidence. Every one must fall back to the owner-only rewrite, and is refused before any
    # account lookup, which the stand-in records.
    lookup = _install_lookup(monkeypatch, _Lookup(default=1))
    assert _grants(sddl) is None, label
    assert lookup.asked == [], label


def test_a_directory_with_a_deny_entry_is_not_hardened() -> None:
    # The trio's DACL does not carry the directory's denies over, so a store derived from a directory
    # that denies somebody would be WIDER than the directory. Refusing is the only honest option.
    assert _grants(_INSTALLER_DIR + "(D;OICI;FA;;;BG)") is None


# --- one named run-as user account (BACKLOG #3760, #2234; owner ruling 2026-11-05) ---------------


class _Lookup:
    """A stand-in for ``LookupAccountSidW``: answers from ``types`` (a missing SID is a failed
    lookup) and records every SID it was asked about."""

    def __init__(
        self, types: dict[str, int | None] | None = None, *, default: int | None = None
    ) -> None:
        self.types = types or {}
        self.default = default
        self.asked: list[str] = []

    def __call__(self, sid: str) -> tuple[int | None, int]:
        self.asked.append(sid)
        kind = self.types.get(sid, self.default)
        return kind, 0 if kind is not None else 1332  # ERROR_NONE_MAPPED


def _install_lookup(monkeypatch: pytest.MonkeyPatch, lookup: _Lookup) -> _Lookup:
    monkeypatch.setattr(store_mod, "_lookup_sid_type", lookup)
    return lookup


@pytest.mark.parametrize("run_as", [_LOCAL_USER, _GMSA], ids=["a local user", "a gMSA"])
@pytest.mark.parametrize("owner", ["BA", "SY"])
def test_a_named_run_as_that_resolves_to_a_user_account_is_hardened(
    monkeypatch: pytest.MonkeyPatch, run_as: str, owner: str
) -> None:
    # The -ServiceAccount install: the installer's own shape with a named account in place of the
    # virtual one. RED before the ruling: refused, so the store fell back owner-only and the service
    # and the provisioning operator locked each other out.
    lookup = _install_lookup(monkeypatch, _Lookup({run_as: store_mod._SID_TYPE_USER}))
    assert _grants(_installer_dir_for(run_as, owner=owner)) == (_SY, _BA, run_as)
    assert lookup.asked == [run_as], "the one candidate is resolved, exactly once"


@pytest.mark.parametrize("run_as", [_LOCAL_USER, _GMSA], ids=["a local user", "a gMSA"])
def test_a_named_run_as_may_not_own_the_directory(
    monkeypatch: pytest.MonkeyPatch, run_as: str
) -> None:
    # Any standard user can own a directory she made and grant herself the installer's shape; the
    # installer makes Administrators the owner. So a user owner is refused, before any lookup, while
    # a virtual account (which no user can be) may still own its directory.
    lookup = _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    dacl = store_mod._parse_sddl_dacl(_installer_dir_for(run_as, owner=run_as))
    assert dacl is not None
    assert store_mod._hardening_refusal(dacl) == (
        f"it is owned by {run_as}, which keeps WRITE_DAC over it"
    )
    assert lookup.asked == []
    assert _grants(_installer_dir_for(_TI, owner=_TI)) == (_SY, _BA, _TI)


@pytest.mark.parametrize("run_as", [_LOCAL_USER, _GMSA], ids=["a local user", "a gMSA"])
def test_a_virtual_account_owner_is_refused_beside_a_named_run_as(
    monkeypatch: pytest.MonkeyPatch, run_as: str
) -> None:
    # BACKLOG #3760 added item 9: a virtual account may own its directory only as the run-as the
    # directory grants. Here the directory grants a named user and is owned by a virtual account it
    # does not grant, so the owner keeps WRITE_DAC over a store it cannot open: refused, before any
    # lookup.
    lookup = _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    dacl = store_mod._parse_sddl_dacl(_installer_dir_for(run_as, owner=_TI))
    assert dacl is not None
    assert store_mod._hardening_refusal(dacl) == (
        f"it is owned by {_TI}, which keeps WRITE_DAC over it"
    )
    assert lookup.asked == []


@pytest.mark.parametrize(
    ("label", "kind"),
    [
        ("the lookup fails", None),
        ("a domain group (SidTypeGroup)", 2),
        ("a local group (SidTypeAlias)", 4),
        ("a well-known group (SidTypeWellKnownGroup)", 5),
        ("a deleted account (SidTypeDeletedAccount)", 6),
        ("an unknown type (SidTypeUnknown)", 8),
        ("a computer (SidTypeComputer)", 9),
    ],
)
def test_a_named_run_as_that_is_not_a_resolved_user_account_is_refused(
    monkeypatch: pytest.MonkeyPatch, label: str, kind: int | None
) -> None:
    # A group with an assigned RID has exactly a user's shape. Granted Modify by hand, it would widen
    # the store to every member, so only SidTypeUser is admitted and everything else falls back.
    lookup = _install_lookup(monkeypatch, _Lookup({_GMSA: kind}))
    dacl = store_mod._parse_sddl_dacl(_installer_dir_for(_GMSA))
    assert dacl is not None
    reason = store_mod._hardening_refusal(dacl)
    assert reason is not None and _GMSA in reason, label
    assert ("could not resolve" in reason) if kind is None else (f"SID type {kind}" in reason)
    assert lookup.asked == [_GMSA], label


@pytest.mark.parametrize(
    "sid",
    [
        "S-1-5-21-111-222-333-500",  # the built-in Administrator
        "S-1-5-21-111-222-333-501",  # Guest
        "S-1-5-21-111-222-333-502",  # krbtgt
        "S-1-5-21-111-222-333-503",  # DefaultAccount
        "S-1-5-21-111-222-333-513",  # Domain Users
        "S-1-5-21-111-222-333-999",  # the last RID below the first assigned one
    ],
)
def test_a_built_in_rid_is_refused_without_a_lookup(
    monkeypatch: pytest.MonkeyPatch, sid: str
) -> None:
    # Even where the host would call it a user (500, 501 are SidTypeUser), a RID below 1000 is a
    # built-in account or group, refused on its shape before anything leaves the process.
    lookup = _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    assert _grants(_installer_dir_for(sid)) is None, sid
    assert lookup.asked == [], sid


@pytest.mark.parametrize(
    "sid",
    [
        "S-1-5-21-111-222-1001",  # one domain sub-authority short
        "S-1-5-21-111-222-333-444-1001",  # one too many
        "S-1-12-1-111-222-333-1001",  # an Entra ID account: not a machine or domain RID
        "S-1-5-21-111-222-333-١٠٠١",  # 1001 in Arabic-Indic digits
        "S-1-5-32-545",  # BUILTIN\Users, by SID
        "S-1-5-80-0",  # NT SERVICE\ALL SERVICES
        "NS",  # NetworkService, by alias
        "LA",  # the built-in Administrator, by alias
        "DU",  # Domain Users, by alias
    ],
)
def test_a_sid_of_no_account_shape_is_refused_without_a_lookup(
    monkeypatch: pytest.MonkeyPatch, sid: str
) -> None:
    lookup = _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    assert _grants(_installer_dir_for(sid)) is None, sid
    assert lookup.asked == [], sid


@pytest.mark.parametrize(
    ("label", "extra"),
    [
        ("two users", (_LOCAL_USER, _GMSA)),
        ("a user beside the service account", (_TI, _LOCAL_USER)),
        ("the service account beside a user", (_LOCAL_USER, _TI)),
    ],
)
def test_a_second_run_as_principal_is_refused(
    monkeypatch: pytest.MonkeyPatch, label: str, extra: tuple[str, str]
) -> None:
    # The ruling admits exactly ONE principal beyond SYSTEM and Administrators, of either kind. The
    # refusal comes before the lookup, so a directory refused anyway never reaches a domain controller.
    lookup = _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    aces = "".join(f"(A;OICI;0x1301bf;;;{sid})" for sid in extra)
    sddl = f"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){aces}"
    dacl = store_mod._parse_sddl_dacl(sddl)
    assert dacl is not None
    assert store_mod._hardening_refusal(dacl) == (
        f"it grants more than one service or user account ({', '.join(sorted(extra))})"
    )
    assert lookup.asked == [], label


@pytest.mark.parametrize(
    ("label", "sddl"),
    [
        ("inheritance still on", _installer_dir_for(_LOCAL_USER).replace("D:PAI", "D:AI")),
        (
            "a deny entry for the user",
            _installer_dir_for(_LOCAL_USER) + f"(D;OICI;FA;;;{_LOCAL_USER})",
        ),
        ("a deny entry for Guests", _installer_dir_for(_LOCAL_USER) + "(D;OICI;FA;;;BG)"),
        (
            "the user holding full control",
            _installer_dir_for(_LOCAL_USER).replace("0x1301bf", "FA"),
        ),
        ("the user read-only", _installer_dir_for(_LOCAL_USER).replace("0x1301bf", "FR")),
        ("the user container-only", _installer_dir_for(_LOCAL_USER).replace(";OICI;0x", ";CI;0x")),
        ("Administrators left out", f"O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{_LOCAL_USER})"),
        ("owned by another user", _installer_dir_for(_LOCAL_USER, owner=_GMSA)),
        ("owned by the RID-500 user", _installer_dir_for(_LOCAL_USER, owner="LA")),
        ("no owner read", _installer_dir_for(_LOCAL_USER).removeprefix("O:BA")),
        ("OWNER RIGHTS beside the user", _installer_dir_for(_LOCAL_USER) + "(A;OICI;FA;;;OW)"),
    ],
)
def test_every_existing_refusal_holds_for_a_resolved_user(
    monkeypatch: pytest.MonkeyPatch, label: str, sddl: str
) -> None:
    # The widening is of WHO the one run-as may be, nothing else: every shape the virtual account is
    # refused in is refused for a user the host resolves too.
    _install_lookup(monkeypatch, _Lookup(default=store_mod._SID_TYPE_USER))
    assert _grants(sddl) is None, label


def test_a_resolved_named_run_as_directory_is_shared_quietly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Through _store_dir_grants, as open and restore call it: the grants, no warning, and the lookup
    # made once, not again when the grants are built.
    monkeypatch.setattr(store_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(store_mod, "_reaches_through_a_link", lambda _p: False)
    monkeypatch.setattr(store_mod, "_read_dacl_sddl", lambda _p, **_kw: _installer_dir_for(_GMSA))
    lookup = _install_lookup(monkeypatch, _Lookup({_GMSA: store_mod._SID_TYPE_USER}))
    with caplog.at_level("WARNING", logger=store_mod.log.name):
        assert store_mod._store_dir_grants(tmp_path) == (_SY, _BA, _GMSA)
    assert not caplog.records, [r.getMessage() for r in caplog.records]
    assert lookup.asked == [_GMSA]


@pytest.mark.parametrize(("label", "kind"), [("a group", 2), ("an unresolvable account", None)])
def test_a_refused_named_run_as_is_warned_about_by_name_and_reason(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    label: str,
    kind: int | None,
) -> None:
    # A group with an assigned RID, the SID type refusal, through _store_dir_grants: the fallback
    # must be NAMED, with the account and why, and point at the rule that refused it.
    monkeypatch.setattr(store_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(store_mod, "_reaches_through_a_link", lambda _p: False)
    monkeypatch.setattr(store_mod, "_read_dacl_sddl", lambda _p, **_kw: _installer_dir_for(_GMSA))
    _install_lookup(monkeypatch, _Lookup({_GMSA: kind}))
    with caplog.at_level("WARNING", logger=store_mod.log.name):
        assert store_mod._store_dir_grants(tmp_path) is None, label
    [message] = [r.getMessage() for r in caplog.records]
    assert _GMSA in message and "2026-11-05" in message, message
    assert ("SID type 2" in message) if kind == 2 else ("could not resolve" in message), message


def test_a_refused_locked_directory_is_logged_and_an_ordinary_one_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # The fallback brings back the Wave 0 lockout, whose only other symptom is "unable to open
    # database file", so a directory someone locked down that still fails must be NAMED, with why.
    # An ordinary inheriting directory (a checkout, a temp directory) must stay quiet.
    monkeypatch.setattr(store_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(store_mod, "_reaches_through_a_link", lambda _p: False)
    # Pinned, so the named-account rows read the same on every platform: no SID resolves.
    monkeypatch.setattr(store_mod, "_lookup_sid_type", lambda _sid: (None, 1332))
    installer = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    service = f"(A;OICI;0x1301bf;;;{_TI})"
    user = "S-1-5-21-1-2-3-1001"
    # WARN: locked down (inheritance off) and refused, for any reason -- the Wave 0 lockout returns.
    for label, loud in (
        ("owned by a user", f"O:{user}{installer}{service}"),
        ("owned by the RID-500 user", f"O:LA{installer}{service}"),
        ("Administrators removed", f"O:BAD:PAI(A;OICI;FA;;;SY){service}"),
        ("a second service", f"O:BA{installer}{service}(A;OICI;0x1301bf;;;{_OTHER_SERVICE})"),
        ("a wrong right", f"O:BA{installer}(A;OICI;FA;;;{_TI})"),
        ("a wrong inheritance", f"O:BA{installer}(A;CI;0x1301bf;;;{_TI})"),
        ("a deny for the service", f"O:BA{installer}{service}(D;OICI;FA;;;{_TI})"),
        ("a deny for Guests", f"O:BA{installer}{service}(D;OICI;FA;;;BG)"),
        # A gMSA run-as is admitted once it resolves to a user account (the test after this one);
        # one this host cannot resolve is still refused, and loudly.
        ("an unresolvable gMSA run-as", f"O:BA{installer}(A;OICI;0x1301bf;;;{_GMSA})"),
        ("a built-in group run-as", f"O:BA{installer}(A;OICI;0x1301bf;;;S-1-5-21-9-9-9-513)"),
        ("a NetworkService run-as", f"O:BA{installer}(A;OICI;0x1301bf;;;NS)"),
        ("CREATOR OWNER left over", f"O:{user}{installer}(A;OICIIO;GA;;;CO){service}"),
    ):
        caplog.clear()
        monkeypatch.setattr(store_mod, "_read_dacl_sddl", lambda _p, _s=loud, **_kw: _s)
        with caplog.at_level("WARNING", logger=store_mod.log.name):
            assert store_mod._store_dir_grants(tmp_path) is None, label
        assert any(str(tmp_path) in r.getMessage() for r in caplog.records), label
    # QUIET: an inheriting developer directory, and CPython's temp-directory DACL (see the ADR 0163
    # note of 2026-09-24 for why that one is exempt).
    for label, quiet in (
        (
            "an inheriting directory",
            "O:S-1-5-21-1-2-3-1001D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;S-1-5-21-1-2-3-1001)",
        ),
        (
            "a Python temp directory",
            "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
        ),
    ):
        caplog.clear()
        monkeypatch.setattr(store_mod, "_read_dacl_sddl", lambda _p, _s=quiet, **_kw: _s)
        with caplog.at_level("WARNING", logger=store_mod.log.name):
            assert store_mod._store_dir_grants(tmp_path) is None
        assert not caplog.records, (label, [r.getMessage() for r in caplog.records])


@_windows_only
def test_a_real_python_temp_directory_is_not_warned_about(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # The same, on the real directory pytest hands out, read through the real reader: the shape that
    # made tests/test_startup_attestation.py red on both hosted Windows legs. Its premise is checked
    # first, so the test cannot pass because tmp_path simply inherits.
    premise = store_mod._parse_sddl_dacl(store_mod._read_dacl_sddl(tmp_path, owner=True) or "")
    if premise is None or not premise.protected:
        pytest.skip(f"this tmp_path is not CPython's protected temp-directory DACL: {premise}")
    assert any(sid == "OW" for _t, _f, _r, sid in premise.aces), premise
    with caplog.at_level("WARNING", logger=store_mod.log.name):
        assert store_mod._store_dir_grants(tmp_path) is None
    assert not caplog.records, [r.getMessage() for r in caplog.records]


def test_the_installer_makes_administrators_the_data_directory_owner() -> None:
    # The rule requires an owner of SYSTEM, Administrators or a per-service virtual run-as account
    # (a named user run-as never qualifies), and the installer is what must produce it. Static:
    # this suite cannot run an elevated install; the hosted store-access arms run the real one. The
    # call must follow the DACL lockdown of the same directory.
    script = (
        Path(__file__).resolve().parents[1] / "scripts" / "service" / "install-service.ps1"
    ).read_text(encoding="utf-8")
    # The function alone, up to the next one, and the call itself: a remedy string that names
    # /setowner elsewhere must not stand in for it.
    start = script.index("function Set-DataDirOwner")
    body = script[start : script.index("\nfunction ", start + 1)]
    assert re.search(r'^\s*&\s*icacls\s+\$Path\s+/setowner\s+"\*S-1-5-32-544"', body, re.M), body
    lock = script.index("Set-SecureDataDirAcl -Path $DataDir")
    own = script.index("Set-DataDirOwner -Path $DataDir")
    assert own > lock, "Set-DataDirOwner must run after the data directory's DACL lockdown"


def test_an_exact_trio_dacl_is_recognised_and_nothing_else_is() -> None:
    grants = (_SY, _BA, _TI)
    exact = store_mod._parse_sddl_dacl(f"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{_TI})")
    inheriting = store_mod._parse_sddl_dacl(f"D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{_TI})")
    extra = store_mod._parse_sddl_dacl(f"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{_TI})(A;;FR;;;BU)")
    missing = store_mod._parse_sddl_dacl("D:PAI(A;;FA;;;SY)(A;;FA;;;BA)")
    # A stale entry marked inherited, as a file moved in from a broad directory keeps (measured).
    stale = store_mod._parse_sddl_dacl(f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;ID;FR;;;{_TI})")
    assert exact is not None and not store_mod._trio_dacl_is_exact(exact, grants), "owner unread"
    owned = store_mod._parse_sddl_dacl(f"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{_TI})")
    assert owned is not None and store_mod._trio_dacl_is_exact(owned, grants)
    # An owner outside the set keeps WRITE_DAC and could re-grant itself read (measured).
    user_owned = store_mod._parse_sddl_dacl(
        f"O:S-1-5-21-1-2-3-1001D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{_TI})"
    )
    assert user_owned is not None and not store_mod._trio_dacl_is_exact(user_owned, grants)
    # An explicit entry carrying inheritance flags is not the flag-less entry the trio writes.
    flagged = store_mod._parse_sddl_dacl(
        f"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1301bf;;;{_TI})"
    )
    assert flagged is not None and not store_mod._trio_dacl_is_exact(flagged, grants)
    # C1: a broadened right is rewritten, not accepted as exact.
    broadened = store_mod._parse_sddl_dacl(f"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{_TI})")
    assert broadened is not None and not store_mod._trio_dacl_is_exact(broadened, grants)
    for label, dacl in (
        ("inheriting", inheriting),
        ("extra", extra),
        ("missing", missing),
        ("stale", stale),
    ):
        assert dacl is not None and not store_mod._trio_dacl_is_exact(dacl, grants), label


def test_without_hardened_grants_the_store_file_gets_the_owner_only_restriction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[Path] = []
    monkeypatch.setattr(store_mod, "_secure_file", lambda path, **_kw: seen.append(path))
    target = tmp_path / "s.db"
    store_mod._secure_store_file(target, dir_grants=None)
    monkeypatch.setattr(store_mod, "_is_windows", lambda: False)
    store_mod._secure_store_file(target, dir_grants=(_SY,))
    assert seen == [target, target]


def test_an_exact_store_file_is_left_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The service account holds Modify, not WRITE_DAC, so a second opener that rewrote an already
    # exact DACL would fail and warn on every start. It must not try. Seams only, so it runs anywhere.
    exact = f"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;{_TI})"
    writes: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(store_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(store_mod, "_reaches_through_a_link", lambda _p: False)
    monkeypatch.setattr(store_mod, "_read_dacl_sddl", lambda _p, **_kw: exact)
    monkeypatch.setattr(store_mod, "_write_trio_dacl", lambda *a, **kw: writes.append((a, kw)))
    store_mod._secure_store_file(tmp_path / "s.db", dir_grants=(_SY, _BA, _TI))
    assert writes == [], writes
    # CONTROL: the same file owned by a user is rewritten, with Administrators named as the owner.
    monkeypatch.setattr(
        store_mod,
        "_read_dacl_sddl",
        lambda _p, **_kw: exact.replace("O:BA", "O:S-1-5-21-1-2-3-1001"),
    )
    store_mod._secure_store_file(tmp_path / "s.db", dir_grants=(_SY, _BA, _TI))
    assert len(writes) == 1 and writes[0][1] == {"owner": "BA"}, writes


def test_restore_applies_the_hardened_rule_to_the_restored_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A restored store published owner-only would lock the service out of the store it is about to
    # open. RED before the fix: _place_restored_store called _secure_file directly.
    from messagefoundry.pipeline import dr_backup

    src = tmp_path / "staged.db"
    src.write_bytes(b"x")
    dest = tmp_path / "restored" / "msg.db"
    dest.parent.mkdir()
    secured: list[tuple[Path, object]] = []
    monkeypatch.setattr(store_mod, "_store_dir_grants", lambda directory: (_SY, str(directory)))
    monkeypatch.setattr(
        store_mod,
        "_secure_store_file",
        lambda path, *, dir_grants: secured.append((path, dir_grants)),
    )
    dr_backup._place_restored_store(src, dest)
    assert secured == [(dest, (_SY, str(dest.parent)))], secured


async def test_open_applies_the_hardened_rule_to_the_store_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The wiring, on every platform and without elevation: open must ask about the store's OWN
    # directory and pass that answer to every trio file it secures. RED before the fix: open called
    # _secure_file_async directly, so neither seam was consulted.
    asked: list[Path] = []
    secured: list[tuple[str, object]] = []

    def _grants_for(directory: Path) -> tuple[str, ...]:
        asked.append(directory)
        return (_SY,)

    monkeypatch.setattr(store_mod, "_store_dir_grants", _grants_for)
    monkeypatch.setattr(
        store_mod,
        "_secure_store_file",
        lambda path, *, dir_grants: secured.append((path.name, dir_grants)),
    )
    store = await store_mod.MessageStore.open(tmp_path / "wired.db")
    await store.close()
    assert asked == [tmp_path]
    assert ("wired.db", (_SY,)) in secured, secured


# --- the real mechanism, on Windows ---------------------------------------------------------------


def _run(argv: list[str]) -> str:
    result = subprocess.run(argv, check=False, capture_output=True, text=True)  # noqa: S603
    assert result.returncode == 0, (
        f"{argv} exited {result.returncode}: {result.stderr or result.stdout}"
    )
    return result.stdout


def _icacls() -> str:
    from messagefoundry.service_status import _system_exe

    return _system_exe("icacls.exe")


def _my_sid() -> str:
    from messagefoundry.service_status import _system_exe

    line = _run([_system_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"]).strip()
    return line.rsplit(",", 1)[1].strip().strip('"')


def _sddl_of(path: Path, scratch: Path) -> str:
    """The DACL of ``path`` as SDDL, read by ``icacls /save``: independent of the ctypes reader, and
    language-independent. It needs more than READ_CONTROL, so it works only where the caller has an
    explicit or group grant on the file."""
    out = scratch / f"acl-{path.name}.txt"
    _run([_icacls(), str(path), "/save", str(out)])
    text = out.read_bytes().decode("utf-16-le").lstrip("\ufeff")
    return [line for line in text.splitlines() if line.strip()][1]


def _read_back(path: Path) -> store_mod._SddlDacl:
    sddl = store_mod._read_dacl_sddl(path, owner=True)
    assert sddl is not None, f"the owner could not read the DACL of {path} back"
    dacl = store_mod._parse_sddl_dacl(sddl)
    assert dacl is not None, sddl
    return dacl


def _my_sids() -> set[str]:
    """The current user as SDDL may spell it; :func:`tests._win_acl.my_sids` lists the spellings."""
    return my_sids(_my_sid())


def _build_dir_dacl(directory: Path, *grants: str, owner_ba: bool = False) -> None:
    """Give ``directory`` exactly ``grants`` and nothing else, EXPLICITLY, instead of trusting what it
    inherits from the runner's temp directory. Python 3.13+ ``mkdtemp`` writes SYSTEM, Administrators
    and OWNER RIGHTS entries there (measured), and CI run 36039014999 showed they can survive onto a
    file as explicit entries. So: remove inherited entries, grant, drop any explicit OWNER RIGHTS or
    CREATOR OWNER, and optionally set the owner to Administrators (elevated only)."""
    _run([_icacls(), str(directory), "/inheritance:r", "/grant:r", *grants])
    _run([_icacls(), str(directory), "/remove:g", "*S-1-3-4", "*S-1-3-0"])
    if owner_ba:
        _run([_icacls(), str(directory), "/setowner", "*S-1-5-32-544"])


def _harden(directory: Path, *, owner_ba: bool = False) -> None:
    """Lock ``directory`` exactly the way install-service.ps1's Set-SecureDataDirAcl does, then verify
    the fixture produced that shape, so a fixture that did not is reported as one rather than as a
    product failure."""
    _build_dir_dacl(
        directory,
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        f"*{_TI}:(OI)(CI)M",
        owner_ba=owner_ba,
    )
    dacl = store_mod._parse_sddl_dacl(store_mod._read_dacl_sddl(directory, owner=True) or "")
    assert dacl is not None and dacl.protected, f"fixture: {directory} is not protected: {dacl}"
    shape = {
        (t, frozenset(f[i : i + 2] for i in range(0, len(f), 2)), r, s) for t, f, r, s in dacl.aces
    }
    oici = frozenset({"OI", "CI"})
    assert shape == {
        ("A", oici, "FA", _SY),
        ("A", oici, "FA", _BA),
        ("A", oici, "0X1301BF", _TI),
    }, f"fixture: {directory} is not the installer's shape: {dacl}"
    if owner_ba:
        assert dacl.owner == _BA, f"fixture: {directory} is not owned by Administrators: {dacl}"


def _release(directory: Path, sid: str) -> None:
    # Hand the tree back to the test user so pytest can clean it up; the owner keeps WRITE_DAC.
    result = subprocess.run(  # noqa: S603
        [_icacls(), str(directory), "/grant", f"*{sid}:(OI)(CI)F", "/T", "/C"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"cleanup could not restore access to {directory}: {result.stdout}"
    )


@_windows_only
def test_a_store_file_gets_exactly_the_hardened_principals(tmp_path: Path) -> None:
    """The file step, without elevation. The file starts the way the old re-secure left it (its opener
    alone) plus a stale explicit BUILTIN\\Users read, as a moved-in or restored file can carry. It must
    end protected, naming exactly SYSTEM, Administrators and the service account, and nobody else.

    RED before the fix: the restriction rewrote it to the opener alone, so the service account and
    Administrators had no entry (and Wave 0 saw exactly that under NSSM)."""
    me = _my_sid()
    data = tmp_path / "data"
    data.mkdir()
    db = data / "messagefoundry.db"
    db.write_bytes(b"")
    _run([_icacls(), str(db), "/inheritance:r", "/grant:r", f"*{me}:F", "*S-1-5-32-545:R"])
    try:
        _harden(data)
        store_mod._secure_store_file(db, dir_grants=(_SY, _BA, _TI))
        dacl = _read_back(db)
        assert dacl.protected, dacl
        assert all(t == "A" and not f for t, f, _r, _s in dacl.aces), dacl
        assert {sid for _t, _f, _r, sid in dacl.aces} == {_SY, _BA, _TI}, dacl
        # The rights as Windows renders what _write_trio_dacl wrote: if they drifted from
        # _trio_right, every start would rewrite and warn.
        assert {sid: r for _t, _f, r, sid in dacl.aces} == {
            sid: store_mod._trio_right(sid) for sid in (_SY, _BA, _TI)
        }, dacl
        # The owner: an elevated token moves it to Administrators; a non-elevated one cannot, so the
        # file keeps its user owner and the step logs the refusal instead of passing as exact.
        if _elevated():
            assert dacl.owner == _BA, dacl
        else:
            assert dacl.owner in _my_sids(), dacl
            assert not store_mod._trio_dacl_is_exact(dacl, (_SY, _BA, _TI))
    finally:
        _release(data, me)


@_windows_only
def test_a_directory_owned_by_a_standard_user_is_not_hardened(tmp_path: Path) -> None:
    # Its owner keeps WRITE_DAC over it, so its entries do not bind the owner; the rule must refuse it
    # even with the installer's exact entries. Skipped only where this user's new directory is owned by
    # SYSTEM or Administrators, which is read from the directory rather than assumed from elevation:
    # the hosted runners' elevated RID-500 user owns its own objects (CI run 36039014999).
    me = _my_sid()
    data = tmp_path / "data"
    data.mkdir()
    owner = store_mod._parse_sddl_dacl(store_mod._read_dacl_sddl(data, owner=True) or "")
    if owner is not None and owner.owner in (_SY, _BA):
        pytest.skip(f"this user's new directories are owned by {owner.owner}, not by the user")
    try:
        _harden(data)
        assert store_mod._store_dir_grants(data) is None
    finally:
        _release(data, me)


@_windows_only
def test_a_store_directory_reached_through_a_junction_is_not_hardened(tmp_path: Path) -> None:
    # A junction has its own DACL, while files created through it inherit the TARGET's (measured).
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    _run(["cmd.exe", "/c", "mklink", "/J", str(link), str(target)])
    try:
        assert store_mod._reaches_through_a_link(link)
        assert store_mod._reaches_through_a_link(link / "messagefoundry.db"), "an ancestor link"
        assert not store_mod._reaches_through_a_link(target)
        # Isolate the link check: give both paths the installer's DACL, so the junction is refused
        # for being a link and for nothing else. Without the check both would be hardened.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(store_mod, "_read_dacl_sddl", lambda _p, **_kw: _INSTALLER_DIR)
            assert store_mod._store_dir_grants(target) == (_SY, _BA, _TI)
            assert store_mod._store_dir_grants(link) is None
    finally:
        subprocess.run(["cmd.exe", "/c", "rmdir", str(link)], check=False, capture_output=True)  # noqa: S603


@_windows_only
def test_a_store_outside_a_hardened_directory_stays_owner_only(tmp_path: Path) -> None:
    # A developer checkout or a temp directory: the half of ADR 0163's property the fix keeps. The
    # directory is BUILT broad (the user plus BUILTIN\Users), not inherited from the runner's temp,
    # and the file is reset to inherit it, so it starts with no explicit entry of any kind: which
    # explicit entries the owner-only rewrite keeps is tested in tests/test_store.py.
    me = _my_sid()
    data = tmp_path / "data"
    data.mkdir()
    _build_dir_dacl(data, f"*{me}:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
    db = data / "messagefoundry.db"
    db.write_bytes(b"")
    _run([_icacls(), str(db), "/reset"])
    start = _read_back(db)
    assert all("ID" in f for _t, f, _r, _s in start.aces), f"fixture: {start}"
    grants = store_mod._store_dir_grants(data)
    assert grants is None
    store_mod._secure_store_file(db, dir_grants=grants)
    dacl = _read_back(db)
    sids = {sid for _t, _f, _r, sid in dacl.aces}
    assert dacl.protected and sids and sids <= _my_sids(), dacl


@_windows_only
def test_the_dacl_reader_agrees_with_icacls(tmp_path: Path) -> None:
    # The Windows tests read back through _read_dacl_sddl, so check it against icacls /save on a file
    # both can read. Without this, a reader returning the wrong file's DACL would pass them.
    db = tmp_path / "agree.db"
    db.write_bytes(b"")
    _run([_icacls(), str(db), "/inheritance:r", "/grant:r", f"*{_my_sid()}:F", "*S-1-5-18:R"])
    ours = store_mod._parse_sddl_dacl(store_mod._read_dacl_sddl(db) or "")
    theirs = store_mod._parse_sddl_dacl(_sddl_of(db, tmp_path))
    assert ours is not None and ours == theirs, (ours, theirs)


@_windows_only
def test_the_real_lookup_resolves_this_user_and_refuses_what_it_cannot() -> None:
    # LookupAccountSidW itself, on SIDs every Windows host can and cannot resolve. The decisions
    # above inject it; this is the one place the real call is checked.
    assert store_mod._lookup_sid_type("S-1-5-32-545") == (4, 0), "BUILTIN\\Users is an alias"
    assert store_mod._lookup_sid_type("S-1-5-18") == (5, 0), "SYSTEM is a well-known SID"
    # A synthetic account resolves to nothing. An unjoined host answers ERROR_NONE_MAPPED (1332);
    # a domain member may answer another failure, such as an RPC one, first. The rule refuses on
    # any failure, so the test pins that it failed and with a status, not which (BACKLOG #3760
    # added item 9).
    kind, status = store_mod._lookup_sid_type(_LOCAL_USER)
    assert kind is None and status != 0, (kind, status)
    assert store_mod._lookup_sid_type("not a sid") == (None, 1337), "ERROR_INVALID_SID"
    # Through the decision, with the real lookup: an unresolvable account is refused.
    assert _grants(_installer_dir_for(_LOCAL_USER)) is None
    me = _my_sid()
    if store_mod._ACCOUNT_SID.fullmatch(me):
        # The real SidTypeUser answer, asserted before the RID rule can skip this test, so the
        # hosted runners, whose built-in Administrator (RID 500) that rule refuses, still check it
        # (BACKLOG #3760 added item 9).
        assert store_mod._lookup_sid_type(me) == (store_mod._SID_TYPE_USER, 0), me
    if store_mod._account_shape_refusal(me) is not None:
        # The hosted runners run as the built-in Administrator (RID 500, CI run 36039014999); an
        # Entra ID account's SID is S-1-12-1-...: users the rule refuses by their shape.
        assert _grants(_installer_dir_for(me)) is None
        pytest.skip(f"this user's SID {me} is not one the rule may admit")
    assert _grants(_installer_dir_for(me)) == (_SY, _BA, me)


@_windows_only
def test_a_real_directory_granting_this_user_as_run_as(tmp_path: Path) -> None:
    # Through the real reader and the real lookup: this user stands in for a -ServiceAccount run-as,
    # in the installer's shape. Owned by this user, as a non-elevated user's new directory is, it is
    # refused for its owner; owned by Administrators, as the installer leaves it, it is hardened.
    # Setting that owner needs elevation, so the second half runs only elevated.
    me = _my_sid()
    if store_mod._account_shape_refusal(me) is not None:
        pytest.skip(f"this user's SID {me} is not one the rule may admit")
    data = tmp_path / "data"
    data.mkdir()
    try:
        _build_dir_dacl(data, "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", f"*{me}:(OI)(CI)M")
        dacl = _read_back(data)
        if dacl.owner == me:
            assert store_mod._store_dir_grants(data) is None, dacl
        if _elevated():
            _run([_icacls(), str(data), "/setowner", "*S-1-5-32-544"])
            dacl = _read_back(data)
            assert dacl.owner == _BA, f"fixture: {dacl}"
            assert store_mod._store_dir_grants(data) == (_SY, _BA, me), dacl
    finally:
        _release(data, me)


def _elevated() -> bool:
    # The production elevation check, as the custody tests use, not a second API's answer to a
    # nearby question (vault BACKLOG #6674 item 12).
    if sys.platform != "win32":
        return False
    from messagefoundry.restricted_file import RestrictedFileError, administrators_enabled

    try:
        return administrators_enabled()
    except RestrictedFileError:
        return False  # a token that cannot be read is not elevated; never fail collection


@pytest.mark.skipif(
    not _elevated(),
    reason="needs an elevated token: it opens a store inside a directory only SYSTEM, "
    "Administrators and a service account may write (the hosted Windows legs are elevated)",
)
async def test_open_in_a_hardened_directory_grants_the_directorys_principals(
    tmp_path: Path,
) -> None:
    """End to end through MessageStore.open, as an elevated operator in an installer-shaped directory
    (an elevated user's new directory is owned by Administrators). RED before the fix: the .db came
    back protected, granting the operator alone."""
    me = _my_sid()
    data = tmp_path / "data"
    data.mkdir()
    # Owner set explicitly: the hosted runner's user is the built-in Administrator, whose new objects
    # it owns itself (CI run 36039014999), while the installer's data directory on the same runner is
    # owned by Administrators (Wave 0, run 36026471545). The fixture states the installer's owner.
    try:
        _harden(data, owner_ba=True)
        assert store_mod._store_dir_grants(data) == (_SY, _BA, _TI)
        store = await store_mod.MessageStore.open(data / "messagefoundry.db")
        await store.close()
        dacl = _read_back(data / "messagefoundry.db")
        assert store_mod._trio_dacl_is_exact(dacl, (_SY, _BA, _TI)), dacl  # owner included
    finally:
        _release(data, me)
