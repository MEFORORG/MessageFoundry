# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""install-service.ps1's access-list lockdowns read the list back from the raw security descriptor
(vault BACKLOG #8387 items 1, 2, 26, 32 and 33).

Get-Acl's ``.Access`` leaves an object entry out, so a read-back that walks it calls a directory
clean while an object entry still grants what it says. Each lockdown that reads back through
Get-BroadAclResidue (at least the secrets, custody, data and config directories) must remove such
an entry or refuse it, and the same for a conditional (callback) entry, the service account's own
included. An APPLICATION PACKAGE AUTHORITY entry, which icacls refuses by name, is removed by SID.
The secrets directory's read-back refuses a deny entry that would keep the service from its files.

Each arm plants a list with one Win32 call, checks that the entry is there (the control), runs the
script's own function, extracted by AST, through ``pwsh``, and reads the raw list back. Unelevated,
every lockdown also refuses or warns for the owner it could not set, so the arms assert on what the
text names, never on its absence alone.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path

import pytest

import messagefoundry.service as svc
from messagefoundry.store.store import _set_security_from_sddl
from tests.test_service_install_manifest import _extract, _ok, _psq, _script_text, _windows_only

_SCRIPT = svc.install_script_path()

pytestmark = [
    pytest.mark.skipif(
        _SCRIPT is None,
        reason="install-service.ps1 not locatable (off-repo / non-editable install)",
    ),
    _windows_only,
]

_FNS = [
    "Set-SecretsDirAcl",
    "Set-CustodyDirAcl",
    "Set-SecureDataDirAcl",
    "Set-SecureConfigAcl",
    "Reset-ConfigTreeAcl",
    "Get-CustodyGrantProblem",
    "Get-WellKnownBroadSids",
    "Get-BroadAclResidue",
    "Get-ReparsePointAncestor",
    "Get-DaclEntry",
    "Get-FileLinkState",
]

#: An object allow entry for Power Users, a group outside the well-known removal set, so no
#: removal step targets it by name and only the read-back can find it.
_OBJECT_ALLOW = "(OA;;FA;00000000-0000-0000-0000-000000000001;;PU)"
_POWER_USERS = "S-1-5-32-547"
#: ALL APPLICATION PACKAGES.
_PACKAGES = "S-1-15-2-1"
#: The SDDL aliases the deny arms plant, and their SIDs.
_DENY_SIDS = {"AU": "S-1-5-11", "AC": _PACKAGES, "BU": "S-1-5-32-545"}


def _defined() -> list[str]:
    """The functions of _FNS the script defines: a helper the fix adds is not on an older head."""
    text = _script_text()
    return [n for n in _FNS if re.search(rf"(?mi)^function {re.escape(n)}\b", text)]


def _my_sid() -> str:
    out = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True
    ).stdout.strip()
    return out.split(",")[-1].strip('"')


def _plant(path: Path, extra: str) -> None:
    """Give ``path`` a protected list: this account, SYSTEM and Administrators full control, then
    ``extra``. This account keeps full control so the test can put the folder back."""
    sid = _my_sid()
    written = _set_security_from_sddl(
        path, f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){extra}", protected=True
    )
    assert written.failure is None and written.dacl_status == 0, written


def _same_deny(planted: str, sddl: str) -> bool:
    """Is the deny ``planted``, (D;<flags>;<rights>;;;<who>), in ``sddl``? Matched by its flags
    and holder: .NET may spell the rights another way than the plant did."""
    flags, who = planted.strip("()").split(";")[1], planted.strip("()").split(";")[-1]
    return re.search(rf"\(D;{re.escape(flags)};[^;()]*;;;{re.escape(who)}\)", sddl) is not None


def _restore(path: Path) -> None:
    _set_security_from_sddl(path, f"D:(A;OICI;FA;;;{_my_sid()})", protected=False)


def _run_lock(tmp_path: Path, path: Path, call: str, host: str = "pwsh") -> dict[str, str]:
    """Read the raw list of ``path``, run ``call`` (with ``$dir`` and ``$me`` set), and read it
    again. ``said`` is the refusal, the warnings, or the problems the call returned."""
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $dir = {_psq(str(path))}
  function Read-Raw {{
    $a = Get-Acl -LiteralPath $dir
    [System.Security.AccessControl.RawSecurityDescriptor]::new(
      $a.GetSecurityDescriptorBinaryForm(), 0).GetSddlForm('Access')
  }}
  $before = Read-Raw
  $said = @()
  try {{
    $emitted = & {{ {call} }} 3>&1
    foreach ($o in @($emitted)) {{ if ($null -ne $o) {{ $said += "$o" }} }}
  }} catch {{ $said += $_.Exception.Message }}
  [pscustomobject]@{{ before = $before; after = (Read-Raw); said = ($said -join ' | ') }} |
    ConvertTo-Json -Compress
"""
    out = _ok(_extract(_SCRIPT, _defined(), body), tmp_path, host)  # type: ignore[arg-type]
    got: dict[str, str] = json.loads(out.strip().splitlines()[-1])
    return got


def _lock(tmp_path: Path, extra: str, call: str, host: str = "pwsh") -> dict[str, str]:
    folder = tmp_path / f"d-{uuid.uuid4().hex[:8]}"
    folder.mkdir()
    _plant(folder, extra)
    try:
        return _run_lock(tmp_path, folder, call, host)
    finally:
        _restore(folder)


_SECRETS = "Set-SecretsDirAcl -Path $dir -Account $me"
_CUSTODY = "Set-CustodyDirAcl -Path $dir -Account $me"
_DATA = "Set-SecureDataDirAcl -Path $dir -Account $me"
_CONFIG = "Set-SecureConfigAcl -Path $dir -Account $me"


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("call", [_SECRETS, _CUSTODY, _DATA, _CONFIG])
def test_an_object_allow_entry_is_removed_or_named(tmp_path: Path, call: str, host: str) -> None:
    """#8387 items 1 and 2: an object allow entry is not in Get-Acl's ``.Access``. Each lockdown
    that reads back through Get-BroadAclResidue removes it or names it in its refusal, warning or
    returned problems, on PowerShell 7 and on Windows PowerShell 5.1, which CI runs the installer
    on."""
    got = _lock(tmp_path, _OBJECT_ALLOW, call, host)
    assert _POWER_USERS in got["before"] or ";PU)" in got["before"], (
        f"CONTROL FAILED: the object entry was not planted: {got}"
    )
    survived = ";PU)" in got["after"] or f";{_POWER_USERS})" in got["after"]
    # By SID: a localized host names the group in its own language.
    assert not survived or _POWER_USERS in got["said"], (
        f"an object allow entry survived the lockdown and nothing named it: {got}"
    )


def test_the_service_accounts_own_conditional_allow_on_the_secrets_directory_is_refused(
    tmp_path: Path,
) -> None:
    """#8387 item 32: a conditional (callback) allow entry for the service account itself grants
    under a condition nothing here judges, so it is refused like anyone else's."""
    sid = _my_sid()
    got = _lock(tmp_path, f"(XA;OI;FR;;;{sid};(@User.x == 1))", _SECRETS)
    assert "XA;" in got["before"], f"CONTROL FAILED: the conditional entry was not planted: {got}"
    # No removal step targets it, so it survives, and the refusal must name it.
    assert "XA;" in got["after"], f"CONTROL FAILED: a removal step took the entry: {got}"
    assert "kind callback" in got["said"], (
        f"the service account's own conditional allow survived unrefused: {got}"
    )


def test_the_service_accounts_own_conditional_allow_on_the_custody_directory_is_refused(
    tmp_path: Path,
) -> None:
    """#8387 item 32 on the custody directory, whose grant rule read only ``.Access`` entries."""
    sid = _my_sid()
    got = _lock(tmp_path, f"(XA;;FR;;;{sid};(@User.x == 1))", _CUSTODY)
    assert "XA;" in got["before"], f"CONTROL FAILED: the conditional entry was not planted: {got}"
    assert "XA;" in got["after"], f"CONTROL FAILED: a removal step took the entry: {got}"
    assert "kind callback" in got["said"], (
        f"the service account's own conditional allow survived unrefused: {got}"
    )


def test_an_application_package_allow_on_the_secrets_directory_is_removed_by_sid(
    tmp_path: Path,
) -> None:
    """#8387 item 2: icacls refuses the APPLICATION PACKAGE AUTHORITY name the script passed, so the
    entry survived and the install was refused. Spelled by SID it is removed."""
    got = _lock(tmp_path, "(A;OI;FR;;;AC)", _SECRETS)
    assert ";AC)" in got["before"], f"CONTROL FAILED: the entry was not planted: {got}"
    assert ";AC)" not in got["after"], f"the APPLICATION PACKAGE AUTHORITY entry survived: {got}"
    assert _PACKAGES not in got["said"] and "grants access" not in got["said"], got


def test_an_application_package_deny_on_the_custody_directory_is_removed_by_sid(
    tmp_path: Path,
) -> None:
    """#8387 item 33's class on the custody directory: its deny removal passed the name too."""
    got = _lock(tmp_path, "(D;;CC;;;AC)", _CUSTODY)
    assert "(D;;" in got["before"] and ";AC)" in got["before"], (
        f"CONTROL FAILED: the deny was not planted: {got}"
    )
    assert ";AC)" not in got["after"], f"the APPLICATION PACKAGE AUTHORITY deny survived: {got}"
    assert "a deny entry" not in got["said"], got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize(
    "deny",
    [
        # A group the test account is in (Authenticated Users), which no step removes a deny for.
        "(D;OI;CC;;;AU)",
        "(D;OI;CC;;;AC)",
        "(D;OI;CC;;;BU)",
        # Inherit-only, mapped: a file made in the directory takes FILE_GENERIC_WRITE, which holds
        # READ_CONTROL and SYNCHRONIZE, so a read open of it is refused.
        "(D;OIIO;GW;;;BU)",
    ],
)
def test_a_deny_on_the_secrets_directory_is_refused(tmp_path: Path, deny: str, host: str) -> None:
    """#8387 items 26 and 33: a deny entry on the secrets directory that takes a right a read of it,
    or of a file made in it, needs can keep the service from its secrets, so the read-back refuses
    it, whoever it names: a group the account is in (not read here), or APPLICATION PACKAGE
    AUTHORITY. CC is list or read-data, so the test keeps the right to read the list itself."""
    got = _lock(tmp_path, deny, _SECRETS, host)
    assert _same_deny(deny, got["before"]), f"CONTROL FAILED: the deny was not planted: {got}"
    assert _same_deny(deny, got["after"]), f"CONTROL FAILED: a step removed the deny: {got}"
    said = got["said"]
    assert "a deny entry" in said, f"a deny on the secrets directory passed the read-back: {got}"
    # The deny has its own message: never inside the "not restricted ... Anyone it still lets in"
    # refusal, which is false for a deny. Unelevated, the owner problem leaves that refusal in
    # place, so the deny text follows it as "Also, ..."; elevated, it stands alone.
    if "is not restricted" in said:
        restricted_part = said.partition("Anyone it still lets in")[0]
        assert "a deny entry" not in restricted_part, said
        assert "Also, a deny entry on it for" in said, said
    else:
        assert "is restricted, but a deny entry on it for" in said, said
        assert "Anyone it still lets in" not in said, said
    # The remedy names the holder by SID, which icacls takes for an APPLICATION PACKAGE AUTHORITY
    # principal whose name it refuses, and the command ends the message, with no punctuation after
    # it, so it can be copied as it stands.
    sid = _DENY_SIDS[deny.strip("()").split(";")[-1]]
    clause = said[said.index("a deny entry") :]
    assert f"[{sid}]" in clause, said
    last = said.rstrip().splitlines()[-1]
    assert last.startswith('icacls "') and last.endswith(f'" /remove:d *{sid}'), said


def test_a_deny_only_refusal_is_not_called_readable_by_others(tmp_path: Path) -> None:
    """#8387, the caller's Disabled line: a refusal for a deny entry alone lets nobody in, so it
    must not say the secrets directory is one others can read. A refusal for anything else keeps
    that line. The two messages are shaped as Set-SecretsDirAcl throws them; elevated, which the
    unelevated tests cannot reach, the deny-only one is what it throws."""
    deny_only = (
        r"The secrets directory 'C:\PD\MF-secrets' is restricted, but a deny entry on it for "
        r"NT AUTHORITY\Authenticated Users [S-1-5-11] (access mask 0x1) takes a right that a "
        r"read of it, or of a file made in it, needs, so the service may be unable to read its "
        "secrets. Remove it with the command on the next line, then re-run the installer:\n"
        r'icacls "C:\PD\MF-secrets" /remove:d *S-1-5-11'
    )
    not_restricted = (
        r"The secrets directory 'C:\PD\MF-secrets' is not restricted: its owner is still S-1-5-21-1."
        r" Anyone it still lets in could read the service's secrets. Restrict it. Also, a deny "
        r"entry on it for X [S-1-5-11] (access mask 0x1) takes a right"
    )
    body = (
        f"  [pscustomobject]@{{ deny = (Get-SecretsDirRefusalConsequence -Message {_psq(deny_only)});"
        f" other = (Get-SecretsDirRefusalConsequence -Message {_psq(not_restricted)});"
        " empty = (Get-SecretsDirRefusalConsequence -Message '') } |"
        " ConvertTo-Json -Compress\n"
    )
    out = _ok(_extract(_SCRIPT, ["Get-SecretsDirRefusalConsequence"], body), tmp_path)  # type: ignore[arg-type]
    got = json.loads(out.strip().splitlines()[-1])
    assert "others can read" not in got["deny"] and "deny entry" in got["deny"], got
    assert got["other"] == "it cannot start with a secrets directory others can read", got
    assert got["empty"] == got["other"], got


_DENY_ONLY = (
    "The secrets directory 'C:\\PD\\MF-secrets' is restricted, but a deny entry on it for "
    "NT AUTHORITY\\Authenticated Users [S-1-5-11] (access mask 0x1) takes a right that a read of "
    "it, or of a file made in it, needs, so the service may be unable to read its secrets. Remove "
    "it with the command on the next line, then re-run the installer:\n"
    'icacls "C:\\PD\\MF-secrets" /remove:d *S-1-5-11'
)
_ALSO = (
    "The secrets directory 'C:\\PD\\MF-secrets' is not restricted: its owner is still S-1-5-21-1. "
    "Anyone it still lets in could read the service's secrets. Restrict it. Also, a deny entry on "
    "it for X [S-1-5-11] (access mask 0x1) takes a right that a read of it, or of a file made in "
    "it, needs, so the service may be unable to read its secrets. Remove it with the command on "
    "the next line, then re-run the installer:\n"
    'icacls "C:\\PD\\MF-secrets" /remove:d *S-1-5-11'
)
_COMMAND = 'icacls "C:\\PD\\MF-secrets" /remove:d *S-1-5-11'

#: Stands in for Disable-RefusedService's success branch, so no real service is touched, and
#: records the consequence it was handed.
_DISABLED_STUB = (
    "  function Disable-RefusedService { param($ServiceName, $Consequence)\n"
    "    $global:consequence = $Consequence; \"'$ServiceName' was set to Disabled so $Consequence.\" }\n"
)


def _refusal_text(tmp_path: Path, prelude: str, message: str, service: str) -> dict[str, str]:
    """Run Get-SecretsDirRefusalText on ``message`` after ``prelude``."""
    body = (
        prelude + "  $global:consequence = ''\n"
        f"  $text = Get-SecretsDirRefusalText -Message {_psq(message)} -ServiceName {_psq(service)}\n"
        "  [pscustomobject]@{ text = $text; consequence = $global:consequence } |"
        " ConvertTo-Json -Compress\n"
    )
    names = [
        "Get-SecretsDirRefusalText",
        "Get-SecretsDirRefusalConsequence",
        "Disable-RefusedService",
    ]
    out = _ok(_extract(_SCRIPT, names, body), tmp_path)  # type: ignore[arg-type]
    got: dict[str, str] = json.loads(out.strip().splitlines()[-1])
    return got


@pytest.mark.parametrize("shape", ["alone", "also", "warning"])
def test_the_icacls_remedy_is_alone_on_its_line_in_the_text_the_operator_sees(
    tmp_path: Path, shape: str
) -> None:
    """#8387: the composed refusal, message and Disabled line together, keeps the icacls command
    on a line of its own with nothing after it, so it can be copied as it stands. The WARNING
    shape is Disable-RefusedService's own branch for a service it cannot find, run for real on a
    name no service has."""
    message = _ALSO if shape == "also" else _DENY_ONLY
    if shape == "warning":
        got = _refusal_text(tmp_path, "", message, f"mf-none-{uuid.uuid4().hex[:8]}")
        assert "could NOT be set to Disabled" in got["text"], got
    else:
        got = _refusal_text(tmp_path, _DISABLED_STUB, message, "Svc")
        assert "'Svc' was set to Disabled so" in got["text"], got
    lines = got["text"].splitlines()
    assert _COMMAND in lines, got
    after = lines[lines.index(_COMMAND) + 1]
    assert after.startswith(("'Svc' was set", "WARNING:")), got


@pytest.mark.parametrize(
    "prelude",
    [
        "",
        # The classifier throws: the service is disabled all the same, with the fallback line.
        "  function Get-SecretsDirRefusalConsequence { throw 'boom' }\n",
    ],
    ids=["empty-message", "classifier-throws"],
)
def test_a_refusal_the_classifier_cannot_word_still_disables_the_service(
    tmp_path: Path, prelude: str
) -> None:
    """#8387, fail closed: an empty refusal message, or a classifier that throws, never stops
    Disable-RefusedService. The Disabled line falls back to the one every other refusal gets."""
    message = "" if not prelude else _DENY_ONLY
    got = _refusal_text(tmp_path, _DISABLED_STUB + prelude, message, "Svc")
    assert got["consequence"] == "it cannot start with a secrets directory others can read", got
    assert "'Svc' was set to Disabled so it cannot start" in got["text"], got


def test_the_installer_words_its_disabled_line_by_the_refusal() -> None:
    """CALL-SITE guard: the secrets directory's refusal goes through Get-SecretsDirRefusalText,
    never a fixed "others can read" consequence or a Disabled line on the command's line."""
    text = _script_text()
    call = text.index("try { Set-SecretsDirAcl -Path $SecretsDir -Account $ServiceAccount }")
    window = text[call : call + 300]
    assert (
        'throw (Get-SecretsDirRefusalText -Message "$($_.Exception.Message)" '
        "-ServiceName $ServiceName)"
    ) in window, window
    assert "others can read'" not in window, window


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("deny", ["(D;OI;0x10006;;;BU)", "(D;OI;0x20;;;BU)"])
def test_a_deny_a_read_does_not_need_on_the_secrets_directory_is_not_refused(
    tmp_path: Path, deny: str, host: str
) -> None:
    """Positive control for the deny rule's rights: a deny of write-data, append-data and delete
    (0x10006), or of execute alone (0x20), takes no right a read open asks for, so it is left
    alone."""
    got = _lock(tmp_path, deny, _SECRETS, host)
    assert _same_deny(deny, got["after"]), f"CONTROL FAILED: the deny is not there: {got}"
    assert "a deny entry" not in got["said"], got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_an_inherit_only_deny_for_folders_alone_is_not_refused(tmp_path: Path, host: str) -> None:
    """Positive control for the deny rule: an inherit-only deny that only folders inherit reaches
    neither the directory nor the files the service reads, and the secrets directory holds no
    folder, so it is not refused."""
    got = _lock(tmp_path, "(D;CIIO;CC;;;BU)", _SECRETS, host)
    assert "(D;CIIO;CC;;;BU)" in got["before"], f"CONTROL FAILED: not planted: {got}"
    assert "a deny entry" not in got["said"], got
