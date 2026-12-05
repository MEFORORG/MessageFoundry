# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A reinstall over an existing service does not keep its earlier environment unseen (BACKLOG
#6310).

Re-running install-service.ps1 rewrites Application and AppParameters, but NSSM's AppEnvironment
and AppEnvironmentExtra lists and the service's own SCM Environment value stay as they were. A
MEFOR_* override or a secret set there by hand would then survive a reinstall reported as clean.
The installer now reads all three before anything acts, names each variable it would keep, never
its value, and refuses unless -KeepServiceEnvironment says to keep them. The two entries the
installer writes itself, MEFOR_SECRETS_DIRECTORY and MEFOR_CUSTODY_DIRECTORY, are not named.

The reader is run against a key under HKEY_CURRENT_USER, which a test may write; it takes the
service's key as a parameter for that reason.
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path

import pytest

import messagefoundry.service as svc
from tests.test_service_install_manifest import _extract, _ok, _psq

_SCRIPT = svc.install_script_path()

pytestmark = [
    pytest.mark.skipif(
        _SCRIPT is None,
        reason="install-service.ps1 not locatable (off-repo / non-editable install)",
    ),
    pytest.mark.skipif(sys.platform != "win32", reason="reads the Windows registry"),
]

_FNS = ["Get-ServiceEnvironmentResidue"]


def _text() -> str:
    assert _SCRIPT is not None
    return _SCRIPT.read_text(encoding="utf-8")


def _residue(tmp_path: Path, setup: str, key: str) -> dict[str, object]:
    assert _SCRIPT is not None
    body = f"""
  $key = {_psq(key)}
  try {{
{setup}
    $res = [ordered]@{{ found = @(Get-ServiceEnvironmentResidue -ServiceKey $key) }}
    $res | ConvertTo-Json -Depth 4 -Compress
  }} finally {{
    Remove-Item -LiteralPath (Split-Path -Parent $key) -Recurse -Force -ErrorAction SilentlyContinue
  }}
"""
    out = _ok(_extract(_SCRIPT, _FNS, body), tmp_path)
    result: dict[str, object] = json.loads(out.strip().splitlines()[-1])
    return result


def _key() -> str:
    return f"HKCU:\\Software\\MessageFoundryTest-{uuid.uuid4().hex}\\Svc"


def test_a_fresh_install_has_no_environment_to_keep(tmp_path: Path) -> None:
    got = _residue(tmp_path, "", _key())
    assert got["found"] == [], got


def test_every_kept_variable_is_named_and_no_value_is(tmp_path: Path) -> None:
    setup = r"""
    New-Item -Path "$key\Parameters" -Force | Out-Null
    New-ItemProperty -LiteralPath "$key\Parameters" -Name AppEnvironmentExtra -PropertyType MultiString -Value @(
      'MEFOR_SECRETS_DIRECTORY=C:\ProgramData\MessageFoundry-secrets',
      'MEFOR_CUSTODY_DIRECTORY=C:\ProgramData\MessageFoundry-custody',
      'MEFOR_TLS_REVOCATION_ATTESTED=1',
      'MEFOR_STORE_KEY=value-one-not-to-print') | Out-Null
    New-ItemProperty -LiteralPath "$key\Parameters" -Name AppEnvironment -PropertyType MultiString -Value @(
      'PATH=C:\elsewhere') | Out-Null
    New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString -Value @(
      'MEFOR_DB_PASSWORD=value-two-not-to-print') | Out-Null
"""
    got = _residue(tmp_path, setup, _key())
    found = got["found"]
    assert isinstance(found, list)
    joined = "\n".join(str(x) for x in found)
    assert sorted(str(x) for x in found) == sorted(
        [
            "'MEFOR_TLS_REVOCATION_ATTESTED' in AppEnvironmentExtra",
            "'MEFOR_STORE_KEY' in AppEnvironmentExtra",
            "'PATH' in AppEnvironment",
            "'MEFOR_DB_PASSWORD' in the service's own Environment value",
        ]
    ), found
    for value in ("value-one-not-to-print", "value-two-not-to-print", "C:\\elsewhere", "=1"):
        assert value not in joined, (value, found)
    # The installer's own entries are written by it, on every run.
    assert "MEFOR_SECRETS_DIRECTORY" not in joined and "MEFOR_CUSTODY_DIRECTORY" not in joined
    assert len(found) == 4, found


def test_an_unreadable_list_is_named_rather_than_read_as_empty(tmp_path: Path) -> None:
    """A value that is not a list of NAME=value strings cannot be shown to hold no override."""
    setup = r"""
    New-Item -Path "$key\Parameters" -Force | Out-Null
    New-ItemProperty -LiteralPath "$key\Parameters" -Name AppEnvironmentExtra -PropertyType Binary -Value ([byte[]](1, 2, 3)) | Out-Null
"""
    got = _residue(tmp_path, setup, _key())
    found = got["found"]
    assert isinstance(found, list) and len(found) == 1, found
    assert "could not be read" in str(found[0]), found


def test_an_unreadable_service_environment_value_is_named_plainly(tmp_path: Path) -> None:
    setup = r"""
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -LiteralPath $key -Name Environment -PropertyType Binary -Value ([byte[]](1, 2, 3)) | Out-Null
"""
    got = _residue(tmp_path, setup, _key())
    found = got["found"]
    assert isinstance(found, list) and len(found) == 1, found
    assert "could not be read" in str(found[0]), found
    assert "the the" not in str(found[0]) and "value list" not in str(found[0]), found


def test_what_could_not_be_read_is_refused_even_when_kept() -> None:
    """-KeepServiceEnvironment keeps the variables the installer named, not lists it could not
    read: those still refuse the reinstall."""
    text = _text()
    call = text.index("$EnvironmentResidue = @(Get-ServiceEnvironmentResidue -ServiceKey ")
    # Told apart by form, not wording: every named variable is written "'NAME' in <list>", so a
    # variable whose own name holds "could not be read" is still one the switch can keep.
    unread = text.index(
        '$EnvironmentUnread = @($EnvironmentResidue | Where-Object { $_ -notlike "\'*" })',
        call,
    )
    refusal = text.index("if ($EnvironmentUnread) {", unread)
    assert "throw" in text[refusal : refusal + 600]
    assert "-KeepServiceEnvironment" in text[refusal : refusal + 600]
    assert refusal < text.index("if ($EnvironmentResidue) {", call)


def test_a_custody_entry_the_reinstall_will_not_rewrite_is_not_left_unseen() -> None:
    """The reader leaves MEFOR_CUSTODY_DIRECTORY out because the installer writes it, but it
    writes it only under the host key provider; otherwise a stale entry would outlive the
    reinstall. That case is read once the provider is known, before anything acts."""
    text = _text()
    custody = text.index("$HostCustody = if ($null -ne $RegisteredKeyProvider)")
    stale = text.index(
        "$StaleCustodyDir = Get-RegisteredEnvironmentValue -ServiceName $ServiceName "
        '-Name "MEFOR_CUSTODY_DIRECTORY"',
        custody,
    )
    guard = text.index("if (-not $HostCustody -and $null -ne $StaleCustodyDir", stale)
    region = text[guard : guard + 900]
    assert "throw" in region and "-KeepServiceEnvironment" in region and "Write-Warning" in region
    assert guard < text.index(
        "    $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir\n"
    )


def _reinstall_para() -> str:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SERVICE.md").read_text(encoding="utf-8")
    start = doc.index("**A reinstall does not keep an earlier environment unseen**")
    return doc[start : doc.index("\n\n", start)]


def test_the_service_doc_says_when_the_custody_entry_is_counted() -> None:
    para = _reinstall_para()
    assert "are not counted" not in para, para
    assert "[store].key_provider" in para and "'host'" in para, para


def test_the_service_doc_says_an_unread_list_refuses_either_way() -> None:
    para = _reinstall_para()
    assert "with or without `-KeepServiceEnvironment`" in para, para
    assert "could not read" in para and "NAME=value" in para, para


def test_the_installer_refuses_a_kept_environment_before_anything_acts() -> None:
    text = _text()
    assert re.search(r"^\s*\[switch\]\$KeepServiceEnvironment,?\s*$", text, re.M)
    call = text.index("$EnvironmentResidue = @(Get-ServiceEnvironmentResidue -ServiceKey ")
    refusal = text.index("if ($EnvironmentResidue -and -not $KeepServiceEnvironment) {", call)
    assert "throw" in text[refusal : refusal + 600]
    # Before the first thing that acts on the host: NSSM's copy, a build, or the registration.
    assert call < text.index("    $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir\n")
    assert call < text.index("if (-not $BuildsInstall) { $NssmPath = Resolve-Nssm")
    assert call < text.index("New-Item -ItemType Directory -Force -Path $DataDir")
    # Kept on request, and still named, so the reinstall is not reported as clean.
    kept = text.index("if ($EnvironmentResidue) {", refusal)
    assert "Write-Warning" in text[kept : kept + 400]
