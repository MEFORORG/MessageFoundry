# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The data directory install-service.ps1 locks down, and the path compares its guards make
(BACKLOG #6309, #4594).

#6309: Get-BroadAclResidue read an ACL it could not read as a clean one; the data directory's
setup took a -DataDir under a junction, and locked only the directory itself, so a log directory
or a file already there with its own access list kept it.

#4594: the guards that keep one path out of another compared path text, so a short name, a
``\\\\?\\`` prefix or a trailing dot passed them; -DataDir was not compared with the install root;
and the at-or-inside test was written out at each caller.

The functions are lifted out of the script by AST and run through pwsh; nothing installs.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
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
    pytest.mark.skipif(sys.platform != "win32", reason="Windows paths, links and DACLs"),
]

_PATH_FNS = [
    "ConvertTo-NormalPath",
    "ConvertTo-ComparablePath",
    "Get-LongPathName",
    "Get-PathContainment",
]
_DATA_FNS = [
    *_PATH_FNS,
    "Get-ReparsePointAncestor",
    "Get-FileLinkState",
    "Get-FileLinkName",
    "Get-FileIdentity",
    "ConvertTo-PowerShellLiteral",
    "Test-PathSegmentDotOrSpace",
    "Get-DataDirProblem",
]
_TREE_FNS = [
    *_PATH_FNS,
    "Get-WellKnownBroadSids",
    "Get-BroadAclResidue",
    "Get-DaclEntry",
    "Get-FileLinkState",
    "Set-SecureDataDirAcl",
    "Set-DataDirTreeAcl",
]


def _text() -> str:
    assert _SCRIPT is not None
    return _SCRIPT.read_text(encoding="utf-8")


def _json(names: list[str], body: str, tmp_path: Path, host: str = "pwsh") -> dict[str, object]:
    assert _SCRIPT is not None
    out = _ok(_extract(_SCRIPT, names, body), tmp_path, host)
    result: dict[str, object] = json.loads(out.strip().splitlines()[-1])
    return result


def _cases(
    names: list[str], cases: dict[str, str], tmp_path: Path, setup: str = "", host: str = "pwsh"
) -> dict:
    body = (
        setup
        + "  $res = [ordered]@{}\n"
        + "".join(f"  $res[{_psq(k)}] = [string]({v})\n" for k, v in cases.items())
        + "  $res | ConvertTo-Json -Compress\n"
    )
    return _json(names, body, tmp_path, host)


def _junction(link: Path, target: Path) -> None:
    subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(link), str(target)],
        check=True,
        capture_output=True,
    )


def _short_name(path: Path) -> str:
    # One string, not a list: a list's quoting escapes the inner quotes, which cmd then misreads.
    out = subprocess.run(
        f'cmd.exe /c for %I in ("{path}") do @echo %~sI',
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return out


# --- one spelling for a path (BACKLOG #4594 item 1) --------------------------------------------------


def test_comparable_path_reads_each_spelling_of_one_folder(tmp_path: Path) -> None:
    base = tmp_path / "Program Files Long Name" / "engine"
    base.mkdir(parents=True)
    b = str(base)
    cases = {
        "plain": f"ConvertTo-ComparablePath {_psq(b)}",
        "slash": f"ConvertTo-ComparablePath {_psq(b + chr(92))}",
        "dot": f"ConvertTo-ComparablePath {_psq(b + '.')}",
        "dotted_parent": f"ConvertTo-ComparablePath {_psq(str(base.parent) + '.' + chr(92) + 'engine')}",
        "prefix": f"ConvertTo-ComparablePath {_psq(chr(92) * 2 + '?' + chr(92) + b)}",
        "device": f"ConvertTo-ComparablePath {_psq(chr(92) * 2 + '.' + chr(92) + b)}",
        "dotdot": f"ConvertTo-ComparablePath {_psq(b + chr(92) + 'x' + chr(92) + '..')}",
    }
    got = _cases(_PATH_FNS, cases, tmp_path)
    for case, value in got.items():
        assert str(value).lower() == b.lower(), (case, value, b)


def test_a_trailing_dot_under_a_long_path_prefix_is_unread_not_trimmed(tmp_path: Path) -> None:
    """Under \\\\?\\ a trailing dot is part of the name, so trimming it would compare another folder
    as this one. Such a path is unread, and an unread path is never counted inside."""
    base = tmp_path / "root"
    base.mkdir()
    long_dot = "\\\\?\\" + str(base) + "."
    cases = {
        "dotted": f"ConvertTo-ComparablePath {_psq(long_dot)}",
        "containment": f"Get-PathContainment -Path {_psq(long_dot + chr(92) + 'x')} -Root {_psq(str(base))}",
        "pipe": f"ConvertTo-ComparablePath {_psq(chr(92) * 2 + '.' + chr(92) + 'pipe' + chr(92) + 'x')}",
    }
    got = _cases(_PATH_FNS, cases, tmp_path)
    assert got["dotted"] == "", got
    assert got["containment"] == "unread", got
    assert got["pipe"] == "", got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_short_name_reads_as_its_long_name(tmp_path: Path, host: str) -> None:
    """On both hosts: Windows PowerShell 5.1's GetFullPath leaves a short name as written when the
    path goes on past what exists, as the -NssmDir below the root does."""
    long = tmp_path / "AVeryLongFolderNameForShortNames" / "inner"
    long.mkdir(parents=True)
    short = _short_name(long)
    if short.lower() == str(long).lower() or "~" not in short:
        pytest.skip("SKIP (nothing run): this volume makes no 8.3 short names")
    got = _cases(
        _PATH_FNS,
        {
            "long": f"ConvertTo-ComparablePath {_psq(short)}",
            "inside": f"Get-PathContainment -Path {_psq(short + chr(92) + 'nssm')} -Root {_psq(str(long))}",
        },
        tmp_path,
        host=host,
    )
    assert str(got["long"]).lower() == str(long).lower(), (got, short)
    assert got["inside"] == "inside", (got, short)


def test_containment_is_at_or_inside_and_nothing_else(tmp_path: Path) -> None:
    root = tmp_path / "pf" / "engine"
    root.mkdir(parents=True)
    r = str(root)
    cases = {
        "equal": f"Get-PathContainment -Path {_psq(r)} -Root {_psq(r)}",
        "below": f"Get-PathContainment -Path {_psq(r + chr(92) + 'nssm')} -Root {_psq(r)}",
        "dotted": f"Get-PathContainment -Path {_psq(r + '.' + chr(92) + 'nssm')} -Root {_psq(r)}",
        "prefixed": f"Get-PathContainment -Path {_psq(chr(92) * 2 + '?' + chr(92) + r + chr(92) + 'nssm')} -Root {_psq(r)}",
        "sibling": f"Get-PathContainment -Path {_psq(r + '2')} -Root {_psq(r)}",
        "above": f"Get-PathContainment -Path {_psq(str(root.parent))} -Root {_psq(r)}",
    }
    got = _cases(_PATH_FNS, cases, tmp_path)
    assert got == {
        "equal": "inside",
        "below": "inside",
        "dotted": "inside",
        "prefixed": "inside",
        "sibling": "outside",
        "above": "outside",
    }, got


def test_the_lock_rule_sees_another_spelling_of_a_folder_it_holds(tmp_path: Path) -> None:
    """Get-LockPathProblem's holds and not-within rules go through the one helper, so a \\\\?\\
    spelling or a trailing dot of a folder it must keep out no longer passes them."""
    folder = tmp_path / "cfg"
    (folder / "data").mkdir(parents=True)
    f = str(folder)
    held = "\\\\?\\" + f + "\\data"
    outer = f + "."
    inner = folder / "data"
    cases = {
        "holds": f"Get-LockPathProblem -Path {_psq(f)} -Holds @({_psq(held)})",
        "within": f"Get-LockPathProblem -Path {_psq(str(inner))} -NotWithin @({_psq(outer)})",
        "clean": f"Get-LockPathProblem -Path {_psq(f)} -Holds @({_psq(str(tmp_path / 'other'))})",
    }
    got = _cases([*_PATH_FNS, "Get-LockPathProblem"], cases, tmp_path)
    assert "it holds" in str(got["holds"]), got
    assert "it is inside" in str(got["within"]), got
    assert got["clean"] == "", got


# --- the data directory's own rules (BACKLOG #6309, #4594 item 2) ------------------------------------


def _problem(
    tmp_path: Path, data: str, roots: list[str], setup: str = "", host: str = "pwsh"
) -> str:
    logs = data.rstrip("\\") + "\\logs"
    call = (
        f"Get-DataDirProblem -Path {_psq(data)} -LogDir {_psq(logs)} "
        f"-InstallRoot @({', '.join(_psq(r) for r in roots)})"
    )
    got = _cases(_DATA_FNS, {"p": call}, tmp_path, setup=setup, host=host)
    return str(got["p"])


def _remedy(problem: str) -> str:
    """The sentence after the problem, which tells the operator what to do."""
    return problem.split(". ", 1)[1] if ". " in problem else ""


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_clean_data_directory_has_no_problem(tmp_path: Path, host: str) -> None:
    """The control for every refusal below, on both hosts. A folder named like a log file is a
    folder like any other, and a plain file in it is fine."""
    root = str(tmp_path / "pf" / "engine")
    assert _problem(tmp_path, str(tmp_path / "new" / "MessageFoundry"), [root], host=host) == ""
    data = tmp_path / "Data.log"
    (data / "logs").mkdir(parents=True)
    (data / "logs" / "service.out.log").write_text("x", encoding="utf-8")
    (data / "messagefoundry.db").write_bytes(b"")
    assert _problem(tmp_path, str(data), [root], host=host) == ""


def test_a_hard_link_is_refused_on_windows_powershell_too(tmp_path: Path) -> None:
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    (tmp_path / "outside.txt").write_text("x", encoding="utf-8")
    (data / "store.db").hardlink_to(tmp_path / "outside.txt")
    got = _problem(tmp_path, str(data), [str(tmp_path / "pf")], host="powershell")
    assert "hard link" in got and "store.db" in got, got


@pytest.mark.parametrize("spelling", ["root", "dotdot"])
def test_a_volume_root_is_refused_in_any_spelling(tmp_path: Path, spelling: str) -> None:
    drive = str(tmp_path)[:3]
    data = drive if spelling == "root" else drive + "Windows\\.."
    got = _problem(tmp_path, data, [str(tmp_path / "pf")])
    assert "root of a volume" in got, got
    assert "below the volume root" in _remedy(got), got


@pytest.mark.parametrize("where", ["equal", "inside", "above"])
def test_the_data_directory_stays_apart_from_the_install_root(tmp_path: Path, where: str) -> None:
    root = tmp_path / "pf" / "MessageFoundry" / "engine"
    data = {
        "equal": str(root),
        "inside": str(root) + ".\\data",
        "above": str(root.parent),
    }[where]
    got = _problem(tmp_path, data, [str(root)])
    assert "engine install" in got, got
    assert str(root) in got, got
    assert "outside" in _remedy(got), got


def test_a_junction_above_the_data_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    _junction(link, real)
    got = _problem(tmp_path, str(link / "MessageFoundry"), [str(tmp_path / "pf")])
    assert str(link) in got and "junction" in got, got
    assert "no junction" in _remedy(got), got


def test_a_data_directory_that_is_a_junction_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "MessageFoundry"
    _junction(link, real)
    got = _problem(tmp_path, str(link), [str(tmp_path / "pf")])
    assert "is a junction" in got, got
    assert "points to" in _remedy(got), got


def test_a_junction_under_logs_is_refused_with_a_removal_that_keeps_its_target(
    tmp_path: Path,
) -> None:
    data = tmp_path / "MessageFoundry"
    (data / "logs").mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_text("x", encoding="utf-8")
    _junction(data / "logs" / "old", elsewhere)
    got = _problem(tmp_path, str(data), [str(tmp_path / "pf")])
    assert str(data / "logs" / "old") in got, got
    remedy = _remedy(got)
    assert f"    (Get-Item -LiteralPath '{data / 'logs' / 'old'}' -Force).Delete()" in remedy, got
    assert "Never use Remove-Item -Recurse" in remedy, got
    assert (elsewhere / "keep.txt").exists()


def test_a_logs_path_that_is_a_link_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _junction(data / "logs", elsewhere)
    got = _problem(tmp_path, str(data), [str(tmp_path / "pf")])
    assert str(data / "logs") in got and "the logs directory" in got, got
    assert f"(Get-Item -LiteralPath '{data / 'logs'}' -Force).Delete()" in _remedy(got), got


def test_a_hard_linked_file_in_the_data_directory_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "MessageFoundry"
    (data / "logs").mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    (data / "logs" / "service.out.log").hardlink_to(outside)
    got = _problem(tmp_path, str(data), [str(tmp_path / "pf")])
    assert "hard link" in got and "service.out.log" in got, got
    remedy = _remedy(got)
    # Every name is printed, and the operator chooses: the name outside may be a program's own
    # file, so the remedy never says to remove it only because it is outside.
    assert f"    Remove-Item -LiteralPath '{outside}'" in remedy, got
    assert f"    Remove-Item -LiteralPath '{data / 'logs' / 'service.out.log'}'" in remedy, got
    assert "not made on purpose" in remedy and "program's own file" in remedy, got


def test_a_hard_link_whose_names_all_stay_inside_is_not_refused(tmp_path: Path) -> None:
    """A second name inside the data directory, such as one an interrupted restore left, shares
    the access list only with the data directory's own file, so the lockdown reaches nothing else."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    (data / "store.db").write_text("x", encoding="utf-8")
    (data / "store.db.staging").hardlink_to(data / "store.db")
    assert _problem(tmp_path, str(data), [str(tmp_path / "pf")]) == ""


def test_link_names_lists_every_name_of_a_file(tmp_path: Path) -> None:
    one = tmp_path / "a.txt"
    one.write_text("x", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").hardlink_to(one)
    body = (
        f"  $res = [ordered]@{{ names = @(Get-FileLinkName -Path {_psq(str(one))}) }}\n"
        "  $res | ConvertTo-Json -Compress\n"
    )
    got = _json(["Get-FileLinkName"], body, tmp_path)
    names = sorted(str(n).lower() for n in got["names"])  # type: ignore[attr-defined]
    assert names == sorted([str(one).lower(), str(tmp_path / "sub" / "b.txt").lower()]), got


def test_a_file_whose_link_count_cannot_be_read_is_refused(tmp_path: Path) -> None:
    """An empty link type is what a single-named file and an unread one both show, so the count is
    read on its own, and a file whose count cannot be read is refused as unread."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    (data / "store.db").write_bytes(b"")
    stub = "  function Get-FileLinkState { param($Path) 'unread' }\n"
    assert _SCRIPT is not None
    body = (
        stub
        + f"  $res = [ordered]@{{ p = [string](Get-DataDirProblem -Path {_psq(str(data))} "
        + f"-LogDir {_psq(str(data / 'logs'))} -InstallRoot @({_psq(str(tmp_path / 'pf'))})) }}\n"
        + "  $res | ConvertTo-Json -Compress\n"
    )
    got = _json(_DATA_FNS, body, tmp_path)
    assert "could not be read" in str(got["p"]) and "store.db" in str(got["p"]), got


def test_link_state_reads_single_hard_and_unread(tmp_path: Path) -> None:
    one = tmp_path / "one.txt"
    one.write_text("x", encoding="utf-8")
    two = tmp_path / "two.txt"
    two.write_text("x", encoding="utf-8")
    (tmp_path / "two-again.txt").hardlink_to(two)
    got = _cases(
        ["Get-FileLinkState"],
        {
            "single": f"Get-FileLinkState -Path {_psq(str(one))}",
            "hard": f"Get-FileLinkState -Path {_psq(str(two))}",
            "missing": f"Get-FileLinkState -Path {_psq(str(tmp_path / 'none.txt'))}",
        },
        tmp_path,
    )
    # A file gone by the time it is read (a log rotated while the service still runs) has nothing
    # to lock, so it is absent, not unread; a file in a folder that cannot be listed stays unread.
    assert got == {"single": "single", "hard": "hardlink", "missing": "absent"}, got


def test_a_file_gone_since_the_listing_is_skipped_not_refused(tmp_path: Path) -> None:
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    (data / "service.out.log").write_text("x", encoding="utf-8")
    stub = "  function Get-FileLinkState { param($Path) 'absent' }\n"
    assert _SCRIPT is not None
    body = (
        stub
        + f"  $res = [ordered]@{{ p = [string](Get-DataDirProblem -Path {_psq(str(data))} "
        + f"-LogDir {_psq(str(data / 'logs'))} -InstallRoot @({_psq(str(tmp_path / 'pf'))})) }}\n"
        + "  $res | ConvertTo-Json -Compress\n"
    )
    got = _json(_DATA_FNS, body, tmp_path)
    assert got["p"] == "", got


def test_the_data_directory_may_not_be_or_hold_a_folder_windows_uses(tmp_path: Path) -> None:
    system = tmp_path / "Windows"
    system.mkdir()
    cases = {
        "equal": (
            f"Get-DataDirProblem -Path {_psq(str(system))} -LogDir {_psq(str(system / 'logs'))} "
            f"-InstallRoot @() -NotHolding @({_psq(str(system))})"
        ),
        "holds": (
            f"Get-DataDirProblem -Path {_psq(str(tmp_path))} -LogDir {_psq(str(tmp_path / 'logs'))} "
            f"-InstallRoot @() -NotHolding @({_psq(str(system))})"
        ),
        "inside": (
            f"Get-DataDirProblem -Path {_psq(str(system / 'MessageFoundry'))} "
            f"-LogDir {_psq(str(system / 'MessageFoundry' / 'logs'))} "
            f"-InstallRoot @() -NotHolding @({_psq(str(system))})"
        ),
    }
    got = _cases(_DATA_FNS, cases, tmp_path)
    for case in ("equal", "holds"):
        assert str(system) in str(got[case]) and "Windows or a program" in str(got[case]), got
        assert "below" in _remedy(str(got[case])), got
    assert got["inside"] == "", got


@pytest.mark.parametrize("where", ["equal", "data_inside_config", "config_inside_data", "apart"])
def test_the_data_directory_stays_apart_from_config_in_both_directions(
    tmp_path: Path, where: str
) -> None:
    """-Config holds modules the service loads and administrators run through check and dryrun,
    so -DataDir may not be it, sit inside it or hold it; each refusal says to keep -DataDir
    outside -Config, never to put it below -Config. Two separate folders are the control."""
    config = tmp_path / "hl7" / "config"
    config.mkdir(parents=True)
    data = {
        "equal": config,
        "data_inside_config": config / "MessageFoundry",
        "config_inside_data": tmp_path / "hl7",
        "apart": tmp_path / "MessageFoundry",
    }[where]
    call = (
        f"Get-DataDirProblem -Path {_psq(str(data))} -LogDir {_psq(str(data / 'logs'))} "
        f"-InstallRoot @() -ConfigDir {_psq(str(config))}"
    )
    got = str(_cases(_DATA_FNS, {"p": call}, tmp_path)["p"])
    if where == "apart":
        assert got == "", got
        return
    assert "-Config" in got and str(config) in got, got
    assert "Keep -DataDir outside -Config" in _remedy(got), got
    assert "below" not in got, got


def test_the_installer_keeps_the_data_directory_off_nssm_and_system_folders() -> None:
    text = _text()
    call = text.index("$dataProblem = Get-DataDirProblem -Path $DataDir -LogDir $LogDir")
    line = text[call : text.index("\n", call)]
    assert "$NssmDir" in line, line
    assert "-NotHolding $DataNotHolding" in line and "-NotWithin $DataNotWithin" in line, line
    # Administrators run the config through check and dryrun, so it is kept apart in both
    # directions, by its own check rather than the not-holding list's "below it" remedy.
    assert "-ConfigDir $Config" in line, line
    held = text.index("$DataNotHolding = @(")
    within = text.index("$DataNotWithin = @(")
    assert held < call and within < call
    block = text[held : text.index("\n\n", held)]
    assert "$env:ProgramData" in block and "$RepoRoot" in block, block
    assert "$Config" not in text[held : text.index("\n", held)], block
    block = text[within : text.index("\n\n", within)]
    for folder in ("$env:SystemRoot", "$env:ProgramFiles", "${env:ProgramFiles(x86)}"):
        assert folder in block, (folder, block)


def test_the_data_directory_may_not_sit_inside_a_program_folder(tmp_path: Path) -> None:
    pf = tmp_path / "Program Files"
    (pf / "SomeTool").mkdir(parents=True)
    tool = pf / "SomeTool"
    call = (
        f"Get-DataDirProblem -Path {_psq(str(tool))} -LogDir {_psq(str(tool / 'logs'))} "
        f"-InstallRoot @() -NotWithin @({_psq(str(pf))})"
    )
    got = _cases(_DATA_FNS, {"p": call}, tmp_path)
    assert str(pf) in str(got["p"]) and "inside" in str(got["p"]), got


def test_an_install_root_that_cannot_be_read_is_named_as_the_one_to_fix(tmp_path: Path) -> None:
    root = "\\\\?\\" + str(tmp_path / "nssm") + "."
    got = _problem(tmp_path, str(tmp_path / "MessageFoundry"), [root])
    assert "could not be compared" in got, got
    assert "Spell -DataDir and" in got, got


def test_a_file_reparse_point_is_not_called_a_link_to_delete_unless_it_reads_as_one() -> None:
    """A deduplicated, compressed or cloud file is a reparse point too, and it is data: the
    remedy to delete it is given only for a file whose LinkType reads SymbolicLink."""
    text = _text()
    start = text.index("function Get-DataDirProblem {")
    body = text[start : text.index("\n}\n", start)]
    assert '"SymbolicLink"' in body, body
    assert "fsutil reparsepoint query" in body, body
    warn = text.index("The lockdown of '$DataDir' did not reach everything already in it")
    assert "fsutil reparsepoint query" in text[warn : warn + 800]


def test_the_lockdown_reads_a_queued_folder_again_before_listing_it() -> None:
    text = _text()
    start = text.index("function Set-DataDirTreeAcl {")
    body = text[start : text.index("\n}\n", start)]
    assert "changed while it was being locked" in body, body


def test_each_refusal_carries_its_own_remedy(tmp_path: Path) -> None:
    """A shared 'pass -DataDir with a folder of its own' would tell an operator to strand a
    reinstall's queued messages for a fault that a removal fixes."""
    real = tmp_path / "real"
    real.mkdir()
    _junction(tmp_path / "link", real)
    junction_logs = tmp_path / "j"
    (junction_logs / "logs").mkdir(parents=True)
    _junction(junction_logs / "logs" / "old", real)
    linked = tmp_path / "h"
    linked.mkdir()
    (tmp_path / "o.txt").write_text("x", encoding="utf-8")
    (linked / "x.log").hardlink_to(tmp_path / "o.txt")
    root = tmp_path / "pf" / "engine"
    problems = [
        _problem(tmp_path, str(tmp_path)[:3], [str(root)]),
        _problem(tmp_path, str(root / "data"), [str(root)]),
        _problem(tmp_path, str(tmp_path / "link" / "MessageFoundry"), [str(root)]),
        _problem(tmp_path, str(junction_logs), [str(root)]),
        _problem(tmp_path, str(linked), [str(root)]),
    ]
    remedies = [_remedy(p) for p in problems]
    assert all(remedies), problems
    assert len(set(remedies)) == len(remedies), remedies
    for p in problems:
        assert "folder of its own" not in p, p


# --- a remedy an administrator pastes carries each name as one literal ------------------------------

# A name read from the data directory, or from fsutil's link list, holding a quote, a subexpression,
# a backtick and a smart quote: each one ended or broke out of the old quoting, so pasting the old
# remedy into an elevated PowerShell would have run the embedded command or re-targeted the remedy.
_HOSTILE = "o'k $(Write-Output pwned) `n ’x"

# Each command line of a refusal, which starts with four spaces, is parsed, never run. A line fails
# when it does not parse, holds other than one command, or holds a subexpression, a variable or an
# expandable string; and a constant holding part of the name but not all of it is a fragment.
_PARSE_REMEDY = r"""
  $check = {
    param([string]$Problem, [string[]]$Expected)
    $lines = @($Problem -split "`r?`n" | Where-Object { $_.StartsWith('    ') })
    $hits = New-Object int[] $Expected.Count
    $bad = @()
    foreach ($line in $lines) {
      $tokens = $null; $errs = $null
      $ast = [System.Management.Automation.Language.Parser]::ParseInput($line, [ref]$tokens, [ref]$errs)
      if (@($errs).Count) { $bad += 'parse' }
      $cmds = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true))
      if ($cmds.Count -ne 1) { $bad += "commands=$($cmds.Count)" }
      foreach ($t in @([System.Management.Automation.Language.SubExpressionAst],
                       [System.Management.Automation.Language.VariableExpressionAst],
                       [System.Management.Automation.Language.ExpandableStringExpressionAst])) {
        if (@($ast.FindAll({ param($a) $a -is $t }.GetNewClosure(), $true)).Count) { $bad += $t.Name }
      }
      foreach ($c in @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))) {
        for ($i = 0; $i -lt $Expected.Count; $i++) {
          if ("$($c.StringConstantType)" -eq 'SingleQuoted' -and $c.Value -ceq $Expected[$i]) { $hits[$i]++ }
        }
        if ($c.Value.Contains('pwned') -and -not ($Expected -ccontains $c.Value)) { $bad += 'fragment' }
      }
    }
    [ordered]@{ lines = $lines.Count; bad = @($bad); hits = @($hits)
      text = ($Problem -replace '[^\x20-\x7E\r\n]', '?') }
  }
"""


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize(
    "case", ["reparse_file", "link_file", "link_folder", "names_unread", "outside", "unread"]
)
def test_a_remedy_carries_a_hostile_name_as_one_literal(
    tmp_path: Path, host: str, case: str
) -> None:
    """Every remedy that names a real item renders its path as one single-quoted literal equal to
    the path. The walk's listing and the link reads are stubbed, so the hostile names exist only
    in memory; nothing is run but the parser."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    encoded = base64.b64encode(_HOSTILE.encode("utf-8")).decode("ascii")
    child = {
        "reparse_file": "@{ PSIsContainer = $false; Attributes = 'ReparsePoint'; LinkType = '' }",
        "link_file": "@{ PSIsContainer = $false; Attributes = 'ReparsePoint'; LinkType = 'SymbolicLink' }",
        "link_folder": "@{ PSIsContainer = $true; Attributes = 'Directory, ReparsePoint'; LinkType = 'Junction' }",
    }.get(case, "@{ PSIsContainer = $false; Attributes = 'Normal'; LinkType = '' }")
    stubs = {
        "names_unread": "function Get-FileLinkState { 'hardlink' }; function Get-FileLinkName { $null }",
        "outside": "function Get-FileLinkState { 'hardlink' }; function Get-FileLinkName { @($weird, $outside) }; "
        "function Get-FileIdentity { '0x1' }",
        "unread": "function Get-FileLinkState { 'unread' }",
    }.get(case, "")
    body = (
        _PARSE_REMEDY
        + f"  $name = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))\n"
        + f"  $data = {_psq(str(data))}\n"
        + "  $weird = Join-Path $data $name\n"
        + f"  $outside = Join-Path {_psq(str(tmp_path / 'elsewhere'))} $name\n"
        + f"  $props = {child}\n"
        + "  $props.FullName = $weird\n"
        + "  $props.Attributes = [System.IO.FileAttributes]$props.Attributes\n"
        + "  $fake = [pscustomobject]$props\n"
        + "  $p = & {\n"
        + "    function Get-ChildItem { param($LiteralPath, [switch]$Force)"
        + " if ($LiteralPath -eq $data) { $fake } }\n"
        + f"    {stubs}\n"
        + "    [string](Get-DataDirProblem -Path $data -LogDir (Join-Path $data 'logs') -InstallRoot @())\n"
        + "  }\n"
        + "  $expected = if ("
        + _psq(case)
        + " -eq 'outside') { @($weird, $outside) } else { @($weird) }\n"
        + "  & $check $p $expected | ConvertTo-Json -Compress\n"
    )
    got = _json(_DATA_FNS, body, tmp_path, host)
    assert got["lines"], f"no remedy command on a line of its own: {got}"
    assert got["bad"] == [], got
    hits = got["hits"]
    assert isinstance(hits, list) and all(h >= 1 for h in hits), got


# --- a name ending in a dot or a space gets no remedy command ----------------------------------------

# Remove-Item, Get-Item, fsutil and icacls read such a name as a sibling, such as the store's own
# file, so a command naming it would act on the wrong file. The listing and the link reads are
# stubbed: Windows APIs normalize such a name, so it exists here only in memory.
_REMEDY_TOKENS = ("Remove-Item -LiteralPath", ".Delete()", "fsutil ", "icacls ")


def _stubbed_problem(tmp_path: Path, leaf: str, kind: str) -> tuple[str, str]:
    """The refusal for one stubbed item named $leaf, and that item's full path. "walked" puts a
    file two folders down the walk, "junction" a folder link one down, and "fsutil" puts a plain
    file in the data directory whose second name, outside it, is $leaf."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    sub = data / "sub"
    hostile = {
        "walked": sub / "x",
        "junction": data / "x",
        "fsutil": tmp_path / "elsewhere" / "x",
    }[kind]
    hostile_path = str(hostile.parent) + "\\" + leaf
    stubs = {
        "walked": "function Get-FileLinkState { 'unread' }",
        "junction": "function Get-FileLinkState { 'unread' }",
        "fsutil": "function Get-FileLinkState { 'hardlink' }; "
        "function Get-FileLinkName { @($file.FullName, $hostile) }; "
        "function Get-FileIdentity { '0x1' }",
    }[kind]
    listing = {
        "walked": (
            "if ($LiteralPath -eq $data) { $folder } "
            "elseif ($LiteralPath -eq $folder.FullName) { $file } "
        ),
        "junction": "if ($LiteralPath -eq $data) { $file } ",
        "fsutil": "if ($LiteralPath -eq $data) { $file } ",
    }[kind]
    file_props = (
        "@{ PSIsContainer = $true; Attributes = [System.IO.FileAttributes]'Directory, ReparsePoint';"
        " LinkType = 'Junction'; FullName = $hostile }"
        if kind == "junction"
        else "@{ PSIsContainer = $false; Attributes = [System.IO.FileAttributes]'Normal';"
        " LinkType = ''; FullName = $(if ($kind -eq 'fsutil') { Join-Path $data 'store.db' }"
        " else { $hostile }) }"
    )
    body = (
        f"  $data = {_psq(str(data))}\n"
        + f"  $hostile = {_psq(hostile_path)}\n"
        + f"  $kind = {_psq(kind)}\n"
        + "  $folder = [pscustomobject]@{ PSIsContainer = $true; "
        + f"Attributes = [System.IO.FileAttributes]'Directory'; LinkType = ''; FullName = {_psq(str(sub))} }}\n"
        + f"  $file = [pscustomobject]{file_props}\n"
        + "  $p = & {\n"
        + f"    function Get-ChildItem {{ param($LiteralPath, [switch]$Force) {listing}}}\n"
        + f"    {stubs}\n"
        + "    [string](Get-DataDirProblem -Path $data -LogDir (Join-Path $data 'logs') -InstallRoot @())\n"
        + "  }\n"
        + "  [ordered]@{ p = $p } | ConvertTo-Json -Compress\n"
    )
    return str(_json(_DATA_FNS, body, tmp_path)["p"]), hostile_path


@pytest.mark.parametrize(
    ("leaf", "kind"),
    [
        ("messagefoundry.db.", "walked"),
        ("messagefoundry.db ", "walked"),
        ("logs.", "junction"),
        ("messagefoundry.db.", "fsutil"),
        ("messagefoundry.db ", "fsutil"),
    ],
)
def test_a_name_ending_in_a_dot_or_a_space_is_refused_with_no_command(
    tmp_path: Path, leaf: str, kind: str
) -> None:
    """A walked name, a nested one included, or a name fsutil lists, ending in a dot or a space is
    refused with its own message, and no remedy command names it: following one would act on the
    name Windows tools read instead, such as the store's own messagefoundry.db."""
    got, hostile = _stubbed_problem(tmp_path, leaf, kind)
    assert "ends in a dot or a space" in got, got
    assert "different file" in got and "exact name" in got, got
    assert hostile in got, got
    for token in _REMEDY_TOKENS:
        assert token not in got, (token, got)
    assert not [line for line in got.splitlines() if line.startswith("    ")], got


@pytest.mark.parametrize("kind", ["walked", "fsutil"])
def test_an_ordinary_name_still_gets_its_remedy_command(tmp_path: Path, kind: str) -> None:
    """The control for the refusal above: the same stubbed items under an ordinary name get the
    remedy command they always had."""
    got, hostile = _stubbed_problem(tmp_path, "messagefoundry.db", kind)
    assert "ends in a dot or a space" not in got, got
    line = {
        "walked": f"    fsutil hardlink list '{hostile}'",
        "fsutil": f"    Remove-Item -LiteralPath '{hostile}'",
    }[kind]
    assert line in got.splitlines(), got


# The real Get-FileLinkName, with fsutil stubbed: the script calls fsutil by its full path under
# the system directory, so an alias of that path names a stub function, on both hosts. The stub
# sets $LASTEXITCODE, which Get-FileLinkName reads, and emits each listed name with a CRLF ending.
_FSUTIL_STUB = (
    "    function Invoke-StubFsutil { $global:LASTEXITCODE = 0; foreach ($l in $lines) { $l } }\n"
    "    Set-Alias -Name (Join-Path ([Environment]::SystemDirectory) 'fsutil.exe')"
    " -Value Invoke-StubFsutil\n"
)


def _fsutil_lines(paths: list[str]) -> str:
    """A PowerShell array of fsutil hardlink list lines for $paths: each name from the volume's
    root, ending in CRLF, with an empty line and a bare line ending among them."""
    items = ['""', '"`r`n"']
    items += [_psq("\\" + str(Path(p).relative_to(Path(p).anchor))) + ' + "`r`n"' for p in paths]
    return "@(" + ", ".join(items) + ")"


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_link_names_keep_a_listed_trailing_space_or_dot(tmp_path: Path, host: str) -> None:
    """Get-FileLinkName removes only each fsutil line's ending, so a name ending in a space or a
    dot reaches the dot-or-space check as fsutil listed it, and an ordinary name is unchanged."""
    base = tmp_path / "links"
    names = [str(base / "plain.db"), str(base / "space.db "), str(base / "dot.db.")]
    body = (
        f"  $lines = {_fsutil_lines(names)}\n"
        + "  $got = & {\n"
        + _FSUTIL_STUB
        + f"    @(Get-FileLinkName -Path {_psq(names[0])})\n"
        + "  }\n"
        + "  [ordered]@{ names = @($got) } | ConvertTo-Json -Compress\n"
    )
    got = _json(["Get-FileLinkName"], body, tmp_path, host)
    assert got["names"] == names, got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_a_trailing_space_name_fsutil_lists_is_refused_with_no_command(
    tmp_path: Path, host: str
) -> None:
    """End to end through the real Get-FileLinkName: a second name fsutil lists, outside the data
    directory and ending in a space, is refused with the dot-or-space message and no command."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    store = str(data / "store.db")
    hostile = str(tmp_path / "elsewhere") + "\\messagefoundry.db "
    body = (
        f"  $data = {_psq(str(data))}\n"
        + f"  $lines = {_fsutil_lines([store, hostile])}\n"
        + "  $file = [pscustomobject]@{ PSIsContainer = $false; "
        + "Attributes = [System.IO.FileAttributes]'Normal'; LinkType = ''; "
        + f"FullName = {_psq(store)} }}\n"
        + "  $p = & {\n"
        + "    function Get-ChildItem { param($LiteralPath, [switch]$Force) "
        + "if ($LiteralPath -eq $data) { $file } }\n"
        + "    function Get-FileLinkState { 'hardlink' }\n"
        + _FSUTIL_STUB
        + "    [string](Get-DataDirProblem -Path $data -LogDir (Join-Path $data 'logs') -InstallRoot @())\n"
        + "  }\n"
        + "  [ordered]@{ p = $p } | ConvertTo-Json -Compress\n"
    )
    got = str(_json(_DATA_FNS, body, tmp_path, host)["p"])
    assert "ends in a dot or a space" in got, got
    assert f"'{hostile}'" in got, got
    for token in _REMEDY_TOKENS:
        assert token not in got, (token, got)
    assert not [line for line in got.splitlines() if line.startswith("    ")], got


def _listed_problem(tmp_path: Path, data: Path, store: str, second: str, host: str) -> str:
    """The refusal for one stubbed file $store in $data whose second name, as the real
    Get-FileLinkName reads it from a stubbed fsutil, is $second."""
    body = (
        f"  $data = {_psq(str(data))}\n"
        + f"  $lines = {_fsutil_lines([store, second])}\n"
        + "  $file = [pscustomobject]@{ PSIsContainer = $false; "
        + "Attributes = [System.IO.FileAttributes]'Normal'; LinkType = ''; "
        + f"FullName = {_psq(store)} }}\n"
        + "  $p = & {\n"
        + "    function Get-ChildItem { param($LiteralPath, [switch]$Force) "
        + "if ($LiteralPath -eq $data) { $file } }\n"
        + "    function Get-FileLinkState { 'hardlink' }\n"
        + _FSUTIL_STUB
        + "    [string](Get-DataDirProblem -Path $data -LogDir (Join-Path $data 'logs') -InstallRoot @())\n"
        + "  }\n"
        + "  [ordered]@{ p = $p } | ConvertTo-Json -Compress\n"
    )
    return str(_json(_DATA_FNS, body, tmp_path, host)["p"])


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize(
    "second",
    [
        # A middle folder ending in a dot or a space: Windows drops it from each segment, so a
        # printed Remove-Item would name another file.
        "elsewhere.\\messagefoundry.db",
        "elsewhere \\messagefoundry.db",
        # A sibling folder named like the data directory plus a dot reads as inside it once
        # normalized, so the check runs before the inside-or-outside test.
        "MessageFoundry.\\store.db",
    ],
)
def test_a_listed_name_with_a_middle_part_ending_in_a_dot_or_a_space_is_refused(
    tmp_path: Path, host: str, second: str
) -> None:
    """Every part of a name fsutil lists is checked, not only the last, and before the name is
    judged inside or outside the data directory: the refusal names it and gives no command."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    store = str(data / "store.db")
    hostile = str(tmp_path) + "\\" + second
    got = _listed_problem(tmp_path, data, store, hostile, host)
    assert "ends in a dot or a space" in got, got
    assert "different file" in got and "exact name" in got, got
    assert f"'{hostile}'" in got, got
    for token in _REMEDY_TOKENS:
        assert token not in got, (token, got)
    assert not [line for line in got.splitlines() if line.startswith("    ")], got


# fsutil stubbed for both reads: "hardlink list" emits $lines, and "file queryfileid <path>" prints
# the ID $ids holds for that path, or fails with exit code 1 when it holds none.
_FSUTIL_ID_STUB = (
    "    function Invoke-StubFsutil {\n"
    "      if ($args[0] -eq 'file') {\n"
    "        $id = $ids[[string]$args[2]]\n"
    '        if ($id) { $global:LASTEXITCODE = 0; "File ID is $id" }\n'
    "        else { $global:LASTEXITCODE = 1; 'Error 2: The system cannot find the file specified.' }\n"
    "        return\n"
    "      }\n"
    "      $global:LASTEXITCODE = 0; foreach ($l in $lines) { $l }\n"
    "    }\n"
    "    Set-Alias -Name (Join-Path ([Environment]::SystemDirectory) 'fsutil.exe')"
    " -Value Invoke-StubFsutil\n"
)


def _identity_problem(
    tmp_path: Path, host: str, second_id: str, store_id: str = "0x00a1"
) -> tuple[str, str, str]:
    """The refusal for a stubbed file store.db in the data directory whose second name, outside
    it, the real Get-FileLinkName reads from a stubbed fsutil. Both names are real files, as a
    name on a substituted drive is; the stubbed fsutil gives store.db the ID $store_id and the
    second name $second_id, each no ID when it is empty."""
    data = tmp_path / "MessageFoundry"
    data.mkdir()
    store = data / "store.db"
    store.write_bytes(b"")
    (tmp_path / "elsewhere").mkdir()
    second = tmp_path / "elsewhere" / "program.dat"
    second.write_bytes(b"")
    pairs = [(store, store_id), (second, second_id)]
    ids = "@{ " + "; ".join(f"{_psq(str(p))} = {_psq(i)}" for p, i in pairs if i) + " }"
    body = (
        f"  $data = {_psq(str(data))}\n"
        + f"  $lines = {_fsutil_lines([str(store), str(second)])}\n"
        + f"  $ids = {ids}\n"
        + "  $file = [pscustomobject]@{ PSIsContainer = $false; "
        + "Attributes = [System.IO.FileAttributes]'Normal'; LinkType = ''; "
        + f"FullName = {_psq(str(store))} }}\n"
        + "  $p = & {\n"
        + "    function Get-ChildItem { param($LiteralPath, [switch]$Force) "
        + "if ($LiteralPath -eq $data) { $file } }\n"
        + "    function Get-FileLinkState { 'hardlink' }\n"
        + _FSUTIL_ID_STUB
        + "    [string](Get-DataDirProblem -Path $data -LogDir (Join-Path $data 'logs') -InstallRoot @())\n"
        + "  }\n"
        + "  [ordered]@{ p = $p } | ConvertTo-Json -Compress\n"
    )
    return str(_json(_DATA_FNS, body, tmp_path, host)["p"]), str(store), str(second)


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("second_id", ["0x00b2", ""], ids=["differs", "unread"])
def test_a_listed_name_that_opens_another_file_gets_no_command(
    tmp_path: Path, host: str, second_id: str
) -> None:
    """On a substituted or remapped drive, a name fsutil lists, spelled on the drive of the file
    the walk reached, can open another file. When a listed name's file ID differs from the found
    file's, or cannot be read, the refusal names it and prints no command, which could delete that
    other file."""
    got, _store, second = _identity_problem(tmp_path, host, second_id)
    assert "does not open the same file as the item found" in got, got
    assert f"'{second}'" in got, got
    assert "substituted or remapped drive" in got and "real volume" in got, got
    for token in _REMEDY_TOKENS:
        assert token not in got, (token, got)
    assert not [line for line in got.splitlines() if line.startswith("    ")], got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
@pytest.mark.parametrize("second_id", ["0x00a1", ""], ids=["second-reads", "second-unread"])
def test_an_unreadable_id_of_the_found_file_gets_its_own_refusal(
    tmp_path: Path, host: str, second_id: str
) -> None:
    """When the found file's own ID cannot be read, no listed name can be shown to open it, and a
    substituted drive is not the cause: the refusal says the file's identity could not be read,
    names why that happens, and prints no command."""
    got, _store, _second = _identity_problem(tmp_path, host, second_id, store_id="")
    assert "its file ID could not be read" in got, got
    assert "does not answer it" in got, got
    assert "substituted" not in got and "remapped" not in got, got
    assert "does not open the same file" not in got, got
    for token in _REMEDY_TOKENS:
        assert token not in got, (token, got)
    assert not [line for line in got.splitlines() if line.startswith("    ")], got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_listed_names_that_open_the_found_file_get_their_commands(
    tmp_path: Path, host: str
) -> None:
    """The control for the refusal above: when every listed name reads the found file's ID, each
    name gets its one Remove-Item line, as before."""
    got, store, second = _identity_problem(tmp_path, host, "0x00A1")
    assert "does not open the same file" not in got, got
    lines = got.splitlines()
    assert f"    Remove-Item -LiteralPath '{store}'" in lines, got
    assert f"    Remove-Item -LiteralPath '{second}'" in lines, got


@pytest.mark.parametrize("host", ["pwsh", "powershell"])
def test_the_dot_or_space_test_reads_every_part_but_the_root(tmp_path: Path, host: str) -> None:
    """The one dot-or-space test: an ordinary path and a bare root pass; a last, middle or first
    part ending in a dot or a space, or a '.' or '..' part, is caught, in either slash."""
    table = {
        "C:\\data\\MessageFoundry\\store.db": False,
        "C:\\": False,
        "C:": False,
        "\\\\?\\C:\\": False,
        "\\\\server\\share\\": False,
        "D:/data/store.db": False,
        "": False,
        "C:\\data\\store.db.": True,
        "C:\\data\\store.db ": True,
        "C:\\other.\\y.db": True,
        "C:\\other \\y.db": True,
        "D:/other./y.db": True,
        "C:\\first.\\b\\c.db": True,
        "\\\\?\\C:\\first \\c.db": True,
        "\\\\server\\share\\a.\\b.db": True,
        "C:\\a\\..\\b.db": True,
        "C:\\a\\.\\b.db": True,
        "store.db.": True,
        "store.db": False,
    }
    got = _cases(
        ["Test-PathSegmentDotOrSpace"],
        {p: f"Test-PathSegmentDotOrSpace {_psq(p)}" for p in table},
        tmp_path,
        host=host,
    )
    assert got == {p: str(v) for p, v in table.items()}, got


def test_the_post_lockdown_warning_gives_the_preflight_removal_and_no_cmd() -> None:
    """In cmd a name holding an ampersand, a caret or a percent sign splits or rewrites the
    command, so the warning gives the same removal the preflight refusals and SERVICE.md give."""
    text = _text()
    warn = text.index("The lockdown of '$DataDir' did not reach everything already in it")
    block = text[warn : text.index("\n}\n", warn)]
    assert "cmd /c" not in block, block
    assert "(Get-Item -LiteralPath '<path>' -Force).Delete()" in block, block


# --- Get-BroadAclResidue reads an unread ACL as unread (BACKLOG #6309) --------------------------------


def test_an_acl_that_cannot_be_read_is_not_a_clean_one(tmp_path: Path) -> None:
    missing = str(tmp_path / "gone[1]")
    body = (
        f"  $res = [ordered]@{{ names = @(Get-BroadAclResidue -Path {_psq(missing)}); "
        f"sids = @(Get-BroadAclResidue -Path {_psq(missing)} -Sid) }}\n"
        "  $res | ConvertTo-Json -Compress\n"
    )
    got = _json(["Get-BroadAclResidue", "Get-DaclEntry"], body, tmp_path)
    names = got["names"]
    assert isinstance(names, list) and len(names) == 1, got
    assert "could not be read" in str(names[0]) and missing in str(names[0]), got
    # Nothing to remove by SID; every -Sid caller reads the list back without -Sid after.
    assert got["sids"] == [], got


# --- the lockdown reaches the log directory and the files already there (BACKLOG #6309) -------------


def _tree_lockdown(tmp_path: Path, log_spelling: str = "") -> dict[str, object]:
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}" / "MessageFoundry"
    logs = data / "logs"
    logs.mkdir(parents=True)
    (logs / "service.out.log").write_text("x", encoding="utf-8")
    (data / "messagefoundry.db").write_bytes(b"")
    log_dir = log_spelling.replace("{data}", str(data)) if log_spelling else str(logs)
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  $logs = {_psq(str(logs))}
  $logDir = {_psq(log_dir)}
  $log = Join-Path $logs 'service.out.log'
  $db = Join-Path $data 'messagefoundry.db'
  $users = 'S-1-5-32-545'
  $sids = {{ param($p) @((Get-Acl -LiteralPath $p).Access | ForEach-Object {{
      try {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }}
      catch {{ "$($_.IdentityReference)" }} }}) }}
  try {{
    # Each item already there carries its own list: inheritance off, and Users granted read.
    foreach ($p in @($logs, $log, $db)) {{
      & icacls $p /inheritance:r /grant:r "${{me}}:F" "*${{users}}:R" | Out-Null
    }}
    $before = [ordered]@{{ logs = @(& $sids $logs); log = @(& $sids $log); db = @(& $sids $db) }}
    $null = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    $problems = @(Set-DataDirTreeAcl -Path $data -LogDir $logDir -Account $me)
    $res = [ordered]@{{
      before = $before
      logs = @(& $sids $logs); log = @(& $sids $log); db = @(& $sids $db)
      logsProtected = (Get-Acl -LiteralPath $logs).AreAccessRulesProtected
      logProtected = (Get-Acl -LiteralPath $log).AreAccessRulesProtected
      dbProtected = (Get-Acl -LiteralPath $db).AreAccessRulesProtected
      problems = @($problems)
    }}
    $res | ConvertTo-Json -Depth 4 -Compress
  }} finally {{
    & icacls (Split-Path -Parent $data) /inheritance:e /grant "${{me}}:(OI)(CI)F" /T /C | Out-Null
  }}
"""
    return _json(_TREE_FNS, body, tmp_path)


def test_the_log_directory_and_the_files_already_there_lose_a_broad_grant(
    tmp_path: Path,
) -> None:
    got = _tree_lockdown(tmp_path)
    before = got["before"]
    assert isinstance(before, dict)
    for item in ("logs", "log", "db"):
        assert "S-1-5-32-545" in before[item], f"CONTROL FAILED: Users was not on {item}: {got}"
        after = got[item]
        assert isinstance(after, list), got
        assert "S-1-5-32-545" not in after, f"Users still reaches {item} (BACKLOG #6309): {got}"
    # The installer's own log directory and log files go back to what the data directory gives.
    assert got["logsProtected"] is False and got["logProtected"] is False, got
    # Any other file keeps its own list, less the broad entries: the engine may have made it tighter.
    assert got["dbProtected"] is True, got
    assert got["problems"] == [], got


def _engine_items_lockdown(tmp_path: Path) -> dict[str, object]:
    """A folder the engine made owner-only (os.mkdir mode 0o700 writes SYSTEM, Administrators and
    OWNER RIGHTS), and the public certificate it lets Users read so the tray can pin it."""
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}" / "MessageFoundry"
    spool = data / "log-spool" / "engine"
    spool.mkdir(parents=True)
    cert = data / "api-generated-cert.pem"
    cert.write_text("cert", encoding="utf-8")
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  $spool = {_psq(str(spool))}
  $cert = {_psq(str(cert))}
  $sids = {{ param($p) @((Get-Acl -LiteralPath $p).Access | ForEach-Object {{
      try {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }}
      catch {{ "$($_.IdentityReference)" }} }}) }}
  try {{
    & icacls $spool /inheritance:r /grant:r "${{me}}:(OI)(CI)F" "*S-1-3-4:(OI)(CI)F" | Out-Null
    & icacls $cert /inheritance:r /grant:r "${{me}}:F" "*S-1-5-32-545:R" | Out-Null
    $before = [ordered]@{{ spool = @(& $sids $spool); cert = @(& $sids $cert) }}
    $null = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    $problems = @(Set-DataDirTreeAcl -Path $data -LogDir (Join-Path $data 'logs') -Account $me)
    [ordered]@{{ before = $before; spool = @(& $sids $spool); cert = @(& $sids $cert);
      problems = @($problems) }} | ConvertTo-Json -Depth 4 -Compress
  }} finally {{
    & icacls (Split-Path -Parent $data) /inheritance:e /grant "${{me}}:(OI)(CI)F" /T /C | Out-Null
  }}
"""
    return _json(_TREE_FNS, body, tmp_path)


def test_the_lockdown_keeps_the_grants_the_engine_sets_on_its_own_items(tmp_path: Path) -> None:
    """OWNER RIGHTS is the only grant that lets the engine into a folder it made owner-only, and
    Users read on the public certificate is what lets the tray pin it: removing either would cut
    the engine or the tray off after a reinstall."""
    got = _engine_items_lockdown(tmp_path)
    before = got["before"]
    assert isinstance(before, dict)
    assert "S-1-3-4" in before["spool"], f"CONTROL FAILED: {got}"
    assert "S-1-5-32-545" in before["cert"], f"CONTROL FAILED: {got}"
    assert "S-1-3-4" in got["spool"], got  # type: ignore[operator]
    assert "S-1-5-32-545" in got["cert"], got  # type: ignore[operator]
    assert got["problems"] == [], got


def test_the_lockdown_names_every_grant_it_removes(tmp_path: Path) -> None:
    """A broad grant an operator set on a feed's folder, or an explicit grant under logs, is
    removed by the lockdown; a reinstall that reports success must still name each one."""
    data = tmp_path / f"dd-{uuid.uuid4().hex[:8]}" / "MessageFoundry"
    feed = data / "feed"
    logs = data / "logs"
    feed.mkdir(parents=True)
    logs.mkdir()
    log = logs / "service.out.log"
    log.write_text("x", encoding="utf-8")
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  try {{
    & icacls {_psq(str(feed))} /inheritance:r /grant:r "${{me}}:(OI)(CI)F" "*S-1-5-11:(OI)(CI)M" | Out-Null
    & icacls {_psq(str(log))} /grant "*S-1-5-32-545:R" | Out-Null
    $null = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    $removed = New-Object System.Collections.Generic.List[string]
    $problems = @(Set-DataDirTreeAcl -Path $data -LogDir {_psq(str(logs))} -Account $me -Removed $removed)
    [ordered]@{{ problems = $problems; removed = @($removed) }} | ConvertTo-Json -Compress
  }} finally {{
    & icacls (Split-Path -Parent $data) /inheritance:e /grant "${{me}}:(OI)(CI)F" /T /C | Out-Null
  }}
"""
    got = _json(_TREE_FNS, body, tmp_path)
    removed = [str(r) for r in got["removed"]]  # type: ignore[attr-defined]
    assert any(str(feed) in r and "S-1-5-11" in r for r in removed), got
    assert any(str(log) in r and "S-1-5-32-545" in r for r in removed), got
    # Only what was lost: the account and the two administrators' groups are not named.
    assert not any("S-1-5-18]" in r or "S-1-5-32-544]" in r for r in removed), got


def test_the_installer_warns_with_the_grants_the_lockdown_removed() -> None:
    text = _text()
    call = text.index("Set-DataDirTreeAcl -Path $DataDir -LogDir $LogDir -Account $ServiceAccount")
    line = text[call : text.index("\n", call)]
    assert "-Removed $dataTreeRemoved" in line, line
    warn = text.index("if ($dataTreeRemoved.Count -gt 0) {", call)
    assert "Write-Warning" in text[warn : warn + 300]


def test_the_installer_names_the_engines_certificate_as_the_engine_does() -> None:
    from messagefoundry.api_tls_source import GENERATED_CERT_NAME

    assert f'$EngineCertName = "{GENERATED_CERT_NAME}"' in _text()


def test_the_log_directory_is_known_in_another_spelling(tmp_path: Path) -> None:
    """The log directory is matched in its comparable form, not as raw text, so a -DataDir with
    a '..' segment or another case still has its logs reset to inherit."""
    got = _tree_lockdown(tmp_path, log_spelling="{data}\\x\\..\\LOGS")
    assert got["logsProtected"] is False and got["logProtected"] is False, got
    assert got["problems"] == [], got


def test_the_tree_is_left_alone_when_the_data_directory_is_not_locked(tmp_path: Path) -> None:
    """Each reset item inherits from the data directory, so an unlocked one would pass its own
    access down to a log file that was tighter."""
    data = tmp_path / "MessageFoundry"
    (data / "logs").mkdir(parents=True)
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $problems = @(Set-DataDirTreeAcl -Path {_psq(str(data))} -LogDir {_psq(str(data / "logs"))} -Account $me)
  [ordered]@{{ problems = $problems }} | ConvertTo-Json -Compress
"""
    got = _json(_TREE_FNS, body, tmp_path)
    problems = got["problems"]
    assert isinstance(problems, list) and len(problems) == 1, got
    assert "itself is not locked" in str(problems[0]), got


def test_the_lockdown_names_a_link_and_does_not_follow_it(tmp_path: Path) -> None:
    data = tmp_path / "MessageFoundry"
    logs = data / "logs"
    logs.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _junction(logs / "old", elsewhere)
    body = rf"""
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $data = {_psq(str(data))}
  try {{
    $before = (Get-Acl -LiteralPath {_psq(str(elsewhere))}).Sddl
    $null = & {{ Set-SecureDataDirAcl -Path $data -Account $me }} 3>&1
    $problems = @(Set-DataDirTreeAcl -Path $data -LogDir {_psq(str(logs))} -Account $me)
    $after = (Get-Acl -LiteralPath {_psq(str(elsewhere))}).Sddl
    [ordered]@{{ problems = $problems; same = ($before -eq $after) }} | ConvertTo-Json -Compress
  }} finally {{
    & icacls $data /inheritance:e /grant "${{me}}:(OI)(CI)F" | Out-Null
  }}
"""
    got = _json(_TREE_FNS, body, tmp_path)
    assert got["same"] is True, got
    problems = got["problems"]
    assert isinstance(problems, list) and any(str(logs / "old") in str(p) for p in problems), got


# --- the installer's own lines (BACKLOG #4594, #6309) --------------------------------------------------


def test_the_installer_judges_the_data_directory_before_anything_acts() -> None:
    text = _text()
    call = text.index("$dataProblem = Get-DataDirProblem -Path $DataDir -LogDir $LogDir")
    assert "throw" in text[call : call + 400]
    assert call < text.index("    $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir\n")
    assert call < text.index("New-Item -ItemType Directory -Force -Path $DataDir")
    lock = text.index("Set-SecureDataDirAcl -Path $DataDir -Account $ServiceAccount")
    tree = text.index("Set-DataDirTreeAcl -Path $DataDir -LogDir $LogDir -Account $ServiceAccount")
    assert lock < tree


def test_every_at_or_inside_test_goes_through_the_one_helper() -> None:
    text = _text()
    # The -NssmDir guard: an unread path is refused, never taken as outside.
    assert (
        "if ($BuildsInstall -and ((Get-PathContainment -Path $NssmDir -Root $DefaultInstallRoot) -ne 'outside')) {"
        in text
    )
    # The store directory: an unread path is not inside, so the write-grant read-back still runs.
    assert "$underData = (Get-PathContainment -Path $storeDir -Root $DataDir) -eq 'inside'" in text
    # No caller writes the prefix test out again: the helper holds the one copy.
    prefix_test = re.compile(r"TrimEnd\('\\'\)\s*\+\s*'\\'\)\.StartsWith\(")
    assert len(prefix_test.findall(text)) == 1, "a caller still writes out the at-or-inside test"
    start = text.index("function Get-PathContainment {")
    helper = text[start : text.index("\n}\n", start)]
    assert prefix_test.search(helper), "CONTROL FAILED: the pattern does not see the helper's copy"
    sharer = text.index("function Get-OtherServiceNamingPath {")
    sharer_body = text[sharer : text.index("\n}\n", sharer)]
    assert "Get-PathContainment" in sharer_body and ".StartsWith(" not in sharer_body


def test_the_repo_root_is_a_provider_path() -> None:
    assert '$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\\..")).ProviderPath' in _text()


def test_the_exit_code_handling_is_kept_apart_in_one_written_line() -> None:
    text = _text()
    start = text.index("function Invoke-EngineBuildStep {")
    doc = text[start : text.index("#>", start)]
    assert "KEPT APART FROM Invoke-Nssm" in doc, doc


def test_the_service_doc_says_at_least_and_names_the_spellings_it_misses() -> None:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SERVICE.md").read_text(encoding="utf-8")
    start = doc.index("**The installer refuses a `-DataDir`")
    para = doc[start : doc.index("\n\n", start)]
    assert "at least" in para, para
    for missed in ("substituted", "mapped", "UNC path to this machine", "junction"):
        assert missed in para, (missed, para)


def _service_doc_para(opening: str) -> str:
    doc = (Path(__file__).resolve().parents[1] / "docs" / "SERVICE.md").read_text(encoding="utf-8")
    start = doc.index(opening)
    return doc[start : doc.index("\n\n", start)]


def test_the_wheelhouse_recipe_names_the_hosts_platform() -> None:
    """pip download fetches wheels for the machine it runs on unless told otherwise."""
    para = _service_doc_para("**On a host with no `pypi.org` access, pass `-Wheelhouse <folder>`**")
    # pip reads the lock's markers on the machine it runs on, so --platform alone is not enough.
    for words in ("Windows x64", "CPython 3.14", "markers", "sys_platform"):
        assert words in para, (words, para)


def test_the_service_doc_names_the_volume_a_data_directory_needs() -> None:
    para = _service_doc_para("**The installer refuses a `-DataDir`")
    assert "local NTFS" in para, para


def test_the_core_lock_route_says_what_its_pin_does_not_check() -> None:
    para = _service_doc_para("**The default lock installs every optional extra.**")
    assert "does not tie" in para, para
    assert "UTF-16" in para, para
