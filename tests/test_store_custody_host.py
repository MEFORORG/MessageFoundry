# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The ``host`` key provider wired into the engine (vault BACKLOG #3411, key custody S3 part B3b).

The mint with its recovery-key read-back, the handoff conversion and its crash rule, the store id
pin at every open, the precedence refusals, the account rules and the loosenings, and that no key
material reaches a log, an exception message, argv or the environment on the mint and conversion
paths. A host file is written under user-scope DPAPI on Windows and as a mode-0600 file on Linux,
so the cases that write one run on those two; the decisions run everywhere. The handoff cases are
Windows only."""

from __future__ import annotations

import base64
import functools
import json
import logging
import os
import re
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry import custody_posture, restricted_file
from messagefoundry.config.settings import SchemaManagement, StoreBackend, StoreSettings
from messagefoundry.config.tls_policy import HopPosture
from messagefoundry.custody_posture import KeyCustodyPosture, key_custody_loosenings
from messagefoundry.store import custody, custody_host
from messagefoundry.store.base import Store, open_store
from messagefoundry.store.custody import (
    HostBlob,
    MasterKey,
    RecoveryKey,
    StoreId,
    unwrap_master_key,
    wrap_master_key,
)
from messagefoundry.store.custody_host import (
    HostCustodyMissing,
    HostCustodyRefused,
    foreign_custody_refusal,
    host_store_key,
    load_host_custody,
    mint_host_custody,
    mint_target,
    store_pin,
)
from messagefoundry.store.keyprovider import KeyProviderError
from messagefoundry.store.store import (
    StoreGenesisRecordRefused,
    StoreIdPinRefused,
    StorePin,
    audit_genesis_detail,
    parse_audit_genesis_store_id,
    store_pin_problem,
)

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="the handoff is Windows-only")
#: A host file is written on Windows (DPAPI) and Linux (a mode-0600 file) only.
host_file_platforms = pytest.mark.skipif(
    sys.platform not in {"win32", "linux"}, reason="a host file is kept on Windows and Linux only"
)

_RECOVERY_TEXT = re.compile(r"(?:[0-9A-Z]{4}-){13}[0-9A-Z]{4}")


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No store key or secrets directory from the shell, the engine's own account read as local
    (so a domain-joined box runs the cases), and no observation left for the next test."""
    for name in (
        "MEFOR_STORE_ENCRYPTION_KEY",
        "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED",
        "MEFOR_SECRETS_DIRECTORY",
        "MEFOR_CUSTODY_DIRECTORY",
    ):
        monkeypatch.delenv(name, raising=False)
    if sys.platform == "win32":
        sid = custody_host._engine_sid()
        if sid is not None and sid.upper().startswith("S-1-5-21-"):
            domain = sid.rpartition("-")[0]
            monkeypatch.setattr(restricted_file, "local_account_domain_sid", lambda: domain)
    custody_posture.record_key_custody(None)
    yield
    custody_posture.record_key_custody(None)


@pytest.fixture
def tmp_path(tmp_path: Path) -> Path:
    """pytest's own, skipped on Linux where ``/tmp`` is not a file system a host file may sit on
    (tmpfs, the default on some distributions), as the custody primitives' tests do."""
    if sys.platform == "linux":
        fd = os.open(tmp_path, os.O_RDONLY)
        try:
            magic = restricted_file.linux_file_system_type(fd)
        finally:
            os.close(fd)
        if magic not in restricted_file.LINUX_HOST_FILE_SYSTEMS:
            pytest.skip(f"the temporary directory is on file system type {magic:#010x}")
    return tmp_path


def _settings(tmp_path: Path, **update: object) -> StoreSettings:
    return StoreSettings(path=str(tmp_path / "store.db"), key_provider="host").model_copy(
        update=update
    )


class _Console:
    """A terminal that records what it was shown and enters back whatever ``answer`` returns."""

    def __init__(self, *answers: str | None) -> None:
        self.shown: list[str] = []
        self._answers = list(answers)

    def show(self, text: str) -> None:
        self.shown.append(text)

    def shown_key(self) -> str:
        match = _RECOVERY_TEXT.search("".join(self.shown))
        assert match is not None
        return match.group(0)

    def read(self) -> str:
        answer = self._answers.pop(0) if self._answers else None
        return self.shown_key() if answer is None else answer


#: The wrap each blob ``_mint`` made was minted with, by store id, for the store it creates.
_WRAPS: dict[bytes, bytes] = {}


def _mint(settings: StoreSettings, console: _Console | None = None) -> HostBlob:
    minted = mint_host_custody(
        settings, service_account=None, enforcing=True, terminal=console or _Console()
    )
    _WRAPS[minted.blob.store_id.value] = minted.recovery_wrap
    return minted.blob


async def _create(settings: StoreSettings, blob: HostBlob) -> None:
    """Create the store a minted blob is for, as provision-admin does, with its recovery wrap."""
    store = await open_store(
        settings, create=True, custody=blob, recovery_wrap=_WRAPS[blob.store_id.value]
    )
    await store.close()


def _leaks(text: str, blob: HostBlob, recovery: str | None = None) -> list[str]:
    """Each rendering of the blob's key material, or the recovery key text, found in ``text``."""
    material = blob.master_key.material()
    forms = [material.hex(), material.hex().upper(), repr(material)[2:-1], host_store_key(blob)]
    forms.append(base64.b64encode(material).decode())
    if recovery is not None:
        forms += [recovery, recovery.replace("-", "")]
    return [form for form in forms if form in text]


async def _genesis_store_id(settings: StoreSettings, blob: HostBlob) -> bytes | None:
    store = await open_store(settings, custody=blob)
    try:
        row = await store._audit_genesis_row()  # type: ignore[attr-defined]
        assert row is not None
        label = parse_audit_genesis_store_id(row["detail"])
        assert label is not None
        return label.store_id
    finally:
        await store.close()


# --- where the blob lives, and what it may not sit beside ----------------------------------------


def test_the_custody_directory_is_the_secrets_directory_or_the_data_directory(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    assert custody_host.custody_directory(settings, environ={}) == tmp_path.resolve()
    secrets = tmp_path / "secrets"
    assert (
        custody_host.custody_directory(settings, environ={"MEFOR_SECRETS_DIRECTORY": str(secrets)})
        == secrets
    )
    with pytest.raises(HostCustodyRefused, match="absolute path"):
        custody_host.custody_directory(settings, environ={"MEFOR_SECRETS_DIRECTORY": "rel"})
    memory = settings.model_copy(update={"path": ":memory:"})
    assert custody_host.custody_directory(memory, environ={}) is None
    server = settings.model_copy(update={"backend": StoreBackend.POSTGRES})
    assert custody_host.custody_directory(server, environ={}) is None
    with pytest.raises(HostCustodyRefused, match="MEFOR_CUSTODY_DIRECTORY"):
        load_host_custody(server, enforcing=True, environ={})


# --- a custody directory of its own (vault BACKLOG #3411, ADR 0214's 2026-11-22 amendment) --------


def _own_custody_directory(path: Path) -> Path:
    """A directory no broad group reaches: mode 0700 on POSIX. On Windows it is made with no mode,
    since there Python 3.13 and later turn a mode into explicit SYSTEM, Administrators and OWNER
    RIGHTS full-control entries; it inherits the list of pytest's temporary folder instead."""
    if sys.platform == "win32":
        path.mkdir()
    else:
        path.mkdir(mode=0o700)
    return path


def test_a_custody_directory_of_its_own_wins_over_the_secrets_directory(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    custody_dir, secrets = tmp_path / "custody", tmp_path / "secrets"
    both = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir), "MEFOR_SECRETS_DIRECTORY": str(secrets)}
    assert custody_host.custody_directory(settings, environ=both) == custody_dir
    # A blank one is unset, as the secrets directory's is.
    blank = {**both, "MEFOR_CUSTODY_DIRECTORY": "  "}
    assert custody_host.custody_directory(settings, environ=blank) == secrets
    with pytest.raises(HostCustodyRefused, match="MEFOR_CUSTODY_DIRECTORY must be an absolute"):
        custody_host.custody_directory(settings, environ={"MEFOR_CUSTODY_DIRECTORY": "rel"})
    server = settings.model_copy(update={"backend": StoreBackend.POSTGRES})
    assert (
        custody_host.custody_directory(
            server, environ={"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)}
        )
        == custody_dir
    )


@host_file_platforms
def test_a_mint_writes_into_the_custody_directory_of_its_own(tmp_path: Path) -> None:
    """The host file goes where MEFOR_CUSTODY_DIRECTORY points, not to the secrets directory or
    beside the store, and a read finds it there."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    secrets = _own_custody_directory(tmp_path / "secrets")
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir), "MEFOR_SECRETS_DIRECTORY": str(secrets)}
    settings = _settings(tmp_path)
    minted = mint_host_custody(
        settings, service_account=None, enforcing=True, terminal=_Console(), environ=environ
    )
    assert minted.path == custody_dir / "master.key"
    assert not (secrets / "master.key").exists() and not (tmp_path / "master.key").exists()
    assert load_host_custody(settings, enforcing=True, environ=environ) == minted.blob


def _grant(path: Path, *grants: str, reset: bool = False) -> None:
    import subprocess

    argv = ["icacls", str(path)]
    if reset:
        # Explicit entries survive /inheritance:r and /grant:r, so SYSTEM, Administrators and
        # OWNER RIGHTS, the ones a mode would have written, go first.
        subprocess.run(
            [*argv, "/remove:g", "*S-1-5-18", "*S-1-5-32-544", "*S-1-3-4"],
            check=True,
            capture_output=True,
        )
        argv += ["/inheritance:r"]
    subprocess.run([*argv, "/grant:r", *grants], check=True, capture_output=True)


def _me() -> str:
    """This token's own SID, never a name from the environment."""
    sid = custody_host._engine_sid()
    assert sid is not None
    return f"*{sid}"


def test_a_custody_directory_of_its_own_that_a_broad_group_reaches_is_refused(
    tmp_path: Path,
) -> None:
    """The secrets directory's check, applied to the custody directory: a broad group's right to
    add a file there is refused, before a read and before a mint. The control is the same
    directory without that right, which passes the check and finds no key."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)}
    settings = _settings(tmp_path)
    with pytest.raises(HostCustodyMissing):
        load_host_custody(settings, enforcing=True, environ=environ)
    if sys.platform == "win32":
        _grant(custody_dir, "*S-1-5-32-545:(WD)")  # Users may add a file
    else:
        custody_dir.chmod(0o733)  # other may add a file
    try:
        with pytest.raises(
            HostCustodyRefused, match="MEFOR_CUSTODY_DIRECTORY names is not restricted"
        ):
            load_host_custody(settings, enforcing=True, environ=environ)
        with pytest.raises(HostCustodyRefused, match="is not restricted"):
            mint_target(settings, service_account=None, enforcing=True, environ=environ)
    finally:
        if sys.platform == "win32":
            import subprocess

            subprocess.run(
                ["icacls", str(custody_dir), "/remove:g", "*S-1-5-32-545"],
                check=True,
                capture_output=True,
            )
        else:
            custody_dir.chmod(0o700)


def test_a_key_file_left_in_the_secrets_directory_is_not_taken_for_no_key(tmp_path: Path) -> None:
    """With MEFOR_CUSTODY_DIRECTORY set, a handoff a mint without it left in the secrets directory
    refuses the read, rather than reading as no key minted, which would lead to a second key."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    secrets = _own_custody_directory(tmp_path / "secrets")
    (secrets / "handoff.key").write_bytes(b"not read")
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir), "MEFOR_SECRETS_DIRECTORY": str(secrets)}
    with pytest.raises(HostCustodyRefused, match="host custody was found elsewhere") as refused:
        load_host_custody(_settings(tmp_path), enforcing=True, environ=environ)
    assert not isinstance(refused.value, HostCustodyMissing)
    assert f"handoff.key in {secrets}" in str(refused.value)
    # The control: without the variable the secrets directory is the custody directory, and the
    # same file is read there (and refused as no handoff).
    with pytest.raises(HostCustodyRefused) as read:
        load_host_custody(
            _settings(tmp_path), enforcing=True, environ={"MEFOR_SECRETS_DIRECTORY": str(secrets)}
        )
    assert "host custody was found elsewhere" not in str(read.value)
    # With no secrets directory, beside a SQLite store, where a mint with neither variable writes.
    (secrets / "handoff.key").unlink()
    beside = tmp_path / "handoff.key"
    beside.write_bytes(b"not read")
    with pytest.raises(HostCustodyRefused, match="host custody was found elsewhere") as refused:
        load_host_custody(
            _settings(tmp_path),
            enforcing=True,
            environ={"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)},
        )
    assert f"{beside.name} in {beside.parent}" in str(refused.value)
    # A mint is stopped the same way, before anything is minted.
    with pytest.raises(HostCustodyRefused, match="host custody was found elsewhere"):
        mint_target(
            _settings(tmp_path),
            service_account=None,
            enforcing=True,
            environ={
                "MEFOR_CUSTODY_DIRECTORY": str(custody_dir),
                "MEFOR_SECRETS_DIRECTORY": str(secrets),
            },
        )


@pytest.mark.parametrize("where", ["custody", "secrets", "beside the store"])
def test_a_host_blob_anywhere_the_host_provider_reads_refuses_every_other_key_provider(
    tmp_path: Path, where: str
) -> None:
    """Rule 13 reads the custody directory of its own and the directory the host provider reads
    without it, so a key file left in either refuses another provider. A custody variable that is
    not an absolute path does not turn the check off."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    secrets = _own_custody_directory(tmp_path / "secrets")
    target = {"custody": custody_dir, "secrets": secrets, "beside the store": tmp_path}[where]
    (target / "master.key").write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file="k.bin")
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)}
    if where != "beside the store":
        environ["MEFOR_SECRETS_DIRECTORY"] = str(secrets)
    refusal = foreign_custody_refusal(settings, environ=environ)
    assert refusal is not None and str(target) in refusal, refusal
    if where != "custody":
        unusable = {**environ, "MEFOR_CUSTODY_DIRECTORY": "relative"}
        assert foreign_custody_refusal(settings, environ=unusable) is not None


def test_a_file_beside_the_store_refuses_another_provider_and_the_way_on_leaves_it(
    tmp_path: Path,
) -> None:
    """A host mint with neither variable writes beside the store, so a file there refuses another
    provider whatever is set. The refusal names the file and tells nobody to change it, and its
    way on for a file that is not this store's, docs/SERVICE.md's new data directory, clears it
    with the file still where it was."""
    secrets = _own_custody_directory(tmp_path / "secrets")
    beside = tmp_path / "master.key"
    beside.write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file="k.bin")
    environ = {
        "MEFOR_SECRETS_DIRECTORY": str(secrets),
        "MEFOR_CUSTODY_DIRECTORY": str(_own_custody_directory(tmp_path / "custody")),
    }
    refusal = foreign_custody_refusal(settings, environ=environ)
    assert refusal is not None and f"master.key in {tmp_path}" in refusal, refusal
    assert "where it is, and delete nothing" in refusal, refusal
    assert not _advises_changing(refusal, allowed=(_KEY_SETTINGS_OUT,)), refusal
    # Following it: the store in a new data directory that holds neither file.
    copied = _own_custody_directory(tmp_path / "copied")
    moved_store = settings.model_copy(update={"path": str(copied / "store.db")})
    assert foreign_custody_refusal(moved_store, environ=environ) is None
    assert beside.exists()


def test_the_other_provider_refusal_keeps_its_text_through_the_key_seams(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """build_store_cipher and resolve_active_key replace a refusal they did not see recorded with a
    fixed text (BACKLOG #4882), so resolve_key_provider records this one: the file it names and
    the way on reach the operator through them too."""
    from messagefoundry.store.base import build_store_cipher, resolve_active_key

    (tmp_path / "master.key").write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file="k.bin")
    for seam in (build_store_cipher, resolve_active_key):
        with pytest.raises(KeyProviderError) as refused:
            seam(settings)
        text = str(refused.value)
        assert f"master.key in {tmp_path}" in text, (seam.__name__, text)
        assert "where it is, and delete nothing" in text, (seam.__name__, text)


@pytest.mark.parametrize("where", ["same", "inside", "around"])
def test_a_custody_directory_overlapping_the_secrets_directory_is_refused(
    tmp_path: Path, where: str
) -> None:
    """The custody directory must stay apart from the secrets directory (ADR 0214's amendment), so
    one that is, sits inside or holds it is refused, and the remedy never tells anyone to give the
    service add-file there. The control: two sibling directories pass this rule."""
    secrets = tmp_path / "secrets"
    custody_dir = {"same": secrets, "inside": secrets / "custody", "around": tmp_path}[where]
    environ = {"MEFOR_SECRETS_DIRECTORY": str(secrets), "MEFOR_CUSTODY_DIRECTORY": str(custody_dir)}
    with pytest.raises(HostCustodyRefused, match="is, holds or sits inside") as refused:
        load_host_custody(_settings(tmp_path), enforcing=True, environ=environ)
    assert "add a file to it" not in str(refused.value), refused.value
    siblings = {**environ, "MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "custody")}
    assert custody_host._own_directory_refusal(siblings) is None


def test_the_stores_own_key_file_beside_it_is_not_taken_for_a_host_blob(tmp_path: Path) -> None:
    """The beside-store directory is read whatever is set, so a store's own key file there named
    master.key is passed over; the control is the same file with no key file setting."""
    secrets = _own_custody_directory(tmp_path / "secrets")
    own = tmp_path / "master.key"
    own.write_bytes(b"not read")
    environ = {"MEFOR_SECRETS_DIRECTORY": str(secrets)}
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file=str(own))
    assert foreign_custody_refusal(settings, environ=environ) is None
    other = _settings(tmp_path, key_provider="auto", encryption_key_file=str(tmp_path / "k.bin"))
    assert foreign_custody_refusal(other, environ=environ) is not None


def test_the_left_behind_refusal_gives_a_way_on_that_leaves_another_stores_file(
    tmp_path: Path,
) -> None:
    """The refusal names the file and leaves it, and its way on is docs/SERVICE.md's procedure."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    (tmp_path / "handoff.key").write_bytes(b"not read")
    with pytest.raises(HostCustodyRefused) as refused:
        load_host_custody(
            _settings(tmp_path),
            enforcing=True,
            environ={"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)},
        )
    text = str(refused.value)
    assert f"handoff.key in {tmp_path}" in text, text
    assert custody_host._LEAVE_KEY_FILES_STEP in text, text
    assert not _advises_changing(text), text


def _service_md_section(title: str) -> str:
    """The text of docs/SERVICE.md's section headed ``title``, up to the next heading of its level
    or above; fails when no such heading is there."""
    text = (Path(__file__).resolve().parents[1] / "docs" / "SERVICE.md").read_text(encoding="utf-8")
    lines = text.splitlines()
    heads = [i for i, line in enumerate(lines) if line.lstrip("#").strip() == title]
    assert len(heads) == 1 and lines[heads[0]].startswith("#"), (title, heads)
    level = len(lines[heads[0]]) - len(lines[heads[0]].lstrip("#"))
    body = []
    for line in lines[heads[0] + 1 :]:
        if line.startswith("#") and len(line) - len(line.lstrip("#")) <= level:
            break
        body.append(line)
    return "\n".join(body)


def test_each_key_file_refusal_points_at_one_service_md_procedure_and_states_no_file_steps(
    tmp_path: Path,
) -> None:
    """Manager design rule 2026-11-22 (vault BACKLOG #3411): a refusal that found a key file it
    cannot tie to this store names it, says to leave every key file and delete nothing, and points
    at one docs/SERVICE.md procedure by its title, which is there. It carries no file procedure of
    its own: no copy of a directory's contents, no move. The other-provider refusal's closing is
    that procedure, not keep_the_key_step's new-secrets-directory step, which does not clear a
    file beside the store (review round-001caa04b0 item 3)."""
    title = custody_host._SERVICE_PROCEDURE_TITLE
    assert f"'{title}'" in custody_host._LEAVE_KEY_FILES_STEP
    (tmp_path / "master.key").write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file="k.bin")
    foreign = foreign_custody_refusal(settings, environ={})
    custody_dir = _own_custody_directory(tmp_path / "custody")
    with pytest.raises(HostCustodyRefused) as refused:
        load_host_custody(
            _settings(tmp_path),
            enforcing=True,
            environ={"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)},
        )
    assert foreign is not None
    for text in (foreign, str(refused.value)):
        flat = " ".join(text.split())
        assert f"master.key in {tmp_path}" in flat, flat
        assert "Leave each key file named here where it is, and delete nothing" in flat, flat
        assert f"docs/SERVICE.md, '{title}'" in flat, flat
        for step in ("copy everything", "copy into it", "same volume", "move that file"):
            assert step not in flat, (step, flat)
    assert "To go on without it" not in foreign, foreign
    assert custody_host.keep_the_key_step(settings, new_store=False) not in foreign, foreign
    # The procedure states what clears each place: a new data directory for a file beside the
    # store, and the move rule within one volume and across volumes.
    section = " ".join(_service_md_section(title).split())
    for needed in ("-DataDir", "-SecretsDir", "-CustodyDir", "Delete nothing", "Across volumes"):
        assert needed in section, (needed, section)
    # PR 3168 hold, items 2 and 4 to 8: a new data directory takes only this store's own files,
    # the certificate pair together; a kept master.key original has its list set, not only moved;
    # a handoff original goes once the service has started; machine-scope DPAPI does not unwrap on
    # another host without this host's machine keys; and its readers are an "at least" list.
    for needed in (
        "only files you know are this store's or this service's",
        "any other database with its `-wal` and `-shm` files",
        "`api-generated-cert.pem` with `api-generated-key.pem`. Move the pair together",
        "Moving a file into another folder does not do that",
        "/remove:g",
        "/setowner",
        "A `handoff.key` original:** delete it once the service has started from the copy",
        "though it does not unwrap on another host",
        "It is still read by at least SYSTEM",
        "SeBackupPrivilege",
        "in this step they may be another store's",
        # PR 3168 hold at comment 7111305444, items 4, 7 and 8.
        "leave this store's database, with its `-wal` and `-shm` files, out of that move",
        "a new data directory for a SQLite store, a new database for a server store",
        "`chown root:root <file>`",
        "into a directory root owns with mode 0700",
    ):
        assert needed in section, (needed, section)
    for gone in (
        "Never delete it",
        "anyone who already has its bytes",
        "move everything the engine keeps",
        "or follow step 3",
        "delete each original",
        "by any account",
    ):
        assert gone not in section, (gone, section)


def test_the_custody_and_secrets_overlap_is_compared_where_each_resolves(tmp_path: Path) -> None:
    """Review round-001caa04b0 item 4: a custody directory reached through a link into the secrets
    directory, or spelled in another case where the platform folds case, is refused; the control is
    a sibling reached the same way."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    alias = tmp_path / "alias"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(secrets), str(alias))
    else:
        alias.symlink_to(secrets, target_is_directory=True)
    linked = {"MEFOR_SECRETS_DIRECTORY": str(secrets), "MEFOR_CUSTODY_DIRECTORY": str(alias / "c")}
    refusal = custody_host._own_directory_refusal(linked)
    assert refusal is not None and "is, holds or sits inside" in refusal, refusal
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (tmp_path / "other").mkdir()
    if sys.platform == "win32":
        _winapi.CreateJunction(str(sibling), str(tmp_path / "salias"))
    else:
        (tmp_path / "salias").symlink_to(sibling, target_is_directory=True)
    control = {**linked, "MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "salias" / "c")}
    assert custody_host._own_directory_refusal(control) is None
    if os.path.normcase("A") == os.path.normcase("a"):
        cased = {**linked, "MEFOR_CUSTODY_DIRECTORY": str(secrets).upper() + os.sep + "c"}
        assert custody_host._own_directory_refusal(cased) is not None


def test_the_custody_texts_name_the_directory_variables_as_literals() -> None:
    """Review round-001caa04b0 item 11: a variable name reaching stderr is written as a literal,
    never through SECRETS_DIRECTORY_VARIABLE (CodeQL alert 315 reads that constant as a secret).
    The literals are pinned to the constants the engine reads."""
    from messagefoundry.engine_secrets import (
        CUSTODY_DIRECTORY_VARIABLE,
        SECRETS_DIRECTORY_VARIABLE,
    )

    source = Path(custody_host.__file__).read_text(encoding="utf-8")
    for constant in ("SECRETS_DIRECTORY_VARIABLE", "CUSTODY_DIRECTORY_VARIABLE"):
        assert "{" + constant + "}" not in source, constant
    assert (SECRETS_DIRECTORY_VARIABLE, CUSTODY_DIRECTORY_VARIABLE) == (
        "MEFOR_SECRETS_DIRECTORY",
        "MEFOR_CUSTODY_DIRECTORY",
    )
    with pytest.raises(HostCustodyRefused, match="^MEFOR_CUSTODY_DIRECTORY must be an absolute"):
        custody_host.custody_directory(
            StoreSettings(), environ={"MEFOR_CUSTODY_DIRECTORY": "relative"}
        )


def test_a_relative_secrets_variable_counts_as_unset_for_the_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A MEFOR_SECRETS_DIRECTORY that is not an absolute path names no directory to search, even
    one that exists relative to the working directory and holds a key file. The control: the same
    directory named absolutely is searched."""
    monkeypatch.chdir(tmp_path)
    relative = _own_custody_directory(tmp_path / "rel")
    (relative / "master.key").write_bytes(b"not read")
    data = _own_custody_directory(tmp_path / "data")
    settings = _settings(data, key_provider="auto", encryption_key_file="k.bin")
    assert foreign_custody_refusal(settings, environ={"MEFOR_SECRETS_DIRECTORY": "rel"}) is None
    named = foreign_custody_refusal(settings, environ={"MEFOR_SECRETS_DIRECTORY": str(relative)})
    assert named is not None and str(relative) in named, named


def test_the_left_behind_check_reads_beside_the_store_with_both_variables_set(
    tmp_path: Path,
) -> None:
    """Under the host provider with both variables set, the installer's environment, a key file
    beside the store refuses a read and a mint rather than reading as no key. With only
    MEFOR_SECRETS_DIRECTORY set it is not read there, so the PR 2804 fifth hold's way on, a new
    secrets directory and a new SQLite path beside the old key, still goes ahead."""
    secrets = _own_custody_directory(tmp_path / "secrets")
    custody_dir = _own_custody_directory(tmp_path / "custody")
    beside = tmp_path / "handoff.key"
    beside.write_bytes(b"not read")
    both = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir), "MEFOR_SECRETS_DIRECTORY": str(secrets)}
    with pytest.raises(HostCustodyRefused, match="host custody was found elsewhere") as refused:
        load_host_custody(_settings(tmp_path), enforcing=True, environ=both)
    assert not isinstance(refused.value, HostCustodyMissing)
    assert f"handoff.key in {tmp_path}" in str(refused.value), refused.value
    with pytest.raises(HostCustodyRefused, match="host custody was found elsewhere"):
        mint_target(_settings(tmp_path), service_account=None, enforcing=True, environ=both)
    with pytest.raises(HostCustodyMissing):
        load_host_custody(
            _settings(tmp_path), enforcing=True, environ={"MEFOR_SECRETS_DIRECTORY": str(secrets)}
        )


def test_the_way_on_names_the_custody_directory_of_its_own(tmp_path: Path) -> None:
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "custody")}
    step = custody_host.keep_the_key_step(_settings(tmp_path), new_store=False, environ=environ)
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in step, step
    # No other secret lives there, so none is to be copied, and the secrets directory is not named.
    assert "Copy into it" not in step and "MEFOR_SECRETS_DIRECTORY" not in step, step
    secrets = custody_host.keep_the_key_step(_settings(tmp_path), new_store=False, environ={})
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in secrets, secrets


@pytest.mark.parametrize("backend", [StoreBackend.SQLITE, StoreBackend.POSTGRES])
@pytest.mark.parametrize(
    "named", ["custody", "secrets", "neither", "custody is the data directory"]
)
def test_the_way_on_moves_off_every_directory_the_left_behind_check_reads(
    tmp_path: Path, backend: StoreBackend, named: str
) -> None:
    """PR 3168 hold, items 1 and 9: once MEFOR_CUSTODY_DIRECTORY is set, a key file in the secrets
    directory or beside a SQLite store refuses a mint, so the step names a new one of each that
    holds the key file it leaves in place, even where its caller keeps the store location; where
    the variable names the store's own directory, that is beside the store too."""
    settings = _settings(tmp_path).model_copy(update={"backend": backend})
    environ = {
        "custody": {"MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "custody")},
        "secrets": {"MEFOR_SECRETS_DIRECTORY": str(tmp_path / "secrets")},
        "neither": {},
        "custody is the data directory": {"MEFOR_CUSTODY_DIRECTORY": str(tmp_path)},
    }[named]
    step = custody_host.keep_the_key_step(settings, new_store=False, environ=environ)
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in step, step
    assert ("a new secrets directory, named by MEFOR_SECRETS_DIRECTORY" in step) is (
        named == "secrets"
    ), step
    beside = named in ("neither", "custody is the data directory") and (
        backend is StoreBackend.SQLITE
    )
    assert ("a new SQLite path in a directory with no master.key" in step) is beside, step
    assert ("Point [store]" in step) is beside, step
    # PR 3168 review round-ddf319bc80: with no key file left in place, as provision-admin's
    # missing-key refusal has, nothing but a new custody directory and the caller's own ask.
    none_left = custody_host.keep_the_key_step(
        settings, new_store=False, environ=environ, key_file_left=False
    )
    assert "MEFOR_SECRETS_DIRECTORY" not in none_left and "Point [store]" not in none_left


@host_file_platforms
@pytest.mark.parametrize("named", ["neither", "custody is the data directory"])
def test_the_way_on_from_a_key_file_beside_the_store_reaches_a_mint(
    tmp_path: Path, named: str
) -> None:
    """PR 3168 review round-ddf319bc80: mint_target's refusal of a key file beside the store keeps
    the store location by its caller, so the step moves it; following the step's text reaches a
    mint, through mint_target, with the key file left in place."""
    store_dir = tmp_path / "old"
    store_dir.mkdir()
    if named == "neither":
        environ: dict[str, str] = {}
    else:
        environ = {"MEFOR_CUSTODY_DIRECTORY": str(_own_custody_directory(store_dir / "c"))}
        store_dir = Path(environ["MEFOR_CUSTODY_DIRECTORY"])
    settings = _settings(store_dir)
    kept = store_dir / custody_host.HOST_FILE_NAME
    kept.write_bytes(b"not read")
    with pytest.raises(FileExistsError) as refused:
        mint_target(settings, service_account=None, enforcing=True, environ=environ)
    text = " ".join(str(refused.value).split())
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in text, text
    assert "a new SQLite path in a directory with no master.key" in text, text
    followed = {"MEFOR_CUSTODY_DIRECTORY": str(_own_custody_directory(tmp_path / "custody"))}
    (tmp_path / "new").mkdir()
    moved = settings.model_copy(update={"path": str(tmp_path / "new" / "store.db")})
    target = mint_target(moved, service_account=None, enforcing=True, environ=followed)
    assert target == tmp_path / "custody" / custody_host.HOST_FILE_NAME
    assert kept.read_bytes() == b"not read"


@pytest.mark.skipif(sys.platform not in ("linux", "win32"), reason="mints on Linux and Windows")
@pytest.mark.parametrize("named", ["MEFOR_CUSTODY_DIRECTORY", "MEFOR_SECRETS_DIRECTORY", None])
def test_the_unusable_directory_refusals_name_their_own_way_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: str | None
) -> None:
    """PR 3168 hold items 12 and 13: a missing custody directory may be created with its access
    list, and nothing else is offered for making by hand; the --db alternative keeps "on a local
    file system" where the volume is refused; the secrets directory is not offered for writing."""
    from messagefoundry import restricted_file

    missing = tmp_path / "missing"
    with pytest.raises(HostCustodyRefused) as refused:
        custody_host._refuse_an_unusable_directory(missing, service_account=None, named=named)
    text = " ".join(str(refused.value).split())
    # None is offered for making by hand: the install script makes and restricts each one.
    assert "create it" not in text.lower(), text
    monkeypatch.setattr(restricted_file, "can_add_a_file", lambda _d: True)
    monkeypatch.setattr(
        restricted_file, "key_directory_volume_problem", lambda _d: "a network share"
    )
    with pytest.raises(HostCustodyRefused) as volume:
        custody_host._refuse_an_unusable_directory(tmp_path, service_account=None, named=named)
    text = " ".join(str(volume.value).split())
    assert "can add a file to, on a local file system" in text, text
    assert ("in a new data directory, on a local file system" in text) is (named is None), text
    monkeypatch.setattr(restricted_file, "can_add_a_file", lambda _d: False)
    with pytest.raises(HostCustodyRefused) as no_add:
        custody_host._refuse_an_unusable_directory(tmp_path, service_account=None, named=named)
    text = str(no_add.value)
    assert ("Let this account add files there" in text) is (named != "MEFOR_SECRETS_DIRECTORY"), (
        text
    )
    assert ". To go on, set MEFOR_CUSTODY_DIRECTORY" in text or named != "MEFOR_SECRETS_DIRECTORY"


@host_file_platforms
def test_the_way_on_moves_off_every_directory_holding_a_key_file(tmp_path: Path) -> None:
    """PR 3168 review round-1d986c2c9d: a key file in the secrets directory and an older one beside
    the store. The step names a new one of each, and following it reaches a mint."""
    store_dir = tmp_path / "old"
    store_dir.mkdir()
    secrets = _own_custody_directory(tmp_path / "secrets")
    environ = {"MEFOR_SECRETS_DIRECTORY": str(secrets)}
    settings = _settings(store_dir)
    for kept in (secrets / custody_host.HOST_FILE_NAME, store_dir / custody_host.HOST_FILE_NAME):
        kept.write_bytes(b"not read")
    with pytest.raises(FileExistsError) as refused:
        mint_target(settings, service_account=None, enforcing=True, environ=environ)
    text = " ".join(str(refused.value).split())
    assert "a new secrets directory, named by MEFOR_SECRETS_DIRECTORY" in text, text
    assert "a new SQLite path in a directory with no master.key" in text, text
    followed = {
        "MEFOR_CUSTODY_DIRECTORY": str(_own_custody_directory(tmp_path / "custody")),
        "MEFOR_SECRETS_DIRECTORY": str(_own_custody_directory(tmp_path / "new-secrets")),
    }
    (tmp_path / "new").mkdir()
    moved = settings.model_copy(update={"path": str(tmp_path / "new" / "store.db")})
    target = mint_target(moved, service_account=None, enforcing=True, environ=followed)
    assert target == tmp_path / "custody" / custody_host.HOST_FILE_NAME


@windows_only
async def test_the_first_start_converts_into_a_directory_it_may_only_read_and_add_a_file_to(
    tmp_path: Path,
) -> None:
    """The installer's grant, measured: an engine account holding only read and add-file on its
    custody directory converts the handoff there, writing master.key and deleting the handoff
    through the handle it read it with. Nothing lands in the secrets directory."""
    custody_dir = _own_custody_directory(tmp_path / "custody")
    secrets = _own_custody_directory(tmp_path / "secrets")
    data = tmp_path / "data"
    data.mkdir()
    settings = _settings(data)
    blob = _proved_blob()
    _WRAPS[blob.store_id.value] = wrap_master_key(
        blob.master_key, RecoveryKey.mint(), blob.store_id
    )
    await _create(settings, blob)
    _handoff(custody_dir / "handoff.key", blob)
    # No Administrators entry, unlike the installer's list: on an elevated runner it would give
    # this token full control, and the case would no longer measure read and add-file alone.
    _grant(custody_dir, "*S-1-5-18:(OI)F", f"{_me()}:(RX,WD)", reset=True)
    try:
        # The grant took: this account may add a file there, and holds nothing more through any
        # entry: SYSTEM's full control and this account's read and add-file are the whole list.
        assert restricted_file.can_add_a_file(custody_dir) is True
        # Read by SID, not by a localized account name or icacls's console text.
        import subprocess

        quoted = str(custody_dir).replace("'", "''")
        read = (
            f"@((Get-Acl -LiteralPath '{quoted}').Access | ForEach-Object {{ [pscustomobject]@{{ "
            "sid = $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value; "
            'rights = [int64]$_.FileSystemRights; inherit = "$($_.InheritanceFlags)"; '
            'kind = "$($_.AccessControlType)" } }) | ConvertTo-Json -Compress -AsArray'
        )
        listed = subprocess.run(
            ["pwsh", "-NoProfile", "-Command", read], check=True, capture_output=True, text=True
        ).stdout
        entries = sorted(
            (e["sid"], e["rights"], e["inherit"], e["kind"]) for e in json.loads(listed)
        )
        me = _me().removeprefix("*")
        # FullControl inherited by files, and ReadAndExecute | CreateFiles | Synchronize.
        assert entries == sorted(
            [("S-1-5-18", 0x1F01FF, "ObjectInherit", "Allow"), (me, 0x1200AB, "None", "Allow")]
        ), listed
        env = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir), "MEFOR_SECRETS_DIRECTORY": str(secrets)}
        with pytest.MonkeyPatch.context() as patch:
            for name, value in env.items():
                patch.setenv(name, value)
            store = await open_store(settings)  # the service's first start
            await store.close()
        assert not (custody_dir / "handoff.key").exists()
        assert custody.read_host_file(custody_dir / "master.key") == blob
        assert not list(secrets.iterdir())
    finally:
        # The owner keeps the right to change the list, so pytest can remove the directory.
        _grant(custody_dir, f"{_me()}:(OI)(CI)F")


@pytest.mark.parametrize(
    ("update", "environ", "named"),
    [
        ({"encryption_key": "x"}, {}, "MEFOR_STORE_ENCRYPTION_KEY"),
        ({"encryption_key_file": "k.bin"}, {}, r"\[store\].encryption_key_file"),
        ({}, {"MEFOR_STORE_ENCRYPTION_KEY": "x"}, "MEFOR_STORE_ENCRYPTION_KEY"),
        ({}, {"MEFOR_STORE_ENCRYPTION_KEYS_RETIRED": "x"}, "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED"),
        ({"cipher_provider": "vault_transit"}, {}, "cipher_provider"),
    ],
)
def test_a_host_blob_is_never_read_beside_another_key_source(
    tmp_path: Path, update: dict[str, object], environ: dict[str, str], named: str
) -> None:
    settings = _settings(tmp_path, **update)
    with pytest.raises(HostCustodyRefused, match=named):
        load_host_custody(settings, enforcing=True, environ=environ)
    with pytest.raises(HostCustodyRefused, match=named):
        mint_target(settings, service_account=None, enforcing=True, environ=environ)


@pytest.mark.parametrize("name", ["master.key", "handoff.key"])
async def test_a_host_blob_refuses_every_other_key_provider(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="auto", encryption_key_file="k.bin")
    refusal = foreign_custody_refusal(settings, environ={})
    assert refusal is not None and name in refusal and "'auto'" in refusal
    # PR 2804 sixth hold: the setting-only fix first, then the fallback, which leaves the file.
    assert f"set [store].key_provider = 'host' and {_KEY_SETTINGS_OUT}" in refusal, refusal
    # PR 2804 seventh hold: the copy is kept before the settings are removed, not after.
    keep = "keep a copy of each key setting's value first"
    # Case-folded, so the order is what fails when the copy step comes after the removal.
    low = refusal.lower()
    assert keep in low, refusal
    assert low.index(keep) < low.index(_KEY_SETTINGS_OUT), refusal
    # One sentence, so "if it holds this store's key" governs the removal as well as the copy:
    # the condition comes first, and no sentence ends between it and the removal.
    condition = low.index("if it holds this store's key")
    assert condition < low.index(keep), refusal
    assert ". " not in low[condition : low.index(_KEY_SETTINGS_OUT)], refusal
    assert not _advises_changing(refusal, allowed=(_KEY_SETTINGS_OUT,)), refusal
    assert custody_host.keep_the_key_step(settings, new_store=False) not in refusal, refusal
    # The file is left in place, and the way on is docs/SERVICE.md's procedure (Manager
    # ruling 2026-11-22, vault BACKLOG #3411).
    assert custody_host._LEAVE_KEY_FILES_STEP in refusal, refusal
    assert "mints this store's key" not in refusal, refusal  # only the host provider mints
    with pytest.raises(HostCustodyRefused, match=name):
        await open_store(settings, create=True)
    assert not (tmp_path / "store.db").exists()


def test_no_host_blob_and_no_handoff_names_provision_admin(tmp_path: Path) -> None:
    with pytest.raises(HostCustodyMissing, match="provision-admin"):
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    assert isinstance(HostCustodyMissing("x"), KeyProviderError)


@pytest.mark.parametrize("case", ["no blob", "a second key source", "an unreadable host file"])
def test_every_key_seam_keeps_the_custody_refusal_and_its_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """The seams that resolve the key without ``open_store``'s own custody read (at least serve's
    upload cipher, ``rotate-key``, ``cipher-audit`` and the DR commands) report the custody refusal
    with its paths and its remedy, not the generic key provider text (PR 2804, the Lander's hold on
    the merge of engine PR 2818)."""
    from messagefoundry.store.base import (
        build_store_cipher,
        resolve_active_key,
        resolve_decrypt_keys,
    )

    settings = _settings(tmp_path)
    if case == "no blob":
        expected = [
            "provision-admin",
            str(tmp_path / "master.key"),
            str(tmp_path / "handoff.key"),
        ]
    elif case == "a second key source":
        settings = _settings(tmp_path, encryption_key=base64.b64encode(bytes(32)).decode())
        expected = ["MEFOR_STORE_ENCRYPTION_KEY", "Remove it"]
    else:

        def _refuse(path: Path) -> HostBlob:
            raise OSError(13, "a stand-in OS text")

        (tmp_path / "master.key").write_bytes(b"not read")
        monkeypatch.setattr(custody, "read_host_file", _refuse)
        expected = [f"the host file {tmp_path / 'master.key'} was refused"]
    for seam in (resolve_active_key, resolve_decrypt_keys, build_store_cipher):
        with pytest.raises(KeyProviderError) as excinfo:
            seam(settings)
        text = str(excinfo.value)
        assert all(part in text for part in expected), (seam.__name__, text)
        assert "stand-in" not in text
        assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None


@pytest.mark.parametrize("kind", [OSError, ValueError])
async def test_a_host_custody_refusal_at_open_reads_no_text_from_the_error_it_replaced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    kind: type[Exception],
) -> None:
    """A host custody refusal at the open has a fixed text, the paths and the remedy, and no
    chain: an error's own text, which the engine did not write, never reaches it (BACKLOG #4882,
    as PR 2818 holds the cipher build to), whether or not the custody reads expect its class. The
    replaced class is logged by name alone."""
    import traceback

    sentinel = "SENTINEL-not-an-engine-text-4882"

    def _refuse(path: Path) -> HostBlob:
        raise kind(13, sentinel) if kind is OSError else kind(sentinel)

    (tmp_path / "master.key").write_bytes(b"not read")
    monkeypatch.setattr(custody, "read_host_file", _refuse)
    with caplog.at_level(logging.WARNING), pytest.raises(HostCustodyRefused) as excinfo:
        await open_store(_settings(tmp_path), create=True)
    refusal = excinfo.value
    assert str(tmp_path / "master.key") in str(refusal)
    assert sentinel not in f"{refusal} {refusal!r}"
    assert refusal.__cause__ is None and refusal.__context__ is None
    assert sentinel not in "".join(traceback.format_exception(refusal))
    assert "a host custody error was replaced (" in caplog.text and sentinel not in caplog.text


def test_a_handoff_left_behind_names_the_handoff_to_delete_and_reads_no_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The crash rule's left-behind refusal names the handoff, not the host file, as the file to
    delete, and reads nothing from the custody primitive's own text, which may quote an OS
    reason (BACKLOG #4882)."""

    def _left(path: Path, convert: object) -> HostBlob:
        raise custody.HandoffLeftBehind("SENTINEL-left-behind")

    handoff = tmp_path / "handoff.key"
    handoff.write_bytes(b"not read")
    monkeypatch.setattr(custody, "read_host_file", lambda path: _proved_blob())
    monkeypatch.setattr(custody, "consume_handoff_file", _left)
    with pytest.raises(HostCustodyRefused) as excinfo:
        custody_host._read_or_convert(tmp_path / "master.key", handoff, convert=True)
    text = str(excinfo.value)
    assert f"Check that {handoff} is gone" in text and "keep the host file" in text
    assert "SENTINEL" not in text
    assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None


@pytest.mark.parametrize(
    "step",
    [
        "the custody directory",
        "the custody directory, under another provider",
        "the minted blob's settings check",
        "the minted blob's key",
        pytest.param("the observation", marks=host_file_platforms),
    ],
)
async def test_a_custody_step_outside_the_reads_reaches_the_open_with_a_fixed_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    step: str,
) -> None:
    """An error from a step on the open's custody path that the custody reads do not wrap (the
    steps ``base._host_custody_for_open`` names) reaches ``open_store``'s caller as a refusal with
    a fixed text and no chain, never with the error's own text (BACKLOG #4882; the Lander's hold
    on PR 2804)."""
    import traceback

    sentinel = "SENTINEL-not-an-engine-text-open-path"

    def _raise(*args: object, **kwargs: object) -> Any:
        raise OSError(5, sentinel)

    settings = _settings(tmp_path)
    blob: HostBlob | None = None
    if step.startswith("the custody directory"):
        real = Path.resolve

        def _resolve(self: Path, strict: bool = False) -> Path:
            if self.name == "store.db":
                _raise()
            return real(self, strict)

        monkeypatch.setattr(Path, "resolve", _resolve)
        if step.endswith("another provider"):
            settings = settings.model_copy(update={"key_provider": "env"})
    elif step == "the minted blob's settings check":
        blob = _proved_blob()
        monkeypatch.setattr(custody_host, "check_host_custody_settings", _raise)
    elif step == "the minted blob's key":
        blob = _proved_blob()
        monkeypatch.setattr(custody_host, "host_store_key", _raise)
    else:
        custody.write_host_file(tmp_path / "master.key", _proved_blob())
        monkeypatch.setattr(custody_host, "record_key_custody", _raise)
    with caplog.at_level(logging.WARNING), pytest.raises(HostCustodyRefused) as excinfo:
        await open_store(settings, create=True, custody=blob)
    refusal = excinfo.value
    assert "[store].key_provider" in str(refusal)
    assert sentinel not in f"{refusal} {refusal!r}"
    assert refusal.__cause__ is None and refusal.__context__ is None
    assert sentinel not in "".join(traceback.format_exception(refusal))
    assert "a host custody error was replaced (OSError)" in caplog.text
    assert sentinel not in caplog.text


async def test_a_recorded_error_that_is_no_custody_refusal_is_still_replaced_at_the_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a custody refusal the engine built passes through the open. A recorded error of
    another class, such as a ``CustodyError``, is replaced by a ``HostCustodyRefused`` that keeps
    its recorded text and has no chain, so every custody refusal stays a ``KeyProviderError``
    (BACKLOG #4882)."""

    def _raise(*args: object, **kwargs: object) -> Any:
        raise custody_host._recorded_as(custody.CustodyError, "RECORDED-custody-text")

    monkeypatch.setattr(custody_host, "check_host_custody_settings", _raise)
    with pytest.raises(HostCustodyRefused) as excinfo:
        await open_store(_settings(tmp_path), create=True, custody=_proved_blob())
    refusal = excinfo.value
    assert type(refusal) is HostCustodyRefused
    assert "RECORDED-custody-text" in str(refusal)
    assert refusal.__cause__ is None and refusal.__context__ is None


@pytest.mark.parametrize("link", ["the error itself", "its cause", "its context"])
async def test_a_codec_error_on_the_custody_path_is_a_host_custody_refusal_with_no_byte(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    link: str,
) -> None:
    """At the open's custody guard, a codec error the custody settings check raises, or a
    ``ValueError`` it raises with one as its cause or context, is replaced by a
    ``HostCustodyRefused``, never the cipher build's ``StoreCipherConfigError``, and the byte the
    codec error quotes stays out of the refusal, its traceback and the log (BACKLOG #4882; vault
    BACKLOG #8119 item 139)."""
    import traceback

    codec = UnicodeDecodeError("utf-8", b"\xfe-SENTINEL-codec", 0, 1, "invalid start byte")
    built = ValueError(f"built from {codec} {codec!r}")
    needles = ("0xfe", "\\xfe", "SENTINEL")
    # The positive controls: the error built from the codec error quotes every needle.
    for needle in needles:
        assert needle in str(built)

    def _raise(*args: object, **kwargs: object) -> Any:
        if link == "the error itself":
            raise codec
        if link == "its cause":
            raise built from codec
        try:
            raise codec
        except UnicodeDecodeError:
            raise built  # noqa: B904 - the codec error is its context, not its cause

    monkeypatch.setattr(custody_host, "check_host_custody_settings", _raise)
    with caplog.at_level(logging.DEBUG), pytest.raises(HostCustodyRefused) as excinfo:
        await open_store(_settings(tmp_path), create=True, custody=_proved_blob())
    refusal = excinfo.value
    # Exactly this class, so not the cipher build's StoreCipherConfigError, a ValueError.
    assert type(refusal) is HostCustodyRefused
    assert "[store].key_provider" in str(refusal)
    assert refusal.__cause__ is None and refusal.__context__ is None
    replaced = "UnicodeDecodeError" if link == "the error itself" else "ValueError"
    assert f"a host custody error was replaced ({replaced})" in caplog.text
    rendered = f"{refusal!r} {''.join(traceback.format_exception(refusal))}"
    for needle in needles:
        assert needle not in rendered
        assert needle not in caplog.text


@pytest.mark.parametrize("raised", ["left behind", "refused"])
def test_a_settle_refusal_holds_no_reference_to_the_master_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raised: str
) -> None:
    """The crash rule's refusal, raised through the open's custody read, holds nothing that keeps
    the host blob's master key, and leaves no cycle that keeps it once the refusal is dropped,
    with the cyclic collector off, so no frame on its traceback keeps the blob (BACKLOG #4882; the
    Lander's hold on PR 2804)."""
    import gc
    import weakref

    class _Tracked(MasterKey):
        __slots__ = ("__weakref__",)

    def _consume(path: Path, convert: object) -> HostBlob:
        if raised == "left behind":
            raise custody.HandoffLeftBehind("left behind")
        raise OSError(5, "refused")

    key = _Tracked.mint()
    alive = weakref.ref(key)
    # Handed over once, so the stand-in read keeps no reference after it.
    held = [HostBlob(key, StoreId.mint(), (), 1_800_000_000)]
    del key
    assert alive() is not None, "the blob does not hold the tracked key"  # the positive control
    (tmp_path / "master.key").write_bytes(b"not read")
    (tmp_path / "handoff.key").write_bytes(b"not read")
    monkeypatch.setattr(custody, "read_host_file", lambda path: held.pop())
    monkeypatch.setattr(custody, "consume_handoff_file", _consume)
    monkeypatch.setattr(custody_host, "non_local_account_reading", lambda **kwargs: None)
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        try:
            load_host_custody(_settings(tmp_path), enforcing=True, environ={})
        except HostCustodyRefused as caught:
            refusal = caught
        else:
            pytest.fail("the crash rule did not refuse")
        assert not held, "the stand-in read was not reached"
        assert alive() is None, "the refusal keeps the master key"
        del refusal
        assert alive() is None, "the master key outlived its dropped refusal"
    finally:
        if was_enabled:
            gc.enable()


class _TrackedKey(str):
    """A base64 key text that can be weakly referenced, so a test can see whether anything still
    holds it; ``str`` itself cannot be. Only this object is tracked: a copy of its text, or the
    bytes it decodes to, is not, so the cases below show that the key object handed in is not
    kept, not that no copy of it is."""

    __slots__ = ("__weakref__",)


def _key_lifetime(
    raise_under: Any, key: _TrackedKey
) -> tuple[type[BaseException], bool, bool, bool]:
    """``(kind, held, outlived, cycled)`` for ``key``, handed to ``raise_under`` as its only
    reference, with the cyclic collector off: the class of the refusal ``raise_under`` raised,
    whether the key is still alive while that refusal is held, whether it is still alive once the
    refusal is dropped, and whether the refusal itself is, which only a cycle keeps. ``key`` is
    passed in a one-item list that ``raise_under`` empties, so this frame keeps no reference to it,
    and nor does the caller once this returns."""
    import gc
    import weakref

    alive = weakref.ref(key)
    handed = [key]
    del key
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        try:
            raise_under(handed)
        except Exception as caught:  # noqa: BLE001 -- any refusal; only the key's lifetime counts
            refusal = caught
        else:
            pytest.fail("no refusal was raised")
        assert not handed, "the key was not handed over"
        kind, refused, held = type(refusal), weakref.ref(refusal), alive() is not None
        del refusal
        return kind, held, alive() is not None, refused() is not None
    finally:
        if was_enabled:
            gc.enable()
        gc.collect()


def test_the_lifetime_probe_sees_a_key_a_bound_refusal_keeps() -> None:
    """The positive control for the key-lifetime cases below: a frame that holds the key and
    raises a refusal it still has bound, the shape the two seams had at 87381412455a, keeps the key
    while the refusal is held and past the dropped refusal with the collector off, and the probe
    reports both."""

    class _Refusal(ValueError):
        """A class of its own, since a built-in exception cannot be weakly referenced."""

    def _old_shape(handed: list[_TrackedKey]) -> None:
        key = handed.pop()
        refusal = _Refusal("a stand-in refusal")
        assert key
        raise refusal

    _kind, held, outlived, cycled = _key_lifetime(_old_shape, _TrackedKey("a stand-in key"))
    assert held, "the probe did not see the key the held refusal's traceback keeps"
    assert outlived, "the probe did not see a key a bound refusal keeps"
    assert cycled, "the probe did not see the cycle a bound refusal makes"


def test_a_cipher_build_refusal_holds_no_reference_to_the_host_key(tmp_path: Path) -> None:
    """``build_store_cipher`` refused under a ``host_key`` that is not base64 of 32 bytes: with the
    cyclic collector off, nothing keeps the key while the refusal is held or once it is dropped, so
    neither the refusal's traceback nor a cycle through the build's frame holds the store data key
    (the Lander's hold on PR 2804)."""
    from messagefoundry.store.base import StoreCipherConfigError, build_store_cipher

    settings = _settings(tmp_path)

    def _build(handed: list[_TrackedKey]) -> None:
        build_store_cipher(settings, host_key=handed.pop())

    kind, held, outlived, cycled = _key_lifetime(_build, _TrackedKey("not a base64 key"))
    assert kind is StoreCipherConfigError
    assert not held, "the held cipher build refusal keeps the host key"
    assert not outlived, "the dropped cipher build refusal keeps the host key"
    assert not cycled, "the cipher build refusal is kept by a cycle through its frame"


def test_an_open_whose_cipher_build_refuses_holds_no_reference_to_the_host_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cipher build's refusal leaves through ``open_store``, whose own frame received the
    host key from the custody step: with the cyclic collector off, nothing keeps the key while the
    refusal is held or once it is dropped (the Lander's hold on PR 2804)."""
    import asyncio

    from messagefoundry.store import base

    class _Refused(base.StoreCipherConfigError):
        """A stand-in for the build's refusal."""

    def _refuse(settings: object, *, posture: object, host_key: object) -> Any:
        del host_key  # as the real build does, so only open_store's own frame is measured
        raise _Refused("a stand-in refusal")

    async def _inline(call: Any, /, *args: object, **kwargs: object) -> Any:
        return call(*args, **kwargs)  # no thread, so no future keeps the custody step's answer

    def _open(handed: list[_TrackedKey]) -> None:
        monkeypatch.setattr(base, "_host_custody_for_open", lambda *a, **k: (None, handed.pop()))
        monkeypatch.setattr(base, "build_store_cipher", _refuse)
        monkeypatch.setattr(asyncio, "to_thread", _inline)
        opening = base.open_store(_settings(tmp_path), create=True)
        try:
            opening.send(None)
        finally:
            opening.close()

    kind, held, outlived, cycled = _key_lifetime(
        _open, _TrackedKey(base64.b64encode(bytes(32)).decode())
    )
    assert kind is _Refused
    assert not held, "the held open refusal keeps the host key"
    assert not outlived, "the dropped open refusal keeps the host key"
    assert not cycled, "the open refusal is kept by a cycle"


def test_a_decrypt_keyring_refusal_holds_no_reference_to_the_active_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``resolve_decrypt_keys`` refused after its provider answered the active key, because the
    retired keys could not be read: with the cyclic collector off, nothing keeps the active key
    while the refusal is held or once it is dropped (the Lander's hold on PR 2804)."""
    from messagefoundry.store import base

    class _Provider:
        def __init__(self, handed: list[_TrackedKey]) -> None:
            self._handed = handed

        def active_key(self) -> str:
            return self._handed.pop()  # handed over once, so the provider keeps no reference

        def retired_keys(self) -> list[str]:
            raise RuntimeError("a stand-in retired key read failure")

    def _resolve(handed: list[_TrackedKey]) -> None:
        monkeypatch.setattr(base, "resolve_key_provider", lambda *a, **k: _Provider(handed))
        base.resolve_decrypt_keys(_settings(tmp_path, key_provider="env"))

    # Built in the call outside any assert, whose rewrite would keep it, so this frame keeps none.
    kind, held, outlived, cycled = _key_lifetime(
        _resolve, _TrackedKey(base64.b64encode(bytes(32)).decode())
    )
    assert kind is KeyProviderError
    assert not held, "the held decrypt keyring refusal keeps the active key"
    assert not outlived, "the dropped decrypt keyring refusal keeps the active key"
    assert not cycled, "the decrypt keyring refusal is kept by a cycle through its frame"


def test_a_conversion_left_behind_reaches_the_open_and_every_seam_with_its_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The conversion's left-behind refusal names the handoff to delete at the open and through
    the key seams, with no text from the custody primitive and no chain (BACKLOG #4882)."""
    from messagefoundry.store.base import resolve_active_key

    def _left(host: Path, handoff: Path) -> HostBlob:
        raise custody.HandoffLeftBehind("SENTINEL-left-behind")

    def _no_host(path: Path) -> HostBlob:
        raise FileNotFoundError(path)

    handoff = tmp_path / "handoff.key"
    handoff.write_bytes(b"not read")
    monkeypatch.setattr(custody, "read_host_file", _no_host)
    monkeypatch.setattr(custody_host, "_convert_handoff", _left)
    settings = _settings(tmp_path)
    for seam in (
        functools.partial(load_host_custody, settings, enforcing=True, environ={}),
        functools.partial(resolve_active_key, settings),
    ):
        with pytest.raises(KeyProviderError) as excinfo:
            seam()
        text = str(excinfo.value)
        assert f"Check that {handoff} is gone" in text and "keep the host file" in text
        assert "SENTINEL" not in text
        assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None


def test_an_account_read_that_fails_is_named_as_the_account_and_reads_no_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed account read at open is named as the account's, not the files', and reads no
    text from the error (BACKLOG #4882)."""

    def _unread(*, enforcing: bool) -> str | None:
        raise OSError(5, "SENTINEL-account")

    (tmp_path / "master.key").write_bytes(b"not read")
    monkeypatch.setattr(custody_host, "non_local_account_reading", _unread)
    with pytest.raises(HostCustodyRefused) as excinfo:
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    text = str(excinfo.value)
    assert "the engine's account could not be judged" in text and "SENTINEL" not in text
    assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None


# --- the mint -------------------------------------------------------------------------------------


@host_file_platforms
def test_the_mint_shows_the_recovery_key_and_writes_only_once_it_is_entered_back(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    console = _Console()
    blob, path, wrap = mint_host_custody(
        settings, service_account=None, enforcing=True, terminal=console, now=lambda: 1_800_000_000
    )
    assert path == tmp_path.resolve() / "master.key"
    assert blob.recovery_proved_at == 1_800_000_000
    assert blob.earlier_store_ids == ()
    assert custody.read_host_file(path) == blob
    # The entry opened the recovery wrap: the key shown is the one the blob was minted with.
    assert unwrap_master_key(wrap, RecoveryKey.parse(console.shown_key()), blob.store_id) == (
        blob.master_key
    )
    # The screen was cleared after the copy was confirmed and before the key was asked for.
    said = "".join(console.shown)
    assert said.index(console.shown_key()) < said.index("\x1b[2J") < said.rindex("Enter the")


@host_file_platforms
def test_a_mistyped_entry_is_asked_again_and_a_right_one_then_proves_it(tmp_path: Path) -> None:
    console = _Console("", "not a key", RecoveryKey.mint().text())  # then the right one
    blob = _mint(_settings(tmp_path), console)
    assert blob.recovery_proved_at is not None
    said = "".join(console.shown)
    assert "Try again" in said and "not the one shown above" in said


@host_file_platforms
def test_a_recovery_key_never_entered_back_writes_nothing(tmp_path: Path) -> None:
    console = _Console("", "wrong", "wrong", "wrong")
    with pytest.raises(HostCustodyRefused, match="nothing was written"):
        _mint(_settings(tmp_path), console)
    assert not (tmp_path / "master.key").exists()


@host_file_platforms
@pytest.mark.parametrize("name", ["master.key", "handoff.key"])
def test_a_second_mint_over_an_existing_file_is_file_exists(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_bytes(b"there")
    console = _Console()
    with pytest.raises(FileExistsError, match=name) as refused:
        _mint(_settings(tmp_path), console)
    assert console.shown == []  # refused before anything was minted or shown
    # PR 2804 fourth hold, item 5: a way on that keeps the file, which may be another store's key.
    text = str(refused.value)
    assert not _advises_changing(text) and "leaves it in place" in text, text
    assert custody_host.keep_the_key_step(_settings(tmp_path), new_store=False) in text, text


@windows_only
@pytest.mark.parametrize("account", ["Administrators", "*S-1-5-18"])
def test_a_handoff_grantee_the_write_would_refuse_is_refused_before_the_mint(
    tmp_path: Path, account: str
) -> None:
    console = _Console()
    with pytest.raises(HostCustodyRefused, match="no store key was minted"):
        mint_host_custody(
            _settings(tmp_path), service_account=account, enforcing=True, terminal=console
        )
    assert console.shown == []  # nothing minted, nothing shown
    assert not (tmp_path / "handoff.key").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="the handoff is written on Windows")
def test_a_handoff_is_refused_off_windows(tmp_path: Path) -> None:
    with pytest.raises(HostCustodyRefused, match="service user itself"):
        mint_target(_settings(tmp_path), service_account="svc", enforcing=True, environ={})


@host_file_platforms
async def test_no_key_material_reaches_a_log_an_error_argv_or_the_environment_on_the_mint(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    settings = _settings(tmp_path)
    console = _Console("", "wrong")
    blob = _mint(settings, console)
    recovery = console.shown_key()
    await _create(settings, blob)
    # A refused second mint and a refused open, whose texts must carry nothing either.
    errors: list[str] = []
    for attempt in (
        lambda: _mint(settings),
        lambda: load_host_custody(
            settings, enforcing=True, environ={"MEFOR_STORE_ENCRYPTION_KEY": "x"}
        ),
    ):
        try:
            attempt()
        except (FileExistsError, HostCustodyRefused) as exc:
            errors.append(f"{exc!r} {exc}")
    assert len(errors) == 2
    for text in (caplog.text, *errors, " ".join(sys.argv), repr(dict(os.environ)), repr(blob)):
        assert not _leaks(text, blob, recovery)
    # Only the console was shown the recovery key.
    assert recovery in "".join(console.shown)


# --- the store id pin -----------------------------------------------------------------------------


def _genesis(store_id: bytes | None) -> dict[str, object]:
    from messagefoundry.store.crypto import NO_STORE_ID

    return {"detail": audit_genesis_detail("k1", NO_STORE_ID if store_id is None else store_id)}


def test_the_pin_accepts_the_current_and_an_earlier_id_and_refuses_the_rest() -> None:
    current, earlier, other = b"\x01" * 16, b"\x02" * 16, b"\x03" * 16
    pin = StorePin(current, frozenset({current, earlier}))
    assert store_pin_problem(_genesis(current), pin) is None
    assert store_pin_problem(_genesis(earlier), pin) is None
    problem = store_pin_problem(_genesis(other), pin)
    assert problem is not None and other.hex() in problem and "another store" in problem
    assert "names no store id" in (store_pin_problem(_genesis(None), pin) or "")
    assert "no genesis record" in (store_pin_problem(None, pin) or "")
    assert "not a genesis record" in (store_pin_problem({"detail": "{}"}, pin) or "")
    assert "refuses" in (
        store_pin_problem({"detail": '{"genesis": 1, "key_id": "k", "store_id": "zz"}'}, pin) or ""
    )


def test_store_pin_names_every_id_the_blob_holds() -> None:
    blob = HostBlob(MasterKey(bytes(32)), StoreId(b"\x01" * 16), (StoreId(b"\x02" * 16),))
    assert store_pin(blob) == StorePin(b"\x01" * 16, frozenset({b"\x01" * 16, b"\x02" * 16}))


@host_file_platforms
async def test_a_new_store_records_the_blob_store_id_and_every_open_checks_it(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    # Reopened from the host file, as every later command and start does.
    assert await _genesis_store_id(settings, blob) == blob.store_id.value
    store = await open_store(settings)
    await store.close()
    assert custody_posture.observed_key_custody() == KeyCustodyPosture(recovery_key_proved=True)


@host_file_platforms
async def test_a_host_blob_of_another_store_is_refused_at_open(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    # The same key under another store id: the blob is not this store's, whatever key it holds.
    stranger = HostBlob(blob.master_key, StoreId.mint(), (), blob.recovery_proved_at)
    with pytest.raises(StoreIdPinRefused, match="belongs to another store") as excinfo:
        await open_store(settings, custody=stranger)
    assert isinstance(excinfo.value, KeyProviderError)
    assert not _leaks(str(excinfo.value), blob)
    # Which store the record names is not a refusal of the row itself (added item 20), on the
    # read-only open audit-verify makes, the one path where that class is decided.
    with pytest.raises(StoreIdPinRefused, match="belongs to another store") as excinfo:
        await open_store(settings, custody=stranger, read_only=True)
    assert not isinstance(excinfo.value, StoreGenesisRecordRefused)
    # A blob that carries the store's id as an earlier one (a restore under a new id) opens it.
    restored = HostBlob(blob.master_key, StoreId.mint(), (blob.store_id,), blob.recovery_proved_at)
    store = await open_store(settings, custody=restored)
    await store.close()


@host_file_platforms
async def test_a_store_created_without_a_store_id_is_refused_under_the_host_provider(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    blob = _mint(settings)
    # A store created keyed but under another provider has no genesis record naming a store id.
    auto = settings.model_copy(
        update={"key_provider": "auto", "encryption_key": host_store_key(blob)}
    )
    (tmp_path / "master.key").rename(tmp_path / "aside.key")
    store = await open_store(auto, create=True)
    await store.close()
    (tmp_path / "aside.key").rename(tmp_path / "master.key")
    with pytest.raises(StoreIdPinRefused, match="names no store id"):
        await open_store(settings)
    with pytest.raises(StoreIdPinRefused, match="names no store id") as excinfo:
        await open_store(settings, read_only=True)
    assert not isinstance(excinfo.value, StoreGenesisRecordRefused)


# --- the account ----------------------------------------------------------------------------------


def test_a_non_local_account_is_refused_under_enforce_and_named_outside_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(restricted_file, "local_account_domain_sid", lambda: "S-1-5-21-1-2-3")
    domain_user = lambda: "S-1-5-21-9-9-9-1104"  # noqa: E731
    with pytest.raises(HostCustodyRefused, match="enforcement = enforce refuses it"):
        custody_host.non_local_account_reading(enforcing=True, sid_of=domain_user)
    reading = custody_host.non_local_account_reading(enforcing=False, sid_of=domain_user)
    assert reading is not None and "not an account of this host" in reading
    for local in ("S-1-5-21-1-2-3-1001", "S-1-5-80-1-2-3-4-5"):
        assert (
            custody_host.non_local_account_reading(
                enforcing=True, sid_of=functools.partial(str, local)
            )
            is None
        )
    with pytest.raises(HostCustodyRefused, match="could not be read"):
        custody_host.non_local_account_reading(enforcing=True, sid_of=lambda: None)


def test_the_non_local_decision() -> None:
    problem = restricted_file.custody_non_local_account_problem
    assert problem("S-1-5-80-1-2-3-4-5", None) is None
    assert problem("S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3") is None
    assert problem("s-1-5-21-1-2-3-500", "S-1-5-21-1-2-3") is None
    assert problem("S-1-5-21-1-2-4-500", "S-1-5-21-1-2-3") is not None  # another domain
    assert problem("S-1-5-21-1-2-3-500", None) is not None  # the host's own domain unread
    assert problem("S-1-5-82-1-2", "S-1-5-21-1-2-3") is not None


def test_a_linux_engine_as_root_or_nobody_keeps_no_custody_file() -> None:
    decide = custody._posix_engine_account_problem
    assert "root" in (decide(0, "root") or "")
    assert "nobody" in (decide(65534, None) or "")
    assert "nobody" in (decide(4242, "nobody") or "")
    assert decide(1001, "mefor") is None


@pytest.mark.skipif(sys.platform != "linux", reason="the Linux account check")
def test_a_linux_host_file_is_not_written_or_read_as_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    blob = HostBlob(MasterKey(bytes(32)), StoreId(b"\x01" * 16))
    with pytest.raises(custody.CustodyError, match="runs as root"):
        custody.write_host_file(tmp_path / "master.key", blob)
    with pytest.raises(custody.CustodyError, match="runs as root"):
        custody.read_host_file(tmp_path / "master.key")


# --- the loosenings -------------------------------------------------------------------------------


def test_the_custody_loosenings() -> None:
    def names(**kw: object) -> list[str]:
        return [n for n, _ in key_custody_loosenings(**kw)]  # type: ignore[arg-type]

    assert names(key_provider="vault", cipher_provider="aesgcm", observed=None) == [
        "store_id_not_pinned"
    ]
    assert names(key_provider="auto", cipher_provider="vault_transit", observed=None) == [
        "store_id_not_pinned"
    ]
    assert names(key_provider="auto", cipher_provider="aesgcm", observed=None) == []
    unproved = KeyCustodyPosture(recovery_key_proved=False, non_local_account="a domain user")
    assert names(key_provider="host", cipher_provider="aesgcm", observed=unproved) == [
        "recovery_key_unproved",
        "key_custody_non_local_account",
    ]
    # An observation from a host blob says nothing about a store under another provider.
    assert names(key_provider="auto", cipher_provider="aesgcm", observed=unproved) == []
    proved = KeyCustodyPosture(recovery_key_proved=True)
    assert names(key_provider="host", cipher_provider="aesgcm", observed=proved) == []


@host_file_platforms
async def test_an_unproved_blob_is_observed_at_open(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    unproved = HostBlob(blob.master_key, blob.store_id)
    (tmp_path / "master.key").unlink()
    custody.write_host_file(tmp_path / "master.key", unproved)
    store = await open_store(settings, posture=HopPosture(enforcing=False))
    await store.close()
    observed = custody_posture.observed_key_custody()
    assert observed is not None and not observed.recovery_key_proved


# --- the handoff: first-start conversion and the crash rule (Windows) -----------------------------


def _handoff(path: Path, blob: HostBlob) -> None:
    """A handoff as ``write_handoff_file`` writes it, but for and owned by this account, which any
    token may make, so these cases run off-admin too (the custody tests' own helper)."""
    from messagefoundry.secrets_dpapi import dpapi_protect

    restricted_file.write_restricted_file(
        path,
        dpapi_protect(blob.serialize(), machine_scope=True),
        read_grants=[f"*{custody_host._engine_sid()}"],
        creator_access=False,
        read_delete=True,
    )


def _proved_blob() -> HostBlob:
    return HostBlob(MasterKey.mint(), StoreId.mint(), (), 1_800_000_000)


@windows_only
async def test_the_first_start_converts_the_handoff_and_deletes_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    settings = _settings(tmp_path)
    blob = _proved_blob()
    # provision-admin creates the store with the blob it minted, then writes the handoff.
    _WRAPS[blob.store_id.value] = wrap_master_key(
        blob.master_key, RecoveryKey.mint(), blob.store_id
    )
    await _create(settings, blob)
    _handoff(tmp_path / "handoff.key", blob)
    store = await open_store(settings)  # the service's first start
    await store.close()
    assert not (tmp_path / "handoff.key").exists()
    assert custody.read_host_file(tmp_path / "master.key") == blob
    assert await _genesis_store_id(settings, blob) == blob.store_id.value
    assert not _leaks(caplog.text, blob)


@windows_only
async def test_a_read_only_open_does_not_convert_a_handoff(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _handoff(tmp_path / "handoff.key", _proved_blob())
    with pytest.raises(HostCustodyRefused, match="has not been converted"):
        load_host_custody(settings, enforcing=True, convert=False, environ={})
    assert (tmp_path / "handoff.key").exists() and not (tmp_path / "master.key").exists()


@windows_only
def test_a_handoff_that_cannot_be_converted_refuses_and_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blob = _proved_blob()
    _handoff(tmp_path / "handoff.key", blob)

    def _refuse(path: Path, written: HostBlob) -> None:
        raise custody.CustodyError("the host file was not written: a stand-in refusal")

    monkeypatch.setattr(custody, "write_host_file", _refuse)
    with pytest.raises(HostCustodyRefused, match="rather than run from it") as excinfo:
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    assert (tmp_path / "handoff.key").exists() and not (tmp_path / "master.key").exists()
    assert not _leaks(f"{excinfo.value!r} {excinfo.value}", blob)


@windows_only
def test_the_crash_rule_deletes_a_handoff_naming_the_host_file_store_id(tmp_path: Path) -> None:
    blob = _proved_blob()
    custody.write_host_file(tmp_path / "master.key", blob)
    _handoff(tmp_path / "handoff.key", blob)
    assert load_host_custody(_settings(tmp_path), enforcing=True, environ={}) == blob
    assert not (tmp_path / "handoff.key").exists()


@windows_only
def test_the_crash_rule_refuses_a_handoff_naming_another_store(tmp_path: Path) -> None:
    blob = _proved_blob()
    custody.write_host_file(tmp_path / "master.key", blob)
    other = _proved_blob()
    _handoff(tmp_path / "handoff.key", other)
    with pytest.raises(HostCustodyRefused, match="not this store's") as excinfo:
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    assert (tmp_path / "handoff.key").exists()
    # PR 2804 sixth hold: the stray handoff moves out of the custody directory, so the secrets
    # directory's name check never sees it, to a path that does not exist yet, so it overwrites
    # nothing. The guard allows that one sentence and nothing else.
    text = str(excinfo.value)
    move = f"move it out of {tmp_path} to a path outside that directory that does not exist yet"
    assert move in text and ".aside" not in text, text
    # A move across volumes is a copy, which takes the destination's access list.
    assert "on the same volume and in a directory readable by no one but administrators" in text
    assert not _advises_changing(text, allowed=(move,)), text
    assert not _leaks(str(excinfo.value), blob) and not _leaks(str(excinfo.value), other)


# --- provision-admin --------------------------------------------------------------------------


@host_file_platforms
def test_provision_admin_mints_the_key_and_creates_the_store_pinned_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import asyncio

    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text('[store]\nkey_provider = "host"\n')
    password = "a long and unremarkable passphrase 7"
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    queued = [password, password]
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: queued.pop(0))
    consoles: list[_Console] = []

    def _console() -> _Console:
        consoles.append(_Console("", "wrong"))
        return consoles[-1]

    monkeypatch.setattr(cli, "_RecoveryKeyConsole", _console)
    db = tmp_path / "provision.db"
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    assert main([*argv, "--db", str(db)]) == 0
    captured = capsys.readouterr()
    blob = custody.read_host_file(tmp_path / "master.key")
    recovery = consoles[0].shown_key()
    assert not _leaks(captured.out + captured.err, blob, recovery)
    # Vault BACKLOG #8119 item 9: the custody directory this shell chose is named, with the
    # setting the service's own environment must agree on.
    err = " ".join(captured.err.split())
    assert f"The store key was written to {tmp_path / 'master.key'}." in err, err
    assert "MEFOR_SECRETS_DIRECTORY unset" in err, err
    settings = _settings(tmp_path).model_copy(update={"path": str(db)})
    assert asyncio.run(_genesis_store_id(settings, blob)) == blob.store_id.value
    # The store exists, so a second run mints nothing and asks no recovery key.
    assert main([*argv, "--db", str(db), "--service-account", "x"]) != 0
    assert len(consoles) == 1


# --- review round one: the wrap, an unauthenticated genesis, read-only, conversion, resolve -------


@host_file_platforms
async def test_the_new_store_keeps_the_recovery_wrap_the_recovery_key_opens(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path)
    console = _Console()
    blob = _mint(settings, console)
    await _create(settings, blob)
    store = await open_store(settings)
    try:
        row = await store._audit_genesis_row()  # type: ignore[attr-defined]
    finally:
        await store.close()
    label = parse_audit_genesis_store_id(row["detail"])
    assert label is not None and label.recovery_wrap is not None
    opened = unwrap_master_key(
        label.recovery_wrap, RecoveryKey.parse(console.shown_key()), blob.store_id
    )
    assert opened == blob.master_key


def test_a_genesis_recovery_wrap_is_held_to_its_shape() -> None:
    from messagefoundry.store import store as store_module

    sid = b"\x01" * 16
    wrap = b"\x02" * custody._WRAP_BYTES
    assert store_module._AUDIT_RECOVERY_WRAP_HEX.pattern == f"[0-9a-f]{{{2 * custody._WRAP_BYTES}}}"
    label = parse_audit_genesis_store_id(audit_genesis_detail("k", sid, wrap))
    assert label is not None and label.recovery_wrap == wrap and label.store_id == sid
    with pytest.raises(ValueError, match="65 bytes"):
        audit_genesis_detail("k", sid, wrap[:-1])
    with pytest.raises(ValueError, match="beside a store id"):
        audit_genesis_detail("k", b"", wrap)
    good = audit_genesis_detail("k", sid, wrap)
    for planted in (
        good.replace(wrap.hex(), "zz"),
        good.replace(f', "store_id": "{sid.hex()}"', ""),
    ):
        parsed = parse_audit_genesis_store_id(planted)
        assert parsed is not None and parsed.refused, planted


@host_file_platforms
async def test_a_genesis_record_the_blob_key_does_not_verify_is_refused(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    # The store's id under another key: the record names the id, and is not this key's.
    impostor = HostBlob(MasterKey.mint(), blob.store_id, (), blob.recovery_proved_at)
    with pytest.raises(StoreIdPinRefused, match="does not verify") as excinfo:
        await open_store(settings, custody=impostor)
    # A writable open's pin check refuses it before any write; a read-only one, as audit-verify
    # opens, refuses the row itself (added item 20).
    assert not isinstance(excinfo.value, StoreGenesisRecordRefused)
    with pytest.raises(StoreGenesisRecordRefused, match="does not verify"):
        await open_store(settings, custody=impostor, read_only=True)


@host_file_platforms
@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit_log SET actor = 'someone_else' WHERE seq = 1",
        "UPDATE audit_log SET action = 'renamed' WHERE seq = 1",
        'UPDATE audit_log SET detail = \'{"genesis": 1, "key_id": "k", "store_id": "zz"}\' '
        "WHERE seq = 1",
        "UPDATE audit_log SET detail = '{}' WHERE seq = 1",
        "UPDATE audit_log SET seq = 1000 WHERE seq = 1",
        # A writer who rewrites, or drops, the store id the record names: the record still names
        # a key the blob holds, and fails its MAC under it.
        "UPDATE audit_log SET detail = json_set(detail, '$.store_id', "
        "'00000000000000000000000000000000') WHERE seq = 1",
        "UPDATE audit_log SET detail = json_remove(detail, '$.store_id', '$.recovery_wrap') "
        "WHERE seq = 1",
        # The same, with the action renamed or a chained column of a type no engine writes, so no
        # MAC is computed as a genesis row's: the key the record names is still held.
        "UPDATE audit_log SET action = 'x', detail = json_set(detail, '$.store_id', "
        "'00000000000000000000000000000000') WHERE seq = 1",
        "UPDATE audit_log SET actor = X'00', detail = json_remove(detail, '$.store_id', "
        "'$.recovery_wrap') WHERE seq = 1",
    ],
    ids=[
        "altered-row",
        "renamed-action",
        "refused-record",
        "not-a-genesis-record",
        "no-row-at-seq-1",
        "rewritten-store-id",
        "dropped-store-id",
        "renamed-action-rewritten-store-id",
        "blob-actor-dropped-store-id",
    ],
)
def test_audit_verify_reads_a_tampered_genesis_record_as_a_broken_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tamper: str,
) -> None:
    # Vault BACKLOG #3411 added item 20: under the host key provider a tampered genesis record is
    # refused by the open's store id pin, and audit-verify exited 2 ("could not start") for it. The
    # row itself is the evidence, so it is a broken chain: exit 1 with a FAIL line.
    import asyncio
    import sqlite3

    from messagefoundry.__main__ import main

    settings = _settings(tmp_path)
    blob = _mint(settings)
    asyncio.run(_create(settings, blob))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text('[store]\nkey_provider = "host"\n')
    # The control: the same store, untampered, verifies.
    assert main(["audit-verify", "--db", settings.path, "--allow-empty"]) == 0
    capsys.readouterr()
    db = sqlite3.connect(settings.path)
    try:
        db.execute(tamper)
        db.commit()
    finally:
        db.close()
    assert main(["audit-verify", "--db", settings.path]) == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL: "), captured
    assert "genesis record" in captured.out, captured
    assert "were not checked" in captured.out, captured
    assert not _leaks(captured.out + captured.err, blob)


@host_file_platforms
async def test_the_pin_rereads_a_genesis_row_committed_after_the_first_read(
    tmp_path: Path,
) -> None:
    # Added item 20: a genesis row another process commits between the caller's read of row 1 and
    # the pin's rows read is judged as that row, never as "no genesis record" (a false exit 1 in
    # audit-verify). The first read is made to miss the row, which stands for that window.
    from messagefoundry.store import store as store_module

    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    store = await open_store(settings, read_only=True)
    try:
        real = store._audit_genesis_row  # type: ignore[attr-defined]
        row = await real()
        assert row is not None
        reads: list[int] = []

        async def _second_read_sees_it() -> object:
            reads.append(1)
            return await real()

        store._audit_genesis_row = _second_read_sees_it  # type: ignore[attr-defined]
        refusal, judged = await store_module._store_pin_refusal(
            store,  # type: ignore[arg-type]
            None,
            store_pin(blob),
            writable=False,
        )
    finally:
        await store.close()
    assert refusal is None
    assert judged is not None and judged["detail"] == row["detail"]
    assert reads == [1]  # read once more, after the rows read


@host_file_platforms
def test_audit_verify_still_cannot_start_on_a_store_made_without_a_store_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Added item 20's other side: a store made under another key provider, its rows unaltered, is
    # refused by the pin for the store id it does not name, and that stays "could not start".
    import asyncio

    from messagefoundry.__main__ import main

    settings = _settings(tmp_path)
    blob = _mint(settings)
    auto = settings.model_copy(
        update={"key_provider": "auto", "encryption_key": host_store_key(blob)}
    )
    (tmp_path / "master.key").rename(tmp_path / "aside.key")

    async def _made_under_auto() -> None:
        store = await open_store(auto, create=True)
        await store.close()

    asyncio.run(_made_under_auto())
    (tmp_path / "aside.key").rename(tmp_path / "master.key")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text('[store]\nkey_provider = "host"\n')
    assert main(["audit-verify", "--db", settings.path]) == 2
    captured = capsys.readouterr()
    assert captured.out == "", captured
    assert captured.err.startswith("error: ") and "names no store id" in captured.err, captured


def test_every_key_resolve_refuses_a_host_blob_beside_another_provider(tmp_path: Path) -> None:
    from messagefoundry.store.keyprovider import resolve_key_provider

    (tmp_path / "master.key").write_bytes(b"not read")
    settings = _settings(tmp_path, key_provider="env", encryption_key="x")
    with pytest.raises(HostCustodyRefused, match="master.key"):
        resolve_key_provider(settings)


@windows_only
def test_a_read_that_may_not_convert_leaves_a_handoff_beside_the_host_file(
    tmp_path: Path,
) -> None:
    blob = _proved_blob()
    custody.write_host_file(tmp_path / "master.key", blob)
    _handoff(tmp_path / "handoff.key", _proved_blob())  # another store's: refused if settled
    assert load_host_custody(_settings(tmp_path), enforcing=True, convert=False, environ={}) == blob
    assert (tmp_path / "handoff.key").exists()


@windows_only
def test_the_crash_rule_refuses_a_handoff_of_this_store_under_another_key(tmp_path: Path) -> None:
    blob = _proved_blob()
    custody.write_host_file(tmp_path / "master.key", blob)
    _handoff(tmp_path / "handoff.key", HostBlob(MasterKey.mint(), blob.store_id))
    with pytest.raises(HostCustodyRefused, match="another key"):
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    assert (tmp_path / "handoff.key").exists()


@windows_only
def test_a_conversion_whose_read_back_differs_removes_the_host_file_it_wrote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _handoff(tmp_path / "handoff.key", _proved_blob())
    calls: list[Path] = []

    def _read(path: Path) -> HostBlob:
        calls.append(path)
        if len(calls) == 1:  # the open's first look finds no host file
            raise FileNotFoundError(path)
        return _proved_blob()  # the read-back after the write opens to another blob

    monkeypatch.setattr(custody, "read_host_file", _read)
    with pytest.raises(HostCustodyRefused, match="does not open to the handoff"):
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    assert (tmp_path / "handoff.key").exists() and not (tmp_path / "master.key").exists()


def test_no_blob_is_reported_missing_before_the_account_is_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _refuse(**kw: object) -> None:
        raise AssertionError("the account was judged before the files were looked for")

    monkeypatch.setattr(custody_host, "non_local_account_reading", _refuse)
    with pytest.raises(HostCustodyMissing):
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})


# --- review round two -----------------------------------------------------------------------------


@windows_only
def test_a_shared_account_is_refused_before_the_mint_with_its_own_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(custody_host, "_engine_sid", lambda: "S-1-5-18")
    console = _Console()
    with pytest.raises(HostCustodyRefused, match="many services share") as excinfo:
        _mint(_settings(tmp_path), console)
    assert "domain" not in str(excinfo.value)
    assert console.shown == []


@host_file_platforms
async def test_an_empty_store_file_is_built_under_the_host_provider(tmp_path: Path) -> None:
    # The pin is checked once the schema is in place, so a file the open must still build opens.
    settings = _settings(tmp_path)
    (tmp_path / "store.db").write_bytes(b"")
    blob = _mint(settings)
    await _create(settings, blob)
    assert await _genesis_store_id(settings, blob) == blob.store_id.value


# --- held-PR repair round (PR 2804): unrepaired items 1, 2, 3, 9 and 10 ---------------------------


@host_file_platforms
async def test_a_chain_is_never_started_without_the_recovery_wrap(tmp_path: Path) -> None:
    # Item 1: a store whose minting create-open failed before its genesis record would otherwise be
    # started by the next open with no wrap, while the blob still says the recovery key is proved.
    settings = _settings(tmp_path)
    blob = _mint(settings)
    with pytest.raises(StoreIdPinRefused, match="recovery wrap"):
        await open_store(settings, create=True, custody=blob)  # no recovery_wrap
    with pytest.raises(StoreIdPinRefused, match="recovery wrap"):
        await open_store(settings)  # a later start, from the host file
    # A read-only open writes nothing, so it may read the empty chain.
    store = await open_store(settings, read_only=True)
    try:
        assert await store._audit_genesis_row() is None  # type: ignore[attr-defined]
    finally:
        await store.close()


async def test_a_store_with_data_and_an_empty_chain_is_not_absent(tmp_path: Path) -> None:
    # Item 2: provision-admin's server probe read an empty audit chain as no store at all.
    from messagefoundry.store.custody_host import store_holds_data

    settings = StoreSettings(path=str(tmp_path / "keyless.db"))
    store = await open_store(settings, create=True, keyless_chain_refusal=None)
    try:
        assert not await store_holds_data(store)
        await store.create_user(
            user_id="u1",
            username="operator",
            auth_provider="local",
            password_generated=False,
            audits=(),
        )
        assert await store_holds_data(store)
    finally:
        await store.close()


async def _keyless_store(path: Path) -> Store:
    return await open_store(StoreSettings(path=str(path)), create=True, keyless_chain_refusal=None)


async def test_a_connection_event_alone_makes_a_store_hold_data(tmp_path: Path) -> None:
    # PR 2804 hold (A): the probe counted messages, message events, audit rows and users only, so
    # a store with an empty chain and data in any other table read as absent.
    from messagefoundry.store.custody_host import store_holds_data

    store = await _keyless_store(tmp_path / "keyless.db")
    try:
        assert not await store_holds_data(store)
        await store.record_connection_event(
            connection="IB_TEST_ADT", transport="mllp", direction="inbound", kind="established"
        )
        assert await store_holds_data(store)
    finally:
        await store.close()


async def test_a_row_in_a_table_the_store_never_made_holds_data(tmp_path: Path) -> None:
    # PR 2804 hold (A): the tables are read from the database's own catalog, so a table this build
    # does not know of still counts, and a table added later cannot be missed by a hand-kept list.
    import sqlite3

    from messagefoundry.store.custody_host import store_holds_data

    path = tmp_path / "keyless.db"
    store = await _keyless_store(path)
    await store.close()
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE added_later (x INTEGER)")
        conn.execute("INSERT INTO added_later (x) VALUES (1)")
    conn.close()
    store = await open_store(StoreSettings(path=str(path)), keyless_chain_refusal=None)
    try:
        occupancy = await store.table_occupancy()
        assert occupancy["added_later"] is True
        assert await store_holds_data(store)
    finally:
        await store.close()


async def test_a_fresh_store_holds_only_the_bookkeeping_it_seeds(tmp_path: Path) -> None:
    # The negative arm of the census: every table but the named bookkeeping is empty on a store
    # nothing has used, so the exclusion list is what keeps a fresh store absent.
    from messagefoundry.store.custody_host import SCHEMA_BOOKKEEPING_TABLES

    store = await _keyless_store(tmp_path / "keyless.db")
    try:
        occupancy = await store.table_occupancy()
    finally:
        await store.close()
    assert {"messages", "message_events", "audit_log", "users", "connection_event"} <= set(
        occupancy
    )
    assert {name for name, held in occupancy.items() if held} <= SCHEMA_BOOKKEEPING_TABLES


def test_every_row_a_schema_build_seeds_is_named_bookkeeping() -> None:
    # A VALUES seed added to any backend's schema batch would make every fresh server store read
    # as holding data, and refuse every mint, so each seeded table must be bookkeeping or have its
    # seed filtered by the census. The control is that the pattern finds the one seed every backend
    # has. It reads only `INSERT ... (cols) VALUES` in the batch, not a seed written elsewhere.
    from messagefoundry.store import postgres, sqlserver
    from messagefoundry.store import store as sqlite_store
    from messagefoundry.store.base import SCHEMA_SEED_FILTERS
    from messagefoundry.store.custody_host import SCHEMA_BOOKKEEPING_TABLES

    seed = re.compile(r"\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+(\w+)\s*\([^)]*\)\s*VALUES\b", re.I)
    for ddl in (postgres._SCHEMA, sqlserver._SCHEMA, [sqlite_store._SCHEMA]):
        seeded = {table for statement in ddl for table in seed.findall(statement)}
        assert "global_session_epoch" in seeded
        assert seeded <= SCHEMA_BOOKKEEPING_TABLES | set(SCHEMA_SEED_FILTERS)


def _seeded(path: Path, *statements: str) -> None:
    """Run ``statements`` on the SQLite file at ``path`` directly, outside the store."""
    import sqlite3

    conn = sqlite3.connect(path)
    try:
        with conn:
            for statement in statements:
                conn.execute(statement)
    finally:
        conn.close()


async def _holds_data(path: Path) -> bool:
    from messagefoundry.store.custody_host import store_holds_data

    store = await open_store(StoreSettings(path=str(path)), keyless_chain_refusal=None)
    try:
        return await store_holds_data(store)
    finally:
        await store.close()


async def test_a_virtual_table_whose_module_is_not_loaded_is_skipped(tmp_path: Path) -> None:
    # PR 2804 hold, finding 13: probing a virtual table raised "no such module". A virtual table
    # and its shadow tables belong to a module, not to the store, so the census skips them.
    path = tmp_path / "keyless.db"
    await (await _keyless_store(path)).close()
    _seeded(
        path,
        "PRAGMA writable_schema = ON",
        "INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql) VALUES"
        " ('table', 'vt', 'vt', 0, 'CREATE VIRTUAL TABLE vt USING no_such_module(x)')",
    )
    assert not await _holds_data(path)


async def test_an_exact_case_lookalike_of_a_bookkeeping_table_holds_data(tmp_path: Path) -> None:
    # PR 2804 hold, finding 4: names were compared casefolded, so U+017F (long s), which casefolds
    # to "s", made this table read as schema_meta and its row as bookkeeping.
    path = tmp_path / "keyless.db"
    await (await _keyless_store(path)).close()
    _seeded(
        path,
        'CREATE TABLE "\u017fchema_meta" (x INTEGER)',
        'INSERT INTO "\u017fchema_meta" (x) VALUES (1)',
    )
    assert await _holds_data(path)


async def test_a_census_whose_core_table_differs_in_case_holds_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # PR 2804 hold, finding 4: "USERS" is not the store's users table on a case-sensitive server,
    # so a census that lists only it did not see the store's own.
    from messagefoundry.store.custody_host import store_holds_data

    store = await _keyless_store(tmp_path / "keyless.db")
    try:

        async def _lookalike() -> dict[str, bool]:
            return {"messages": False, "message_events": False, "audit_log": False, "USERS": False}

        monkeypatch.setattr(store, "table_occupancy", _lookalike)
        assert await store_holds_data(store)
    finally:
        monkeypatch.undo()
        await store.close()


async def test_a_raised_session_epoch_holds_data(tmp_path: Path) -> None:
    # PR 2804 hold, finding 8: global_session_epoch was excluded whatever it held. Its seed row (id
    # 1, epoch 0) is not data; an epoch a revoke-all raised is.
    path = tmp_path / "keyless.db"
    await (await _keyless_store(path)).close()
    assert not await _holds_data(path)
    _seeded(path, "UPDATE global_session_epoch SET epoch = 1 WHERE id = 1")
    assert await _holds_data(path)


@host_file_platforms
async def test_a_mint_that_failed_before_its_genesis_record_can_run_again(tmp_path: Path) -> None:
    # PR 2804 hold, finding 2: a server mint whose create-open committed the salt, the counter and
    # the markers, then failed before the genesis record, with its key file removed. Those tables
    # hold no operator data, so the probe reads the store as absent and a fresh mint takes it.
    from messagefoundry.store.custody_host import store_holds_data

    settings = _settings(tmp_path)
    await _failed_mint_leftovers(Path(settings.path), tmp_path)
    throwaway = HostBlob(MasterKey.mint(), StoreId.mint())
    probe = await open_store(settings, read_only=True, custody=throwaway)
    try:
        occupancy = await probe.table_occupancy()
        assert occupancy["store_salt"] and occupancy["keyed_surface"]
        assert not occupancy["audit_log"]
        assert not await store_holds_data(probe)
    finally:
        await probe.close()
    blob = _mint(settings)
    await _create(settings, blob)
    assert await _genesis_store_id(settings, blob) == blob.store_id.value


async def test_a_census_that_cannot_see_the_store_tables_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fail closed: a catalog read that misses the store's own tables (a schema the connection does
    # not resolve to, a permission that hides them) holds data, and a query error is never empty.
    import sqlite3

    from messagefoundry.store.custody_host import store_holds_data

    store = await _keyless_store(tmp_path / "keyless.db")
    try:
        seen = dict(await store.table_occupancy())
        assert not await store_holds_data(store)  # the control: the real census reads absent

        async def _blind() -> dict[str, bool]:
            return {}

        async def _partial() -> dict[str, bool]:
            return {name: held for name, held in seen.items() if name != "users"}

        async def _broken() -> dict[str, bool]:
            raise sqlite3.OperationalError("no such table: stand-in")

        for census in (_blind, _partial):
            monkeypatch.setattr(store, "table_occupancy", census)
            assert await store_holds_data(store)
        monkeypatch.setattr(store, "table_occupancy", _broken)
        with pytest.raises(sqlite3.OperationalError):
            await store_holds_data(store)
    finally:
        monkeypatch.undo()
        await store.close()


async def _failed_mint_leftovers(path: Path, tmp_path: Path) -> None:
    """A keyless store at ``path`` holding the salt, counter and markers a keyed open commits
    before its genesis record, copied from a keyed store made beside it."""
    await (await _keyless_store(path)).close()
    keyed = tmp_path / "keyed.db"
    store = await open_store(
        StoreSettings(path=str(keyed), encryption_key=base64.b64encode(os.urandom(32)).decode()),
        create=True,
    )
    await store.close()
    _seeded(
        path,
        f"ATTACH DATABASE '{keyed}' AS keyed",
        "INSERT INTO store_salt SELECT * FROM keyed.store_salt",
        "INSERT INTO cipher_meta SELECT * FROM keyed.cipher_meta",
        "INSERT INTO keyed_surface SELECT * FROM keyed.keyed_surface",
    )


@pytest.mark.parametrize(
    ("census", "refusal"),
    [
        ("connection event", "the store already holds data"),
        ("incomplete", "does not hold the view definition permission"),
        ("unreadable", "could not be read (OperationalError)"),
        ("unreachable", "could not be read (ConnectionRefusedError)"),
    ],
)
def test_provision_admin_refuses_a_mint_over_a_server_store_it_cannot_show_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    census: str,
    refusal: str,
) -> None:
    # PR 2804 hold (A), end to end: the server probe opens a store with an empty chain whose only
    # data is a connection event, or whose census cannot be shown complete, and the mint is refused
    # before any prompt or key file, with a text that names the cause.
    import asyncio

    from messagefoundry.__main__ import main
    from messagefoundry.store import base

    held = tmp_path / "held.db"

    async def _seed() -> None:
        store = await _keyless_store(held)
        try:
            if census == "connection event":
                await store.record_connection_event(
                    connection="IB_TEST_ADT",
                    transport="mllp",
                    direction="inbound",
                    kind="established",
                )
        finally:
            await store.close()

    asyncio.run(_seed())
    real_open = base.open_store
    probes: list[bool] = []

    async def _incomplete() -> dict[str, bool]:
        raise base.TableCensusIncomplete(
            "this login does not hold the view definition permission on schema 'app' (stand-in)"
        )

    # A driver's text can quote a cell value, so the refusal names the class and never this text.
    driver_text = "permission denied for table stand_in"

    async def _unreadable() -> dict[str, bool]:
        import sqlite3

        raise sqlite3.OperationalError(driver_text)

    async def _unreachable() -> dict[str, bool]:
        raise ConnectionRefusedError(driver_text)

    async def _open(settings: StoreSettings, **kwargs: object) -> Store:
        if kwargs.get("custody") is not None:  # the server probe, under its throwaway blob
            probes.append(bool(kwargs.get("read_only")))
            store = await real_open(
                StoreSettings(path=str(held)), read_only=True, keyless_chain_refusal=None
            )
            if census == "incomplete":
                monkeypatch.setattr(store, "table_occupancy", _incomplete)
            elif census == "unreadable":
                monkeypatch.setattr(store, "table_occupancy", _unreadable)
            elif census == "unreachable":
                monkeypatch.setattr(store, "table_occupancy", _unreachable)
            return store
        raise HostCustodyMissing("no host blob and no handoff here (stand-in)")

    monkeypatch.setattr(base, "open_store", _open)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "postgres"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
    )
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        # provision-admin refuses a secrets directory others can read before it reaches the census.
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    # No terminal: a mint that went ahead would stop at the terminal check, not this refusal.
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: False))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    assert main(argv) != 0
    err = capsys.readouterr().err
    assert probes == [True], err  # the server probe ran, under a read-only open
    assert refusal in err and "Traceback" not in err
    if census == "connection event":
        # PR 2804 fifth hold: the census just proved rows, so the text says so, and the way on
        # leaves the store in place.
        assert "the store already holds data" in err and not _advises_changing(err), err
        assert "cannot tell whether the store holds anything" not in err, err
        flat = " ".join(err.split())
        assert "run with the custody directory that holds the store's host blob" in flat, err
        # A server backend: the other secret files are carried over, and the external schema is
        # provisioned first.
        assert (
            "new, empty" not in flat and "When a refusal names master.key or handoff.key" in flat
        ), err
        assert "a new database, whose schema a DDL-capable login provisions first" in flat, err
    assert driver_text not in err
    assert list(secrets.iterdir()) == []  # no host blob, no handoff


async def _sqlserver_occupancy(
    monkeypatch: pytest.MonkeyPatch, anchor: dict[str, object] | None
) -> tuple[dict[str, bool], list[str]]:
    """``SqlServerStore.table_occupancy`` over a stand-in fetch, with no server: the anchor query
    answers ``anchor``, the catalog lists ``messages``, and every probe finds no row. Returns the
    census and each SQL text it sent."""
    from messagefoundry.store.sqlserver import SqlServerStore

    store = object.__new__(SqlServerStore)
    asked: list[str] = []

    async def _fetchall(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        asked.append(sql)
        if "HAS_PERMS_BY_NAME" in sql:
            return [] if anchor is None else [dict(anchor)]
        if "sys.tables" in sql:
            return [{"t": "messages"}]
        return []

    monkeypatch.setattr(store, "_fetchall", _fetchall)
    return await store.table_occupancy(), asked


async def test_the_sqlserver_census_reads_a_schema_this_login_may_view(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The control for the two refusals below: view definition alone, with no schema select.
    occupancy, asked = await _sqlserver_occupancy(monkeypatch, {"s": "app", "vd": 1, "sel": 0})
    assert occupancy == {"messages": False}
    assert "N'VIEW DEFINITION'" in asked[0]
    assert any("FROM [app].[messages]" in sql for sql in asked)


async def test_the_sqlserver_census_refuses_when_the_server_does_not_answer_the_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 2804 N4, the NULL arm. The text is matched: with the arm gone the grant arm still
    # refuses, but naming a grant the login may hold.
    from messagefoundry.store.base import TableCensusIncomplete

    with pytest.raises(TableCensusIncomplete, match="did not answer"):
        await _sqlserver_occupancy(monkeypatch, {"s": "app", "vd": None, "sel": 1})


@pytest.mark.parametrize("schema_select", [0, 1])
async def test_the_sqlserver_census_refuses_without_view_definition_on_the_schema(
    monkeypatch: pytest.MonkeyPatch, schema_select: int
) -> None:
    # PR 2804 N4, the grant arm, and hold 3: select (db_datareader grants it on the database) does
    # not stand in for view definition, since a table-level DENY of select hides a table from
    # sys.tables under select alone.
    from messagefoundry.store.base import TableCensusIncomplete

    with pytest.raises(TableCensusIncomplete, match="does not hold the view definition permission"):
        await _sqlserver_occupancy(monkeypatch, {"s": "app", "vd": 0, "sel": schema_select})


_CHANGING = re.compile(
    r"\.aside|\bput (?:it |them )?back\b|\brm\b|\boverwritten\b"
    r"|\b(?:mov|renam|remov|delet|overwrit|replac|eras|wip)(?:e|es|ed|ing)\b"
    r"|\b(?:drop|unlink)(?:s|ped|ping|ed|ing)?\b|\bmv\b"
    r"|\b(?:removal|deletion|replacement|discard|purge|truncat|relocat)\w*",
    re.IGNORECASE,
)


async def _keyless_closed(path: Path) -> None:
    await (await _keyless_store(path)).close()


async def _never_started_pin_text(directory: Path) -> str:
    """What a pinned writable open says over a chain never started: the pin refusal's text."""
    from messagefoundry.store.store import StoreChainNeverStarted

    settings = _settings(directory)
    await _keyless_closed(Path(settings.path))
    blob = _mint(settings)
    with pytest.raises(StoreChainNeverStarted) as refused:
        await open_store(settings, custody=blob)
    return str(refused.value)


#: Phrases the guard takes out of every text first: one reports what failed, and the others forbid
#: a change (the kept-key warning's "Keep both, and do not delete either", and the key-file
#: refusals' "and delete nothing").
_NOT_CHANGING_WHAT_EXISTS = ("could not be removed", "do not delete either", "and delete nothing")

#: foreign_custody_refusal's own remedy, which changes settings only. Allowed for that text alone.
_KEY_SETTINGS_OUT = "remove every other store key setting"


def _advises_changing(text: str, *, allowed: tuple[str, ...] = ()) -> bool:
    """Whether ``text`` advises moving, renaming, removing, deleting or overwriting something
    (PR 2804 fifth hold), passive forms included. The phrases in ``_NOT_CHANGING_WHAT_EXISTS``,
    and a caller's own provably safe step in ``allowed``, are taken out first."""
    for phrase in (*_NOT_CHANGING_WHAT_EXISTS, *allowed):
        text = text.replace(phrase, "")
    return _CHANGING.search(text) is not None


def test_the_keep_the_key_step_names_the_variable_the_engine_reads(tmp_path: Path) -> None:
    # The step writes the variable's name as a literal (CodeQL alert 315), so pin it to the
    # constant the engine reads.
    from messagefoundry.engine_secrets import CUSTODY_DIRECTORY_VARIABLE

    step = custody_host.keep_the_key_step(_settings(tmp_path), new_store=True)
    assert f"named by {CUSTODY_DIRECTORY_VARIABLE} here" in step


@pytest.mark.parametrize("backend", [StoreBackend.SQLITE, StoreBackend.POSTGRES])
def test_the_fallback_step_fits_the_backend_and_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: StoreBackend
) -> None:
    # PR 2804 sixth hold, item 2: no backend is told to empty its secrets directory, a server
    # backend under external schema management is told to provision the schema first, the
    # command keeps --service-account, a Windows run is told about it, and the recovery key is
    # paired with its key file.
    settings = _settings(tmp_path).model_copy(update={"backend": backend})
    step = custody_host.keep_the_key_step(
        settings, new_store=True, service_account="NT SERVICE\\MessageFoundry"
    )
    assert "empty directory" not in step and "new, empty" not in step
    assert "When a refusal names master.key or handoff.key" in step, step
    # Quoted, since a service account name can hold a space.
    command = (
        "run `messagefoundry provision-admin` again to mint this store's key in the new custody "
        'directory, with every argument it was given, --service-account "NT SERVICE'
        '\\MessageFoundry" among them'
    )
    assert command in step, step
    assert "writable by the service" not in step, step
    assert "The new store starts empty" in step, step
    assert "MEFOR_SECRETS_DIRECTORY" not in step, step
    assert "recovery key shown when an existing key file was minted goes with that file" in step
    schema = "whose schema a DDL-capable login provisions first"
    assert (schema in step) is (backend is StoreBackend.POSTGRES), step
    assert ("a new database" in step) is (backend is StoreBackend.POSTGRES), step
    monkeypatch.setattr(sys, "platform", "win32")
    # A custody directory of its own is in use, so the store location may stay.
    own = {"MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "custody")}
    windows = custody_host.keep_the_key_step(settings, new_store=False, environ=own)
    assert "add --service-account with that account" in windows, windows
    assert "Point [store]" not in windows, windows
    auto = custody_host.keep_the_key_step(
        settings.model_copy(update={"key_provider": "auto"}), new_store=False, environ=own
    )
    assert "provision-admin" not in auto and "run the command again" in auto, auto
    # No key is minted there, so no new key or recovery key is spoken of.
    assert "recovery key" not in auto and "new key" not in auto, auto


@pytest.mark.parametrize(
    "backend", [StoreBackend.SQLITE, StoreBackend.POSTGRES, StoreBackend.SQLSERVER]
)
@pytest.mark.parametrize("new_store", [True, False])
@pytest.mark.parametrize("service_account", [None, "NT SERVICE\\MessageFoundry"])
def test_the_fallback_re_run_never_points_back_at_the_old_store(
    tmp_path: Path, backend: StoreBackend, new_store: bool, service_account: str | None
) -> None:
    # PR 2804 seventh hold, finding 1: --db overrides [store].path, so "the same arguments" would
    # point a new store's re-run, and its service, back at the old store. A new SQLite store's --db
    # names the new path, on the re-run and wherever the service passes one (eighth hold:
    # install-service.ps1 always does, and a supervise does when started with --db, BACKLOG
    # #5817); a server store is named by
    # [store].server/database, here and for the service. With the store kept, the re-run keeps
    # every argument, --db and --service-config among them.
    settings = _settings(tmp_path).model_copy(update={"backend": backend})
    own = {"MEFOR_CUSTODY_DIRECTORY": str(tmp_path / "custody")}
    step = custody_host.keep_the_key_step(
        settings, new_store=new_store, service_account=service_account, environ=own
    )
    assert "same arguments" not in step, step
    command = (
        "run `messagefoundry provision-admin` again to mint this store's key in the new custody "
        "directory, with every argument it was given"
    )
    if service_account is not None:
        command += f', --service-account "{service_account}" among them'
    sqlite_path = (
        ", but with --db, which overrides [store].path, naming that new SQLite path by its "
        "absolute path, here and wherever the service passes --db, at least -DbPath when the "
        "service is reinstalled with install-service.ps1 on Windows, now and on every later "
        "reinstall, repeating its other install parameters but leaving out -EngineWheel and each "
        "parameter that goes only with it, at least -EngineWheelSha256, -RequirementsLock, "
        "-RequirementsLockSha256, -BasePython and -Wheelhouse, as for any re-run over the install root it "
        "built (`messagefoundry service install` cannot pass -DbPath, so never reinstall with "
        "it), and supervise --db wherever a supervise command line passes one (without one, "
        "supervise takes [store].path, as serve does)"
    )
    database = (
        ", once [store] names that new database, here and for the service (--db sets only "
        "[store].path, which does not name a server store)"
    )
    server = backend is not StoreBackend.SQLITE
    # PR 2804 eighth hold: install-service.ps1 always passes --db, and a supervise started with
    # one passes it on (BACKLOG #5817), so it is named, not left out, and the service's own
    # commands are named concretely.
    assert "leave it out" not in step and "take it off" not in step, step
    named = "--db, which overrides [store].path, naming that new SQLite path" in step
    assert named is (new_store and not server), step
    for service_command in ("-DbPath when the service is reinstalled", "supervise --db"):
        assert (service_command in step) is (new_store and not server), step
    assert (command + sqlite_path in step) is (new_store and not server), step
    assert (command + database in step) is (new_store and server), step
    assert command in step, step
    assert ("--db" in step) is new_store, step


def test_the_service_commands_the_fallback_names_exist() -> None:
    # PR 2804 eighth hold: the step names install-service.ps1's -DbPath and supervise's --db. Tie
    # both names to the real interfaces.
    from messagefoundry.__main__ import _build_parser

    script = Path(__file__).resolve().parents[1] / "scripts" / "service" / "install-service.ps1"
    source = script.read_text(encoding="utf-8")
    assert "[string]$DbPath" in source and "[string]$EngineWheel" in source
    # The installer passes --db whether or not -DbPath is given: it defaults the path, then
    # writes it.
    assert 'if (-not $DbPath) { $DbPath = Join-Path $DataDir "messagefoundry.db" }' in source
    assert "serve --config $(Format-QuotedPath $Config) --db $(Format-QuotedPath $DbPath)" in source
    parser, _ = _build_parser()
    supervise = parser.parse_args(["supervise", "--config", "c", "--db", "new.db"])
    assert supervise.db == "new.db"
    # supervise forwards a given --db to the one engine shard SQLite allows, bare. Without one it
    # takes [store].path (BACKLOG #5817), so the step names only a supervise that passes one.
    assert parser.parse_args(["supervise", "--config", "c"]).db is None
    from messagefoundry.pipeline.supervisor import build_shard_specs

    (spec,) = build_shard_specs(["a"], config="c", db_base=supervise.db, base_port=8765)
    argv = list(spec.argv)
    assert "--db=new.db" in argv, argv  # one token (BACKLOG #5817)
    step = custody_host.keep_the_key_step(
        StoreSettings(key_provider="host", cipher_provider="aesgcm"), new_store=True
    )
    assert "-DbPath" in step and "supervise --db" in step, step
    assert "(without one, supervise takes [store].path, as serve does)" in step, step
    assert "as messagefoundry.db" not in step, step


def test_the_advised_reinstall_is_one_the_installer_accepts() -> None:
    # PR 2804 ninth hold: install-service.ps1 throws when a build input other than -EngineWheel is
    # given without it, so the reinstall the step advises must leave every one of them out. Read the
    # guard's own condition, so a new input that guard refuses turns this red. PowerShell keywords
    # and operators are case-insensitive, so the match is too.
    import inspect

    from messagefoundry.__main__ import _build_parser
    from messagefoundry.service import _install_params, install_service

    script = Path(__file__).resolve().parents[1] / "scripts" / "service" / "install-service.ps1"
    source = script.read_text(encoding="utf-8")
    guards = [
        found
        for found in re.finditer(
            r"\}\s*elseif\s*\(((?:\$\w+)(?:\s+-or\s+\$\w+)*)\)\s*\{\s*throw \(\"([^\"]*)\"",
            source,
            re.IGNORECASE,
        )
        # The message is split across two literals, so match the part the first one holds.
        if "go only" in found.group(2)
    ]
    assert len(guards) == 1, "install-service.ps1's companion guard moved or was split"
    (guard,) = guards
    companions = re.findall(r"\$(\w+)", guard.group(1))
    assert {"RequirementsLock", "BasePython"} <= set(companions), companions
    step = custody_host.keep_the_key_step(
        StoreSettings(key_provider="host", cipher_provider="aesgcm"), new_store=True
    )
    # What the reinstall advice leaves out: after "but leaving", before the rule it cites.
    left_out = step[step.index("but leaving") : step.index("as for any re-run")]
    for name in ("EngineWheel", *companions):
        assert re.search(rf"-{name}\b", left_out), (name, left_out)
    # messagefoundry service install takes no store path: neither the CLI nor the installer launch
    # has one, so it passes only -Environment, -Config and, when given, -ServiceConfig.
    for takes in (_install_params, install_service):
        named = set(inspect.signature(takes).parameters)
        assert not {n for n in named if "db" in n or "store" in n}, named
    params = _install_params("i.ps1", "prod", config=r"C:\cfg", service_config=r"C:\cfg\s.toml")
    assert "-DbPath" not in params, params
    parser, _ = _build_parser()
    # Positive control: the same command line parses without --db, so --db is what is refused.
    assert parser.parse_args(["service", "install", "--env", "prod"]).action == "install"
    with pytest.raises(SystemExit):
        parser.parse_args(["service", "install", "--env", "prod", "--db", "x.db"])
    never = "(`messagefoundry service install` cannot pass -DbPath, so never reinstall with it)"
    assert never in step, step


@host_file_platforms
def test_no_keep_the_key_text_advises_changing_what_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 fifth hold, the proof: the texts the one helper's callers emit advise changing
    # nothing that exists. The positive control is the fourth hold's own text. Rendered here are
    # at least the existing-store refusal, the pin refusal, the never-started refusal,
    # foreign_custody_refusal, mint_target's refusal and the three failed-mint warnings. Not here: the
    # crash rule's handoff refusal, which its own Windows-only test checks, and the pin refusal's
    # race backstop in _load_audit_chain, which prints the same _PIN_NEEDS_THE_WRAP text.
    import asyncio

    from messagefoundry import __main__ as cli
    from messagefoundry.store.store import StoreIdPinRefusedBeforeWrite

    old = (
        "The engine cannot tell whose key is in master.key, and it may be another store's only "
        "key, so keep it. If no other store uses it, move the store file store.db to "
        "store.db.aside, and move master.key to master.key.aside"
    )
    assert _advises_changing(old) and _advises_changing("Remove it before running again")
    for advice in (
        "put back the host blob it was made with",
        "the key file must be deleted first",
        "replace the host blob",
        "drop the database",
        "moving the store aside",
        "removing the key file",
        "the key file needs removal first",
        "discard the old store",
    ):
        assert _advises_changing(advice), advice
    assert not _advises_changing("the key file could not be removed (Access is denied).")
    # The existing-store refusal: a SQLite store here with no key for it.
    existing = tmp_path / "existing"
    existing.mkdir()
    asyncio.run(_keyless_closed(existing / "store.db"))
    assert _run_provision_admin(existing, monkeypatch, existing / "store.db") == 2
    refused = capsys.readouterr().err
    assert "the store already exists" in refused, refused
    texts = [refused]
    pinned = tmp_path / "pinned"
    pinned.mkdir()
    texts.append(asyncio.run(_never_started_pin_text(pinned)))
    settings = _settings(tmp_path)
    (tmp_path / custody_host.HOST_FILE_NAME).write_bytes(b"not read")
    foreign = custody_host.foreign_custody_refusal(
        settings.model_copy(update={"key_provider": "auto", "encryption_key_file": "k.bin"}),
        environ={},
    )
    assert foreign is not None
    texts += [cli._never_started_refusal(settings, None), foreign]
    with pytest.raises(FileExistsError) as exists:
        custody_host.mint_target(settings, service_account=None, enforcing=False, environ={})
    texts.append(str(exists.value))
    server = StoreSettings().model_copy(
        update={"backend": StoreBackend.POSTGRES, "key_provider": "host"}
    )
    kept = tmp_path / "kept.key"
    kept.write_bytes(b"k")
    cli._discard_minted_custody(kept, server, StoreIdPinRefused("after the salt bind"))

    def _held(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Access is denied")

    kept_text = capsys.readouterr().err
    texts.append(kept_text)
    with monkeypatch.context() as patched:
        patched.setattr(Path, "unlink", _held)
        cli._discard_minted_custody(kept, server, StoreIdPinRefusedBeforeWrite("before"))
    held = capsys.readouterr().err
    assert "could not be removed" in held, held
    # PR 2804 sixth hold: this run minted that key and nothing was written under it. The
    # eleventh hold: so the text says how to remove it, the one change it may advise.
    assert "This run minted it and nothing was written under it" in held, held
    assert held.count(cli._REMOVE_THE_VOID_KEY) == 1, held
    assert "cannot tell whose key" not in held, held
    texts.append(held)
    # PR 2804 thirteenth hold: under --service-account the kept handoff says to keep it and
    # the handoff's way on, and advises moving or removing nothing.
    account = "NT SERVICE\\MessageFoundry"
    cli._discard_minted_custody(kept, server, RuntimeError("stand-in"), service_account=account)
    handed = capsys.readouterr().err
    assert kept.exists() and "Keep both, and do not delete either" in handed, handed
    texts.append(handed)
    assert all(text.count("WARNING:") == 1 for text in texts[-3:]), texts[-3:]
    # Every text names its own way on, in the order rendered above. The existing-store text
    # names provision-admin through the missing-key text it quotes, so its marker is the fallback.
    fallback = "To go on without it"
    markers = [
        (fallback, "run with the custody directory that holds the store's host blob"),
        ("which names the way on",),
        (fallback,),
        ("set [store].key_provider = 'host'", "where it is, and delete nothing", "docs/SERVICE.md"),
        (fallback, "leaves it in place"),
        ("Run the command again with that file in place",),
        (fallback, "This run minted it and nothing was written under it"),
        (fallback, "cannot provision the Administrator from a handoff"),
    ]
    # One marker tuple per text this test means to scan, so an empty or short scan fails here
    # rather than passing the absence check below on nothing.
    assert len(texts) >= len(markers), texts
    offending = [
        text
        for text in texts
        if _advises_changing(
            text,
            allowed=(
                (_KEY_SETTINGS_OUT,)
                if text is foreign
                else (cli._REMOVE_THE_VOID_KEY,)
                if text is held
                else ()
            ),
        )
    ]
    assert not offending, offending
    assert len(markers) == len(texts)
    for text, needed in zip(texts, markers, strict=True):
        flat = " ".join(text.split())
        assert all(marker in flat for marker in needed), (needed, text)


async def _failed_create(
    settings: StoreSettings, blob: HostBlob, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The create a mint makes, under ``blob``'s own key, stopped once its salt, invocation counter
    and markers are committed and before its genesis record: what a failed mint leaves."""
    from messagefoundry.store import store as store_module

    async def _stopped(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("stopped before the genesis record (stand-in)")

    with monkeypatch.context() as patched:
        patched.setattr(store_module, "load_audit_chain", _stopped)
        with pytest.raises(RuntimeError, match="stand-in"):
            await _create(settings, blob)


def _run_provision_admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store_path: Path) -> int:
    """provision-admin against the SQLite store at ``store_path`` under the host key provider, with
    no terminal: its exit code. Read stderr from ``capsys``."""
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text('[store]\nkey_provider = "host"\n')
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: False))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    return main([*argv, "--db", str(store_path)])


@host_file_platforms
@pytest.mark.parametrize("shape", ["failed mint", "foreign key", "holds data", "never keyed"])
def test_a_rerun_over_a_chain_never_started_keeps_the_key_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    shape: str,
) -> None:
    # PR 2804 hold 2 and fourth hold, items 1 and 3: a mint that failed before its genesis record
    # keeps its key file, and the re-run never names it for removal. The engine cannot tell its own
    # failed mint (leftovers under the minted blob's key) from a blob another store owns (leftovers
    # under a foreign key, or none), so every shape keeps the key and names the one way on.
    import asyncio

    settings = _settings(tmp_path)
    store_path = Path(settings.path)

    async def _unstarted() -> None:
        # Made before the key: a keyless open refuses a directory that holds a host blob.
        store = await _keyless_store(store_path)
        try:
            if shape == "holds data":
                await store.record_connection_event(
                    connection="IB_TEST_ADT",
                    transport="mllp",
                    direction="inbound",
                    kind="established",
                )
        finally:
            await store.close()
        if shape != "never keyed":
            await _failed_mint_leftovers(store_path, tmp_path)  # under an unrelated key

    if shape != "failed mint":
        asyncio.run(_unstarted())
    blob = _mint(settings)
    if shape == "failed mint":
        asyncio.run(_failed_create(settings, blob, monkeypatch))
    kept = tmp_path / custody_host.HOST_FILE_NAME
    assert kept.exists()
    code = _run_provision_admin(tmp_path, monkeypatch, store_path)
    assert code == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert kept.exists()
    # PR 2804 fifth hold: the one way on, which creates only new things.
    assert not _advises_changing(err), err
    step = custody_host.keep_the_key_step(settings, new_store=True)
    assert " ".join(step.split()) in " ".join(err.split()), err
    assert "leaves it and the store in place" in err, err


@host_file_platforms
def test_a_shared_secrets_directory_never_names_another_stores_key_for_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 fourth hold: store A is live under the key in a shared secrets directory, and store B
    # beside it was never started. provision-admin for B opens with A's key and must keep it.
    import asyncio

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        secrets.chmod(0o700)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    b_path = tmp_path / "b" / "store.db"

    async def _b() -> None:
        await (await _keyless_store(b_path)).close()

    asyncio.run(_b())  # before the key exists: a keyless open refuses a directory holding one
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    a_settings = _settings(tmp_path / "a")
    blob = _mint(a_settings)
    asyncio.run(_create(a_settings, blob))
    kept = secrets / custody_host.HOST_FILE_NAME
    code = _run_provision_admin(tmp_path, monkeypatch, b_path)
    assert code == 2
    err = capsys.readouterr().err
    assert not _advises_changing(err) and "leaves it and the store in place" in err, err
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in " ".join(err.split()), err
    assert kept.exists()
    # B's pre-check was refused before its first write, so nothing was bound under A's key.
    import sqlite3

    with sqlite3.connect(b_path) as db:
        assert db.execute("SELECT COUNT(*) FROM store_salt").fetchone() == (0,)

    async def _a_still_opens() -> None:
        await (await open_store(a_settings)).close()

    asyncio.run(_a_still_opens())


@host_file_platforms
@pytest.mark.parametrize("kept_in", ["beside the store", "the secrets directory"])
def test_the_way_on_a_never_started_refusal_names_lets_the_mint_go_ahead(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kept_in: str,
) -> None:
    # PR 2804 fifth hold, item 4, and PR 3168's hold, items 1 and 9: follow the refusal's way on as
    # it reads, wherever the key file it leaves in place sits, and the re-run mints this store's
    # key in the new custody directory MEFOR_CUSTODY_DIRECTORY names, through mint_target, and
    # provisions it. With that variable set, a key file in the secrets directory or beside the
    # store refuses a mint (_left_outside_the_custody_directory), so the way on must name new ones
    # too. The key file and the store left in place are untouched.
    import asyncio

    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main

    store_dir = tmp_path / "old"
    store_dir.mkdir()
    settings = _settings(store_dir)
    store_path = Path(settings.path)

    async def _unstarted() -> None:
        await (await _keyless_store(store_path)).close()

    asyncio.run(_unstarted())
    if kept_in == "beside the store":
        kept_dir = store_dir
    else:
        kept_dir = _own_custody_directory(tmp_path / "secrets")
        monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(kept_dir))
    _mint(settings)
    kept = kept_dir / custody_host.HOST_FILE_NAME
    assert kept.exists()
    assert _run_provision_admin(tmp_path, monkeypatch, store_path) == 2
    err = " ".join(capsys.readouterr().err.split())
    assert "named by MEFOR_CUSTODY_DIRECTORY here" in err, err
    assert "a new SQLite path in a directory with no master.key" in err, err
    new_secrets = "a new secrets directory, named by MEFOR_SECRETS_DIRECTORY"
    assert (new_secrets in err) is (kept_in == "the secrets directory"), err
    left = {path: path.read_bytes() for path in (kept, store_path)}
    custody = _own_custody_directory(tmp_path / "custody")
    monkeypatch.setenv("MEFOR_CUSTODY_DIRECTORY", str(custody))
    if kept_in == "the secrets directory":
        monkeypatch.setenv(
            "MEFOR_SECRETS_DIRECTORY", str(_own_custody_directory(tmp_path / "new-secrets"))
        )
    (tmp_path / "new").mkdir()
    new_store = tmp_path / "new" / "store.db"
    minted: list[Path] = []
    real_target = custody_host.mint_target

    def _target(store: StoreSettings, **kwargs: Any) -> Path:
        minted.append(real_target(store, **kwargs))
        return minted[-1]

    monkeypatch.setattr(custody_host, "mint_target", _target)
    password = "a long and unremarkable passphrase 7"
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    queued = [password, password]
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: queued.pop(0))
    monkeypatch.setattr(cli, "_RecoveryKeyConsole", lambda: _Console("", "wrong"))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    assert main([*argv, "--db", str(new_store)]) == 0, capsys.readouterr().err
    assert minted and set(minted) == {custody / custody_host.HOST_FILE_NAME}, minted
    assert minted[0].exists()
    assert new_store.exists()
    assert {path: path.read_bytes() for path in left} == left


@host_file_platforms
async def test_a_pinned_open_over_a_chain_never_started_removes_nothing(tmp_path: Path) -> None:
    # PR 2804 fourth hold, item 4: serve and every other command print this text for the state
    # provision-admin decides, so it names nothing for removal and sends the operator there.
    from messagefoundry.store.store import StoreChainNeverStarted

    settings = _settings(tmp_path)
    await (await _keyless_store(Path(settings.path))).close()
    blob = _mint(settings)
    with pytest.raises(StoreChainNeverStarted) as refused:
        await open_store(settings, custody=blob)
    text = str(refused.value)
    assert not _advises_changing(text) and "provision-admin" in text, text
    assert "keep it and the store" in text, text


@host_file_platforms
async def test_a_pin_refusal_before_any_write_is_told_apart_from_one_after(
    tmp_path: Path,
) -> None:
    # Item 3: a refusal raised after the salt bind must not read as "nothing written".
    from messagefoundry.store.store import StoreChainNeverStarted, StoreIdPinRefusedBeforeWrite

    settings = _settings(tmp_path)
    blob = _mint(settings)
    await _create(settings, blob)
    stranger = HostBlob(blob.master_key, StoreId.mint(), (), blob.recovery_proved_at)
    with pytest.raises(StoreIdPinRefusedBeforeWrite) as refused:
        await open_store(settings, custody=stranger)
    # Another store's blob is not a never-started chain, whose refusal keeps the key file and
    # names the way on.
    assert not isinstance(refused.value, StoreChainNeverStarted)


def test_a_minted_key_is_kept_when_the_pin_refused_after_a_write(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from messagefoundry import __main__ as cli
    from messagefoundry.store.store import StoreIdPinRefusedBeforeWrite

    server = StoreSettings().model_copy(update={"backend": StoreBackend.POSTGRES})
    kept = tmp_path / "kept.key"
    kept.write_bytes(b"k")
    cli._discard_minted_custody(kept, server, StoreIdPinRefused("after the salt bind"))
    assert kept.exists()
    # PR 2804 fourth and sixth holds: whether the store holds anything under the key is not
    # proved here, so the text keeps it and sends the operator to the re-run in place, which
    # carries on with a store started under it or names a way on. This run minted the key, so the
    # text does not call it possibly another store's. The thirteenth hold: it also names the check
    # to make before removing the file by hand, and that is the only removal it mentions.
    warning = capsys.readouterr().err
    assert str(kept) in warning and "run the command again" in warning.lower(), warning
    flat = " ".join(warning.split())
    assert "remove" not in flat.lower(), warning
    assert "another store's" not in warning, warning
    assert not _advises_changing(flat), warning
    assert "cannot tell whose key" not in warning, warning
    removed = tmp_path / "removed.key"
    removed.write_bytes(b"k")
    cli._discard_minted_custody(removed, server, StoreIdPinRefusedBeforeWrite("before"))
    assert not removed.exists()


def test_a_minted_key_that_cannot_be_removed_is_named_as_this_runs_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 sixth hold: nothing was written under the key this run minted, so the warning says
    # so rather than that the engine cannot tell whose key it is, and gives the fallback way on.
    from messagefoundry import __main__ as cli
    from messagefoundry.store.store import StoreIdPinRefusedBeforeWrite

    server = StoreSettings().model_copy(
        update={"backend": StoreBackend.POSTGRES, "key_provider": "host"}
    )
    kept = tmp_path / "kept.key"
    kept.write_bytes(b"k")

    def _held(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(Path, "unlink", _held)
    cli._discard_minted_custody(kept, server, StoreIdPinRefusedBeforeWrite("before"))
    warning = capsys.readouterr().err
    assert "This run minted it and nothing was written under it" in warning, warning
    assert "the recovery key shown opens nothing" in warning, warning
    # PR 2804 eleventh hold: it says plainly how to remove the file, and advises no other change.
    # The step is one the scan reads, so taking it out is what lets the rest pass.
    assert warning.count(cli._REMOVE_THE_VOID_KEY) == 1, warning
    assert _advises_changing(cli._REMOVE_THE_VOID_KEY) and _advises_changing(warning), warning
    assert not _advises_changing(warning, allowed=(cli._REMOVE_THE_VOID_KEY,)), warning
    assert "cannot tell whose key" not in warning, warning
    assert "When a refusal names master.key or handoff.key" in " ".join(warning.split()), warning


@pytest.mark.parametrize("service_account", [None, "NT SERVICE\\MessageFoundry"])
def test_a_kept_key_says_to_keep_both_and_moves_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], service_account: str | None
) -> None:
    # PR 2804 twelfth hold, item 2, and thirteenth hold: a key a failed create kept is named, with
    # the check to make before removing it by hand, and no step that moves or removes a file. Under
    # --service-account the kept file is a handoff a run here cannot convert, so the text never
    # says a re-run carries on over it, and its fallback carries the flag.
    from messagefoundry import __main__ as cli
    from messagefoundry.store.crypto import CipherError

    server = StoreSettings().model_copy(
        update={"backend": StoreBackend.POSTGRES, "key_provider": "host"}
    )
    name = (
        custody_host.HOST_FILE_NAME if service_account is None else custody_host.HANDOFF_FILE_NAME
    )
    kept = tmp_path / name
    kept.write_bytes(b"k")
    cli._discard_minted_custody(
        kept, server, CipherError("stand-in"), service_account=service_account
    )
    warning = " ".join(capsys.readouterr().err.split())
    assert kept.read_bytes() == b"k", warning
    assert f"so that key is kept in {kept}" in warning, warning
    assert "Keep both, and do not delete either" in warning, warning
    assert not _advises_changing(warning), warning
    if service_account is None:
        assert "Run the command again with that file in place" in warning, warning
        return
    assert "Run the command again with that file in place" not in warning, warning
    assert f'--service-account "{service_account}" among them' in warning, warning
    assert "cannot provision the Administrator from a handoff" in warning, warning


def test_a_minted_key_that_cannot_be_removed_carries_the_service_account_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 twelfth hold, item 2: the fallback step a removal failure gives is told the flag.
    from messagefoundry import __main__ as cli
    from messagefoundry.store.store import StoreIdPinRefusedBeforeWrite

    server = StoreSettings().model_copy(
        update={"backend": StoreBackend.POSTGRES, "key_provider": "host"}
    )
    account = "NT SERVICE\\MessageFoundry"
    kept = tmp_path / "kept.key"
    kept.write_bytes(b"k")

    def _held(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(Path, "unlink", _held)
    cli._discard_minted_custody(
        kept, server, StoreIdPinRefusedBeforeWrite("before"), service_account=account
    )
    warning = " ".join(capsys.readouterr().err.split())
    assert f'--service-account "{account}" among them' in warning, warning


def test_a_key_kept_over_a_sqlite_store_file_says_to_keep_both(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 thirteenth and fourteenth holds: a key kept over a SQLite store file is kept and
    # named, with no step that removes anything.
    from messagefoundry import __main__ as cli
    from messagefoundry.store.crypto import CipherError

    db = tmp_path / "made.db"
    db.write_bytes(b"")
    sqlite = StoreSettings().model_copy(update={"path": str(db), "key_provider": "host"})
    kept = tmp_path / custody_host.HOST_FILE_NAME
    kept.write_bytes(b"k")
    cli._discard_minted_custody(kept, sqlite, CipherError("stand-in"))
    warning = " ".join(capsys.readouterr().err.split())
    assert kept.read_bytes() == b"k" and f"so that key is kept in {kept}" in warning, warning
    assert "Keep both, and do not delete either" in warning, warning
    assert not _advises_changing(warning), warning


def test_a_void_sqlite_key_that_cannot_be_removed_names_no_store_file_for_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 thirteenth hold, round-3 finding 2: the twelfth hold's text named the SQLite store
    # file for removal if "a serve made it meanwhile", which this run cannot prove; a store
    # re-created at that path would be deleted. Only the key this run minted is named.
    from messagefoundry import __main__ as cli
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.store import StoreIdPinRefusedBeforeWrite

    db = tmp_path / "never.db"
    sqlite = StoreSettings().model_copy(update={"path": str(db), "key_provider": "host"})
    kept = tmp_path / custody_host.HOST_FILE_NAME
    kept.write_bytes(b"k")

    def _held(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(Path, "unlink", _held)
    for failure in (CipherError("stand-in"), StoreIdPinRefusedBeforeWrite("before")):
        cli._discard_minted_custody(kept, sqlite, failure)
        warning = " ".join(capsys.readouterr().err.split())
        assert cli._REMOVE_THE_VOID_KEY in warning, warning
        assert db.name not in warning, warning
        assert not _advises_changing(warning, allowed=(cli._REMOVE_THE_VOID_KEY,)), warning


@windows_only
def test_a_custody_directory_that_grants_folders_but_not_files_is_refused_before_the_recovery_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # PR 2804 thirteenth hold, round-3 finding 1: the twelfth hold's check asked whether a file OR
    # a folder could be added, so a directory that denies this account the add-file right alone
    # passed it, and the write refused only after the recovery key was shown.
    import csv
    import subprocess

    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main

    shown: list[str] = []

    def _ceremony(*_args: object, **_kwargs: object) -> None:
        shown.append("recovery key shown")
        raise HostCustodyRefused("the ceremony was reached (stand-in)")

    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    folders_only = tmp_path / "folders-only"
    folders_only.mkdir()
    # This token's own SID, never a name from the environment.
    whoami = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], check=True, capture_output=True, text=True
    )
    user = "*" + next(csv.reader([whoami.stdout.strip()]))[1]
    # WD on a directory is the add-file right; the add-folder right (AD) stays granted.
    subprocess.run(
        ["icacls", str(folders_only), "/deny", f"{user}:(WD)"], check=True, capture_output=True
    )
    try:
        # The positive control: the folder right is still granted, so the case is folders only.
        from messagefoundry import startupcode

        assert startupcode._can_add_files(folders_only) is True
        assert restricted_file.can_add_a_file(folders_only) is False
        monkeypatch.chdir(tmp_path)
        (tmp_path / "messagefoundry.toml").write_text(
            '[store]\nkey_provider = "host"\n[security]\nrequire_mfa = false\n'
        )
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
        argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
        code = main([*argv, "--no-totp", "--db", str(folders_only / "store.db")])
    finally:
        # Not checked here, so a failed cleanup never hides the test's own failure.
        cleaned = subprocess.run(
            ["icacls", str(folders_only), "/remove:d", user], check=False, capture_output=True
        )
    refused = " ".join(capsys.readouterr().err.split())
    assert code == 2, refused
    assert shown == [], refused  # the recovery-key ceremony was never reached
    assert "cannot add a file to the custody directory" in refused, refused
    assert not (folders_only / custody_host.HOST_FILE_NAME).exists()
    assert cleaned.returncode == 0, cleaned.stderr


@windows_only
def test_the_add_file_check_reads_a_junctions_target_not_the_link(tmp_path: Path) -> None:
    # PR 2804 fifteenth hold, review round 1: reading the descriptor by path read a junction's
    # own list, while the key file's create follows the junction to its target. The check now
    # reads the list through a handle opened on the target.
    import csv
    import subprocess

    whoami = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], check=True, capture_output=True, text=True
    )
    user = "*" + next(csv.reader([whoami.stdout.strip()]))[1]
    denied = tmp_path / "denied"
    denied.mkdir()
    link = tmp_path / "link"
    made = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(denied)], capture_output=True, text=True
    )
    if made.returncode != 0:
        pytest.skip(f"a junction could not be made here: {made.stderr.strip()}")
    # The positive control: through the junction, before the deny, a file may be added.
    assert restricted_file.can_add_a_file(link) is True
    subprocess.run(
        ["icacls", str(denied), "/deny", f"{user}:(WD)"], check=True, capture_output=True
    )
    try:
        assert restricted_file.can_add_a_file(denied) is False
        assert restricted_file.can_add_a_file(link) is False
        with pytest.raises(PermissionError):
            (link / "probe.bin").write_bytes(b"x")
    finally:
        cleaned = subprocess.run(
            ["icacls", str(denied), "/remove:d", user], check=False, capture_output=True
        )
    assert cleaned.returncode == 0, cleaned.stderr


@host_file_platforms
@pytest.mark.parametrize("backend", [StoreBackend.POSTGRES, StoreBackend.SQLSERVER])
@pytest.mark.parametrize("anywhere", [None, True, False])
@pytest.mark.parametrize("schema", ["auto", "external"])
def test_a_server_no_store_read_mints_only_when_the_whole_catalog_shows_none(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    anywhere: bool | None,
    backend: StoreBackend,
    schema: str,
) -> None:
    # PR 2804 fourteenth hold, item 4: the pre-check read a server open's "no store" as absent and
    # minted. That open sees only what its login resolves (a search_path, a default schema, the
    # objects it may see), so a store the login cannot see read as none. Now the database's
    # catalog, read whole, decides: no store schema anywhere mints; one this login does not
    # resolve, or a catalog this login cannot show whole, refuses before any key is shown.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main
    from messagefoundry.store import base

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    shown: list[str] = []

    async def _open(settings: StoreSettings, **kwargs: object) -> Store:
        if kwargs.get("custody") is None:
            raise HostCustodyMissing("no host blob and no handoff here (stand-in)")
        raise base.StoreNotFoundError.server_schema(backend, "mefor")

    async def _anywhere(*_args: object, **_kwargs: object) -> bool | None:
        return anywhere

    def _ceremony(*_args: object, **_kwargs: object) -> None:
        shown.append("recovery key shown")
        raise HostCustodyRefused("the ceremony was reached (stand-in)")

    monkeypatch.setattr(base, "open_store", _open)
    monkeypatch.setattr(base, "server_store_schema_found_anywhere", _anywhere)
    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        f'[store]\nbackend = "{backend.value}"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
        # Under external, the server default, the create builds no schema, so a database with no
        # store schema refuses before the mint (vault BACKLOG #8119 item 1); the catalog's own
        # refusals still come first.
        + ('schema_management = "auto"\n' if schema == "auto" else "")
        + "[security]\nrequire_mfa = false\n"
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    code = main([*argv, "--no-totp"])
    err = " ".join(capsys.readouterr().err.split())
    assert code == 2, err
    provision = base.PROVISION_SCHEMA_COMMAND
    if anywhere is False and schema == "auto":  # the control: no store anywhere, so it mints
        assert shown == ["recovery key shown"], err
        return
    assert shown == [], err  # refused before any recovery key was shown
    assert "no key was minted" in err.lower(), err
    assert not (secrets / custody_host.HOST_FILE_NAME).exists()
    assert not _advises_changing(err), err
    if anywhere is False:  # external: no store schema, and none is built here
        assert provision in err and "'external'" in err, err
        # It claims only what this login resolves, and keeps the open's own hint at the setting
        # and grant that hide a store provisioned elsewhere (round 2 of the #8119 review).
        assert "this login resolves no store schema" in err, err
        hint = "[store].db_schema" if backend is StoreBackend.POSTGRES else "default schema"
        assert hint in err and "the database holds no store schema" not in err, err
        return
    assert provision not in err, err  # the catalog's own refusal, not the external one
    # Fifteenth hold, review round 1: the text names only this backend's cause, and a found
    # store is not said to be unreachable. Hold 17: nor partly created, which invites dropping
    # tables another application may own. Neither advises changing what exists.
    if anywhere is None:
        other = "view definition" if backend is StoreBackend.POSTGRES else "search_path"
        assert other not in err.lower(), err
    else:
        assert "partly created" not in err and "already hold objects" in err, err
    assert not _advises_changing(err), err


class _CatalogConn:
    """A Postgres connection stand-in that answers ``fetchrow`` from a queue and keeps each call."""

    def __init__(self, rows: list[dict[str, object] | None]) -> None:
        self.rows = list(rows)
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    async def fetchrow(self, query: str, *args: object) -> dict[str, object] | None:
        self.calls.append((query, args))
        return self.rows.pop(0)


def _postgres_catalog(
    monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, object] | None]
) -> _CatalogConn:
    """Point PostgresStore's one-connection store at a stand-in connection answering ``rows``."""
    import contextlib

    from messagefoundry.store.postgres import PostgresStore

    conn = _CatalogConn(rows)

    class _Store:
        @contextlib.asynccontextmanager
        async def _timed_acquire(self, *, record: bool = True) -> Any:
            yield conn

    @contextlib.asynccontextmanager
    async def _one(_settings: StoreSettings, *, posture: object = None) -> Any:
        yield _Store()

    monkeypatch.setattr(PostgresStore, "_one_connection_store", staticmethod(_one))
    return conn


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ('"$user", public', ["mefor", "public"]),
        ("MeforStore", ["meforstore"]),
        ('"Mefor Store"', ["Mefor Store"]),
        ("mefor-prod", None),  # hyphenated: not a simple name, so it cannot be shown
        ("app.mefor", None),  # dotted: a name this check does not read
        ("a" * 70, ["a" * 70]),  # long: bound whole as text, and the cast to name truncates it
        ('"a,b"', None),  # a quoted name with a comma splits, and cannot be read
        ("", None),  # names no schema: a check that asked about nothing cannot show none
        (" , ", None),
        # PR 2804 sixteenth hold, item 1: Postgres skips only ASCII whitespace, so a Unicode space
        # is part of the name. Read as another name, the check would ask about the wrong schema.
        ("\xa0mefor", None),
        ("mefor\xa0", None),
        ("\x85mefor", None),
        ("mefor\x85", None),
        ("\x0bmefor", None),
        ("mefor\x0b", None),
        (" mefor\t", ["mefor"]),  # the control: ASCII whitespace is still skipped
    ],
)
def test_the_postgres_catalog_check_reads_only_search_path_names_it_can_parse(
    monkeypatch: pytest.MonkeyPatch, path: str, expected: list[str] | None
) -> None:
    # PR 2804 fifteenth hold, item 2: parse_ident raised on a hyphenated name, did not truncate a
    # long one, and read a dotted one as the wrong schema, so the check could read "no store"
    # over a store it never asked about. Now a search_path element the check cannot parse reads
    # as "cannot show" (None), which refuses. Names are bound as text[] and cast in SQL, since
    # asyncpg binds name[] in binary and the server refuses a bound name too long.
    import asyncio

    from messagefoundry.store.postgres import PostgresStore

    conn = _postgres_catalog(monkeypatch, [{"path": path, "who": "mefor"}, {"found": False}])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.POSTGRES})
    found = asyncio.run(PostgresStore.schema_meta_anywhere(settings))
    if expected is None:
        assert found is None, conn.calls
        assert len(conn.calls) == 1, conn.calls  # no catalog read over a path it cannot parse
        return
    assert found is False, conn.calls
    query, args = conn.calls[1]
    assert query.count("::text[]::name[]") == 4, query
    assert list(args[0]) == expected, args  # type: ignore[call-overload]


@pytest.mark.parametrize("missing", ["path", "found"])
def test_a_missing_postgres_catalog_row_reads_as_cannot_show(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    # PR 2804 fifteenth hold, item 3: a missing row read as False, "no store", so the mint ran.
    import asyncio

    from messagefoundry.store.postgres import PostgresStore

    rows: list[dict[str, object] | None] = (
        [None] if missing == "path" else [{"path": "public", "who": "mefor"}, None]
    )
    _postgres_catalog(monkeypatch, rows)
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.POSTGRES})
    assert asyncio.run(PostgresStore.schema_meta_anywhere(settings)) is None


def test_the_postgres_catalog_check_asks_for_store_tables_as_well(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 2804 fifteenth hold, item 5 (R4): a schema holding the store's tables but no schema_meta
    # read as "no store", and the create adopted that data under a new key. The check now asks
    # for every store table name, not schema_meta alone.
    import asyncio

    from messagefoundry.store.postgres import PostgresStore

    conn = _postgres_catalog(monkeypatch, [{"path": "public", "who": "mefor"}, {"found": True}])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.POSTGRES})
    assert asyncio.run(PostgresStore.schema_meta_anywhere(settings)) is True
    from messagefoundry.store.postgres import _declared_schema as postgres_schema

    tables = list(conn.calls[1][1][1])  # type: ignore[call-overload]
    # PR 2804 sixteenth hold, item 2: every table name the store builds, whoever built the table,
    # and any relation or type under one, not tables alone.
    declared = postgres_schema()
    assert tables == sorted({*declared.columns, *declared.named_indexes}), tables
    assert {"schema_meta", "cipher_meta", "users", "messages"} <= set(tables), tables
    assert {"ix_queue_ready", "ix_audit_ts"} <= set(tables), tables  # index names collide too
    query = conn.calls[1][0]
    assert "relkind" not in query and "pg_catalog.pg_type" in query, query


def test_an_empty_store_table_name_set_reads_as_cannot_show(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 2804 sixteenth hold, review round 1: a check that asked about no name would read none.
    import asyncio

    from messagefoundry.store import postgres, sqlserver
    from messagefoundry.store.postgres import PostgresStore
    from messagefoundry.store.sqlserver import SqlServerStore

    empty = types.SimpleNamespace(columns={}, named_indexes={})
    monkeypatch.setattr(postgres, "_declared_schema", lambda: empty)
    monkeypatch.setattr(sqlserver, "_declared_schema", lambda: empty)
    monkeypatch.setattr(sqlserver, "_SCHEMA", [])
    _postgres_catalog(monkeypatch, [{"path": "public", "who": "mefor"}, {"found": False}])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.POSTGRES})
    assert asyncio.run(PostgresStore.schema_meta_anywhere(settings)) is None
    cur = _sqlserver_catalog(monkeypatch, [(1, 1), (0,)])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.SQLSERVER})
    assert asyncio.run(SqlServerStore.schema_meta_anywhere(settings)) is None
    assert cur.calls == [], cur.calls


class _PresentTablesConn(_CatalogConn):
    """A Postgres catalog stand-in that answers the table query from the tables ``present`` in
    ``schema``, as ``pg_class`` would, rather than from a queued answer."""

    def __init__(self, schema: str, present: set[str]) -> None:
        super().__init__([{"path": schema, "who": "mefor"}])
        self.schema = schema
        self.present = present

    async def fetchrow(self, query: str, *args: object) -> dict[str, object] | None:
        if not self.rows:
            self.calls.append((query, args))
            schemas, tables = args
            asked = set(tables)  # type: ignore[call-overload]
            return {"found": self.schema in schemas and bool(asked & self.present)}  # type: ignore[operator]
        return await super().fetchrow(query, *args)


@host_file_platforms
@pytest.mark.parametrize("present", [{"users"}, {"messages"}, set()])
@pytest.mark.parametrize("schema", ["auto", "external"])
def test_a_schema_holding_one_store_table_without_schema_meta_refuses_and_mints_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    present: set[str],
    schema: str,
) -> None:
    # PR 2804 sixteenth hold, item 2 (F1): a table under one of the store's own names, with no
    # schema_meta, passed the pre-check, so the run minted and the create then failed over that
    # table, keeping the key on every re-run. Any store table name present now refuses before the
    # mint. The empty schema is the control: it mints.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main
    from messagefoundry.store import base
    from messagefoundry.store.postgres import PostgresStore

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    shown: list[str] = []
    import contextlib

    conn = _PresentTablesConn("mefor", present)

    class _Store:
        @contextlib.asynccontextmanager
        async def _timed_acquire(self, *, record: bool = True) -> Any:
            yield conn

    @contextlib.asynccontextmanager
    async def _one(_settings: StoreSettings, *, posture: object = None) -> Any:
        yield _Store()

    monkeypatch.setattr(PostgresStore, "_one_connection_store", staticmethod(_one))

    async def _open(settings: StoreSettings, **kwargs: object) -> Store:
        if kwargs.get("custody") is None:
            raise HostCustodyMissing("no host blob and no handoff here (stand-in)")
        raise base.StoreNotFoundError.server_schema(StoreBackend.POSTGRES, "mefor")

    def _ceremony(*_args: object, **_kwargs: object) -> None:
        shown.append("recovery key shown")
        raise HostCustodyRefused("the ceremony was reached (stand-in)")

    monkeypatch.setattr(base, "open_store", _open)
    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "postgres"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
        # The default, external, refuses the empty schema too, after the catalog's refusals.
        + ('schema_management = "auto"\n' if schema == "auto" else "")
        + "[security]\nrequire_mfa = false\n"
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    code = main([*argv, "--no-totp"])
    err = " ".join(capsys.readouterr().err.split())
    assert code == 2, err
    assert len(conn.calls) == 2, conn.calls  # the catalog was asked
    if not present and schema == "auto":
        assert shown == ["recovery key shown"], err
        return
    # A found table gets the catalog's refusal under either mode; only an empty schema under
    # external gets the provisioning one.
    assert (base.PROVISION_SCHEMA_COMMAND in err) is (not present), err
    assert shown == [], err  # refused before any recovery key was shown
    assert "no key was minted" in err.lower(), err
    assert not (secrets / custody_host.HOST_FILE_NAME).exists()


class _SqlServerCursor:
    """A SQL Server cursor stand-in answering ``fetchone`` from a queue and keeping each call."""

    def __init__(self, rows: list[tuple[object, ...] | None]) -> None:
        self.rows = list(rows)
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    async def execute(self, query: str, *args: object) -> None:
        self.calls.append((query, args))

    async def fetchone(self) -> tuple[object, ...] | None:
        return self.rows.pop(0)


def _sqlserver_catalog(
    monkeypatch: pytest.MonkeyPatch, rows: list[tuple[object, ...] | None]
) -> _SqlServerCursor:
    """Point SqlServerStore's one-connection store at a stand-in cursor answering ``rows``."""
    import contextlib

    from messagefoundry.store.sqlserver import SqlServerStore

    cur = _SqlServerCursor(rows)

    class _Conn:
        async def rollback(self) -> None:
            return None

    class _Probe:
        @contextlib.asynccontextmanager
        async def _acquire(self) -> Any:
            yield _Conn()

        @contextlib.asynccontextmanager
        async def _cursor(self, _conn: object) -> Any:
            yield cur

        async def _commit_read(self, _conn: object) -> None:
            return None

    @contextlib.asynccontextmanager
    async def _one(_settings: StoreSettings, *, posture: object = None) -> Any:
        yield _Probe()

    monkeypatch.setattr(SqlServerStore, "_one_connection_store", staticmethod(_one))
    return cur


def test_a_missing_sqlserver_catalog_row_reads_as_cannot_show(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 2804 fifteenth hold, item 3: a missing count row read as False, "no store".
    import asyncio

    from messagefoundry.store.sqlserver import SqlServerStore

    _sqlserver_catalog(monkeypatch, [(1, 1), None])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.SQLSERVER})
    assert asyncio.run(SqlServerStore.schema_meta_anywhere(settings)) is None


def test_the_sqlserver_catalog_check_asks_for_store_tables_as_well(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # PR 2804 fifteenth hold, item 5 (R4), as the Postgres test above.
    import asyncio

    from messagefoundry.store.sqlserver import SqlServerStore

    cur = _sqlserver_catalog(monkeypatch, [(1, 1), (0,)])
    settings = StoreSettings().model_copy(update={"backend": StoreBackend.SQLSERVER})
    assert asyncio.run(SqlServerStore.schema_meta_anywhere(settings)) is False
    query, args = cur.calls[1]
    names = args[0]
    assert isinstance(names, tuple) and query.count("?") == len(names), (query, args)
    from messagefoundry.store.sqlserver import _declared_schema as sqlserver_schema

    assert set(sqlserver_schema().columns) <= set(names), (query, args)
    assert {"schema_meta", "cipher_meta", "users"} <= set(names), names
    # A named constraint is a schema-wide object, so its name collides too.
    assert {"pk_state", "fk_queue_message", "DF_nodes_is_leader"} <= set(names), names
    assert "type = N'U'" not in query, query  # any object under the name, not tables alone


@host_file_platforms
def test_end_of_input_at_the_recovery_prompt_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Item 9: getpass raises EOFError at end of input (Ctrl-D, Ctrl-Z), which is not an OSError.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text('[store]\nkey_provider = "host"\n')
    password = "a long and unremarkable passphrase 7"
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    queued = [password, password]
    monkeypatch.setattr("getpass.getpass", lambda *_a, **_k: queued.pop(0))

    class _Gone(_Console):
        def read(self) -> str:
            raise EOFError

    monkeypatch.setattr(cli, "_RecoveryKeyConsole", _Gone)
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    assert main([*argv, "--db", str(tmp_path / "p.db")]) == 2
    err = capsys.readouterr().err
    assert "recovery key" in err and "Traceback" not in err
    assert not (tmp_path / "master.key").exists() and not (tmp_path / "p.db").exists()


@windows_only
def test_a_cleanup_that_cannot_remove_the_host_file_keeps_the_read_back_reason_class(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Item 10: the unlink in the conversion's cleanup replaced the read-back's own error. The
    # reason is the read-back's, as its class gives it, never its text (BACKLOG #4882).
    _handoff(tmp_path / "handoff.key", _proved_blob())
    calls: list[Path] = []

    def _read(path: Path) -> HostBlob:
        calls.append(path)
        if len(calls) == 1:  # the open's first look finds no host file
            raise FileNotFoundError(path)
        raise custody.CustodyError("the read-back stand-in refusal")

    def _no_unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(custody, "read_host_file", _read)
    monkeypatch.setattr(Path, "unlink", _no_unlink)
    with pytest.raises(HostCustodyRefused) as excinfo:
        load_host_custody(_settings(tmp_path), enforcing=True, environ={})
    text = str(excinfo.value)
    assert "a custody check refused it" in text and "could not be removed" in text
    assert "stand-in" not in text and "Access is denied" not in text


@host_file_platforms
@pytest.mark.parametrize(
    "shape",
    ["missing directory", "refused file system", "unwritable directory", "usable directory"],
)
def test_a_custody_directory_the_write_refuses_is_refused_before_the_recovery_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    request: pytest.FixtureRequest,
    shape: str,
) -> None:
    # PR 2804 eleventh hold, A: the write refuses a missing directory and a volume that fails
    # write_restricted_file's local-volume rule, but only after the ceremony. mint_target now asks
    # first, through that rule's own check, so no recovery key is shown for a key that cannot land.
    from messagefoundry import __main__ as cli
    from messagefoundry import restricted_file
    from messagefoundry.__main__ import main

    shown: list[str] = []

    def _ceremony(*_args: object, **_kwargs: object) -> None:
        shown.append("recovery key shown")
        raise HostCustodyRefused("the ceremony was reached (stand-in)")

    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    # The prompts before the ceremony answer, so a run that does not refuse reaches it.
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    if shape == "missing directory":
        store_path = tmp_path / "missing" / "store.db"
    elif shape == "usable directory":  # the control: the same run, and nothing to refuse
        store_path = tmp_path / "store.db"
    elif shape == "unwritable directory":
        # PR 2804 twelfth hold, item 4: a directory this account cannot add a file to passed both
        # checks, and the write refused it only after the ceremony.
        locked = tmp_path / "locked"
        locked.mkdir()
        store_path = locked / "store.db"
        if sys.platform == "win32":
            # Windows: the access check the engine asks, answered no for this directory alone.
            real_can_add = restricted_file.can_add_a_file

            def _can_add(directory: Path) -> bool | None:
                if Path(directory).resolve() == locked.resolve():
                    return False
                return real_can_add(directory)

            monkeypatch.setattr(restricted_file, "can_add_a_file", _can_add)
        else:
            if os.geteuid() == 0:
                pytest.skip("root writes a directory whatever its mode")
            locked.chmod(0o500)
            request.addfinalizer(lambda: locked.chmod(0o700))
    else:
        store_path = tmp_path / "store.db"
        if sys.platform == "win32":
            fat = restricted_file._HandleVolume(
                file_system="FAT32", device_type=restricted_file._FILE_DEVICE_DISK
            )
            monkeypatch.setattr(restricted_file, "_read_handle_volume", lambda _handle: fat)
        else:
            monkeypatch.setattr(restricted_file, "linux_file_system_type", lambda _fd: 0x01021994)
    monkeypatch.chdir(tmp_path)
    # MFA off, so --no-totp reaches the ceremony without a TOTP enrolment to answer.
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nkey_provider = "host"\n[security]\nrequire_mfa = false\n'
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    argv.append("--no-totp")
    code = main([*argv, "--db", str(store_path)])
    refused = " ".join(capsys.readouterr().err.split())
    assert code == 2, refused
    if shape == "usable directory":
        # The run this test drives does reach the ceremony when the directory is fine.
        assert shown == ["recovery key shown"], refused
        assert "the ceremony was reached (stand-in)" in refused, refused
        return
    assert shown == [], shown  # the recovery-key ceremony was never reached
    assert "no recovery key was shown" in refused, refused
    expected = {
        "missing directory": "is missing",
        "refused file system": "cannot hold a store key",
        "unwritable directory": "cannot add a file to the custody directory",
    }[shape]
    assert expected in refused, refused
    assert not (store_path.parent / custody_host.HOST_FILE_NAME).exists()


def _collision() -> Exception:
    from messagefoundry.store.server_schema_verify import ServerSchemaMismatchError

    return ServerSchemaMismatchError("postgres", "mefor", ["table 'users' is taken (stand-in)"])


def _minting_pin(minting: bool) -> Any:
    from messagefoundry.store.store import StorePin

    return StorePin(b"id", frozenset({b"id"}), b"wrap" if minting else b"")


def _postgres_batch_store(monkeypatch: pytest.MonkeyPatch, fail: Exception) -> Any:
    """A PostgresStore whose create batch runs against a stand-in connection and fails, inside
    the batch's transaction, at the live-schema check, as a name collision does."""
    import contextlib

    from messagefoundry.store.postgres import PostgresStore

    class _Conn:
        def transaction(self) -> Any:
            return _Tx()

        async def execute(self, *_args: object, **_kwargs: object) -> None:
            return None

    class _Tx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *_exc: object) -> bool:
            return False  # rolls back: the exception propagates

    @contextlib.asynccontextmanager
    async def _acquire(_self: object, *, record: bool = True) -> Any:
        yield _Conn()

    async def _false(*_args: object, **_kwargs: object) -> bool:
        return False

    async def _nothing(*_args: object, **_kwargs: object) -> None:
        return None

    async def _fail(*_args: object, **_kwargs: object) -> None:
        raise fail

    monkeypatch.setattr(PostgresStore, "_timed_acquire", _acquire)
    monkeypatch.setattr(PostgresStore, "_schema_marker_current", staticmethod(_false))
    monkeypatch.setattr(PostgresStore, "_advisory_lock", _nothing)
    monkeypatch.setattr(PostgresStore, "_migrate_lease_columns", _nothing)
    monkeypatch.setattr(PostgresStore, "_verify_live_schema", _fail)
    store = object.__new__(PostgresStore)
    store._settings = StoreSettings().model_copy(
        update={"backend": StoreBackend.POSTGRES, "schema_management": SchemaManagement.AUTO}
    )
    return store


def _sqlserver_batch_store(monkeypatch: pytest.MonkeyPatch, fail: Exception) -> Any:
    """A SqlServerStore whose create batch runs on a stand-in cursor and fails, before the commit,
    at the live-schema check, as a name collision does."""
    import contextlib

    from messagefoundry.store.sqlserver import SqlServerStore

    class _Conn:
        async def rollback(self) -> None:
            return None

    class _Cur:
        async def execute(self, *_args: object, **_kwargs: object) -> None:
            return None

        async def fetchall(self) -> list[object]:
            return []  # BACKLOG #2733: the orphan sweeps' count row, read and left unanswered

    @contextlib.asynccontextmanager
    async def _acquire(_self: object) -> Any:
        yield _Conn()

    @contextlib.asynccontextmanager
    async def _cursor(_self: object, _conn: object) -> Any:
        yield _Cur()

    async def _false(*_args: object, **_kwargs: object) -> bool:
        return False

    async def _nothing(*_args: object, **_kwargs: object) -> None:
        return None

    async def _fail(*_args: object, **_kwargs: object) -> None:
        raise fail

    monkeypatch.setattr(SqlServerStore, "_acquire", _acquire)
    monkeypatch.setattr(SqlServerStore, "_cursor", _cursor)
    monkeypatch.setattr(SqlServerStore, "_schema_marker_current", staticmethod(_false))
    monkeypatch.setattr(SqlServerStore, "_applock", _nothing)
    monkeypatch.setattr(SqlServerStore, "_reset_lock_timeout", _nothing)
    monkeypatch.setattr(SqlServerStore, "_verify_live_schema", _fail)
    store = object.__new__(SqlServerStore)
    store._settings = StoreSettings().model_copy(
        update={"backend": StoreBackend.SQLSERVER, "schema_management": SchemaManagement.AUTO}
    )
    return store


@pytest.mark.parametrize("backend", [StoreBackend.POSTGRES, StoreBackend.SQLSERVER])
@pytest.mark.parametrize("minting", [True, False])
def test_a_create_batch_that_fails_before_commit_is_typed_on_a_minting_open(
    monkeypatch: pytest.MonkeyPatch, backend: StoreBackend, minting: bool
) -> None:
    # PR 2804 hold 17, item 1: the create batch is one transaction, and the key is first used
    # after it commits, in bind_store_salt. So a failure raised inside the batch proves nothing
    # was sealed under the key a minting open carries, and the open says so with a typed error.
    # Any other open keeps the error it had, so no caller's handling changes.
    import asyncio

    from messagefoundry.store.store import OPEN_STORE_PIN, StoreCreateBatchFailedBeforeKeyUse

    collision = _collision()
    build = _postgres_batch_store if backend is StoreBackend.POSTGRES else _sqlserver_batch_store
    store = build(monkeypatch, collision)
    pinned = OPEN_STORE_PIN.set(_minting_pin(minting))
    try:
        with pytest.raises(Exception) as raised:
            asyncio.run(store._ensure_schema(create=True))
    finally:
        OPEN_STORE_PIN.reset(pinned)
    if minting:
        assert isinstance(raised.value, StoreCreateBatchFailedBeforeKeyUse), raised.value
        assert raised.value.failure is collision and raised.value.__cause__ is collision
    else:
        assert raised.value is collision


class UniqueViolationError(Exception):
    """Named as asyncpg names it, which is how the CLI recognises an integrity refusal."""


class _LockWaitTimedOut(Exception):
    """A driver's lock-wait timeout as both backends read one: SQLSTATE 55P03 on asyncpg, native
    error 1222 in the text on pyodbc."""

    sqlstate = "55P03"

    def __str__(self) -> str:
        return "lock request time out period exceeded (1222) (stand-in)"


@pytest.mark.parametrize("backend", [StoreBackend.POSTGRES, StoreBackend.SQLSERVER])
@pytest.mark.parametrize("minting", [True, False])
def test_a_lock_timeout_inside_the_batch_is_translated_and_typed_on_a_minting_open(
    monkeypatch: pytest.MonkeyPatch, backend: StoreBackend, minting: bool
) -> None:
    # PR 2804 hold 17, review round 1: the backend's own lock-timeout name is kept, chained to the
    # driver's error, and on a minting open it is the failure the typed error carries.
    import asyncio

    from messagefoundry.store.base import SchemaDdlLockTimeout
    from messagefoundry.store.store import OPEN_STORE_PIN, StoreCreateBatchFailedBeforeKeyUse

    driver = _LockWaitTimedOut()
    build = _postgres_batch_store if backend is StoreBackend.POSTGRES else _sqlserver_batch_store
    store = build(monkeypatch, driver)
    pinned = OPEN_STORE_PIN.set(_minting_pin(minting))
    try:
        with pytest.raises(Exception) as raised:
            asyncio.run(store._ensure_schema(create=True))
    finally:
        OPEN_STORE_PIN.reset(pinned)
    failure = raised.value
    if minting:
        assert isinstance(failure, StoreCreateBatchFailedBeforeKeyUse), failure
        assert failure.__cause__ is failure.failure
        failure = failure.failure
    assert isinstance(failure, SchemaDdlLockTimeout), failure
    assert failure.__cause__ is driver and driver.__traceback__ is not None


def test_the_typed_batch_failure_survives_a_copy() -> None:
    # Review round 1: an exception is rebuilt from its args, so the failure must be the argument.
    import copy

    from messagefoundry.store.store import StoreCreateBatchFailedBeforeKeyUse

    collision = _collision()
    copied = copy.copy(StoreCreateBatchFailedBeforeKeyUse(collision))
    assert copied.failure is collision


@host_file_platforms
@pytest.mark.parametrize("backend", [StoreBackend.POSTGRES, StoreBackend.SQLSERVER])
@pytest.mark.parametrize("where", ["batch", "batch integrity", "bind_store_salt"])
def test_a_create_that_fails_in_its_batch_removes_the_key_and_one_after_it_keeps_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    backend: StoreBackend,
    where: str,
) -> None:
    # PR 2804 hold 17, item 1: a create whose batch failed before its commit wrote nothing under
    # the key, so the key is void and is removed, as a pin refusal before the first write is. A
    # failure after the commit, the first being bind_store_salt's, may follow a sealed value, so
    # the key is kept, as before.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main
    from messagefoundry.store import base
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.custody_host import MintedCustody
    from messagefoundry.store.store import StoreCreateBatchFailedBeforeKeyUse

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    host_file = secrets / custody_host.HOST_FILE_NAME
    collision = _collision()

    async def _open(settings: StoreSettings, **kwargs: object) -> Store:
        if kwargs.get("create"):
            if where == "batch":
                raise StoreCreateBatchFailedBeforeKeyUse(collision) from collision
            if where == "batch integrity":
                # A unique index the batch builds over a colliding table's duplicate rows: a
                # driver integrity error, which must not read as a refused account write.
                duplicate = UniqueViolationError("duplicate key (stand-in)")
                raise StoreCreateBatchFailedBeforeKeyUse(duplicate) from duplicate
            raise CipherError("bind_store_salt failed (stand-in)")
        if kwargs.get("custody") is None:
            raise HostCustodyMissing("no host blob and no handoff here (stand-in)")
        raise base.StoreNotFoundError.server_schema(backend, "mefor")

    def _ceremony(*_args: object, **_kwargs: object) -> MintedCustody:
        host_file.write_bytes(b"minted (stand-in)")
        return MintedCustody(HostBlob(MasterKey.mint(), StoreId.mint()), host_file, b"wrap")

    async def _none_anywhere(*_args: object, **_kwargs: object) -> bool:
        return False

    monkeypatch.setattr(base, "open_store", _open)
    monkeypatch.setattr(base, "server_store_schema_found_anywhere", _none_anywhere)
    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        f'[store]\nbackend = "{backend.value}"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
        'schema_management = "auto"\n'  # a create batch runs only under auto
        "[security]\nrequire_mfa = false\n"
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    if where == "batch integrity":
        # Named by class alone, since the driver's text can quote a colliding row's value, and
        # never as a refused write that says the Administrator may be partly written.
        code = main([*argv, "--no-totp"])
        err = " ".join(capsys.readouterr().err.split())
        assert code != 0, err
        assert not host_file.exists(), err
        assert "UniqueViolationError" in err and "duplicate key" not in err, err
        assert "may be missing or incomplete" not in err, err
        return
    code = main([*argv, "--no-totp"])
    err = " ".join(capsys.readouterr().err.split())
    assert code == 2, err
    if where == "batch":
        assert not host_file.exists(), err
        assert "was removed from" in err and "Keep both" not in err, err
        assert "is taken (stand-in)" in err, (
            err
        )  # the batch's own refusal still reaches the operator
    else:
        assert host_file.read_bytes() == b"minted (stand-in)", err
        assert "Keep both, and do not delete either" in err, err


@host_file_platforms
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("shape", ["no store", "keyed leftovers"])
def test_a_failed_server_create_keeps_the_minted_key_and_names_it_to_the_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    shape: str,
    as_json: bool,
) -> None:
    # PR 2804 thirteenth hold. The eleventh hold removed the key after a server create that failed
    # over a database a probe read as holding no store schema, and the twelfth told the operator
    # to move a kept key aside and judge it by whether a re-run minted. Both rest on a "no store"
    # that a login which cannot see every schema also reads (round-3 finding 4), and the move could
    # overwrite another store's key (finding 3). Now a server create's failure keeps the key
    # whatever the database holds, names it, says to keep it, and moves or removes nothing. A
    # re-run then stops at the file rather than mint over it, or stops at the never-started chain.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main
    from messagefoundry.store import base
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.custody_host import MintedCustody
    from messagefoundry.store.store import StoreChainNeverStarted

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        # provision-admin refuses a secrets directory others can read before it reaches the mint.
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    host_file = secrets / custody_host.HOST_FILE_NAME
    created: list[bool] = []
    mints: list[Path] = []

    def _no_store() -> base.StoreNotFoundError:
        return base.StoreNotFoundError.server_schema(StoreBackend.POSTGRES, "mefor")

    async def _open(settings: StoreSettings, **kwargs: object) -> Store:
        if kwargs.get("create"):  # the create under the minted blob, which fails
            created.append(True)
            raise CipherError("the create failed (stand-in)")
        if kwargs.get("custody") is None:  # an open that resolves the host blob itself
            if not host_file.exists():
                raise HostCustodyMissing("no host blob and no handoff here (stand-in)")
            # A re-run over the kept key, answered as the real open answers it for each shape.
            if shape == "keyed leftovers":
                raise StoreChainNeverStarted("refusing to open the store: never started (stand-in)")
        # The pre-check's probe under its throwaway blob, and a re-run: no store schema seen.
        raise _no_store()

    def _ceremony(*_args: object, **_kwargs: object) -> MintedCustody:
        host_file.write_bytes(b"minted (stand-in)")
        mints.append(host_file)
        return MintedCustody(HostBlob(MasterKey.mint(), StoreId.mint()), host_file, b"wrap")

    async def _none_anywhere(*_args: object, **_kwargs: object) -> bool:
        return False  # the database's catalog, read whole, holds no store schema

    monkeypatch.setattr(base, "open_store", _open)
    monkeypatch.setattr(base, "server_store_schema_found_anywhere", _none_anywhere)
    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "postgres"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
        'schema_management = "auto"\n'  # the default, external, refuses before the mint here
        "[security]\nrequire_mfa = false\n"
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    argv.append("--no-totp")
    if as_json:
        argv.append("--json")
    code = main(argv)
    captured = capsys.readouterr()
    err = " ".join(captured.err.split())
    assert code == 2, err
    assert created == [True] and mints == [host_file], err
    # Kept, unchanged, and named, and the text says to keep it and the recovery key, removing
    # nothing (PR 2804 fourteenth hold, item 1).
    assert host_file.read_bytes() == b"minted (stand-in)", err
    assert f"so that key is kept in {host_file}" in err, err
    assert "was removed from" not in err, err
    assert "Keep both, and do not delete either" in err, err
    warning = err[err.index("WARNING:") :]
    assert not _advises_changing(warning), warning
    # The closing line never says nothing was written over a kept key, as text or as the --json
    # error object, and names the kept file (fourteenth hold, item 2).
    closing = captured.out if as_json else err[err.index("error:") :]
    if as_json:
        closing = json.loads(closing)["error"]
    closing = " ".join(closing.split())
    assert "nothing was written" not in closing, closing
    assert f"the store key minted for it is kept at {host_file}" in closing, closing
    # A re-run does not mint over the kept key.
    assert main([a for a in argv if a != "--json"]) == 2
    rerun = " ".join(capsys.readouterr().err.split())
    assert mints == [host_file] and host_file.read_bytes() == b"minted (stand-in)", rerun
    # It stops at the kept file, or at the store's never-started chain, as the warning says.
    stop = "already exists" if shape == "no store" else "the store's audit chain was never started"
    assert stop in rerun, rerun


# --- vault BACKLOG #8119: a server mint that fails before the key is used -------------------------


class _EmptyProvisionedStore:
    """A read-only server store whose schema is provisioned, with every table empty."""

    async def table_occupancy(self) -> dict[str, int]:
        return dict.fromkeys(("messages", "message_events", "audit_log", "users", "schema_meta"), 0)

    async def close(self) -> None:
        return None


@pytest.mark.parametrize("module", ["postgres", "sqlserver", "store"])
def test_every_writable_open_checks_the_pin_before_its_first_keyed_write(module: str) -> None:
    # Vault BACKLOG #8119 item 2 rests on this order: a minting open's failure before the pin
    # check passed is typed as one that sealed nothing, and its key is removed. So each backend's
    # open must call check_open_store_pin before bind_store_salt, the first step under the key.
    import importlib
    import inspect

    target = importlib.import_module(f"messagefoundry.store.{module}")
    cls = {
        "postgres": "PostgresStore",
        "sqlserver": "SqlServerStore",
        "store": "MessageStore",
    }[module]
    source = inspect.getsource(getattr(target, cls).open)
    pin = source.index("await check_open_store_pin(store)")
    assert pin < source.index("bind_store_salt("), module
    assert pin < source.index("checkpoint_cipher_invocations"), module


class _EmptyChain:
    """An audit chain with no row, as :func:`check_open_store_pin` reads one."""

    async def _audit_genesis_row(self) -> None:
        return None

    async def _audit_rows(self, *, limit: int) -> list[object]:
        return []


class _Pool:
    """An asyncpg pool stand-in that the open closes on its way out."""

    async def close(self) -> None:
        return None


@pytest.fixture
def fake_postgres(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """Run the real ``PostgresStore.open`` against a stand-in ``asyncpg``, failing where asked:
    ``pool`` inside the real ``_create_pool``, ``schema`` in the schema step once the pool and the
    store exist, and ``after the pin`` once the pin check has passed. Where the real driver is
    installed only its ``create_pool`` is replaced, so no cached tuple of driver errors can hold a
    stand-in class; the cached tuples are cleared before and after all the same."""
    import importlib.util

    from messagefoundry.auth import service
    from messagefoundry.store import base, postgres
    from messagefoundry.store.store import check_open_store_pin

    def clear_cached_errors() -> None:
        for cached in (
            base.store_call_errors,
            base.audit_write_errors,
            service._session_write_errors,
            service._passkey_read_errors,
        ):
            cached.cache_clear()

    def arm(failure: Exception, where: str) -> None:
        async def create_pool(**_kwargs: object) -> _Pool:
            if where == "pool":
                raise failure
            return _Pool()

        if importlib.util.find_spec("asyncpg") is not None:
            import asyncpg

            monkeypatch.setattr(asyncpg, "create_pool", create_pool)
        else:
            driver = types.ModuleType("asyncpg")
            driver.create_pool = create_pool  # type: ignore[attr-defined]
            for name in ("PostgresError", "InterfaceError", "InternalClientError"):
                setattr(driver, name, type(name, (Exception,), {}))
            monkeypatch.setitem(sys.modules, "asyncpg", driver)
        monkeypatch.setattr(postgres, "_build_ssl", lambda _settings, posture=None: None)

        async def ensure_schema(_store: object, **_kwargs: object) -> None:
            if where == "schema":
                raise failure

        async def pin(_store: object) -> None:
            await check_open_store_pin(_EmptyChain())  # type: ignore[arg-type]
            raise failure

        monkeypatch.setattr(postgres.PostgresStore, "_ensure_schema", ensure_schema)
        monkeypatch.setattr(postgres, "check_open_store_pin", pin)

    clear_cached_errors()
    yield arm
    clear_cached_errors()


class _DriverError(Exception):
    """A server driver's error as ``driver_sqlstate`` reads one: a ``sqlstate`` attribute."""

    def __init__(self, sqlstate: str) -> None:
        super().__init__(f"driver error {sqlstate} (stand-in)")
        self.sqlstate = sqlstate


def _open_failure(case: str) -> Exception:
    """The error each case's backend open raises."""
    import socket

    from messagefoundry.config.tls_policy import InsecureHopRefused
    from messagefoundry.store.store import (
        StoreCreateBatchFailedBeforeKeyUse,
        StoreIdPinRefusedBeforeWrite,
    )

    return {
        "refused address": ConnectionRefusedError("the server did not answer (stand-in)"),
        "unresolved name": socket.gaierror("no such host (stand-in)"),
        "hop refused": InsecureHopRefused("the store hop was refused (stand-in)"),
        "login refused": _DriverError("28P01"),
        "not established": _DriverError("08001"),
        "lost mid-open": _DriverError("08006"),
        "connection reset": ConnectionResetError("reset (stand-in)"),
        "runtime": RuntimeError("an engine refusal (stand-in)"),
        "pin refusal": StoreIdPinRefusedBeforeWrite("refusing to open the store (stand-in)"),
        "batch": StoreCreateBatchFailedBeforeKeyUse(_collision()),
    }.get(case, ConnectionRefusedError("the server did not answer (stand-in)"))


#: The failures only a connection's establishment raises: typed on a minting server open.
_BEFORE_CONNECTING = (
    "refused address",
    "unresolved name",
    "hop refused",
    "login refused",
    "not established",
)


@pytest.mark.parametrize(
    ("case", "where"),
    [
        *((case, "pool") for case in _BEFORE_CONNECTING),
        ("lost mid-open", "pool"),
        ("connection reset", "pool"),
        ("runtime", "pool"),
        ("runtime", "schema"),
        ("refused address", "schema"),  # a later dial in the same open, once the pool was built
        ("login refused", "schema"),
        ("refused address", "after the pin"),
        ("not minting", "pool"),
        ("sqlite", "pool"),
        ("pin refusal", "schema"),
        ("batch", "schema"),
    ],
)
def test_only_a_failure_before_connecting_is_typed_on_a_minting_server_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_postgres: Any, case: str, where: str
) -> None:
    # Vault BACKLOG #8119 item 2, under the Manager's ruling of 2026-11-10: removing a minted key
    # rests on where and how the open failed, never on an ordering nothing enforces end to end.
    # Only a failure raised while the backend built its pool, before the store that holds the
    # cipher existed, and of a class only a failed dial raises, is typed as one that sealed
    # nothing, so provision-admin removes the void key. Every other failure keeps the error, and
    # the key, as it was: a RuntimeError, a connection lost or reset, the same dial classes once
    # the pool was built, every other open, and every failure once the pin check passed.
    import asyncio

    from messagefoundry.store import base
    from messagefoundry.store.store import StoreCreateBatchFailedBeforeKeyUse

    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(tmp_path))
    failure = _open_failure(case)
    fake_postgres(failure, where)
    backend = StoreBackend.SQLITE if case == "sqlite" else StoreBackend.POSTGRES
    settings = _settings(tmp_path, backend=backend, server="db.invalid", database="mefor")
    if case == "sqlite":

        async def _sqlite_open(_settings: StoreSettings, **_kwargs: object) -> Store:
            raise failure

        monkeypatch.setattr(base, "_open_backend", _sqlite_open)
    blob = HostBlob(MasterKey.mint(), StoreId.mint())
    wrap = b"" if case == "not minting" else b"wrap"
    with pytest.raises(Exception) as raised:
        asyncio.run(open_store(settings, create=True, custody=blob, recovery_wrap=wrap))
    if case in _BEFORE_CONNECTING and where == "pool":
        assert isinstance(raised.value, StoreCreateBatchFailedBeforeKeyUse), raised.value
        assert raised.value.failure is failure and raised.value.__cause__ is failure
    else:
        assert raised.value is failure


@host_file_platforms
@pytest.mark.parametrize("after_the_pin", [False, True])
@pytest.mark.parametrize("schema", ["auto", "external"])
@pytest.mark.parametrize("failure", ["hop refused", "runtime"])
def test_a_server_create_that_fails_before_connecting_removes_the_minted_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fake_postgres: Any,
    after_the_pin: bool,
    schema: str,
    failure: str,
) -> None:
    # Vault BACKLOG #8119 item 2, through provision-admin and the real open down to the real
    # PostgresStore._create_pool: a hop refusal while the pool is built, before the store that
    # holds the cipher exists, wrote nothing under the minted key, so the key is removed and the
    # next run mints a new one rather than stop at the file. Kept, as before: an arbitrary
    # RuntimeError there, whose class proves nothing (the Manager's ruling of 2026-11-10), and a
    # failure after the pin check passed, where the open may have written. Under auto the probe
    # finds no store schema; under external, the server default, it finds a provisioned schema
    # with an empty chain and no data, the default's one way to a mint.
    from messagefoundry import __main__ as cli
    from messagefoundry.__main__ import main
    from messagefoundry.store import base
    from messagefoundry.store.custody_host import MintedCustody

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    if sys.platform != "win32":
        secrets.chmod(0o700)
    monkeypatch.setenv("MEFOR_SECRETS_DIRECTORY", str(secrets))
    host_file = secrets / custody_host.HOST_FILE_NAME
    fake_postgres(_open_failure(failure), "after the pin" if after_the_pin else "pool")
    real_open_backend = base._open_backend

    async def _open_backend(settings: StoreSettings, **kwargs: Any) -> Any:
        if kwargs.get("read_only"):  # the pre-check's probe
            if schema == "external":
                return _EmptyProvisionedStore()
            raise base.StoreNotFoundError.server_schema(StoreBackend.POSTGRES, "mefor")
        return await real_open_backend(settings, **kwargs)

    def _ceremony(*_args: object, **_kwargs: object) -> MintedCustody:
        host_file.write_bytes(b"minted (stand-in)")
        return MintedCustody(HostBlob(MasterKey.mint(), StoreId.mint()), host_file, b"wrap")

    async def _none_anywhere(*_args: object, **_kwargs: object) -> bool:
        return False

    monkeypatch.setattr(base, "_open_backend", _open_backend)
    monkeypatch.setattr(base, "server_store_schema_found_anywhere", _none_anywhere)
    monkeypatch.setattr(custody_host, "mint_host_custody", _ceremony)
    monkeypatch.setattr(cli, "_read_new_password", lambda _prompt: "correct horse battery")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "messagefoundry.toml").write_text(
        '[store]\nbackend = "postgres"\nkey_provider = "host"\n'
        'server = "db.invalid"\ndatabase = "mefor"\nusername = "mefor"\n'
        f'schema_management = "{schema}"\n'
        "[security]\nrequire_mfa = false\n"
    )
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: True))
    argv = ["provision-admin", "--username", "site-admin", "--email", "ops@example.invalid"]
    code = main([*argv, "--no-totp"])
    err = " ".join(capsys.readouterr().err.split())
    if failure == "hop refused":
        assert code == 2, err
        assert "the store hop was refused (stand-in)" in err, err  # the open's own refusal
    else:
        assert code != 0, err  # the dispatch floor, as any unrecognised open failure ends
    if after_the_pin or failure == "runtime":
        assert host_file.read_bytes() == b"minted (stand-in)", err
        assert "Keep both, and do not delete either" in err, err
    else:
        assert not host_file.exists(), err
        assert "was removed from" in err and "Keep both" not in err, err


def test_a_custody_directory_that_could_not_be_checked_says_so_with_its_own_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where the check of the custody directory could not be made, the refusal says it could not
    be checked, not that it is not restricted, and carries the refusal's own remedy, not the
    owner-and-mode remedy, which would not clear it (vault BACKLOG #5657). The control is an
    ordinary finding, which keeps "is not restricted" and that remedy."""
    custody_dir = tmp_path / "custody"
    custody_dir.mkdir()
    environ = {"MEFOR_CUSTODY_DIRECTORY": str(custody_dir)}
    reason = restricted_file.MOUNT_TABLE_UNREAD
    monkeypatch.setattr(
        restricted_file,
        "broad_access_problem",
        lambda *a, **k: restricted_file.UncheckedProblem(reason),
    )
    refusal = custody_host._own_directory_refusal(environ)
    assert refusal == (
        f"the custody directory MEFOR_CUSTODY_DIRECTORY names could not be fully checked: {reason}"
    ), refusal
    assert "mode 0700" not in refusal and "Restrict it" not in refusal, refusal

    monkeypatch.setattr(
        restricted_file, "broad_access_problem", lambda *a, **k: "Everyone may read it"
    )
    control = custody_host._own_directory_refusal(environ)
    assert control is not None
    assert control.startswith(
        "the custody directory MEFOR_CUSTODY_DIRECTORY names is not restricted: "
        "Everyone may read it. "
    ), control
    assert "mode 0700" in control or "Restrict it" in control, control
