# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The engine's secret-class settings, and the one accessor that reads them (vault BACKLOG #2595).

Step 3 of #2595 is one protected channel for a Windows service's secrets. This module is its first
slice: a single list of the secret-class setting names, a **secrets directory** that holds one file
per setting, and one accessor, :func:`secret_settings` (:func:`secret_setting` for one name), that
the readers of those settings go through. The design is ADR 0214.

* **Where a value comes from.** The file named after the setting in the secrets directory, when the
  directory is configured and holds one; otherwise the environment variable of the same name. The
  directory wins, so a site can move a secret out of the environment one setting at a time.
* **Where the directory is.** ``MEFOR_SECRETS_DIRECTORY``, an absolute path. It names a directory,
  not a secret. Unset, no directory is read and every setting comes from the environment, as before
  this slice.
* **What is refused.** Every refusal raises :class:`SecretsDirectoryError`, at every enforcement
  setting, because a channel built to be protected has no reason to read an unprotected file: a
  relative path or one that is not a directory; a directory, or a file in it, that a known broad
  group can read or change (:func:`messagefoundry.restricted_file.broad_access_problem`, the check
  the store key file already gets); a junction or link in any folder above the directory, whoever
  can change it, or on Windows a directory on a ``subst`` drive (vault BACKLOG #4708); a file whose
  name is not a setting the directory supplies, so a mistyped name does not silently fall back to
  the environment; an empty file, one that is not UTF-8, or one over :data:`MAX_FILE_BYTES`. That
  is at least what is refused; ``_link_above`` and ``_read_unfollowed`` name more.
* **The store key is not read from here as a setting.** A file named for the store key, or for its
  retired keys, is refused. The key custody host blob and its handoff (:data:`CUSTODY_FILE_NAMES`)
  may sit here, and the listing passes over them: with :data:`CUSTODY_DIRECTORY_VARIABLE` unset,
  the ``host`` key provider reads them itself (:mod:`messagefoundry.store.custody_host`, vault
  BACKLOG #3411), checking each as a key file. With it set, the provider reads them in the
  directory that variable names instead, and a key file left here is not checked as one: its
  name alone refuses another key provider, and a read or a mint while that directory holds
  neither file.

**What this slice does not do**, at least: refuse a secret found in the environment (slice B
later made the NSSM reading in :mod:`messagefoundry.serviceenv` refuse some, as that module
says);
create the directory (the Windows service installer does, slice C, and names it to the service);
wrap a file with DPAPI (a plain file restricted by
its access list is the control, and whether a Windows file is also wrapped waits on a spike); and
read a variable a library reads for itself, such as ``PGPASSWORD``. (The Vault clients read no
``VAULT_TOKEN`` at all, BACKLOG #2851: their token is ``MEFOR_*_VAULT_TOKEN``, from here or the
environment.)

Messages here name settings and file names, never a value.
"""

from __future__ import annotations

import ctypes
import errno
import os
import re
import stat
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

__all__ = [
    "CUSTODY_DIRECTORY_VARIABLE",
    "CUSTODY_FILE_NAMES",
    "DIRECTORY_SETTING_NAMES",
    "KEY_CLASS_NAMES",
    "MAX_FILE_BYTES",
    "SECRETS_DIRECTORY_VARIABLE",
    "SECRET_SETTING_NAMES",
    "VALUE_PREFIX",
    "SecretsDirectory",
    "SecretsDirectoryError",
    "is_value_name",
    "open_secrets_directory",
    "secret_setting",
    "secret_settings",
    "vault_token_unset",
]

#: The variable that names the secrets directory. A path, not a secret.
SECRETS_DIRECTORY_VARIABLE: Final = "MEFOR_SECRETS_DIRECTORY"

#: The store key and its decrypt-only retired keys. Either one decrypts the store.
KEY_CLASS_NAMES: Final[tuple[str, ...]] = (
    "MEFOR_STORE_ENCRYPTION_KEY",
    "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED",
)

#: The secret-class settings the secrets directory may supply: every one but the store key's. Part
#: of :data:`SECRET_SETTING_NAMES`, spelled out here so a reader that takes the names the directory
#: supplies takes them from an identifier with no word in it that CodeQL's clear-text-logging query
#: reads as a secret (the reason ``serviceenv`` gives for its own names).
DIRECTORY_SETTING_NAMES: Final[tuple[str, ...]] = (
    "MEFOR_STORE_PASSWORD",
    "MEFOR_AUTH_AD_BIND_PASSWORD",
    "MEFOR_AUTH_OIDC_CLIENT_SECRET",
    "MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY",
    "MEFOR_AUTH_OIDC_CLIENT_PRIVATE_KEY_PASSWORD",
    "MEFOR_ALERTS_EMAIL_PASSWORD",
    "MEFOR_API_TLS_KEY_PASSWORD",
    "MEFOR_STORE_VAULT_TOKEN",
    "MEFOR_SECRETS_VAULT_TOKEN",
    "MEFOR_AI_API_KEY",
)

#: Every secret-class setting the engine reads, by its environment name. The one list:
#: :mod:`messagefoundry.serviceenv` takes its two lists from it, and
#: ``tests/test_service_env_secrets.py`` holds it to the settings' own lists of secrets. A
#: connection secret an operator names through ``env()`` is not here, because its name is the
#: operator's; the directory supplies those under :data:`VALUE_PREFIX`.
SECRET_SETTING_NAMES: Final[tuple[str, ...]] = (*KEY_CLASS_NAMES, *DIRECTORY_SETTING_NAMES)

#: The key custody host blob and the handoff an administrator writes for the service's first start
#: (vault BACKLOG #3411). They are not settings: the ``host`` key provider reads them by these names,
#: in this directory when it is set, so the listing passes over them.
CUSTODY_FILE_NAMES: Final[tuple[str, str]] = ("master.key", "handoff.key")

#: The variable that names a custody directory of its own for those two files (vault BACKLOG
#: #3411, ADR 0214's 2026-11-22 amendment). Set, it wins over this directory for them. A path, not
#: a secret.
CUSTODY_DIRECTORY_VARIABLE: Final = "MEFOR_CUSTODY_DIRECTORY"

#: The prefix of an ``env()`` value's variable, ``MEFOR_VALUE_<KEY>``. A file in the directory with
#: this prefix supplies that value. ``config.environments.VALUE_ENV_PREFIX`` is this constant.
VALUE_PREFIX: Final = "MEFOR_VALUE_"

#: The largest file the directory may hold. Room for a PEM private key; a password needs far less.
MAX_FILE_BYTES: Final = 64 * 1024

#: The remedy every access refusal ends with.
_REMEDY: Final = (
    "Restrict it to SYSTEM, Administrators and the account the engine runs as, as plain files and "
    "directories rather than links or other reparse points, so outside a cloud-synced folder such "
    "as OneDrive (Windows: in a folder no broad group may delete a file in or "
    "change the access list of; POSIX: the engine's own account, mode 0700 for the directory and "
    "0600 for a file, in a folder that account or root owns and only it may write, or that has "
    "the sticky bit), with no junction, link or subst drive above them at all. The key-file check "
    "alone passes a junction or link, and the folder holding or above one, that no account the "
    "check does not trust can change (it trusts at least SYSTEM and Administrators on Windows, "
    "root on POSIX, and the engine's own account unless it is Local service or Network service, "
    "or cannot be read), but the secrets directory refuses every one"
)


class SecretsDirectoryError(ValueError):
    """The secrets directory, or a file in it, cannot be used. Never carries a value.

    A ``ValueError``, so a settings load reports it the way it reports a bad setting."""


def _name_key(name: str) -> str:
    """``name`` as the platform compares file names: upper-cased on Windows, as written elsewhere."""
    return name.upper() if sys.platform == "win32" else name


#: An ``env()`` value's file name: the prefix, then letters, digits and underscores, as a variable
#: name is spelled. Anything else is refused, so a name printed in a refusal is plain text. Spelled
#: as a literal, with :data:`VALUE_PREFIX` in it, so the static ReDoS scanner can read it.
_VALUE_NAME = re.compile(r"MEFOR_VALUE_[A-Za-z0-9_]+")

#: Every name the directory may hold is ASCII letters, digits and underscores. A name is held to
#: that BEFORE it is case-folded, because ``str.upper`` maps some non-ASCII letters onto ASCII ones.
_FILE_NAME = re.compile(r"[A-Za-z0-9_]+")


def is_value_name(key: str) -> bool:
    """Whether ``key`` names an ``env()`` value."""
    return _VALUE_NAME.fullmatch(key) is not None


#: The file names the directory may hold, as the platform compares them, and the store key's.
_ALLOWED_KEYS: Final = frozenset(_name_key(name) for name in DIRECTORY_SETTING_NAMES)
_STORE_KEY_KEYS: Final = frozenset(_name_key(name) for name in KEY_CLASS_NAMES)
_CUSTODY_KEYS: Final = frozenset(_name_key(name) for name in CUSTODY_FILE_NAMES)


def _check(path: Path, what: str, *, directory: bool = False) -> None:
    """Refuse ``path`` when a known broad group can reach it: the rule key files get. For the
    directory, a broad right to delete a file inside it is refused too, since deleting a file sends
    its setting back to the environment. The directory's own check walks the folders above it; a
    file's does not walk them again, because the directory that holds it is the one just judged
    (on POSIX that directory's owner and mode are still read for each file). An answer typed
    :class:`~messagefoundry.restricted_file.UncheckedProblem`, as at least the unread Linux mount
    table gives, is refused as not fully checked,
    with its own remedy rather than :data:`_REMEDY` (vault BACKLOG #5657)."""
    from messagefoundry.restricted_file import UncheckedProblem, broad_access_problem

    problem = broad_access_problem(path, directory=directory, holder_judged=not directory)
    if isinstance(problem, UncheckedProblem):
        raise SecretsDirectoryError(f"{what} could not be fully checked: {problem}")
    if problem is not None:
        raise SecretsDirectoryError(f"{what} is not restricted: {problem}. {_REMEDY}")


def _cite(entry: str, position: int, total: int) -> str:
    """``entry`` as a refusal may print it. A name that names no setting may hold a value typed in
    the wrong place, with or without an ``=``, so it is cited by its position in name order and
    never spelled. Where the part before an ``=`` is a setting's exact name, that name is given too,
    since it is no secret and says what the file was meant to be."""
    shown = f"entry {position} of {total} in name order"
    before, equals, _ = entry.partition("=")
    if equals and _name_key(before) in _ALLOWED_KEYS | _STORE_KEY_KEYS:
        return f"{shown} ({before} followed by '=' and more, which is left out)"
    return shown


#: Why a file the listing named cannot be read: it is gone.
_REMOVED: Final = "was removed after the directory was listed; start again"


def _reason(exc: BaseException) -> str:
    """``exc`` as a refusal may print it: its text, never the file name it carries."""
    return getattr(exc, "strerror", None) or type(exc).__name__


#: A drive letter as ``Path.drive`` ends with it, after any ``\\?\`` or ``\\.\`` prefix.
_DRIVE_LETTER = re.compile(r"(?:[\\/]{2}[?.][\\/])?([A-Za-z]:)")

#: A mapped network drive's answer: its redirector, ``\;``, the drive letter it maps (captured, for
#: the caller to compare), a hexadecimal logon id and ``\``. Applied with ``.match``, from the start.
#: ``re.ASCII`` keeps the case-blind letter to ``A`` to ``Z``, as ``_DRIVE_LETTER`` reads it: a
#: Kelvin sign or long s would otherwise match and casefold to ``k`` or ``s``.
_REDIRECTOR = re.compile(r"\\Device\\[^\\]+\\;([A-Za-z]:)[0-9A-Fa-f]+\\", re.IGNORECASE | re.ASCII)

#: The remedy a junction, link, mounted volume or ``subst`` drive on the directory's path ends with.
_REAL_PATH: Final = (
    "Name it by its real path, with no junction, link, mounted volume or subst drive on it"
)

#: The remedy a folder above the directory that is a reparse point of an unread kind ends with.
#: Such a folder sits at its real path, so naming it otherwise does not help; moving out of it does.
_OUT_OF_IT: Final = (
    "Move the directory out of it, for example out of a cloud-synced folder such as OneDrive, to "
    "plain folders with no junction, link, mounted volume or subst drive on their path"
)


def _drive_stands_for_a_folder(answer: str | None, letter: str) -> bool:
    """Whether ``answer``, what ``QueryDosDeviceW`` says the drive ``letter`` (``Z:``) stands for,
    names a folder rather than a whole volume or a network share: a ``subst`` drive
    (``\\??\\C:\\x``), or a drive defined by a raw NT target with a path past its device
    (``\\Device\\HarddiskVolume3\\x``), as ``DefineDosDeviceW`` can make without ``subst``. A real
    volume answers its device alone (``\\Device\\HarddiskVolume3``), and a mapped network drive its
    redirector, then ``;``, this same drive letter and a hexadecimal logon id, then ``\\``
    (``\\Device\\LanmanRedirector\\;Z:000000000001a2b3\\host\\share``). A local folder could spell
    ``;Z`` and then a stream suffix (``;Z::$INDEX_ALLOCATION``), but not a ``:`` followed by hex
    digits alone and a ``\\``, since that names a data stream, not a folder to pass through. Any
    other answer is read as a folder, so a form this does not know is refused rather than passed,
    a redirector answering in another form included (vault BACKLOG #4708). ``None``, no device, is
    not. Kept free of I/O so the decision is testable everywhere."""
    if answer is None:
        return False
    if answer.startswith("\\??\\"):
        return True
    if re.fullmatch(r"\\Device\\[^\\]+", answer):
        return False
    redirector = _REDIRECTOR.match(answer)
    return redirector is None or redirector.group(1).casefold() != letter.casefold()


def _query_drive(letter: str) -> str | None:
    """What ``QueryDosDeviceW`` says the drive ``letter`` stands for, whole, or ``None`` when no
    device is behind it. Raises ``OSError`` on any other failure, and off Windows. The reader
    :func:`messagefoundry.auth.anchor_path.query_drive_target` uses, kept whole here because that
    one answers ``None`` for a raw NT target."""
    if sys.platform != "win32":  # pragma: no cover - guard for the type checker on POSIX
        raise OSError("the drive target is read only on Windows")
    from messagefoundry.auth.anchor_path import _ERROR_FILE_NOT_FOUND, _query_dos_device

    buf = ctypes.create_unicode_buffer(1024)
    if not _query_dos_device()(letter, buf, len(buf)):
        error = ctypes.get_last_error()
        if error == _ERROR_FILE_NOT_FOUND:
            return None
        raise ctypes.WinError(error, f"Win32 error {error} ({ctypes.FormatError(error).strip()})")
    return buf.value


def _link_above(path: Path) -> str | None:
    """Why the folders above ``path`` cannot be used, with its remedy, or ``None``.

    A ``..`` part is refused first: Windows reads it by spelling, so a walk of the parts as written
    could pass over a folder the path reaches. On Windows a ``subst`` drive, or a drive defined by a
    raw NT target with a folder past its device (:func:`_drive_stands_for_a_folder`), stands for
    another folder, whose own path is not on ``path``, so a directory on one is refused, and so are
    a device path that is not a drive letter, share or volume path, such as ``\\\\?\\GLOBALROOT``,
    whose folders lstat cannot read, and a part below the drive with a ``:`` in it, which the walk
    could not join as written. A volume path (``\\\\?\\Volume{...}``) is walked as a volume.
    Then each folder
    from below the drive, share or root down to the one that holds ``path`` is read without
    following it, top down, so each read passes only through folders already shown not to be
    links. Any junction, link or folder a volume is mounted on there is refused, whoever can change
    it (vault BACKLOG #4708), and so is a reparse point whose kind could not be read. ``path``
    itself is the access check's to judge. A folder that is missing ends the walk with ``None``, so
    the probe that follows reports a path that does not exist as it always has. A network share's
    own folders, on its server, are not read here. A folder is named by its place on the path,
    never spelled, as every refusal here names no path."""
    from messagefoundry.restricted_file import names_another_path

    if ".." in path.parts:
        return f"its path has a '..' part. {_REAL_PATH}"
    if sys.platform == "win32":
        from messagefoundry.auth.anchor_path import _strip_win_prefix

        # A device path other than a drive letter, share or volume (``\\?\GLOBALROOT``,
        # ``\\?\Global``, a DOS device name) reaches folders this walk cannot read.
        if _strip_win_prefix(str(path)) is None:
            return (
                "its path is a device path, such as \\\\?\\GLOBALROOT, that is not a drive letter, "
                "share or volume path, and whose folders this check does not read. Name it by a "
                "drive letter or share path instead, with no junction, link, mounted volume or "
                "subst drive on it"
            )
        # pathlib restarts a joined path at a part with a drive-like prefix (``a::$DATA``), so
        # the walk below would read a folder on another drive; Windows reads it as a stream.
        if any(":" in part for part in path.parts[1:]):
            return f"a part of its path below the drive has a stream suffix (':'). {_REAL_PATH}"
        letter = _DRIVE_LETTER.fullmatch(path.drive)
        if letter is not None:
            try:
                answer = _query_drive(letter.group(1))
            except OSError as exc:
                return f"its drive could not be read ({_reason(exc)}). {_REAL_PATH}"
            if _drive_stands_for_a_folder(answer, letter.group(1)):
                return (
                    "it is on a subst drive, or a drive defined to stand for a folder, rather "
                    f"than for a whole volume. {_REAL_PATH}"
                )
    folder = Path(path.anchor)
    above = path.parts[1:-1]
    for depth, part in enumerate(above, start=1):
        folder = folder / part
        which = f"folder {depth} of the {len(above)} above it, counting down from the drive or root"
        try:
            status = os.lstat(folder)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            return (
                f"{which} could not be examined ({_reason(exc)}). Give the account the engine "
                "runs as the right to reach it (Windows: to read its attributes; POSIX: to "
                "search the folder that holds it)"
            )
        if names_another_path(status):
            return f"{which} is a junction, link or mounted volume. {_REAL_PATH}"
        attributes = getattr(status, "st_file_attributes", 0)
        if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT and not getattr(
            status, "st_reparse_tag", 0
        ):
            return f"{which} is a reparse point whose kind could not be read. {_OUT_OF_IT}"
    return None


def _read_capped(fd: int) -> bytes:
    """Up to one byte past :data:`MAX_FILE_BYTES` from the open ``fd``. Raises ``OSError``."""
    chunks: list[bytes] = []
    left = MAX_FILE_BYTES + 1
    while left > 0:
        chunk = os.read(fd, left)
        if not chunk:
            break
        chunks.append(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def _utf8(raw: bytes) -> str | None:
    """``raw`` as text, or ``None`` when it is not UTF-8. utf-8-sig drops the byte-order mark an
    editor such as Notepad may write first. The decode error, which holds the bytes, ends here."""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


def _read_unfollowed(path: Path, what: str) -> bytes:
    """The capped bytes of ``path``, read through a descriptor opened without following a link
    (:func:`~messagefoundry.restricted_file.open_unfollowed_for_read`) and judged through it
    before the read: a regular file and no reparse point, the file the name names now, and the
    file's own access, read through the descriptor: on Windows its owner and access list
    (:func:`~messagefoundry.restricted_file.handle_access_problem`), on POSIX its owner and mode.
    The directory that holds it is judged by name, as the access check before the open judged it.
    ``what`` names the file in a refusal, which is raised outside any handler, so it carries no
    ``__context__`` naming the file."""
    from messagefoundry.restricted_file import (
        _posix_own_problem,
        handle_access_problem,
        open_unfollowed_for_read,
    )

    problem: str | None = None
    # lstat does not follow a link. A FIFO or a device named for a setting would block the read
    # for good, so it is refused before the open; one swapped in after this is refused below.
    try:
        named = os.lstat(path)
    except FileNotFoundError:
        problem = _REMOVED
    except (OSError, ValueError) as exc:  # ValueError: a name with a NUL in it
        problem = f"could not be examined ({_reason(exc)})"
    else:
        if not stat.S_ISREG(named.st_mode):
            problem = "is not a regular file"
    if problem is not None:
        raise SecretsDirectoryError(f"{what} {problem}")
    fd = -1
    try:
        fd = open_unfollowed_for_read(path)
    except FileNotFoundError:
        problem = _REMOVED
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):  # EMLINK: what FreeBSD answers
            problem = "was replaced by a link after it was checked; start again"
        else:
            problem = f"could not be read ({_reason(exc)})"
    # A path or handle ctypes cannot pass to the Windows open, which is no OSError.
    except ctypes.ArgumentError as exc:
        problem = f"could not be read ({_reason(exc)})"
    if problem is not None:
        raise SecretsDirectoryError(f"{what} {problem}")
    raw: bytes | None = None
    # The close sits inside the handler, as the ``with`` of the read before #4708 did, so a close
    # that fails is a refusal too, never an uncaught error.
    # A refusal already decided is kept when the close then fails, so its reason is not lost.
    try:
        try:
            opened = os.fstat(fd)
            if getattr(opened, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                # Opened as itself: a link swapped in after the check, or a reparse point the probe
                # by name did not show, which this check does not pass either way.
                problem = "is a link or another reparse point, which is not read"
            elif not stat.S_ISREG(opened.st_mode):
                problem = "is not a regular file"
            else:
                if sys.platform == "win32":
                    import msvcrt

                    own = handle_access_problem(msvcrt.get_osfhandle(fd))
                else:
                    own = _posix_own_problem(
                        mode=opened.st_mode, uid=opened.st_uid, euid=os.geteuid()
                    )
                if own is not None:
                    problem = f"is not restricted: {own}. {_REMEDY}"
            if problem is None and not os.path.samestat(os.lstat(path), opened):
                problem = "was replaced after it was checked; start again"
            if problem is None:
                raw = _read_capped(fd)
        finally:
            os.close(fd)
    except FileNotFoundError:
        problem = problem or _REMOVED
    except (OSError, ctypes.ArgumentError) as exc:
        problem = problem or f"could not be read ({_reason(exc)})"
    if problem is None and raw is not None:
        return raw
    raise SecretsDirectoryError(f"{what} {problem}")


@dataclass(frozen=True, slots=True)
class SecretsDirectory:
    """A secrets directory whose own access was checked when it was opened.

    Build one with :func:`open_secrets_directory`. Each read checks the file it reads, so a file
    changed after the open is judged as it is now."""

    path: Path
    #: The file names found when the directory was opened, as the platform compares them, mapped to
    #: the name as it is spelled on disk.
    names: Mapping[str, str]

    def read(self, name: str) -> str | None:
        """The value of setting ``name`` from its file, or ``None`` when the directory has none.

        ``name`` must be one of :data:`DIRECTORY_SETTING_NAMES` or start with :data:`VALUE_PREFIX`.
        Raises :class:`SecretsDirectoryError` for a file that cannot be used."""
        if name not in DIRECTORY_SETTING_NAMES and not is_value_name(name):
            raise ValueError(f"{name} is not a setting the secrets directory supplies")
        on_disk = self.names.get(_name_key(name))
        if on_disk is None:
            return None
        return self._read_file(on_disk)

    def read_values(self) -> dict[str, str]:
        """Every ``env()`` value the directory supplies, keyed by its variable name as spelled on
        disk (``MEFOR_VALUE_<KEY>``)."""
        return {
            on_disk: self._read_file(on_disk)
            for key, on_disk in sorted(self.names.items())
            if is_value_name(key)
        }

    def _read_file(self, on_disk: str) -> str:
        path = self.path / on_disk
        what = f"the secrets directory's file {on_disk}"
        # Each refusal below is raised outside any exception handler, so it carries no __context__.
        # An OSError names only the file; a UnicodeDecodeError keeps the file's bytes on .object,
        # which a refusal raised inside its handler would carry along (BACKLOG #2307 states the rule).
        # A file removed since the listing is reported as that, not as an access problem. lexists
        # does not follow a link, so it may run before the access check.
        if not os.path.lexists(path):
            raise SecretsDirectoryError(f"{what} {_REMOVED}")
        # The access check before anything that follows a link: it refuses a link without
        # following it, on every platform, and following one would open whatever it names as the
        # engine's account, a UNC share included. The file itself is then opened without following
        # a link, and what was opened is judged again through its handle (vault BACKLOG #4708), so
        # a file swapped in after this check is not read unjudged. That covers the file's own name
        # only: a link swapped in for the directory, or a folder above it, after the directory was
        # opened is still followed by the open.
        _check(path, what)
        raw = _read_unfollowed(path, what)
        if len(raw) > MAX_FILE_BYTES:
            raise SecretsDirectoryError(f"{what} is larger than {MAX_FILE_BYTES} bytes")
        text = _utf8(raw)
        if text is None:
            raise SecretsDirectoryError(f"{what} is not UTF-8 text")
        # A file written by an editor or `echo` ends with a line break nobody meant as part of the
        # value. Only line breaks are dropped: a space may be part of a password.
        text = text.rstrip("\r\n")
        if not text:
            raise SecretsDirectoryError(
                f"{what} is empty. Write the value into it, or remove the file to read the "
                "environment instead"
            )
        return text


def open_secrets_directory(environ: Mapping[str, str] | None = None) -> SecretsDirectory | None:
    """The secrets directory ``MEFOR_SECRETS_DIRECTORY`` names, checked, or ``None`` when unset.

    ``environ`` defaults to this process's environment. Raises :class:`SecretsDirectoryError` when
    the directory is named and cannot be used: at least a relative path, a path that is not a
    directory, a link, a path with a junction or link in any folder above the directory, whoever
    can change it, a directory a known broad group can read or change, or a file in it whose
    name is not a setting the directory supplies."""
    environ = os.environ if environ is None else environ
    raw = environ.get(SECRETS_DIRECTORY_VARIABLE, "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        raise SecretsDirectoryError(
            f"{SECRETS_DIRECTORY_VARIABLE} must be an absolute path; a relative one would depend "
            "on the directory the engine starts in"
        )
    what = f"the secrets directory {SECRETS_DIRECTORY_VARIABLE} names"
    unusable = f"{what} is not a directory, or does not exist"
    # First, so no probe below passes through a junction or link above the directory.
    above = _link_above(path)
    if above is not None:
        raise SecretsDirectoryError(f"{what} is refused: {above}")
    # The order SecretsDirectory._read_file keeps, for the reason its comment gives: only probes that
    # do not follow a link on the named path itself run before the access check, and they say first
    # what is missing or a plain file.
    if not os.path.lexists(path) or path.is_file(follow_symlinks=False):
        raise SecretsDirectoryError(unusable)
    # The directory first: a group that can add a file to it can supply a setting, whatever the
    # access list of the file it adds.
    _check(path, what, directory=True)
    if not path.is_dir():  # what the access check passed is not a directory after all
        raise SecretsDirectoryError(unusable)
    try:
        entries = sorted(os.listdir(path))
    except OSError as exc:
        raise SecretsDirectoryError(
            f"{what} could not be listed ({exc.strerror or type(exc).__name__})"
        ) from exc
    names: dict[str, str] = {}
    folded: dict[str, str] = {}
    refused: list[str] = []
    for position, entry in enumerate(entries, start=1):
        if entry.startswith("."):
            continue  # a hidden file, such as an editor's swap file, names no setting
        if _name_key(entry) in _CUSTODY_KEYS:
            continue  # the host provider's own files, read and checked by that provider
        if _FILE_NAME.fullmatch(entry) is None:
            refused.append(_cite(entry, position, len(entries)))
            continue
        key = _name_key(entry)
        if key in _STORE_KEY_KEYS:
            raise SecretsDirectoryError(
                f"{what} holds a file named {entry}. The store key is not read from the secrets "
                "directory: keep it in a DPAPI-protected key file ([store].encryption_key_file, "
                "made with `messagefoundry protect-key`) and remove that file"
            )
        if key in _ALLOWED_KEYS or is_value_name(key):
            # env() keys are matched lower-cased, so two files that differ only in case would
            # supply one value with no way to tell which.
            twin = folded.setdefault(key.lower(), entry)
            if twin != entry:
                raise SecretsDirectoryError(
                    f"{what} holds both {twin} and {entry}, which name one setting. Remove one"
                )
            names[key] = entry
        else:
            refused.append(_cite(entry, position, len(entries)))
    if refused:
        raise SecretsDirectoryError(
            f"{what} holds {', '.join(refused)}, which names no setting the directory supplies. "
            "Each file is named for one setting, exactly as its environment variable is spelled: "
            f"{', '.join(DIRECTORY_SETTING_NAMES)}, or {VALUE_PREFIX}<KEY> for an env() value. "
            "Rename or remove it"
        )
    return SecretsDirectory(path, names)


def secret_settings(
    names: Iterable[str], *, environ: Mapping[str, str] | None = None
) -> dict[str, str | None]:
    """The value of each secret-class setting in ``names``: its file in the secrets directory when
    there is one, otherwise the environment variable of that name, or ``None`` when neither is set.

    The one accessor (vault BACKLOG #2595), for a reader of several settings, so the directory is
    opened and checked once. ``environ`` defaults to this process's environment and is read for the
    directory's location too. The environment's value is returned as it is, blank included, so a
    reader moved behind this accessor behaves as it did when the directory has no file. A store-key
    name is read from the environment only; the module docstring says why. Raises
    :class:`SecretsDirectoryError` when the directory or a file cannot be used, and ``ValueError``
    for a name that is not a secret-class setting."""
    wanted = tuple(names)
    unknown = [name for name in wanted if name not in SECRET_SETTING_NAMES]
    if unknown:
        raise ValueError(f"{', '.join(unknown)} is not a secret-class setting")
    environ = os.environ if environ is None else environ
    # A store-key name is never read from the directory, so a read of those alone does not open it
    # and cannot fail on it.
    reads_directory = any(name not in KEY_CLASS_NAMES for name in wanted)
    directory = open_secrets_directory(environ) if reads_directory else None
    found: dict[str, str | None] = {}
    for name in wanted:
        value = None
        if directory is not None and name not in KEY_CLASS_NAMES:
            value = directory.read(name)
        found[name] = environ.get(name) if value is None else value
    return found


def vault_token_unset(variable: str, subject: str, platform: str | None = None) -> str:
    """The refusal for a Vault token ``variable`` that is unset or empty, naming what it is the
    token of as ``subject``, for ``platform``, this process's when ``None``. Fixed text, never a
    value. Both Vault hops build their unset-token refusal here (BACKLOG #2851, #4800); each
    keeps its own unset-address text.

    On Windows the token is to go in the secrets directory only, never in the service's environment
    (owner ruling 2026-10-01), so that text never points a Windows operator at the environment.
    :mod:`messagefoundry.serviceenv` says where a token in the environment refuses the start and
    what it misses. :func:`secret_settings` still reads the environment's token when the secrets
    directory is unset or holds no file for it; refusing that on Windows is one limb of vault
    BACKLOG #4800 item 1."""
    if (platform or sys.platform) == "win32":
        return (
            f"{variable} is not set or is empty, so the {subject} is not known. On Windows, supply "
            f"it only as the file named {variable} in the secrets directory "
            f"{SECRETS_DIRECTORY_VARIABLE} names, never in the service's environment. The engine "
            f"never reads VAULT_TOKEN or ~/.vault-token in its place. Run check-privileges with "
            f"{SECRETS_DIRECTORY_VARIABLE} set as the service has it"
        )
    return (
        f"{variable} is not set or is empty, in the secrets directory or the environment, so the "
        f"{subject} is not known. The engine reads only the token named there, never VAULT_TOKEN "
        f"or ~/.vault-token. Supply it to the service in one of those two places, and run "
        f"check-privileges with the service's environment"
    )


def secret_setting(name: str, *, environ: Mapping[str, str] | None = None) -> str | None:
    """The value of one secret-class setting, as :func:`secret_settings` reads it."""
    return secret_settings((name,), environ=environ)[name]
