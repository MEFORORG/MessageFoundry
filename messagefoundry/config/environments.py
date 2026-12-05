# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Per-environment **values** for ``env()`` lookups in the message graph (DEV/PROD).

The code-first graph references environment-specific values via ``env("key")`` (see
:mod:`messagefoundry.config.wiring`); this module gathers those values for the running instance's
environment. Non-secret values live in a flat TOML table ``<dir>/<env>.toml`` (versioned in the
repo, diffable, reviewable); secrets are supplied as ``MEFOR_VALUE_<KEY>`` environment variables
or as files of that name in the secrets directory (never the file), and **env overrides the file**,
and the secrets directory overrides both.

This module only *gathers* the values; a referenced key that ends up undefined is surfaced **loud**
later, when the engine builds the connector (:func:`messagefoundry.config.wiring.resolve_env_settings`)
— so a missing value can never silently become a blank host. Keys are lower-cased: ``env("epic_host")``
matches ``epic_host`` in the file and ``MEFOR_VALUE_EPIC_HOST`` in the environment.

**Where the value files live (the anchor).** The value directory (``[environments].dir``, default
``environments``) is resolved against a *base directory*. By default that base is the process working
directory (``Path.cwd()``) — historical behavior, unchanged. A standalone **config repo** (ADR 0017)
keeps ``environments/`` at the repo root (a sibling of the ``--config`` dir), so a ``serve`` launched
from anywhere but the repo root — most notably **under NSSM**, whose working dir is rarely the repo —
would otherwise silently read *no* env values. :func:`resolve_values_base_dir` lets a deployment pin
that base explicitly (``[environments].base_dir`` / ``serve --project-root``) so resolution no longer
depends on the launch directory. Leaving it empty keeps the cwd default.
"""

from __future__ import annotations

import logging
import tomllib
from abc import ABC, abstractmethod
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from messagefoundry.config.snapshot import ConfigSnapshot

from messagefoundry.engine_secrets import VALUE_PREFIX, open_secrets_directory

__all__ = [
    "VALUE_ENV_PREFIX",
    "EnvironmentValuesReader",
    "SnapshotEnvValuesProvider",
    "ValuesRead",
    "environment_values_from_bytes",
    "is_drive_relative",
    "load_environment_values",
    "resolve_values_base_dir",
    "values_file_path",
]

#: Env-var prefix for environment values (esp. secrets): MEFOR_VALUE_EPIC_HOST -> key "epic_host".
VALUE_ENV_PREFIX = VALUE_PREFIX

_log = logging.getLogger(__name__)


class SnapshotEnvValuesProvider(ABC):
    """An engine ``env_values_provider`` that can also read a load's values from that load's
    config snapshot, a reload's and the managed app's start's alike (vault BACKLOG #2596). A
    provider opts in by subclassing, never by having a method of the right name. ``serve``'s
    provider is one."""

    __slots__ = ()

    @abstractmethod
    def __call__(self) -> Mapping[str, Any]:
        """The values, read from disk: when the engine is built, and on a reload that read no
        snapshot."""

    @abstractmethod
    def from_snapshot(self, snapshot: ConfigSnapshot) -> Mapping[str, Any] | None:
        """The values, with a value file ``snapshot`` covers parsed from its bytes, or ``None``
        when the value file this provider reads is outside the snapshot
        (:meth:`~messagefoundry.config.snapshot.ConfigSnapshot.covers_environment_file`). On
        ``None`` a reload calls the provider plainly and, when released, checks the digest again;
        a start keeps the values it read when the engine was built."""

    @property
    def value_file(self) -> Path | None:
        """The value file this provider reads, wherever ``[environments].base_dir`` puts it, or
        ``None`` when it reads none. The engine reads the file into each reload's snapshot and
        binds it to a dual-control hold, keyed, so an approval covers it and :meth:`from_snapshot` can
        parse it from those bytes (vault BACKLOG #2596). Any file name serves; the snapshot holds
        it as ``@value-file/<name>``. A reload that cannot read it is refused."""
        return None


class ValuesRead(Protocol):
    """A read of one value file's environment values, from disk, or with ``snapshot`` from the
    bytes it read, raising :class:`~messagefoundry.config.snapshot.NotInSnapshot` for a value file
    outside it."""

    def __call__(
        self,
        *,
        base_dir: Path,
        dir_name: str,
        environment: str,
        snapshot: ConfigSnapshot | None = None,
    ) -> dict[str, Any]: ...


class EnvironmentValuesReader(SnapshotEnvValuesProvider):
    """A :class:`SnapshotEnvValuesProvider` over one value file,
    ``<base_dir>/<dir_name>/<environment>.toml``, read by ``read``. ``serve`` passes its own read,
    which vets the file's owner and access list and names the file in a refusal."""

    __slots__ = ("_read", "base_dir", "dir_name", "environment")

    def __init__(
        self, read: ValuesRead, *, base_dir: Path, dir_name: str, environment: str
    ) -> None:
        # Refused here, once, so value_file, which the engine reads on every reload, cannot raise
        # later (BACKLOG #5322).
        values_file_path(base_dir, dir_name, environment)
        self._read = read
        self.base_dir = base_dir
        self.dir_name = dir_name
        self.environment = environment

    def __call__(self) -> dict[str, Any]:
        return self._read(
            base_dir=self.base_dir, dir_name=self.dir_name, environment=self.environment
        )

    @property
    def value_file(self) -> Path:
        return values_file_path(self.base_dir, self.dir_name, self.environment)

    def from_snapshot(self, snapshot: ConfigSnapshot) -> dict[str, Any] | None:
        from messagefoundry.config.snapshot import NotInSnapshot

        try:
            return self._read(
                base_dir=self.base_dir,
                dir_name=self.dir_name,
                environment=self.environment,
                snapshot=snapshot,
            )
        except NotInSnapshot:
            # Quietly: a start's snapshot never holds a value file outside the config directory,
            # so only a reload's caller, which read it into its own, warns (vault BACKLOG #2596).
            return None


def is_drive_relative(value: str) -> bool:
    """Whether ``value`` is rooted-looking (leading ``/`` or ``\\``) but not *truly* absolute here.

    The classic Windows footgun: ``/repo`` parses as **drive-relative**, so ``cwd / "/repo"`` silently
    inherits ``cwd``'s drive (``C:\\repo``) and any path built on it again depends on the launch
    directory — defeating an anchor. POSIX has no such case (a leading ``/`` *is* absolute there), so
    this is ``False`` off Windows. Shared by :func:`resolve_values_base_dir` (the root) and the
    bundle-member anchor (``config.anchor.anchor_under_root``) so the same guard covers both (ADR 0050
    AC-8, generalized from the root to every member).
    """
    return bool(value) and value[0] in ("/", "\\") and not Path(value).is_absolute()


def resolve_values_base_dir(base_dir: str, *, cwd: Path) -> Path:
    """Anchor for the per-environment value directory (``[environments].dir``).

    With ``base_dir`` empty (the default), the value files resolve against ``cwd`` — the process
    working directory, preserving the original behavior. With it set (``[environments].base_dir`` or
    ``serve --project-root``), they resolve against that anchor instead, so env-value resolution does
    not depend on where ``serve`` was launched (the standalone-config-repo / NSSM footgun). A
    **relative** anchor is taken against ``cwd``.

    An **absolute** anchor is used as-is — but only if it is *fully* absolute on the running platform.
    On **Windows** that means **drive-qualified** (``C:/repo``): a leading-slash path like ``/repo`` is
    *drive-relative*, so ``cwd / "/repo"`` silently inherits ``cwd``'s drive (``C:\\repo``) and
    resolution again depends on the launch directory — defeating the anchor. Such a not-truly-absolute
    rooted anchor is logged as a warning rather than trusted; the path is still returned (no behavior
    change), but the operator is told to fully-qualify it.
    """
    if not base_dir:
        return cwd
    # A rooted-looking anchor that isn't truly absolute on this platform (the classic case: a
    # drive-relative "/repo" on Windows) still resolves against cwd, re-introducing the very
    # launch-directory dependence the anchor exists to remove. Surface it loud instead of silently.
    if is_drive_relative(base_dir):
        _log.warning(
            "environments base_dir %r is not fully absolute on this platform — it resolves against "
            "the working directory (%s), so env-value resolution still depends on where the process "
            "was launched. Use a fully-qualified path (on Windows, drive-qualified, e.g. C:/repo).",
            base_dir,
            cwd,
        )
    return cwd / base_dir


def _leaves_base(value: str) -> bool:
    """Whether joining ``value`` under a base directory could name a path outside it: a drive, a root
    (``/x``, ``\\x``, ``C:x``, ``C:/x``, a UNC share), or a part of only dots and spaces other than
    ``.``, such as ``..``. Read under the Windows rules on every host, which split on both
    separators, so a value Windows would read as leaving the base is refused on POSIX too. The join
    itself uses the host's rules, so on POSIX a backslash stays part of a folder name. Windows strips
    the trailing dots and spaces of a part, so ``...`` and ``.. `` are refused with ``..``."""
    path = PureWindowsPath(value)
    # pathlib drops a "." part itself, so every part left of only dots and spaces is refused.
    return bool(path.drive or path.root) or any(not part.strip(". ") for part in path.parts)


def values_file_path(base_dir: str | Path, dir_name: str, environment: str) -> Path:
    """The value file :func:`load_environment_values` reads, ``<base_dir>/<dir_name>/<env>.toml``.

    One rule, so the ``serve`` and ``supervise`` start checks vet the file the load reads (vault
    BACKLOG #2626).

    Raises ``ValueError``, withholding the value, when ``dir_name`` would leave ``base_dir``
    (:func:`_leaves_base`), or when ``environment`` is not a name ``[ai].environment`` admits, so the
    path's text names a file under ``base_dir`` (BACKLOG #5322). The name check covers a caller that
    never ran the settings validator, such as the ``--project-root`` check of a raw ``--env``.

    It checks the text and nothing else. A link inside ``base_dir`` that leads out is not refused
    anywhere: the ``serve`` and ``supervise`` start checks
    (:func:`~messagefoundry.config.wiring.assert_trusted_start_paths`) vet the owner of each folder
    holding a link on the way, of the object the chain ends at and of that object's folder, but
    nothing checks that the end lies under ``base_dir``.

    It also raises when a part of ``dir_name``, or the file name ``<env>.toml``, is one
    :func:`ntpath.isreserved` calls reserved, read under the Windows rules on every host: at least a
    device name such as ``NUL`` or ``COM1.toml``, a part ending in a dot or a space, and a part
    holding a character Windows refuses in a name, such as ``:`` or ``?``. On Windows 11 (measured
    on build 26300) ``NUL.toml`` is an ordinary file name, but a bare ``NUL`` folder part named the
    device rather than a folder, and older Windows releases, Windows Server among them, were not
    measured; refusing every such name leaves no release where the path could open a device."""
    import ntpath

    # Imported here, so importing this module does not load the settings model.
    from messagefoundry.config.settings import _ENV_NAME_ALLOWED, is_valid_environment_name

    if _leaves_base(dir_name):
        raise ValueError(
            "[environments].dir must be a folder under the environments base directory: no drive, "
            "no leading slash or backslash, and no part of only dots or spaces such as '..' "
            "(value withheld)"
        )
    if any(ntpath.isreserved(part) for part in PureWindowsPath(dir_name).parts):
        raise ValueError(
            "[environments].dir must not hold a name Windows reserves: a device name such as NUL "
            "or COM1, a part ending in a dot or a space, or a character such as ':' or '?' "
            "(value withheld)"
        )
    # The validator's own alphabet has no separator and no ':', so the file name is one plain part.
    if not environment or not set(environment) <= _ENV_NAME_ALLOWED:
        raise ValueError(
            "the environment name must be a non-empty name of letters, digits, '.', '_' or '-' "
            "(value withheld)"
        )
    file_name = f"{environment}.toml"
    if not is_valid_environment_name(environment):
        raise ValueError(
            "the environment name must not be a device name Windows reserves, such as NUL or COM1 "
            "(value withheld)"
        )
    return Path(base_dir) / dir_name / file_name


def load_environment_values(
    *,
    base_dir: str | Path,
    dir_name: str,
    environment: str,
    environ: Mapping[str, str],
) -> dict[str, Any]:
    """Resolve this instance's environment values.

    Reads ``<base_dir>/<dir_name>/<environment>.toml`` (a flat table of scalars and arrays with no
    table in them) if present, then overlays ``MEFOR_VALUE_<KEY>`` env vars (env wins), then a ``MEFOR_VALUE_<KEY>`` file in the secrets
    directory (the directory wins; :mod:`messagefoundry.engine_secrets`). A missing file is **not** an error here —
    referenced-but-undefined keys fail loud when a connector is built, not at gather time. ``serve``
    runs :func:`~messagefoundry.config.wiring.assert_trusted_start_paths` before this read, and
    that check refuses a file the open finds missing where the walk of its links reaches one, so
    under ``serve`` such a file is refused there rather than read as missing here. Callers that run
    no such check, such as the ``check`` command's build check and the connections-edit
    validation, read it as missing. A file
    that cannot be stated or read raises its ``OSError``
    (:func:`~messagefoundry.config.snapshot.is_regular_file` says which is which).
    :func:`environment_values_from_bytes` says what it refuses. A ``dir_name`` or ``environment``
    that :func:`values_file_path` refuses raises its ``ValueError`` before anything is read.
    """
    from messagefoundry.config.snapshot import is_regular_file

    path = values_file_path(base_dir, dir_name, environment)
    # Absent against faulted as a reload's snapshot judges it, so a stat fault, such as a lost
    # share, raises rather than reads as no file (vault BACKLOG #2596).
    return environment_values_from_bytes(
        path.read_bytes() if is_regular_file(path) else None, path=path, environ=environ
    )


def _tables_in_array(array: list[Any]) -> list[str]:
    """The index path of each table inside ``array``: ``1`` for an item, ``0.1`` for an item of a
    nested array. No depth cap, because a capped walk would stop at a depth a value file can reach,
    and what it missed would load."""
    found: list[str] = []
    stack: list[tuple[str, list[Any]]] = [("", array)]
    while stack:
        prefix, items = stack.pop()
        for index, item in enumerate(items):
            if isinstance(item, dict):
                found.append(f"{prefix}{index}")
            elif isinstance(item, list):
                stack.append((f"{prefix}{index}.", item))
    return found


def environment_values_from_bytes(
    file_bytes: bytes | None, *, path: Path, environ: Mapping[str, str]
) -> dict[str, Any]:
    """:func:`load_environment_values` over the value file's bytes already read, ``None`` when there
    is no file. ``path`` only names the file in a warning. A released reload parses the bytes its
    approval digest covered this way, rather than reading the file again (vault BACKLOG #2596).

    Raises ``ValueError`` on a table anywhere inside an array value, in the inline or the
    ``[[tables]]`` spelling, referenced or not (BACKLOG #1820). :func:`~messagefoundry.config.wiring.resolve_env_settings`
    hands a value over whole, so an env marker in such a table is never resolved and a connector
    that ``str()``s the item would carry its ``default=``. Today no setting takes a list of tables,
    so any table is refused, not just a marker: a marker with one more key, or nested past the wiring
    scan's depth, reaches ``str()`` the same way. The check sits here because at least the disk read
    and the snapshot read both pass through this function. Only the file can hold an array here: the
    overlay and the secrets directory supply strings. At least a mapping handed in directly, such as
    ``Engine(env_values=...)``, never comes through this function, so it is not checked.

    The message names the key and index only, because ``messagefoundry check`` prints it as it is."""
    values: dict[str, Any] = {}
    if file_bytes is not None:
        data = tomllib.loads(file_bytes.decode("utf-8"))
        tables = [
            f"{key!r} item {where}"
            for key, value in data.items()
            if isinstance(value, list)
            for where in _tables_in_array(value)
        ]
        if tables:
            # One offender and a count, and short, because safe_exc cuts at about 200 characters on
            # the serve path. The walk's order is not file order, so it is not called the first.
            raise ValueError(
                f"a value file may not hold a table inside an array ({len(tables)} found, "
                f"including {tables[0]}) - nothing resolves it. Use scalar items or remove the key."
            )
        for key, value in data.items():
            if isinstance(value, dict):
                # Nested tables are reserved (future grouping); a value must be a scalar/array today.
                _log.warning("environment values %s: ignoring nested table [%s]", path, key)
                continue
            # Keys are matched lower-cased (so a file key, an env() reference, and a MEFOR_VALUE_*
            # override all agree regardless of source casing). Warn if two file keys collide once
            # folded, rather than silently letting the last win.
            norm = key.lower()
            if norm in values:
                _log.warning(
                    "environment values %s: keys collide once lower-cased (%r); last one wins",
                    path,
                    key,
                )
            values[norm] = value

    for name, value in environ.items():
        if name.startswith(VALUE_ENV_PREFIX):
            key = name[len(VALUE_ENV_PREFIX) :].lower()
            if key:
                values[key] = value  # env (incl. secrets) overrides the file

    # The secrets directory overrides both (vault BACKLOG #2595, ADR 0214): a file named
    # MEFOR_VALUE_<KEY> there supplies that value. Unset, nothing is read; unusable, it refuses.
    directory = open_secrets_directory(environ)
    if directory is not None:
        for name, value in directory.read_values().items():
            values[name[len(VALUE_ENV_PREFIX) :].lower()] = value

    return values
