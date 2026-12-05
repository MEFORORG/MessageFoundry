# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Windows service control for the Engine Status page.

The engine can't control its *own* hosting service through the API (stopping it kills the API;
once stopped there's no API to start it), and service control needs admin rights — so this is
done locally via the Windows SCM: ``sc query`` for state (no elevation) and an elevated
``net start/stop`` for actions (one UAC prompt each). Same-machine, Windows-only; on other
platforms / when ``sc`` is absent, state is ``"unavailable"`` and actions are no-ops.

Elevated actions come in two forms: :func:`control_service` is fire-and-forget (the elevated
process is detached, output isn't captured) — poll :func:`service_state` to observe the result;
:func:`control_service_ex` (ADR 0113) waits on the elevated child and returns a
:class:`ServiceControlOutcome` that distinguishes a cancelled UAC prompt from a failure, for the
tray service-manager and the ``service start``/``stop`` CLI. Both elevate the same ``net`` command;
neither elevates user-writable code.

A third elevated launch, :func:`install_service`, is one-time setup and the exception: it elevates
the checkout's ``install-service.ps1``. What that exposes is stated once, in
``docs/DANGEROUS-FUNCTIONALITY.md`` section 4, *The engine starts processes*.

**Every** program these hand to the OS is an absolute system-directory path, resolved by
:func:`messagefoundry.service_status._system_exe`, whose docstring is the one place that explains
why an unqualified name would not be safe here. The service name is vetted by the one guard,
:func:`messagefoundry.service_status.is_safe_service_name`, and the environment name by
:func:`is_safe_environment`; both match the whole string, so a trailing line feed is refused too
(BACKLOG #1680).
"""

from __future__ import annotations

import ctypes
import ntpath
import re
import subprocess
import sys
from ctypes import wintypes
from enum import Enum
from pathlib import Path

import messagefoundry

# The one System32 pin and the one `sc query` state parser, both shared with the read-only sibling
# -- see `_system_exe` there for why every program name has to be absolute, and `_STATE_LINE` for
# why the parser reads the STATE field and what it costs when it does not. Private by convention,
# not by layer: service_status is the stdlib-only neutral leaf, so importing it here crosses
# nothing.
from messagefoundry.childenv import system_tool_environment
from messagefoundry.service_status import (
    _system_dir,
    _system_exe,
    is_safe_service_name,
    parse_service_state,
)

# sc.exe is a console program; launched from the GUI process (pythonw has no console) each call
# would briefly pop a console window — on the Status page's state poll that means a terminal
# flashing every few seconds. CREATE_NO_WINDOW suppresses it (Windows-only flag; 0/no-op elsewhere,
# and via getattr so it type-checks on non-Windows where the attribute doesn't exist).
_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0)

__all__ = [
    "ServiceControlOutcome",
    "control_service",
    "control_service_ex",
    "install_script_path",
    "install_service",
    "is_safe_environment",
    "parse_service_state",
    "service_state",
]

# ``{0}`` is the absolute path to net.exe, quoted so a system root containing a space can't split
# it. Quoting has to be per-token here because restart chains with `&`; :func:`_elevated_cmd_params`
# adds the one further pair of quotes cmd's ``/s /c`` strips.
_ACTIONS = {
    "start": '"{0}" start "{1}"',
    "stop": '"{0}" stop "{1}"',
    "restart": '"{0}" stop "{1}" & "{0}" start "{1}"',
}

# The restart action chains two `net` calls with `&`, so control_service can't avoid cmd.exe — and
# that line runs ELEVATED. A service name with a quote/`&`/`|` could break out of its quoted argument
# and run arbitrary commands as admin. Windows service names need none of those, so every caller
# here vets the name with the one guard, service_status.is_safe_service_name (review low-16).


def _elevated_cmd_params(action: str, name: str) -> str:
    """The elevated ``cmd.exe`` parameter string for a service action, every program pinned.

    ``/s`` plus an extra pair of quotes around the whole payload is the documented way to pass a
    quoted program path: with ``/s``, ``cmd`` strips the first and the last quote and takes the rest
    verbatim, so the outer pair is what that strip consumes. Without the wrap the quoted path comes
    back unbalanced — measured on Windows 11 with a stand-in program, ``/s /c "<path>" stop "My
    Engine"`` was reported as an unrecognised command, while the wrapped form ran for a path with
    and without a space in it, and across the ``&`` chain.

    ``action`` must be a key of :data:`_ACTIONS` and ``name`` must already be validated.
    """
    return f'/s /c "{_ACTIONS[action].format(_system_exe("net.exe"), name)}"'


# The active-environment name is passed to install-service.ps1 as `-Environment <name>`, interpolated
# into an ELEVATED PowerShell command line (ShellExecuteW "runas"). It also becomes a filename segment
# (environments/<name>.toml), so constrain it to the same token charset the engine validates
# ([ai].environment) and reject anything else — an unsafe value could break out of the quoted arg and
# run as admin. Matched whole for the reason given at service_status._SAFE_SERVICE_NAME (BACKLOG
# #1680); install-service.ps1 checks -Environment against this same text, case-sensitively.
_SAFE_ENV_NAME = re.compile(r"^[A-Za-z0-9._-]+\z")


def is_safe_environment(name: str) -> bool:
    """True if ``name`` is a valid active-environment name (letters, digits, ``.``, ``_``, ``-``),
    and not a device name Windows reserves for ``<name>.toml``, such as ``nul`` or ``com1``: the
    tests ``config.settings.is_valid_environment_name`` applies, restated here because this module
    stays stdlib-only for the tray (BACKLOG #8269)."""
    # Not a str is not a name, so an untyped caller gets the ValueError path, not a TypeError.
    return (
        isinstance(name, str)
        and _SAFE_ENV_NAME.fullmatch(name) is not None
        and not ntpath.isreserved(f"{name}.toml")
    )


def service_state(name: str) -> str:
    """``running`` | ``stopped`` | ``unknown`` | ``not installed`` | ``unavailable``.

    ``unavailable`` is non-Windows, an unsafe name, or no ``sc``; ``unknown`` is a service in a
    state this module does not report (paused, starting) or ``sc`` output it cannot read."""
    if sys.platform != "win32":
        return "unavailable"
    if not is_safe_service_name(name):
        return "unavailable"  # never let an unsafe name enable the (elevated) control buttons
    try:
        # nosec: fixed system tool (sc), no shell; `name` is validated above (low-16).
        proc = subprocess.run(
            [_system_exe("sc.exe"), "query", name],
            capture_output=True,
            text=True,
            env=system_tool_environment(),  # the platform's start-up names only (#2716)
            # sc.exe writes its console's code page when piped, OEM unless a parent ran chcp. A byte
            # the decoding codec cannot map fails in subprocess's reader thread, run() returns
            # stdout=None, and parse_service_state raises AttributeError. Only the ASCII STATE
            # field is parsed, so replace the byte.
            encoding="oem",
            errors="replace",
            timeout=5,
            creationflags=_NO_WINDOW,  # don't flash a console window from the GUI process
        )  # nosec B603 B607
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    if proc.returncode != 0:
        return "not installed"  # e.g. error 1060: service does not exist
    return parse_service_state(proc.stdout)


def control_service(action: str, name: str) -> bool:
    """Start/stop/restart ``name`` with a one-time UAC elevation. Returns False off Windows.

    Uses ``net`` (synchronous) under an elevated, hidden ``cmd``. Output isn't captured;
    call :func:`service_state` afterwards to see the new state.

    Raises :class:`ValueError` for a name :func:`~messagefoundry.service_status.is_safe_service_name`
    refuses — it would be interpolated into an elevated cmd.exe line (review low-16)."""
    if not is_safe_service_name(name):
        raise ValueError(f"unsafe service name {name!r}")
    if sys.platform != "win32":
        return False
    # ShellExecuteW with the "runas" verb raises the UAC prompt; SW_HIDE (0) hides the console. The
    # system directory is passed as lpDirectory because a null one would start the elevated child in
    # the CALLER's working directory — the directory a planted program would sit in.
    ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        _system_exe("cmd.exe"),
        _elevated_cmd_params(action, name),
        _system_dir(),
        0,
    )
    return True


class ServiceControlOutcome(Enum):
    """The result of a :func:`control_service_ex` or :func:`install_service` elevation attempt.

    Unlike :func:`control_service` (fire-and-forget, ``bool``), this distinguishes a user-cancelled
    UAC prompt from a genuine failure — the tray service-manager needs it to render an honest
    "action cancelled" vs "action failed" (ADR 0113 §4).
    """

    DISPATCHED = "dispatched"  # the elevated command ran and exited 0 (install: it was launched)
    CANCELLED = "cancelled"  # the user dismissed the UAC prompt (ERROR_CANCELLED 1223)
    # elevation failed, the elevated command exited non-zero, or it outran _WAIT_TIMEOUT_MS (then it
    # may still be running, and may yet succeed)
    FAILED = "failed"
    UNSUPPORTED = "unsupported"  # not Windows — a no-op


# ShellExecuteEx / process constants.
_ERROR_CANCELLED = 1223
# ShellExecuteW returns a value above this on success, and an error code at or below it otherwise.
_SHELLEXECUTE_OK = 32
_SEE_MASK_NOCLOSEPROCESS = 0x00000040  # populate hProcess so we can wait + read the exit code
_SW_HIDE = 0
_WAIT_TIMEOUT_MS = 60_000  # NSSM's graceful stop (~15s) + a start; generous


class _SHELLEXECUTEINFOW(ctypes.Structure):
    """``SHELLEXECUTEINFOW`` (shellapi.h) — the ``SEE_MASK_NOCLOSEPROCESS`` form yields ``hProcess``."""

    _fields_ = (
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIcon", wintypes.HANDLE),  # union { hIcon; hMonitor } — a single handle slot
        ("hProcess", wintypes.HANDLE),
    )


def _runas_wait(file: str, params: str) -> ServiceControlOutcome:
    """Windows-only: elevate ``file params`` via ShellExecuteExW "runas", wait, read the exit code.

    ``file`` must be an absolute path (callers use :func:`_system_exe`). The child runs from the
    system directory, not the caller's working directory — see :func:`control_service`.

    A cancelled UAC prompt is a FALSE return with ``GetLastError() == ERROR_CANCELLED`` (verified,
    ADR 0113); a genuine elevation failure is any other FALSE. On success the child is waited on and
    its exit code decides DISPATCHED vs FAILED. Never raises.
    """
    if sys.platform != "win32":  # unreachable at runtime (control_service_ex guards) — narrows mypy
        return ServiceControlOutcome.UNSUPPORTED
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = (ctypes.c_void_p,)
    shell32.ShellExecuteExW.restype = wintypes.BOOL

    info = _SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = _SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = file
    info.lpParameters = params
    info.lpDirectory = _system_dir()
    info.nShow = _SW_HIDE

    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        return (
            ServiceControlOutcome.CANCELLED
            if err == _ERROR_CANCELLED
            else ServiceControlOutcome.FAILED
        )

    handle = info.hProcess
    if not handle:
        return ServiceControlOutcome.DISPATCHED  # launched, but no handle to wait on

    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, wintypes.LPDWORD)
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    try:
        kernel32.WaitForSingleObject(handle, _WAIT_TIMEOUT_MS)
        code = wintypes.DWORD()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 0:
            return ServiceControlOutcome.DISPATCHED
        return ServiceControlOutcome.FAILED
    finally:
        kernel32.CloseHandle(handle)


def control_service_ex(action: str, name: str) -> ServiceControlOutcome:
    """Start/stop/restart ``name`` with one UAC elevation, reporting the outcome (ADR 0113 §4).

    An outcome-aware sibling of :func:`control_service`: it elevates the same command (``cmd.exe /c
    net …``, single prompt even for restart), but via ShellExecuteExW so it can distinguish a
    cancelled UAC prompt (:data:`ServiceControlOutcome.CANCELLED`) from a failure. Both programs are
    absolute system-directory paths, so it never elevates user-writable code (:func:`_system_exe`).
    Returns :data:`UNSUPPORTED` off Windows.

    Raises :class:`ValueError` for an unknown ``action`` or a service name the one guard refuses
    (it is interpolated into an elevated ``cmd.exe`` line — review low-16), *before* the platform
    check so an unsafe input is refused on every OS.
    """
    if action not in _ACTIONS:
        raise ValueError(f"unknown service action {action!r}")
    if not is_safe_service_name(name):
        raise ValueError(f"unsafe service name {name!r}")
    if sys.platform != "win32":
        return ServiceControlOutcome.UNSUPPORTED
    return _runas_wait(_system_exe("cmd.exe"), _elevated_cmd_params(action, name))


def install_script_path() -> Path | None:
    """Locate ``scripts/service/install-service.ps1`` in the (editable-installed) repo."""
    pkg = messagefoundry.__file__
    if pkg is None:
        return None
    script = Path(pkg).resolve().parents[1] / "scripts" / "service" / "install-service.ps1"
    return script if script.exists() else None


def uninstall_script_path() -> Path | None:
    """Locate ``scripts/service/uninstall-service.ps1`` in the (editable-installed) repo.

    The mirror of :func:`install_script_path`. Nothing launches the uninstaller from here (an
    operator runs it directly); this exists so the policy guards over the service scripts can locate
    both halves the same way, instead of one of them reaching for a relative path of its own.
    """
    pkg = messagefoundry.__file__
    if pkg is None:
        return None
    script = Path(pkg).resolve().parents[1] / "scripts" / "service" / "uninstall-service.ps1"
    return script if script.exists() else None


#: Characters Windows refuses in a path, plus the quote the elevated command line wraps each path in.
_UNSAFE_PATH_CHARS = frozenset('"<>|?*')


def _safe_install_path(path: str, what: str) -> str:
    """``path`` unchanged when it can be quoted into the elevated installer's command line, else
    raise :class:`ValueError`.

    It must be absolute: the elevated child starts in the system directory, so a relative path
    would name a folder there. It must hold no quote, no character Windows refuses in a path, and no
    control character, so it cannot end its quoted argument. It must not end in a slash, because the
    command-line parser reads a backslash before the closing quote as an escaped quote."""
    if (
        not ntpath.isabs(path)
        or path.endswith(("\\", "/"))
        or any(ch in _UNSAFE_PATH_CHARS or ord(ch) < 32 for ch in path)
    ):
        raise ValueError(f"unsafe {what} path {path!r}: it must be an absolute Windows path")
    return path


def _install_params(
    script_path: str, environment: str, *, config: str, service_config: str | None = None
) -> str:
    """Build the argument string for the elevated installer launch.

    ``environment`` is the active environment the service will run as (``serve --env``); it is
    interpolated into an elevated command line, so reject anything that isn't a plain environment
    name (raises :class:`ValueError`). ``config`` and ``service_config`` become the installer's
    ``-Config`` and ``-ServiceConfig``, and :func:`_safe_install_path` vets each the same way.
    Validation runs on every platform so it is unit-testable."""
    if not is_safe_environment(environment):
        raise ValueError(f"unsafe environment name {environment!r}")
    params = (
        f'-NoExit -ExecutionPolicy Bypass -File "{script_path}" -Environment "{environment}"'
        f' -Config "{_safe_install_path(config, "config")}"'
    )
    if service_config is not None:
        params += f' -ServiceConfig "{_safe_install_path(service_config, "service config")}"'
    return params


def install_service(
    script_path: str, environment: str, *, config: str, service_config: str | None = None
) -> ServiceControlOutcome:
    """Run the install script elevated in a *visible* PowerShell window (one-time setup, so the
    operator can read the output / 'next steps' and any errors). ``environment`` is the active
    environment the service runs as (ADR 0017 — install-service.ps1 requires it), and ``config``
    the config directory it loads (the installer requires that too, vault BACKLOG #2626).
    ``service_config`` names the settings file, when given. Raises :class:`ValueError` for an
    unsafe environment name, and on Windows for an unsafe path (it runs elevated).

    Returns :data:`~ServiceControlOutcome.UNSUPPORTED` off Windows,
    :data:`~ServiceControlOutcome.FAILED` when the elevated launch did not happen, and
    :data:`~ServiceControlOutcome.DISPATCHED` when the
    installer window was launched -- not waited on: the window stays open (``-NoExit``) for the
    operator, so the installer's own result is read there. ``ShellExecuteW`` reports a declined UAC
    prompt and a failed launch through the same return range, so this does not tell them apart
    (vault BACKLOG #2787).

    The image is the system directory's ``WindowsPowerShell\\v1.0\\powershell.exe`` — Windows
    PowerShell 5.1, the host the installer is written for (:func:`_system_exe`). Starting the child
    in the system directory is safe for the installer, which derives its repo root from
    ``$PSScriptRoot`` rather than from the working directory."""
    # The environment name is vetted on every platform. The paths are vetted as Windows paths, so
    # only where they are one: elsewhere the answer is UNSUPPORTED, not a path error.
    if not is_safe_environment(environment):
        raise ValueError(f"unsafe environment name {environment!r}")
    if sys.platform != "win32":
        return ServiceControlOutcome.UNSUPPORTED
    params = _install_params(script_path, environment, config=config, service_config=service_config)
    launched = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        _system_exe("WindowsPowerShell", "v1.0", "powershell.exe"),
        params,
        _system_dir(),
        1,
    )
    # The documented ShellExecute contract: a value above 32 is success, and 32 or less is an error
    # code, which a declined UAC prompt is as well. The value was discarded before, so a refused
    # launch read as a launched one (vault BACKLOG #2787).
    if launched > _SHELLEXECUTE_OK:
        return ServiceControlOutcome.DISPATCHED
    return ServiceControlOutcome.FAILED
