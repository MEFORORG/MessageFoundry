# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Load one config directory in a child process, the way an engine shard will (vault BACKLOG #2587).

Run by :func:`messagefoundry.pipeline.supervisor.preflight_shard_config` through
:func:`messagefoundry.childenv.python_child_argv`, so this process has an engine shard's import
path: the working directory is not on it. A config that loads in the supervisor only because of
the working directory fails here, once, before any engine shard is started.

Exit 0 means the config loaded. :data:`EXIT_IMPORT` means an import failed; :data:`EXIT_OTHER`
means the load failed some other way, a ``SystemExit`` leaving it included (BACKLOG #6808). Either
way one line on stderr says what failed. It names the exception and its message and nothing else:
no traceback, and no config source. For an exception that is not an ``Exception``, it names the
type alone, as it does when reading the message raises. A ``KeyboardInterrupt`` is not reported:
it stops the child. The line starts with :data:`SUMMARY_PREFIX`, and the parent selects the last
line that does. It is not always the last line: the last-resort unraisable hook can write after
it, from an ``atexit`` callback for one (BACKLOG #4035).
"""

from __future__ import annotations

import sys

#: The config imported something this process cannot find.
EXIT_IMPORT = 3
#: The config did not load, for any other reason.
EXIT_OTHER = 4
#: The start of the one summary line, so the parent selects it rather than taking the last line.
SUMMARY_PREFIX = "config-preflight: "


def main(argv: list[str]) -> int:
    # This process never goes through `run_cli`, so it installs the same last-resort hooks itself
    # (BACKLOG #4035): an exception the catch below does not take, or one Python could not raise,
    # is then logged redacted rather than printed as a raw traceback. First, so the config load
    # below, which runs the operator's modules, already has them.
    from messagefoundry.last_resort import install_process_hooks

    install_process_hooks()
    from messagefoundry.config.wiring import load_config

    try:
        load_config(argv[1])
    except KeyboardInterrupt:
        # An operator stopping the child, not a verdict on the config. It leaves as raised, so the
        # child ends by the interrupt, a non-zero exit the parent reads as a failed preflight.
        raise
    except BaseException as exc:  # noqa: BLE001 - every failure is reported to the parent, none is raised
        # A SystemExit, or another non-Exception, can leave the load too (BACKLOG #6808). The loader
        # refuses a config module's own sys.exit(), but not every read of author code is under that
        # guard, and SystemExit(0) leaving here would end this child with exit 0: a config that
        # never finished loading would pass.
        summary, failed_import = _read_failure(exc)
        # One write, newline included: print() makes two, and another thread's hook line could land
        # between them and join the summary.
        sys.stderr.write(f"{SUMMARY_PREFIX}{summary}\n")
        sys.stderr.flush()
        return EXIT_IMPORT if failed_import else EXIT_OTHER
    return 0


def _read_failure(exc: BaseException) -> tuple[str, bool]:
    """The ONE summary line for ``exc``, which the parent selects by its prefix, and whether it is
    an import failure. An ``Exception`` gives its type and message; any other its type alone, since
    a ``SystemExit``'s argument is the author's.

    Reading an ``Exception``'s message, or its cause, can run author code (``__str__``, a
    ``__class__``), and what that raises, a ``SystemExit(0)`` included, must not leave here either:
    the summary is then the type alone. A ``KeyboardInterrupt`` raised by such a read still leaves."""
    kind = type(exc)
    # Read off ``type`` itself, so a metaclass of the author's runs nothing, and copied to an exact
    # ``str`` without its own ``__str__``: an author can set ``__name__`` to a ``str`` subclass.
    name = str.__str__(type.__dict__["__name__"].__get__(kind))
    if not issubclass(kind, Exception):
        return name, False
    failed_import = issubclass(kind, ImportError)
    try:
        # The loader wraps a config module's failure, so the import error is the cause.
        failed_import = failed_import or isinstance(exc.__cause__, ImportError)
        # An exact ``str``: ``__str__`` can return a subclass, whose own methods would run below.
        message = str.__str__(str(exc))
        return f"{name}: {' '.join(message.split())}", failed_import
    except KeyboardInterrupt:
        raise
    except BaseException:  # noqa: BLE001 - see the docstring
        return name, failed_import


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
