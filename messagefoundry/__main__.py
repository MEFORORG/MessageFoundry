# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Command-line entrypoint for the MessageFoundry engine.

    python -P -X disable-remote-debug -m messagefoundry serve --config ./samples/config --db ./messagefoundry.db  # engine + API
    messagefoundry validate  --config ./samples/config --json                     # report problems
    messagefoundry graph     --config ./samples/config --json                     # the wired graph
    messagefoundry dryrun    --config ./samples/config --messages ./msgs --json   # run, don't send
    messagefoundry check     --config ./samples/config --messages ./msgs          # commit/CI gate
    messagefoundry connection upsert --config ./samples/config --data '{...}'      # edit connections.toml
    messagefoundry codeset upsert --config ./samples/config --data '{...}'         # edit codesets/*.csv

The introspection subcommands (validate/graph/dryrun/check) print to stdout for the VS Code extension
/ git hooks; they touch no network and start no server. Heavy imports are deferred per-command so a
quick `validate` call doesn't pay for FastAPI/uvicorn. The authoring commands (scaffolding, synthetic
HL7, the Steps view, importers) are not here: they run from the separate toolkit command (ADR 0201).
"""

from __future__ import annotations

from messagefoundry.remotedebug import (
    REMOTE_DEBUG_ACCEPTANCE,
    REMOTE_DEBUG_ACCEPTANCE_LOOSENING,
    RemoteDebugPosture,
    install_remote_debug_guard,
    remote_debug_loosening,
    remote_debug_posture,
    remote_debug_refusal,
)

# Vault BACKLOG #2742: the hook that refuses an injected script goes in HERE, at import, ahead of
# every other import and of argument parsing, so every subcommand has it. Put nothing above this
# call: a script injected before it runs. `messagefoundry/remotedebug.py` says what the hook does
# and what stays open. Anything that imports this module gets the hook too, for the life of its
# process: the test suite does, and so does `api/tls.py` inside an engine that already has it.
#
# `_serve` and `_supervise` still make the same call first; with this one in place theirs
# normally adds nothing.
# `install_remote_debug_guard` says why a later call adds no second copy, this one run again too.
install_remote_debug_guard()

# PEP 810 (BACKLOG #2514; inert on 3.14, see tests/test_startup_import_budget.py). Only commands that
# open a store or read a service TOML use the first two, and only a command's refusal reads the
# third. The rest below runs on every command or is the logging chain, so it stays eager. The heavy
# import is deferred in config/__init__.py.
__lazy_modules__ = ["sqlite3", "tomllib", "messagefoundry.exception_origin"]

# E402 on each import below: they follow the install call above on purpose.
import argparse  # noqa: E402
import contextvars  # noqa: E402  # a builtin module; serve's exit hook (#5391)
import functools  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import sqlite3  # noqa: E402  # stdlib; the exception the store-opening subcommands translate (#1670) + the ro probe (#1669)
import sys  # noqa: E402
import tomllib  # noqa: E402  # stdlib; classifies a malformed SERVICE-config TOML (_env_dir_name)
from collections.abc import Awaitable, Callable, Mapping, Sequence  # noqa: E402
from pathlib import (  # noqa: E402
    Path,
)  # stdlib, imported at interpreter startup — no cost to the fast subcommands
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, cast  # noqa: E402

from messagefoundry import __version__  # noqa: E402
from messagefoundry.cli_common import (  # noqa: E402  # the shared CLI shell and helpers (ADR 0201 slice 1)
    Dispatch,
    HelpFormatter,
    _emit_error,
    _load_operator_json,
    _OperatorJsonError,
    _print_json,
    _safe_print,
    argv_refusal_code,
    argv_wants_json,
    first_command,
    run_cli,
)
from messagefoundry.cli_surface import (  # noqa: E402  # pure data, stdlib-only imports
    CLI_TIERS,
    TOOLKIT_COMMAND,
)
from messagefoundry.console_streams import harden_console_streams  # noqa: E402
from messagefoundry.exception_origin import raised_by_the_engine  # noqa: E402
from messagefoundry.logging_setup import (  # noqa: E402
    LOG_LEVELS,
    PRODUCTION_DEBUG_REFUSED,
    LogFile,
    SyslogForward,
    configure_logging,
    install_filtered_last_resort,
    level_refused_on_production,
    query_sntp_offset,
)
from messagefoundry.odbc_env import disable_driver_manager_pooling  # noqa: E402

if TYPE_CHECKING:
    # Type-only, so the settings module still loads lazily per command: a quick `validate`
    # call must not pay for it (see the module docstring on deferred heavy imports).
    import asyncio

    from messagefoundry.api.tls import GeneratedPairReplaced
    from messagefoundry.auth.service import AuthService
    from messagefoundry.auth.trust_anchors import TrustAnchorError
    from messagefoundry.config.environments import EnvironmentValuesReader
    from messagefoundry.config.settings import AlertsSettings, ServiceSettings, StoreSettings
    from messagefoundry.config.snapshot import ConfigSnapshot
    from messagefoundry.config.static_credentials import StaticCredentialGateOutcome
    from messagefoundry.config.tls_policy import HopPosture
    from messagefoundry.config.wiring import Registry
    from messagefoundry.pipeline.alert_sinks import NotifierAlertSink
    from messagefoundry.pipeline.dr_backup import RestoreCleanupError, RestoreResult
    from messagefoundry.pipeline.security_notify import NoticeAuditSink, SecurityEventNotifier
    from messagefoundry.store.base import AdminStore, Store
    from messagefoundry.store.custody_host import MintedCustody
    from messagefoundry.store.row_seal import ResealOutcome
    from messagefoundry.store.store import UserRecord


class _VersionAction(argparse.Action):
    """``--version``: print the version AND the package directory that answered (BACKLOG #1677).

    The working directory precedes the venv's editable ``.pth`` entry on ``sys.path``, so running from
    a directory that holds another tracked copy of ``messagefoundry/`` resolves the import to THAT
    copy. There is no error, and nothing in the output says which tree answered, so an instrument that
    trusts the run reports a self-consistent wrong answer.

    A CUSTOM ACTION RATHER THAN ``action="version"`` WITH AN EMBEDDED NEWLINE. argparse's own version
    action routes its text through ``HelpFormatter._fill_text``, which re-wraps it into a single
    width-dependent paragraph: the newline is collapsed and the path lands mid-line at whatever column
    the terminal happens to be. Printing the two lines here keeps them apart at any width -- which is
    also why the test for this asserts on the presence of the path token, never on a line index.

    ``Path(__file__).parent`` IS the package directory -- this module lives inside it -- so answering
    the question needs no new import and no ``importlib`` lookup.
    """

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        _safe_print(f"messagefoundry {__version__}")
        _safe_print(f"package: {Path(__file__).resolve().parent}")
        parser.exit()


def main(argv: list[str] | None = None) -> int:
    # Harden the human-facing streams for a legacy Windows codepage (cp1252/charmap): argparse's own
    # --help/usage printer and runtime log/print() lines bypass _safe_print, so a non-cp1252 char
    # (an arrow or other symbol in a help string or log line) would otherwise abort with
    # UnicodeEncodeError. errors="replace" is lossy for such chars, but the machine-read JSON
    # subcommands stay ASCII (json.dumps ensure_ascii=True), so this keeps the stream's codec. The
    # shared helper is the one chokepoint every console entry point calls (BACKLOG #1875).
    #
    # `run_cli` below hardens again, which is a no-op the second time. This call stays the FIRST
    # statement of main() anyway, because tests/test_cp1252_console_safety.py reads it here.
    harden_console_streams()
    # BACKLOG #3768: before parsing, so a record no handler takes from here until a subcommand's
    # handlers exist meets the filter chain. docs/PHI.md section 7 row 1 says what it misses.
    install_filtered_last_resort()
    # A PROCESS property too, and only honoured before pyodbc's first ODBC use in the process, so it
    # is set here, ahead of config loading and every subcommand (BACKLOG #2049; see odbc_env.py).
    disable_driver_manager_pooling()
    args = sys.argv[1:] if argv is None else argv
    moved = _moved_toolkit_command(args)
    if moved is not None:
        return _refuse_toolkit_command(moved, args)
    # Everything else around dispatch is shared with the toolkit command (ADR 0201 slices 1 and 2):
    # the last-resort hooks, parsing, the redacting stderr log sink and the JSON error floor.
    return run_cli(
        args,
        _build_parser,
        configures_own_logging=_CONFIGURES_OWN_LOGGING,
        author_prints_keep_stdout=_AUTHOR_PRINTS_KEEP_STDOUT,
    )


@functools.cache
def _moved_toolkit_commands() -> frozenset[str]:
    """The top-level toolkit rows of ``CLI_TIERS`` that this engine does not register (ADR 0201).

    Keyed on "not registered here", not on the tier alone. While a slice has moved some toolkit rows
    and not others, the engine still runs the rows it carries. ``cli_surface`` is pure data with no
    engine imports, so reading it here costs nothing and loads no toolkit code. Cached: both the
    pre-parse check and the ``--help`` epilog read it, and neither the table nor the dispatch keys
    change in a process.
    """
    return frozenset(
        row
        for row, tier in CLI_TIERS.items()
        if tier == "toolkit" and " " not in row and row not in _DISPATCH
    )


def _moved_toolkit_command(argv: Sequence[str]) -> str | None:
    """The moved toolkit command ``argv`` asks for, or None. Read before parsing, so a moved command
    gets the line naming the toolkit command instead of argparse's "invalid choice"."""
    command = first_command(argv)
    return command if command in _moved_toolkit_commands() else None


def _refuse_toolkit_command(command: str, argv: Sequence[str]) -> int:
    """Refuse a toolkit command the engine does not carry, and exit 2 (ADR 0201 AC-3).

    Exit 2, the argparse usage-error code, because the engine does not have this command at all.
    ``_emit_error`` writes JSON to stdout or one line to stderr, never both, and its own return value
    is 1, so it is not returned. ``argv_wants_json`` and ``argv_refusal_code`` are the pre-parse
    rules both commands use, so a refused ``lens rewrite`` still carries the ``"code"`` the IDE
    branches on (BACKLOG #237).

    The line names the install command too. ADR 0201 slice 3 recorded the toolkit name as claimed on
    PyPI, so shipped text may give a bare-name install of it
    (tests/test_install_instruction_provenance.py). The pin is this engine's own version, because the
    toolkit runs only beside the engine it was released with.
    """
    _emit_error(
        f"`{command}` is not a messagefoundry command. It is an authoring command: run it as "
        f"`{TOOLKIT_COMMAND} {command}`, from the separate {TOOLKIT_COMMAND} distribution at "
        f"this engine's version, {__version__} (pip install {TOOLKIT_COMMAND}=={__version__}).",
        as_json=argv_wants_json(argv),
        code=argv_refusal_code(argv),
    )
    return 2


#: How old an archive ``restore`` accepts without ``--allow-old-archive`` (BACKLOG #2614). A week:
#: a daily backup gives several archives inside it, so a refusal means the newest few backups are
#: missing, which is worth a deliberate decision, and every account change made after the archive
#: is undone by the restore.
_RESTORE_MAX_AGE_DAYS = 7.0


def _positive_days(text: str) -> float:
    """``--max-age-days``: a finite number of days above zero. Zero, a negative or NaN would refuse
    every archive, which reads as a fault in the archive rather than in the flag."""
    import math

    try:
        days = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a number of days: {text!r}") from exc
    if not math.isfinite(days) or days <= 0:
        raise argparse.ArgumentTypeError(f"must be a number of days above zero, not {text!r}")
    return days


def _non_negative_int(text: str) -> int:
    """``support-bundle --log-tail-lines``: a whole number of lines, zero or more. Zero omits the app
    log; a negative count is refused, because a slice by it would carry most of the newest log file
    rather than its tail (BACKLOG #5384)."""
    try:
        count = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a whole number of lines: {text!r}") from exc
    if count < 0:
        raise argparse.ArgumentTypeError(f"must be zero or more lines, not {text!r}")
    return count


def _build_parser() -> tuple[argparse.ArgumentParser, Dispatch]:
    """Build the engine's argument parser, and return it with the dispatch map (ADR 0201 slice 1).

    Building has no side effect: it installs no hook, touches no stream and dispatches nothing. So a
    test or a release smoke can read the real command surface without running ``main()``.
    ``run_cli`` calls this after it installs the last-resort hooks, the order ``main()`` always had.

    The map returned is :data:`_DISPATCH` itself, not a copy, so a test that patches an entry in it
    still reaches ``main()``.
    """
    # The epilog NAMES the moved commands and the command that runs them. It exposes nothing: the
    # engine registers none of them and loads no toolkit code (ADR 0201 section 3).
    moved = ", ".join(sorted(_moved_toolkit_commands()))
    parser = argparse.ArgumentParser(
        prog="messagefoundry",
        formatter_class=HelpFormatter,
        allow_abbrev=False,  # the pre-parse refusal reads --help and --version by exact spelling
        description=__doc__,
        epilog=f"Authoring commands ({moved}) are not in this command. Run them as "
        f"`{TOOLKIT_COMMAND} <command>`, from the separate {TOOLKIT_COMMAND} distribution.",
    )
    parser.add_argument(
        "--version",
        action=_VersionAction,
        nargs=0,
        default=argparse.SUPPRESS,
        help="print the version and the package directory that answered",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the engine + localhost API")
    serve.add_argument("--config", default="samples/config", help="config modules directory (*.py)")
    serve.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    # These override the corresponding settings; defaults live in ServiceSettings, not argparse, so
    # precedence (CLI > env > file > default) is honored — an unset flag falls through.
    serve.add_argument("--db", default=None, help="message store path (overrides [store].path)")
    # NOT "[api].host": that key is REFUSED as file/env input (ADR 0118 relocated it), so naming it
    # here pointed operators at a key they cannot set (BACKLOG #1852, #1361).
    serve.add_argument(
        "--host",
        default=None,
        help="API bind host (overrides [security].local_access_only / listen_address; an off-box "
        "host is reported as a posture loosening)",
    )
    serve.add_argument(
        "--port", type=int, default=None, help="API bind port (overrides [api].port)"
    )
    serve.add_argument(
        "--log-level",
        default=None,
        choices=LOG_LEVELS,
        help="logging verbosity (overrides [logging].level)",
    )
    serve.add_argument(
        "--env",
        default=None,
        help="active environment NAME (overrides [ai].environment; selects environments/<env>.toml "
        "values). Built-in names dev/staging/prod carry a default production tier; a custom name also "
        "needs [security].production_instance set.",
    )
    serve.add_argument(
        "--project-root",
        default=None,
        help="anchor for the per-environment value dir (overrides [environments].base_dir): the "
        "config-repo root that environments/<env>.toml resolves against. Default = the working "
        "directory (unchanged). Set this when serve runs from elsewhere than the repo root (e.g. "
        "under NSSM) so env() values aren't silently empty.",
    )
    serve.add_argument(
        "--shard",
        default=None,
        help="run only the inbound connections tagged with this shard id (L3 multi-process "
        "sharding). Outbound/routers/handlers are shared; only intake is partitioned. Omit to run "
        "the whole graph. `messagefoundry supervise` sets this per subprocess. A config declaring "
        "more than one engine shard requires a Postgres store, so every engine shard shares ONE database "
        "(ADR 0063) whose transform state converges (BACKLOG #5984); serve refuses it on SQLite "
        "and SQL Server.",
    )
    serve.add_argument(
        "--allow-insecure-bind",
        action="store_true",
        help="a dev override for a trusted, firewalled network, honoured only under "
        "[security].enforcement=warn. For the API it permits a non-loopback bind with NO operator "
        "certificate and no declared upstream terminator: the engine then serves TLS on its "
        "generated self-signed placeholder, which no trust store vouches for, so a remote client "
        "can authenticate the engine only by pinning that exact certificate, handed over out of "
        "band. For inbound MLLP, HTTP, DICOM SCP, raw-TCP and "
        "X12 listeners it permits a non-loopback CLEARTEXT bind, and PHI crosses the network "
        "unencrypted. Prefer [api].tls_cert_file (+ tls_key_file; off loopback it also needs "
        "MEFOR_TLS_REVOCATION_ATTESTED=1, docs/SECURITY.md, API revocation gate), and "
        "per-connection tls where the connector has it (raw-TCP and X12 have none). It relaxes no "
        "other API refusal, at least the /ui, plaintext proxy hop and revocation refusals.",
    )

    supervise = sub.add_parser(
        "supervise",
        help="L3 multi-process sharding: spawn one `serve --shard <id>` subprocess per shard "
        "(each its own db file + API port), monitor + restart them, stop all on shutdown",
    )
    supervise.add_argument(
        "--config", default="samples/config", help="config modules directory (*.py)"
    )
    supervise.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML passed to each shard (default: ./messagefoundry.toml if present)",
    )
    supervise.add_argument(
        "--db",
        default=None,
        help="base store path (overrides [store].path, whose default is messagefoundry.db); each "
        "engine shard gets <stem>_<shard>.db (a single default engine shard keeps the bare path)",
    )
    supervise.add_argument(
        "--base-port",
        type=int,
        default=None,
        help="API port for the first engine shard (overrides [api].port, whose default is 8765); "
        "subsequent engine shards get base+1, base+2, ... (sorted order)",
    )
    supervise.add_argument(
        "--env",
        default=None,
        help="active environment NAME passed to every shard (overrides each shard's [ai].environment)",
    )
    supervise.add_argument(
        "--project-root",
        default=None,
        help="anchor for each shard's environments/<env>.toml resolution, forwarded to every shard as "
        "`serve --project-root`. Set this together with --env so the spawned shards resolve the env "
        "value file regardless of their working directory (otherwise it resolves against the child CWD).",
    )

    validate = sub.add_parser("validate", help="check a config dir and report all problems")
    validate.add_argument("--config", default="samples/config", help="config modules directory")
    _add_anchor_flags(
        validate,
        env_help=_offline_env_help(
            "A reference that does not resolve is reported as a problem, naming its key."
        ),
    )
    validate.add_argument("--json", action="store_true", help="emit JSON")

    graph = sub.add_parser("graph", help="print the wired Connection/Router/Handler graph")
    graph.add_argument("--config", default="samples/config", help="config modules directory")
    _add_anchor_flags(
        graph,
        env_help=_offline_env_help(
            "A reference that does not resolve is listed under env_problems beside the graph, "
            "naming its key, as are settings or a value file that cannot be read; graph reports "
            "them and does not fail on them.",
            root_scope="Under an explicit --project-root",
        ),
    )
    graph.add_argument("--json", action="store_true", help="emit JSON")

    dryrun = sub.add_parser(
        "dryrun",
        help="run messages through the config without sending",
        description="Run messages through the config without sending. The preview honors "
        "[pipeline].snapshot_on_send (copy-on-Send, ADR 0104) resolved best-effort from the service "
        "settings (--service-config, else ./messagefoundry.toml if present); when no settings load "
        "it falls back to the setting's own default (ON) — matching the default engine, never a "
        "silent OFF (#230), except under --env, where a settings load error stops the run. "
        "A MEFOR_* variable that is a settings section's name alone can stop "
        "the run instead; SectionNameEnvError in messagefoundry.config.settings says when.",
    )
    dryrun.add_argument("--config", default="samples/config", help="config modules directory")
    _add_anchor_flags(
        dryrun,
        env_help=_offline_env_help(
            "A reference that does not resolve stops the run, which names its key."
        ),
    )
    dryrun.add_argument(
        "--messages", required=True, nargs="+", help="HL7 file(s) or directories of *.hl7"
    )
    dryrun.add_argument("--inbound", default=None, help="inbound connection to simulate")
    dryrun.add_argument("--json", action="store_true", help="emit JSON")
    dryrun.add_argument(
        "--show-phi",
        action="store_true",
        help="include full message bodies (raw + payloads) — PHI; redacted by default",
    )
    dryrun.add_argument(
        "--trace",
        nargs="?",
        const="json",
        default=None,
        choices=["json"],
        help="emit a line-addressable sys.settrace execution trace of the Router/Handler run as JSON "
        "(ADR 0072; preview-only + additive — no dispatch change). Feeds the #92 live-debug loop and "
        "#84 profiling/coverage. Assigned locals and msg writes are PHI: REDACTED unless --show-phi. "
        "`--trace` is equivalent to `--trace json`.",
    )

    check = sub.add_parser(
        "check",
        help="run validate + dryrun (+ advisory ruff/mypy) as a commit/CI gate",
        description="Run validate + dryrun (+ advisory ruff/mypy) as a commit/CI gate. The dryrun "
        "sub-check previews under [pipeline].snapshot_on_send (copy-on-Send, ADR 0104) resolved "
        "best-effort from the settings the posture check reads: this instance's "
        "messagefoundry.toml, or with no file, the MEFOR_* environment when --env or "
        "MEFOR_AI_ENVIRONMENT names the instance. When no settings load, the preview falls back to the "
        "setting's own default (ON) — matching the default engine, never a silent OFF (#230). A MEFOR_* "
        "variable that is a settings section's name alone can fail the dryrun check instead; "
        "SectionNameEnvError in messagefoundry.config.settings says when. "
        "Under --project-root with no --service-config, check reads the project root's "
        "messagefoundry.toml, else the config dir's, while serve with the same flags reads the "
        "one in its own working directory; when they differ, each settings check's line names "
        "the file it read. With neither file, a messagefoundry.toml in the working directory is "
        "not read, and the settings checks skip and name it. An explicit --service-config is "
        "read wherever it points, the working directory's file included. Without --project-root, "
        "a directory named messagefoundry.toml in the working directory, when the upward search "
        "reaches it, fails the settings checks, as it stops serve.",
    )
    check.add_argument("--config", default="samples/config", help="config modules directory")
    _add_anchor_flags(
        check,
        env_help="active environment NAME, read as serve --env reads it (ADR 0050 AC-6): it selects "
        "environments/<env>.toml values and overrides [ai].environment, above the file and "
        "MEFOR_AI_ENVIRONMENT, so the settings checks apply serve's posture refusal to that name, and "
        "with no messagefoundry.toml they grade that instance instead of skipping. With no --env, "
        "check adopts no required-env refusal.",
    )
    check.add_argument(
        "--messages", default=None, help="HL7 fixtures dir (dryrun gates when it has *.hl7)"
    )
    check.add_argument("--no-lint", action="store_true", help="skip the advisory ruff/mypy checks")
    check.add_argument(
        "--strict-handler-security",
        action="store_true",
        help="promote the ADR 0144 handler-security lint to a blocking (required) check",
    )
    check.add_argument(
        "--allow-empty-config",
        action="store_true",
        help="accept a config directory that declares no connections (BACKLOG #1648). Without it "
        "the validate check fails on one, the way serve and reload refuse it. Scoped to `check` — "
        "serve has no opt-out",
    )
    check.add_argument(
        "--handler-security-allow",
        action="append",
        default=None,
        metavar="ROOT",
        help="vet a third-party import ROOT (e.g. dateutil) so unvetted-import does not flag it; "
        "repeatable. Matches the import root, not the PyPI dist name (ADR 0144)",
    )
    check.add_argument("--json", action="store_true", help="emit JSON")

    connection = sub.add_parser(
        "connection",
        help="manage connections.toml — list / upsert / remove (ADR 0007; the VS Code editor shells this)",
    )
    connection.add_argument("action", choices=["list", "upsert", "remove", "schema"])
    connection.add_argument("--config", default="samples/config", help="config modules directory")
    connection.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML for [egress]/active-env validation (default: "
        "./messagefoundry.toml if present)",
    )
    connection.add_argument("--name", default=None, help="connection name (for remove)")
    connection.add_argument(
        "--direction",
        choices=["inbound", "outbound"],
        default=None,
        help="which connection to remove when an inbound and an outbound share --name",
    )
    connection.add_argument(
        "--data", default=None, help="connection JSON for upsert (default: read from stdin)"
    )
    connection.add_argument("--json", action="store_true", help="emit JSON")

    codeset = sub.add_parser(
        "codeset",
        help="manage codesets/*.csv translation tables — list / show / upsert / "
        "rename / remove (the VS Code grid editor shells this)",
    )
    codeset.add_argument("action", choices=["list", "show", "upsert", "rename", "remove"])
    codeset.add_argument("--config", default="samples/config", help="config modules directory")
    codeset.add_argument(
        "--name",
        default=None,
        help="code-set name (the file stem; required for show/rename/remove)",
    )
    codeset.add_argument("--to", default=None, help="new name for `codeset rename`")
    codeset.add_argument(
        "--data",
        default=None,
        help="code-set DETAIL JSON for upsert (default: read from stdin)",
    )
    codeset.add_argument("--json", action="store_true", help="emit JSON")

    alert = sub.add_parser(
        "alert",
        help="manage [[alerts.rules]] in the service-settings TOML — list / add / remove "
        "(ADR 0014; the VS Code 'New Alert' editor shells this)",
    )
    alert.add_argument("action", choices=["list", "add", "remove"])
    alert.add_argument(
        "--service-config",
        default="messagefoundry.toml",
        help="service settings TOML the rules live in (created on `add` if absent)",
    )
    alert.add_argument(
        "--data", default=None, help="alert-rule JSON for add (default: read from stdin)"
    )
    alert.add_argument("--index", type=int, default=None, help="rule ordinal (for remove)")
    alert.add_argument("--json", action="store_true", help="emit JSON")

    security = sub.add_parser(
        "security",
        help="show / set the [security] posture in the service-settings TOML — the plain-language "
        "secure-by-default switches (ADR 0118; the VS Code [security] editor shells this)",
    )
    security.add_argument("action", choices=["show", "set"])
    security.add_argument(
        "--service-config",
        default="messagefoundry.toml",
        help=(
            "service settings TOML the [security] section lives in (created, if absent, by a "
            "`set` that changes a key)"
        ),
    )
    security.add_argument(
        "--data",
        default=None,
        help="[security] updates JSON for set (default: read from stdin); a null value RESETS that "
        "switch to its secure default",
    )
    security.add_argument("--json", action="store_true", help="emit JSON")

    # The old wording read "a SECRET-FREE / PHI-free support zip". The config summary holds no
    # secret and the status snapshot is metadata-only, the phi_contract's own terms, but the log
    # tail meets neither, because its redaction is best-effort: a single-token identifier
    # survives it (messagefoundry/redaction.py states that residual), and an operator username
    # is exactly that shape while this engine's own settings classifier calls a username a
    # credential. A blanket claim resting on a member that does not meet it is the
    # false-premise shape CLAUDE.md section 11 forbids, so the claim was repaired rather than the
    # control -- see BACKLOG #1475 and the exclusion table in
    # tests/test_log_redaction_secret_domain.py for why the username class stays out. The help
    # repeats the manifest phi_contract's log-tail residual because an operator reads it before the
    # zip exists; tests/test_support_bundle.py and tests/test_b532w3_redaction_bundle_members.py
    # hold the two to the same terms (BACKLOG #5385).
    # Both the command list and `support-bundle --help` print it.
    support_bundle_help = (
        "write a support zip to hand to support (#49). Its members: version.txt (the engine "
        "version); manifest.json (at least a list of the other members, the engine version, a generation "
        "time and the phi_contract); config-summary.json (counts/names only, holding no "
        "secret); status.json (from the metadata-only status models); and, when written, app-log.txt, "
        "a REDACTED app-log tail or an MF-BUNDLE-LOG-* code in its place. The tail's "
        "redaction is BEST-EFFORT, and values survive it: at least a single-token identifier such "
        "as an operator username and, on a non-production instance logging at DEBUG, a message "
        "body the log recorded in a shape the redaction does not read. Handle the zip as a copy of "
        "the app log, not as secret-free or PHI-free; manifest.json's phi_contract states it too"
    )
    support_bundle = sub.add_parser(
        "support-bundle", help=support_bundle_help, description=support_bundle_help
    )
    support_bundle.add_argument(
        "--out", required=True, help="path to write the support-bundle .zip"
    )
    support_bundle.add_argument(
        "--config",
        default=None,
        help="config modules directory — drives the graph summary (counts/names only, no secret)",
    )
    support_bundle.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present) — drives the status "
        "snapshot + the redacted log tail",
    )
    support_bundle.add_argument(
        "--log-tail-lines",
        type=_non_negative_int,
        default=None,
        help="at most this many trailing app-log lines are included (redacted), from at most the "
        "last 4 MiB of the file; default 500; 0 omits the app log",
    )

    sub.add_parser(
        "gen-key", help="generate a base64 key for MEFOR_STORE_ENCRYPTION_KEY (PHI-at-rest)"
    )

    protect_key = sub.add_parser(
        "protect-key",
        help="DPAPI-protect the store key to a file for [store].encryption_key_file (Windows-only)",
    )
    protect_key.add_argument(
        "--out",
        required=True,
        help="path to write the protected key file (must not exist; a file is never replaced)",
    )
    protect_key.add_argument(
        "--generate",
        action="store_true",
        help="mint a fresh key and protect it (printed once to stderr so you can back it up offline)",
    )
    protect_key.add_argument(
        "--user",
        action="store_true",
        help="protect under the current USER only (default: machine scope, so the low-privilege "
        "service account can read the key at startup)",
    )
    protect_key.add_argument(
        "--grant-account",
        default=None,
        metavar="PRINCIPAL",
        help="also grant READ on the key file to this service principal — a name like "
        "'NT SERVICE\\MessageFoundry' or a SID. SYSTEM is always granted read (so a LocalSystem "
        "service starts); pass this for a virtual / gMSA service account. A gMSA may resolve as "
        "a computer account, so a plain computer account (DOMAIN\\HOST$) is admitted too. Which "
        "kinds of name are admitted: docs/PHI.md, 'Key files'.",
    )

    cert = sub.add_parser(
        "cert",
        help="certificate tooling (BACKLOG #71/#72): import a PKCS#12/.pfx bundle to the PEM files the "
        "TLS loaders read, list cert facts (read-only inventory), or mint a self-signed placeholder "
        "cert",
    )
    cert_sub = cert.add_subparsers(dest="cert_command", required=True)

    cert_import = cert_sub.add_parser(
        "import",
        help="import a PKCS#12/.pfx bundle into cert.pem / key.pem / ca-chain.pem. The passphrase is "
        "read ONLY from MEFOR_PFX_PASSWORD (never a CLI arg); key.pem is written owner-only (mode 0600 "
        "on POSIX, a restrictive access list on Windows). It refuses to overwrite an existing "
        "cert.pem, key.pem or ca-chain.pem, refuses a directory holding a ca-chain.pem when the "
        "bundle carries no CA, since that chain would not chain the new key, and removes the files "
        "it wrote if one cannot be written",
    )
    cert_import.add_argument(
        "--pfx", required=True, help="path to the PKCS#12/.pfx bundle to import"
    )
    cert_import.add_argument(
        "--out-dir",
        required=True,
        help="directory to write cert.pem / key.pem / ca-chain.pem into (created if absent)",
    )
    cert_import.add_argument("--json", action="store_true", help="emit JSON")

    cert_inventory = cert_sub.add_parser(
        "inventory",
        help="read-only certificate inventory: print subject / issuer / notAfter / SAN / days-remaining "
        "/ expired per cert, and issuer / nextUpdate / days-remaining per CRL file. Sources: --cert "
        "PATH (repeatable), the [api] TLS material, settings-level CRL files and SQL Server store "
        "pin of "
        "--service-config, and/or the wired TLS certs and inbound CRLs of --config",
    )
    cert_inventory.add_argument(
        "--cert",
        action="append",
        default=None,
        metavar="PATH",
        help="a certificate PEM file to inventory (repeatable)",
    )
    cert_inventory.add_argument(
        "--config",
        default=None,
        help="config modules directory — inventory every wired TLS cert (Connection tls_cert_file)",
    )
    cert_inventory.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML — a source in its own right: the [api] TLS cert the bind serves "
        "with (an operator chain, or the pair the engine mints beside the store), the "
        "service-caller certs and the CRL files the settings name, and under --json an `api_tls` "
        "object naming the scheme and that cert",
    )
    cert_inventory.add_argument("--json", action="store_true", help="emit JSON")

    cert_self_signed = cert_sub.add_parser(
        "self-signed",
        help="mint a self-signed EC P-384 cert+key (cert.pem / key.pem) as a TLS PLACEHOLDER (no "
        "chain of trust: better than cleartext, worse than an operator-supplied chain, so replace "
        "it); key.pem is written owner-only (mode 0600 on POSIX, a restrictive access list on "
        "Windows). It refuses to overwrite an existing cert.pem or key.pem, refuses a directory "
        "holding a ca-chain.pem, which would not chain the new key, and removes the files it wrote "
        "if one cannot be written",
    )
    cert_self_signed.add_argument(
        "--cn",
        required=True,
        help="certificate common name (also added as a SAN: an IP SAN for an IP address, else DNS)",
    )
    cert_self_signed.add_argument(
        "--san",
        action="append",
        default=None,
        metavar="NAME",
        help="an extra SAN, a hostname or an IP address (repeatable)",
    )
    cert_self_signed.add_argument(
        "--days", type=int, default=365, help="validity in days (default 365)"
    )
    cert_self_signed.add_argument(
        "--out-dir",
        required=True,
        help="directory to write cert.pem / key.pem into (created if absent)",
    )
    cert_self_signed.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #1236 (ASVS availability). A sole-administrator deployment had NO recovery from account
    # lockout: self-reset is refused, an admin reset needs ANOTHER admin, `provision-admin` refuses
    # while that administrator is still enabled (a lockout is not a disable), and without an address
    # the ACCOUNT_LOCKED notice never leaves the process. Every exit is individually deliberate; they
    # close SIMULTANEOUSLY for a deployment with one administrator. This is the offline exit.
    admin_unlock = sub.add_parser(
        "admin-unlock",
        help="clear a local account's lockout from the host (offline sole-administrator recovery)",
    )
    admin_unlock.add_argument("--username", required=True, help="the locked account to unlock")
    admin_unlock.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    admin_unlock.add_argument("--db", default=None, help="store path (overrides [store].path)")
    admin_unlock.add_argument(
        "--reset-cycles",
        action="store_true",
        help=(
            "also zero both lock cycle counts, so the next lock starts at the base length; use it "
            "only when you know the campaign against this account is over (ADR 0197)"
        ),
    )
    admin_unlock.add_argument("--json", action="store_true", help="emit JSON")

    # ADR 0207 section 6: a site whose every enabled Administrator is a directory account with no
    # engine factor has nobody who can issue an enrolment code. This is the host's exit, on
    # admin-unlock's gate, for any directory account.
    issue_enrolment_code = sub.add_parser(
        "issue-enrolment-code",
        help="issue a directory account's one-time enrolment code from the host (offline)",
        description="Issue the single-use enrolment code a directory account needs to bind its "
        "first engine factor, for a site where no Administrator can issue one from the console. "
        "Runs against the store directly, on the same host gate as admin-unlock. On SQLite it "
        "refuses while another connection holds the store, and when it cannot tell; on a server "
        "store it cannot tell, so run it with the engine stopped. It prints the code once; hand it "
        "over after confirming who is asking, never through the account's own mail or chat. It "
        "refuses a local account, a disabled account and an account that holds a factor.",
    )
    issue_enrolment_code.add_argument(
        "--username", required=True, help="the directory account the code is for"
    )
    issue_enrolment_code.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    issue_enrolment_code.add_argument(
        "--db", default=None, help="store path (overrides [store].path)"
    )
    issue_enrolment_code.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #2614. DELETE /sessions ends sessions in bulk through the API; this is the same act
    # from the host, for when the API itself is what is not trusted. Same host gate as admin-unlock.
    admin_revoke_sessions = sub.add_parser(
        "admin-revoke-sessions",
        help="end the sessions it finds, of any account, from the host (the API is not needed)",
        description="End the sessions it finds, of any account, directly against the store, on "
        "the same host gate as admin-unlock, and raise the global session epoch, which refuses "
        "the sessions signed in before it unless someone with write access to the database "
        "lowers or deletes its row. docs/SECURITY.md, Limits of the session sweep, says what "
        "else it may miss. It writes an auth.session_revoked audit row after the revoke, and says "
        "so when the store refuses that row or when the revoke's outcome is unknown. Run it with "
        "the engine stopped, as ADR 0171 says for the commands on that gate.",
    )
    admin_revoke_sessions.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    admin_revoke_sessions.add_argument(
        "--db", default=None, help="store path (overrides [store].path)"
    )
    admin_revoke_sessions.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #1136 (ASVS 6.3.2). The engine creates no account on its own (ADR 0183 Amendment A), so
    # this is how an install gets its first administrator. There is deliberately no --password and no
    # --password-file -- see `_provision_admin`.
    provision_admin = sub.add_parser(
        "provision-admin",
        help="create the first administrator offline (the engine creates no account on its own)",
        description="Create the first Administrator from the host, against the store the service "
        "uses. The engine creates no account on its own, so nobody can manage a new install until "
        "this runs. It refuses, before asking for a password, when an enabled local Administrator "
        "with a usable password already exists or an argument is out of range; a directory or "
        "federated Administrator does not block it, and it creates the store only once the password "
        "has passed the policy, so a refusal leaves no new SQLite store file behind. Run it with the "
        "engine stopped.",
    )
    provision_admin.add_argument(
        "--username", required=True, help="the administrator to create (no default, on purpose)"
    )
    provision_admin.add_argument("--display-name", default=None, help="optional display name")
    # BACKLOG #1138 (owner ruling 2026-10-10): required, so no Administrator starts without the address
    # its security notices go to. ADR 0183 Amendment D reverses that ADR's Option 5.
    provision_admin.add_argument(
        "--email",
        required=True,
        help="notification address for out-of-band security notices: one plain mailbox, such as "
        "name@example.org (required; a blank or malformed address is refused before the prompt)",
    )
    provision_admin.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    provision_admin.add_argument("--db", default=None, help="store path (overrides [store].path)")
    provision_admin.add_argument("--json", action="store_true", help="emit JSON")
    provision_admin.add_argument(
        "--no-totp",
        action="store_true",
        help="do not enrol an authenticator app (refused while [security].require_mfa is on)",
    )
    # Vault BACKLOG #3411 (key custody S3): under [store].key_provider = 'host' this command mints
    # the store key. Without this option it keeps the key for the account running it; with it, it
    # writes the machine-scope handoff the named service account converts on its first start.
    provision_admin.add_argument(
        "--service-account",
        default=None,
        help="under [store].key_provider = 'host', mint the store key for this Windows service "
        "account (such as 'NT SERVICE\\MessageFoundry') as a handoff it converts on its first "
        "start; without it the key is kept for the account running this command",
    )

    # ADR 0183 Amendment A, Wave 1c (BACKLOG #1136). An enabled Administrator with no address is
    # refused at the next start by the ADR 0167 deliverability gate, and provision-admin then refuses
    # too when a local Administrator with a usable password exists. provision-admin can no longer
    # leave one (BACKLOG #1138), but a directory account granted the role can, and so can a store an
    # earlier build wrote.
    # This is the offline exit, on admin-unlock's gate.
    admin_set_notify_email = sub.add_parser(
        "admin-set-notify-email",
        help="set a missing security-notice address on an enabled Administrator from the host "
        "(offline; fills an absent address only, never clears or changes one)",
        description="Set the engine-owned notification address (users.notify_email) on an enabled "
        "Administrator that has none, so a PHI instance under [security].enforcement=enforce can "
        "start. Runs against the store directly, on the same host gate as admin-unlock; run it with "
        "the engine stopped. It refuses at least a blank address, an address that is not one plain "
        "mailbox, a non-Administrator, a disabled account, and an account that already has an "
        "address: change an existing address from the web console, which notifies the old one.",
    )
    admin_set_notify_email.add_argument(
        "--username", required=True, help="the enabled Administrator to address"
    )
    admin_set_notify_email.add_argument(
        "--email",
        required=True,
        help="the notification address to set: one plain mailbox, such as name@example.org",
    )
    admin_set_notify_email.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    admin_set_notify_email.add_argument(
        "--db", default=None, help="store path (overrides [store].path)"
    )
    admin_set_notify_email.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #2226, ADR 0171 Amendment B (owner ruling 2026-10-06). A sole Administrator whose only
    # factor is TOTP could not replace a suspect seed: the admin reset refuses a self-target, and
    # self-service removal refuses the last factor. This replaces the seed in place, on
    # admin-unlock's gate, and never leaves the account without a factor.
    admin_reset_totp = sub.add_parser(
        "admin-reset-totp",
        help="replace the sole Administrator's authenticator-app (TOTP) seed from the host "
        "(offline; enrols the new seed at the terminal, so the account never has no factor)",
        description="Replace the TOTP seed and the recovery codes of the only enabled "
        "Administrator, from the host. A new seed is shown on the console, never on stdout or "
        "stderr, and must be proved with a code before anything is written; the old seed, the old "
        "recovery codes and every session of the account then end in one transaction with the "
        "audit row. Runs against the store directly, on the same host gate as admin-unlock; run "
        "it with the engine stopped. It refuses at least an unknown account, a non-Administrator, "
        "an Administrator with an enabled peer (who resets it from the web console), a disabled "
        "account and an account with no TOTP enrolled.",
    )
    admin_reset_totp.add_argument(
        "--username", required=True, help="the sole enabled Administrator whose seed to replace"
    )
    admin_reset_totp.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    admin_reset_totp.add_argument("--db", default=None, help="store path (overrides [store].path)")
    admin_reset_totp.add_argument("--json", action="store_true", help="emit JSON")

    audit_verify = sub.add_parser(
        "audit-verify", help="verify the audit-log hash chain (tamper-evidence)"
    )
    audit_verify.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    audit_verify.add_argument("--db", default=None, help="store path (overrides [store].path)")
    audit_verify.add_argument(
        "--allow-empty",
        action="store_true",
        help="exit 0 instead of 3 when the audit log verifies clean but holds no rows. Without it "
        "an empty log is a distinct exit code, so a scheduled job cannot read 'there was nothing "
        "to verify' as a pass (exit 1 stays a BROKEN CHAIN, exit 2 'could not open the store', "
        "exit 4 'this shell holds no key while its settings require one, and the chain's first "
        "row names a key', exit 5 'the same shell, and the chain is keyless'). It does not apply "
        "in that shell: an empty log there exits 2 or 5",
    )
    # ONE mutually-exclusive group: the two flags carry the same value in two transports, and argparse
    # refusing both is better than silently letting one win.
    audit_verify_anchor = audit_verify.add_mutually_exclusive_group()
    audit_verify_anchor.add_argument(
        "--expected-anchor",
        default=None,
        metavar="COUNT:HEAD",
        help="also compare against an anchor previously printed by 'audit-anchor' (COUNT is the "
        "newest row's sequence number, which the off-box audit record carries as 'seq'). The hash-chain "
        "walk alone CANNOT see a truncated tail (the surviving prefix still chains cleanly); this "
        "is what detects it",
    )
    audit_verify_anchor.add_argument(
        "--expected-anchor-file",
        default=None,
        metavar="PATH",
        help="read the COUNT:HEAD anchor from a UTF-8 text file holding the output of "
        "'messagefoundry audit-anchor' (on PowerShell 5.1 pipe to 'Set-Content -Encoding utf8' — "
        "its '>' writes UTF-16, which is refused)",
    )
    # vault BACKLOG #2612. Not in the anchor's group: an anchor and a set of rows are different
    # witnesses, and both may be checked in the one walk.
    audit_verify.add_argument(
        "--expected-row",
        action="append",
        default=None,
        metavar="SEQ:ROW_HASH",
        help="also check that the row at sequence number SEQ is still in the chain with this full "
        "row_hash, as the off-box audit record carries them ('seq' and 'row_hash'; never the row "
        "id). Repeatable. A row that is gone, or whose hash differs, is a broken chain (exit 1). "
        "Every pair given here and in --expected-rows-file is checked in one walk of the chain",
    )
    audit_verify.add_argument(
        "--expected-rows-file",
        default=None,
        metavar="PATH",
        help="read SEQ:ROW_HASH pairs, one per line, from a UTF-8 text file of at most "
        f"{_AUDIT_ROWS_FILE_MAX_BYTES // 2**20} MiB, such as pairs exported from the off-box audit "
        "copy. Blank lines are skipped. Checked as --expected-row is",
    )

    audit_anchor = sub.add_parser(
        "audit-anchor",
        help="print the audit log's external anchor (COUNT:HEAD) to hold out-of-band and pass back "
        "to 'audit-verify --expected-anchor'",
    )
    audit_anchor.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    audit_anchor.add_argument("--db", default=None, help="store path (overrides [store].path)")
    audit_anchor.add_argument("--json", action="store_true", help="emit JSON")

    rotate_key = sub.add_parser(
        "rotate-key",
        help="re-encrypt the store under the active MEFOR_STORE_ENCRYPTION_KEY (run with the engine "
        "stopped; keep the prior key in MEFOR_STORE_ENCRYPTION_KEYS_RETIRED)",
    )
    rotate_key.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    rotate_key.add_argument("--db", default=None, help="store path (overrides [store].path)")

    # BACKLOG #305 (ASVS 13.2.2): the provisioning half of the server-DB privilege split. Under the
    # server-DB default [store].schema_management = "external" the engine runs no DDL at open, so a
    # DBA runs this, as a DDL-capable principal, before the first start and before the first start
    # of any build whose schema moved.
    store_cmd = sub.add_parser(
        "store",
        help="store administration: provision-schema runs a server database's schema DDL as a "
        "provisioning principal, so the engine's runtime login needs no DDL rights (BACKLOG #305); "
        "attest-transit-bound and withdraw-transit-bound record the vault_transit AES-GCM bound "
        "attestation on any backend (BACKLOG #2337)",
    )
    store_sub = store_cmd.add_subparsers(dest="store_command", required=True)
    provision_schema = store_sub.add_parser(
        "provision-schema",
        help="create or upgrade the sqlserver/postgres store schema as the CURRENT principal (run "
        "by a DBA before the first serve and after an upgrade that moves the schema). On SQL "
        "Server it also enables READ_COMMITTED_SNAPSHOT and ALLOW_SNAPSHOT_ISOLATION",
    )
    provision_schema.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    provision_schema.add_argument(
        "--username",
        default=None,
        help="connect as this provisioning principal instead of [store].username (auth = 'sql' "
        "or postgres). Its password is read ONLY from MEFOR_STORE_PASSWORD, never an argument. "
        "Under auth = 'integrated' the command connects as the Windows account running it",
    )
    provision_schema.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #2337 (owner rulings 2026-10-07): on vault_transit the engine counts no AES-GCM
    # invocations, so serve needs a recorded, audited attestation naming the Transit data key. Only
    # these two commands write it; there is no API endpoint and no permission for it.
    attest_transit = store_sub.add_parser(
        "attest-transit-bound",
        help="record, with an audit row, that the vault_transit data key's rotation policy keeps "
        "each key version under 2**32 encryptions. serve on vault_transit refuses to start under "
        "[security].enforcement=enforce without it",
        description="Record who attests, and when, that the Transit data key the store is "
        "configured with (MEFOR_STORE_TRANSIT_KEY) is rotated before any one key version seals "
        "2**32 values. The engine counts no AES-GCM invocations on vault_transit, so this record "
        "stands in for the count. It binds to the key NAME: rotating versions inside that key "
        "keeps it, and pointing the store at another key name voids it. It binds to the name "
        "only, so a store pointed at another Vault or Transit mount holding a key of the same "
        "name keeps it. It replaces any earlier "
        "attestation. The row and its audit row commit in one transaction, with the OS user as "
        "the actor. serve reads it at its next start.",
    )
    attest_transit.add_argument(
        "--reason",
        required=True,
        help="why the bound holds, for example the Transit key's rotation policy (recorded in the "
        "store and in the audit row)",
    )
    withdraw_transit = store_sub.add_parser(
        "withdraw-transit-bound",
        help="remove the vault_transit bound attestation, with an audit row; serve then refuses "
        "under [security].enforcement=enforce until it is recorded again",
        description="Delete the recorded vault_transit AES-GCM bound attestation. The delete and "
        "its audit row commit in one transaction, with the OS user as the actor. With nothing "
        "recorded it changes nothing and writes no audit row.",
    )
    withdraw_transit.add_argument(
        "--reason", default=None, help="why it is withdrawn (optional; recorded in the audit row)"
    )
    for transit_cmd in (attest_transit, withdraw_transit):
        transit_cmd.add_argument(
            "--service-config",
            default=None,
            help="service settings TOML (default: ./messagefoundry.toml if present)",
        )
        transit_cmd.add_argument("--db", default=None, help="store path (overrides [store].path)")
        transit_cmd.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #305 part E2 (ASVS 13.2.2): the read-only per-hop privilege read-out. It probes the store
    # principal with the startup preflight's own probe, each Vault token with a self-lookup and a
    # capabilities read, and the AD bind account with Who am I and a read of its own groups; it
    # prints the identity and minimal grant of the SMTP and IdP hops, which it cannot probe.
    check_privileges = sub.add_parser(
        "check-privileges",
        help="read-only: probe the store principal's effective privileges, each Vault token's "
        "policies and capabilities, and the AD bind account's identity and administrative groups; "
        "print the identity and minimal grant of the SMTP and IdP hops (printed, not probed). "
        # The codes are literal so the parser stays import-light; test_store_privilege_check pins
        # them against messagefoundry.privilege_check.
        "Exits 3 on an over-grant, 4 when a probe could not observe its principal, 1 when the "
        "settings do not load (BACKLOG #305)",
    )
    check_privileges.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    check_privileges.add_argument(
        "--db",
        default=None,
        help="store path (overrides [store].path; a relative path is read under "
        "[environments].base_dir when one is set, else from the current directory)",
    )
    check_privileges.add_argument("--json", action="store_true", help="emit JSON")

    backup = sub.add_parser(
        "backup",
        help="take an on-demand DR backup now: snapshot the store + bundle the config, encrypt to a "
        ".mfbak archive at the destination, restore-verify, prune to keep-N (ADR 0049, #60)",
    )
    backup.add_argument(
        "--config", default="samples/config", help="config modules dir bundled into the archive"
    )
    backup.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present) — [backup] + the "
        "store key source",
    )
    backup.add_argument("--db", default=None, help="store path (overrides [store].path)")
    backup.add_argument(
        "--destination",
        default=None,
        help="LOCAL or UNC destination dir (overrides [backup].destination). No cloud target.",
    )
    backup.add_argument(
        "--no-verify", action="store_true", help="skip the restore-verify after writing the archive"
    )
    backup.add_argument(
        "--full-verify",
        action="store_true",
        help="also run the heavier full restore-verify (open the snapshot through open_store)",
    )
    backup.add_argument(
        "--config-only",
        action="store_true",
        help="back up the config bundle only (no store snapshot) — forced on a server-DB store",
    )
    backup.add_argument("--json", action="store_true", help="emit JSON")

    restore_verify = sub.add_parser(
        "restore-verify",
        help="verify an existing .mfbak archive WITHOUT activating it: key-fingerprint precheck "
        "(KEY_MISMATCH before decrypt) -> decrypt -> integrity_check + row-count (ADR 0049, #60)",
    )
    restore_verify.add_argument("archive", help="path to the .mfbak archive to verify")
    restore_verify.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present) — the store key source",
    )
    restore_verify.add_argument("--db", default=None, help="store path (overrides [store].path)")
    restore_verify.add_argument(
        "--full",
        action="store_true",
        help="run the heavier full restore-verify (open the embedded store through open_store)",
    )
    restore_verify.add_argument("--json", action="store_true", help="emit JSON")

    cipher_audit = sub.add_parser(
        "cipher-audit",
        help="read every sealed value in the LIVE store (SQLite, PostgreSQL or SQL Server) back "
        "through the store cipher, read-only, and report per-cell counts and the first failing "
        "row, never a value. Exit 0 PASS, 1 FAIL (at least: a value that does not decrypt, a BLOB "
        "where the store writes text, a non-blank value with no at-rest marker on a surface the "
        "keyed store has sealed, or a walk stopped part way, by a VACUUM, a lock, a lost "
        "connection, an unreadable row or the key service), 2 could not start, 3 NOT_COVERED (a "
        "PostgreSQL or SQL Server store whose catalog does not show this login a table or column "
        "the cipher inventory expects, at least through a missing grant, so those cells were not "
        "read; at least also a PostgreSQL table whose row-level security may hide rows from this "
        "login, or whose row-security catalog read failed, so its rows may not all have been "
        "read), 4 KEY_MISMATCH. With --json, row_filtered lists those tables, and is null where "
        "no row filter was read, at least on SQLite, on SQL Server, and on a PostgreSQL open "
        "refused as keyless before any catalog read. Run it with the service's own key: a shell "
        "without it resolves keyless and reports KEY_MISMATCH. Under [store].cipher_provider = "
        "'vault_transit' values go to Transit in batches of up to 128 values and 524,288 "
        "characters of them, and a value past that bound alone (BACKLOG #1719, #6706)",
    )
    cipher_audit.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present) — the store key source",
    )
    cipher_audit.add_argument(
        "--db",
        default=None,
        help="SQLite store path (overrides [store].path); refused when [store].backend is a server",
    )
    cipher_audit.add_argument(
        "--table",
        action="append",
        default=None,
        help="audit only this table's cipher cells (repeatable; default: every cipher-covered table)",
    )
    cipher_audit.add_argument(
        "--chunk-rows",
        type=int,
        default=None,
        help=(
            "rows read per statement, each its own short read transaction (default 500); on a"
            " server store the body cells and attachment chunks read at most 16 a statement"
        ),
    )
    cipher_audit.add_argument(
        "--busy-timeout",
        type=float,
        default=5.0,
        help="seconds a read waits on a lock the running service holds (default 5; SQLite only, "
        "a server statement runs under [store].command_timeout)",
    )
    cipher_audit.add_argument("--json", action="store_true", help="emit JSON")

    # BACKLOG #5094: the epilog is the one statement of what a restore rolls back, whole, so
    # `messagefoundry restore --help` prints it on any installed engine; the store_restored alert
    # and the age refusal point here. An import-free leaf, so the parser can build from it; the
    # startup import budget names it. HelpFormatter, because the default breaks an epilog at a
    # hyphen and the notice names hyphenated commands an operator copies.
    from messagefoundry.restore_notice import RESTORE_ROLLBACK_NOTICE

    restore = sub.add_parser(
        "restore",
        help="restore a .mfbak archive's store to a NEW destination path: verify -> decrypt -> write "
        "the store (and optionally the config bundle), or with --config-to alone a CONFIG-ONLY "
        "archive's config bundle. REFUSES to overwrite anything (ADR 0049, #60)",
        epilog=RESTORE_ROLLBACK_NOTICE,
        formatter_class=HelpFormatter,
    )
    restore.add_argument("archive", help="path to the .mfbak archive to restore")
    # Vault BACKLOG #5233: --to is not argparse-required, because a CONFIG-ONLY archive (a server-DB
    # store's backup) carries no store for it to name. `_restore` refuses a run with neither.
    restore.add_argument(
        "--to",
        default=None,
        help="destination store path to write. It must NOT already exist — restoring over a live store "
        "is unrecoverable, so a taken store name, or a taken SQLite -wal/-shm/-journal name beside it "
        "(a file, a directory or a link, a dangling one included), is refused, and the store and "
        "sidecar names are read again just before the write. Not caught, at least: a sidecar created "
        "after that re-read. Nor, on Windows, a taken -wal, -shm or -journal name, or a "
        "dangling link at the store name when the store is copied into place, on a share or drive "
        "that neither read could reach: an unreachable share, which reads as free (at least WinError "
        "53 and 67), or a drive letter that is gone (at least WinError 3). Nor, on Windows, "
        "when the store is copied rather than hard-linked into place, a dangling link planted at the "
        "store name after that re-read, which is followed. "
        "Also refused: a name holding ':', and on Windows a "
        "name ending in a dot or a space or otherwise opened as another path. To reuse a path, stop "
        "the engine and move the old store aside with its -wal, -shm and -journal as one set. "
        "Required, except for a CONFIG-ONLY archive (backup --config-only, or a server-DB store's backup), "
        "whose bundle --config-to restores alone",
    )
    restore.add_argument(
        "--config-to",
        default=None,
        help="also restore the archive's config bundle into this directory (must be empty or absent). "
        "Without --to, restore ONLY the config bundle of a CONFIG-ONLY archive (backup --config-only, "
        "or a server-DB store's backup); an archive that carries a store is then refused. Refused "
        "when the archive carries no config bundle, or when one of its members would be written over "
        "the store this restore places at --to",
    )
    restore.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present) — the store key source. "
        "There is deliberately no --db here (unlike backup / restore-verify): --to, when given, IS the store path "
        "this writes, and the decrypt key comes from [store] regardless of any path",
    )
    # BACKLOG #2614: a restore undoes every account change made after the archive was taken, so an
    # old archive is refused unless the operator says it is meant.
    restore.add_argument(
        "--max-age-days",
        type=_positive_days,
        default=_RESTORE_MAX_AGE_DAYS,
        help=f"refuse an archive taken more than this many days ago (default "
        f"{_RESTORE_MAX_AGE_DAYS:g}). An archive of unknown age is refused whatever this is; "
        "only --allow-old-archive restores it",
    )
    restore.add_argument(
        "--allow-old-archive",
        action="store_true",
        help="restore an archive older than --max-age-days, or of unknown age, anyway. The end of "
        "this help says what a restore rolls back, which must then be re-applied by hand",
    )
    restore.add_argument("--json", action="store_true", help="emit JSON")

    ai_policy = sub.add_parser(
        "ai-policy", help="print the effective AI-assistance policy (for the IDE gate)"
    )
    ai_policy.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    ai_policy.add_argument("--json", action="store_true", help="emit JSON only (parsed by the IDE)")

    cluster_vip = sub.add_parser(
        "cluster-vip",
        help="print the resolved [cluster.vip] block (for the net-helper installer)",
    )
    cluster_vip.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    cluster_vip.add_argument(
        "--json", action="store_true", help="emit JSON only (parsed by the net-helper installer)"
    )

    verify = sub.add_parser(
        "verify",
        help="on-box deployment acceptance: host checks + store connectivity + end-to-end smoke",
    )
    verify.add_argument(
        "--config",
        default="samples/config",
        help="config modules dir (for the self smoke, and the host.ciphers hop census)",
    )
    verify.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present)",
    )
    verify.add_argument(
        "--section",
        default=None,
        help="comma-separated sections to run: host,store,smoke,manual,federation (default: all)",
    )
    verify.add_argument(
        "--smoke",
        default="self",
        choices=["self", "live", "none"],
        help=(
            "self = dry-run through the config (safe anywhere), PASS only if the message would "
            "reach a destination; live = MLLP to a running engine; none"
        ),
    )
    verify.add_argument("--engine-host", default="127.0.0.1", help="live smoke: engine host")
    verify.add_argument("--mllp-port", type=int, default=2575, help="live smoke: inbound MLLP port")
    verify.add_argument(
        "--smoke-tls",
        action="store_true",
        help="live smoke: send the frame over TLS, for an inbound configured tls = true. Declare "
        "it: the smoke never probes in the clear and retries over TLS (ASVS 12.3.1 forbids that "
        "fall-back), so without this the synthetic message crosses in cleartext",
    )
    verify.add_argument(
        "--smoke-tls-ca",
        default=None,
        help="live smoke: CA/certificate file that anchors the engine's inbound certificate "
        "(needed for the self-signed pair the engine mints on first run). No verify-off switch: a "
        "smoke that accepts any certificate proves the port answers, not that it is the engine",
    )
    verify.add_argument(
        "--inbound",
        default=None,
        help="self smoke: inbound connection name (if config has several)",
    )
    verify.add_argument(
        "--check-disposition",
        action="store_true",
        help="live smoke: after the ACK, poll the store for the message's FINAL disposition (PASS "
        "only if it reached PROCESSED — catches post-ACK dead-letters); needs --service-config",
    )
    verify.add_argument(
        "--disposition-timeout",
        type=float,
        default=15.0,
        help="seconds to wait for the live-smoke message to reach a terminal disposition (default 15)",
    )
    verify.add_argument(
        "--fed-id-token",
        default=None,
        help="federation: replay a captured id_token (file) through the validation ladder, "
        "OFFLINE, reporting a verdict per rung. Requires --fed-jwks",
    )
    verify.add_argument(
        "--fed-jwks",
        default=None,
        help="federation: the JWKS (file) to verify --fed-id-token against. Required with it "
        "-- without a key source there is nothing to verify the signature against",
    )
    verify.add_argument(
        "--fed-nonce",
        default=None,
        help="federation: the flow nonce the captured id_token was minted for. Without it the "
        "nonce rung (and everything after it) is reported SKIP, never PASS",
    )
    verify.add_argument("--report-md", default=None, help="also write the Markdown report here")
    verify.add_argument("--report-json", default=None, help="also write the JSON report here")

    service = sub.add_parser(
        "service",
        help="control the engine's Windows service (install|start|stop|status). Windows-only for "
        "the actions (start/stop are elevated via UAC); status is a plain `sc query`. Elsewhere the "
        "actions are no-ops and status reports 'unavailable'.",
    )
    service.add_argument("action", choices=["install", "start", "stop", "status"])
    service.add_argument(
        "--name",
        default="MessageFoundry",
        help="Windows service name to control (default: MessageFoundry)",
    )
    service.add_argument(
        "--env",
        default=None,
        help="active environment the service runs as (required for `install`; passed to "
        "install-service.ps1 as -Environment, i.e. serve --env)",
    )
    service.add_argument(
        "--config",
        default=None,
        help="config directory the service loads (required for `install`; passed to "
        "install-service.ps1 as an absolute -Config, i.e. serve --config)",
    )
    service.add_argument(
        "--service-config",
        default=None,
        help="service settings file (messagefoundry.toml) for `install`; passed to "
        "install-service.ps1 as an absolute -ServiceConfig, i.e. serve --service-config",
    )

    return parser, _DISPATCH


def _offline_env_help(outcome: str, *, root_scope: str = "Where a project root is set") -> str:
    """The ``--env`` help of ``validate``/``graph``/``dryrun``; ``outcome`` says what the command
    does with a reference that does not resolve, and ``root_scope`` where its missing-value-file
    refusal applies (vault BACKLOG #5554)."""
    return (
        "active environment NAME. The command resolves every env() reference of each deployed "
        "connection and lookup against that environment's values. It finds them through the "
        "settings load serve runs, with --env as [ai].environment and --project-root as "
        "[environments].base_dir (default: the working directory). It reads them with serve's "
        f"value reader, so overrides such as MEFOR_VALUE_* apply. {outcome} A resolved value is "
        f"never printed. {root_scope}, a graph that references env() fails when its value file is "
        "missing. No connector is built: at least the build and posture checks are "
        "left to check --env. ADR 0050 lists where this still differs from serve."
    )


def _add_anchor_flags(p: argparse.ArgumentParser, *, env_help: str) -> None:
    """Add the project-root / active-env / service-config trio to an OFFLINE subcommand (ADR 0050 §3).

    ``validate``/``graph``/``dryrun``/``check`` carried only ``--config`` before, so the commit/CI gate
    could resolve a DIFFERENT environment view than ``serve`` (review C3). These flags let the gate
    anchor the same bundle root, WITHOUT adopting serve's required-active-env / explicit-posture
    refusal (AC-6). On ``validate``/``graph``/``dryrun``, ``--env`` feeds the value-file check and
    the ``env()`` resolution of :func:`_offline_env_values`, as :func:`_offline_env_help` says
    (vault BACKLOG #5554). ``check`` is the exception, by ADR 0050's amended AC-6: its settings legs
    read it as ``serve --env`` does (vault BACKLOG #2355). ``env_help`` is each command's ``--env``
    help.
    """
    p.add_argument(
        "--project-root",
        default=None,
        help="anchor for the config bundle (overrides [environments].base_dir): the config-repo root "
        "that a relative --config / --service-config / environments/<env>.toml resolves against. "
        "Default = the working directory (unchanged). Pass serve's own value so relative paths "
        "resolve under the same root.",
    )
    p.add_argument("--env", default=None, help=env_help)
    p.add_argument(
        "--service-config",
        default=None,
        help="service settings TOML (default: ./messagefoundry.toml if present). When passed (or with "
        "--project-root) check suppresses its messagefoundry.toml upward-walk and uses this instead.",
    )


def _resolve_offline_anchor(
    args: argparse.Namespace,
    *,
    defer_missing_service_config: bool = False,
    env_file_check: bool = True,
) -> tuple[str, str | None] | int:
    """Apply the ADR 0050 project-root anchor to an offline subcommand's paths, and fail loud on the
    one scoped missing-value-file case. Returns ``(config_dir, service_config)`` resolved under the
    root, or a non-zero exit code (already reported to stderr) on the hard failure.

    Precedence (explicit absolute > project-root > CWD) matches ``serve``: a relative ``--config`` /
    ``--service-config`` resolves under ``--project-root`` (or ``[environments].base_dir`` when only the
    service config is given); an absolute one is used as-is. The fail-loud trigger (AC-3) fires ONLY
    when an *explicit* ``--project-root`` is set AND the loaded graph references ``env()`` AND the
    selected ``<env>.toml`` is absent — a zero-``env()`` deployment, or a no-root launch, never trips it.
    Under the same two conditions it also fails when ``[environments].dir`` or ``--env`` is one
    :func:`~messagefoundry.config.environments.values_file_path` refuses (BACKLOG #5322).

    ``env_file_check=False`` leaves that check out, for ``validate`` and ``dryrun``:
    :func:`_offline_env_values` runs it from the settings it loads, so the check and the value read
    name one file, and falls back to this settings-free check when those settings do not load (vault
    BACKLOG #5554). ``check`` and ``graph`` keep it here, so ``graph`` exits 2 in every case it did
    before ``--env`` read values, a settings file that does not load included, except a
    switched-off connection's directory ``env()`` no archive sweep would read
    (:func:`_offline_archive_window`, BACKLOG #5775).
    """
    from messagefoundry.config.anchor import anchor_under_root, resolve_project_root

    cwd = Path.cwd()
    # --project-root is the explicit anchor; absent it, an explicit --service-config may still carry a
    # [environments].base_dir, but the paths here anchor only against the explicit flag, with no
    # settings load (check's settings legs load settings later; the other three commands load them
    # in _offline_env_values when given --env). The AC-3 check below loads them for its window only.
    root = resolve_project_root(args.project_root, cwd=cwd)
    config_dir = anchor_under_root(args.config, root, cwd=cwd)
    assert config_dir is not None  # args.config always has a string default
    service_config = anchor_under_root(args.service_config, root, cwd=cwd)
    # Under an explicit root with no --service-config, the consumer-model messagefoundry.toml sits at
    # the repo root (a sibling of --config, ADR 0017). Point the posture check there so it resolves the
    # same file serve would — but ONLY if it exists, so a bundle that ships no service toml still SKIPs
    # (never a spurious failure).
    if service_config is None and root is not None:
        root_toml = root / "messagefoundry.toml"
        if root_toml.is_file():
            service_config = str(root_toml)

    # Fail loud only under an EXPLICIT root with an env name AND an env-referencing graph AND no file
    # (ADR 0050 §2, ratified). Without --env there is no value file to require; without --project-root
    # the silent-empty default is preserved; a zero-env() graph is never failed.
    #
    # defer_missing_service_config is check's: a --service-config that is no file stops serve before
    # its value-file check, and check's settings legs fail on it in serve's words. The value-file
    # check here would name a guessed directory instead, so it is left to them.
    # exists(), not is_file(): serve's load_settings tests exists(), so it reads a device such as
    # NUL as an empty file, and the value-file check still applies there.
    deferred = (
        defer_missing_service_config
        and service_config is not None
        and not Path(service_config).exists()
    )
    if (
        env_file_check
        and args.project_root is not None
        and args.env is not None
        and root is not None
        and not deferred
    ):
        env_dir = _env_dir_name(service_config)
        rc = _check_env_file_present(
            config_dir,
            root,
            args.env,
            env_dir,
            archive_window_days=_offline_archive_window(args, service_config),
        )
        if rc is not None:
            return rc
    return config_dir, service_config


def _offline_cli(args: argparse.Namespace) -> dict[str, dict[str, object]]:
    """The settings overrides serve applies for these flags: ``--env`` as ``[ai].environment``,
    ``--project-root`` as ``[environments].base_dir``."""
    cli: dict[str, dict[str, object]] = {"ai": {"environment": args.env}}
    if args.project_root is not None:
        cli["environments"] = {"base_dir": args.project_root}
    return cli


#: The environment variables that can set the archive window serve judges by, which an offline
#: command cannot see in serve's own environment (BACKLOG #5775).
_WINDOW_ENV_PREFIX = "MEFOR_RETENTION_"
_WINDOW_ENV_NAMES = frozenset({"MEFOR_SECURITY_ALLOW_KEEPING_PHI_INDEFINITELY"})


def _offline_archive_window(args: argparse.Namespace, service_config: str | None) -> int | None:
    """The ``[retention].processed_archive_days`` serve's retention gate would leave, for the AC-3
    check (BACKLOG #5775), or None, which counts every setting the archive sweep could read.

    It is read only from an explicit ``--service-config``, which serve given the same flag anchors
    as :func:`_resolve_offline_anchor` does, loaded with no default file (``default_file=False``,
    as ``check``'s settings legs load, vault BACKLOG #2355) and with this shell's ``MEFOR_RETENTION_*``
    and ``MEFOR_SECURITY_ALLOW_KEEPING_PHI_INDEFINITELY`` variables left out, since serve's own
    environment may differ. Without ``--service-config``, and where the file does not load, it is
    None. What it still does not see includes at least serve's own environment: a service whose
    environment sets the window differently from the file is judged here by the file alone."""
    import os

    from pydantic import ValidationError

    from messagefoundry.config.retention_classification import effective_window_days
    from messagefoundry.config.settings import load_settings

    if args.service_config is None or service_config is None:
        return None
    environ = {
        name: value
        for name, value in os.environ.items()
        if not name.upper().startswith(_WINDOW_ENV_PREFIX) and name.upper() not in _WINDOW_ENV_NAMES
    }
    try:
        settings = load_settings(
            config_path=service_config, cli=_offline_cli(args), environ=environ, default_file=False
        )
    except (FileNotFoundError, ValueError, ValidationError, OSError, RecursionError):
        return None  # the command's own load reports the fault; here it only means "unknown"
    return effective_window_days(settings, "processed_archive_days")


def _offline_env_values(
    args: argparse.Namespace,
    config_dir: str,
    service_config: str | None,
    *,
    value_file_check: bool = True,
) -> dict[str, Any] | int | None:
    """The ``env()`` values ``validate``/``graph``/``dryrun`` resolve against: ``None`` with no
    ``--env``, or an exit code, already reported, for the AC-3 missing-value-file refusal (vault
    BACKLOG #5554, ADR 0050 §3).

    Where the settings load, one load locates the value file for both the AC-3 check and the read.
    It is the load serve runs, with ``--env`` as the ``[ai].environment`` override and
    ``--project-root`` as the ``[environments].base_dir`` override serve applies. ``service_config``
    is the file :func:`_resolve_offline_anchor` chose. The AC-3 check fires wherever that load names
    a project root, as serve's does, including a ``base_dir`` from the file or the environment.
    Where the settings do not load, the settings-free AC-3 check of :func:`_resolve_offline_anchor`
    runs instead, under an explicit ``--project-root`` only, before the failure is raised, so its
    exit 2 comes first as it did before ``--env`` read values.
    ``value_file_check=False`` (``graph``) runs no AC-3 check here, because ``graph`` keeps the
    pre-check in :func:`_resolve_offline_anchor` that it ran before ``--env`` read values. The values
    are read by :func:`_read_environment_values`, serve's own reader, so overrides such as
    ``MEFOR_VALUE_*`` apply. A value file that is absent reads as no values, as serve's read does,
    so each reference it would have supplied is reported missing; a note on stderr names the file
    looked for. Raises :class:`~messagefoundry.config.wiring.WiringError` in at least these cases:
    for settings that do not load, as the fixed line ADR 0050's 2026-11-20 note describes, which
    holds no text from the failure; for a ``--service-config`` that does not exist, in place of
    the fixed line, as a line naming the path the load looked for, which the same note quotes;
    and for a value file that cannot be read, naming that file. The callers never print a
    resolved ``env()`` value."""
    from messagefoundry.config.anchor import resolve_project_root
    from messagefoundry.config.environments import resolve_values_base_dir, values_file_path
    from messagefoundry.config.settings import settings_file_path
    from messagefoundry.config.wiring import WiringError

    if args.env is None:
        return None
    # The detail is not printed here: see the refusal below.
    settings, _ = _load_service_settings(service_config, cli=_offline_cli(args))
    if settings is None:
        # Settings that do not load name no value dir, so under an explicit --project-root the
        # settings-free pre-check runs first: a graph with env() and no value file still exits 2,
        # as it did before --env read values, rather than 1 for the settings.
        explicit_root = resolve_project_root(args.project_root, cwd=Path.cwd())
        if value_file_check and explicit_root is not None:
            rc = _check_env_file_present(
                config_dir, explicit_root, args.env, _env_dir_name(service_config)
            )
            if rc is not None:
                return rc
        settings_file = settings_file_path(service_config)
        if service_config is not None and not settings_file.exists():
            # The loader's wording; it names the path the load looked for, nothing configured.
            raise WiringError(
                f"could not load the service settings: service config not found: {settings_file}"
            )
        # NO VALIDATOR TEXT (vault BACKLOG #5554): a validator message can quote the value it
        # refused into output CI logs keep. No source is named either: the cause can be in any
        # layer the load read, not only the file.
        raise WiringError(
            "could not load the service settings; this command does not print the reason, "
            "because the error text can quote a configured value"
        )
    cwd = Path.cwd()
    base_dir = resolve_values_base_dir(settings.environments.base_dir, cwd=cwd)
    dir_name = settings.environments.dir
    # serve's AC-3 root is the merged base_dir, so a file- or environment-set one counts too.
    root = resolve_project_root(settings.environments.base_dir or None, cwd=cwd)
    if root is not None and value_file_check:
        rc = _check_env_file_present(
            config_dir,
            root,
            args.env,
            dir_name,
            # The window serve's retention gate would leave on these settings (BACKLOG #5775).
            archive_window_days=_offline_archive_window(args, service_config),
            anchor=(
                "the explicit --project-root"
                if args.project_root is not None
                else "the [environments].base_dir project root"
            ),
            remedy=(
                "--project-root"
                if args.project_root is not None
                else "[environments].base_dir, set in the settings file or the environment,"
            ),
        )
        if rc is not None:
            return rc
    values = _read_environment_values(base_dir=base_dir, dir_name=dir_name, environment=args.env)
    # The read above refused a path values_file_path refuses, so this call does not raise.
    env_file = values_file_path(base_dir, dir_name, args.env)
    if not env_file.is_file():
        print(
            f"note: no value file at {env_file} for --env {args.env!r}; an env() reference "
            "resolves only from an override such as a MEFOR_VALUE_* variable, or its default",
            file=sys.stderr,
        )
    return values


def _offline_env_or_exit(
    args: argparse.Namespace, config_dir: str, service_config: str | None
) -> dict[str, Any] | int | None:
    """:func:`_offline_env_values` for ``dryrun``: a settings or value-file failure is reported
    and returned as an exit code, as the AC-3 refusal already is. ``graph`` lists such a failure
    instead, so it does not call this."""
    from messagefoundry.config.wiring import WiringError

    try:
        return _offline_env_values(args, config_dir, service_config)
    except WiringError as exc:
        return _emit_error(str(exc), as_json=args.json)


def _env_dir_name(service_config: str | None) -> str:
    """The ``[environments].dir`` value-dir name (default ``"environments"``).

    Read from the resolved ``service_config`` TOML (a tiny, settings-free tomllib read) so the offline
    AC-3 check honors a CUSTOM ``dir = "envs"`` instead of false-positive-failing on the hardcoded
    literal. Best-effort: no/unreadable/malformed file -> the default. The settings-free AC-3
    pre-check reads it: ``check``'s and ``graph``'s in :func:`_resolve_offline_anchor`, and
    ``validate``'s and ``dryrun``'s in :func:`_offline_env_values` only when their settings do not
    load; otherwise those two take the dir from that settings load (vault BACKLOG #5554).

    ``MEFOR_ENVIRONMENTS_DIR`` beats the file, as it does in ``serve``'s ``load_settings`` (vault
    BACKLOG #2355). The file read is ``service_config`` alone: under ``--project-root`` with no root
    file, ``check``'s settings legs read the config dir's file, which this does not."""
    from messagefoundry.config.settings import environments_dir_named_by_env

    named = environments_dir_named_by_env()
    if named is not None:
        return named
    if service_config is None:
        return "environments"
    try:
        with Path(service_config).open("rb") as fh:
            data = tomllib.load(fh)
    except (ValueError, RecursionError, OSError):
        # ValueError covers tomllib.TOMLDecodeError and a file that is not UTF-8 (a
        # UnicodeDecodeError); RecursionError a deeply nested document. Each is left to the full
        # settings load: validate's, graph's and dryrun's report it, while check's settings legs
        # still raise the RecursionError.
        return "environments"
    env_section = data.get("environments")
    if isinstance(env_section, dict):
        name = env_section.get("dir")
        if isinstance(name, str):
            # A blank dir is taken as given, as serve's loader takes it.
            return name
    return "environments"


def _check_env_file_present(
    config_dir: str,
    root: Path,
    env_name: str,
    env_dir: str,
    *,
    anchor: str = "the explicit --project-root",
    remedy: str = "--project-root",
    archive_window_days: int | None = None,
) -> int | None:
    """Hard-fail (return exit 2) if the graph references ``env()`` but ``<root>/<env_dir>/<env>.toml``
    is absent; otherwise ``None``. ``env_dir`` is ``[environments].dir`` (default ``environments``),
    read from the resolved service config so a custom value-dir name is honored, not false-failed.
    ``anchor`` names where ``root`` came from, and ``remedy`` what to drop, in the message.
    ``archive_window_days`` is :func:`~messagefoundry.config.anchor.graph_references_env`'s; the
    default, ``None``, counts every setting the archive sweep could read (BACKLOG #5775)."""
    from messagefoundry.config.anchor import graph_references_env
    from messagefoundry.config.wiring import WiringError, load_config

    try:
        reg = load_config(config_dir)
    except (WiringError, FileNotFoundError, OSError):
        # A config that doesn't load is reported by the subcommand's own validate/load path with a
        # precise message; don't pre-empt it here (and don't claim a missing env file for it). OSError
        # (e.g. an unreadable codesets dir) is swallowed best-effort, matching _graph_references_env_safe
        # — the subcommand's own load reports the real error, this pre-check must never raise a traceback.
        return None
    if not graph_references_env(reg, archive_window_days=archive_window_days):
        return None  # zero-env() deployment: the silent-empty contract is preserved (AC-3).
    # The one rule serve's load uses, so a dir or --env that leaves the root is refused here too
    # rather than stated outside it (BACKLOG #5322).
    env_file = _value_file_or_refusal(root, env_dir, env_name, lead="")
    if env_file is None:
        return 2
    if not env_file.is_file():
        print(
            f"error: the graph references env() but no value file was found at {env_file} under "
            f"{anchor} {str(root)!r} for --env {env_name!r}. Create that file (or drop "
            f"{remedy} to use the working directory).",
            file=sys.stderr,
        )
        return 2
    return None


def _graph_references_env_safe(
    config_dir: str, *, archive_window_days: int | None = None
) -> tuple[bool, Registry | None]:
    """Whether the loaded graph references ``env()`` — best-effort, never raises. A config that doesn't
    load returns ``False`` (the engine's own load reports the real error); used only to gate the ADR
    0050 advisory/fail-loud diagnostics, so a load hiccup must not abort serve here.

    Also returns the graph it loaded, ``None`` where none loaded. ``load_config`` executes the
    operator's config modules, so ``serve`` hands that graph to the API lifespan's first load rather
    than have the modules run a second time on one boot (BACKLOG #5391, S19-75).
    ``archive_window_days`` is :func:`~messagefoundry.config.anchor.graph_references_env`'s."""
    from messagefoundry.config.anchor import graph_references_env
    from messagefoundry.config.wiring import WiringError, load_config

    try:
        registry = load_config(config_dir)
        return graph_references_env(registry, archive_window_days=archive_window_days), registry
    except (WiringError, FileNotFoundError, OSError):
        return False, None


def _is_under(path: str, base: Path) -> bool:
    """Whether ``path`` resolves at or under ``base`` (best-effort; never raises).

    Used by the AC-5 NSSM diagnostic to ask "does the CWD look like the repo root?" against the
    --config target — robust to an ABSOLUTE --config (the NSSM case), where a bare ``Path(config).is_dir()``
    is True no matter where serve was launched. A relative --config (resolved against the CWD) is always
    under it; an absolute one is under the CWD only when serve really was launched from the repo.
    """
    try:
        return Path(path).resolve().is_relative_to(base.resolve())
    except (OSError, ValueError):
        return False


def _emit_anchor_diagnostics(
    *,
    root: Path | None,
    cwd: Path,
    config_dir: str,
    env_file: Path,
    service_config: str | None,
    store_path: str,
    env_values_empty: bool,
    archive_window_days: int | None = None,
) -> tuple[int | None, Registry | None]:
    """The three ADR 0050 §2 startup diagnostics (paths only, PHI-safe; once at boot, not per reload).

    Returns a pair. The first is a non-zero exit code for the one scoped hard failure (AC-3), else
    ``None`` after emitting at most one advisory WARNING. The second is the graph AC-3 loaded on a
    start it did not refuse, where it had to load one, else ``None``
    (:func:`_graph_references_env_safe`):

    * **AC-3 (ERROR / exit 2):** an EXPLICIT root is set, the graph references ``env()``, and the
      resolved ``<env>.toml`` is absent. The only new hard failure — scoped so a zero-``env()`` graph or
      a no-root launch keeps the shipped silent-empty contract. ``archive_window_days`` is the
      effective ``[retention].processed_archive_days`` (:func:`_graph_references_env_safe`).
    * **AC-4 (WARNING):** a root is set and CWD ≠ the resolved root — name the four members so an
      operator can confirm they agree (the wrong-DB / wrong-root footgun made visible, not refused).
    * **AC-5 (WARNING):** NO root, the launch dir is detectably not a config root, and the resolved
      ``env()`` values are empty (the NSSM silent miss) — point at ``--project-root``.
    """
    log = logging.getLogger(__name__)
    if root is not None:
        # AC-3: the one new hard failure, scoped to an explicit root + an env()-referencing graph.
        loaded: Registry | None = None
        references_env = False
        if not env_file.is_file():
            references_env, loaded = _graph_references_env_safe(
                config_dir, archive_window_days=archive_window_days
            )
        if references_env:
            print(
                f"error: the graph references env() but no value file was found at {env_file} under "
                f"the project root {str(root)!r}. Create it, or correct --project-root / "
                "[environments].base_dir (drop the root to fall back to the working directory).",
                file=sys.stderr,
            )
            return 2, None
        # AC-4: a deliberate cross-root layout is allowed but announced (paths only).
        if cwd.resolve() != root.resolve():
            log.warning(
                "project root %s differs from the working directory %s; bundle members resolve under "
                "the root: env values=%s, service config=%s, store db=%s. Confirm these are the "
                "intended locations.",
                root,
                cwd,
                env_file,
                service_config or "(default ./messagefoundry.toml)",
                store_path,
            )
        return None, loaded

    # AC-5: no root. The NSSM silent miss = launch dir is not a config root AND env values resolve
    # empty. "Not a config root" must be judged against the CWD, NOT the (possibly absolute) --config
    # path: an NSSM launch passes an ABSOLUTE --config that exists, so testing `Path(config_dir).is_dir()`
    # was always True and the warning never fired (the flagship-scenario dead branch). Instead ask
    # whether the CWD itself looks like the repo root: the config dir lives UNDER it, OR the env value
    # dir is under it (env_file.parent == cwd/<dir> when no root is set), OR a messagefoundry.toml sits
    # in it — any of which means serve was launched from the repo, not from an unrelated dir.
    if env_values_empty:
        launch_is_config_root = (
            _is_under(config_dir, cwd)
            or env_file.parent.is_dir()
            or (cwd / _DEFAULT_SERVICE_TOML).is_file()
        )
        if not launch_is_config_root:
            log.warning(
                "no env() values resolved and the working directory %s does not look like a config "
                "root (no %s, no %s, no %s). If serve was launched from elsewhere (e.g. under NSSM), "
                "set --project-root / [environments].base_dir to the config-repo root so env() values "
                "and the store DB are found there.",
                cwd,
                config_dir,
                env_file.parent,
                _DEFAULT_SERVICE_TOML,
            )
    return None, None


#: The default per-instance service-settings filename (mirrors config.settings._DEFAULT_FILE; named
#: here so the anchor diagnostics don't import a private settings symbol).
_DEFAULT_SERVICE_TOML = "messagefoundry.toml"


# --- Web-console load-path provenance (ASVS 15.2.4, BACKLOG #1193) --------------------------------
#
# The engine mounts the web console IN-PROCESS, so whatever occupies the import name below executes
# with the engine's own privileges. `serve` used to gate that on `find_spec(...) is not None` --
# PRESENCE, not provenance -- which answers "can this name be imported?" and not "is this our code?".
# The check here answers the second question BEFORE the import, which is the only point at which it
# can still be answered: a wheel's payload runs at import time, so a pre-import refusal intercepts it.
#
# HONEST SCOPE, three limits, none of them repairable from here:
#   1. It covers the DOCUMENTED deployment path (`messagefoundry serve` / the NSSM service, which
#      runs the same entrypoint). An embedder calling `create_app(serve_ui=True)` in its own process
#      bypasses this module entirely and gets the guarded import in api/app.py, unchecked.
#   2. It cannot help against a squatted SDIST. An sdist executes its build backend during
#      `pip install`, before any engine process exists, so no engine-side check is reachable. The
#      shape it does reach is the WHEEL, whose payload executes at import.
#   3. It verifies that the module about to execute belongs to the distribution we expect. It is not
#      a signature check and does not verify what that distribution CONTAINS.


#: The top-level import name the engine mounts, and the distribution expected to own it.
WEBCONSOLE_IMPORT_NAME = "messagefoundry_webconsole"
WEBCONSOLE_DISTRIBUTION = "messagefoundry-webconsole"

#: Named opt-out, in the `MEFOR_*` environment convention the rest of the CLI uses. Set it to `1` to
#: downgrade the refusal to a warning -- for a packaging layout this check cannot recognise (a vendored
#: install, a distro-built package, a zipapp). It is deliberately named and deliberately not a config
#: key: an operator who takes it must be able to see they took it, in the process environment.
WEBCONSOLE_PROVENANCE_OPT_OUT = "MEFOR_ALLOW_UNVERIFIED_WEBCONSOLE"


def _normalized_distribution(name: str) -> str:
    """PEP 503 distribution-name normalization (``MessageFoundry_WebConsole`` -> the canonical form).

    Character-identical to ``checks._normalize_dist``, and deliberately not imported from it: that
    module is the ``messagefoundry check`` gate, and pulling it in would put the whole gate on the
    serve startup path for a one-line rule. Two copies of one rule is the cost; both are named here
    so a reader knows the other exists.
    """
    import re

    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _is_console_source_checkout(root: Path) -> bool:
    """Whether ``root`` is a checkout of THIS repository that builds the console.

    A source checkout is the one case where the console's provenance is *stronger* than an index
    install rather than weaker: nothing resolved a name against a registry at all, the code sits in
    the same tree as the engine code that is running, and it is the install form the docs prescribe
    for a checkout (``pip install -e packaging/messagefoundry-webconsole``).

    Both markers are required, so a bare directory dropped onto ``sys.path`` cannot pass as a
    checkout. An attacker who can also write ``packaging/<dist>/pyproject.toml`` beside the engine's
    own package directory already has write access to the installed engine and has won long before
    this check runs -- this arm adds no surface that was not already conceded.
    """
    try:
        return (root / "packaging" / WEBCONSOLE_DISTRIBUTION / "pyproject.toml").is_file() and (
            root / WEBCONSOLE_IMPORT_NAME / "__init__.py"
        ).is_file()
    except OSError:
        return False


def _editable_source_roots(direct_url_json: str | None) -> list[Path]:
    """Candidate checkout roots recorded by a PEP 610 ``direct_url.json``, for an EDITABLE install.

    An editable install's own metadata records the local directory it was installed from, which is a
    provenance statement made by the installer rather than one inferred here. The recorded URL points
    at ``<checkout>/packaging/messagefoundry-webconsole``; the import package is two levels up, which
    is this repository's force-include layout (see that package's ``pyproject.toml``). Anything that
    is not a local editable directory yields no candidate.
    """
    if not direct_url_json:
        return []
    try:
        data = json.loads(direct_url_json)
    except (json.JSONDecodeError, TypeError, RecursionError):
        # `RecursionError` is a `RuntimeError`, so neither name beside it reaches it, and deeply
        # nested metadata would escape a helper whose docstring promises that anything which is not a
        # local editable directory yields no candidate. Degraded rather than reported (the arm's
        # existing contract): this reads the INSTALLER's `direct_url.json`, not operator input, so
        # there is no operator to hand a message to. Sibling of the operator-input sites converted
        # via `_load_operator_json` (BACKLOG #1855).
        return []
    if not isinstance(data, dict):
        return []
    dir_info = data.get("dir_info")
    if not isinstance(dir_info, dict) or not dir_info.get("editable"):
        return []
    url = data.get("url")
    if not isinstance(url, str) or not url.startswith("file://"):
        return []
    from urllib.parse import urlsplit
    from urllib.request import url2pathname

    try:
        located = Path(url2pathname(urlsplit(url).path)).resolve()
    except (OSError, ValueError):
        return []
    parents = located.parents
    return [parents[1]] if len(parents) >= 2 else []


def _webconsole_provenance_problem(
    *,
    origin: Path | None,
    providers: list[str],
    installed_roots: list[Path],
    checkout_roots: list[Path],
) -> str | None:
    """Describe why the console load path is unverifiable, or ``None`` when it verifies.

    Pure: every measurement is passed in, so the negative controls in
    ``tests/test_webconsole_provenance.py`` can drive each branch without an install.

    EACH REFUSAL CARRIES ITS OWN REMEDY (BACKLOG #1944), because the three causes are fixed three
    different ways. Installing the console fixes only the namespace-package case: an installed
    regular package wins over a bare directory. It does nothing about a foreign distribution that
    also claims the name, or about a file found earlier on the import path, which still wins.
    """
    expected = _normalized_distribution(WEBCONSOLE_DISTRIBUTION)
    if origin is None:
        return (
            f"the import name {WEBCONSOLE_IMPORT_NAME!r} resolves to a namespace package with no "
            f"module file of its own, so nothing identifies the code that would be imported. "
            f"Install the console from its own distribution "
            f"('pip install messagefoundry-webconsole'); an installed console takes precedence "
            f"over a bare directory of that name"
        )
    claimed = {_normalized_distribution(name) for name in providers}
    foreign = sorted(claimed - {expected})
    if foreign:
        return (
            f"the import name {WEBCONSOLE_IMPORT_NAME!r} is provided by installed distribution "
            f"{foreign} -- expected {expected!r}, and only {expected!r}. Uninstall "
            f"{', '.join(foreign)}, then install the console if it is not installed; reinstalling "
            f"the console alone does not remove a second claim on the same import name"
        )
    for root in checkout_roots:
        if _is_under(str(origin), root / WEBCONSOLE_IMPORT_NAME):
            return None
    if expected in claimed:
        for root in installed_roots:
            if _is_under(str(origin), root):
                return None
    return (
        f"the import name {WEBCONSOLE_IMPORT_NAME!r} resolves to {str(origin)!r}, which belongs "
        f"neither to the installed {expected!r} distribution nor to a source checkout of this "
        f"repository; installed distributions claiming that import name: "
        f"{sorted(claimed) or ['(none)']}. If that file is the console you installed, reinstall it "
        f"so its file list is recorded. If it is not, remove it or take its directory off the "
        f"import path (PYTHONPATH, the working directory); reinstalling the console does not help "
        f"then, because that file is found first"
    )


def _measure_webconsole_provenance() -> str | None:
    """Collect the load-path facts and classify them. ``None`` means verified, or not installed.

    ABSENCE is not a provenance failure: a missing console is the caller's own soft-degrade/refuse
    decision, made just below this call, and reporting it twice in different words would be worse
    than reporting it once.
    """
    import contextlib
    import importlib.metadata
    import importlib.util

    try:
        spec = importlib.util.find_spec(WEBCONSOLE_IMPORT_NAME)
    except (ImportError, ValueError):
        return None
    if spec is None:
        return None

    origin: Path | None = None
    if spec.origin:
        try:
            origin = Path(spec.origin).resolve()
        except (OSError, ValueError):
            origin = Path(spec.origin)

    providers = list(importlib.metadata.packages_distributions().get(WEBCONSOLE_IMPORT_NAME, []))
    installed_roots: list[Path] = []
    candidate_roots: list[Path] = [Path(__file__).resolve().parent.parent]
    try:
        dist = importlib.metadata.distribution(WEBCONSOLE_DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        pass
    else:
        # A metadata read that fails leaves the corresponding arm with NO candidate, so the classifier
        # falls through to a refusal. Unreadable metadata is not a reason to accept the import.
        if any((f.parts or ())[:1] == (WEBCONSOLE_IMPORT_NAME,) for f in dist.files or ()):
            with contextlib.suppress(OSError, ValueError):
                installed_roots.append(
                    Path(str(dist.locate_file(WEBCONSOLE_IMPORT_NAME))).resolve()
                )
        with contextlib.suppress(OSError, ValueError):
            candidate_roots.extend(_editable_source_roots(dist.read_text("direct_url.json")))

    checkout_roots = [root for root in candidate_roots if _is_console_source_checkout(root)]
    return _webconsole_provenance_problem(
        origin=origin,
        providers=providers,
        installed_roots=installed_roots,
        checkout_roots=checkout_roots,
    )


def _load_service_settings(
    config_path: str | None,
    *,
    cli: Mapping[str, Mapping[str, object]] | None = None,
) -> tuple[ServiceSettings | None, str | None]:
    """Load the service settings for a BOOT-PATH command, returning ``(settings, detail)``.

    It has more callers than the boot path now, at least ``audit-anchor`` and ``audit-verify``
    (BACKLOG #2094, vault BACKLOG #3054), whose output is meant to be safe to keep in a ticket, and
    since vault BACKLOG #2760 the operator commands that load the whole file; its call sites are
    the list, and ``tests/test_cli_settings_error_render.py`` exercises them. The section below on
    why it exists still describes the two boot-path commands it was written for.

    Exactly one side is non-``None``. The PAIR rather than a printed line, because that is the
    shape :func:`messagefoundry.verify.runner._load_settings` already has for the same load, and
    its caller needs the string for a report row rather than for a stream. What is shared is the
    catch and the rendering, not the emitting.

    THE FAILURE IS RENDERED, NEVER STRINGIFIED, for the reason
    :func:`~messagefoundry.config.settings.settings_error_detail` states in full: ``str(exc)`` on a
    ``ValidationError`` carries ``input_value=``, and for a failing section that is the whole input
    mapping, env-supplied secrets included.

    WHY THIS PAIR OF COMMANDS IS WORTH A SHARED HELPER. ``serve`` and ``supervise`` are what the
    Windows service runs under NSSM, which captures stderr to a FILE (``docs/SERVICE.md``). A
    ``[store]`` that fails to validate would therefore write that value into a persisted service
    log on every start attempt, with no operator present to see it happen, and support-bundle
    assembly collects those logs afterwards. Nothing runs this engine yet, so that is what a first
    deployment WOULD hit rather than something anyone is living with -- which is the reason there
    is still time to render it properly. The operator commands answer someone at a terminal, but a
    scheduled ``backup`` or ``rotate-key`` writes its output to a job log just the same, which is
    why vault BACKLOG #2760 moved them here too.

    ``OSError`` IS IN THE CATCH, AND THIS IS THE ONE PLACE THAT SAYS WHY. A ``--service-config``
    naming a DIRECTORY passes ``load_settings``'s ``Path.exists()`` guard and then raises at the
    open -- ``PermissionError`` on Windows (measured 2026-09-20: ``[Errno 13] Permission denied``),
    ``IsADirectoryError`` on POSIX. Neither is a ``FileNotFoundError``, so narrowing this to the
    POSIX spelling would put a raw traceback back on exactly the platform the NSSM service runs on.
    It is an easy typo for the file inside the directory. Sibling arms that need ``OSError`` should
    POINT HERE rather than restate this: tightening the guard in ``load_settings`` to ``is_file()``
    would invalidate every copy at once, and no gate would find the stale ones.

    NOT reused from :mod:`messagefoundry.verify.runner`: ``verify/`` is a subcommand package, and
    the boot path depending on it to load its own settings is the wrong direction. The shared home
    both of them would want is ``config/settings.py``, beside ``settings_error_detail`` -- a
    follow-up, not this change.
    """
    from pydantic import ValidationError

    from messagefoundry.config.settings import load_settings, settings_error_detail

    try:
        return load_settings(config_path=config_path, cli=cli), None
    except (FileNotFoundError, ValueError, ValidationError, OSError, RecursionError) as exc:
        # RecursionError: a deeply nested TOML document recurses past the limit in tomllib, as
        # _read_environment_values measures for a value file (vault BACKLOG #5554).
        return None, settings_error_detail(exc)


def _post_write_settings_check(
    refusal: type[ValueError], *, keep: list[ServiceSettings] | None = None
) -> Callable[[Path], None]:
    """The ``validate`` callback ``security set`` and ``alert add``/``remove`` hand their editor.

    It loads the editor's candidate exactly as the engine loads the file, so a bad edit fails at
    edit time and never replaces the file, rather than the engine refusing at the next start. That
    load is the WHOLE file plus the environment layer, not the JSON the operator typed, so its failure goes through
    :func:`_load_service_settings` and is raised as ``refusal`` already rendered (vault BACKLOG
    #2760); the editor modules stay outside the settings import graph and cannot render it.

    ``keep``, when given, receives the settings each accepted candidate loaded to, so a caller can
    report on what was saved without loading the file a second time. It is filled before the
    replace that follows, which can still fail, so read it only once the edit has returned."""

    def validate(settings_path: Path) -> None:
        settings, detail = _load_service_settings(str(settings_path))
        if settings is None:
            raise refusal(
                "the settings do not load with this edit applied (the file plus any MEFOR_* "
                f"environment overrides), so the edit was not saved: {detail}"
            )
        if keep is not None:
            keep.append(settings)

    return validate


def _forward_spool_dir(settings: ServiceSettings, shard: str | None) -> str:
    """``[logging].forward_spool_dir``, or its default beside ``[store].path`` (BACKLOG #1966).

    A per-shard subdirectory in both cases: the spool takes an exclusive lock on its directory, so
    engine shards sharing one would leave all but the first without a spool."""
    root = _forward_spool_root(settings, settings.store.path)
    return str(root / (f"shard-{shard}" if shard else "engine"))


def _forward_spool_root(settings: ServiceSettings, store_path: str) -> Path:
    """The directory the per-process spool directories sit in: ``[logging].forward_spool_dir``, or
    ``log-spool`` beside ``store_path``."""
    base = settings.logging.forward_spool_dir
    return Path(base) if base else Path(store_path).resolve().parent / "log-spool"


def _supervisor_forward_spool_dir(settings: ServiceSettings, db_base: str) -> str:
    """The supervisor process's own spool directory, beside its engine shards' (BACKLOG #2356).

    Its own for the reason :func:`_forward_spool_dir` gives: the spool locks its directory. The
    default root is beside ``db_base``, because each engine shard's ``[store].path`` is derived
    from it (the supervisor's merged ``[store].path``, from ``--db`` or the settings), so the
    supervisor's directory lands next to theirs. ``db_base`` is anchored only by
    ``--project-root`` here, so a base_dir set in the file or the environment is applied too, as
    each engine shard's ``serve`` applies it to its own ``[store].path``. No engine shard's
    directory can take the name: those are ``engine`` or start ``shard-``."""
    from messagefoundry.config.anchor import anchored_store_path, resolve_project_root

    cwd = Path.cwd()
    root = resolve_project_root(settings.environments.base_dir or None, cwd=cwd)
    store_path = anchored_store_path(db_base, root, cwd=cwd)
    return str(_forward_spool_root(settings, store_path) / "supervisor")


def _forwarder_posture_refused(
    settings: ServiceSettings,
    *,
    production: bool,
    env_name: str,
    enforcing: bool,
    audit: list[str],
) -> bool:
    """The three posture steps ``serve`` takes last before it configures logging. Returns whether
    the start is refused; the refusal is already on stderr. The AUDIT line is appended to
    ``audit`` rather than logged, for the caller to pass to :func:`_start_logging` as
    ``pending_audit`` (BACKLOG #5391).

    One body for ``serve`` and ``supervise`` (BACKLOG #2356), in serve's order: the open-egress
    gate (Q5b), the announcement or AUDIT line for ``[security].block_unlisted_outbound``, and the
    production DEBUG refusal. All three read settings only, so every engine shard reaches the
    same verdict. The supervisor needs the middle one for its own sake: under the audited opt-out
    an empty ``[egress].allowed_syslog`` allows any collector, and that AUDIT line is the record
    of it. The open-egress gate does not refuse every such state; a start with another
    ``[egress]`` list declared passes it. ``_serve`` holds the reasoning for the gate, above its
    call."""
    eg = settings.egress
    listed = (
        eg.allowed_mllp
        or eg.allowed_tcp
        or eg.allowed_http
        or eg.allowed_db
        or eg.allowed_remote
        or eg.allowed_file_dirs
    )
    deny_written = "deny_by_default" in eg.model_fields_set
    if not deny_written:
        listed = listed or eg.allowed_smtp or eg.allowed_direct
    # The gate reads whether the operator WROTE the switch, not only the field's value. The model
    # default has been deny since vault BACKLOG #2605, so the value alone is true on a stock instance
    # and this refusal would never fire. Without it a stock instance would start and fail every
    # outbound as a degraded lane, rather than refusing here with one clear message. The two states
    # the gate catches differ, and each message says which: written false is allow-any egress, and
    # left unset with nothing declared is every outbound refused.
    egress_open = not (deny_written and eg.deny_by_default) and not listed
    if egress_open:
        tier = f"{'production ' if production else ''}PHI instance ({env_name!r})"
        if deny_written:
            # Reaching here WITH allowed_smtp/allowed_direct declared is only possible when the
            # switch was written false (otherwise those two count above), so name that override
            # rather than leaving the operator to wonder why a declared allowlist did not count.
            mail_only_note = (
                " You have declared [egress].allowed_smtp/allowed_direct, but those satisfy this "
                "gate only when [security].block_unlisted_outbound is left unset — setting it false "
                "opts out of the deny default, which would leave every OTHER transport allow-any. "
                "Remove that override (or set it true) and a mail-only/Direct-only allowlist is "
                "accepted."
                if (eg.allowed_smtp or eg.allowed_direct)
                else ""
            )
            if enforcing:
                print(
                    f"error: outbound egress is UNRESTRICTED on a {tier}; refusing to start — a "
                    "transform could send PHI to any destination. Set "
                    "[security].block_unlisted_outbound=true, or declare the permitted destinations "
                    f"with per-transport [egress].allowed_* allowlists.{mail_only_note}",
                    file=sys.stderr,
                )
                return True
            print(
                "warning: outbound egress is UNRESTRICTED in a PHI-carrying environment "
                f"({env_name!r}) — a transform may send to any destination. Set "
                "[security].block_unlisted_outbound=true, or declare per-transport "
                f"[egress].allowed_* allowlists, to fail closed.{mail_only_note}",
                file=sys.stderr,
            )
        else:
            if enforcing:
                print(
                    f"error: no outbound destination is declared on a {tier}; refusing to start — "
                    "[security].block_unlisted_outbound is on by default, so every outbound would "
                    "be refused. Declare the permitted destinations with per-transport "
                    "[egress].allowed_* allowlists.",
                    file=sys.stderr,
                )
                return True
            print(
                f"warning: no outbound destination is declared on a {tier} — "
                "[security].block_unlisted_outbound is on by default, so every outbound will be "
                "refused. Declare the permitted destinations with per-transport "
                "[egress].allowed_* allowlists.",
                file=sys.stderr,
            )

    # Egress deny-by-default (#186c, ASVS 13.2.4/13.2.5): EVERY instance runs FAIL-CLOSED egress unless
    # the operator wrote [security].block_unlisted_outbound=false, so a transport whose per-type
    # [egress].allowed_* list is EMPTY refuses every destination of that type, including on a
    # partially-configured instance that the gate above lets start. This used to be an in-place flip of a false model
    # default; since vault BACKLOG #2605 the model default is true, so every entry point gets deny
    # and this block only announces the posture, or audits the explicit opt-out. No instance is
    # exempt: every instance carries patient data (BACKLOG #1279, ADR 0186), so a dev, loopback or
    # staging instance is held to it exactly as a production one is.
    if not deny_written:
        # In `serve` configure_logging has not run yet (its filtered lastResort drops < WARNING), so
        # announce on stderr like the sibling posture gates rather than logging.info.
        print(
            f"info: [security].block_unlisted_outbound defaulted ON for a "
            f"{'production ' if production else ''}PHI instance "
            f"({env_name!r}) — a transport with an empty [egress].allowed_* list now refuses every "
            "destination of that type (secure-by-default). Declare the permitted destinations per "
            "transport, or set [security].block_unlisted_outbound=false to restore allow-any.",
            file=sys.stderr,
        )
    elif not settings.egress.deny_by_default:
        # Explicit, audited opt-out on any instance (mirrors allow_unencrypted_phi):
        # the operator has chosen the allow-any (empty = unrestricted) egress posture.
        # _start_logging logs this AUDIT line once its handlers exist; the warning below is stderr's.
        audit.append(
            "AUDIT: [security].block_unlisted_outbound=false on a "
            f"{'production ' if production else ''}PHI instance (environment {env_name!r}) — "
            "outbound egress uses the allow-any posture (a transport with an empty allowlist may "
            "send to ANY destination of that type); the secure-by-default deny is opted out."
        )
        print(
            f"warning: [security].block_unlisted_outbound=false on a "
            f"{'production ' if production else ''}PHI instance ({env_name!r}) "
            "— a transport with an empty [egress].allowed_* list may send PHI to ANY destination of "
            "that type. Remove the override (or set it true) to fail closed.",
            file=sys.stderr,
        )

    # Gate #1: DEBUG logging can surface PHI (full message bodies / raw field values) into the general
    # log. Refuse it fail-closed on a production instance — real PHI flows there. A non-production
    # instance may use DEBUG for diagnostics. The predicate is shared with the run-time setter behind
    # PATCH /logging/level, so a production instance refused DEBUG here is refused it there too
    # (vault BACKLOG #2777).
    if level_refused_on_production(settings.logging.level, production=production):
        print(f"error: {PRODUCTION_DEBUG_REFUSED}", file=sys.stderr)
        return True
    return False


def _managed_identity_refused(settings: ServiceSettings, *, enforcing: bool) -> bool:
    """The ``[store].require_managed_identity`` precondition (#203). Returns whether the start is
    refused. One body for ``serve`` and ``supervise`` (BACKLOG #2356): the supervisor opens the
    store itself when it renews the API pair, and every engine shard would refuse."""
    mi_reason = settings.store.managed_identity_precondition()
    if mi_reason is None:
        return False
    if enforcing:
        print(
            f"error: [store].require_managed_identity is set but {mi_reason}; refusing to start.",
            file=sys.stderr,
        )
        return True
    print(
        f"warning: [store].require_managed_identity is set but {mi_reason}.",
        file=sys.stderr,
    )
    return False


def _sqlserver_extra_refused(settings: ServiceSettings) -> bool:
    """Whether the SQL Server backend is chosen without its driver installed; the refusal is then
    on stderr. One body for ``serve`` and ``supervise`` (BACKLOG #2356)."""
    import importlib.util

    from messagefoundry.config.settings import StoreBackend

    if settings.store.backend is not StoreBackend.SQLSERVER:
        return False
    if importlib.util.find_spec("aioodbc") is not None:
        return False
    print(
        "error: the SQL Server backend needs the 'sqlserver' extra: "
        "pip install 'messagefoundry[sqlserver]' (plus the Microsoft ODBC Driver 18)",
        file=sys.stderr,
    )
    return True


def _environment_or_refusal(
    settings: ServiceSettings, *, fleet: str = ""
) -> tuple[str, bool] | None:
    """The active environment's name and production tier, or ``None`` with the refusal on stderr.

    The environment gate (ADR 0017), one body for ``serve`` and ``supervise`` (BACKLOG #2356):
    a name is required, and a custom name needs an explicit production tier. ``fleet`` is the
    sentence the supervisor adds after serve's own words."""
    env_name = settings.ai.environment
    refusal: str | None = None
    production = False
    if env_name is None:
        refusal = _NO_ACTIVE_ENVIRONMENT
    else:
        try:
            production = settings.ai.require_posture()
        except ValueError as exc:
            refusal = str(exc)
    if refusal is None:
        assert env_name is not None
        return env_name, production
    if fleet:
        refusal = f"{refusal if refusal.endswith('.') else refusal + '.'} {fleet}"
    print(f"error: {refusal}", file=sys.stderr)
    return None


#: The refusal ``serve`` and ``supervise`` share when no environment is named (ADR 0017).
_NO_ACTIVE_ENVIRONMENT = (
    "no active environment set — pass --env <name> or set [ai].environment. It selects "
    "environments/<name>.toml and, with [security].production_instance, the instance's "
    "production tier."
)


def _static_credential_settings_gate(
    settings: ServiceSettings, *, enforcing: bool
) -> tuple[StaticCredentialGateOutcome | None, bool]:
    """Run the settings half of the opt-in static-credential gate and report it on stderr.

    Returns the outcome and whether the start is refused. One body for ``serve`` and ``supervise``
    (BACKLOG #2356): the half reads settings only, and its ``settings:logging.forward`` hop is the
    off-box collector, so the supervisor must not install its forwarder past a refusal an engine
    shard would make. The audit lines and a warn-mode refusal go to stderr here, where no log
    level filters them; :func:`_log_static_credential_outcome` writes them to the log once the
    caller has configured it (BACKLOG #1989)."""
    from messagefoundry.config.static_credentials import run_static_credential_gate
    from messagefoundry.controlchars import scrub_control_chars

    outcome = run_static_credential_gate(settings, registry=None)
    if outcome is None:
        return None, False
    for line in outcome.audit:
        # Scrubbed as the logged copy is: an operator's reason is free text, and a newline in it
        # must not forge a second stderr line.
        print(f"warning: {scrub_control_chars(line)}", file=sys.stderr)
    if outcome.refusal is not None:
        if enforcing:
            print(f"error: {outcome.refusal}; refusing to start.", file=sys.stderr)
            return outcome, True
        print(f"warning: {outcome.refusal}.", file=sys.stderr)
    return outcome, False


def _log_static_credential_outcome(outcome: StaticCredentialGateOutcome | None) -> None:
    """Log what :func:`_static_credential_settings_gate` printed, once logging is configured, so
    the lines reach the handlers and the forwarder (BACKLOG #1989). A warn-mode refusal too.

    The audit lines go through :func:`_write_start_audit`, so ``[logging].level`` does not filter
    them (BACKLOG #5391). That is not true of every AUDIT line the start writes: the ones ``serve``
    logs after configure through ``logger.warning``, at least five that
    :func:`_write_start_audit` counts, still pass through the configured level, which filters them.
    The warn-mode refusal is an ordinary WARNING, which that level governs too."""
    if outcome is None:
        return
    _write_start_audit(list(outcome.audit))
    if outcome.refusal is not None:
        logging.getLogger(__name__).warning("%s", outcome.refusal)


def _write_start_audit(lines: list[str]) -> None:
    """Log the start's AUDIT lines to whatever handlers this process has now, then empty
    ``lines``, so a second call writes nothing (BACKLOG #5390, #5391).

    Called once ``configure`` has installed the handlers, and on every other way out of
    :func:`_start_logging` and of the span in ``serve`` and ``supervise`` that queues lines before
    it, a refusal or a raise, so a refused start does not lose a record the old decision-time log
    call wrote: in ``supervise`` that reached its stdout handler, and in ``serve`` before
    ``configure_logging`` it reaches ``main()``'s filtered lastResort on stderr.

    Each line is a decision-time record: it says what a gate accepted when it decided, and is
    written the same way whether or not a later gate refuses the start. A later refusal is
    reported on its own, on stderr at least; not every one is also a log record, so a forwarded
    copy of these lines can lack the refusal beside it (BACKLOG #5390, the reviewed not-a-bug for
    its last limb). The static-credential
    (#1989) and remote-debugging (#2700) AUDIT lines, logged after ``_start_logging``, come through
    here too, so ``[logging].level`` does not filter them either. At least five other AUDIT lines
    ``serve`` logs after ``_start_logging`` still go through ``logger.warning``, so that level
    does filter those.

    Each line goes through ``Logger.handle``, which skips the logger's effective level. A
    process-wide ``logging.disable()`` at WARNING or above still drops it, as it would drop
    ``logger.warning``. It keeps the rest of what ``logger.warning`` does: the logger's ``disabled``
    flag and its filters, the propagation walk, each handler's level and filter chain, and the
    lastResort when no handler exists. So where ``[logging].level = ERROR`` filters WARNING out,
    the application log, stdout and the collector still get the line, once. The record names this
    function's caller as where it was logged."""
    if not lines:
        return
    pending = list(lines)
    lines.clear()
    logger = logging.getLogger(__name__)
    if logger.manager.disable >= logging.WARNING:
        return
    fn, lno, func, _sinfo = logger.findCaller(stacklevel=2)
    for line in pending:
        logger.handle(
            logger.makeRecord(logger.name, logging.WARNING, fn, lno, "%s", (line,), None, func)
        )


def _start_logging(
    settings: ServiceSettings,
    *,
    env_name: str | None,
    enforcing: bool,
    spool_dir: str,
    configure: Callable[[SyslogForward | None], bool],
    deferred_ca_refusals: list[TrustAnchorError] | None = None,
    pending_audit: list[str] | None = None,
) -> int | None:
    """Pass the off-box forwarding gates, then install this process's log handlers.

    Returns the exit code of a refused start, or ``None`` once logging is configured. One body for
    ``serve`` and ``supervise`` (BACKLOG #2356), so both pass the gates in it and print the same
    refusal. It does not hold every gate that guards the collector: at least the static-credential
    and open-egress gates run in each caller before it, so a new one must be given to both.
    ``spool_dir`` is this process's own spool directory (:func:`_forward_spool_dir`); the spool
    locks it. The last gate checks the collector's CA as a trust anchor (BACKLOG #3470). A caller
    that passes ``deferred_ca_refusals`` takes that refusal itself: it is appended there, and
    logging is configured without the forwarder. ``serve`` does: its API lifespan's audited
    preflight refuses the start. On a way out before uvicorn runs the lifespan, a start already
    refused for another reason, its exit hook logs that no row records the refusal (BACKLOG
    #5391). trust_anchors module item 10 says when a row is written.

    ``configure`` is the caller's own ``configure_logging`` call, given the forwarder the gates
    passed (``None`` with no collector). It stays at the call site because level, format and the
    application-log file are the caller's, and it runs only after every gate here has passed.

    ``pending_audit`` holds AUDIT lines the caller decided before this call, and is emptied as they
    are written. They are logged first once ``configure`` has returned, and on any other way out of
    this function, a refusal or a raise, to the handlers the process has then, by
    :func:`_write_start_audit` either way (BACKLOG #5391). The warn-mode hop's AUDIT line is queued
    behind them once that gate decides it, so it is written on every way out, as the old
    decision-time log call wrote it: a later refusal or raise included, and a refused collector CA
    that turns forwarding off (BACKLOG #5390)."""
    pending = pending_audit if pending_audit is not None else []
    try:
        return _start_logging_gates(
            settings,
            env_name=env_name,
            enforcing=enforcing,
            spool_dir=spool_dir,
            configure=configure,
            deferred_ca_refusals=deferred_ca_refusals,
            pending_audit=pending,
        )
    finally:
        # A start that passed has written and emptied them already, so this writes nothing then.
        _write_start_audit(pending)


def _start_logging_gates(
    settings: ServiceSettings,
    *,
    env_name: str | None,
    enforcing: bool,
    spool_dir: str,
    configure: Callable[[SyslogForward | None], bool],
    deferred_ca_refusals: list[TrustAnchorError] | None,
    pending_audit: list[str],
) -> int | None:
    """:func:`_start_logging`'s body, which holds the contract; this only writes ``pending_audit``
    on a start that passes, and queues the warn-mode hop's AUDIT line at its end."""
    from messagefoundry.config.settings import (
        SyslogProtocol,
        forward_hop_disposition,
        forwarding_gate_check,
        hop_posture_from_ai,
    )
    from messagefoundry.config.tls_policy import HopDisposition, InsecureHopRefused
    from messagefoundry.controlchars import scrub_control_chars
    from messagefoundry.keywrap import KeyWrapRefused

    # Off-box log forwarding (sec-offbox-log): ship a copy of every record to a syslog/SIEM collector
    # so evidence survives a host compromise. PHI redaction + control-char scrubbing apply to the
    # forwarded stream exactly as to stdout (configure_logging installs the same filters on both).
    # Derived once and used twice below: by the #200 forward_hop_disposition gate, and (BACKLOG #1498,
    # ADR 0173 §4.3) threaded onto SyslogForward so the forwarder's own revocation guard can key on it.
    # That handler is built outside the connectors' active_hop_posture scope, so the posture cannot be
    # read ambiently there and has to travel with the target.
    _forward_posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    log_forward = (
        SyslogForward(
            host=settings.logging.forward_host,
            port=settings.logging.forward_port,
            protocol=settings.logging.forward_protocol.value,
            fmt=settings.logging.forward_format.value,
            # Native TLS-syslog (ADR 0080): applied only when protocol == "tls"; unused otherwise.
            tls_ca_file=settings.logging.forward_tls_ca_file,
            tls_verify=settings.logging.forward_tls_verify,
            tls_client_cert=settings.logging.forward_tls_client_cert,
            tls_crl_file=settings.logging.forward_tls_crl_file,
            hop_posture=_forward_posture,
            # BACKLOG #1966 (ADR 0200): the on-disk spool, one directory per process.
            spool_dir=spool_dir,
            spool_max_bytes=settings.logging.forward_spool_max_bytes,
        )
        if settings.logging.forward_enabled and settings.logging.forward_host
        else None
    )
    # #200 (ADR 0092) residual: the forwarder was the ONE egress path with no posture gate — its
    # plaintext-UDP default shipped the (best-effort redacted, still sensitive) log + audit evidence stream
    # off-box in the clear, silently. Decide it with the SAME shared authority the transports use, and
    # BEFORE configure_logging installs the handler, so a refused hop never emits a single record.
    # Loopback (the ADR 0080 local-agent deployment) passes THIS hop check, though the BACKLOG #1966
    # forwarding gate below refuses it under enforce; no instance is exempt as synthetic or dev. Any other hop that is not verified TLS and not attested REFUSES under
    # [security].enforcement=enforce and WARNS under enforcement = warn. The acknowledged opt-out is
    # [logging].forward_hop_attested, which lets the hop through silently under either dial.
    _hop_warning: str | None = None
    if log_forward is not None:
        _forward_hop = forward_hop_disposition(settings.logging, _forward_posture)
        # Name WHY the hop is unprotected and HOW each record crosses it, per protocol: WARN is
        # reached for plaintext udp and tcp and for tls with verification opted out (encrypted but
        # unauthenticated => MITM-able), so the text names the transport this start accepted.
        _forward_plain = (
            f"forward_protocol={settings.logging.forward_protocol.value!r} is plaintext"
        )
        _forward_why, _forward_how = {
            SyslogProtocol.UDP: (
                _forward_plain,
                "unprotected, in cleartext over UDP with no connection needed",
            ),
            SyslogProtocol.TCP: (_forward_plain, "unprotected, in cleartext over TCP"),
            SyslogProtocol.TLS: (
                "certificate verification is disabled (forward_tls_verify=false)",
                "encrypted, but to a collector whose certificate is not verified, so a host in "
                "the path can pose as the collector and read it",
            ),
        }[settings.logging.forward_protocol]
        if _forward_hop is HopDisposition.REFUSE:
            print(
                "error: [logging] off-box forwarding to "
                f"{settings.logging.forward_host}:{settings.logging.forward_port} is not a verified-TLS "
                f"hop ({_forward_why}) — the log/audit evidence stream would cross the network "
                f"unprotected on a PHI instance under [security].enforcement=enforce ({env_name!r}). "
                "Set [logging].forward_protocol='tls' with [logging].forward_tls_ca_file and "
                "[logging].forward_tls_crl_file (ADR 0080) and a TLS port such as 6514. Attesting "
                "the hop ([logging].forward_hop_attested) clears this check only; a PHI instance "
                "under enforce still refuses to start without verified TLS to a separate collector "
                "(BACKLOG #1966).",
                file=sys.stderr,
            )
            return 2
        if _forward_hop is HopDisposition.WARN:
            # Accepted, but never silent — the point of the fix. Warned on stderr now, and queued
            # as an AUDIT record behind the caller's lines for _write_start_audit, so whatever
            # [logging].level is, it reaches [logging].file, stdout and the forwarder where
            # `configure` below installed one (BACKLOG #5390). A later refusal here writes it too,
            # through _start_logging's guard, to the handlers the process has then: `supervise`'s
            # stdout handler, or `serve`'s lastResort, where the old decision-time log call wrote
            # it.
            _hop_warning = (
                f"off-box log/audit forwarding to {settings.logging.forward_host}:"
                f"{settings.logging.forward_port} is NOT a verified-TLS hop ({_forward_why}), so on a PHI "
                f"instance every record forwarded there crosses the network {_forward_how}. Set "
                "[logging].forward_protocol='tls' with forward_tls_ca_file and forward_tls_crl_file "
                "(ADR 0080) to a collector on another host."
            )
            # Queued before the print, so a stderr write that raises cannot lose the record.
            pending_audit.append(f"AUDIT: {_hop_warning}")
            print(f"warning: {scrub_control_chars(_hop_warning)}", file=sys.stderr)
    # --- BACKLOG #1966, owner ruling R4 (a) of 2026-09-24 (ASVS 16.4.3, ADR 0200) -----------------
    # Now that the on-disk spool exists, a PHI instance needs off-box forwarding configured as
    # verified TLS to a non-loopback collector. Under `enforce` a start without it REFUSES; under
    # `warn` it warns, the split every posture gate here shares. The predicate reads configuration
    # and local host state: it sends no packet and resolves no name, so a collector that is down
    # cannot hold a clinical message path from starting through this gate. It keys on forwarding,
    # not on the spool: `[logging].forward_spool_max_bytes = 0` turns off loss protection but not
    # this gate. Placed BEFORE configure_logging, beside the #200 hop gate, so a refused start
    # opens no spool and contacts no collector.
    #
    # Vault BACKLOG #2375: the gate's own-host check FAILS OPEN and logs a WARNING when it does,
    # which ADR 0200 Amendment A calls the record of that pass. Logged here it would reach the
    # filtered lastResort only in `serve`, where configure_logging has not run, and in `supervise`
    # it would reach stdout but never the forwarder. So the gate hands the notes back as text and
    # each is written TWICE, as the #1989 static-credential lines are: to stderr now, and to the
    # configured handlers once `configure` below has returned.
    _forwarding_gap, _gate_notes = forwarding_gate_check(settings.logging)
    for _gate_note in _gate_notes:
        print(f"warning: {scrub_control_chars(_gate_note)}", file=sys.stderr)
    if _forwarding_gap is not None:
        _forwarding_fix = (
            "Set [logging].forward_host to a collector on another host, "
            "[logging].forward_protocol='tls', [logging].forward_port to its TLS syslog port "
            "(6514 by convention; the default 514 is the plaintext port), "
            "[logging].forward_tls_ca_file to its CA, and [logging].forward_tls_crl_file to a CRL "
            "from that CA (an enforcing instance also refuses verified TLS with no revocation "
            "check). A local agent on 127.0.0.1 does not satisfy it: 16.4.3 asks for a logically "
            "separate system. List the collector in [egress].allowed_syslog as well, or the next "
            "start check refuses it."
        )
        if enforcing:
            print(
                f"error: a PHI instance ({env_name!r}) must forward its logs off-box over verified "
                f"TLS to a collector that is not on this host, and {_forwarding_gap}; refusing to "
                f"start under [security].enforcement=enforce (ASVS 16.4.3). {_forwarding_fix}",
                file=sys.stderr,
            )
            return 2
        print(
            f"warning: a PHI instance ({env_name!r}) does not forward its logs off-box over verified "
            f"TLS: {_forwarding_gap}. Under enforcement=enforce this refuses to start (ASVS 16.4.3). "
            f"{_forwarding_fix}",
            file=sys.stderr,
        )

    # BACKLOG #2356: the collector is an outbound destination, and until this check no [egress]
    # list governed it. The forwarder is not a connection, so the graph's egress check never sees
    # it. Decided here, last of the forwarding gates and before the handler is installed, so the
    # forwarder never dials a refused collector and no packet goes to it. One socket can come
    # first: for a verified-TLS collector given as a non-loopback IP literal, the forwarding gate
    # above has asked the routing table for a source address, which connects a UDP socket and
    # sends nothing. It refuses under either enforcement dial, as every [egress] list does.
    if log_forward is not None:
        from messagefoundry.transports.egress import syslog_forward_refusal

        _egress_gap = syslog_forward_refusal(log_forward.host, log_forward.port, settings.egress)
        if _egress_gap is not None:
            print(
                f"error: {_egress_gap}; refusing to start. List the collector in "
                "[egress].allowed_syslog as 'host' or '[v6]' (any port), or 'host:port' or "
                "'[v6]:port'.",
                file=sys.stderr,
            )
            return 2

    # BACKLOG #3470: the collector's CA takes the trust-anchor checks before the forwarder loads
    # it. In `serve` the audited preflight runs only in the API lifespan, after the forwarder has
    # sent; `supervise` runs none. trust_anchors module item 10 says what a refusal does.
    from messagefoundry.auth.trust_anchors import anchor_refusal, log_forward_anchor_spec

    _forward_ca = log_forward_anchor_spec(settings.logging)
    # Under `warn` the check warns rather than refuses. Its text quotes a configured path, so it is
    # taken here and printed with its control characters scrubbed, as the #2375 gate notes above
    # are, so a newline in the path cannot forge a line.
    _ca_notes: list[str] = []
    _ca_refusal = (
        anchor_refusal(_forward_ca, enforcing=enforcing, warn=_ca_notes.append)
        if _forward_ca is not None
        else None
    )
    for _ca_note in _ca_notes:
        print(f"warning: {scrub_control_chars(_ca_note)}", file=sys.stderr)
    if _ca_refusal is not None:
        if deferred_ca_refusals is None:
            # `supervise`: its process has no audited preflight, so it refuses here, before any
            # engine shard spawns. Scrubbed: the refusal quotes a configured path, and a newline
            # in it must not forge a line.
            print(
                f"error: {scrub_control_chars(str(_ca_refusal))}\nThe start is refused before the "
                "log forwarder is built, so no record reached the collector.",
                file=sys.stderr,
            )
            return 2
        # `serve`: no forwarder, and the caller hands the refusal to its audited preflight. The hop
        # line stays queued, as the old decision-time log call had already written it here; it
        # records the posture configured, and its text says what a forwarded record would cross.
        deferred_ca_refusals.append(_ca_refusal)
        log_forward = None

    try:
        forwarder_live = configure(log_forward)
    except OSError as exc:
        # FAIL CLOSED at configuration time: the operator named an application-log path this process
        # cannot open. Starting anyway is precisely the silent blindness #122 exists to end, so refuse
        # — and say so on stderr, since the log we would normally warn on is the thing that failed.
        print(
            f"error: [logging].file ({settings.logging.file!r}) cannot be opened for writing: {exc}. "
            "The engine refuses to start rather than run unable to log (BACKLOG #122, ADR 0162); fix "
            "the path/permissions, or unset [logging].file to run stdout-only.",
            file=sys.stderr,
        )
        return 2
    except InsecureHopRefused as exc:
        # BACKLOG #1498 (ADR 0173 §4.3): the TLS forwarder's own revocation guard refused, inside
        # _build_tls_context where the finished context (and hence its CRL flag) exists. Rendered here
        # as a clean exit 2 rather than a traceback, matching the #200 forward-hop refusal above.
        #
        # stderr because that is where every other serve-gate refusal goes and it is unfiltered by the
        # log level and the PHI/credential filters. NOT because no handler exists: by the time this
        # raises, configure_logging HAS installed the stdout and file handlers and published the write
        # guard — only the forwarder is missing. An earlier version of this comment claimed otherwise,
        # which would have misled anyone reasoning about the guard's WARN arm at the same site.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyWrapRefused as exc:
        # BACKLOG #1352 / #1171: [logging].forward_tls_client_cert holds a weakly wrapped or an
        # encrypted key (that setting takes no passphrase). A clean exit 2, like the refusal above;
        # the text names the setting and the fix, never the key.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    # BACKLOG #5391, #5390: the caller's AUDIT lines, then the warn-mode hop's. The hop line
    # records the posture this start accepted, not that a record crossed: configure may have
    # skipped a collector that was down, and forwarder_live says whether it did.
    _write_start_audit(pending_audit)
    # Vault BACKLOG #2375: the forwarding gate's fail-open notes, logged again now that the
    # caller's handlers are installed, at WARNING and the ordinary way, so the caller's log level
    # applies to them. Logged whether or not a forwarder came up: stdout and the log file are
    # handlers too. Each caller logs its #1989 static-credential lines next, for the same reason.
    for _gate_note in _gate_notes:
        logging.getLogger(__name__).warning("%s", _gate_note)
    if deferred_ca_refusals is None:
        # `supervise` only: its forwarder is up now, so the collector gets the record that this
        # CA was trusted under `warn`. `serve`'s audited preflight logs the same warning again.
        for _ca_note in _ca_notes:
            logging.getLogger(__name__).warning("%s", _ca_note)
    if _ca_refusal is not None:
        logging.getLogger(__name__).warning(
            "off-box log forwarding is off: the collector's CA was refused (%s), and this start "
            "is refused. trust_anchors module item 10 says when that refusal has an audit row.",
            _ca_refusal,
        )
    if forwarder_live and log_forward is not None:
        # Only announce forwarding when configure_logging actually installed the handler. With the
        # spool off, a TCP/TLS collector down at startup is skipped (it warns); with it on, it is
        # deferred and installed. A permanent failure (bad certificate, unresolvable name) is skipped
        # at ERROR either way (BACKLOG #1966). This line must not contradict any of those.
        logging.getLogger(__name__).info(
            "off-box log forwarding enabled -> %s:%d (%s, %s)",
            log_forward.host,
            log_forward.port,
            log_forward.protocol,
            log_forward.fmt,
        )
    return None


def _exposure_description(settings: ServiceSettings, *, exposed: bool) -> str:
    """What made this instance exposed, as the start of a ``serve`` exposure message. Empty when it
    is not exposed.

    ``exposed`` is ``_serve``'s own ``instance_exposed``, passed in. Whether the instance is exposed
    is not worked out again here, so this text cannot call an instance exposed that the arms do
    not, or the reverse (vault BACKLOG #3102). The branches below only choose which field to name.
    They name the one the operator set, so a loopback bind that only trusts a proxy (re-encrypting
    to an operator certificate) is told ``[api].trusted_proxies``, not a terminator it never
    declared (vault BACKLOG #2251).

    The last line covers a term added to the exposure rule and not named here yet. Its text is true
    of any exposed instance, so a new term gets a vague message rather than a wrong one."""
    if not exposed:
        return ""
    api = settings.api
    if not api.is_loopback:
        return f"API bound to non-loopback host {api.host!r}"
    if api.tls_terminated_upstream:
        return (
            "admin interface reached through a declared reverse proxy "
            "([api].tls_terminated_upstream)"
        )
    if api.trusted_proxies:
        return "admin interface reached through a declared reverse proxy ([api].trusted_proxies)"
    return "admin interface reachable from beyond this host"


def _environment_values_reader(
    *, base_dir: Path, dir_name: str, environment: str
) -> EnvironmentValuesReader:
    """``serve``'s ``env_values_provider``: :func:`_read_environment_values` over one value file.

    The Engine calls it with no arguments when it is built, and with a config snapshot at a start
    and on a reload that read one, so a value file the snapshot covers is parsed from the bytes
    that load's digest names (vault BACKLOG #2596). ``supervise`` builds the same reader."""
    from messagefoundry.config.environments import EnvironmentValuesReader

    return EnvironmentValuesReader(
        _read_environment_values, base_dir=base_dir, dir_name=dir_name, environment=environment
    )


def _read_environment_values(
    *,
    base_dir: Path,
    dir_name: str,
    environment: str,
    snapshot: ConfigSnapshot | None = None,
) -> dict[str, Any]:
    """This instance's environment values: the value file
    :func:`~messagefoundry.config.environments.values_file_path` names, plus the ``MEFOR_VALUE_*``
    environment. ``serve`` hands it to the Engine as the ``env_values_provider``
    (:func:`_environment_values_reader`), so it runs at start and again on every reload.

    With ``snapshot``, the value file is parsed from the bytes the snapshot read and never read
    from disk, so a file edited after that read does not apply, and one created or removed since is
    refused (vault BACKLOG #2596). A value file the snapshot does not cover, outside its
    ``environments/`` folder and not the value file the engine read into it, raises
    :class:`~messagefoundry.config.snapshot.NotInSnapshot` instead."""
    import os

    from messagefoundry.config.environments import (
        environment_values_from_bytes,
        load_environment_values,
        values_file_path,
    )
    from messagefoundry.config.snapshot import NotInSnapshot
    from messagefoundry.config.wiring import WiringError, assert_trusted_start_paths

    # Guarded HERE because this is the one site that knows the value file's PATH, and because this
    # function is the Engine's env_values_provider: it is re-invoked on EVERY reload, not only at
    # startup. Unguarded, a malformed environments/<env>.toml escaped a reload as a raw
    # TOMLDecodeError, which POST /config/reload answers as a 500 with no audit row, since that
    # route arms ConfigReloadDenied, FileNotFoundError and WiringError only (BACKLOG #1652).
    # WiringError is the type both the serve gate and that route already understand, so
    # raising it puts an unreadable value file in the same audited 422 arm as every other bad
    # config. load_environment_values itself stays unguarded: its other callers are out of scope.
    #
    # What travels, MEASURED against this repo's safe_exc rather than assumed, because a premise
    # is what a leak control rests on (SDS-3.7). The file's PATH is named deliberately -- it is
    # the one thing the operator acts on. tomllib NEVER echoes a VALUE: every shape reports a
    # position instead ("Illegal character '\n' (at line 1, column 36)", "Invalid value (at line
    # 1, column 15)"). It DOES echo a KEY or TABLE name in the duplicate shapes ("Duplicate
    # inline table key 'epic_mrn_key'", "Cannot declare ('db_prod',) twice"), and redact() does
    # not scrub a lone lowercase identifier -- so a key name can reach this message. That is
    # accepted: a key name is the diagnosis the operator needs, no configured secret is a key,
    # and the CONTAINMENT that matters holds anyway -- POST /config/reload renders a constant
    # body and a constant audit detail, so nothing from this sentence reaches either. safe_exc
    # keeps the exception type and bounds the length.
    #
    # Vault BACKLOG #2626 step 3: the start check vetted the value file once, but this function
    # reads it again on every reload. So each read vets it again first, and a file edited or
    # created after the start is not read unvetted. Outside the try below, because WiringError
    # is a ValueError and that arm would wrap the refusal as a read failure.
    from messagefoundry.engine_secrets import SecretsDirectoryError
    from messagefoundry.redaction import safe_exc

    # A WiringError, the type this function's callers arm (BACKLOG #5322). The start check and the
    # reader's own constructor refuse these inputs first, so this is the backstop. The refusal is
    # raised outside the handler, so it carries no exception chain.
    path_refusal = ""
    try:
        env_file = values_file_path(base_dir, dir_name, environment)
    except ValueError as exc:
        path_refusal = str(exc)
    if path_refusal:
        raise WiringError(path_refusal)
    if snapshot is not None and not snapshot.covers_environment_file(env_file):
        # Before the vetting below, so the plain read the engine then makes vets the file once.
        raise NotInSnapshot(f"{env_file} is not a value file the config snapshot read")
    # With a snapshot, its folder is vetted even when the file has gone: the bytes that apply were
    # read earlier, and whoever can write the folder could have planted them (vault BACKLOG #2596).
    assert_trusted_start_paths(
        [env_file],
        lead="refusing to read environment values from",
        folders=[env_file.parent] if snapshot is not None else (),
    )
    try:
        if snapshot is not None:
            return environment_values_from_bytes(
                snapshot.environment_file(env_file), path=env_file, environ=os.environ
            )
        return load_environment_values(
            base_dir=base_dir,
            dir_name=dir_name,
            environment=environment,
            environ=os.environ,
        )
    except SecretsDirectoryError as exc:
        # Vault BACKLOG #2595: the secrets directory, not the value file, refused. Its message names
        # the file and its remedy and never a value, so it is passed whole rather than blamed on
        # env_file and cut to safe_exc's length.
        refusal = str(exc)
        failed_on = "could not read environment values from the secrets directory"
    except (ValueError, RecursionError, OSError) as exc:
        # ValueError covers tomllib.TOMLDecodeError and UnicodeDecodeError; RecursionError covers
        # a deeply nested value file (measured on 3.14: `a = ` + 600 `[` recurses past the limit,
        # and RecursionError derives from RuntimeError). The serve gate catches WiringError
        # ONLY, so a shape missing from this tuple reaches the operator as the bare traceback that
        # gate exists to prevent. No TypeError here, unlike the engine-side guard: that one wraps
        # an embedder's arbitrary callable, while this one wraps our own call into a function that
        # returns a dict or raises.
        refusal = safe_exc(exc)
        failed_on = f"could not read environment values from {env_file}"
    # Raised AFTER the handler, so neither __cause__ nor __context__ is set (BACKLOG #2307). A
    # TOMLDecodeError keeps the whole document on .doc and a UnicodeDecodeError keeps the file's
    # bytes on .object, so chaining either would carry every credential the file holds. `from None`
    # would not do: it leaves __context__ set.
    raise WiringError(f"{failed_on}: {refusal}")


def _value_file_or_refusal(
    base_dir: Path,
    dir_name: str,
    environment: str,
    *,
    lead: str = "refusing to start: ",
    fleet: str = "",
) -> Path | None:
    """The value file a command reads, or ``None`` with the refusal printed when
    :func:`~messagefoundry.config.environments.values_file_path` refuses ``[environments].dir`` or
    the environment name; that function says on what grounds (BACKLOG #5322). ``serve``
    and ``supervise`` call it ahead of :func:`_start_files_refused`, and so does the
    ``--project-root`` check. ``supervise`` passes no ``lead`` and a ``fleet`` sentence that already
    says it refuses to start, and the ``--project-root`` check passes no ``lead``."""
    from messagefoundry.config.environments import values_file_path

    try:
        return values_file_path(base_dir, dir_name, environment)
    except ValueError as exc:
        print(f"error: {lead}{exc}{f'. {fleet}' if fleet else ''}", file=sys.stderr)
        return None


def _start_files_refused(service_config: str | None, env_file: Path, *, fleet: str = "") -> bool:
    """Vault BACKLOG #2626 step 3: True, with the reason printed, when another account could write
    the settings file or the value file this start reads.

    Both sit outside the config tree, which every load checks, and whoever can write either one
    steers the service. The settings file is the one ``load_settings`` read for ``service_config``.
    ``serve`` and ``supervise`` both call this, in the same place among their gates, so a fleet
    whose engine shards would each refuse is refused before any is spawned; ``fleet`` says so."""
    from messagefoundry.config.settings import settings_file_path
    from messagefoundry.config.wiring import WiringError, assert_trusted_start_paths

    try:
        assert_trusted_start_paths([settings_file_path(service_config), env_file])
    except WiringError as exc:
        print(f"error: {exc}{f'. {fleet}' if fleet else ''}", file=sys.stderr)
        return True
    return False


def _missing_service_config_refused(service_config: str | None, *, fleet: str = "") -> bool:
    """Vault BACKLOG #2626 step 2: True, with the reason printed, when this start is the Windows
    service and has no absolute ``--service-config``. ``service_config`` is the flag anchored under
    ``--project-root``. Called before the settings load, so the service never reads a
    ``messagefoundry.toml`` from its working directory. A start from a shell is unchanged.
    ``serve`` and ``supervise`` both call it; ``fleet`` says the supervisor refuses for its
    engine shards."""
    from messagefoundry.serviceenv import missing_service_config_refusal, service_env_posture

    refused = missing_service_config_refusal(service_env_posture(), service_config)
    if refused is None:
        return False
    print(f"error: refusing to start: {refused}.{f' {fleet}' if fleet else ''}", file=sys.stderr)
    return True


#: The logging format of a ``[security]`` loosening line ``supervise`` and the remote-debugging
#: refusal write, for a ``(name, text)`` entry (vault BACKLOG #3795 item 15).
_SECURITY_LINE = "[security] %s: %s. See docs/SECURITY-LOOSENING.md."


def _remote_debug_audit(
    settings: ServiceSettings, posture: RemoteDebugPosture, *, enforcing: bool, what: str
) -> str | None:
    """The WARNING-level ``AUDIT:`` line for a refusal :data:`REMOTE_DEBUG_ACCEPTANCE` lifts, or
    None where there is nothing to lift (vault BACKLOG #2700). The sibling acceptances of an
    enforced start gate write one too, so the lift is never silent."""
    if (
        not enforcing
        or not settings.security.allow_remote_debugging
        or remote_debug_refusal(posture) is None
    ):
        return None
    return (
        f"AUDIT: permitted to {what} under enforcement = enforce with the interpreter's remote "
        f"debugging (PEP 768) enabled in this process, because {REMOTE_DEBUG_ACCEPTANCE} = true. "
        "See docs/SECURITY-LOOSENING.md."
    )


def _remote_debug_refused(
    settings: ServiceSettings, posture: RemoteDebugPosture, *, enforcing: bool, what: str
) -> bool:
    """True, with the reason printed, when :func:`messagefoundry.remotedebug.remote_debug_refusal`
    refuses ``posture`` and nothing lifts it (vault BACKLOG #2700). ``what`` is what is refused.
    Where the acceptance lifts it, the :func:`_remote_debug_audit` line is logged instead. The
    caller logs it again once its log handlers exist, as BACKLOG #1989 does for its audit lines.
    A refusal with the engine's hook missing also logs the ``remote_debug_unguarded`` entry."""
    audit = _remote_debug_audit(settings, posture, enforcing=enforcing, what=what)
    if audit is not None:
        logging.getLogger(__name__).warning("%s", audit)
        return False
    refused = remote_debug_refusal(posture) if enforcing else None
    if refused is None:
        return False
    # Vault BACKLOG #3795: the residual line follows this gate, so without this a refused start
    # would not say that the engine's hook did not answer. The relaunch the refusal names turns
    # the interface off, and would leave what stopped the hook unreported.
    if not posture.guard_installed and (unguarded := remote_debug_loosening(posture)) is not None:
        logging.getLogger(__name__).warning(_SECURITY_LINE, *unguarded)
    print(f"error: refusing to {what}: {refused}.", file=sys.stderr)
    return True


#: How long uvicorn waits, at a stop, for open connections and their requests to finish before it
#: cancels them and runs the lifespan teardown (BACKLOG #3256). The whole stop shares NSSM's
#: AppStopMethodConsole window (scripts/service/install-service.ps1) with that teardown and
#: engine.stop(). Unset, this wait had no bound, so one long request could spend the window and
#: the service would be killed mid-teardown. A request cut off here is cancelled like one past its
#: deadline, and uvicorn starts the teardown without waiting for it, so its cancel paths run
#: alongside the teardown. **Any route that acts in a worker thread and then writes its audit row
#: can lose that row here,** such as ``DELETE /uploads/{id}``, whose unlink finishes in its thread
#: while the request is cancelled before its ``upload.delete`` row. At least these upload cases
#: lose too: a save whose write is still running waits for it, with no bound, and may then pay its
#: quota slot back to a closed store, leaving the slot to go stale; and a save cancelled in its own
#: ``upload.create`` audit write keeps its file with no creation row. Before this bound, a request
#: still open at the window's end was killed with the process instead, at any point.
_UVICORN_DRAIN_SECONDS = 3.0


class _PreLifespanAnchorAudit:
    """The trust anchors ``serve`` refused before uvicorn ran its lifespan, for its exit hook
    (BACKLOG #5391 added item 2).

    The lifespan's audited preflight writes a refused anchor's ``auth.trust_anchor`` row. At least
    two anchors are refused before it runs: ``[logging].forward_tls_ca_file``, which
    ``_start_logging`` refuses and defers, and ``[api].tls_client_ca_file``, which the API TLS
    context build refuses. ``serve`` arms this just before ``_start_logging`` and disarms it just
    before ``uvicorn.run``. Any way out in between, a return or an ``Exception``, is an exit the
    lifespan never ran for, so :func:`_audits_anchors_refused_before_the_lifespan` reports then
    that no row records each such anchor (:func:`_report_anchors_refused_before_the_lifespan`
    says why none is written). An interrupt, or any other ``BaseException`` that is not an
    ``Exception``, reports nothing. Nor does an exit uvicorn takes before the lifespan starts, or
    one inside the lifespan before its preflight runs."""

    def __init__(self) -> None:
        self.armed = False
        self.forward_ca_refusals: list[TrustAnchorError] = []
        self.api_ca_refusal: Exception | None = None  # a TrustAnchorError, or the CA's OSError

    def arm(self, forward_ca_refusals: list[TrustAnchorError]) -> None:
        """Start the span. ``forward_ca_refusals`` is the list ``_start_logging`` appends to, read
        at the exit, so a refusal it adds after this call is still reported."""
        self.armed = True
        self.forward_ca_refusals = forward_ca_refusals

    def disarm(self) -> None:
        """End the span: uvicorn runs the lifespan next, and its preflight writes the rows."""
        self.armed = False
        self.forward_ca_refusals = []  # holds nothing once disarmed
        self.api_ca_refusal = None

    def run(self) -> None:
        """Report what was refused, once, if the span was armed and not disarmed."""
        armed, self.armed = self.armed, False
        if armed and (self.forward_ca_refusals or self.api_ca_refusal is not None):
            _report_anchors_refused_before_the_lifespan(
                forward_ca_refusals=self.forward_ca_refusals,
                api_ca_refusal=self.api_ca_refusal,
            )


_PRE_LIFESPAN_ANCHOR_AUDIT: contextvars.ContextVar[_PreLifespanAnchorAudit | None] = (
    contextvars.ContextVar("_PRE_LIFESPAN_ANCHOR_AUDIT", default=None)
)


def _pre_lifespan_anchor_audit() -> _PreLifespanAnchorAudit:
    """The exit hook's record for this ``serve`` call. Raises when the body runs without the
    hook, so a refactor that drops the decorator fails loudly rather than auditing nothing."""
    audit = _PRE_LIFESPAN_ANCHOR_AUDIT.get()
    if audit is None:
        raise RuntimeError("serve ran without its pre-lifespan anchor audit hook (BACKLOG #5391)")
    return audit


def _audits_anchors_refused_before_the_lifespan(
    serve: Callable[[argparse.Namespace], int],
) -> Callable[[argparse.Namespace], int]:
    """``serve``'s one exit hook over the span :class:`_PreLifespanAnchorAudit` names. The report
    runs once the body has returned, after every refusal is printed, and before an ``Exception``
    propagates. It only logs, and opens no store."""

    @functools.wraps(serve)
    def hooked(args: argparse.Namespace) -> int:
        audit = _PreLifespanAnchorAudit()
        token = _PRE_LIFESPAN_ANCHOR_AUDIT.set(audit)
        failure: Exception | None = None
        try:
            try:
                rc = serve(args)
            except Exception as exc:
                failure = exc
            # Outside the except block, so what the report logs is not chained to the failure.
            audit.run()
        finally:
            _PRE_LIFESPAN_ANCHOR_AUDIT.reset(token)
        if failure is not None:
            raise failure
        return rc

    return hooked


@_audits_anchors_refused_before_the_lifespan
def _serve(args: argparse.Namespace) -> int:
    # Vault BACKLOG #2700: first in this function, ahead of the imports below and of config. The
    # module-level call (vault BACKLOG #2742) has normally put the hook in place already;
    # `install_remote_debug_guard` says what a later call does, and the module docstring of
    # `messagefoundry.remotedebug` what start-up still runs before the hook.
    install_remote_debug_guard()

    import uvicorn

    from messagefoundry.api import create_managed_app
    from messagefoundry.auth.trust_anchors import collect_anchor_specs
    from messagefoundry.config.anchor import (
        anchor_under_root,
        anchored_store_path,
        resolve_project_root,
    )
    from messagefoundry.config.memory_encryption import (
        READOUT_DISCLAIMER,
        platform_memory_encryption_readout,
    )
    from messagefoundry.config.settings import (
        KEYLESS_REFUSED_BY_NO_OPT_OUT,
        KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION,
        KEYLESS_REFUSED_BY_UNREAD_KEY,
        LogWriteFailurePolicy,
        StoreBackend,
        _approvals_loosenings,
        insecure_bind_escape,
        oidc_second_factor_claim_exception,
        security_loosenings,
        store_path_refusal,
        uvicorn_trusted_hosts,
    )
    from messagefoundry.config.tls_policy import (
        in_process_tls_revocation_refused,
        proxy_mtls_declared_but_unverified,
        tls_revocation_attested,
    )
    from messagefoundry.crashdump import suppress_crash_dumps
    from messagefoundry.keywrap import KeyWrapRefused
    from messagefoundry.pipeline.cert_expiry import monitored_files_from_settings
    from messagefoundry.store.crypto import memory_locking_available

    # ADR 0152 Phase 0 — in-USE PHI hygiene, applied before anything can put PHI in this address
    # space. A Windows Error Reporting dump of the engine writes every in-flight HL7 body, every
    # decrypted plaintext and the unwrapped DEK to a file outside the store's encryption, ACLs and
    # retention sweep. The call is process-local (nothing persisted, no privilege needed) and a no-op
    # off Windows. Scoped to `serve` deliberately: it is the only long-running command that holds
    # live PHI: `dryrun`/`generate` are operator-invoked and already documented as PHI-unsafe
    # (CLAUDE.md §9). It does NOT move ASVS 11.7.1 — memory hygiene is not memory encryption (OWASP
    # deleted 4.0.3 V8.3.6 and kept 11.7.1); this is worth doing on its own merits only.
    #
    # APPLIED here, REPORTED after configure_logging (below). The call must run before PHI can be
    # resident; the report must not, because in a real process the root logger still has no
    # handlers here and every record is serviced by main()'s filtered logging.lastResort — which
    # drops < WARNING at ANY --log-level and reaches none of the handlers or the off-box forwarder
    # the operator configured. A hardened
    # container (RLIMIT_MEMLOCK=0) would otherwise print a WARNING to stderr on every start that no
    # log level could suppress and no SIEM would ever receive.
    _dumps = suppress_crash_dumps()

    # BACKLOG #1120: before any side effect (a TLS mint, a store open).
    floor = _floor_or_refusal("start", _protocol_floor)
    if floor is None:
        return 2
    floored_http, floored_ws = floor

    # Single project-root anchor (ADR 0050): --project-root (== [environments].base_dir) is the bundle
    # root; a relative --config / --service-config / [store].path resolves UNDER it, an absolute one is
    # used as-is, and an unset root keeps every member's CWD-relative default (unchanged). The flag is
    # also the env-value anchor, so write it into [environments].base_dir below.
    cwd = Path.cwd()
    root = resolve_project_root(args.project_root, cwd=cwd)
    config_dir = anchor_under_root(args.config, root, cwd=cwd)
    assert config_dir is not None  # args.config always has a string default
    service_config = anchor_under_root(args.service_config, root, cwd=cwd)
    if _missing_service_config_refused(service_config):
        return 2

    # Only pass flags the user actually supplied so they override env/file but an unset flag doesn't.
    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        # A relative --db follows the root; an absolute one is honored as-is (AC-7). Resolved here so
        # it lands in [store].path the same way a file-set relative path is anchored below.
        anchored_db = anchor_under_root(args.db, root, cwd=cwd)
        cli.setdefault("store", {})["path"] = anchored_db
    if args.host is not None:
        cli.setdefault("api", {})["host"] = args.host
    if args.port is not None:
        cli.setdefault("api", {})["port"] = args.port
    if args.log_level is not None:
        cli.setdefault("logging", {})["level"] = args.log_level
    if args.env is not None:
        cli.setdefault("ai", {})["environment"] = args.env  # the single active-environment selector
    if args.project_root is not None:
        # Anchor for environments/<env>.toml resolution (overrides [environments].base_dir).
        cli.setdefault("environments", {})["base_dir"] = args.project_root

    settings, detail = _load_service_settings(service_config, cli=cli)
    if settings is None:
        # Rendered, not stringified: under NSSM this stream is a file (see _load_service_settings).
        print(f"error: {detail}", file=sys.stderr)
        return 2
    # BACKLOG #5926: the load saw --db already joined under the root, and an empty --db joined
    # there is the root itself, so the raw flag is tested here, once the backend is known: a
    # server backend opens no file at this path.
    if args.db is not None and settings.store.backend == StoreBackend.SQLITE:
        db_refusal = store_path_refusal(args.db, name="--db")
        if db_refusal is not None:
            print(f"error: {db_refusal}", file=sys.stderr)
            return 2

    # BACKLOG #1120: the class uvicorn is handed when a cert-identity map is set. Measured here, as
    # soon as the settings can say it is wanted, so this refusal too comes before the TLS mint.
    shim_http: type[Any] | None = None
    if _client_cert_shim_wanted(settings):
        shim_http = _floor_or_refusal(
            "start",
            functools.partial(
                _client_cert_shim,
                floored_http,
                floored_ws,
                trusted_proxies=settings.api.trusted_proxies,
            ),
        )
        if shim_http is None:
            return 2

    # The bundle root from BOTH sources (ADR 0050 §1 "the same merged value"): --project-root is already
    # written into cli["environments"]["base_dir"] above, so the MERGED settings.environments.base_dir
    # carries the CLI flag OR a file/env-set base_dir. Derive the effective root from it so a file-only
    # [environments].base_dir anchors [store].path + drives the AC-3/AC-4 diagnostics exactly like
    # --project-root — not a half-anchored bundle. (Scoped limit: --config / --service-config are resolved
    # BEFORE load_settings, so a FILE-set base_dir cannot retro-anchor THOSE two members — use
    # --project-root to anchor them; see config/anchor.py. The DB + env values + diagnostics, all resolved
    # post-load, honor either source.)
    effective_root = resolve_project_root(settings.environments.base_dir or None, cwd=cwd)

    # Anchor a relative [store].path under the root too (whether it came from --db or the settings
    # file): one DB location follows the project root, an absolute path stays put (AC-1/AC-7). Done on
    # the loaded settings so a file-authored relative path is anchored exactly like a relative --db.
    # The rule the offline commands apply too (config/anchor.py), over the root already resolved
    # above, so it is resolved, and any drive-relative warning given, once.
    settings.store.path = anchored_store_path(settings.store.path, effective_root, cwd=cwd)

    # THE SINGLE DEFINITION of "this instance is exposed" (BACKLOG #326): an off-loopback bind, a
    # declared upstream TLS terminator, or a set [api].trusted_proxies (vault BACKLOG #2251). It is
    # the console flags' rule (`host_is_browser_origin`, BACKLOG #2218): a loopback bind that trusts
    # a proxy has one in front, re-encrypting to an operator certificate if not terminating, so the
    # admin API is on the network. The full rationale (why not `serve_ui`, why a set `public_origin`
    # alone does not count) sits at the MFA-at-exposure gate that is its first consumer. Defined
    # ONCE: a second copy is how the ASVS 11.7.1 and 6.3.3 arms once disagreed about one boot (#326).
    instance_exposed = not settings.api.host_is_browser_origin

    if _sqlserver_extra_refused(settings):
        return 2

    # Active environment is REQUIRED (ADR 0017): no silent default, so a missing env can never resolve
    # another environment's values/secrets. Its production TIER is derived for the built-in names
    # dev/staging/prod and must be explicit for a custom name. There is no data-class axis to derive:
    # every instance carries patient data, so every PHI gate below applies unconditionally
    # (BACKLOG #1279).
    from messagefoundry.config.ai_policy import SecurityEnforcement

    environment = _environment_or_refusal(settings)
    if environment is None:
        return 2
    env_name, production = environment

    # The security REFUSE/WARN dial (this refactor): the serve-gate posture gates + the ADR 0092 escape-
    # clamp key on this, NOT the production-tier `production` fact. ENFORCE (the secure default)
    # reproduces the historical production=True refuse posture byte-identically; `warn` reproduces the
    # historical non-production warn+audit+continue. The `production` tier fact is retained ONLY where it
    # reflects a true property (the DEBUG-logging refusal below; the AI data-scope ceiling).
    enforcing = settings.security.enforcement is SecurityEnforcement.ENFORCE

    # Vault BACKLOG #2701: what ran in this interpreter before the engine did. Start-up code no
    # installed package records refuses the start under enforce, and is reported under warn. The
    # rest of the reading is only ever reported, in the loosening list below.
    # messagefoundry/startupcode.py says what the check covers and what it cannot.
    from messagefoundry.startupcode import startup_posture, startup_refusal

    startup = startup_posture()
    startup_refused = startup_refusal(startup)
    if startup_refused is not None and enforcing:
        print(f"error: refusing to start: {startup_refused}.", file=sys.stderr)
        return 2
    _remote_debug_reading = remote_debug_posture()
    if _remote_debug_refused(settings, _remote_debug_reading, enforcing=enforcing, what="start"):
        return 2

    # Anchor for the per-environment value dir: [environments].base_dir (or --project-root) when set,
    # else the working directory (unchanged default). Resolved here, ahead of the trust check below
    # and of the startup log that names it, because the standalone-repo / NSSM footgun is a
    # silently-wrong path.
    from messagefoundry.config.environments import resolve_values_base_dir

    env_base = resolve_values_base_dir(settings.environments.base_dir, cwd=cwd)
    env_file = _value_file_or_refusal(env_base, settings.environments.dir, env_name)

    if env_file is None or _start_files_refused(service_config, env_file):
        return 2

    # Vault BACKLOG #2595 and #2601: a store key, another secret-class setting, or (vault #8212)
    # any MEFOR_VALUE_* variable, in this engine's own Windows service environment, which NSSM
    # keeps in a registry key any local user can read. Refused under EVERY enforcement setting
    # (owner rulings 2026-10-01 and 2026-11-14).
    # messagefoundry/serviceenv.py says what the reading covers.
    # At least two more cases. Where the engine read those lists, an engine secret other than a
    # store key or a retired store key that is in this process's environment and not in them is
    # refused under enforce only when the machine-wide environment's registry key sets it;
    # otherwise it is named.
    # Where the engine found its service but could not read the lists, a store key or another
    # engine secret in this process's environment is refused under every enforcement setting.
    from messagefoundry.serviceenv import service_env_posture, service_env_start_refusal

    service_env = service_env_posture()
    service_env_refused = service_env_start_refusal(service_env, enforcing=enforcing)
    if service_env_refused is not None:
        print(f"error: refusing to start: {service_env_refused}.", file=sys.stderr)
        return 2

    # ADR 0118: [security].require_encryption_for_remote=false is the config-file twin of
    # --allow-insecure-bind (accept off-machine access on the API's self-signed placeholder, and on a
    # cleartext inbound listener; BACKLOG #1672). It rides the SAME exposed-bind gate + the SAME
    # ADR 0092 clamp below, keyed on [security].enforcement — it cannot relax either bind under
    # enforcement=enforce. Fold both escapes into one flag the exposed-gate + create_managed_app read.
    insecure_bind_ok = insecure_bind_escape(settings, flag=args.allow_insecure_bind)

    # Delegated-identity precondition (#203, ASVS 13.2.1/13.3.2): when the operator declares
    # [store].require_managed_identity, refuse to start if the store authenticates with a static
    # credential rather than a managed/delegated identity (Windows Integrated / Entra). The refuse/warn
    # split is [security].enforcement, NOT the deployment tier — the branch below reads `enforcing`, and
    # `enforce` is the shipped default on dev and staging as much as on prod, so a staging box that
    # turns this on and leaves a static credential is REFUSED, not warned. It downgrades to a warning
    # only under enforcement = warn. Off by default → byte-identical. Admin device posture and AD/SMTP
    # managed identity stay deployment-delegated (documented in docs/SECURITY.md), not engine-checked.
    if _managed_identity_refused(settings, enforcing=enforcing):
        return 2

    # Static-credential refusal (BACKLOG #1182, ASVS 13.2.1), OPT-IN and off by default (owner decision
    # 2026-09-23). [security].require_nonstatic_credentials refuses every backend hop that presents an
    # unchanging credential or none unless [security].static_credential_accepted names it. Two halves,
    # one reader: the SETTINGS half ([store], [secrets], [alerts], [ai], [auth], [logging]) is checked
    # here, before anything starts; the GRAPH half is checked by the registry guard below at the first graph load and
    # on every /config/reload, because the graph is not loaded in this function (load_config executes
    # operator code, so it is not run twice). Same refuse/warn split as require_managed_identity above.
    # Each honoured opt-out is an audit line at WARNING. Logged here, it would reach only the
    # filtered lastResort on stderr, never the log file or the off-box forwarder, because
    # configure_logging has not run. So each line is written TWICE (BACKLOG #1989): to stderr now,
    # which every exit before configure_logging still sees and no log level can filter, and to the
    # configured handlers after configure_logging below. Under NSSM both streams are captured, so a
    # line can appear in both captures; that duplicate is the price of losing it from neither.
    from messagefoundry.config.static_credentials import make_static_credential_guard

    _credlog = logging.getLogger(__name__)
    sc_outcome, sc_refused = _static_credential_settings_gate(settings, enforcing=enforcing)
    if sc_refused:
        return 2
    static_credential_guard = make_static_credential_guard(
        settings, enforcing=enforcing, log=_credlog
    )

    # PHI-at-rest posture (H3, OWASP *Fail Securely* / SDS §4.3 PW.9 secure-by-default): with no key
    # configured the instance REFUSES to start (fail-closed), in EVERY environment. It is not gated on
    # the environment label, and since BACKLOG #1279 it is not gated on a data class either: every
    # instance carries patient data, so a custom-named dev/test box holding near-real PHI is covered
    # exactly as prod is, with no declaration able to exempt it.
    # An explicit [security].allow_unencrypted_phi=true, or [security].encrypt_stored_data=false, is
    # the loud, audited override that lets an instance start keyless (warn); under enforce it also needs
    # [security].allow_unencrypted_phi_under_strict_enforcement=true. It is the per-gate switch that
    # replaced the old blanket opt-out, and [store].require_encryption forces the refusal even when
    # that opt-out is set. A DPAPI-protected key
    # file (Windows) counts as a configured key; if it's set but unreadable here, open_store fails closed
    # at startup with the DPAPI error. A key counts only when [store].key_provider reads it (#2077).
    #
    # BACKLOG #5391: the keyless and block_unlisted_outbound=false AUDIT records, for
    # _start_logging below to write once its handlers are installed, or for _write_start_audit on a
    # refused start. Logged here they would reach
    # only the filtered lastResort on stderr, never [logging].file, the structured stdout handler
    # or the collector. Each also prints a warning to stderr where it is decided. The #1989 and
    # #2700 AUDIT lines take their own paths, after _start_logging.
    _start_audit: list[str] = []
    if not _store_key_configured(settings):
        # The refuse-or-proceed DECISION is shared with provision-admin (BACKLOG #1905); the wording
        # below stays serve's own, because the remedy differs by command.
        keyless_gate = _keyless_store_gate(settings)
        opt_out_switches = _keyless_opt_out_switches(settings)
        if keyless_gate == KEYLESS_REFUSED_BY_UNREAD_KEY:
            print(f"error: {_unread_key_text(settings)} Refusing to start.", file=sys.stderr)
            return 2
        if keyless_gate == KEYLESS_REFUSED_BY_REQUIRE_ENCRYPTION:
            print(
                "error: [store].require_encryption is set but no MEFOR_STORE_ENCRYPTION_KEY (or "
                "[store].encryption_key_file, or an external [store].key_provider such as 'vault') "
                "is configured; refusing to start (PHI would be stored unencrypted at rest)",
                file=sys.stderr,
            )
            return 2
        if keyless_gate == KEYLESS_REFUSED_BY_NO_OPT_OUT:
            # Secure-by-default: any instance, in any environment, refuses to run keyless. This is
            # the H3 tightening — previously prod refused and non-prod only warned (fail-open), but
            # dev/staging routinely hold near-real PHI.
            print(
                f"error: no MEFOR_STORE_ENCRYPTION_KEY (or [store].encryption_key_file) set on a "
                f"PHI instance (environment {env_name!r}); refusing to start "
                "— PHI bodies and the summary/metadata (MRN + patient name) and "
                "error/last_error/detail columns would be stored UNENCRYPTED at rest. Generate a "
                "key with `messagefoundry gen-key` (or protect one to a file with `messagefoundry "
                "protect-key`) and configure it, or select an external [store].key_provider such "
                "as 'vault'; or, to deliberately run without at-rest "
                "encryption, set [security].allow_unencrypted_phi=true (audited).",
                file=sys.stderr,
            )
            return 2
        if keyless_gate is not None:
            # KEYLESS_REFUSED_BY_NO_STRICT_ACK, and deliberately the catch-all: a refusal value this block does not
            # name must still refuse, never fall through to the keyless start below.
            # Secure-by-default under STRICT ENFORCEMENT (ADR 0140): keyless PHI under enforcement
            # requires a SECOND acknowledgment beyond the opt-out switch — the highest-
            # risk posture (real PHI + strict enforcement) is never one flag away from plaintext at
            # rest. Under warn enforcement PHI keeps the single-flag audited override below.
            print(
                f"error: {opt_out_switches} on a PHI instance under strict "
                f"enforcement (environment {env_name!r}), but "
                "[security].allow_unencrypted_phi_under_strict_enforcement is not set; refusing to "
                "start — PHI bodies and the summary/metadata (MRN + patient name) and "
                "error/last_error/detail columns would be stored UNENCRYPTED at rest. Configure a "
                "key (MEFOR_STORE_ENCRYPTION_KEY, or an external [store].key_provider such as "
                "'vault'), or set "
                "[security].allow_unencrypted_phi_under_strict_enforcement=true to deliberately run "
                "keyless under strict enforcement (audited).",
                file=sys.stderr,
            )
            return 2
        # Explicit, audited override: start keyless on a PHI instance. A loud warning now and an
        # AUDIT record in _start_audit, so the deliberate weakening is never silent. Under strict
        # enforcement the second ack ([security].allow_unencrypted_phi_under_strict_enforcement=true)
        # was verified above, so the AUDIT line names it too; the warn posture names the opt-out alone.
        # The opt-out is named as the operator wrote it (vault BACKLOG #2340).
        # The warning first, so nothing that can raise runs between the queued line and the
        # guarded span below that writes it on every way out (BACKLOG #5391).
        print(
            f"warning: {opt_out_switches} — starting a "
            f"{'production ' if production else ''}PHI environment "
            f"({env_name!r}) keyless; PHI bodies and the summary/metadata (MRN + patient name) and "
            "error/last_error/detail columns are stored UNENCRYPTED at rest (only volume "
            "encryption protects them). Configure MEFOR_STORE_ENCRYPTION_KEY to encrypt them.",
            file=sys.stderr,
        )
        _start_audit.append(
            _keyless_start_audit_line(
                opt_out_switches, env_name=env_name, production=production, enforcing=enforcing
            )
        )

    # The store key file is checked BEFORE it is used (vault BACKLOG #2601), first in the guarded
    # span below.
    #
    # PHI-at-rest invariant (#186b, ASVS 13.2.4): at-rest encryption is effective-by-default on ANY
    # instance, not only a production one — the keyless gate ABOVE already fails
    # closed in every environment unless an encryption key is configured or the audited
    # [security].allow_unencrypted_phi opt-out is set, so by the time control reaches here a PHI instance
    # necessarily has a key or the explicit opt-out. No further runtime check is added: an executable
    # re-assertion here would be unreachable dead code. No instance is exempt: the gate reads no
    # synthetic or dev condition, so a dev or loopback start is held to the same rule.
    #
    # Open-egress posture (Q5b): the gate catches two states with no [egress] allowlist declared.
    # With [security].block_unlisted_outbound written false, egress is fully unrestricted and a
    # transform could send PHI to any destination. With it left unset, the deny default (vault
    # BACKLOG #2605) would refuse every outbound, and the gate says so. The refuse/warn split is [security].enforcement, NOT the deployment tier: the branch
    # below reads `enforcing`, and `enforce` is the shipped default on dev and staging as much as on
    # prod, so all three REFUSE on stock defaults. It downgrades to an advisory warning only under
    # enforcement = warn. No instance is exempt and none stays quiet: a dev or loopback instance is
    # a PHI instance too, since every instance carries patient data (BACKLOG #1279, ADR 0186), and
    # this gate reads no synthetic or dev condition. Lock it down with
    # [security].block_unlisted_outbound or per-transport [egress].allowed_* lists.
    #
    # [egress] declares EIGHT allowed_* DESTINATION lists and every one is enforced downstream by
    # _allowlist_for (transports/egress.py). ([egress].allowed_proxy and allowed_ech_sidecar are
    # other allowed_* keys, and they are deliberately NOT among them: each gates a transport
    # INTERMEDIARY rather than a destination, is not in _allowlist_for, and is deny-by-default on
    # its own terms — BACKLOG #1659, #5528 — so listing one says nothing about where PHI may be
    # sent and must not satisfy this gate. A test in tests/test_security_config.py pins both.)
    #
    # Counting only six here meant a mail-only or Direct-only instance could enumerate every
    # destination it actually uses and still be refused, with nothing in the refusal naming the two
    # lists that did not count. allowed_smtp/allowed_direct are counted only when
    # [security].block_unlisted_outbound was NOT written -- the deny default then holds every other
    # transport closed, so such an instance starts fail-closed. An instance that explicitly opted OUT
    # of deny-by-default is deliberately unchanged: it cannot satisfy this gate on smtp/direct alone,
    # because there the other six transports stay allow-any.
    #
    # #122 (ADR 0162): the OPT-IN engine-managed application-log file + the fail-closed write guard.
    # `file` unset (the default) leaves this None and the engine stdout-only, exactly as before; the
    # guard still wraps stdout, so the two-stage roll/stop applies either way.
    #
    # BACKLOG #5391: from the first queued AUDIT line to _start_logging's own guarded span, every
    # way out writes the queue: a refusal here, and a raise here, the spool directory's evaluation
    # included. _write_start_audit empties the queue, so the start that passes writes each line once.
    try:
        _posture_refused = not _store_key_file_gate(settings, enforcing=enforcing)
        _posture_refused = _posture_refused or _forwarder_posture_refused(
            settings,
            production=production,
            env_name=env_name,
            enforcing=enforcing,
            audit=_start_audit,
        )
        if _posture_refused:
            _write_start_audit(_start_audit)
            return 2
        _log_file = (
            LogFile(
                path=settings.logging.file,
                max_bytes=settings.logging.file_max_bytes,
                backup_count=settings.logging.file_backup_count,
            )
            if settings.logging.file is not None
            else None
        )
        _spool_dir = _forward_spool_dir(settings, getattr(args, "shard", None))
    except BaseException:
        _write_start_audit(_start_audit)
        raise
    # BACKLOG #3470: a refused collector CA does not stop the start here. The forwarder is not
    # built, and the API lifespan's audited preflight refuses the start. A way out before uvicorn
    # runs the lifespan is a start already refused for another reason, and this function's exit
    # hook, armed here, logs then that no row records the CA's refusal (BACKLOG #5391).
    # trust_anchors module item 10 says when the CA's audit row is written.
    _forward_ca_refusals: list[TrustAnchorError] = []
    _anchor_audit = _pre_lifespan_anchor_audit()
    _anchor_audit.arm(_forward_ca_refusals)
    _logging_refused = _start_logging(
        settings,
        env_name=env_name,
        enforcing=enforcing,
        spool_dir=_spool_dir,
        configure=lambda forward: configure_logging(
            settings.logging.level,
            fmt=settings.logging.format.value,
            forward=forward,
            log_file=_log_file,
            stop_on_write_failure=settings.logging.on_write_failure is LogWriteFailurePolicy.STOP,
        ),
        deferred_ca_refusals=_forward_ca_refusals,
        pending_audit=_start_audit,
    )
    if _logging_refused is not None:
        return _logging_refused

    # BACKLOG #1989: the static-credential gate's settings-half audit lines, written to stderr where
    # the gate ran above and logged again here, so they reach the handlers and forwarder
    # configure_logging just installed. A warn-mode refusal is logged here too, for the same reason.
    _log_static_credential_outcome(sc_outcome)
    # Vault BACKLOG #2700: the remote-debugging acceptance's AUDIT line, for the same reason, and
    # through _write_start_audit so [logging].level does not filter it (BACKLOG #5391).
    if (
        _rd_audit := _remote_debug_audit(
            settings, _remote_debug_reading, enforcing=enforcing, what="start"
        )
    ) is not None:
        _write_start_audit([_rd_audit])
    # Vault BACKLOG #2600: the unread-variable warnings load_settings logged before logging was
    # configured, so to the filtered lastResort only. Logged again here, under the settings logger
    # they came from, for the same reason. (_start_logging above re-logs the #2375 gate notes.)
    from messagefoundry.config.settings import unread_env_warnings

    for _env_line in unread_env_warnings(settings):
        logging.getLogger("messagefoundry.config.settings").warning("%s", _env_line)
    # BACKLOG #3085 (owner ruling 2026-10-17, "Warn, don't refuse"): a recheck budget at or below
    # the revoke cap leaves the mass-revoke breaker unable to trip. Logged here, once logging
    # reaches its handlers, and only by serve, so other commands that resolve settings stay quiet.
    if (_breaker_note := settings.auth.breaker_budget_warning()) is not None:
        logging.getLogger("messagefoundry.config.settings").warning("%s", _breaker_note)
    # BACKLOG #1497 (Manager decision d20261030T213636115-0af931, "a warning, not a refusal"): on
    # SQL Server the renew's COMMIT is outside the clamp, and under a 2 s clamp its statement can
    # overrun it (BACKLOG #5064). Logged here for the same reason as the breaker note above.
    if (_renew_note := settings.sqlserver_renew_bound_warning()) is not None:
        logging.getLogger("messagefoundry.config.settings").warning("%s", _renew_note)
    # BACKLOG #1125 (owner ruling 2026-10-11): an environment proxy must not attach silently. Named
    # as soon as logging reaches its handlers, before the first hop that could use it.
    from messagefoundry.transports.ambient_proxy import warn_ambient_proxy

    warn_ambient_proxy(logging.getLogger(__name__))

    # Vault BACKLOG #2626 step 3: the interpreter and the engine package, read by the same policy as
    # the config tree and reported here, after configure_logging, so the lines reach the operator's
    # handlers. Not a refusal; wiring.untrusted_install_paths says why.
    from messagefoundry.config.wiring import untrusted_install_paths

    for _install_line in untrusted_install_paths():
        logging.getLogger(__name__).warning(
            "%s. Install the engine where only administrators can write (docs/SERVICE.md, "
            "'Install the engine where only administrators can write')",
            _install_line,
        )

    # ADR 0152 Phase 0 read-outs, reported HERE rather than where they were taken (see the
    # suppress_crash_dumps() call site): only past configure_logging do these honor --log-level and
    # reach the handlers/filters/off-box forwarder. Both are memory HYGIENE — neither bears on ASVS
    # 11.7.1 — and neither is ever a refusal.
    _hygiene_log = logging.getLogger(__name__)
    if _dumps.supported and not (_dumps.error_mode_set and _dumps.wer_flags_set):
        # Degraded, not fatal: refusing to start an interface engine because a WER flag would not set
        # would be a worse outcome than the dump it was meant to prevent. Say so rather than hide it.
        _hygiene_log.warning(
            "Windows crash-dump suppression is INCOMPLETE (error mode set=%s, WER flags set=%s) — a "
            "fault report of this process could capture plaintext PHI from the heap.",
            _dumps.error_mode_set,
            _dumps.wer_flags_set,
        )
    # The store cipher's mlock/VirtualLock residency (store/crypto.py) is best-effort and swallows
    # every failure BY DESIGN, which is right for the hot path and is also exactly how a silently
    # degraded deployment stays invisible. Probe it once so an operator learns from a log line rather
    # than from a forensic report. Safe HERE and only here: the probe locks and then unlocks a page,
    # and page unlocking is not reference-counted on any platform, so it must run before the store
    # cipher installs a DEK (see memory_locking_available's docstring).
    if not memory_locking_available():
        _hygiene_log.warning(
            "secret memory residency is UNAVAILABLE in this process (mlock/VirtualLock refused a "
            "DEK-sized buffer) — key material and transient plaintext may be paged to swap/disk. "
            "Raise the process locked-memory limit (RLIMIT_MEMLOCK on POSIX, the minimum working-set "
            "quota on Windows) if your threat model includes an attacker reading the page file."
        )

    # ADR 0118 (AC-4): name every [security] switch that has been loosened from its secure default, in
    # plain language, so a deliberate opt-out is never silent. Advisory only — the posture GATES below
    # still refuse a production-PHI weakening (the ADR 0092 clamp is unchanged). The shared
    # security_loosenings() feeds both this warning and the read-only GET /security/posture view.
    # The connection graph is NOT loaded yet here (the Engine loads it inside the ASGI lifespan, well
    # below), so this early warning covers the SETTINGS-scoped switches only and passes empty lists for
    # all the connection-scoped deviations. That is not a silent subset: most are also logged moments
    # later — per connection — by the connector's own construction-time WARN (the ADR 0153 acceptance
    # with its reason and an audit record; the #333 generic-ODBC TLS reminder naming the connection;
    # the ADR 0173 revocation attestation with its reason, where it suppresses a refusal; at least the
    # bind gates' and raw-TCP guard's tls_hop_attested line, and the database weakened-TLS line that a
    # DatabaseRef source also writes, without the reason),
    # and all of them completely by GET /security/posture, which has the graph, and by `messagefoundry
    # check`, which has it too; an HTTP listener's trusted_proxies (BACKLOG #5525) is also logged
    # by the listener as it is built, where the list holds a range.
    # The store is NOT open yet either, so the #1008 store-principal privilege OBSERVATION is passed as
    # None for the same reason and with the same discipline: it is reported moments later by the
    # preflight's own log line + audit row once the lifespan opens the store, and completely by
    # GET /security/posture. None here is "not yet observed", never "observed and clean". The same
    # holds for the #1905 audit-chain keying observation: the store logs its own WARNING when it opens
    # onto a keyless chain, and GET /security/posture reports it off the live store.
    # The remote-debugging reading (vault BACKLOG #2700), the start-up reading (vault BACKLOG
    # #2701) and the service-environment reading (vault BACKLOG #2595) are the observations that
    # ARE complete here: each is a fact about this process, and this is the process.
    _loosenings = security_loosenings(
        settings.security,
        settings.store,
        settings.auth,
        settings.alerts,
        settings.secret_rotation,
        cleartext_hops=(),
        expiry_relaxed_hops=(),
        hostname_unchecked_hops=(),
        query_credential_hops=(),
        unverified_db_hops=(),
        attested_hops=(),
        revocation_attested_hops=(),
        path_form_fhir_hops=(),
        ech_cleartext_sidecar_hops=(),
        listener_trusted_proxy_hops=(),
        api=settings.api,
        approvals=settings.approvals,
        cert_monitor=settings.cert_monitor,
        backup=settings.backup,
        secrets=settings.secrets,
        ai=settings.ai,
        store_privilege=None,
        audit_chain_unkeyed=None,
        # Read again rather than reuse the gate's reading (vault BACKLOG #3795 item 15): the
        # interface and hook halves cannot change in between, but the refused-script count is a
        # snapshot, and this one counts any refusal since the gate.
        remote_debug=remote_debug_posture(),
        startup=startup,
        service_env=service_env,
    )
    if _loosenings:
        _seclog = logging.getLogger(__name__)
        _seclog.warning(
            "[security] posture loosened from the secure defaults (%d): %s — see "
            "docs/SECURITY-LOOSENING.md. Production-PHI weakenings are still refused below. "
            "Per-connection cleartext_accepted (ADR 0153), tls_allow_expired, tls_check_hostname, "
            "url_query_credential, "
            "generic-ODBC "
            "database TLS, tls_hop_attested, tls_revocation_attested (ADR 0173), FHIR update_url_form "
            "and http ECH sidecar (ADR 0139) declarations, and an HTTP listener's trusted_proxies, "
            "are NOT in this list — the graph is not loaded yet; they are "
            "reported by GET /security/posture and by `messagefoundry check`, and "
            "most also by the connector construction gate. Nor is the store-principal privilege observation (#1008) — the "
            "store is not open yet; the startup preflight logs and audits it moments from now.",
            len(_loosenings),
            "; ".join(f"{name} ({risk})" for name, risk in _loosenings),
        )

    # Startup clock-sync gate (ASVS 16.2.2; ADR 0080): cross-host log/audit correlation assumes the
    # engine host's clock tracks a reference. Opt-in (require_time_sync + ntp_peer) because the engine
    # can only verify skew against a configured peer — default is a NO-OP, byte-identical startup. The
    # SNTP probe is fully bounded (query_sntp_offset carries its own socket timeout), so it can never
    # hang serve(); it runs BEFORE listeners start so a fail-closed refusal never accepts a message
    # under an unsynchronized clock. WARN loudly by default; refuse only under time_sync_fail_closed.
    lg = settings.logging
    if lg.require_time_sync and lg.ntp_peer:  # validator guarantees ntp_peer when require_time_sync
        sync_log = logging.getLogger(__name__)
        try:
            offset = query_sntp_offset(lg.ntp_peer)
        except OSError as exc:
            # Unreachable / non-responsive peer: we cannot confirm sync. Fail closed if asked, else warn.
            if lg.time_sync_fail_closed:
                print(
                    f"error: [logging].require_time_sync is set but the time reference "
                    f"{lg.ntp_peer!r} could not be queried ({exc}); refusing to start "
                    "([logging].time_sync_fail_closed). Restore NTP reachability, or unset "
                    "time_sync_fail_closed to downgrade this to a warning.",
                    file=sys.stderr,
                )
                return 2
            sync_log.warning(
                "clock-sync check: could not query time reference %r (%s); continuing — cross-host "
                "log correlation may be unreliable (ASVS 16.2.2)",
                lg.ntp_peer,
                exc,
            )
        else:
            skew = abs(offset)
            if skew > lg.time_sync_max_skew_seconds:
                if lg.time_sync_fail_closed:
                    print(
                        f"error: local clock skew {skew:.3f}s vs {lg.ntp_peer!r} exceeds "
                        f"[logging].time_sync_max_skew_seconds={lg.time_sync_max_skew_seconds}; "
                        "refusing to start ([logging].time_sync_fail_closed). Synchronize the host "
                        "clock (w32tm/NTP), or unset time_sync_fail_closed to warn instead.",
                        file=sys.stderr,
                    )
                    return 2
                sync_log.warning(
                    "clock-sync check: local clock is %.3fs off time reference %r (threshold %.3fs) "
                    "— cross-host log correlation may be unreliable (ASVS 16.2.2)",
                    offset,
                    lg.ntp_peer,
                    lg.time_sync_max_skew_seconds,
                )
            else:
                sync_log.info(
                    "clock-sync check: local clock within %.3fs of %r (skew %.3fs)",
                    lg.time_sync_max_skew_seconds,
                    lg.ntp_peer,
                    skew,
                )

    # Announce the active environment + posture so an operator can see which env() values resolve and
    # the tier in effect (the env is required — there is no silent default). Every instance carries
    # patient data (BACKLOG #1279), so there is no data class to report: the PHI gates always apply.
    logging.getLogger(__name__).info(
        "active environment: %s (production=%s; env() values from %s + MEFOR_VALUE_*)",
        env_name,
        production,
        env_file,
    )
    # A non-loopback API bind puts bearer tokens + PHI on the wire. The exposed-gate (ADR 0002 §0):
    # an operator certificate → the first-class secure path (allow); none but --allow-insecure-bind →
    # a loud dev override (warn); otherwise it refuses, fail-closed. `serve` always requires sign-in
    # (vault BACKLOG #2719, #2825), so no flag here serves full-privilege admin to the network.
    #
    # BACKLOG #1672: WITHOUT AN OPERATOR CERTIFICATE THE HOP IS NOT CLEARTEXT. The unconditional
    # ensure_api_tls_material call further down (ADR 0172) mints a self-signed pair and serves
    # https on it, so every no-certificate arm below would still encrypt. The reason to refuse is
    # that no trust store vouches for the placeholder, so a client can authenticate the engine only
    # by pinning that exact certificate, handed over out of band.
    # Owner ruling 2026-08-17, amendment to ruling 3 (vault docs/security/OWNER-RULINGS-2026-08-17.md):
    # "a non-loopback bind REFUSES to serve until a real certificate is configured." So this gate
    # keeps keying on tls_enabled (an OPERATOR certificate) rather than on the minted pair, and the
    # messages say why.
    from messagefoundry.api.tls import (
        off_loopback_certificate_remedy,
        plaintext_upstream_hop_off_loopback,
        plaintext_upstream_hop_off_loopback_remedy,
        plaintext_upstream_hop_unacknowledged,
    )

    # The loopback levers a refusal names. `serve --host` overrides the file, so when it is set,
    # editing [security].listen_address changes nothing and the refusal names the flag alone
    # (the BACKLOG #1361 trap the /ui refusal below records).
    loopback_levers = (
        "serve --host, which overrides [security].listen_address"
        if args.host is not None
        else "[security].listen_address or serve --host"
    )
    if not settings.api.is_loopback:
        if settings.api.tls_enabled:
            # WP-13a: TLS terminates in-process, so tokens + PHI are encrypted on the wire and HSTS
            # engages — no dev escape needed.
            logging.getLogger(__name__).info(
                "API on non-loopback host %r with in-process TLS (https/wss).", settings.api.host
            )
            if settings.api.tls_terminated_upstream:
                # WP-15: a reverse proxy terminates TLS in front and re-encrypts to this listener;
                # trust forwarded headers only from the declared proxies (the validator guarantees
                # trusted_proxies is set here). The log names the CONFIGURED list;
                # uvicorn_trusted_hosts says what serve adds to it for uvicorn.
                logging.getLogger(__name__).info(
                    "API on non-loopback host %r behind a TLS-terminating proxy; trusting forwarded "
                    "headers from %s (an IPv4 entry is also trusted in its ::ffff:-mapped spelling, "
                    "and an entry inside ::ffff:0:0/96 in its plain IPv4 one).",
                    settings.api.host,
                    settings.api.trusted_proxies,
                )
        elif plaintext_upstream_hop_off_loopback(settings.api):
            # BACKLOG #4636: a declared terminator with no operator certificate serves the
            # proxy-to-engine hop in plaintext, and owner ruling R1 of 2026-10-27 on BACKLOG #1179
            # accepts that hop from a same-machine proxy only. So off loopback it is refused,
            # acknowledged or not, in every mode, ahead of the acknowledgement arm below. The
            # predicate is shared with `messagefoundry check`.
            remedy = plaintext_upstream_hop_off_loopback_remedy(loopback_levers)
            print(
                "error: refusing to serve a PLAINTEXT proxy-to-engine hop on the non-loopback API "
                f"bind host {settings.api.host!r}. With [api].tls_terminated_upstream and no "
                "[api].tls_cert_file the engine serves that hop in plaintext, which serve accepts "
                "only on a loopback bind (127.0.0.1, ::1 or localhost); off loopback the "
                "acknowledgement does not clear it. "
                f"{remedy}, trusting that certificate. See docs/SECURITY.md, Plaintext proxy hop "
                "(BACKLOG #4636).",
                file=sys.stderr,
            )
            return 2
        elif insecure_bind_ok and not enforcing:
            # The engine goes on to serve https on the minted placeholder (ADR 0172), which
            # tests/test_api_tls.py::test_serve_insecure_bind_warn_path_serves_https_on_the_placeholder
            # proves by handshaking the context uvicorn is handed. Keep this wording true to that.
            print(
                f"warning: API bound to non-loopback host {settings.api.host!r} with "
                "--allow-insecure-bind (or [security].require_encryption_for_remote=false) and NO "
                "operator certificate; it serves TLS on the engine's generated self-signed "
                "placeholder, which no trust store vouches for. A remote client can authenticate the "
                "engine only by pinning that exact certificate, handed over out of band; any other "
                "client cannot tell the engine from an on-path attacker presenting a certificate of "
                "its own. "
                f"For real remote access, {off_loopback_certificate_remedy()}.",
                file=sys.stderr,
            )
        elif insecure_bind_ok:
            # #200 (ADR 0092, decision 2) + [security].enforcement: --allow-insecure-bind is CLAMPED
            # shut while the security dial is ENFORCING — the API refuses an off-loopback bind on the
            # untrusted placeholder even WITH the flag (a staging instance under the default
            # enforce refuses exactly like prod; the same decoupling as every other posture gate — set
            # [security].enforcement=warn to accept the risk). Serving bearer tokens + PHI behind a
            # certificate no trust store vouches for, under strict enforcement, is never one "I accept
            # the risk" away.
            print(
                "error: refusing to serve the API on non-loopback host "
                f"{settings.api.host!r} without an operator certificate under "
                f"[security].enforcement=enforce ({env_name!r}). The only certificate available is "
                "the engine's generated self-signed placeholder, which no trust store vouches for, "
                "so a remote client can authenticate the engine only by pinning that exact "
                "certificate, handed over out of band; --allow-insecure-bind cannot relax that under strict "
                "enforcement (#200), and neither can [security].require_encryption_for_remote=false. "
                f"Either {off_loopback_certificate_remedy()} (docs/SECURITY.md, API revocation "
                "gate; with [api].tls_terminated_upstream + trusted_proxies beside it if a proxy "
                "terminates TLS and re-encrypts to the engine, BACKLOG #4636), or set "
                "[security].enforcement=warn to accept serving on the placeholder on a "
                "trusted, firewalled network.",
                file=sys.stderr,
            )
            return 2
        else:
            print(
                "error: refusing to serve the API on non-loopback host "
                f"{settings.api.host!r} without an operator certificate. The only certificate "
                "available is the engine's generated self-signed placeholder, which no trust store "
                "vouches for, so a remote client can authenticate the engine only by pinning that "
                "exact certificate, handed over out of band. Either "
                f"{off_loopback_certificate_remedy()} (docs/SECURITY.md, API revocation gate; with "
                "[api].tls_terminated_upstream + trusted_proxies beside it if "
                "a proxy terminates TLS and re-encrypts to the engine, BACKLOG #4636), or, under "
                "[security].enforcement=warn, pass --allow-insecure-bind to accept serving on the "
                "placeholder on a trusted, firewalled network.",
                file=sys.stderr,
            )
            return 2

    # Gate: certificate REVOCATION posture (ASVS 12.1.4, ADR 0078 — the ENFORCED half of ADR 0002's
    # documented delegation). WHEN the engine terminates TLS IN-PROCESS (uvicorn, [api].tls_cert_file)
    # on a network-reachable host, a REVOKED-but-unexpired server (or mTLS client) certificate is still
    # accepted: stdlib `ssl` performs no OCSP/CRL fetch and the engine deliberately attempts none (on-
    # prem, offline-by-default; CLAUDE.md §2). So refuse fail-closed unless the operator attests
    # (MEFOR_TLS_REVOCATION_ATTESTED=1) that its PKI enforces revocation; a declared terminator does
    # not exempt the bind (BACKLOG #4636; docs/SECURITY.md, API revocation gate, says why). Layered
    # AFTER the §0 exposed-bind ladder above (extend-never-weaken), like the keyless-store /
    # open-egress / MFA-at-exposure gates.
    if in_process_tls_revocation_refused(
        tls_enabled=settings.api.tls_enabled,
        is_loopback=settings.api.is_loopback,
        attested=tls_revocation_attested(),
    ):
        terminator_note = (
            "The declared [api].tls_terminated_upstream does not exempt this bind: the engine still "
            "terminates the proxy-to-engine hop's TLS itself (BACKLOG #4636). "
            if settings.api.tls_terminated_upstream
            else ""
        )
        print(
            "error: refusing to serve the API with in-process TLS on non-loopback host "
            f"{settings.api.host!r}: the engine terminates TLS itself but performs NO certificate "
            "revocation check (stdlib ssl has no OCSP/CRL fetch; the engine is offline-by-default), so "
            "a revoked-but-unexpired certificate would still be accepted (ASVS 12.1.4). "
            f"{terminator_note}Set "
            "MEFOR_TLS_REVOCATION_ATTESTED=1 to attest that your PKI enforces revocation for the "
            "certificates this engine serves and accepts, or bind the engine to loopback "
            f"({loopback_levers}) behind a revocation-checking reverse proxy on the same machine. "
            "See docs/SECURITY.md, API revocation gate (ADR 0078).",
            file=sys.stderr,
        )
        return 2

    # --- #200 Posture-B (upstream TLS termination) fail-closed gate (ASVS 4.2.1/4.4.1, 11.6.2) ------
    # When a reverse proxy terminates TLS in front (settings.api.tls_terminated_upstream), the exposed-
    # gate above ALLOWS the off-loopback bind once an operator certificate serves the proxy→engine hop
    # (BACKLOG #4636 refuses a plaintext one there) — but two properties are then UNVERIFIABLE by the
    # engine: (a) a rogue peer on the proxy→engine segment could impersonate the proxy unless the hop
    # is authenticated; and (b) the engine terminates
    # no browser TLS, so it cannot observe the proxy's negotiated version/KEX floor (11.6.2). The engine
    # cannot inspect either, so it requires the operator to AFFIRMATIVELY DECLARE them (attestations made
    # fail-closed) before an off-loopback Posture-B bind may start under enforcement. The split is
    # `enforcing and not is_loopback`, NOT the production tier: a missing attestation REFUSES when
    # [security].enforcement=enforce and the bind is off-loopback, and WARNS on a loopback bind or
    # under enforcement = warn. No instance stays quiet: the gate reads no synthetic or non-PHI
    # condition. --allow-insecure-bind CANNOT reach here: it lives only in the no-TLS arm of the
    # mutually-exclusive exposed-gate if/elif above, so a
    # Posture-B (tls_terminated_upstream) bind never consults it — the refusal cannot be flag-bypassed.
    # The gate is entered on the DECLARATION, not the bind; only its refuse arm still requires an
    # off-loopback bind. Entry used to require `not is_loopback`, which meant the
    # topology OFF-LOOPBACK-DEPLOYMENT.md actually RECOMMENDS — engine stays on 127.0.0.1, nginx/Caddy
    # on the same host faces the network — never consulted this gate at all, while the discouraged
    # direct NIC bind did. Backwards: the operators taking the safest path got the least verification.
    # The loopback arm WARNS rather than refuses (owner decision): the engine cannot distinguish
    # "loopback behind a declared proxy" from "loopback and genuinely unexposed" beyond the declaration
    # itself, so a refusal there would also stop the recommended topology. The off-loopback arm keeps
    # refusing exactly as before, so this change is additive — it can only add a warning, never a new
    # refusal.
    # ONE EXCEPTION, and it is not dial-governed: the BACKLOG #1179 plaintext-hop acknowledgement at the
    # top of the block refuses in EVERY mode. Do not move it under `enforcing` to match the paragraphs
    # above; the owner ruled that hop the deploying site's to secure, whatever the dial says. Its
    # BACKLOG #4636 sibling, which refuses that hop off loopback, sits in the exposed-bind gate above.
    if settings.api.tls_terminated_upstream:
        # BACKLOG #1179: with no operator certificate the engine mints nothing here (ADR 0172 decision
        # 3 -- serving https would break the proxy's own hop), so the proxy-to-engine hop is PLAINTEXT
        # by design and securing it is the deploying site's job. The operator must say they have taken
        # it on. Keyed on api_tls_source, the same branch order that decides what the listener serves:
        # an operator tls_cert_file wins over the no-mint branch, so with one the hop is TLS and there
        # is nothing to acknowledge. Unlike the attestations below this refuses in EVERY mode,
        # enforcing or warn: it asks nothing the engine could check, only who owns a
        # hop the engine leaves unprotected. The predicate is shared with `messagefoundry check`.
        if plaintext_upstream_hop_unacknowledged(settings.api):
            print(
                "error: refusing to serve behind an upstream TLS terminator "
                "([api].tls_terminated_upstream) without [api].plaintext_upstream_hop_acknowledged. "
                "The reverse proxy terminates TLS and no [api].tls_cert_file is set, so the engine "
                "serves the proxy-to-engine hop in PLAINTEXT by design and does nothing to protect "
                "it. Securing that hop, which is accepted only from a proxy on this same machine, is "
                "the deploying site's job. Set "
                "[api].plaintext_upstream_hop_acknowledged = true to acknowledge that you have taken "
                "it on. Or set [api].tls_cert_file so the engine serves that hop over TLS, and then "
                "point the proxy at https and have it trust that certificate: a proxy still speaking "
                "http to an https listener fails every request. See docs/SECURITY.md, Plaintext "
                "proxy hop (ADR 0172).",
                file=sys.stderr,
            )
            return 2
        if settings.api.serves_plaintext_upstream_hop:
            # The acknowledgement is the only record that someone took this hop on, so name it at
            # every start rather than leaving it in the TOML alone. WARNING with an AUDIT prefix, in
            # the shape of the BACKLOG #1967 retention acknowledgements: owner ruling 2026-09-27
            # (#2006 question (a)) holds that a silent weakening keeps ASVS 12.3.3 at partial, and an
            # INFO line is filtered out by any WARNING-level log config. security_loosenings() names
            # it too, so the serve warning above and GET /security/posture carry it. Worded as what
            # the acknowledgement permits, not as a start: gates below this one can still refuse.
            logging.getLogger(__name__).warning(
                "AUDIT: [api].plaintext_upstream_hop_acknowledged=true permits a PLAINTEXT "
                "proxy-to-engine hop behind the upstream TLS terminator on a %sPHI instance "
                "(environment %r) -- the engine does nothing to protect that hop, and the operator "
                "has acknowledged that securing it is the deploying site's job (ASVS 12.3.3).",
                "production " if production else "",
                env_name,
            )
        posture_b_missing = []
        if not settings.api.proxy_intra_service_declared:
            posture_b_missing.append(
                "[api].proxy_intra_service_auth (proxy→engine hop authentication)"
            )
        if not settings.api.proxy_tls_floor_declared:
            posture_b_missing.append("[api].proxy_tls_min_version (attested proxy TLS/KEX floor)")
        if posture_b_missing:
            missing_desc = "; ".join(posture_b_missing)
            if enforcing and not settings.api.is_loopback:
                print(
                    f"error: refusing to serve on a {'production ' if production else ''}PHI instance "
                    f"({env_name!r}) behind an upstream TLS terminator ([api].tls_terminated_upstream) "
                    f"without: {missing_desc}. The engine cannot verify the proxy→engine internal hop "
                    "or the proxy's negotiated TLS/KEX (it terminates no browser TLS here), so it "
                    "requires these operator attestations before exposure. Declare "
                    "[api].proxy_intra_service_auth (mtls/network/shared_secret) and "
                    "[api].proxy_tls_min_version (1.2/1.3). See "
                    "docs/security/OFF-LOOPBACK-DEPLOYMENT.md (ADR 0002).",
                    file=sys.stderr,
                )
                return 2
            loopback_note = (
                " This is the recommended loopback-behind-proxy topology, so it warns rather than "
                "refuses — but the proxy is facing the network on your behalf, and the attestations "
                "are the only record that its internal hop and TLS floor were considered."
                if settings.api.is_loopback
                else ""
            )
            print(
                "warning: upstream TLS terminator ([api].tls_terminated_upstream) in a PHI-carrying "
                f"environment ({env_name!r}) without: {missing_desc}. Declare "
                "[api].proxy_intra_service_auth and [api].proxy_tls_min_version before exposure — the "
                "engine cannot verify the internal hop or the proxy's TLS/KEX for itself (attestation)."
                f"{loopback_note}",
                file=sys.stderr,
            )
        # --- BACKLOG #1181 (ASVS 12.3.5): the ONE Posture-B attestation the engine can check --------
        # The rule, why it warns instead of refusing, and why the sibling values get no arm all live on
        # the predicate, beside in_process_tls_revocation_refused -- the other pure serve-gate predicate
        # on the same subject. It WARNS and never refuses: a sidecar in front of the engine can terminate
        # the proxy's mTLS legitimately. This is a DIAGNOSTIC, not enforcement.
        if proxy_mtls_declared_but_unverified(
            declared=settings.api.proxy_intra_service_auth,
            client_ca_configured=bool(settings.api.tls_client_ca_file),
        ):
            print(
                "warning: [api].proxy_intra_service_auth is declared 'mtls' but this engine verifies "
                "no client certificate — [api].tls_client_ca_file is unset, so nothing here checks the "
                "proxy's identity. If the proxy terminates its mTLS at a sidecar in front of the "
                "engine, this is expected; otherwise set [api].tls_cert_file + [api].tls_client_ca_file "
                "so the engine itself requires and verifies the proxy's certificate. The declaration is "
                "an attestation either way — the engine enforces nothing on this hop.",
                file=sys.stderr,
            )
    elif settings.api.browser_tls_ends_at_proxy:
        # --- vault BACKLOG #3538: a re-encrypting proxy owes the floor attestation too -----------
        # `trusted_proxies` with no declared terminator. The loader admits that only with an operator
        # tls_cert_file (BACKLOG #2055), so the proxy re-encrypts to the engine. The browser's TLS
        # still ends at the proxy, and `[api].tls_min_version` governs only the proxy-to-engine hop,
        # so the engine sees the browser-facing floor no better than behind a terminator. The batch
        # 253 Manager decided, under the driver rule, that this shape owes the same attestation (vault
        # PR 2404 comment 6152823165, #3475 question 1). That is a Manager decision, not an owner
        # ruling on the substance. The split is the terminator gate's: refuse when enforcing and off
        # loopback, warn otherwise.
        #
        # `proxy_intra_service_auth` stays terminator-only, because the decision covers the floor
        # alone. It is not because the hop is TLS here: a terminator with an operator certificate
        # has the same TLS hop and still owes it. Whether this shape should owe it too is open.
        if not settings.api.proxy_tls_floor_declared:
            if enforcing and not settings.api.is_loopback:
                print(
                    f"error: refusing to serve on a {'production ' if production else ''}PHI instance "
                    f"({env_name!r}) behind a reverse proxy named in [api].trusted_proxies without "
                    "[api].proxy_tls_min_version (attested proxy TLS floor). The browser's TLS ends "
                    "at that proxy, so [api].tls_min_version governs only the proxy-to-engine hop "
                    "and the engine cannot see the floor the proxy negotiates with browsers. Declare "
                    "[api].proxy_tls_min_version (1.2/1.3) as the lowest version the proxy permits. "
                    "See docs/CONFIGURATION.md, [api] (vault BACKLOG #3538).",
                    file=sys.stderr,
                )
                return 2
            print(
                "warning: reverse proxy named in [api].trusted_proxies in a PHI-carrying environment "
                f"({env_name!r}) without [api].proxy_tls_min_version. Declare it before exposure: "
                "the browser's TLS ends at that proxy, and the engine cannot see its floor for "
                "itself (attestation).",
                file=sys.stderr,
            )

    # The browser ops console ([api].serve_ui, ADR 0065) is a SEPARATE optional wheel
    # (messagefoundry-webconsole) mounted same-origin in-process. Refuse serve_ui when it is absent with
    # a clean, actionable message BEFORE the exposure gates below (mirrors the sqlserver find_spec
    # precedent) — the guarded mount_ui import in create_app would otherwise RuntimeError deeper in.
    # find_spec answers PRESENCE only; the else-branch below asks the provenance question it cannot
    # (ASVS 15.2.4, BACKLOG #1193).
    if settings.api.serve_ui:
        import importlib.util

        if importlib.util.find_spec(WEBCONSOLE_IMPORT_NAME) is None:
            if settings.security.serve_web_console_explicit:
                # (b) [security].serve_web_console was EXPLICITLY set true but the optional wheel is
                # absent — keep the HARD refuse (ADR 0143 soft-degrade contract): the operator asked
                # for the console by name, so a silent JSON-only downgrade would be surprising.
                print(
                    "error: [security].serve_web_console=true needs the web console package "
                    "'messagefoundry-webconsole', which is not installed; install it and retry "
                    "(or set [security].serve_web_console=false)",
                    file=sys.stderr,
                )
                return 2
            # (a) The console is ON BY DEFAULT (ADR 0143) but the optional wheel is absent — SOFT-DEGRADE
            # to a JSON-only serve with a WARNING rather than refusing every serve: a default-on posture
            # must not turn a package-layout choice into a start failure. Flip serve_ui off IN PLACE so
            # the JSON-only decision threads through the exposure gates below + create_managed_app
            # (mirrors the existing in-place [security]/egress/retention flips).
            print(
                "warning: the web console is on by default (ADR 0143) but the package "
                "'messagefoundry-webconsole' is not installed — serving the JSON API only. Install it "
                "for the /ui console, or set [security].serve_web_console=false to silence this warning.",
                file=sys.stderr,
            )
            settings.api.serve_ui = False
        else:
            # ASVS 15.2.4 (BACKLOG #1193). The name RESOLVES; ask whose code it is before importing it.
            # Sited here, in the same branch as the presence check and BEFORE create_managed_app runs
            # the guarded `from messagefoundry_webconsole import ...` — a wheel's payload executes at
            # import, so this is the last point at which the question can still be asked.
            provenance = _measure_webconsole_provenance()
            if provenance is not None:
                import os

                if os.environ.get(WEBCONSOLE_PROVENANCE_OPT_OUT, "").strip().lower() in {
                    "1",
                    "true",
                    "yes",
                    "on",
                }:
                    print(
                        f"warning: the web console's provenance is UNVERIFIED and "
                        f"{WEBCONSOLE_PROVENANCE_OPT_OUT} is set, so it will be imported anyway: "
                        f"{provenance}",
                        file=sys.stderr,
                    )
                else:
                    # FAIL CLOSED. Not a soft-degrade to JSON-only: the two cases differ in kind. A
                    # missing package is a packaging choice; an unidentifiable one occupying the import
                    # name the engine executes in-process is a supply-chain answer the operator has to
                    # see, and silently serving on would bury it.
                    # The check reads which installed distribution owns the import name and where
                    # the module file sits. It is not a signature check and consults no index, so
                    # the message says what it checked rather than claiming it verified the code's
                    # origin (BACKLOG #1944). The remedy is in {provenance}, one per cause.
                    print(
                        f"error: refusing to mount the web console — {provenance}. The engine imports "
                        f"that package into its own process, so before importing it, it checks which "
                        f"installed distribution owns the import name and where the module file "
                        f"sits. To run JSON-only instead, set [security].serve_web_console=false. To "
                        f"proceed anyway on a packaging layout this check does not recognise, set "
                        f"{WEBCONSOLE_PROVENANCE_OPT_OUT}=1.",
                        file=sys.stderr,
                    )
                    return 2

    # ADR 0143: the console defaults ON for LOCAL loopback binds — the local-operator convenience. When
    # the instance is EXPOSED off-box it stays OPT-IN: an off-box browser console is a stricter surface
    # that needs TLS + an explicit public origin, so it must be requested deliberately. "Exposed" here is
    # a non-loopback host, a declared TLS-terminating proxy (tls_terminated_upstream), or a set
    # public_origin — every case that would otherwise enter the /ui exposure ladder below. A DEFAULT-on
    # (not explicitly requested) console on an exposed bind therefore AUTO-DEGRADES to JSON-only here —
    # default-on must not turn a previously-working exposed JSON serve into a start failure — rather than
    # tripping those refusals. An EXPLICIT [security].serve_web_console=true is left ON and still hits the
    # ladder (unchanged). Flipped in place so the JSON-only decision threads through the gates below +
    # create_managed_app (mirrors the package-absent soft-degrade above and the existing in-place flips).
    # A set trusted_proxies counts too (BACKLOG #2218): on a loopback bind it declares a proxy in front
    # (settings accept it only with a terminator or an operator certificate, #2055), so the browser is
    # off-box. It trips none of the /ui refusals below, so the reason to degrade there is the one
    # above: an off-box console must be asked for by name. The bind-and-proxy half is
    # `instance_exposed`, defined once above and shared with ui_exposed below (vault BACKLOG #2251).
    console_offbox = instance_exposed
    console_exposed = console_offbox or bool(settings.api.public_origin)
    if (
        settings.api.serve_ui
        and not settings.security.serve_web_console_explicit
        and console_exposed
    ):
        print(
            "warning: the web console is on by default (ADR 0143) for LOCAL loopback binds only; this "
            "instance is exposed off-box (a non-loopback host, a declared TLS-terminating proxy, "
            "[api].trusted_proxies, or [security].web_console_public_address is set), so the console "
            "is NOT served. To serve the console off-box set [security].serve_web_console=true with "
            "an operator certificate (off loopback: "
            f"{off_loopback_certificate_remedy()}) or a proxy in front of a loopback "
            "engine, + [security].web_console_public_address (see docs/SECURITY.md, Off-loopback "
            "browser console, and docs/security/OFF-LOOPBACK-DEPLOYMENT.md).",
            file=sys.stderr,
        )
        settings.api.serve_ui = False

    # The browser ops dashboard ([api].serve_ui, ADR 0065) is a STRICTER surface than the JSON API: it
    # puts an HttpOnly session cookie and PHI-rendering HTML on the wire. An off-loopback /ui bind
    # therefore REQUIRES exposure_protected, which off loopback means an operator tls_cert_file: the
    # plaintext-hop arm above already refused a terminator with no certificate (BACKLOG #4636). It is
    # refused even under --allow-insecure-bind (that dev override covers only the JSON API served on
    # the self-signed placeholder, never the browser surface; BACKLOG #1672). The loopback default
    # never trips this. The hop here is NOT cleartext: the non-loopback gate above has already
    # refused every arm but the warn path, so this fires only with no operator certificate and no
    # declared proxy, where the engine would serve https on the minted placeholder (ADR 0172). The
    # message says that, rather than "without TLS" (BACKLOG #1672).
    # The local-only remediation names [security].listen_address, NOT local_access_only=true (BACKLOG
    # #1361). This gate is reachable TWO ways, and each remediation is verified by a test:
    #  1. BY CONFIG: [security].local_access_only=false with a non-loopback listen_address. The loader
    #     REFUSES local_access_only=true beside a non-loopback listen_address, so an operator who only
    #     set listen_address never gets here, and adding local_access_only=true to the config that
    #     tripped this dies at load with that contradiction refusal. Moving listen_address to loopback
    #     does work, and is verified by
    #     tests/test_cli.py::test_serve_ui_offloopback_refusal_prescribes_a_config_that_loads, which
    #     drives the prescribed config back through the real loader rather than reading the message.
    #  2. BY FLAG: `serve --host <non-loopback>`. load_settings merges the CLI AFTER _desugar_security,
    #     so a file that sets NEITHER key reaches this gate. The settings object does read
    #     local_access_only=false with that host by the time it gets here, but only because
    #     _reconcile_effective_bind (BACKLOG #1852) folded the effective bind back into the [security]
    #     view -- that is not what the operator wrote. Applying the prescribed edit on this route
    #     (local_access_only=false, listen_address="127.0.0.1", with --host 0.0.0.0 still on the
    #     command line) leaves this refusal firing, rc 2, because the flag still wins. Measured
    #     2026-09-21. The fix on this route is to drop or change the flag. The message names it
    #     through loopback_levers, which on this route reads "serve --host, which overrides
    #     [security].listen_address".
    #     tests/test_cli.py::test_serve_ui_offloopback_refusal_names_the_host_flag drives this route
    #     and the remedy back through serve.
    # The certificate remedy is off_loopback_certificate_remedy, which names the revocation
    # attestation: off loopback a certificate bind meets the API revocation gate above. The loopback
    # remedy is for local access; a same-machine proxy in front of it owes what docs/SECURITY.md,
    # Plaintext proxy hop, lists, and the message points there rather than restating it.
    if (
        settings.api.serve_ui
        and not settings.api.is_loopback
        and not settings.api.exposure_protected
    ):
        print(
            "error: refusing to serve the browser ops dashboard ([security].serve_web_console) on "
            f"non-loopback host {settings.api.host!r} without an operator certificate. The only "
            "certificate available is the engine's "
            "generated self-signed placeholder, which no trust store vouches for, and off loopback "
            "the /ui surface requires an operator certificate; --allow-insecure-bind does not cover "
            "it, and neither does [security].require_encryption_for_remote=false. Either bind the "
            f"engine to loopback ({loopback_levers}) for local access, or "
            f"{off_loopback_certificate_remedy()}, or set [security].serve_web_console = false "
            "to serve the JSON API alone. A reverse proxy on this machine in front of a "
            "loopback engine owes what docs/SECURITY.md, Plaintext proxy hop, lists; "
            "docs/SECURITY.md, API revocation gate, says what the attestation means.",
            file=sys.stderr,
        )
        return 2

    # --- L5b off-loopback browser-exposure ladder (ADR 0068 §8) — EXTENDS the gates above, never
    # weakens them. Ordered refusals first, then warnings, then advisories.
    if settings.api.serve_ui and settings.api.tls_terminated_upstream:  # noqa: SIM102
        if not settings.api.public_origin:
            # Deliberate behavior change (owner-confirmed, ADR 0068 §7): with a
            # DECLARED reverse proxy the request Host header is client-forwardable — without the
            # exact origin, the /ui same-origin CSRF check degrades to Host comparison and the
            # WebAuthn rp_id would have anchored to attacker-influenceable input.
            # Names the OPERATOR-FACING key (BACKLOG #1026), for the same reason as the ASVS 12.1.1
            # refusal further down: ADR 0118 relocated `[api].public_origin` to
            # `[security].web_console_public_address` and REJECTS the old spelling as file or env
            # input, so an instruction to set it fails at load.
            print(
                "error: serving the web console behind a declared TLS terminator requires an "
                'external origin (e.g. "https://mefor.example.org") — behind a declared '
                "reverse proxy the Host header is client-forwardable, so the browser console's "
                "same-origin CSRF check and the WebAuthn passkey origin binding need the exact "
                "external origin. Set [security].web_console_public_address to the origin the "
                "browser uses. See docs/security/OFF-LOOPBACK-DEPLOYMENT.md (ADR 0068).",
                file=sys.stderr,
            )
            return 2
    if (
        settings.api.serve_ui
        and settings.api.public_origin
        and settings.api.public_origin.startswith("http://")
        and (settings.api.tls_terminated_upstream or settings.api.tls_enabled)
    ):
        # An http:// public origin contradicts a declared TLS posture in EITHER termination mode
        # (settings deliberately admit http:// public_origin for the loopback dev flow only).
        print(
            "error: [security].web_console_public_address is http:// while a TLS posture is declared "
            "([api].tls_terminated_upstream or [api].tls_cert_file) — the browser console would "
            "bind its origin checks and WebAuthn passkeys to a cleartext origin. Use the https:// "
            "external origin. See docs/security/OFF-LOOPBACK-DEPLOYMENT.md (ADR 0068).",
            file=sys.stderr,
        )
        return 2
    if settings.api.serve_ui and settings.api.public_origin and not settings.api.exposure_protected:
        # The undeclared-proxy heuristic (ADR 0068 §8): a set public_origin on an unprotected
        # instance is a strong signal of intended off-box exposure through an undeclared proxy.
        # The session cookie still carries Secure here: the engine serves https on its minted
        # placeholder (ADR 0172), and settings refuse trusted_proxies on this posture (BACKLOG
        # #2055), so no forwarded scheme can turn Secure off. HSTS stays suppressed, because
        # header_floor.served_chain_is_self_signed keeps it off the placeholder. (A truly
        # signal-less undeclared proxy is undetectable in-engine — runbook-only.)
        print(
            "warning: [security].web_console_public_address is set but the proxy posture is undeclared "
            "(no [api].tls_cert_file, and no [api].tls_terminated_upstream + trusted_proxies) — "
            "the engine serves the /ui over its self-signed placeholder certificate, so the "
            "session cookie carries Secure but HSTS is suppressed until an operator certificate "
            "or a declared proxy posture is set. See docs/security/OFF-LOOPBACK-DEPLOYMENT.md.",
            file=sys.stderr,
        )
    if settings.api.serve_ui and not settings.api.is_loopback and not settings.api.public_origin:
        # In-process-TLS off-loopback with no public_origin (survives the refusals above): the
        # CSRF check and WebAuthn RP derive from the request URL — legitimate (the browser
        # connects DIRECTLY to the engine), but origin-stability is on the operator, and WebAuthn
        # ceremonies fail closed until public_origin is set (ADR 0068 §7; owner kept warn-not-refuse).
        # With trusted_proxies also set the browser does NOT connect directly, and the console's Host
        # fallback still trusts the forwarded Host here: BACKLOG #2217 closed only the loopback case,
        # because through ENGINE_UI_SEAM the console cannot tell this bind from a direct one.
        print(
            "warning: [security].serve_web_console is bound off-loopback without "
            "[security].web_console_public_address — the /ui origin checks use the request Host and "
            "WebAuthn passkeys are unavailable (fail-closed) until it is set. See "
            "docs/security/OFF-LOOPBACK-DEPLOYMENT.md.",
            file=sys.stderr,
        )
    if (
        settings.api.serve_ui
        and settings.api.is_loopback
        and settings.api.trusted_proxies
        and not settings.api.public_origin
    ):
        # BACKLOG #2116, #2217: a loopback bind behind a proxy that re-encrypts to an operator
        # certificate. A declared terminator is refused above; this posture declares none, so it only
        # warns. The Host the proxy forwards is client-controllable, so everything that would have
        # trusted it fails closed (ApiSettings.webauthn_rp_from_request): passkeys, and the /ui origin
        # fallback, which then matches no Origin. Modern browsers still pass the POST check on
        # Sec-Fetch-Site; the WebSocket feed needs the Origin match, so pages fall back to polling.
        print(
            "warning: [api].trusted_proxies is set without [security].web_console_public_address "
            "— the /ui origin checks will not trust the Host the proxy forwards, so WebAuthn "
            "passkeys are unavailable (fail-closed), the console's WebSocket feed is refused (pages "
            "fall back to polling), and browsers that send no Sec-Fetch-Site cannot submit forms, "
            "until it is set. See docs/SECURITY.md (WebAuthn passkeys).",
            file=sys.stderr,
        )
    # Only the two advisories below read this: instance_exposed plus the serve_ui term. At least the
    # MFA-at-exposure, dual-control and ADR 0152 arms read instance_exposed alone, since serve_ui is
    # rewritten in place above (BACKLOG #326, #2218, vault BACKLOG #2251).
    ui_exposed = settings.api.serve_ui and console_offbox
    if ui_exposed:
        # The ASVS 8.4.2 managed-admin-host / reverse-proxy-mTLS posture is deployment-delegated
        # BY DESIGN (ADR 0068 §10) — point the operator at the reference configs + runbook.
        print(
            "info: the browser ops console is exposed off-box — review the managed-admin-host / "
            "reverse-proxy-mTLS guidance in docs/security/OFF-LOOPBACK-DEPLOYMENT.md (ASVS 8.4.2).",
            file=sys.stderr,
        )
        if not settings.auth.admin_new_ip_step_up:
            # Fires only when an operator has turned the signal OFF: it defaults on since BACKLOG
            # #288 (owner ruling 2026-09-26), and off is also a named loosening in
            # security_loosenings(). This line stays because it is the exposure-specific reminder.
            #
            # BACKLOG #1153: an earlier comment here claimed an "ASVS 8.1.3/8.1.4/8.2.4 N/A
            # keystone". 8.2.4 is graded PARTIAL, not not-applicable, and a grade is the
            # scorecard's to state, not this file's. Mirrors the require_mfa advisory pattern.
            print(
                "warning: the browser console is exposed on a PHI instance with "
                "[auth].admin_new_ip_step_up off — enabling it (the default) forces a step-up when "
                "an admin session appears from a new client address.",
                file=sys.stderr,
            )

    # BACKLOG #1118: REPORT THE BROWSER-HARDENING OPT-OUT AT START. The #192 hardening defaults ON and
    # the env below reverts it, and until this arm the reversion was reported NOWHERE — the predicate
    # was read only from `_auth.py` and `_security.py`, both per-request, so an operator who set it (or
    # inherited it from a service environment) got a quietly weaker console with no signal at all.
    #
    # WHY IT MATTERS MORE SINCE ADR 0172, not less: the engine now always serves TLS, so `effective_https`
    # holds on the shipped default and both cookies resolve to their `__Host-` twins. This env is
    # therefore the ONLY remaining way a default deployment loses the browser-enforced host binding.
    # Before 0172 a cleartext bind lost it too, which made this one signal among several; now it is the
    # signal.
    #
    # A WARNING IS NOT A CONTROL, and this arm is deliberately not offered as one (owner ruling
    # 2026-08-17: a warning earns nothing by itself). It reports an operator's explicit choice; it does
    # not gate, refuse, or re-enable anything. Imported from the console package root rather than its
    # private `_auth` module, and reached only when serve_ui survived the find_spec gate above, so the
    # wheel is PRESENT by construction. Present is not importable (BACKLOG #1907): an older console
    # lacks these names, or its own import chain fails against this engine. This is the FIRST import
    # of the console on the serve path, after the provenance gate above and before create_app's
    # assert_engine_seam. Uncaught, a failure here would reach main()'s last-resort catch (BACKLOG
    # #1863): exit 1 and one generic redacted log line that never names the console or the seam.
    # Refuse here instead, exit 2, naming the seam and the installed version. The exception text is
    # rendered through safe_exc, as that catch would render it. A console that imports cleanly but
    # speaks another seam still fails at create_app's assert_engine_seam; that path is unchanged.
    if settings.api.serve_ui:
        try:
            from messagefoundry_webconsole import (
                BROWSER_HARDENING_OPT_OUT_ENV,
                browser_hardening_enabled,
            )
        except ImportError as exc:
            from messagefoundry.api._webconsole_import import console_import_failure

            print(
                f"error: refusing to mount the web console: {console_import_failure(exc)}",
                file=sys.stderr,
            )
            return 2

        if not browser_hardening_enabled():
            print(
                f"warning: {BROWSER_HARDENING_OPT_OUT_ENV} is set — the /ui browser hardening is OFF "
                "for this run. The session and OIDC flow cookies lose the browser-enforced '__Host-' "
                "host binding and fall back to '__Secure-mf_session' / '__Secure-mf_oidc_flow', and "
                "the per-response nonce CSP, COOP and CSP reporting are not emitted. Transport "
                "security is NOT downgraded: Secure is still set over https, which is what keeps the "
                "'__Secure-' prefix writable. Unset this variable to restore the secure-by-default "
                "posture.",
                file=sys.stderr,
            )

    # THE SINGLE DEFINITION OF "this instance is exposed" (BACKLOG #326) is derived above, just after
    # the settings load, from three fields no earlier arm reassigns: `is_loopback`, `trusted_proxies`
    # and `tls_terminated_upstream` (through `host_is_browser_origin`, vault BACKLOG #2251) are read
    # straight off the loaded config and are never mutated in place, unlike `serve_ui`.
    #
    # WHY IT CANNOT READ `settings.api.serve_ui`: that field is flipped to False IN PLACE twice above —
    # the ADR 0143 soft-degrade when the console wheel is absent, and the ADR 0143 auto-degrade when a
    # default-on console meets an exposed bind. By this line it answers "is /ui mounted?", a PRESENTATION
    # fact, not "is the admin interface reachable from the network?", the EXPOSURE fact these gates need.
    # Keying an exposure gate on it let one boot call the same instance exposed for ASVS 11.7.1 (the
    # ADR 0152 arm below, which already used this predicate) and NOT exposed for ASVS 6.3.3 (the MFA arm
    # here) — so the refusal was unreachable on the runbook's RECOMMENDED loopback-behind-proxy topology.
    # The admin surface that authenticates with a single factor is the JSON API, which is served whether
    # or not the browser console is.
    #
    # Deliberately NARROW: a set `public_origin` with no declared proxy is NOT exposure here. Widening
    # it that far would convert a heuristic into a hard refusal, and the signal is genuinely weaker —
    # nothing has been declared, so the engine is guessing. The residual that leaves is warned about
    # EXPLICITLY, by the arm below the MFA gate. It must not lean on the ADR 0068 §8 undeclared-proxy
    # warning at the top of this ladder: that one is about the /ui cookie and HSTS, it says nothing
    # about admin factors, and it is gated on `serve_ui`, which the ADR 0143 auto-degrade has already
    # cleared for exactly this input — a DEFAULT-on console plus a set `public_origin` — so on the
    # commonest shape of this posture it does not print at all. Citing it as the compensating control
    # would have rested that control on a premise measurement contradicts.

    # MFA-at-exposure posture (sec-mfa-on; WP-14, ASVS 6.3.3): an exposed instance serving local
    # accounts puts admin authentication on the network, where a single password factor is far weaker.
    # [security].require_mfa adds an engine second factor (TOTP or a passkey) for every account
    # that [security].require_mfa_scope covers: every account under the default, not the
    # Administrator role alone (AuthSettings.require_mfa_scope explains each value). Under
    # `administrators` a directory session that proved no factor still stays MFA-pending
    # (AuthService.mfa_satisfied). With it off, every account that has not enrolled a factor is
    # single-factor over the wire. Since BACKLOG #187 require_mfa DEFAULTS ON (even on loopback),
    # so this gate no longer catches the common "forgot to enable it" case — it now fires
    # only when an operator has EXPLICITLY opted out ([security].require_mfa=false) AND exposed the admin
    # interface. That explicit opt-out at exposure is exactly the posture to refuse/warn on. As at
    # the open-egress gate, the split is [security].enforcement, NOT the production tier: under
    # enforce it REFUSES unless [security].allow_single_factor_admin_when_exposed=true, which
    # downgrades it to an audited warning, and under enforcement = warn it warns. No instance stays
    # quiet: the gate reads no synthetic condition. Reached only for an otherwise-permitted exposed
    # bind (the TLS gate above ran first); the loopback default (now
    # require_mfa on) never trips it. Since BACKLOG #1144 require_mfa gates DIRECTORY accounts too — a
    # ticket asserts no factor strength the engine can read, so the engine asks for its own factor —
    # which makes leaving it on correct on an AD-only deployment rather than merely harmless there.
    #
    # L5b review fix (ADR 0068 §8), corrected by BACKLOG #326: the gate keys on the same EXPOSURE signal
    # as the ladder above, not the bind host alone — the runbook's RECOMMENDED topology (loopback bind
    # BEHIND a declared proxy) puts the admin interface on the network exactly as an off-loopback bind
    # does, so an enforcing instance behind a declared proxy with require_mfa off is refused
    # identically (extend-never-weaken). It reads `instance_exposed`, NOT the mutated console flag: the
    # single-factor sign-in surface is the JSON API, so whether /ui happens to be mounted is irrelevant.
    admin_exposed = instance_exposed
    # Empty unless this config has the OIDC claim exception, so an AUDIT line never names one that
    # does not exist here (messagefoundry.config.settings.oidc_second_factor_claim_exception says
    # why). OIDC needs AD on, so the refusal's directory-deployment clause has the exception too;
    # it points back at the sentence that names it rather than printing it twice.
    oidc_exception = oidc_second_factor_claim_exception(settings.auth)
    directory_exception = ", with the OIDC exception above" if oidc_exception else ""
    # Named once for the MFA and dual-control arms below, and read only when admin_exposed.
    exposure_desc = _exposure_description(settings, exposed=instance_exposed)
    if admin_exposed and not settings.auth.require_mfa:
        if enforcing and not settings.security.allow_single_factor_admin_when_exposed:
            print(
                f"error: {exposure_desc} on a {'production ' if production else ''}PHI "
                f"instance ({env_name!r}) with [security].require_mfa off; refusing to start — every "
                "account with no second factor enrolled, Administrators included, would "
                f"authenticate with a single factor over the network{oidc_exception}. "
                "Enable native TOTP MFA with [security].require_mfa=true (WP-14) before exposing the "
                "API (on a directory deployment it binds directory principals too: each enrolls an "
                f"engine factor{directory_exception}); or set "
                "[security].allow_single_factor_admin_when_exposed=true to deliberately permit "
                "single-factor sign-in at exposure (audited).",
                file=sys.stderr,
            )
            return 2
        if enforcing:
            # ADR 0140: single-factor sign-in at exposure under strict enforcement was explicitly
            # acknowledged — emit a loud WARNING-level AUDIT line, then fall through to the shared
            # warn posture (permitted-but-audited, never silent).
            logging.getLogger(__name__).warning(
                "AUDIT: %s on a %sPHI instance (environment %r) with [security].require_mfa "
                "off, permitted because [security].allow_single_factor_admin_when_exposed=true — every "
                "account with no second factor enrolled is single-factor over the network%s.",
                exposure_desc,
                "production " if production else "",
                env_name,
                oidc_exception,
            )
        print(
            f"warning: {exposure_desc} in a PHI-carrying "
            f"environment ({env_name!r}) with [security].require_mfa off — every account with no "
            f"second factor enrolled is single-factor over the network{oidc_exception}. Enable "
            "[security].require_mfa=true (WP-14 native TOTP) before exposure.",
            file=sys.stderr,
        )

    # --- the UNDECLARED-proxy residual of the gate above, made visible (BACKLOG #326) ---------------
    # `instance_exposed` is deliberately narrow, so a set `public_origin` on a loopback bind with no
    # declared terminator and no trusted_proxies does not refuse (either one now counts, vault
    # BACKLOG #2251, so this arm fires only where no proxy is named at all). That is the right call —
    # nothing was declared, so the engine is inferring — but it must not be SILENT, and until this arm
    # existed it was: the only other thing that could have spoken is the ADR 0068 §8 undeclared-proxy
    # warning above, which is scoped to the /ui cookie and HSTS and is suppressed outright when the
    # ADR 0143 auto-degrade clears `serve_ui` (which that same `public_origin` triggers). So the
    # documented compensating control did not exist on the commonest shape of this posture. WARN,
    # never refuse: the ruling that tightened the gate above was about a DECLARED proxy, and promoting
    # an inference to a refusal is a different decision. Scoped as tightly as the refusal is: only
    # where require_mfa was EXPLICITLY opted out. It reads no PHI or data-class condition, because
    # every instance is a PHI instance.
    if not instance_exposed and settings.api.public_origin and not settings.auth.require_mfa:
        print(
            "warning: [security].web_console_public_address is set with no declared TLS terminator "
            "and no [api].trusted_proxies on a PHI instance "
            f"({env_name!r}) with [security].require_mfa off — if that origin is served by an "
            "UNDECLARED reverse proxy, every account with no second factor enrolled is single-factor "
            f"over the network{oidc_exception}, and "
            "the MFA-at-exposure refusal cannot see it (an undeclared proxy is not, and cannot be, an "
            "exposure signal the engine can verify). Set [security].require_mfa=true. If a proxy "
            "does serve that origin, also declare it by naming the proxy in [api].trusted_proxies, "
            "with [api].tls_terminated_upstream=true if it terminates TLS or an operator "
            "[api].tls_cert_file if it re-encrypts to the engine. A declared proxy counts as "
            "exposed, so with require_mfa still off the MFA-at-exposure gate then applies, and a "
            "declared terminator has start requirements of its own (docs/CONFIGURATION.md).",
            file=sys.stderr,
        )

    # --- #189 dual-control-at-exposure posture (ASVS 2.3.5) -----------------------------------------
    # High-value runtime actions (dead-letter replay, connection purge) complete on a SINGLE caller's
    # authority unless [approvals].enabled turns on maker-checker (a distinct second user holding
    # approvals:approve releases the request). On an off-box admin surface that concentration is the
    # weakest link: one compromised/coerced admin session can replay full-PHI dead-letters or purge a
    # connection with no second sign-off. Key on the SAME exposure signal as the MFA gate above
    # (admin_exposed = instance_exposed = off-loopback bind, a declared TLS-terminating proxy, or a set
    # trusted_proxies, vault BACKLOG #2251), so a plain loopback default is byte-identical
    # (admin_exposed is False → this never trips, BACKLOG #326 preserved that property deliberately).
    # It used to stay quiet on an instance declared synthetic; that declaration is retired
    # (BACKLOG #1279).
    # This is WARN-ONLY by design (the reviewed default): dual-control is
    # off-by-default precisely so a genuine single-operator hospital deployment is never wedged, so
    # refusing to start on its absence would break a supported topology.
    #
    # OWNER FORK (TODO, ADR/PR body): whether a PRODUCTION PHI exposed instance should REFUSE (mirror
    # the sec-mfa-on / retention / notifications prod-refuse ladder above, returning 2) instead of
    # warning is an owner decision — kept WARN-only here until adjudicated; flip by adding the
    # `if production: ... return 2` arm and an audited [approvals].allow_single_control override.
    #
    # Dual control on with a narrowed or empty [approvals].operations leaves the same actions on one
    # caller's authority, so it gets the advisory too (vault BACKLOG #3474). The narrowing and its
    # wording are `_approvals_loosenings`', the one reader of that list against its default, so this
    # arm does not compare the list itself. The off case's text still names the shipped pair. Still WARN-only: the arm's body holds no return.
    # The serve-time loosenings warning above prints the same risk text; this is the exposure
    # reminder beside it, as the MFA arm's is.
    held_gap = (
        next(
            (
                risk
                for switch, risk in _approvals_loosenings(settings.approvals)
                if switch == "approvals.operations"
            ),
            None,
        )
        if admin_exposed
        else None
    )
    if admin_exposed and (not settings.approvals.enabled or held_gap is not None):
        if not settings.approvals.enabled:
            gap = (
                "[approvals].enabled off — high-value actions (dead_letter_replay, "
                "connection_purge) each complete on a single caller's authority with no second "
                "sign-off (ASVS 2.3.5). Enable dual-control with [approvals].enabled=true"
            )
        else:
            gap = (
                f"[approvals].operations narrowed: {held_gap} (ASVS 2.3.5). Hold the default "
                "operations in [approvals].operations"
            )
        print(
            f"warning: {exposure_desc} in a PHI-carrying environment ({env_name!r}) with {gap} so "
            "a distinct approver (approvals:approve) must release them before exposure.",
            file=sys.stderr,
        )

    # --- startup TLS-floor probe of the declared front door (ASVS 12.1.1) ---------------------------
    # ORDER MATTERS: this sits AFTER the config-only exposure refusals (/ui exposure,
    # MFA-at-exposure) deliberately. It is the only gate that makes NETWORK CALLS, and pre-empting
    # a config refusal with three handshake round-trips means an operator fixes the TLS floor,
    # restarts, and only then learns MFA was off — two trips for one boot. Cheap refusals first.
    #
    # Every section in this ladder carries a banner, and a new one should too. The banners once kept
    # a test honest: test_startup_dual_control_arm_is_documented_as_warn_only sliced the #189
    # approvals arm out of this file as TEXT, and with no banner here the slice ran into this block
    # and blamed THIS refusal on that arm. The guard now reads the arm as an AST `if` node and checks
    # only its own body for a return, a raise or an exit call, so no code after the arm can be
    # blamed on it (BACKLOG #1818).
    #
    # `proxy_tls_min_version` is an attestation: the operator types "1.2" and nothing checks it.
    # Making an unverified declaration mandatory does not close the requirement, so the gate above
    # is not the cell — this is. The probe dials `public_origin` and offers TLS 1.0 and 1.1; a
    # SUCCESSFUL handshake is the failure, because it proves the front door accepts a protocol
    # NIST SP 800-52r2 withdrew. It then asks what a default-capability client actually negotiates,
    # which measures the proxy's PREFERENCE rather than merely its support.
    #
    # This is also what retires the loopback carve-out above. That arm warns because "the engine
    # cannot distinguish loopback-behind-a-declared-proxy from loopback-and-genuinely-unexposed
    # beyond the declaration itself" — true of a declaration, false of a measurement. A reachable
    # front door that speaks TLS 1.0 is a fact, on loopback or not.
    #
    # REQUIRE `public_origin` IN THIS POSTURE, REGARDLESS OF `serve_ui` (BACKLOG #1026, owner-ruled
    # 2026-08-14). There IS a refusal for an unset `public_origin`, and it is gated on the console:
    # `if settings.api.serve_ui and settings.api.tls_terminated_upstream`. With `serve_ui` false
    # nothing required it, so a PHI instance behind a declared terminator under `enforce` could start
    # with it unset and the probe below simply never ran -- with nothing reporting the skip.
    #
    # That is the failure this same block already refuses twice, one level down. It returns 2 when the
    # probe's MECHANISM is missing, because "a check that degrades to a no-op when its mechanism
    # disappears reports success forever afterwards", and it refuses on unreachable because "a gate
    # that is trivially defeated is not a gate". Leaving `public_origin` unset WAS trivially defeating
    # this gate, and the outcome WAS a check that reports success forever. The principle was stated
    # twice here and violated one level up.
    #
    # This refuses a posture that starts today. Per CLAUDE.md section 0 there are zero deployments, so
    # that costs nothing now and will never be cheaper to add -- and the owner was told the cost
    # rather than it being hidden. It is NOT the reason the answer is (a): the reason is that this is
    # the only end where the control measures its own posture instead of measuring whether someone
    # happened to configure an unrelated console setting.
    if settings.api.browser_tls_ends_at_proxy and enforcing and not settings.api.public_origin:
        # THE REMEDIATION NAMES THE KEY THE LOADER ACCEPTS, NOT THE FIELD THIS CODE READS
        # (BACKLOG #1026). `[api].public_origin` is the INTERNAL field; ADR 0118 relocated the
        # operator-facing key to `[security].web_console_public_address` and REJECTS the old
        # spelling as file or env input (`_RELOCATED_TO_SECURITY` in config/settings.py). So the
        # refusal this block shipped with handed an operator a remediation that fails at load: do
        # what it says and the next start dies on "unrecognized config key(s)".
        #
        # A hard refusal that names an unusable fix is worse than one that names none -- it costs a
        # restart cycle to discover, and it reads as authoritative because it is coming from the
        # gate itself. tests/test_api_tls.py pins the remediation string AGAINST the relocation map
        # so the two cannot drift apart again.
        print(
            f"error: refusing to serve on a PHI instance ({env_name!r}) behind a reverse proxy "
            "([api].tls_terminated_upstream or [api].trusted_proxies) under `enforce` without an "
            "external origin — the ASVS 12.1.1 TLS-floor "
            "probe dials that origin, so leaving it unset silently disables the check rather than "
            "failing it. Set [security].web_console_public_address to the origin the browser uses "
            '(e.g. "https://mefor.example.org"). See docs/security/OFF-LOOPBACK-DEPLOYMENT.md.',
            file=sys.stderr,
        )
        return 2

    # Scope is the posture the requirement is about: a reverse proxy ending the browser's TLS (a
    # declared terminator, or since vault BACKLOG #3538 a re-encrypting proxy in `trusted_proxies`),
    # PHI, and `enforce`. Every other posture never reaches here and is byte-identical.
    #
    # `public_origin` appears as a fourth condition and is NOT a fourth scope narrowing: the refusal
    # directly above guarantees it is set for exactly this posture, so the two agree by construction
    # rather than by coincidence. It is kept as a belt-and-braces and as the type narrowing the probe
    # call needs. Before #1026 this comment named three conditions while the gate had four, and the
    # undocumented fourth was the whole defect -- a reader concluded the probe runs whenever a PHI
    # instance sits behind a declared terminator under `enforce`, and it did not.
    #
    # THE RE-ENCRYPTING PROXY IS PROBED TOO (vault BACKLOG #3538). `instance_exposed` also counts a
    # set `trusted_proxies` with no declared terminator (vault BACKLOG #2251): a proxy that
    # re-encrypts to an operator certificate. This gate read `tls_terminated_upstream` alone until
    # #3538, so that shape was never probed and could leave `public_origin` unset. Vault BACKLOG #3102
    # item 9 raised it. The batch 253 Manager decided, under the driver rule, that the probe covers it
    # (#3475 question 1); that is a Manager decision, not an owner ruling on the substance. Two facts:
    #  1. On the hop the engine serves there, its own listener enforces the floor: api/tls.py sets
    #     `minimum_version` from `[api].tls_min_version`. That hop is proxy-to-engine, not the
    #     browser's, so it is no reason to skip the probe.
    #  2. The browser's hop ends at the proxy, as it does behind a terminator. At least two gates now
    #     ask for `proxy_tls_min_version`: the terminator gate and the `trusted_proxies` arm beside it.
    # The cost is the terminator case's: a start refusal for an unset origin on this shape, and a
    # start that depends on the proxy being reachable. There are no running sites to pay it (CLAUDE.md
    # section 0), and that is not the reason for the decision either. One limit is this shape's own:
    # nothing in it says browsers come through the listed proxy. Where they reach the engine directly,
    # the origin is the engine's, and the probe dials it before uvicorn listens, so the start refuses.
    if settings.api.browser_tls_ends_at_proxy and enforcing and settings.api.public_origin:
        from messagefoundry.config.tls_probe import TlsProbeUnavailable, probe_tls_floor

        try:
            probe = probe_tls_floor(settings.api.public_origin)
        except TlsProbeUnavailable as exc:
            # NOT a skip. See tls_probe's module docstring: a check that degrades to a no-op when
            # its mechanism disappears reports success forever afterwards.
            print(f"error: the ASVS 12.1.1 TLS-floor probe cannot run: {exc}", file=sys.stderr)
            return 2
        if not probe.ok:
            # Unreachable refuses too, and the reason is start-ordering: if "unreachable" merely
            # warned, an operator could always bring the engine up before the proxy and the check
            # would never run — a gate that is trivially defeated is not a gate. The cost is real
            # and is stated in the message rather than left for an assessor to find.
            print(
                f"error: refusing to serve on a PHI instance ({env_name!r}) behind a reverse "
                f"proxy whose TLS floor does not verify — {probe.describe()}. "
                "The browser hop is the operator's proxy, so the engine measures it at startup "
                "rather than trusting [api].proxy_tls_min_version (ASVS 12.1.1). Required: the "
                "front door must refuse TLS 1.0 and 1.1 and negotiate TLS 1.3 with a "
                "default-capability client. NOTE: this makes startup depend on the proxy being "
                "reachable — deliberate, because warning on unreachable is defeated by start "
                "ordering. See docs/security/OFF-LOOPBACK-DEPLOYMENT.md.",
                file=sys.stderr,
            )
            return 2
        print(
            f"info: TLS-floor probe passed — {probe.describe()} (ASVS 12.1.1).",
            file=sys.stderr,
        )

    # --- #186(a) secure-by-default data retention (ASVS 14.2.4) --------------------------------------
    # The classified PHI retention tiers that can read as unbounded. Each unset auto-bounded window
    # takes its default bound here; an explicit 0 on one refuses under enforce and warns under
    # enforcement = warn; a warn-only tier needs a window or its own acknowledgement (BACKLOG
    # #1967). It does not reach a tier the classification leaves out, such as one PHI.md section 2
    # marks as an honest gap. The decision, its order and its wording are in
    # evaluate_retention_gate, which `messagefoundry check` calls too (vault BACKLOG #2280), so the
    # two commands share one text.
    # Placed after the exposure gates so an exposed instance's cleartext/MFA refusals surface
    # first.
    # The gate sets the defaulted windows on `settings` in place. settings.retention is the same
    # object later passed to create_managed_app, so the default threads through to the
    # RetentionRunner.
    from messagefoundry.config.retention_classification import evaluate_retention_gate

    retention_gate = evaluate_retention_gate(
        settings, enforcing=enforcing, production=production, env_name=env_name
    )
    for gate_line in retention_gate.lines:
        if gate_line.audit:
            logging.getLogger(__name__).warning("%s", gate_line.text)
        else:
            print(gate_line.text, file=sys.stderr)
    if retention_gate.refusal is not None:
        print(f"error: {retention_gate.refusal}", file=sys.stderr)
        return 2

    # Vault BACKLOG #2368: a connection may override either body window, and its own 0 keeps that
    # connection's bodies forever. Those overrides are in the graph, which this function does not
    # load, so the gate above cannot see them. A registry guard judges them, at least at the first
    # load and on every reload. What it refuses and audits, and how that differs from the gate
    # above, is stated once, on make_retention_override_guard.
    from messagefoundry.config.retention_classification import make_retention_override_guard

    retention_override_guard = make_retention_override_guard(
        acknowledged=settings.retention.allow_unbounded_phi,
        enforcing=enforcing,
        env_name=env_name,
        log=_credlog,
    )

    # --- #290 slice 1: low-disk storage floor (ASVS 15.2.2) --------------------------------------
    # Default-ON for SQLite at 1024 MiB free (owner ruling 2026-09-27). Refuses under BOTH
    # [security].enforcement dials: it is an availability floor rather than a security posture, and
    # the explicit opt-out is [retention].min_free_disk_mb = 0. A failed probe WARNS and starts,
    # because an unmeasured disk is not a low one. Server backends are out of scope by the same
    # ruling: their disk is the database server's, not ours to stat. Placed beside the retention
    # gate it belongs with. It reads the disk only, so it can never drop or NAK a message.
    _floor_mb = settings.retention.min_free_disk_mb
    if _floor_mb > 0 and settings.store.backend is not StoreBackend.SQLITE:
        logging.getLogger(__name__).info(
            "[retention].min_free_disk_mb=%d does not apply to the %s store (its disk belongs to the "
            "database server); the low-disk floor is skipped.",
            _floor_mb,
            settings.store.backend.value,
        )
    elif _floor_mb > 0:
        from messagefoundry.pipeline.retention import read_disk_floor

        _floor = read_disk_floor(settings.store.path, _floor_mb)
        if _floor is not None and _floor.free_bytes is None:
            print(
                f"warning: could not measure free space for the SQLite store's volume "
                f"({_floor.probed}); the [retention].min_free_disk_mb low-disk floor was not checked.",
                file=sys.stderr,
            )
        elif _floor is not None and _floor.below:
            print(
                f"error: only {_floor.free_mib} MiB is free on the volume holding the SQLite store "
                f"({_floor.probed}), below the [retention].min_free_disk_mb floor of "
                f"{_floor.floor_mib} MiB; refusing to start. A full disk fails every write, and "
                "received messages could no longer be stored. Free disk space or move the store to a "
                "larger volume. To start anyway, lower [retention].min_free_disk_mb, or set it to 0 "
                "to turn the floor off.",
                file=sys.stderr,
            )
            return 2

    # --- #290 slice 3: the first [inbound]-keyed rung -- INFO ONLY, NEVER REFUSE (ASVS 15.2.2) -----
    # The staged-backlog depth bound ships OPT-IN, off by default (owner ruling R1, 2026-09-27). A
    # refusal here would make it mandatory, which R1 forbids. A WARNING would fire on every stock
    # enforcing start about a setting the owner left off on purpose, which is noise, so this rung
    # names an unset bound once at INFO. It reads settings only and has no return, so it cannot
    # refuse a start. It goes to the service log rather than stderr.
    if enforcing and settings.inbound.max_staged_depth == 0:
        logging.getLogger(__name__).info(
            "[inbound].max_staged_depth is 0 (unset), so the staged backlog depth is unbounded: "
            "ingress and routed rows can pile up with no limit. To pause intake past a depth, set "
            "it to a count well above a normal backlog (ASVS 15.2.2). The bound is opt-in by "
            "design; the start continues."
        )

    # --- #188 out-of-band security notifications effective by default (ASVS 6.3.5/6.3.7) -------------
    # The per-user security-event push (lockout, password/email/roles change, new-IP admin action)
    # rides the [alerts] SMTP transport AND the [auth].notify_security_events kill-switch — api/app.py
    # builds the notifier only when BOTH are on, so with either off it is silently absent (which the
    # defaults and the off-loopback runbook never set). Under enforce, an instance with no effective
    # channel REFUSES to start (sign-in is always on, vault BACKLOG #2719), unless
    # [alerts].security_notifications_required=false.
    # No instance is exempt as synthetic or dev. The refuse/warn split is [security].enforcement,
    # NOT the deployment tier — the branch below reads `enforcing`, and `enforce` is the shipped
    # default on dev
    # and staging as much as on prod, so `serve --env staging` on stock defaults with no [alerts] SMTP is
    # REFUSED, not warned. It downgrades to a warning only under enforcement = warn. This gate is why
    # [alerts] is not optional on a stock instance. The explicit, audited opt-out is
    # [alerts].security_notifications_required=false (accept the pull-only /me/security-events feed in
    # writing). "Effective channel" == notify_security_events on + SMTP host + sender (parity with the
    # app.py notifier wiring), with that host on [alerts].smtp_allowed_hosts. Not scoped to sign-in:
    # `serve` always requires it (vault BACKLOG #2719), so there are always accounts to notify.
    #
    # BACKLOG #5088: a relay the allowlist omits is no channel. Every send to it is refused, and the
    # notifier now refuses to build, so this gate names the allowlist rather than reporting a
    # healthy channel. The test is alert_host_allowed, the one the build and every send apply. It
    # lives here and not in an AlertsSettings validator, so `messagefoundry check` does not catch it.
    from messagefoundry.pipeline.alert_sinks import (
        alert_host_allowed,
        configured_alert_transport_names,
    )

    security_channel_ready = bool(
        settings.auth.notify_security_events
        and settings.alerts.email_smtp_host
        and settings.alerts.email_from
    )
    # BACKLOG #6600: the [alerts] email transport, which carries at least the engine alerts and the
    # credential reminders, dials the same relay. The lifespan builds it through
    # notifier_from_settings, which refuses the relay with a ValueError the lifespan re-raises
    # (unless an SMTP CA refusal already dropped the email transport): a traceback before the API
    # listened, not a refusal naming the setting. So the gate covers it too.
    # configured_alert_transport_names is the no-build mirror of that build's predicate.
    alert_email_ready = "email" in configured_alert_transport_names(settings.alerts)
    if (security_channel_ready or alert_email_ready) and not alert_host_allowed(
        settings.alerts.email_smtp_host or "", settings.alerts.smtp_allowed_hosts
    ):
        # At every enforcement level and despite the waiver: the lifespan builds each notifier on
        # at least these conditions, and each build refuses the relay, so a start let through here
        # would fail later. Refused here instead, naming the allowlist, so an operator is never
        # told to configure an SMTP relay that is configured. The setting is named, never its
        # value. Checked before the waiver's AUDIT line, so a start that never happens audits no
        # waiver.
        users: list[str] = []
        if security_channel_ready:
            users.append("the security notifier")
        if alert_email_ready:
            users.append("the alert notifier")
        lead = (
            "the out-of-band security-notification channel cannot send; refusing to start "
            "(ASVS 6.3.5/6.3.7)"
            if security_channel_ready
            else "the [alerts] email transport cannot send; refusing to start"
        )
        # What was refused, why, and the primary remedy. The CLI names only that remedy; the
        # full steps, including those to send no alert mail to the relay instead, live in the
        # smtp_allowed_hosts row of the [alerts] table in docs/CONFIGURATION.md. One stderr line,
        # so a line-oriented reader that keeps the error: line keeps the remedy too.
        print(
            f"error: {lead}. [alerts].email_smtp_host is not in [alerts].smtp_allowed_hosts, so "
            f"{' and '.join(users)} would refuse to build and every message to that relay would "
            "be refused, at every [security].enforcement level and whatever "
            "[alerts].security_notifications_required says. "
            "Remedy: check that [alerts].email_smtp_host (or MEFOR_ALERTS_EMAIL_SMTP_HOST; an "
            "env var overrides the TOML) names the relay you meant; if it does, add that host to "
            "[alerts].smtp_allowed_hosts (or MEFOR_ALERTS_SMTP_ALLOWED_HOSTS). The later start "
            "checks still apply. To send no alert mail to it instead, see the smtp_allowed_hosts "
            "row of the [alerts] table in docs/CONFIGURATION.md in the source repository.",
            file=sys.stderr,
        )
        return 2
    if not security_channel_ready:
        if settings.alerts.security_notifications_required:
            if enforcing:
                print(
                    "error: no out-of-band security-notification channel is configured on a "
                    f"{'production ' if production else ''}PHI instance ({env_name!r}); refusing to "
                    "start — account-security events (lockout, password/roles change, new-IP admin "
                    "action) would have no push channel. The pull-only /me/security-events feed "
                    "carries the user's own events but not an administrator's change to their "
                    "account (ASVS 6.3.5/6.3.7). Configure the [alerts] SMTP transport (email_smtp_host + "
                    "email_from; add email_to as well — the credential reminders and the alert "
                    "email transport need a recipient) and keep "
                    "[auth].notify_security_events on; or, to rely on the "
                    "pull-only feed, set [alerts].security_notifications_required=false (audited).",
                    file=sys.stderr,
                )
                return 2
            print(
                "warning: no out-of-band security-notification channel is configured in a "
                f"PHI-carrying environment ({env_name!r}) — account-security events have no push "
                "channel; the pull-only /me/security-events feed carries the user's own events but "
                "not an administrator's change to their account. Configure the [alerts] SMTP "
                "transport (email_smtp_host + email_from) with [auth].notify_security_events on "
                "(ASVS 6.3.5/6.3.7).",
                file=sys.stderr,
            )
        elif enforcing:
            logging.getLogger(__name__).warning(
                "AUDIT: starting a %sPHI instance (environment %r) with no security-"
                "notification channel ([alerts].security_notifications_required=false) — "
                "a user sees their own account-security events only in the pull-only "
                "/me/security-events feed, and an administrator's change to their account not at "
                "all (out-of-band-notification opt-out override).",
                "production " if production else "",
                env_name,
            )
            print(
                f"warning: [alerts].security_notifications_required=false — a "
                f"{'production ' if production else ''}PHI "
                f"instance ({env_name!r}) has no out-of-band security-event push (only the "
                "pull-only /me/security-events feed). Configure [alerts] SMTP + "
                "[auth].notify_security_events to enable it.",
                file=sys.stderr,
            )

    # --- BACKLOG #2008 (ASVS 6.4.5): the credential reminders need a RECIPIENT, not just a relay ---
    # The unclaimed-temporary-password reminder, the cert-expiry reminder and the secret-rotation
    # reminder go to the [alerts] notifier, and notifier_from_settings builds one only from a
    # webhook_url, or from SMTP host + sender + at least one email_to. The per-user channel above
    # needs no email_to (each notice is addressed to its account), so a config that passes it can still send every reminder to the log
    # alone. Same refuse/warn split and the same audited waiver as the channel gate, so an instance
    # that waived out-of-band notices in writing is not refused twice. The recipient test IS
    # configured_alert_transport_names, the no-build mirror of notifier_from_settings, so the two
    # cannot drift.
    from messagefoundry.pipeline.alert_sinks import configured_alert_transport_names

    # BACKLOG #2227: the secret-rotation reminder counts too. Without it, a config that turned the
    # other two off passed this gate silently while that reminder, still on, reached only the log.
    reminder_can_fire = (
        settings.auth.initial_password_expiry_hours > 0
        or settings.cert_monitor.warn_days > 0
        or settings.secret_rotation.warn_days > 0
    )
    if reminder_can_fire and not configured_alert_transport_names(settings.alerts):
        if settings.alerts.security_notifications_required:
            if enforcing:
                print(
                    "error: no [alerts] recipient is configured on a "
                    f"{'production ' if production else ''}PHI instance ({env_name!r}); "
                    "refusing to start — the credential reminders (an unclaimed temporary "
                    "password nearing its deadline, a certificate nearing expiry, a secret due "
                    "for rotation) would reach "
                    "only the log (ASVS 6.4.5). Set [alerts].webhook_url, or email_to alongside "
                    "email_smtp_host + email_from; or, to accept reminders in the log only, set "
                    "[alerts].security_notifications_required=false (audited).",
                    file=sys.stderr,
                )
                return 2
            print(
                "warning: no [alerts] recipient is configured in a PHI-carrying environment "
                f"({env_name!r}) — the credential reminders (an unclaimed temporary password, an "
                "expiring certificate, a secret due for rotation) reach only the log. Set "
                "[alerts].webhook_url, or email_to "
                "alongside email_smtp_host + email_from (ASVS 6.4.5).",
                file=sys.stderr,
            )
        elif enforcing and security_channel_ready:
            # With no channel either, the waiver's AUDIT line above already fired; one per waiver.
            logging.getLogger(__name__).warning(
                "AUDIT: starting a %sPHI instance (environment %r) with no [alerts] recipient "
                "([alerts].security_notifications_required=false) — the credential reminders "
                "reach only the log (ASVS 6.4.5 waiver).",
                "production " if production else "",
                env_name,
            )
            print(
                "warning: [alerts].security_notifications_required=false — no [alerts] "
                f"recipient on a {'production ' if production else ''}PHI instance "
                f"({env_name!r}); the credential reminders reach only the log. Set "
                "[alerts].webhook_url, or email_to alongside email_smtp_host + email_from.",
                file=sys.stderr,
            )

    # --- #323 layer 3: the alerts / security-event SMTP hop must AUTHENTICATE the relay -------------
    # The [alerts] SMTP transport carries operator alert bodies and every per-user security-event email
    # (lockout, password/email/roles change, new-IP admin action) — and the SMTP AUTH password. Before
    # #323 that hop called starttls() with NO context, so smtplib's fallback (ssl._create_stdlib_context,
    # which IS _create_unverified_context) accepted ANY certificate: encrypted, unauthenticated, and an
    # on-path attacker read all of it. The connectors (EMAIL/DIRECT, layers 1-2) key their refusal on the
    # CLAMPED weakened_tls_escape_permitted_here(), but that mechanism is INERT here — this notifier is
    # built in the API lifespan, outside build_check_registry's active_hop_posture scope, so
    # current_hop_posture() is None. The clamp degraded to the unclamped escape there; since vault
    # BACKLOG #2354 it fails closed instead, and neither can express an acknowledgment. Hence an explicit
    # acknowledgment switch at this gate instead, in the shape of the keyless-PHI second ack (ADR 0140).
    #
    # IT COVERS BOTH UNAUTHENTICATED SHAPES, DELIBERATELY. email_use_tls=false (no TLS at all) is
    # strictly worse than email_tls_verify=false (TLS that authenticates nothing), and it was previously
    # ungated. A gate that refused only the second would hand an operator a bypass that lands them on
    # the WORSE posture — so the condition is "this hop does not authenticate the relay", which is true
    # of both. Strictly ADDS refusals (ADR 0092 decision 5); byte-identical on the shipped defaults,
    # which verify.
    #
    # Gated on a CONFIGURED transport: with no email_smtp_host/email_from there is no hop to protect,
    # and the #188 gate above already owns the "no channel at all" case.
    #
    # A login never reaches this gate: it cannot load beside either shape
    # (AlertsSettings._refuse_a_login_over_an_unauthenticated_hop, vault BACKLOG #3533).
    if settings.alerts.email_smtp_host and settings.alerts.email_from:
        if not settings.alerts.email_use_tls:
            hop_desc = "[alerts].email_use_tls=false (the SMTP hop is CLEARTEXT)"
        elif not settings.alerts.email_tls_verify:
            hop_desc = "[alerts].email_tls_verify=false (the SMTP hop verifies no certificate)"
        else:
            hop_desc = ""
        if hop_desc:
            if enforcing and not settings.security.allow_unverified_alert_smtp_tls:
                print(
                    f"error: {hop_desc} on a {'production ' if production else ''}PHI instance "
                    f"({env_name!r}); refusing to start — operator alert bodies and every per-user "
                    "security-event email would cross a hop that does not authenticate the relay, so "
                    "an on-path attacker can read them. Remove the override (the default verifies), "
                    "or point [alerts].email_tls_ca_file / [tls].internal_ca_file at the relay's CA; "
                    "or set [security].allow_unverified_alert_smtp_tls=true to deliberately accept an "
                    "unauthenticated alert hop with no login (audited).",
                    file=sys.stderr,
                )
                return 2
            if enforcing:
                # Explicitly acknowledged under strict enforcement — a loud WARNING-level AUDIT line
                # (captured by NSSM stdout/SIEM), then the shared warn posture below. Never silent.
                logging.getLogger(__name__).warning(
                    "AUDIT: starting a %sPHI instance (environment %r) with %s, permitted because "
                    "[security].allow_unverified_alert_smtp_tls=true — alert bodies and security-event "
                    "email cross an UNAUTHENTICATED hop with no login "
                    "(alert-SMTP-TLS verification opt-out override).",
                    "production " if production else "",
                    env_name,
                    hop_desc,
                )
            print(
                f"warning: {hop_desc} in a PHI-carrying environment ({env_name!r}) — alert bodies and "
                "per-user security-event email cross a hop that does not authenticate the relay "
                "(MITM-able). Remove the override, or trust the relay's CA via "
                "[alerts].email_tls_ca_file / [tls].internal_ca_file.",
                file=sys.stderr,
            )

    # --- ADR 0152 rung 2: in-USE PHI protection (ASVS 11.7.1) ------------------------------------
    # Placed LAST in the posture ladder on purpose (extend, never weaken): every more SPECIFIC
    # refusal — cleartext bind, revocation, Posture-B, /ui exposure, MFA-at-exposure, retention,
    # security notifications — must surface first. An operator who is missing three declarations
    # should be told about the concrete misconfiguration before the platform-property one, and a
    # gate that jumped the queue would silently change which error every existing exposed-PHI test
    # reports, and which one a deploying site would meet first.
    # ASVS 3.7.3: the "you are leaving this site" interstitial. Two knobs can weaken it, and BOTH are
    # announced at start rather than discovered in a later assessment. Warn-only by design: neither is
    # a PHI-safety property and refusing on an operator's deliberate UX decision would be a
    # self-inflicted availability failure — the same reasoning as the read-out below.
    _ext_allow = list(settings.security.external_link_allowlist)
    if not settings.security.external_link_interstitial:
        print(
            "warning: [security].external_link_interstitial=false — the console will navigate "
            "OFF-SITE with no notification and no cancel. This is the ASVS 3.7.3 control; disabling "
            "it is a posture decision, not a convenience one.",
            file=sys.stderr,
        )
    elif _ext_allow:
        # Named individually, never counted. "3 destinations exempted" is the shape of message that
        # lets an entry nobody intended sit in a list for a year.
        print(
            "warning: [security].external_link_allowlist exempts "
            f"{', '.join(repr(d) for d in _ext_allow)} from the off-site interstitial (ASVS 3.7.3) — "
            "navigation to these destinations shows no notification and offers no cancel.",
            file=sys.stderr,
        )
    # NOT warned: an empty `organization_domains`. It is the STRICT position (every off-site
    # destination is interstitialed) and it is the shipped default, so a note here would print on
    # every stock start — `test_serve_loopback_emits_no_new_stderr` catches exactly that, and it is
    # right to. Start-time output is for a posture that is WEAKER than the default, not for the
    # default itself. The guidance that matters — declare your domains rather than reaching for the
    # allowlist escape — belongs in docs/CONFIGURATION.md, where it is, and not in every boot log.
    #
    # PHI is plaintext in CPython heap while it is being processed — an HL7 body is `str` end to end
    # by design, and every parse/transform step allocates a fresh immutable copy no application code
    # can reach or wipe. The only control that protects it there is HARDWARE memory encryption (AMD
    # SEV-SNP / Intel TDX), which is a property of the HOST, not of anything this engine configures.
    # The engine cannot verify it either: a CPU flag is emitted by the OS whose integrity the control
    # exists to protect against. So it takes the established unverifiable-property shape —
    # MEFOR_TLS_REVOCATION_ATTESTED (ADR 0078), the Posture-B proxy declarations above — and asks the
    # operator to DECLARE it ([security].memory_encryption_operator_declared).
    #
    # WARN BY DEFAULT; REFUSE ONLY ON AN OPT-IN. This is the load-bearing scoping decision and it is
    # not a softening — it is the only shape that does not refuse an engine over a host property:
    #   * every instance carries patient data (BACKLOG #1279, after ADR 0148 GIVEN 1 made every
    #     built-in environment name derive PHI), so an exposed dev/test instance that declared
    #     nothing at all is in scope and nothing can declare it out;
    #   * "exposed" includes the loopback-behind-proxy topology OFF-LOOPBACK-DEPLOYMENT.md actually
    #     RECOMMENDS (it declares tls_terminated_upstream), which the Posture-B gate 400 lines above
    #     deliberately spares from its own refusal for exactly this reason;
    #   * on Windows — the primary deployment platform — the read-out reports nothing, so the
    #     engine can never see the property there, and many Windows hosts cannot provide it (which
    #     can: ADR 0152, Amendment 2026-10-17).
    # A default refusal would therefore leave an operator on such a host two choices: do not start,
    # or declare a property the host does not have. ADR 0151 scoped its companion refusal to its own
    # opt-in, and the same rule applies here: the warning is the default; the refusal
    # requires [security].require_memory_encryption_declaration = true, which nothing has set. The
    # ADR 0148 refuse/warn dial then applies on top of the opt-in, as it does everywhere else.
    #
    # Deliberately NOT mirrored in checks.py. That gate runs on a developer's machine / a CI runner
    # against a config repo, and it mirrors gates whose answer is derivable FROM THE CONFIG (the
    # unresolved posture, the backend/ordering pairing). This one is a property of the DEPLOYMENT
    # HOST — reading the build agent's /proc/cpuinfo would answer a question nobody asked and would
    # fail every commit made on a laptop.
    #
    # EXPOSURE KEYING IS A BLAST-RADIUS COMPROMISE, NOT A THREAT BOUNDARY — say so plainly, because
    # the earlier framing read as the latter. The threat hardware memory encryption addresses (host,
    # hypervisor, physical attacker) does not care whether any socket faces the network: a loopback
    # instance with an MLLP listener ingesting real HL7 holds exactly the same plaintext heap. It is
    # keyed on exposure because that keeps the new startup output off every deployment whose console
    # is closed, and the property is instead stated for EVERY instance on GET /security/posture
    # (memory_encryption_note, always populated), which is the surface ADR 0152 designates as the
    # evidence artifact and which an assessor reads without log access.
    #
    # THE READ-OUT DOES NOT SUBSTITUTE FOR THE DECLARATION. An earlier revision let a positive
    # read-out clear the gate on the ergonomic argument that a host reporting a confidential-guest
    # interface has plainly not overlooked the question. That made a signal the ADR calls
    # non-evidentiary the one input in this feature that could RELAX a control — a wrongly-positive
    # read-out (or a bind-mounted device node) discharged the requirement with no human declaring
    # anything. The read-out now only softens the MESSAGE. What remains true is the asymmetry the
    # contradiction branch rests on: nothing here refuses on a read-out, in either direction.
    #
    # `instance_exposed` is NOT re-derived here. It is defined ONCE, above the MFA-at-exposure gate, and
    # this arm shares that definition — the two must agree by construction. BACKLOG #326: a second copy
    # is exactly how the ASVS 11.7.1 arm and the ASVS 6.3.3 arm came to disagree about whether the same
    # boot was exposed.
    memory_declared = settings.security.memory_encryption_operator_declared
    memory_undeclared_at_exposure = instance_exposed and not memory_declared
    # Read the platform ONLY when one of the two branches below will consume the answer. A stock
    # loopback start with nothing declared must not pay for a read it discards — on Linux that is
    # a /proc/cpuinfo read (hundreds of KB on a large host) plus two device stats.
    if memory_undeclared_at_exposure or memory_declared:
        memory_readout = platform_memory_encryption_readout()
        if memory_undeclared_at_exposure:
            # State what was ACTUALLY measured. "This host reports no active memory encryption" is a
            # claim about a measurement that, on Windows, was never taken — the host reported NOTHING.
            readout_desc = (
                f"this host reports no active hardware memory encryption (capability="
                f"{memory_readout.capability}, active={memory_readout.active}, "
                f"source={memory_readout.source!r})"
                if memory_readout.active is False
                else f"this host's memory-encryption state could not be read at all "
                f"(source={memory_readout.source!r}) — on Windows it never can be"
                if memory_readout.active is None
                else f"this host does report an active confidential-guest interface "
                f"({memory_readout.mechanism}), which is a self-report and not a declaration"
            )
            # What is missing is the DECLARATION, not the protection: the engine cannot see the
            # protection at all. Never phrase the remedy so that a one-line TOML edit reads as having
            # supplied ASVS 11.7.1 — the disclaimer sentence is part of both strings for that reason.
            remedy = (
                "Run the engine as a confidential guest on a host that provides in-use data protection "
                "(AMD SEV-SNP / Intel TDX), and set "
                "[security].memory_encryption_operator_declared=true to record that you take "
                f"responsibility for that claim. {READOUT_DISCLAIMER} See "
                "docs/adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation"
                "-asvs-11-7-1.md."
            )
            if enforcing and settings.security.require_memory_encryption_declaration:
                print(
                    f"error: [security].require_memory_encryption_declaration=true, and this EXPOSED "
                    f"{'production ' if production else ''}PHI instance ({env_name!r}) has no "
                    "declaration of in-use data protection (ASVS 11.7.1) on record. PHI is plaintext in "
                    f"process memory while it is routed and transformed, and {readout_desc}. {remedy} "
                    "Unset [security].require_memory_encryption_declaration to accept the residual with "
                    "a warning instead.",
                    file=sys.stderr,
                )
                return 2
            print(
                f"warning: EXPOSED PHI instance ({env_name!r}) has no declaration of in-use data "
                "protection (ASVS 11.7.1) on record — PHI is plaintext in process memory while it is "
                f"routed and transformed, and {readout_desc}. {remedy}",
                file=sys.stderr,
            )
        if memory_declared and memory_readout.contradicts_declaration:
            # CONTRADICTION: the operator declared memory encryption and the platform positively says
            # otherwise. WARN, never refuse — a deliberate decision, not an oversight.
            #
            # The read-out is explicitly NOT evidence (that is the whole premise of ADR 0152), and it has
            # known false negatives: a SEV-SNP guest whose sev-guest driver is not loaded, or a container
            # that does not map the device node, reports inactive while memory genuinely is encrypted.
            # Refusing here would let an untrusted, known-fallible signal HALT A CLINICAL INTERFACE
            # ENGINE — a self-inflicted availability failure keyed on exactly the input we have already
            # declared unreliable. Nothing in this feature refuses on a read-out in EITHER direction, so
            # a wrong read-out can never change whether the engine starts.
            #
            # `contradicts_declaration` is tri-state and deliberately under-reports: it is None (silent)
            # unless the host advertises a mechanism that WOULD have a guest interface, so an AMD SME /
            # Intel TME host — memory-controller-wide encryption, the most literal reading of 11.7.1, and
            # a mechanism with no guest-visible activation signal at all — is never accused.
            #
            # "Loudly" is satisfied on a surface that outlives a startup line: the contradiction is also
            # a first-class field on GET /security/posture
            # (memory_encryption_readout_contradicts_declaration), which an assessor reads without log
            # access. It fires on ANY posture, exposed or not — the operator opted in by setting the
            # switch, so there is no byte-identity cost.
            print(
                "warning: [security].memory_encryption_operator_declared=true, but this platform "
                f"advertises {memory_readout.mechanism} and exposes no confidential-guest interface "
                f"(capability={memory_readout.capability}, source={memory_readout.source!r}). A "
                "declaration the platform contradicts is worse than no declaration. Legitimate causes: "
                "the guest driver (/dev/sev-guest, /dev/tdx_guest) is not loaded; a container that does "
                "not map the device node; an Azure confidential VM, whose paravisor hides the native "
                "interface. The other possibility is that the host is not the confidential-computing "
                "host you believe it is. This is NOT refused — the read-out is a self-report, not "
                "evidence, and must never halt the engine — but it is reported on GET /security/posture "
                "until it is resolved.",
                file=sys.stderr,
            )

    # This instance's environment values (env() lookups in the graph): environments/<env>.toml +
    # MEFOR_VALUE_* env, anchored at env_base (above). The active environment is the single selector
    # [ai].environment. Passed as a provider (re-read on each reload, not just startup) so a promote
    # picks up edited values without a service restart (review M-23) — the anchor is fixed per process.
    # _read_environment_values says what each read checks and how a failure travels.
    from messagefoundry.config.wiring import WiringError
    from messagefoundry.redaction import safe_exc

    env_values = _environment_values_reader(
        base_dir=env_base, dir_name=settings.environments.dir, environment=env_name
    )

    # ADR 0050 anchoring diagnostics. Emitted ONCE here at startup (NOT inside env_values(), which is
    # re-invoked on every reload), and they log resolved file PATHS only — never env() values or
    # bodies — so they are PHI-safe at INFO/WARNING. The one eager env_values() evaluation here is the
    # only place the empty-values (NSSM-silent-miss) state is observable; the provider re-reads later.
    # Guard it: a malformed/unreadable <env>.toml makes tomllib raise inside env_values() —
    # without this, that surfaced as a raw traceback (the lazy lifespan used to swallow it). Route it to
    # a clean error like every other serve gate. env_values() now wraps that as a WiringError which
    # already names the value file (path only, PHI-safe), so print it rather than re-stating the path.
    try:
        env_values_empty = not env_values()
    except WiringError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    # Drive the diagnostics off the MERGED root (effective_root), so a file/env-set [environments].base_dir
    # raises the AC-3 fail-loud + AC-4 cross-root WARNING exactly like an explicit --project-root (ADR §1
    # "the same merged value"); with neither source, effective_root is None and the AC-5 no-root path runs.
    # BACKLOG #5391 (S19-75): the graph AC-3 loaded, if it had to, for the API lifespan's first load,
    # so the operator's config modules run once on this boot rather than twice.
    rc, _ac3_graph = _emit_anchor_diagnostics(
        root=effective_root,
        cwd=cwd,
        config_dir=config_dir,
        env_file=env_file,
        service_config=service_config,
        store_path=settings.store.path,
        env_values_empty=env_values_empty,
        # BACKLOG #5775: the window the retention gate above left, which create_managed_app hands
        # the retention runner (anchor._iter_settings_values says what it decides).
        archive_window_days=settings.retention.processed_archive_days,
    )
    if rc is not None:
        return rc
    # Not on a clustered start: its first load must read the directory after it seeds the cluster
    # config version (vault BACKLOG #3076), which needs the store, so it loads again in the lifespan.
    # In a list the create_managed_app call empties, so this frame, which lives as long as the
    # server, does not pin the start's graph.
    _clustered = settings.cluster is not None and settings.cluster.enabled
    _start_graph = [_ac3_graph] if _ac3_graph is not None and not _clustered else []
    del _ac3_graph

    # L3 multi-process sharding (ADR-pending; messagefoundry/pipeline/sharding.py): with --shard the
    # loaded graph is filtered to that shard's inbounds before the Engine is built (and re-filtered on
    # every reload), so this process owns a disjoint slice of intake. Without it, the whole graph runs
    # exactly as before. The supervisor spawns one such process per shard with its own --db and --port.
    registry_filter = None
    if args.shard is not None:
        # WiringError is also bound above (env_values), and this local re-import is deliberate: the
        # shard closure below raises it, so binding it here keeps this block self-contained. Relying
        # on the earlier binding would make an unrelated reorder turn the no-split-store refusal into
        # a NameError, on a path only `serve --shard` against a mismatched store reaches.
        from messagefoundry.config.wiring import WiringError
        from messagefoundry.pipeline.sharding import (
            filter_registry_for_shard,
            require_unified_store,
            shard_ids,
        )

        # ADR 0073: engine sharding and [cluster] active-passive are mutually exclusive, fail-closed.
        # The cluster leadership lease is store-wide, so leadership would transfer ACROSS shard ids —
        # and a promoted shard's ownership-scoped recovery would then skip (permanently strand) the
        # dead prior leader shard's in-flight lanes. HA for a sharded fleet is the supervisor's
        # restart-on-exit per shard, not [cluster].
        if settings.cluster is not None and settings.cluster.enabled:
            print(
                "error: --shard cannot be combined with [cluster].enabled — engine sharding (ADR "
                "0037/0073) and active-passive clustering use incompatible recovery models (the "
                "store-wide leadership lease would transfer across shard ids). Disable [cluster] "
                "for a sharded fleet (the supervisor restarts crashed shards), or run clustered "
                "without --shard.",
                file=sys.stderr,
            )
            return 2

        shard_id: str = args.shard
        shard_store_backend = settings.store.backend

        def registry_filter(reg: Registry) -> Registry:  # noqa: F811 (local shard-bound closure)
            # ADR 0063 no-split-store guard, ON THE DIRECT ENTRYPOINT (BACKLOG #1112). `supervise`
            # calls require_unified_store before it spawns anything; a hand-run `serve --shard`
            # reached NO call site of it, so the supported path refused a config the direct one ran.
            #
            # Sited HERE because this closure is the only place on the serve path that sees the
            # UNFILTERED registry — it alone knows the whole engine-shard universe — at startup AND
            # on every reload, with no second load_config. A pre-flight load would be the obvious
            # alternative and is rejected: load_config EXECUTES the operator's config modules, so it
            # would run arbitrary config code twice on every sharded start.
            #
            # This NARROWS the defect, it does not close it. Two plain `serve` processes over one
            # SQLite file are still unguarded, and are worse: an unsharded registry yields
            # owned=None, so the second process's startup reset_stale_inflight re-pends EVERY
            # in-flight row store-wide, including the live sibling's. Closing that needs a
            # single-writer guard at store open, which is a different mechanism (a new dependency or
            # a per-platform primitive) and a separate subject. Neither guard subsumes the other:
            # a store-open lock cannot see a LONE `serve --shard a` against a >1-shard config (one
            # writer, no lock tripped) whose non-owned outbound lanes would have no delivery
            # consumer at all under ADR 0073 rendezvous ownership.
            try:
                require_unified_store(shard_store_backend, shard_ids(reg))
            except ValueError as exc:
                # WiringError, not the raw ValueError: it is the type the engine already raises for
                # "this config cannot run in this process" (the ADR 0073 shard-set reload refusal in
                # Engine.reload), and /config/reload maps it to a clean 422 instead of a 500.
                raise WiringError(
                    f"{exc} This process was started as `serve --shard {shard_id}` directly; "
                    "`messagefoundry supervise` refuses this same config before it spawns anything. "
                    "Starting just ONE shard of a multi-shard config is not a workaround: outbound-"
                    "lane ownership (ADR 0073) is pinned to the whole shard universe, so the lanes "
                    "owned by the shards you did not start would have no delivery consumer at all."
                ) from exc
            return filter_registry_for_shard(reg, shard_id)

    # ADR 0118: reflect the EFFECTIVE values (egress deny-by-default, retention auto-bound) back into
    # the [security] view so GET /security/posture reports what is actually in effect, not just the
    # authored config. The retention object was mutated in place by the gate above; the egress value
    # is the model default unless written (vault BACKLOG #2605), so its reflection is a plain copy.
    # The BIND is folded back the same way, one layer earlier: `_reconcile_effective_bind` in
    # config/settings.py does it inside load_settings, because `--host` is merged there. A third fold
    # belongs next to one of these two, not in a third place.
    settings.security.block_unlisted_outbound = settings.egress.deny_by_default
    settings.security.delete_message_bodies_after_days = settings.retention.messages_days

    # BACKLOG #1276: THE ENGINE ALWAYS SERVES TLS. Owner ruling 2026-08-22 (option 3), which
    # SUPERSEDES ADR 0143's premise that the console is hardened "over a cleartext loopback
    # secure-context WITHOUT auto-TLS". An operator certificate always wins; with none configured
    # the engine mints a self-signed placeholder rather than opening a cleartext socket.
    #
    # Unconditional on purpose: a CONDITIONAL scheme is what let the tray, the harness and the
    # DAST target each decide it their own way, which is the defect this item exists to remove.
    from messagefoundry.api.tls import (
        ensure_api_tls_material,
        generated_state_dir,
    )
    from messagefoundry.restricted_file import RestrictedFileError

    # A renewal or recovery of the generated pair is reported here and audited by the lifespan once
    # the store is open, which is after this point (ADR 0172 decision 6: never silent).
    _replaced: list[GeneratedPairReplaced] = []
    _state_dir = generated_state_dir(settings.store.path)
    try:
        _material = ensure_api_tls_material(
            settings.api,
            state_dir=_state_dir,
            replacements=_replaced,
            # An engine shard never renews: `supervise` renews before it spawns the whole fleet, so
            # a lone restarted shard cannot leave its siblings serving a different certificate
            # (#1276).
            renew=args.shard is None,
        )
    except RestrictedFileError as exc:
        # The TLS key could not be created restricted, and no usable pair exists to fall back on
        # (vault BACKLOG #2601). A clean refusal, as protect-key and the cert commands give.
        print(f"error: {exc}; refusing to start.", file=sys.stderr)
        return 2
    # Minted HERE, before the app is built, so the expiry monitor below watches the certificate this
    # listener actually presents. [api].tls_cert_file is the PRE-mint config value and is empty
    # exactly when the engine minted, so handing the monitor that value left the generated pair
    # unwatched (BACKLOG #1276). None only behind a declared upstream terminator: the engine then
    # serves no certificate of its own, so it has none to watch.
    _served_api_cert = _material[0] if _material is not None else None
    # The key the engine minted is checked before it is served (vault BACKLOG #2601), and so is an
    # operator's own (BACKLOG #3402).
    if not _generated_tls_key_gate(settings, _state_dir, enforcing=enforcing):
        return 2
    if not _operator_tls_key_gate(settings, _state_dir, enforcing=enforcing):
        return 2

    # BACKLOG #3402: the key files a graph's connections name are graph data, judged by an awaited
    # preflight at each load the engine runs, with that load's env() values, off the event loop.
    from messagefoundry.config.key_file_access import make_connection_key_file_preflight
    from messagefoundry.pipeline.refused_body import RefusedBodyPolicy

    app = create_managed_app(
        store_settings=settings.store,
        security_settings=settings.security,
        config_dir=config_dir,
        start_registry=_start_graph.pop() if _start_graph else None,
        registry_filter=registry_filter,
        registry_guard=_chain_registry_guards(static_credential_guard, retention_override_guard),
        registry_preflight=make_connection_key_file_preflight(enforcing=enforcing, log=_credlog),
        static_credential_settings=settings,
        config_reload_roots=settings.api.config_reload_roots,
        inbound_bind_host=settings.inbound.bind_host,
        allow_insecure_bind=insecure_bind_ok,
        delivery_defaults=settings.delivery.retry_policy(),
        ordering_default=settings.delivery.ordering,
        internal_error_default=settings.delivery.internal_error,
        buildup_default=settings.delivery.buildup_threshold(),
        stall_default=settings.delivery.stall_threshold(),
        saturation_default=settings.delivery.saturation_threshold(),
        ack_after_default=settings.inbound.ack_after,
        stream_inflight_budget_bytes=settings.inbound.stream_inflight_budget_bytes,
        max_staged_depth=settings.inbound.max_staged_depth,
        refused_body=RefusedBodyPolicy(
            allowance_bytes=settings.inbound.refused_body_allowance_bytes,
            window_seconds=settings.inbound.refused_body_window_seconds,
            head_bytes=settings.inbound.refused_body_head_bytes,
        ),
        priority_default=settings.delivery.priority,
        max_correlation_depth=settings.pipeline.max_correlation_depth,
        per_lane_wake=settings.pipeline.per_lane_wake,
        claim_mode=settings.pipeline.claim_mode,
        pooled_claimers_per_stage=settings.pipeline.pooled_claimers_per_stage,
        pooled_sweep_interval=settings.pipeline.pooled_sweep_interval,
        pooled_claim_lane_chunk=settings.pipeline.pooled_claim_lane_chunk,
        pooled_max_processing_lanes=settings.pipeline.pooled_max_processing_lanes,
        infra_fault_policy=settings.pipeline.infra_fault_policy,
        infra_fault_stop_after=settings.pipeline.infra_fault_stop_after,
        infra_fault_backoff_cap=settings.pipeline.infra_fault_backoff_cap,
        credential_fault_policy=settings.pipeline.credential_fault_policy,
        schedule_tick_seconds=settings.pipeline.schedule_tick_seconds,
        fuse_thread_hops=settings.pipeline.fuse_thread_hops,
        pooled_fusing_workers=settings.pipeline.pooled_fusing_workers,
        batch_handoff_statements=settings.pipeline.batch_handoff_statements,
        snapshot_on_send=settings.pipeline.snapshot_on_send,
        sandbox_settings=settings.sandbox,
        connection_events=settings.diagnostics.connection_events,
        response_sent_default=settings.diagnostics.response_sent,
        message_events=settings.diagnostics.message_events,
        audit_all_authz=settings.diagnostics.audit_all_authz,
        env_values_provider=env_values,
        auth_settings=settings.auth,
        ai_settings=settings.ai,
        alerts_settings=settings.alerts,
        secrets_settings=settings.secrets,
        retention_settings=settings.retention,
        cert_monitor_settings=settings.cert_monitor,
        secret_rotation_settings=settings.secret_rotation,
        # ASVS 13.3.4 ENFORCE escalation arm reads the [security].enforcement dial (ADR 0148).
        security_enforcement=settings.security.enforcement,
        update_check_settings=settings.update_check,
        backup_settings=settings.backup,
        dr_settings=settings.dr,
        api_tls_cert_file=_served_api_cert,  # the SERVED cert, generated or operator (#1276)
        api_tls_replacements=_replaced,  # audited once the store opens (ADR 0172 decision 6)
        # ASVS 6.4.5: operator-held copies of inbound service callers' client certs — watched by the same
        # [cert_monitor] scan, so a caller's cert cannot expire unnoticed while it has stopped connecting.
        api_tls_client_cert_files=settings.api.tls_client_cert_files,
        # BACKLOG #299: the settings-level CRL files ([tls], [logging] forward, [auth] OIDC, [store],
        # [api] client), so a CRL going stale on an OUTBOUND hop alerts before it fails a handshake.
        # Vault BACKLOG #2223: plus the SQL Server store pin, whose expiry the engine watches itself
        # (why: the `ssl_root_cert` row of docs/CONFIGURATION.md).
        settings_monitored_files=monitored_files_from_settings(settings),
        # Reserve the engine's own API listener so no inbound can be wired onto it (it would collide
        # with uvicorn at bind); surfaced as a clear PortConflictError at check/start instead.
        api_listener=(settings.api.host, settings.api.port),
        reference_settings=settings.reference,
        egress_settings=settings.egress,
        # #190 (ADR 0093): the [tls] client trust-anchor policy — the internal-CA fallback the
        # internal-outbound TLS context builders verify an internal hop against.
        tls_settings=settings.tls,
        shadow_settings=settings.shadow,
        cluster_settings=settings.cluster,
        approvals_settings=settings.approvals,
        integrity_settings=settings.integrity,
        service_settings=settings.service,  # [service] service-status reporting (L6a, default off)
        expose_docs=settings.api.expose_docs,
        ws_allowed_origins=settings.api.ws_allowed_origins,
        serve_ui=settings.api.serve_ui,  # read-only browser ops dashboard under /ui (ADR 0065)
        public_origin=settings.api.public_origin,  # /ui external origin for off-loopback same-origin
        # WebAuthn rp_id may derive from the request URL ONLY on a loopback bind with no reverse
        # proxy declared or trusted in config (ADR 0068 §7) — behind one, the Host header is
        # client-forwardable, so ceremonies fail closed unless public_origin is set (BACKLOG #2116).
        webauthn_rp_from_request=settings.api.webauthn_rp_from_request,
        # L5b (ADR 0068 §8): exposure_protected forces the session cookie's Secure flag + HSTS
        # (the operator's declaration that the browser-facing scheme is https — the per-request
        # scheme is proxy-dependent); tls_terminated_upstream arms the one-shot /ui cleartext-
        # scheme tripwire (proxy not sending X-Forwarded-Proto / untrusted peer).
        exposure_protected=settings.api.exposure_protected,
        # ADR 0143: whether the API binds a loopback host — the web console engages the http-SAFE
        # browser hardening over this cleartext loopback secure-context (http://127.0.0.1) WITHOUT
        # auto-TLS; the session cookie's Secure/__Host- still keys on effective_https (real https).
        loopback=settings.api.is_loopback,
        tls_terminated_upstream=settings.api.tls_terminated_upstream,
        # #200 residual (ADR 0092): the API PHI-read data-path guard keys on whether the serve hop is
        # proven secure — a loopback bind (on-box), an operator certificate, or a declared TLS-terminating proxy
        # (exposure_protected). A prod-PHI instance whose serve hop is none of these refuses to emit PHI
        # over the response path, mirroring the transport-cell posture-keyed refusal.
        phi_read_hop_secure=settings.api.is_loopback or settings.api.exposure_protected,
        # #200 (ADR 0002): mTLS client-cert → principal allow-list, consumed by
        # security.resolve_client_cert_identity (deny-by-default; empty = cert-identity off).
        tls_client_cert_identities=settings.api.tls_client_cert_identities,
        # The CONFIGURED list, not uvicorn's forwarded_allow_ips (uvicorn_trusted_hosts says what
        # that adds). The client-network gate does NOT key its decision on
        # this — it reads the scope address uvicorn already resolved — it is passed only so the
        # address-monoculture tripwire knows whether a proxy was declared.
        trusted_proxies=settings.api.trusted_proxies,
        log_dir=settings.logging.log_dir,  # GET /status app-log disk metering (#50)
        # BACKLOG #171 (ADR 0130): the startup [logging].level baseline a restart returns to, reported by
        # GET /logging/level next to the (possibly runtime-overridden) effective level.
        configured_log_level=settings.logging.level,
        # #285 (ASVS 6.7.1): the operator-supplied auth-path trust anchors (OIDC / AD / api-mTLS client
        # CA), plus the settings CAs an engine hop dials with (vault BACKLOG #3188) and, from the
        # store settings, at least the SQL Server store pin (vault BACKLOG #3714) and the PostgreSQL
        # store CA (vault BACKLOG #4203), that the lifespan + /config/reload preflight, with at
        # least an ACL check and an optional SHA-256 pin. Empty when none is
        # configured → dormant, byte-identical. `enforcing` is the [security].enforcement refuse/warn dial.
        trust_anchor_specs=collect_anchor_specs(
            settings.auth,
            settings.api,
            tls=settings.tls,
            alerts=settings.alerts,
            log_settings=settings.logging,
            store=settings.store,  # at least the SQL Server pin and the PostgreSQL CA
        ),
        trust_anchors_enforcing=enforcing,
        # BACKLOG #3470: the collector CA `_start_logging` refused, for the lifespan to refuse on.
        prestore_anchor_refusals=tuple(_forward_ca_refusals),
    )
    # log_config=None: uvicorn's loggers propagate to the handler configure_logging installed,
    # so everything shares one format/stream (and one log file under NSSM).
    # WP-15: trust X-Forwarded-For/-Proto ONLY from the declared reverse proxies, so the audit /
    # rate-limit source IP is the real client (not the proxy). Empty list = trust nothing (the secure
    # default — the direct TCP peer is used), overriding uvicorn's loopback default. The list is
    # uvicorn_trusted_hosts' (BACKLOG #3042). It cannot refuse here, so it is built where it is
    # used: the settings load already read every entry with the same parser, and a refused entry
    # stopped serve there (BACKLOG #3764).
    run_kwargs: dict[str, Any] = {
        "log_config": None,
        "forwarded_allow_ips": uvicorn_trusted_hosts(settings.api.trusted_proxies),
        # WP-L3-07 (ASVS 13.4.6): drop the `Server: uvicorn` banner so a response doesn't advertise the
        # server implementation/version to an unauthenticated caller.
        "server_header": False,
        "http": floored_http,
        "ws": floored_ws,
        "timeout_graceful_shutdown": _UVICORN_DRAIN_SECONDS,  # BACKLOG #3256; see the constant
    }
    from messagefoundry.api.tls import ApiHandshakeRecord, build_api_ssl_context

    api_handshakes: ApiHandshakeRecord | None = None
    if _material is not None:
        _cert, _key = _material
        # _key is None when the operator embedded the private key in the cert PEM (tls_key_file is
        # optional). WRITE IT THROUGH AS None: model_copy does NOT re-validate, so whatever lands
        # here reaches ssl.load_cert_chain(keyfile=...) raw, and it reads a combined PEM only for
        # None -- "" raises OSError [Errno 22] and the engine would refuse to start.
        _api_tls = settings.api.model_copy(update={"tls_cert_file": _cert, "tls_key_file": _key})
        # WP-13a: terminate TLS in-process. Build the context now so a bad cert/key/passphrase fails
        # fast (before uvicorn opens the socket); pass it via uvicorn's ssl_context_factory so the
        # tls_min_version floor is enforced exactly.
        # #285: build_api_ssl_context preflights [api].tls_client_ca_file (at least its pin, DACL
        # and path) at construction; enforcing is the [security].enforcement refuse/warn dial.
        from messagefoundry.auth.trust_anchors import TrustAnchorError
        from messagefoundry.controlchars import scrub_control_chars

        try:
            ctx = build_api_ssl_context(_api_tls, enforcing=enforcing)
        except KeyWrapRefused as exc:
            # BACKLOG #1352 / #1171: a weak or unreadable [api].tls_key_file wrap, or an encrypted
            # key with no MEFOR_API_TLS_KEY_PASSWORD. A clean exit 2, as for the forwarder's key.
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except (TrustAnchorError, OSError, ValueError) as exc:
            # S19-28 (BACKLOG #5391 item 1): a refused [api].tls_client_ca_file anchor, API TLS
            # material OpenSSL cannot load (ssl.SSLError is an OSError), or a context a TLS policy
            # check refused (a ValueError), is a clean exit 2 with the reason, not the uncaught
            # CRITICAL floor's exit 1. The reason is the exception's own text, so it names a setting
            # only where the raiser put one in it: an ssl.SSLError from loading the CA or setting
            # the ciphers can name none. The material may be the
            # minted pair, so no operator setting is assumed here. Rendered through safe_exc, which
            # keeps the type and never quotes the byte a UnicodeDecodeError failed on (vault BACKLOG
            # #3033), and scrubbed, as the forwarder's CA refusal is, because the text can quote a
            # configured path. Logged too, with the traceback, which the log's own record filter
            # renders, so the log file and the collector keep the record the uncaught floor used to
            # give them, and a defect that raised one of these types can still be traced.
            _tls_refusal = scrub_control_chars(safe_exc(exc))
            print(
                f"error: the API TLS context was not built: {_tls_refusal}; refusing to start.",
                file=sys.stderr,
            )
            logging.getLogger(__name__).error(
                "the TLS context of the API listener was not built: %s; refusing to start.",
                _tls_refusal,
                exc_info=exc,
            )
            # BACKLOG #5391 added item 2: the exit hook reports a refused client CA after this
            # return. verified_anchor_cadata passes the CA file's own read failure through as a
            # bare OSError, so that one is told apart by the file it names.
            if isinstance(exc, TrustAnchorError) or _names_the_file(
                exc, settings.api.tls_client_ca_file
            ):
                _anchor_audit.api_ca_refusal = exc
            return 2
        run_kwargs["ssl_context_factory"] = lambda config, default_factory: ctx
        # Vault BACKLOG #3302: the loop runs every API handshake, so a failed one left no record.
        # The WARNING names a remedy where it has one, which depends on the floor and on whether
        # the minted placeholder is served, decided by the same rule that chose the material.
        from messagefoundry.api_tls_source import api_tls_source

        api_handshakes = ApiHandshakeRecord(
            ctx,
            tls_min_version=settings.api.tls_min_version,
            placeholder=api_tls_source(
                cert_file=settings.api.tls_cert_file,
                tls_terminated_upstream=settings.api.tls_terminated_upstream,
            )
            == "generated",
        )
        # ADR 0083 activation: only when in-process mTLS (client CA) AND a cert-identity map are BOTH
        # configured, swap in the scope-populating HTTP protocol so a verified peer cert reaches
        # resolve_client_cert_identity. Gated on both so a mutual-auth-only bind (console mTLS, no map)
        # and every non-mTLS bind keep the header-floored protocol without the shim.
        # The shim was built ON the floored protocol, never instead of it, and passed the floor's
        # self-test at the top of serve (BACKLOG #1120; _client_cert_shim). It is None
        # when those two settings do not both ask for it.
        if shim_http is not None:
            run_kwargs["http"] = shim_http

    # The last-resort sys/threading excepthooks are already in force here: `main()` installs them for
    # every subcommand (BACKLOG #1674). The asyncio loop handler is separate and is installed by the
    # serving lifespan, inside the loop uvicorn owns. Every other loop the CLI starts gets it from
    # `last_resort.run_guarded` (BACKLOG #1789), bar one: the protocol floor's self-test runs a
    # private loop with its own handler, which logs no exception text.
    from messagefoundry.api.protocol_headers import http_parser_in_force

    # BACKLOG #1125: read off the class uvicorn is about to get, so it names what is served. Worded
    # to stay clear of the log redactor's name pattern (redaction._NAME_RUN).
    logging.getLogger(__name__).info(
        "HTTP request parser in force on the API: %s", http_parser_in_force(run_kwargs["http"])
    )
    _anchor_audit.disarm()  # the lifespan's preflight audits the anchors from here (#5391)
    try:
        uvicorn.run(app, host=settings.api.host, port=settings.api.port, **run_kwargs)
    except Exception as exc:  # last-resort: log an abnormal server exit PHI-redacted, then re-raise
        logging.getLogger(__name__).critical("server exited abnormally: %s", safe_exc(exc))
        raise
    finally:
        if api_handshakes is not None:
            api_handshakes.close()
    return 0


def _names_the_file(exc: BaseException, path: str | None) -> bool:
    """Whether ``exc`` is an ``OSError`` raised for the file at ``path``, as a failed open or read
    of it reports in its ``filename``."""
    if path is None or not isinstance(exc, OSError) or not isinstance(exc.filename, str):
        return False
    try:
        return Path(exc.filename).resolve() == Path(path).resolve()
    except (OSError, ValueError):
        return False


def _report_anchors_refused_before_the_lifespan(
    *,
    forward_ca_refusals: Sequence[TrustAnchorError],
    api_ca_refusal: Exception | None,
) -> None:
    """Log, for each trust anchor a ``serve`` start refused before uvicorn ran its lifespan, that no
    ``auth.trust_anchor`` row records this refusal, and why it was refused (BACKLOG #5391 added
    item 2). ``serve``'s exit hook calls this on a way out between ``_start_logging`` and
    ``uvicorn.run``: a return or an ``Exception``, and not an interrupt or other
    ``BaseException`` (:class:`_PreLifespanAnchorAudit` names the exits it does not cover).

    **No row is written, and no store is opened** (Manager decision, BACKLOG #5391: a refused
    start writes nothing to the store). Writing a row here would take a writable store open, which
    writes more than the row: :func:`~messagefoundry.store.open_store` says what an open does. At
    least the AES-GCM invocation reserve is written by every keyed writable open.

    The anchors it names: ``[logging].forward_tls_ca_file`` for each refusal in
    ``forward_ca_refusals``, and for ``api_ca_refusal`` the setting a ``TrustAnchorError`` names,
    or ``[api].tls_client_ca_file`` for one that names none and for the CA file's own
    ``OSError``. Each line says first that no row records the refusal, then carries the
    refusal's own reason, cut to :func:`~messagefoundry.redaction.safe_exc`'s length, because
    ``serve`` prints none for a collector CA when ``_start_logging`` then refuses at
    ``configure_logging``. The lines go through :func:`_write_start_audit`, so ``[logging].level``
    does not filter them out."""
    from messagefoundry.auth.trust_anchors import TrustAnchorError
    from messagefoundry.controlchars import scrub_log_argument
    from messagefoundry.redaction import safe_exc

    refused: list[tuple[str, Exception]] = [
        ("[logging].forward_tls_ca_file", refusal) for refusal in forward_ca_refusals
    ]
    if api_ca_refusal is not None:
        named = api_ca_refusal.setting if isinstance(api_ca_refusal, TrustAnchorError) else None
        refused.append((named or "[api].tls_client_ca_file", api_ca_refusal))
    _write_start_audit(
        [
            f"no audit row records the refused {setting} (BACKLOG #5391); the refusal was: "
            f"{scrub_log_argument(safe_exc(refusal))}"
            for setting, refusal in refused
        ]
    )


def _floor_or_refusal[T](refusing_to: str, build: Callable[[], T]) -> T | None:
    """Run ``build``, one of the protocol header floor's checks, and return what it built. On a
    refusal, print why and return None. The one place both floor checks below are refused from."""
    from messagefoundry.api.protocol_headers import ProtocolFloorUnavailable

    try:
        return build()
    except ProtocolFloorUnavailable as exc:
        print(f"error: {exc}; refusing to {refusing_to}.", file=sys.stderr)
        return None


def _protocol_floor() -> tuple[Any, Any]:
    """Build the protocol header floor serve hands uvicorn. Raises ``ProtocolFloorUnavailable``.

    BACKLOG #1120: headers on the responses uvicorn writes itself; see api/protocol_headers.py. Fail
    closed, no opt-out: a uvicorn that moved a hook the floor overrides would otherwise serve its own
    400s and 500s without nosniff.

    Two checks, and both refuse. The class build reads the shape of the hooks. The self-test then
    drives the built classes' own 400, 500 and handshake answers in memory and reads the headers off
    what they wrote, so a hook that kept its shape and stopped working is refused too, on whichever
    uvicorn and websockets are installed (api/protocol_floor_selftest.py)."""
    from messagefoundry.api.protocol_floor_selftest import selftest_protocol_floor
    from messagefoundry.api.protocol_headers import (
        floored_http_protocol_class,
        floored_ws_protocol_class,
    )

    floored_http, floored_ws = floored_http_protocol_class(), floored_ws_protocol_class()
    selftest_protocol_floor(floored_http, floored_ws)
    return floored_http, floored_ws


def _client_cert_shim_wanted(settings: ServiceSettings) -> bool:
    """Whether ``serve`` stacks the client-certificate shim: a client CA and a cert-identity map both
    set (ADR 0083). Keyed on those two settings alone, so it can be read before the TLS mint and in
    ``supervise``. A client CA requires ``[api].tls_cert_file``, so the engine then terminates TLS
    itself and the shim is the class uvicorn serves."""
    return bool(settings.api.tls_client_ca_file and settings.api.tls_client_cert_identities)


def _client_cert_shim(
    floored_http: Any, floored_ws: Any, *, trusted_proxies: Sequence[str]
) -> type[Any]:
    """Build the client-certificate shim on the floored HTTP class, and self-test it. Raises
    ``ProtocolFloorUnavailable``.

    BACKLOG #1120: when :func:`_client_cert_shim_wanted`, the shim is the class uvicorn serves, so
    the floor's self-test must drive it and not only the class beneath it. ``trusted_proxies`` is
    ``[api].trusted_proxies``: a certificate a declared proxy presents maps to nobody (BACKLOG
    #5628). Keyword-only and required, so no caller can leave the proxies out by accident."""
    from messagefoundry.api.protocol_floor_selftest import selftest_protocol_floor
    from messagefoundry.api.tls_client_cert import client_cert_http_protocol_class

    shim = client_cert_http_protocol_class(base=floored_http, trusted_proxies=trusted_proxies)
    selftest_protocol_floor(shim, floored_ws)
    return shim


def _renew_api_tls_before_spawning(settings: ServiceSettings, db_base: str) -> Path:
    """Renew the shared generated API pair, if due, before any engine shard starts (#1276).

    Returns the state dir the pair lives in, which is where each shard will look for it.

    Every shard serves this one pair from the state dir beside its store, and a shard never renews
    it (``serve --shard`` passes ``renew=False``), so this is the fleet's only renewal: all shards
    then start together on the same certificate.

    **The state dir is derived the way each shard derives it.** A shard anchors a relative
    ``[store].path`` under the merged ``[environments].base_dir`` (``--project-root``, which the
    supervisor forwards, or the settings file). ``db_base`` is anchored only by ``--project-root``
    here, so a base_dir set in the file is applied too, or the two would name different pairs.

    A re-mint is audited like serve's, in the store the shards are about to open, over the same
    derived store-hop posture serve's lifespan opens it with. A failure to open propagates, as it
    would in serve: the WARNING the renewal logged, with both fingerprints, is then its record.
    """
    from messagefoundry.api.tls import (
        ensure_api_tls_material,
        generated_state_dir,
        record_generated_pair_replacements,
    )
    from messagefoundry.config.anchor import anchored_store_path, resolve_project_root
    from messagefoundry.config.settings import hop_posture_from_ai, keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store import open_store

    cwd = Path.cwd()
    root = resolve_project_root(settings.environments.base_dir or None, cwd=cwd)
    store_path = anchored_store_path(db_base, root, cwd=cwd)

    state_dir = generated_state_dir(store_path)
    replaced: list[GeneratedPairReplaced] = []
    ensure_api_tls_material(settings.api, state_dir=state_dir, replacements=replaced)
    if not replaced:
        return state_dir
    posture = (
        hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
        if settings.ai is not None
        else None
    )

    # BACKLOG #1916: the verdict serve's lifespan passes, so the audited opt-out opens the store here
    # as it does there, and a store with no key and no opt-out is refused here as serve would refuse.
    shard_store = settings.store.model_copy(update={"path": store_path})

    async def _audit() -> None:
        store = await open_store(
            shard_store,
            create=True,
            posture=posture,
            keyless_chain_refusal=keyless_opt_out_refusal(shard_store, settings.security),
        )
        try:
            await record_generated_pair_replacements(store, replaced)
        finally:
            await store.close()

    run_guarded(_audit())
    return state_dir


def _supervise(args: argparse.Namespace) -> int:
    """L3 multi-process sharding (messagefoundry/pipeline/supervisor.py): discover the shard ids in the
    config and run one `serve --shard <id>` subprocess per shard, each with its own SQLite db file and
    API port. Monitors + restarts crashed shards, and stops them all cleanly on SIGINT/SIGTERM. A single
    (default) shard yields a single subprocess — identical to a plain `serve`."""
    # Vault BACKLOG #2700: first, as in `_serve`. `install_remote_debug_guard` says what a call
    # after the module-level one (vault BACKLOG #2742) does. The supervisor holds the same
    # environment its shards do, secrets included.
    install_remote_debug_guard()

    from messagefoundry.config.anchor import anchor_under_root, resolve_project_root
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.supervisor import TeardownBoundedExecutor, supervise

    # Stdout first, so nothing below runs with no handler. Once the settings are read and the
    # gates ahead of it have passed, `_start_logging` installs the handlers again, with the off-box
    # forwarder (BACKLOG #2356).
    configure_logging("INFO")

    # ADR 0050 AC-9: anchor the discovery --config here, and the db base once the settings load
    # below has merged it, both before discover_shard_specs runs load_config() — so `supervise
    # --project-root R --config <relative>` from a non-root CWD discovers engine shards under R, and
    # each engine shard's <stem>_<shard>.db composes under R in the supervisor (not only via each
    # child re-anchoring a relative --db). --service-config is forwarded raw and each child serve
    # resolves it under the forwarded --project-root (same precedence as serve).
    cwd = Path.cwd()
    root = resolve_project_root(args.project_root, cwd=cwd)
    config = anchor_under_root(args.config, root, cwd=cwd)
    assert config is not None  # args.config always has a string default
    # Resolve the store backend up front so the no-split-store guard (ADR 0063) can refuse a >1-shard
    # config on SQLite BEFORE any subprocess is spawned. --service-config is anchored the same way each
    # child resolves it; --db only sets the SQLite path, never the backend.
    #
    # anchor_under_root(None, ...) returns None (config/anchor.py), so this is safe when unset; each child
    # re-anchors the raw --service-config to the same path under the forwarded --project-root.
    service_config = anchor_under_root(args.service_config, root, cwd=cwd)
    # Each engine shard is started with the same --service-config, so each would refuse.
    if _missing_service_config_refused(
        service_config,
        fleet="Every engine shard would refuse to start; refusing to start the fleet.",
    ):
        return 2
    # `--env` goes into the settings as `serve` puts it (BACKLOG #2356), so one validated value
    # names the environment for every gate below, and a name `serve` refuses at load is refused
    # here. Each engine shard is still started with the flag itself.
    # --db goes in as [store].path, as the offline commands merge it (BACKLOG #5926): every engine
    # shard is started with a --db derived from it, which overrides the file's value, so the load
    # judges the path the shards use rather than one none of them reads. --db and --base-port go in
    # only when given, as `serve` passes its flags, so [store].path, [api].port and their MEFOR_
    # variables reach the engine shards when the flags are absent (BACKLOG #5817).
    supervise_cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        supervise_cli["store"] = {"path": args.db}
    if args.base_port is not None:
        # The load would refuse it as [api].port (BACKLOG #5769), naming a key the operator did not
        # write, so the flag is refused here under its own name.
        if not 0 <= args.base_port <= 65535:
            print(
                f"error: --base-port {args.base_port} is not a port from 0 to 65535; refusing to "
                "start the fleet.",
                file=sys.stderr,
            )
            return 2
        supervise_cli["api"] = {"port": args.base_port}
    if args.env is not None:
        supervise_cli["ai"] = {"environment": args.env}
    settings, detail = _load_service_settings(service_config, cli=supervise_cli)
    if settings is None:
        # Same rendering as `serve`, for the same reason: this is the stream NSSM captures to a file.
        print(f"error: {detail}", file=sys.stderr)
        return 2
    # Each engine shard's store path is derived from the merged [store].path, from --db or the
    # settings (BACKLOG #5817). The load already refused a SQLite path no anchor can place
    # (BACKLOG #5926): the raw --db went in unanchored, so the load tested the value itself.
    from messagefoundry.pipeline.supervisor import base_names_no_stem

    db_base = anchor_under_root(settings.store.path, root, cwd=cwd)
    assert db_base is not None  # [store].path is a str, never None
    if base_names_no_stem(settings.store.path) and not base_names_no_stem(db_base):
        # Joining "" or "." under the root gives the root itself, whose own name would become
        # each engine shard's stem (<root>_a, beside the root). A trailing "." names the same
        # directory, so the supervisor still refuses several engine shards, as it would the value
        # written, and one engine shard's --db still names the root.
        db_base += "/."
    # BACKLOG #5817: every engine shard's port counts up from [api].port (or --base-port, which
    # reaches it through the load and is range-checked above under its own name). The load refuses
    # a value outside 0 to 65535 (BACKLOG #5769), before the TLS renewal below writes anything. How
    # many engine shards the graph has is known only once the supervisor loads it, so the range
    # several of them need is checked there.

    # BACKLOG #1120: the protocol floor each shard's `serve` builds, for the same reason as the gate
    # below: every shard would refuse, and the supervisor would only restart them.
    floor = _floor_or_refusal("start the fleet", _protocol_floor)
    if floor is None:
        return 2
    # The same again for the client-certificate shim, when the settings ask each shard for one.
    if (
        _client_cert_shim_wanted(settings)
        and _floor_or_refusal(
            "start the fleet",
            functools.partial(
                _client_cert_shim, *floor, trusted_proxies=settings.api.trusted_proxies
            ),
        )
        is None
    ):
        return 2

    # BACKLOG #2356: the two checks `serve` makes next, in its order. The SQL Server driver, then
    # the environment gate (ADR 0017): a name, and a production tier for it. Every engine shard
    # would refuse on each, so the fleet is refused here in serve's words instead of being
    # spawned.
    if _sqlserver_extra_refused(settings):
        return 2
    environment = _environment_or_refusal(
        settings,
        fleet="Every engine shard would refuse to start; refusing to start the fleet.",
    )
    if environment is None:
        return 2
    env_name, production = environment

    # Vault BACKLOG #2701: the start-up code check each engine shard's `serve` makes, for the same
    # reason as the gates around it, and because the supervisor's own interpreter ran that code
    # too. The supervisor builds no loosening list, so its own reading is logged below, once the
    # start-file gate has passed. Each engine shard reports its own through `serve`. The reading
    # also searches the import path the engine shards inherit, so a module only they would run
    # refuses here.
    from messagefoundry.config.ai_policy import SecurityEnforcement
    from messagefoundry.startupcode import startup_loosenings, startup_posture, startup_refusal

    enforcing = settings.security.enforcement is SecurityEnforcement.ENFORCE
    startup = startup_posture()
    startup_refused = startup_refusal(startup)
    if startup_refused is not None and enforcing:
        print(
            f"error: {startup_refused}. An engine shard would refuse to start on it, or run it; "
            "refusing to start the fleet.",
            file=sys.stderr,
        )
        return 2
    # Vault BACKLOG #2700: the supervisor's OWN process. Its engine shards start with the
    # interface off (messagefoundry/childenv.py), so none of them would refuse on it.
    remote_debug_reading = remote_debug_posture()
    if _remote_debug_refused(
        settings, remote_debug_reading, enforcing=enforcing, what="start the fleet"
    ):
        return 2
    # The supervisor has no API and builds no loosening list, so its own reading is reported here,
    # and only after the refusal above (vault BACKLOG #3795 item 8): a fleet refused on the
    # reading does not first log it as a residual. One exception: where the engine's hook did not
    # answer, _remote_debug_refused logs `remote_debug_unguarded` before its refusal, on the log
    # stream (stdout here), while the refusal goes to stderr.
    security_lines: list[tuple[str, str]] = []
    remote_debug = remote_debug_loosening(remote_debug_reading)
    if remote_debug is not None:
        security_lines.append(remote_debug)
        logging.getLogger(__name__).warning(_SECURITY_LINE, *remote_debug)
    if settings.security.allow_remote_debugging:
        accepted = REMOTE_DEBUG_ACCEPTANCE_LOOSENING
        security_lines.append(accepted)
        logging.getLogger(__name__).warning(_SECURITY_LINE, *accepted)
    # Vault BACKLOG #2626 step 3: the settings-file and value-file check each engine shard's
    # `serve` makes next, at the same place among its gates. Without it here, a file another
    # account can write would refuse every engine shard, and the supervisor would only restart
    # them. The value file is anchored as each engine shard anchors it: the forwarded
    # --project-root, else [environments].base_dir.
    from messagefoundry.config.environments import resolve_values_base_dir

    fleet_refusal = "Every engine shard would refuse to start; refusing to start the fleet."
    env_base = resolve_values_base_dir(args.project_root or settings.environments.base_dir, cwd=cwd)
    env_file = _value_file_or_refusal(
        env_base, settings.environments.dir, env_name, lead="", fleet=fleet_refusal
    )
    if env_file is None or _start_files_refused(service_config, env_file, fleet=fleet_refusal):
        return 2
    for startup_entry in startup_loosenings(startup):
        security_lines.append(startup_entry)
        logging.getLogger(__name__).warning(_SECURITY_LINE, *startup_entry)

    # Vault BACKLOG #2595: the service-environment check each engine shard's `serve` makes. A
    # shard reads the same NSSM service as the supervisor, since that service is an ancestor of
    # both, so every shard would refuse on what `serve` refuses there: an engine secret, or (vault
    # #8212) any MEFOR_VALUE_* variable. Refused under every enforcement setting, as in `serve`.
    # Under enforce, also an engine secret other than a store key from outside its lists that the
    # machine-wide environment's registry key sets; and, where the engine found its service but
    # could not read its lists, a store key or another engine secret in this process's
    # environment under every setting. Both as in `serve`.
    from messagefoundry.serviceenv import (
        service_env_loosenings,
        service_env_posture,
        service_env_start_refusal,
    )

    service_env = service_env_posture()
    service_env_refused = service_env_start_refusal(service_env, enforcing=enforcing)
    if service_env_refused is not None:
        print(
            f"error: {service_env_refused}. Every engine shard would refuse to start; refusing to "
            "start the fleet.",
            file=sys.stderr,
        )
        return 2
    for service_env_entry in service_env_loosenings(service_env):
        security_lines.append(service_env_entry)
        logging.getLogger(__name__).warning(_SECURITY_LINE, *service_env_entry)

    # BACKLOG #2356: the two credential gates `serve` makes next, in its order. The
    # managed-identity gate, because the renewal below
    # opens the store with the credential it judges. Then the settings half of the
    # static-credential gate: its `settings:logging.forward` hop is the collector this process
    # forwards to, and the half reads settings only, so every engine shard reaches this verdict.
    if _managed_identity_refused(settings, enforcing=enforcing):
        return 2
    sc_outcome, sc_refused = _static_credential_settings_gate(settings, enforcing=enforcing)
    if sc_refused:
        return 2

    # BACKLOG #1916: the at-rest gate each shard's `serve` applies, checked once here and BEFORE the
    # renewal below. Renewing first and then refusing to audit it would replace the pair with no
    # audit row, and a fleet whose shards all refuse at their own gate would only restart them.
    from messagefoundry.config.settings import KEYLESS_REFUSED_BY_UNREAD_KEY

    keyless_gate = _keyless_store_gate(settings)
    if keyless_gate == KEYLESS_REFUSED_BY_UNREAD_KEY:
        print(
            f"error: {_unread_key_text(settings)} Every shard would refuse to start; refusing to "
            "start the fleet.",
            file=sys.stderr,
        )
        return 2
    if keyless_gate is not None:
        print(
            "error: no store key is set (MEFOR_STORE_ENCRYPTION_KEY, [store].encryption_key_file, or "
            "an external [store].key_provider such as 'vault') and the audited at-rest opt-out does "
            "not apply, so every shard would refuse to start keyless; refusing to start the fleet. "
            "Configure the key, or set the audited opt-out deliberately. The deciding setting is "
            f"{keyless_gate}.",
            file=sys.stderr,
        )
        return 2
    # The gate passed with no key, so the audited opt-out is what let the fleet through: its
    # AUDIT line is queued below (BACKLOG #5391 item 4).
    fleet_keyless = not _store_key_configured(settings)

    # Vault BACKLOG #2601: the two key-file checks each shard's `serve` makes, for the same reason
    # as the gates above: every shard would refuse, and the supervisor would only restart them. The
    # store key file is checked before the renewal below can open the store and read it.
    from messagefoundry.restricted_file import RestrictedFileError
    from messagefoundry.store.base import KeylessAuditChainRefused

    if not _store_key_file_gate(settings, enforcing=enforcing):
        return 2

    # BACKLOG #2356: the supervisor forwards its own log lines off-box, as each engine shard does.
    # Before this it logged to stdout only, so an engine shard crash loop left no copy off the
    # host. It passes the forwarding gates `serve` passes, in the same helper, and refuses the
    # fleet on the same refusals: every engine shard would refuse on them too. A refusal printed
    # to stderr here is still not forwarded; only log records are. Placed after the gates above,
    # as in `serve`, and before the renewal below, so a refused start changes nothing on disk.
    # The logging call is the bare one at the top plus the forwarder. `--env` is what each engine
    # shard is started with, so it names the environment here as well.
    #
    # Last before it, the posture steps `serve` takes there: the open-egress gate, the AUDIT line
    # for the `block_unlisted_outbound` opt-out, and the production DEBUG refusal. The engine
    # shards read `[logging].level` from the same settings, so each would refuse on it.
    #
    # BACKLOG #5391: the opt-out's AUDIT line is written on every way out of this span, a refusal or
    # a raise, the spool directory's evaluation included, until _start_logging's own guard takes it.
    #
    # BACKLOG #5391 item 4: first, the keyless-start AUDIT line, when the at-rest opt-out let the
    # fleet through with no store key at the gate above. Each engine shard's `serve` writes its
    # own, to its own handlers. This one is the supervisor's own record: the pair renewal below
    # opens the store keyless in this process when it re-mints the pair.
    posture_audit: list[str] = []
    if fleet_keyless:
        posture_audit.append(
            _keyless_start_audit_line(
                _keyless_opt_out_switches(settings),
                env_name=env_name,
                production=production,
                enforcing=enforcing,
                what="the at-rest opt-out accepts a keyless fleet start",
            )
        )
    try:
        posture_refused = _forwarder_posture_refused(
            settings,
            production=production,
            env_name=env_name,
            enforcing=enforcing,
            audit=posture_audit,
        )
        if posture_refused:
            _write_start_audit(posture_audit)
            return 2
        supervisor_spool_dir = _supervisor_forward_spool_dir(settings, db_base)
    except BaseException:
        _write_start_audit(posture_audit)
        raise
    forwarder_installed = False

    def configure_with_forwarder(forward: SyslogForward | None) -> bool:
        nonlocal forwarder_installed
        forwarder_installed = configure_logging("INFO", forward=forward)
        return forwarder_installed

    logging_refused = _start_logging(
        settings,
        env_name=env_name,
        enforcing=enforcing,
        spool_dir=supervisor_spool_dir,
        configure=configure_with_forwarder,
        pending_audit=posture_audit,
    )
    if logging_refused is not None:
        return logging_refused
    _log_static_credential_outcome(sc_outcome)
    # BACKLOG #1125: the supervisor's own store open and pair renewal can go through it too.
    from messagefoundry.transports.ambient_proxy import warn_ambient_proxy

    warn_ambient_proxy(logging.getLogger(__name__))
    if forwarder_installed:
        # The readings above were logged before a forwarder existed. Log them once more so the
        # off-box copy has them. With no forwarder installed this writes nothing.
        # Vault BACKLOG #2700: the AUDIT line the remote-debugging gate logged above, if any. First,
        # because the gate logged it ahead of every line in security_lines (vault BACKLOG #3795).
        if (
            fleet_audit := _remote_debug_audit(
                settings, remote_debug_reading, enforcing=enforcing, what="start the fleet"
            )
        ) is not None:
            _write_start_audit([f"{fleet_audit} (Logged again for the off-box forwarder.)"])
        for security_line in security_lines:
            logging.getLogger(__name__).warning(
                f"{_SECURITY_LINE} (Logged again for the off-box forwarder.)", *security_line
            )

    try:
        state_dir = _renew_api_tls_before_spawning(settings, db_base)
    except KeylessAuditChainRefused as exc:  # #1916: a named key the provider did not resolve
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RestrictedFileError as exc:  # the TLS key could not be created restricted
        print(f"error: {exc}; refusing to start the fleet.", file=sys.stderr)
        return 2
    if not _generated_tls_key_gate(settings, state_dir, enforcing=enforcing):
        return 2
    if not _operator_tls_key_gate(settings, state_dir, enforcing=enforcing):
        return 2

    # Vault BACKLOG #2368: a connection's own keep-forever retention override. Each engine shard's
    # `serve` refuses the whole graph on it, so the supervisor would only restart them. It is a
    # graph refusal, so it runs where the supervisor loads the graph, and is reported the way
    # that load's other refusals are. Refusal only: the AUDIT line belongs to the engine shards,
    # which each write their own.
    from messagefoundry.config.retention_classification import judge_keep_forever_overrides
    from messagefoundry.config.wiring import WiringError

    def refuse_keep_forever_overrides(registry: Registry) -> None:
        verdict = judge_keep_forever_overrides(
            registry,
            acknowledged=settings.retention.allow_unbounded_phi,
            enforcing=enforcing,
            env_name=env_name,
        )
        if verdict.refusal is not None:
            raise WiringError(
                f"{verdict.refusal}. Every engine shard would refuse this graph; refusing to "
                "start the fleet."
            )

    # BACKLOG #5894: asyncio.run's closing wait for its executor is bounded, not 300 s. The
    # interpreter's own exit still joins a worker thread that never returns (ADR 0037).
    return run_guarded(
        supervise(
            config,
            store_backend=settings.store.backend,
            db_base=db_base,
            base_port=settings.api.port,
            env=args.env,
            service_config=args.service_config,
            project_root=args.project_root,
            # BACKLOG #3314: the cap for the supervisor's own CRL reload, as an engine shard's.
            crl_max_reloads=settings.cert_monitor.crl_max_reloads,
            registry_guard=_chain_registry_guards(
                refuse_keep_forever_overrides,
                _fleet_connection_key_file_refusal(
                    _environment_values_reader(
                        base_dir=env_base,
                        dir_name=settings.environments.dir,
                        environment=env_name,
                    ),
                    enforcing=enforcing,
                ),
            ),
        ),
        default_executor=TeardownBoundedExecutor(),
    )


def _fleet_connection_key_file_refusal(
    env_values: Callable[[], Mapping[str, Any]], *, enforcing: bool
) -> Callable[[Registry], None] | None:
    """``supervise``'s refusal of a graph whose connection key files an engine shard would refuse
    (BACKLOG #3402). The supervisor judges the whole graph, before the engine-shard filter, and each
    engine shard then judges its own inbound connections and every outbound one at each load.
    Refusal only, so ``None`` under ``warn``, where each engine shard writes its own warning.
    ``env_values`` reads the values from disk, as each engine shard reads them when its engine is
    built; a shard's start then applies a value file in ``environments/`` from its own load's
    snapshot, so an edit in between is judged here on the earlier bytes. It reads files, so the
    supervisor calls it in a worker thread, as it does the rest of shard discovery."""
    if not enforcing:
        return None
    from messagefoundry.config.key_file_access import connection_key_file_problem
    from messagefoundry.config.wiring import WiringError

    def refuse(registry: Registry) -> None:
        problem = connection_key_file_problem(registry, env_values())
        if problem is not None:
            raise WiringError(
                f"{problem}. An engine shard would refuse this graph; refusing to start the fleet."
            )

    return refuse


def _validate(args: argparse.Namespace) -> int:
    from messagefoundry.config.wiring import Diagnostic, WiringError, validate_config

    resolved = _resolve_offline_anchor(args, env_file_check=False)
    if isinstance(resolved, int):
        return resolved
    config_dir, service_config = resolved
    unreadable: list[Diagnostic] = []
    try:
        env = _offline_env_values(args, config_dir, service_config)
    except WiringError as exc:
        # Reported beside the other problems; the graph is still validated, with no values.
        unreadable.append(Diagnostic(message=str(exc)))
        env = None
    if isinstance(env, int):
        return env  # the AC-3 refusal, already reported
    env_values = env
    diags = [*unreadable, *validate_config(config_dir, env_values=env_values)]
    if args.json:
        print(
            json.dumps(
                [{"message": d.message, "file": d.file, "severity": d.severity} for d in diags]
            )
        )
    elif not diags:
        print("OK: no problems found")
    else:
        for d in diags:
            print(f"{d.severity}: {d.file or '-'}: {d.message}")
    return 1 if diags else 0


def _graph(args: argparse.Namespace) -> int:
    from messagefoundry.config.graph import build_wiring_graph
    from messagefoundry.config.snapshot import ConfigDirMissing
    from messagefoundry.config.wiring import WiringError, display_settings, load_config

    # The missing-value-file refusal (exit 2) is the pre-check graph ran before --env read values:
    # under an explicit --project-root, from the settings-free dir read, so it still fires when the
    # settings do not load (vault BACKLOG #5554).
    resolved = _resolve_offline_anchor(args)
    if isinstance(resolved, int):
        return resolved
    config_dir, service_config = resolved
    # Past that refusal, graph reports a graph and does not gate one (BACKLOG #1648, and a Manager
    # decision for vault BACKLOG #5554): a settings or value-file failure under --env, and each
    # env() reference that does not resolve, is listed under env_problems beside the graph.
    env_read_problems: list[str] = []
    try:
        env = _offline_env_values(args, config_dir, service_config, value_file_check=False)
    except WiringError as exc:
        env_read_problems.append(str(exc))
        env = None
    assert not isinstance(env, int)  # value_file_check=False returns no exit code
    env_values = env
    try:
        # allow_empty: `graph` REPORTS a graph, it does not gate one (BACKLOG #1648), and its edges
        # come from Routers and Handlers, which a connection-less config still has. Refusing here
        # would make the reporting surface go dark on the config an operator most wants to look at.
        reg = load_config(config_dir, allow_empty=True)
    except (WiringError, ConfigDirMissing) as exc:
        # ConfigDirMissing is a FileNotFoundError, not a WiringError: uncaught, a missing --config
        # directory reached the last-resort CRITICAL floor instead of this envelope (BACKLOG #7107).
        return _emit_error(str(exc), as_json=args.json)
    # For the same reason an env() reference that does not resolve is reported beside the graph,
    # never instead of it. Keys only, never values.
    env_problems: list[str] | None = None
    if args.env is not None:
        env_problems = [
            *env_read_problems,
            *([] if env_values is None else reg.env_resolution_problems(env_values)),
        ]
    # Edges come from the one authoritative static extractor (ADR 0091 D1): AST-first with the
    # legacy string-constant scan as a fallback tier, provenance-tagged, plus reverse adjacency.
    # v1 fields ("handlers"/"sends" name lists, per-element file/line) are preserved unchanged;
    # v2 adds "edges"/"fed_by"/"receives_from"/"dynamic" and the top-level "version".
    graph = build_wiring_graph(reg)

    def edges_out(kind: str, name: str) -> list[dict[str, str]]:
        return [
            {
                "target": e.target,
                "target_kind": e.target_kind,
                "provenance": e.provenance,
                "relation": e.relation,
            }
            for e in sorted(graph.targets(kind, name), key=lambda e: (e.target_kind, e.target))
        ]

    def out_names(kind: str, name: str, target_kind: str) -> list[str]:
        return sorted({e.target for e in graph.targets(kind, name) if e.target_kind == target_kind})

    def in_names(kind: str, name: str, source_kind: str, relation: str | None = None) -> list[str]:
        return sorted(
            {
                e.source
                for e in graph.referrers(kind, name)
                if e.source_kind == source_kind and relation in (None, e.relation)
            }
        )

    data = {
        "version": 2,
        "inbound": [
            {
                "name": name,
                "type": c.spec.type.value,
                "settings": display_settings(c.spec.settings),
                "router": c.router,
                "ack_mode": c.ack_mode.value,
                "strict": c.validation.strict,
                # #233 (ADR 0111): present in the graph but never wired when False. Emitted so tooling
                # can tell a not-deployed connection (deployed=false) from a merely stopped one — the
                # static graph carries no lifecycle state otherwise (AC-3).
                "deployed": c.deployed,
                "file": c.source_file,
                "line": c.source_line,
                # Non-empty only for a pass-through (PT) inbound — the handlers that Send here.
                "receives_from": in_names("inbound", name, "handler"),
                # Non-empty only for a Loopback inbound — the outbounds whose reingress_to names it.
                "reingressed_from": in_names("inbound", name, "outbound", "reingress_to"),
                # True when a reply_from set to a non-string leaves this inbound's edges incomplete.
                # Never true on a graph load_config returned, which refuses one; only a registry
                # changed after the load can set it.
                "dynamic": graph.is_dynamic("inbound", name),
            }
            for name, c in reg.inbound.items()
        ],
        "outbound": [
            {
                "name": name,
                "type": c.spec.type.value,
                "settings": display_settings(c.spec.settings),
                # #233 (ADR 0111): see the inbound note above — distinguishes not-deployed from stopped.
                "deployed": c.deployed,
                "file": c.source_file,
                "line": c.source_line,
                "receives_from": in_names("outbound", name, "handler"),
                # The reingress_to back-edge into a Loopback inbound, when this outbound has one.
                "edges": edges_out("outbound", name),
                # The Http inbounds whose reply_from names this outbound (ADR 0154 D4).
                "replies_to": in_names("outbound", name, "inbound", "reply_from"),
                # True when a reingress_to set to a non-string leaves this outbound's edges incomplete.
                # Never true on a loaded graph either, as for the inbound flag above.
                "dynamic": graph.is_dynamic("outbound", name),
            }
            for name, c in reg.outbound.items()
        ],
        "routers": [
            {
                "name": n,
                **_fn_location(fn),
                "handlers": out_names("router", n, "handler"),
                "edges": edges_out("router", n),
                "fed_by": in_names("router", n, "inbound"),
                "dynamic": graph.is_dynamic("router", n),
            }
            for n, fn in sorted(reg.routers.items())
        ],
        "handlers": [
            {
                "name": n,
                **_fn_location(fn),
                "sends": out_names("handler", n, "outbound"),
                "edges": edges_out("handler", n),
                "fed_by": in_names("handler", n, "router"),
                "dynamic": graph.is_dynamic("handler", n),
            }
            for n, fn in sorted(reg.handlers.items())
        ],
    }
    if env_problems is not None:
        # Present only under --env, so a graph read without one keeps its shape.
        data["env_problems"] = env_problems
    _print_json(data, compact=args.json)
    return 0


def _fn_location(fn: object) -> dict[str, Any]:
    """File + line where a Router/Handler function is defined (for IDE go-to-definition)."""
    code = getattr(fn, "__code__", None)
    if code is None:
        return {"file": None, "line": None}
    return {"file": code.co_filename, "line": code.co_firstlineno}


def _redact_body(body: str) -> str:
    """Replace a PHI-bearing message body with a length placeholder.

    ``dryrun`` is a dev tool whose output is routinely piped to files/CI logs, so it must not emit
    full bodies (raw + would-send payloads) by default; ``--show-phi`` opts in. See docs/PHI.md §7.
    """
    return f"<redacted {len(body)} chars; pass --show-phi>" if body else body


def _snapshot_on_send_setting(service_config: str | None) -> bool:
    """Best-effort ``[pipeline].snapshot_on_send`` for the offline preview commands (#230 CLI parity).

    Loads the service settings the way ``serve`` resolves them (an explicit/anchored
    ``--service-config``, else ``./messagefoundry.toml`` only if present, ``MEFOR_*`` env overrides on
    top) and returns the loaded flag. When no settings load (no file, or one that won't
    parse/validate), fall back to the **Settings-model default (True)** — the posture of exactly the
    default, un-overridden engine — never a hardcoded ``False``, which would make the preview diverge
    from the engine this command exists to mirror (ADR 0104 §8.1). The exception is
    :class:`~messagefoundry.config.settings.SectionNameEnvError`, which is raised for the caller to
    report rather than fall back on."""
    from pydantic import ValidationError

    from messagefoundry.config.settings import (
        PipelineSettings,
        SectionNameEnvError,
        load_settings,
    )

    try:
        return load_settings(config_path=service_config).pipeline.snapshot_on_send
    except SectionNameEnvError:
        raise  # why: SectionNameEnvError's docstring
    except (FileNotFoundError, ValueError, ValidationError, OSError):
        return PipelineSettings().snapshot_on_send


def _simulate_all_egress_setting(service_config: str | None) -> bool:
    """Best-effort ``[shadow].simulate_all_egress`` for ``dryrun``'s frame check (vault BACKLOG
    #2824), loaded as :func:`_snapshot_on_send_setting` loads its flag: live treats a batch as shadow
    when this or the outbound's own ``simulate`` is set, and a shadow batch never rewrites its
    envelope. When no settings load it falls back to the ``ShadowSettings`` default, as that helper
    does; a :class:`~messagefoundry.config.settings.SectionNameEnvError` is raised for the caller."""
    from pydantic import ValidationError

    from messagefoundry.config.settings import (
        SectionNameEnvError,
        ShadowSettings,
        load_settings,
    )

    try:
        return load_settings(config_path=service_config).shadow.simulate_all_egress
    except SectionNameEnvError:
        raise  # why: SectionNameEnvError's docstring
    except (FileNotFoundError, ValueError, ValidationError, OSError):
        return ShadowSettings().simulate_all_egress


def _dryrun_loop_error(exc: ValueError | KeyError) -> str:
    """The text ``dryrun`` reports for an error that stopped its per-message loop.

    The loop runs after the fixtures are read, so its error may come from processing a message.
    The inbound-selection refusals are composed from connection names and keep their text: an
    operator needs it to choose ``--inbound``. Anything else is reported by class only, because
    ``str()`` of a ``ValueError`` or ``KeyError`` raised while reading a message can quote a field
    value, and the IDE shows this text as written (vault BACKLOG #1187)."""
    from messagefoundry.pipeline.dryrun import (
        AmbiguousInboundError,
        NoInboundError,
        UnknownInboundError,
    )

    if isinstance(exc, (AmbiguousInboundError, NoInboundError, UnknownInboundError)):
        return str(exc)
    return (
        f"dry-run stopped on an unexpected {type(exc).__name__} while processing a message; its "
        "text is withheld because it can quote message data"
    )


def _dryrun(args: argparse.Namespace) -> int:
    from messagefoundry.config.settings import SectionNameEnvError
    from messagefoundry.config.snapshot import ConfigDirMissing
    from messagefoundry.config.wiring import WiringError, load_config
    from messagefoundry.pipeline.dryrun import (
        dry_run,
        dry_run_reference_view,
        fixture_cap,
        read_messages,
    )
    from messagefoundry.redaction import safe_error

    resolved = _resolve_offline_anchor(args, env_file_check=False)
    if isinstance(resolved, int):
        return resolved
    config_dir, service_config = resolved
    env_values = _offline_env_or_exit(args, config_dir, service_config)
    if isinstance(env_values, int):
        return env_values
    try:
        reg = load_config(config_dir)
    except (WiringError, ConfigDirMissing) as exc:
        # As in _graph: a missing --config directory is not a WiringError (BACKLOG #7107).
        return _emit_error(str(exc), as_json=args.json)
    if env_values is not None and (problems := reg.env_resolution_problems(env_values)):
        # A preview in an environment the graph does not resolve in is refused. Keys only.
        return _emit_error(
            f"env() does not resolve for --env {args.env!r}: " + "; ".join(problems),
            as_json=args.json,
        )
    try:
        messages = read_messages(args.messages, cap=fixture_cap(reg))
    except (FileNotFoundError, ValueError) as exc:
        return _emit_error(str(exc), as_json=args.json)

    # #230 P4 (ADR 0104): preview under the engine's copy-on-Send posture, resolved from the service
    # settings serve would load, so a site's [pipeline] value reaches the preview; the library default,
    # True, is the PipelineSettings default and applies only where nothing is passed (BACKLOG #5794).
    try:
        snapshot_on_send = _snapshot_on_send_setting(service_config)
        # The frame check reads it as live does (vault BACKLOG #2824): a shadow batch never
        # rewrites its envelope, so the preview must know when every outbound is shadow.
        simulate_all_egress = _simulate_all_egress_setting(service_config)
    except SectionNameEnvError as exc:
        return _emit_error(str(exc), as_json=args.json)

    # Built once for the run, as `check` builds it, so each file-backed reference set is read once
    # rather than once per message (BACKLOG #6820). A loader fault the builder does not turn into a
    # skipped set ends the run naming its type alone, since it now sits outside dry_run's own guard,
    # which reported it as each message's ERROR.
    try:
        reference_view = dry_run_reference_view(reg)
    except Exception as exc:  # noqa: BLE001 - the type alone reaches the report
        return _emit_error(
            f"reference sets did not load for the preview ({type(exc).__name__})",
            as_json=args.json,
        )

    show_phi: bool = args.show_phi
    if not show_phi:
        print(
            "note: message bodies redacted; pass --show-phi to include raw/payloads (PHI)",
            file=sys.stderr,
        )

    # Traced dry-run (ADR 0072): a sys.settrace execution trace of each Router/Handler, byte-identical
    # in disposition/routing to a plain dryrun. Preview-only and additive — no dispatch change. Assigned
    # locals + msg writes are PHI, so they honor the same --show-phi gate.
    if args.trace is not None:
        from messagefoundry.pipeline.dryrun_trace import trace_dry_run

        traced: list[dict[str, Any]] = []
        try:
            for source, path, raw in messages:
                entry = trace_dry_run(
                    reg,
                    raw,
                    inbound=args.inbound,
                    show_phi=show_phi,
                    snapshot_on_send=snapshot_on_send,
                    reference_view=reference_view,
                    simulate_all_egress=simulate_all_egress,
                )
                traced.append({"source": source, "path": path, **entry})
        except (ValueError, KeyError) as exc:  # e.g. ambiguous/unknown --inbound
            return _emit_error(_dryrun_loop_error(exc), as_json=args.json)
        _print_json(traced, compact=args.json)
        return 0

    out: list[dict[str, Any]] = []
    try:
        for source, path, raw in messages:
            result = dry_run(
                reg,
                raw,
                inbound=args.inbound,
                snapshot_on_send=snapshot_on_send,
                reference_view=reference_view,
                simulate_all_egress=simulate_all_egress,
            )
            out.append(
                {
                    "source": source,
                    "path": path,
                    "inbound": result.inbound,
                    "disposition": result.disposition.value,
                    "message_type": result.message_type,
                    "control_id": result.control_id,
                    # The summary is PHI (MRN + patient name from PID-3/5), so gate it like raw/
                    # payloads — dryrun stdout is routinely piped to files/CI logs (review H-12).
                    "summary": result.summary if show_phi else None,
                    "handlers": result.handlers,
                    # A delivery a live MLLP or TCP send would refuse stays listed, marked `refused`,
                    # so --show-phi still shows the payload it refused (vault BACKLOG #2824).
                    "deliveries": [
                        {
                            "to": d.to,
                            "payload": d.payload if show_phi else _redact_body(d.payload),
                            "refused": d.refused,
                        }
                        for d in result.deliveries
                    ],
                    # Destinations a Handler addressed that are present but NOT deployed (#233,
                    # BACKLOG #1690). Printed beside `deliveries` because that list is empty for
                    # exactly these, and without the names a NOT_DEPLOYED row says what happened but
                    # not to which connection. Connection names carry no PHI, so no --show-phi gate.
                    "declined": result.declined,
                    # Declared state writes (ADR 0005). The value can be PHI (e.g. an MRN→anon
                    # mapping), so gate it behind --show-phi exactly like a delivery payload.
                    "state_ops": [
                        {
                            "namespace": s.namespace,
                            "key": s.key if show_phi else _redact_body(str(s.key)),
                            "value": s.value if show_phi else _redact_body(str(s.value)),
                        }
                        for s in result.state_ops
                    ],
                    # Declared metadata writes (ADR 0081, BACKLOG #1692). A SetMeta key and value are
                    # both message-derived in the general case, so both take the same --show-phi gate
                    # as a state write. Without this key a Handler's SetMeta was invisible here.
                    "meta_ops": [
                        {
                            "key": m.key if show_phi else _redact_body(str(m.key)),
                            "value": m.value if show_phi else _redact_body(str(m.value)),
                        }
                        for m in result.meta_ops
                    ],
                    # The error carries the Router/Handler's own `raise`, which can quote field
                    # values, so it takes the same --show-phi gate as `summary` (BACKLOG #1668).
                    # `safe_error`, not `_redact_body`: see its docstring for why the prose survives.
                    "error": safe_error(result.error, show_phi=show_phi),
                    "raw": result.raw if show_phi else _redact_body(result.raw),
                }
            )
    except (ValueError, KeyError) as exc:  # e.g. ambiguous/unknown --inbound
        return _emit_error(_dryrun_loop_error(exc), as_json=args.json)
    _print_json(out, compact=args.json)
    return 0


def _service(args: argparse.Namespace) -> int:
    """Control the engine's Windows service (ADR 0088). ``status`` queries state (no elevation);
    ``start``/``stop`` elevate once via UAC and wait for the elevated ``net`` command; ``install``
    runs scripts/service/install-service.ps1 elevated. The engine can't stop/start its *own* hosting
    service through the API, so this is a local, out-of-band CLI over the Windows SCM. Off Windows
    the actions are no-ops (return 1) and ``status`` prints ``unavailable``.

    A declined UAC prompt or a failed elevation exits 1 with the reason on stderr, so a wrapper
    script never reads a refused action as success (vault BACKLOG #2787). A service already in the
    requested state exits 0, so ``stop`` and ``start`` are idempotent."""
    import os

    from messagefoundry import service as svc

    action = args.action
    if action == "status":
        print(svc.service_state(args.name))
        return 0
    if action == "install":
        if args.env is None:
            print(
                "error: `service install` requires --env <name> (the active environment the service "
                "runs as, passed to install-service.ps1)",
                file=sys.stderr,
            )
            return 2
        if args.config is None:
            # The installer has no default config directory (vault BACKLOG #2626), so asking here
            # saves a UAC prompt that would only end at the installer's own refusal.
            print(
                "error: `service install` requires --config <dir> (the config directory the "
                "service loads, passed to install-service.ps1 as -Config)",
                file=sys.stderr,
            )
            return 2
        script = svc.install_script_path()
        if script is None:
            print(
                "error: could not locate scripts/service/install-service.ps1 (is the engine "
                "installed from a source checkout?)",
                file=sys.stderr,
            )
            return 2
        try:
            # Absolute here: the elevated installer starts in the system directory, so it would
            # resolve a relative path there rather than where the operator typed it.
            launched = svc.install_service(
                str(script),
                args.env,
                config=os.path.abspath(args.config),
                service_config=(
                    None if args.service_config is None else os.path.abspath(args.service_config)
                ),
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if launched is svc.ServiceControlOutcome.DISPATCHED:
            print(f"launched the elevated installer for environment {args.env!r}")
            return 0
        if launched is svc.ServiceControlOutcome.UNSUPPORTED:
            print("error: `service install` is Windows-only", file=sys.stderr)
        else:
            print(
                "error: the elevated installer did not launch: the UAC prompt was declined or the "
                "launch failed; nothing was installed",
                file=sys.stderr,
            )
        return 1
    # start / stop. Already in the requested state is success, not a failure: `net stop` of a stopped
    # service exits non-zero, and an operator script or the uninstall path that stops first must not
    # abort on it. Asked BEFORE elevating, so a no-op raises no UAC prompt, and again after a FAILED,
    # for a service that reached the state while this ran.
    wanted = "stopped" if action == "stop" else "running"
    already = f"service {args.name!r} is already {wanted}; nothing to {action}"
    if svc.service_state(args.name) == wanted:
        print(already)
        return 0
    try:
        outcome = svc.control_service_ex(action, args.name)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if outcome is svc.ServiceControlOutcome.DISPATCHED:
        print(f"elevated `net {action}` of service {args.name!r} completed")
        return 0
    if outcome is svc.ServiceControlOutcome.UNSUPPORTED:
        print(f"error: `service {action}` is Windows-only", file=sys.stderr)
    elif outcome is svc.ServiceControlOutcome.CANCELLED:
        print(
            f"error: the UAC prompt was declined; `service {action}` of {args.name!r} did not run",
            file=sys.stderr,
        )
    elif svc.service_state(args.name) == wanted:
        print(already)
        return 0
    else:
        print(
            f"error: `service {action}` of {args.name!r} failed: elevation failed, `net {action}` "
            "exited non-zero, or it did not finish in time; check `service status`",
            file=sys.stderr,
        )
    return 1


def _gen_key(_args: argparse.Namespace) -> int:
    from messagefoundry.store.crypto import generate_key

    # Print only the key (so it can be piped); set it as MEFOR_STORE_ENCRYPTION_KEY, never the file.
    print(generate_key())
    return 0


def _cert_fail(message: str, *, as_json: bool, code: int = 2) -> int:
    """Report a `cert` command failure. JSON mode emits ``{"error": …}`` on stdout (machine-readable),
    human mode prints ``error: …`` to stderr. Returns ``code`` (2 = config/hard error, 1 = soft error).
    The message must never carry key or passphrase material (scrubbed at the call site)."""
    if as_json:
        print(json.dumps({"error": message}))
    else:
        print(f"error: {message}", file=sys.stderr)
    return code


def _write_private_key(path: Path, pem: bytes) -> None:
    """Write a private-key PEM to a NEW file that is restricted from the moment it exists.

    The create is exclusive and carries the restriction itself (``restricted_file``): mode ``0o600``
    on POSIX, and on Windows an access list attached in the creating call. It is the same helper
    ``protect-key`` uses, and it fails closed (vault BACKLOG #2601). Raises ``FileExistsError`` when
    ``path`` already exists (never clobber a key), ``RestrictedFileError`` when the file cannot be
    created restricted, or ``OSError`` on write failure; in the last two cases nothing is left at
    ``path``. The PEM bytes are secret — never logged or surfaced in an exception."""
    from messagefoundry.restricted_file import write_restricted_file

    write_restricted_file(path, pem)


def _refuse_overwrite(kind: str, path: Path) -> str:
    """The failure line for a `cert` command that would replace an existing ``kind`` file."""
    return f"refusing to overwrite an existing {kind} file: {path} (remove it first)"


def _name_taken(path: Path) -> bool:
    """Whether anything holds ``path``, a link included, dangling or not. ``exists()`` follows a
    link, so a dangling one read as free, and on Windows the exclusive create then followed it and
    wrote outside ``--out-dir`` (vault BACKLOG #3514)."""
    return path.exists(follow_symlinks=False)


def _refusal_for_existing(files: list[tuple[Path, str]]) -> str | None:
    """The refusal for the first of ``files`` (``(path, kind)``) whose name is taken, else
    ``None``. A `cert` command checks before it writes any file, so a refusal leaves the directory
    as it was."""
    for path, kind in files:
        if _name_taken(path):
            return _refuse_overwrite(kind, path)
    return None


def _refuse_a_stale_ca_chain(ca_path: Path, verb: str, why: str) -> str | None:
    """The refusal for a run that writes no ca-chain.pem into a directory that holds one, else
    ``None``. That chain would sit beside a key it does not chain (vault BACKLOG #3514). ``why``
    is the sentence saying why this run has no chain to write. A setting may still name that
    chain, so the remedy offers another directory before removing it."""
    if not _name_taken(ca_path):
        return None
    return (
        f"refusing to {verb} beside an existing CA chain file: {ca_path}. {why}, so that chain "
        "does not belong to the new key (choose another --out-dir, or remove it first)"
    )


def _write_cert_files(
    out_dir: Path,
    key_path: Path,
    key_pem: bytes,
    public: list[tuple[Path, bytes, str]],
    *,
    as_json: bool,
) -> int | None:
    """Create ``out_dir``, write the private key, then each public PEM, every file NEW.

    ``public`` holds ``(path, pem, kind)``, ``kind`` naming the file in a refusal. Each create is
    exclusive, so a file that appeared after the caller's :func:`_refusal_for_existing` check is
    still never replaced. If a write fails or is interrupted, every file this run wrote is
    removed, the key included, and the failure line names any it could not remove. Returns
    ``None`` when every file is written, else the command's exit code (BACKLOG #3073; vault
    BACKLOG #3514 for `cert import`)."""
    # Imported up front, not in the cleanup arm: an import that failed there would skip the cleanup.
    # It rides out a brief Windows hold on a file, such as a scanner opening the new key.
    from messagefoundry.restricted_file import unlink_generated

    try:
        # POSIX: owner-only whatever the umask, because the key-file gate refuses a key in a
        # directory a group may write (vault BACKLOG #5636). Windows: no mode, so the directory
        # inherits its parent's access list, which a mode would replace with a protected one.
        if sys.platform == "win32":
            out_dir.mkdir(parents=True, exist_ok=True)
        else:
            out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        return _cert_fail(f"cannot create --out-dir {str(out_dir)!r}: {exc}", as_json=as_json)
    written: list[Path] = []
    path, kind = key_path, "key"
    # One try over every write, so an interrupt anywhere between them, even between two files,
    # still cleans up. BaseException for that reason; anything but an OSError is re-raised.
    try:
        _write_private_key(key_path, key_pem)  # on an OSError it leaves nothing at key_path
        written.append(key_path)
        for entry in public:
            path, pem, kind = entry  # path and kind name the file a failure line reports
            with path.open("xb") as fh:
                written.append(path)
                fh.write(pem)
    except BaseException as exc:
        # Remove only what THIS run wrote, never a file that was already there.
        removed: list[str] = []
        left: list[str] = []
        for done in written:
            try:
                unlink_generated(done)
            except FileNotFoundError:
                continue  # already gone, so nothing is left to remove
            except OSError:
                left.append(str(done))
            else:
                removed.append(str(done))
        if not isinstance(exc, OSError):
            raise
        reason = (
            _refuse_overwrite(kind, path)
            if isinstance(exc, FileExistsError)
            else f"cannot write {path}: {exc}"
        )
        if removed:
            reason += f"; removed {', '.join(removed)}, which this run wrote"
        if left:
            them = "it" if len(left) == 1 else "them"
            reason += f"; could not remove {', '.join(left)}, so remove {them} before running again"
        return _cert_fail(reason, as_json=as_json)
    return None


def _cert(args: argparse.Namespace) -> int:
    """`cert` command group (BACKLOG #71/#72) — dispatch to import / inventory / self-signed."""
    if args.cert_command == "import":
        return _cert_import(args)
    if args.cert_command == "inventory":
        return _cert_inventory(args)
    return _cert_self_signed(args)


def _cert_import(args: argparse.Namespace) -> int:
    """`cert import` — import a PKCS#12/.pfx bundle into the PEM files the TLS loaders read.

    The bundle passphrase comes ONLY from ``MEFOR_PFX_PASSWORD``. Unset means ``password=None``, which
    only an unencrypted bundle with no MAC can use (BACKLOG #1352). Set but empty is the empty
    passphrase, so a bundle whose PBMAC1 MAC used one can be imported (BACKLOG #2456). It is never
    a CLI arg and never echoed. A bad password / malformed bundle is
    reported with a scrubbed message so the passphrase can never leak. cert.pem + ca-chain.pem are
    public; key.pem is written by :func:`_write_private_key`. It refuses an existing cert.pem,
    key.pem or ca-chain.pem before it writes, and if a file is not written, the files this run
    wrote are removed (:func:`_write_cert_files`)."""
    import os

    from messagefoundry import pki

    pfx_path = Path(args.pfx)
    out_dir = Path(args.out_dir)
    try:
        pfx_bytes = pfx_path.read_bytes()
    except OSError as exc:
        return _cert_fail(f"cannot read --pfx {args.pfx!r}: {exc}", as_json=args.json)

    pw_env = os.environ.get("MEFOR_PFX_PASSWORD")
    password = None if pw_env is None else pw_env.encode()
    from messagefoundry.keywrap import KeyWrapRefused

    try:
        key, cert, cas = pki.load_pkcs12(pfx_bytes, password)
    except KeyWrapRefused as exc:
        # BACKLOG #1352 / #1171: a weak or unreadable wrap. Checked before any decryption, and the
        # text names the setting and the re-export command, never the passphrase or the bundle.
        return _cert_fail(str(exc), as_json=args.json)
    except Exception:
        # NEVER surface the underlying exception text — a bad-password/decrypt error must not leak the
        # passphrase into stderr/logs/CI. The failure cause is intentionally generic.
        return _cert_fail(
            "could not load the PKCS#12 bundle (wrong MEFOR_PFX_PASSWORD, or not a valid .pfx)",
            as_json=args.json,
        )

    if cert is None:
        return _cert_fail("the PKCS#12 bundle contains no certificate", as_json=args.json)
    if key is None:
        return _cert_fail("the PKCS#12 bundle contains no private key", as_json=args.json)

    cert_path = out_dir / "cert.pem"
    key_path = out_dir / "key.pem"
    ca_path = out_dir / "ca-chain.pem"
    public = [(cert_path, pki.cert_to_pem(cert), "certificate")]
    if cas:
        public.append((ca_path, pki.ca_chain_to_pem(cas), "CA chain"))
    # Refuse before writing any file (vault BACKLOG #3514). cert.pem and ca-chain.pem were replaced
    # without a word, as `cert self-signed` replaced cert.pem (#3073). An earlier ca-chain.pem is
    # refused even when this bundle carries no CA, or it would sit beside a key it does not chain.
    # The second check reaches an existing ca-chain.pem only when the bundle has no CA to write.
    refusal = _refusal_for_existing(
        [(path, kind) for path, _pem, kind in public] + [(key_path, "key")]
    ) or _refuse_a_stale_ca_chain(ca_path, "import", "This bundle carries no CA certs")
    if refusal is not None:
        return _cert_fail(refusal, as_json=args.json)

    failed = _write_cert_files(out_dir, key_path, pki.key_to_pem(key), public, as_json=args.json)
    if failed is not None:
        return failed

    result: dict[str, object] = {
        "cert": str(cert_path),
        "key": str(key_path),
        "ca_chain": str(ca_path) if cas else None,
        "ca_count": len(cas),
    }
    if args.json:
        _print_json(result, compact=True)
    else:
        _safe_print(f"Imported .pfx into {out_dir}:")
        _safe_print(f"  cert:     {cert_path}")
        _safe_print(f"  key:      {key_path} (private; {_key_protection()})")
        if cas:
            _safe_print(f"  ca-chain: {ca_path} ({len(cas)} CA cert(s))")
        else:
            _safe_print("  ca-chain: (none — the bundle carried no CA certs)")
    return 0


def _cert_inventory(args: argparse.Namespace) -> int:
    """`cert inventory` — read-only listing of cert facts (subject/issuer/notAfter/SAN/days/expired).

    Sources (at least one required): explicit ``--cert PATH`` (repeatable, always included), the
    ``[api]`` TLS material of ``--service-config``, and/or the wired TLS certs of ``--config``
    (loaded like ``validate``/``graph`` via ``load_config`` → ``certs_from_registry``). Reads only
    public certs. An unreadable/unparseable cert is reported per-row (no secret text) and makes the
    command exit 1.

    CRL files get their own rows, marked ``"kind": "crl"``, with the soonest ``nextUpdate`` in the
    file under ``not_after``: an inbound
    connection's ``tls_crl_file`` from ``--config``, and the settings-level CRL files from
    ``--service-config`` (``crls_from_settings``, BACKLOG #299), the same set the expiry monitor
    watches.

    ``--service-config`` additionally makes ``--json`` emit an ``api_tls`` object -- the scheme the
    API bind serves and the certificate it presents. **That is what a CLIENT needs and could not get
    anywhere else** (BACKLOG #1695): since ADR 0172 an engine with no operator chain configured mints
    a self-signed pair beside its store, and a client with no way to name that file cannot verify the
    handshake. Reporting it engine-side keeps the generated filename and the ``[store].path`` rule in
    ONE language -- a client re-deriving either is a copy that drifts."""
    import time

    from messagefoundry import pki
    from messagefoundry.api.tls import ApiTlsPlan, generated_state_dir, plan_api_tls_material
    from messagefoundry.pipeline.cert_expiry import (
        MonitoredCert,
        certs_from_registry,
        monitored_files_from_settings,
    )

    explicit = args.cert or []
    if not explicit and not args.config and not args.service_config:
        return _cert_fail(
            "no certificate source: pass --cert PATH (repeatable), --config DIR and/or "
            "--service-config FILE",
            as_json=args.json,
        )

    # Rows to read — explicit --cert first (label = the path), then the wired TLS certs, then the
    # settings-level CRL and pin files. A row's `kind` picks the parser: a CRL read as a certificate
    # is a parse error, which is what the inbound CRLs from the registry used to produce here.
    rows: list[MonitoredCert] = [MonitoredCert(p, p) for p in explicit]

    api_plan: ApiTlsPlan | None = None
    cert_present = False
    served: str | None = None
    client_certs: Sequence[str] = ()
    settings_monitored_files: list[MonitoredCert] = []
    if args.service_config:
        # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
        settings, detail = _load_service_settings(args.service_config)
        if settings is None:
            return _cert_fail(f"cannot load --service-config: {detail}", as_json=args.json)
        # The generated pair sits beside the store serve opens, so anchor its path the way serve
        # does first, or a site running this away from base_dir is told about a stray pair (#5926).
        from messagefoundry.config.anchor import anchor_settings_store_path

        anchor_settings_store_path(settings, cwd=Path.cwd())
        # The cert the bind SERVES with, which is no longer the same question as
        # `[api].tls_cert_file`.
        api_plan = plan_api_tls_material(
            settings.api, state_dir=generated_state_dir(settings.store.path)
        )
        # Stat-ed ONCE: the JSON's `cert_present` and the decision below must not be able to
        # disagree. Minting between two separate checks would report a certificate as present that
        # the `certs` list omitted, and the IDE's reader trusts exactly that pairing.
        cert_present = api_plan.cert_file is not None and Path(api_plan.cert_file).exists()
        # An OPERATOR cert is inventoried even when it is not there -- a configured path that does
        # not resolve is a real fault and earns its error row. A GENERATED one that is not there yet
        # is not a fault: the engine has simply never started, so listing it would turn a clean
        # inventory red for no defect. Either way `api_tls` below still reports the path.
        if api_plan.source == "operator" or cert_present:
            served = api_plan.cert_file
        # ASVS 6.4.5: inventory the service-caller certs the operator listed, too.
        client_certs = settings.api.tls_client_cert_files
        # BACKLOG #299, vault #2223: the same settings-level CRL and pin files the engine's expiry
        # monitor watches, from the one helper serve calls.
        settings_monitored_files = monitored_files_from_settings(settings)

    reg = None
    if args.config:
        from messagefoundry.config.wiring import WiringError, load_config

        try:
            # allow_empty: a read-only inventory (BACKLOG #1648). Refusing here would also drop the
            # API / service-caller cert pairs resolved from settings just above, so an operator would
            # lose unrelated expiry output because the graph happens to declare no connection.
            reg = load_config(args.config, allow_empty=True)
        except (WiringError, FileNotFoundError, OSError) as exc:
            return _cert_fail(f"cannot load --config: {exc}", as_json=args.json)

    rows.extend(certs_from_registry(reg, served, client_certs))
    rows.extend(settings_monitored_files)

    now = time.time()
    entries: list[dict[str, object]] = []
    had_error = False
    for row in rows:
        label, path = row.label, row.path
        try:
            pem = Path(path).read_bytes()
            parsed: pki.CertFacts | pki.CrlFacts = (
                pki.read_soonest_crl_facts(pem, now=now)
                if row.kind == "crl"
                else pki.read_cert_facts(pem, now=now)
            )
        except FileNotFoundError:
            had_error = True
            entries.append({"label": label, "path": path, "error": "file not found"})
            if not args.json:
                _safe_print(f"{label}  [{path}]  ERROR: file not found")
            continue
        except Exception:
            # Any read/parse failure → a generic per-row error (the documented contract), matching the
            # expiry monitor's own broad guard. Broad on purpose: cryptography can raise non-ValueError
            # types on odd certs (e.g. UnsupportedAlgorithm at load). Generic message ONLY — never echo
            # cryptography's exception text (defense in depth if a key file is pointed at by mistake; the
            # inventory must not surface private material).
            had_error = True
            msg = "could not read or parse " + ("CRL" if row.kind == "crl" else "certificate")
            entries.append({"label": label, "path": path, "error": msg})
            if not args.json:
                _safe_print(f"{label}  [{path}]  ERROR: {msg}")
            continue
        if isinstance(parsed, pki.CrlFacts):
            # Every read row carries `kind`, since a CRL row has no subject or SAN, and an inbound
            # connection's cert and CRL rows share a label. The expiry sits under `not_after`, the
            # key every row uses, although for a CRL it is the soonest nextUpdate in the file.
            entries.append(
                {
                    "label": label,
                    "path": path,
                    "kind": "crl",
                    "issuer": parsed.issuer,
                    "not_after": parsed.next_update_iso,
                    "days_remaining": parsed.days_remaining,
                    "expired": parsed.expired,
                }
            )
            if not args.json:
                flag = "EXPIRED" if parsed.expired else f"{parsed.days_remaining} day(s) remaining"
                _safe_print(f"{label}  [{path}]  (CRL)")
                _safe_print(f"  issuer:     {parsed.issuer}")
                _safe_print(f"  nextUpdate: {parsed.next_update_iso}  ({flag})")
            continue
        facts = parsed
        entries.append(
            {
                "label": label,
                "path": path,
                "kind": "cert",
                "subject": facts.subject,
                "issuer": facts.issuer,
                "not_after": facts.not_after_iso,
                "sans": facts.sans,
                "days_remaining": facts.days_remaining,
                "expired": facts.expired,
            }
        )
        if not args.json:
            flag = "EXPIRED" if facts.expired else f"{facts.days_remaining} day(s) remaining"
            _safe_print(f"{label}  [{path}]")
            _safe_print(f"  subject:  {facts.subject}")
            _safe_print(f"  issuer:   {facts.issuer}")
            _safe_print(f"  notAfter: {facts.not_after_iso}  ({flag})")
            _safe_print(f"  SAN(DNS): {', '.join(facts.sans) if facts.sans else '(none)'}")

    if args.json:
        result: dict[str, object] = {"certs": entries}
        if api_plan is not None:
            result["api_tls"] = {
                "scheme": api_plan.scheme,
                "source": api_plan.source,
                "cert": api_plan.cert_file,
                "cert_present": cert_present,
            }
        _print_json(result, compact=True)
    elif api_plan is not None:
        where = api_plan.cert_file or "(none — a reverse proxy terminates TLS in front)"
        _safe_print(f"API bind: serves {api_plan.scheme}")
        _safe_print(f"  certificate ({api_plan.source}): {where}")
        if api_plan.source == "generated" and not cert_present:
            _safe_print("  not minted yet — the engine writes it on its first run")
    elif not entries:
        _safe_print("no certificates to inventory")
    return 1 if had_error else 0


#: What `cert self-signed` says its pair is, in the console note and the --json `note` alike, so
#: those two cannot drift. The parser help is worded separately. BACKLOG #1276, owner override
#: 2026-08-16; the substance of api/tls.py's PLACEHOLDER docstring, not a copy of it.
_SELF_SIGNED_PLACEHOLDER_NOTE = (
    "self-signed, so no chain of trust: better than cleartext, worse than an operator-supplied "
    "chain. A placeholder to replace, not an endorsed production terminator"
)


def _key_protection() -> str:
    """How :func:`_write_private_key` restricts key.pem on THIS platform, for the console line."""
    if sys.platform == "win32":
        return "restricted to SYSTEM, Administrators and this account"
    return "mode 0600"


def _san_labels(names: list[str]) -> str:
    """Label each SAN as the certificate holds it, ``IP:`` or ``DNS:``. It asks the minting
    classifier, ``pki._general_names``, so the console cannot disagree with the minted file."""
    import ipaddress

    from messagefoundry import pki

    # An iPAddress entry's value is an ipaddress object and a DNSName's a str. Testing the value
    # keeps `cryptography` out of this module, which the crypto inventory gate holds it to.
    ip_types = (ipaddress.IPv4Address, ipaddress.IPv6Address)
    return ", ".join(
        f"IP:{gn.value}" if isinstance(gn.value, ip_types) else f"DNS:{gn.value}"
        for gn in pki._general_names(names)
    )


def _cert_self_signed(args: argparse.Namespace) -> int:
    """`cert self-signed` — mint a self-signed EC P-384 cert+key, a TLS PLACEHOLDER.

    Writes cert.pem + key.pem to ``--out-dir``. It refuses an existing cert.pem, key.pem or
    ca-chain.pem before it mints, and both writes are exclusive, so a file that appears meanwhile
    is still never replaced. If cert.pem is not written, the files this run wrote are removed,
    and the failure line names any it could not remove. Prints :data:`_SELF_SIGNED_PLACEHOLDER_NOTE` (ADR 0172)."""
    from messagefoundry import pki

    if args.days <= 0:
        return _cert_fail("--days must be a positive integer", as_json=args.json)
    out_dir = Path(args.out_dir)
    cert_path = out_dir / "cert.pem"
    key_path = out_dir / "key.pem"
    # Checked before the mint, so a refused run generates no key. A ca-chain.pem an earlier `cert
    # import` left is refused too, as that command refuses it (vault BACKLOG #3514).
    refusal = _refusal_for_existing(
        [(cert_path, "certificate"), (key_path, "key")]
    ) or _refuse_a_stale_ca_chain(
        out_dir / "ca-chain.pem", "mint", "A self-signed certificate has no CA chain"
    )
    if refusal is not None:
        return _cert_fail(refusal, as_json=args.json)

    sans = args.san or []
    try:
        cert_pem, key_pem = pki.make_self_signed(args.cn, sans, args.days)
    except OverflowError:
        # The validity end falls past the last date a datetime can hold.
        return _cert_fail(
            f"cannot mint the certificate: --days {args.days} is too large, it ends after the "
            "year 9999",
            as_json=args.json,
        )
    except ValueError as exc:
        # A common name over 64 characters, or a common name or --san not in ASCII. The text
        # names the rejected value and never carries key material.
        return _cert_fail(f"cannot mint the certificate: {exc}", as_json=args.json)

    failed = _write_cert_files(
        out_dir, key_path, key_pem, [(cert_path, cert_pem, "certificate")], as_json=args.json
    )
    if failed is not None:
        return failed

    names = list(dict.fromkeys([args.cn, *sans]))
    result: dict[str, object] = {
        "cert": str(cert_path),
        "key": str(key_path),
        "cn": args.cn,
        "sans": names,
        "days": args.days,
        "note": _SELF_SIGNED_PLACEHOLDER_NOTE,
    }
    if args.json:
        _print_json(result, compact=True)
    else:
        _safe_print(f"Wrote a self-signed PLACEHOLDER certificate to {out_dir}:")
        _safe_print(f"  cert: {cert_path}")
        _safe_print(f"  key:  {key_path} (private; {_key_protection()})")
        _safe_print(f"  CN={args.cn}  SAN={_san_labels(names)}  valid {args.days} day(s)")
        _safe_print(f"  NOTE: {_SELF_SIGNED_PLACEHOLDER_NOTE}.")
    return 0


def _protect_key(args: argparse.Namespace) -> int:
    """DPAPI-protect the store encryption key to a file (WP-11d, ASVS 13.3.1; Windows-only).

    Source: ``--generate`` mints a fresh key (also printed once to stderr so it can be backed up
    offline — the machine-bound file is unrecoverable if the host is lost); otherwise the key is read
    from ``MEFOR_STORE_ENCRYPTION_KEY``. The file is CREATED with a tight DACL, in the call that creates
    it: SYSTEM (a LocalSystem service), Administrators and the minting owner, plus READ for
    ``--grant-account`` (a virtual / gMSA service account). So the service account, not just the
    minting admin, can read the key at startup, and the file never exists with the directory's
    inherited access (vault BACKLOG #2601).

    Fails closed: if the file cannot be created that way, or ``--out`` already exists, the command
    exits non-zero, writes no file and prints no success line. A generated key is printed only once
    the file that holds it exists.
    """
    import base64
    import os
    from pathlib import Path

    from messagefoundry.secrets_dpapi import DpapiError, DpapiUnavailable, protect_key_to_file
    from messagefoundry.store.crypto import generate_key

    if args.generate:
        key_b64 = generate_key()
    else:
        key_b64 = os.environ.get("MEFOR_STORE_ENCRYPTION_KEY", "").strip()
        if not key_b64:
            print(
                "error: no key to protect — set MEFOR_STORE_ENCRYPTION_KEY, or pass --generate to "
                "mint a fresh one",
                file=sys.stderr,
            )
            return 2

    try:
        raw = base64.b64decode(key_b64, validate=True)
    except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
        raw = b""
    if len(raw) != 32:
        print(
            "error: the key must be base64 of 32 bytes (use `gen-key` or --generate)",
            file=sys.stderr,
        )
        return 2

    out = Path(args.out)
    # Machine-scope DPAPI lets any host principal decrypt, so the file's access list is the control.
    # The restricted create always names SYSTEM and Administrators; --grant-account adds read for a
    # virtual / gMSA service account, without which the service would fail closed at startup
    # (DpapiError).
    grants = [args.grant_account] if args.grant_account else []
    try:
        protect_key_to_file(key_b64, out, machine_scope=not args.user, read_grants=grants)
    except DpapiUnavailable as exc:
        print(
            f"error: {exc}. protect-key is Windows-only; on other platforms keep the key in "
            "MEFOR_STORE_ENCRYPTION_KEY.",
            file=sys.stderr,
        )
        return 2
    except FileExistsError:
        print(
            f"error: refusing to overwrite an existing file: {out}. No key file was written. "
            "Choose a new --out path, or remove that file first if no store still needs its key.",
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        # The file could not be created restricted, or the write failed. Either way the helper
        # removed what it created, so there is nothing to print a success line about.
        print(f"error: cannot write {out}: {exc}. No key file was written.", file=sys.stderr)
        return 2
    except DpapiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.generate:
        print(
            "Generated a new store key. BACK IT UP OFFLINE — the protected file is bound to this "
            f"machine and cannot be recovered if the host is lost:\n  {key_b64}",
            file=sys.stderr,
        )
    granted = f", and {args.grant_account!r} may read it" if args.grant_account else ""
    print(
        f"Wrote DPAPI-protected key to {out} (restricted to SYSTEM, Administrators and this "
        f"account{granted}).\n"
        f"Next: set [store].encryption_key_file = {str(out)!r} and unset MEFOR_STORE_ENCRYPTION_KEY. "
        "Leave [store].key_provider at 'auto' or set it to 'dpapi'; 'env' ignores the file. "
        "If the engine runs as a virtual / gMSA account (not LocalSystem), the file must be "
        "created with --grant-account '<that account>' so the service can read the key at "
        "startup. protect-key does not replace a file, so to add the grant, delete this file and "
        "run protect-key again with the SAME key in MEFOR_STORE_ENCRYPTION_KEY, not --generate."
    )
    return 0


#: The PowerShell 5.1 encoding hint both audit-verify file flags print on a read refusal.
_UTF16_HINT = "PowerShell 5.1's '>' writes UTF-16 — pipe to 'Set-Content -Encoding utf8' there."


def _resolve_expected_anchor(args: argparse.Namespace) -> tuple[int, str] | None | int:
    """The anchor for ``audit-verify``, or the exit code 2 if the flags are unusable.

    Returns ``None`` when neither flag was given (an unanchored verify, the historical behaviour).
    Argparse's mutually-exclusive group has already refused both-at-once.
    """
    # The reader AND the parser live in the store package beside the comparators and `audit_anchor()`
    # itself, because the engine's `[integrity].audit_anchor_file` startup check consumes the SAME
    # artifact (BACKLOG #328). A copy here would be the one place a later hardening -- of the refusals,
    # the encoding handling, or the byte bound -- could reach the CLI and miss the engine.
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.store import (
        AUDIT_ANCHOR_FORM,
        AuditAnchorError,
        parse_audit_anchor,
        read_audit_anchor_file,
    )

    raw: str | None
    if args.expected_anchor_file is not None:
        try:
            raw = read_audit_anchor_file(args.expected_anchor_file)
        except (OSError, UnicodeDecodeError) as exc:
            # `UnicodeDecodeError` subclasses `ValueError`, NOT `OSError` — catching only the latter
            # let a mis-encoded file raise an unhandled traceback and exit 1, the SAME code
            # `audit-verify` returns for a BROKEN CHAIN, so a compliance job keying on exit codes
            # would have read a file-encoding problem as a detected tamper. PowerShell 5.1's `>`
            # writes UTF-16LE, so this is the likely file, not an exotic one.
            print(
                f"error: cannot read --expected-anchor-file {args.expected_anchor_file!r}: "
                f"{codec_safe_str(exc)}. "
                f"It must be a UTF-8 text file holding the COUNT:HEAD line; {_UTF16_HINT}",
                file=sys.stderr,
            )
            return 2
    else:
        raw = args.expected_anchor
    if raw is None:
        return None
    if args.expected_anchor_file is not None and not raw.strip():
        # An empty file and a blank first line alike: the anchor is read from line 1 only.
        print(
            f"error: --expected-anchor-file {args.expected_anchor_file!r}: line 1 is empty; the "
            "COUNT:HEAD line must be the file's first line",
            file=sys.stderr,
        )
        return 2
    try:
        return parse_audit_anchor(raw)
    except AuditAnchorError as exc:
        if args.expected_anchor_file is None:
            print(f"error: {exc}", file=sys.stderr)  # the operator typed it, so it is quoted
        else:
            # Never the file's text (vault BACKLOG #2612): a path typo'd onto a key file, a config
            # or a captured message would put its first line on the job's output. The line number
            # and a reason that quotes nothing are enough to find the fault in an editor.
            print(
                f"error: malformed --expected-anchor-file line 1: {exc.reason} — "
                f"{AUDIT_ANCHOR_FORM}",
                file=sys.stderr,
            )
        return 2


#: How much of an ``--expected-rows-file`` is read before it is refused: a bound against a path typo'd
#: onto something that is not a pair file, not a size any deployment was measured against. A pair line
#: is about 72 bytes, so this holds over three million pairs; the walk itself already loads every
#: audit row into memory, which a log that size dwarfs.
_AUDIT_ROWS_FILE_MAX_BYTES = 256 * 1024 * 1024


def _resolve_expected_rows(args: argparse.Namespace) -> list[tuple[int, str]] | int:
    """The ``(seq, row_hash)`` pairs for ``audit-verify``, or the exit code 2 if one is unusable
    (vault BACKLOG #2612). An empty list when neither flag was given.

    Each pair is parsed by :func:`parse_audit_row_pair`, which shares the anchor parser's count
    grammar and head rule: it refuses at least a malformed seq and a hex head that is not 64
    characters, and passes a
    ``vault:v`` head through unchecked, at the cost
    :func:`~messagefoundry.store.store._audit_head_shape` states. A refusal for a ``--expected-row``
    value quotes it, since the operator typed it; one for a file line names the line number and a
    reason that quotes nothing, so a path typo'd onto another file does not put that file's content
    on the job's output.
    """
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.store import (
        AUDIT_ROW_PAIR_FORM,
        AuditRowPairError,
        parse_audit_row_pair,
        read_bounded_utf8_lines,
    )

    #: Each pair with where it came from, by position and never by content, for the refusal below:
    #: ``-n`` is the n-th ``--expected-row``, ``n`` is line n of the file. An int, not a label, so a
    #: file of millions of pairs carries no string per pair.
    pairs: list[tuple[int, str, int]] = []
    for number, text in enumerate(args.expected_row or (), start=1):
        try:
            pairs.append((*parse_audit_row_pair(text), -number))
        except AuditRowPairError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    path = args.expected_rows_file
    if path is None:
        return _refuse_contradictory_pairs(pairs)
    try:
        lines = read_bounded_utf8_lines(
            path,
            _AUDIT_ROWS_FILE_MAX_BYTES,
            too_large=f"the file is larger than {_AUDIT_ROWS_FILE_MAX_BYTES // 2**20} MiB",
        )
    except (OSError, UnicodeDecodeError) as exc:
        # `UnicodeDecodeError` is a `ValueError`: uncaught it would exit 1, a broken chain's code.
        # The encoding hint goes only on the error it explains.
        hint = (
            f" It must be a UTF-8 text file of SEQ:ROW_HASH lines; {_UTF16_HINT}"
            if isinstance(exc, UnicodeDecodeError)
            else ""
        )
        print(
            f"error: cannot read --expected-rows-file {path!r}: {codec_safe_str(exc)}.{hint}",
            file=sys.stderr,
        )
        return 2
    before = len(pairs)
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            pairs.append((*parse_audit_row_pair(line), number))
        except AuditRowPairError as exc:
            print(
                f"error: malformed --expected-rows-file line {number}: {exc.reason} — "
                f"{AUDIT_ROW_PAIR_FORM}",
                file=sys.stderr,
            )
            return 2
    if len(pairs) == before:
        # Refused, not read as "nothing to compare": a job pointed at an empty export would
        # otherwise report a clean walk with no witness checked, which is what the flag is for.
        print(f"error: --expected-rows-file {path!r} holds no SEQ:ROW_HASH line", file=sys.stderr)
        return 2
    return _refuse_contradictory_pairs(pairs)


def _refuse_contradictory_pairs(pairs: list[tuple[int, str, int]]) -> list[tuple[int, str]] | int:
    """``pairs``, or the exit code 2 if one seq is given two different row_hashes. No chain matches
    both, so such a set is a bad input, such as an export mixing two engines' tees, never evidence
    of tampering.

    The refusal names the two places by position (each pair's third item) and never the seq: a
    seq read from a file is that file's content, and a refusal quotes none (vault BACKLOG #2612).
    """

    def where(origin: int) -> str:
        return f"--expected-row {-origin}" if origin < 0 else f"--expected-rows-file line {origin}"

    first: dict[int, tuple[str, int]] = {}
    for seq, head, origin in pairs:
        earlier_head, earlier_origin = first.setdefault(seq, (head, origin))
        if earlier_head != head:
            print(
                f"error: {where(earlier_origin)} and {where(origin)} give one seq two different "
                "row_hash "
                "values; no chain matches both, so the set is refused rather than reported as "
                "tampering",
                file=sys.stderr,
            )
            return 2
    return [(seq, head) for seq, head, _ in pairs]


def _host_gated_store_settings(
    args: argparse.Namespace, *, false_finding: str = "'no such user'"
) -> ServiceSettings | int:
    """The host gate's settings for a command that acts on an EXISTING store, or an exit code.

    Shared by ``admin-unlock``, ``admin-set-notify-email``, ``admin-reset-totp``,
    ``admin-revoke-sessions`` (BACKLOG #2614) and ``issue-enrolment-code`` (ADR 0207) so the gate
    is stated once (ADR 0171 and its Amendment B, ADR 0183 Amendment A Wave 1c).
    ``provision-admin`` does not use it: it legitimately creates the store, so it cannot carry the
    M-31 guard below.
    ``store attest-transit-bound`` and ``withdraw-transit-bound`` use it too (BACKLOG #2337). Each
    passes ``false_finding``, the result a fresh empty store would wrongly report for it.

    Both refusals exit 2, "could not start", as each command's ``StoreNotFoundError`` arm already
    did for a server database with no store (vault BACKLOG #3110, item 4). The admin commands exited
    1 before that, the code they give a refusal about the account.
    """
    from pathlib import Path

    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import StoreBackend

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        _emit_error(detail or "could not load the service settings", as_json=args.json)
        return 2
    # Before the guard below, so it tests the store serve would open (BACKLOG #5926).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    # The same M-31 guard _audit_verify carries. Before #1780 a SQLite store was CREATED on open, so a
    # typo'd path yielded a fresh empty DB and a false "no such user". open_store now refuses an absent
    # file itself; this guard stays first because it says "you got the DATABASE wrong" in this
    # command's words, where the seam's refusal would surface as an unhandled StoreNotFoundError.
    if settings.store.backend == StoreBackend.SQLITE and not Path(settings.store.path).exists():
        _emit_error(
            f"no store at {settings.store.path} — refusing to create one and report a false "
            f"{false_finding} (check --db / [store].path)",
            as_json=args.json,
        )
        return 2
    return settings


#: The recovery an Unverifiable row seal gets (ADR 0217 (a)): the exact closing clause of
#: ``auth.service._UNVERIFIABLE_ACCOUNT_REFUSAL``, whose opening names provision-admin's scan and
#: so does not fit a host unlock (BACKLOG #5633).
_UNVERIFIABLE_RECOVERY = (
    "The seal may be planted: check that Vault is healthy and that every node holds the audit "
    "key's latest version, then retry"
)


def _seal_refusal(username: str, act: str) -> str:
    """The fixed refusal of a host command whose write the store refused because the account's
    record fails its integrity seal (BACKLOG #3510). Logs it and returns the text, which the caller
    ends by saying what was written. The error carries the record's kind only, so neither names a
    stored value. A missing key fails the check the same way as a change, so the text names both."""
    logging.getLogger(__name__).warning(
        "%s refused for %r: the account's record failed its integrity seal", act, username
    )
    return (
        f"the store refused the {act} for {username!r}: its record fails its integrity seal under "
        "the store keys this shell holds. Either a retired store key it was sealed under is not "
        "configured here, or the record was changed outside the engine. Check the key "
        "configuration first; if it is right, read the audit log and restore the account from a "
        "backup"
    )


def _admin_unlock(args: argparse.Namespace) -> int:
    """Clear a local account's lockout from the host (BACKLOG #1236, ADR 0171).

    THE GATE IS HOST ACCESS, AND IT IS A REAL ONE RATHER THAN AN ABSENT ONE. Reaching this needs the
    service config, the store path and, on an encrypted store, the key material -- which is the
    operator who installed the engine. Anyone holding all three already has the database and does not
    need an unlock affordance to reach an account. So this grants no capability that the trust
    boundary did not already imply, which is what makes it safe to ship unauthenticated.

    IT DOES NOT RESET A PASSWORD, DELIBERATELY. Clearing the lockout returns the account to its
    ordinary state and the holder still needs their credential. An unlock is the narrowest thing that
    resolves the lockout, and a reset would hand whoever runs this a working account.

    TWO LOCKS SINCE ADR 0197 (BACKLOG #1131), which amends ADR 0171: the sign-in lock and the
    second-step lock. Both clear, through the named ``clear_lockout`` store method, and both old
    expiries and both cycle counts are reported and audited. The cycle counts are KEPT unless
    ``--reset-cycles``, so a campaign that resumes after an unlock resumes at the escalated length.

    **THE AUDIT ROW COMMITS WITH THE CLEAR, NOT AFTER IT (BACKLOG #5633).** The clear and its row
    were two writes, and the OS user was named between them, so a failure there left an unlock
    made and unrecorded. Now the OS user is named before the store opens, and ``clear_lockout``
    appends the row in the clear's own transaction, as ``admin-reset-totp`` does: both land, or
    neither does. The pre-check still runs before the write, so the ordinary refusal exits 2.
    """
    import getpass

    from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
    from messagefoundry.auth.audit_visibility import ADMIN_UNLOCKED_ACTION
    from messagefoundry.auth.usernames import BLANK_USERNAME_REFUSAL
    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        open_store,
        store_call_errors,
        store_connect_errors,
    )
    from messagefoundry.store.crypto import CipherError, StoreKeylessError
    from messagefoundry.store.row_seal import (
        RowSealError,
        RowSealUnverifiableError,
        TransitSealUnavailableError,
    )
    from messagefoundry.store.store import AuditAppend

    settings = _host_gated_store_settings(args)
    if isinstance(settings, int):
        return settings
    posture = _command_hop_posture(settings)
    # Stripped once, as `admin-reset-totp` and `admin-set-notify-email` strip it, so the argv that
    # created the account also finds it; every later use reads this value.
    wanted = args.username.strip()
    if not wanted:
        # The shared text, so commands answer a blank name alike (BACKLOG #3391).
        return _emit_error(f"{BLANK_USERNAME_REFUSAL}; nothing was written", as_json=args.json)
    try:
        # Before the store opens: a shell whose OS user cannot be named writes nothing.
        actor = f"cli:{getpass.getuser()}"
    except OSError as exc:
        return _emit_error(
            f"cannot name the OS user for the audit row ({codec_safe_str(exc)}); nothing was "
            "written",
            as_json=args.json,
        )
    # Could not start, exit 2 (ADR 0171 Amendment C): each is raised before this command's own
    # write; at least a keyless-chain refusal follows a full open (BACKLOG #5067).
    # `_UnauditableWrite` is raised by the pre-check, which runs outside the write's catch below.
    could_not_start: tuple[type[Exception], ...] = (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _UnauditableWrite,
        # The OPEN only: a refused hop (#2532), a key, a short schema (#1720). A key that does not
        # resolve arrives here as this class, never bare: _open_store_or_refuse converts it, and
        # after the open every _key_unresolved() class is a RuntimeError or ValueError, which
        # call_errors below takes as a refusal, exit 1. So the bare classes are not listed
        # (BACKLOG #5633 item 11).
        _StoreOpenRefused,
    )
    # A refused store call on every backend (BACKLOG #1983, store_call_errors), and what a store
    # raises when it cannot reach its database (vault BACKLOG #3054, item 10).
    reach_errors: tuple[type[Exception], ...] = (*store_call_errors(), *store_connect_errors())
    # Raised by the OPEN: a keyed store opened without its key, or a row the open cannot decrypt.
    # Could not start, exit 2, as admin-set-notify-email exits on them (BACKLOG #2124).
    open_errors: tuple[type[Exception], ...] = (StoreKeylessError, CipherError, *reach_errors)
    # Raised by the read or the write, after the open: the refusals above, plus a cipher or a
    # Transit row seal that failed. Exit 1: not "could not start". A defect is re-raised first
    # (AUDIT_WRITE_DEFECTS), so a bug reaches the dispatch floor rather than reading as a refusal.
    call_errors: tuple[type[Exception], ...] = (
        CipherError,
        RowSealUnverifiableError,
        TransitSealUnavailableError,
        *reach_errors,
    )

    # The stored username once the account is found, as the output and the audit row name it
    # (BACKLOG #5633 item 7). The Forged arm below does not use it.
    named = [wanted]

    async def run() -> tuple[str, Any]:
        """``(outcome, extra)``: ``extra`` is the report for ``unlocked``, the error for
        ``open-failed``, ``read-refused`` and ``refused``, else ``None``. Each catch is scoped to
        its own step, so an error is classed by where it was raised."""
        # A key that does not resolve is "could not start", exit 2, as audit-verify exits on it
        # (vault BACKLOG #3054, item 11). Only the open is wrapped; see the helper.
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        try:
            store = await _open_store_or_refuse(
                open_store(
                    settings.store,
                    posture=posture,
                    keyless_chain_refusal=keyless_opt_out_refusal(
                        settings.store, settings.security
                    ),
                )
            )
        except (*AUDIT_WRITE_DEFECTS, *could_not_start):
            raise  # a defect, or a refusal that prints its own text, exit 2, below
        except open_errors as exc:
            return ("open-failed", exc)
        try:
            try:
                user = await store.get_user_by_username(wanted)
            except AUDIT_WRITE_DEFECTS:
                raise
            except call_errors as exc:
                return ("read-refused", exc)
            if user is None:
                return ("no-such-user", None)
            named[0] = user.username
            _refuse_an_unauditable_write(store)  # before the lockout write, not after it
            # ADR 0197: both old expiries and both cycle counts, read before the clear so they are
            # what the clear replaced. The engine is stopped for this command (ADR 0171). The
            # stored username, which the output names too, not the argument as typed (#5633).
            report: dict[str, Any] = {
                "username": user.username,
                "was_locked_until": user.locked_until,
                "was_second_step_locked_until": user.second_step_locked_until,
                "lock_cycles": user.lock_cycles,
                "second_step_lock_cycles": user.second_step_lock_cycles,
                "cycles_reset": bool(args.reset_cycles),
            }
            # Read only with users:manage (owner ruling 2026-09-28, BACKLOG #1131): its detail names
            # both locks, which would tell another reader which counter a campaign armed.
            audit = AuditAppend(
                ADMIN_UNLOCKED_ACTION,
                actor=actor,
                detail=json.dumps(report),
            )
            try:
                cleared = await store.clear_lockout(
                    user.id, audit=audit, reset_cycles=bool(args.reset_cycles)
                )
            except AUDIT_WRITE_DEFECTS:
                raise
            except call_errors as exc:
                return ("refused", exc)
            # False: the row was removed, or changed under the clear's compare-and-set.
            return ("unlocked", report) if cleared else ("changed", None)
        finally:
            # A close that fails warns and never replaces the result: after a commit it would
            # report a landed unlock as a failure (vault BACKLOG #3054).
            await _close_store_quietly(store)

    try:
        outcome, extra = run_guarded(run())
    # #1916; #1780: a server database with no store (auto mode); #3054: no key; #2532: a store hop
    # the posture refuses. Could not start. Through `codec_safe_str`: a key source's codec error
    # quotes a byte of what it decoded (BACKLOG #2532).
    except could_not_start as exc:
        # A short server schema says what the open may have changed before it (BACKLOG #5067).
        left = _open_refusal_left_behind(exc, settings.store) or "Nothing was written"
        _emit_error(f"{_sentence(codec_safe_str(exc))} {left}.", as_json=args.json)
        return 2
    except RowSealError as exc:
        # BACKLOG #3510: the store's write helper refused the clear, which wrote nothing; the open
        # before it may have (BACKLOG #5067).
        left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
        # This Forged arm names the user as typed, so neither this text nor _seal_refusal's WARNING
        # prints a value from the record that failed its seal (BACKLOG #5633 item 7;
        # tests/test_cli.py pins the text, not the WARNING). Once the read found the account, an arm
        # below that prints named[0] prints the username as get_user_by_username returned it, and
        # that read verifies no seal. So on a refused unlock whose seal was not verified, at least
        # on an Unverifiable answer or a Transit outage at the verify, the refusal text and the
        # WARNING below print the stored username of an unverified record. An Unverifiable answer
        # can come from a sound row or a planted seal; the engine denies it like a forged seal.
        return _emit_error(f"{_seal_refusal(wanted, 'unlock')}. {left}", as_json=args.json)
    if outcome == "open-failed":
        if isinstance(extra, (StoreKeylessError, CipherError)):
            # What the open may have changed before it, as for a keyless-chain refusal (#5067).
            left = _opened_left_behind(extra, settings.store, keyed=_open_is_keyed(settings))
            _emit_error(f"{_sentence(codec_safe_str(extra))} {left}.", as_json=args.json)
            return 2
        # #1670: a path that is not a database, or a server the driver could not reach. A refusal
        # class the engine defines, such as SchemaNotProvisionedError, is printed whole, so its
        # remedy survives, as the transit-bound commands print one (BACKLOG #5633). A plain
        # RuntimeError keeps the redacted rendering it had on main: one the engine raises can
        # embed a driver's text, so printing it whole is left open rather than taken here.
        whole = type(extra) is not RuntimeError and _is_engine_refusal(extra)
        return _emit_store_open_error(
            extra,
            _store_label(settings.store),
            as_json=args.json,
            text=_engine_refusal_text(extra) if whole else None,
        )
    if outcome in ("read-refused", "refused"):
        # Logged, so the cause can be found: WARNING names the error's class, never its message,
        # since a driver's message can quote a stored value (ASVS 16.5.4); the traceback goes to
        # DEBUG. It also names named[0], which can be an unverified record's stored username; the
        # Forged arm's comment above says when. A busy store is not "could not start", so it keeps
        # exit 1 (ADR 0171 Amendment C).
        log = logging.getLogger(__name__)
        log.warning(
            "admin-unlock: the store refused the %s for %r (%s)",
            "account read" if outcome == "read-refused" else "unlock",
            named[0],
            type(extra).__name__,
        )
        log.debug("admin-unlock: the refusal's traceback", exc_info=extra)
    if outcome == "read-refused":
        return _emit_error(
            f"the store refused to read the account {wanted!r} ({type(extra).__name__}). "
            # After a full open, which may have written (BACKLOG #5067).
            f"{_opened_left_behind(extra, settings.store, keyed=_open_is_keyed(settings))}. "
            "Check the store key and the database, then re-run",
            as_json=args.json,
        )
    # A Transit row seal is not a busy store, so neither gets the busy store's remedy (BACKLOG
    # #5633 item 2). The Outage class covers a refused hmac or verify too, so its remedy names
    # the token's grants.
    if outcome == "refused" and isinstance(extra, TransitSealUnavailableError):
        return _emit_error(
            f"the store refused the unlock for {named[0]!r} ({type(extra).__name__}): a row seal "
            "could not be made or checked through Vault transit. The clear and its audit row are "
            "one transaction, so neither was written. Check that Vault transit is reachable and "
            "that the token holds transit/hmac and transit/verify on the audit key, then re-run",
            as_json=args.json,
        )
    if outcome == "refused" and isinstance(extra, RowSealUnverifiableError):
        return _emit_error(
            f"the store refused the unlock for {named[0]!r} ({type(extra).__name__}): Vault "
            "transit would not check the account's row seal (stored key version "
            f"{extra.stored_version}, probe version {extra.probe_version}). The clear and its "
            "audit row are one transaction, so neither was written. " + _UNVERIFIABLE_RECOVERY,
            as_json=args.json,
        )
    if outcome == "refused":
        return _emit_error(
            f"the store refused the unlock for {named[0]!r} ({type(extra).__name__}). The clear and "
            "its audit row are one transaction, so neither was written, unless a server "
            "database reported the error after its commit. If the engine is running, stop it "
            "and re-run; a second unlock is harmless",
            as_json=args.json,
        )
    if outcome == "changed":
        return _emit_error(
            f"the account {named[0]!r} was removed or changed while this command ran; nothing was "
            "written. Stop the engine and re-run",
            as_json=args.json,
        )
    if outcome == "no-such-user":
        return _emit_error(f"no local account named {wanted!r}", as_json=args.json)
    report = cast("dict[str, Any]", extra)
    if args.json:
        print(json.dumps({"ok": True, **report}))
    else:

        def _state(label: str, until: float | None) -> str:
            return (
                f"{label} was not locked" if until is None else f"{label} locked until {until:.0f}"
            )

        states = "; ".join(
            (
                _state("sign-in", report["was_locked_until"]),
                _state("second step", report["was_second_step_locked_until"]),
            )
        )
        cycles = (
            f"lock cycles {report['lock_cycles']} sign-in, "
            f"{report['second_step_lock_cycles']} second step"
        )
        kept = "reset to 0" if report["cycles_reset"] else "kept"
        print(
            f"OK: cleared lockout for {report['username']!r} ({states}; {cycles}, {kept}); "
            "the password is UNCHANGED"
        )
    return 0


#: The 16-byte header every SQLite database file starts with.
_SQLITE_HEADER = b"SQLite format 3\x00"


def _starts_as_sqlite(path: str) -> bool:
    """Whether ``path`` is empty or begins with the SQLite header. An empty file is the probe's
    ``not_a_store`` case, so it is let through to that refusal; an unreadable one is the probe's
    ``unchecked`` case."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(len(_SQLITE_HEADER))
    except OSError:
        return True
    return head == b"" or head == _SQLITE_HEADER


def _enrolment_code_host_refusal(settings: ServiceSettings) -> str | None:
    """Why ``issue-enrolment-code`` refuses the store before it opens it, or ``None`` (ADR 0207
    Amendment A, A4). On SQLite: another connection holds it, it is not a SQLite database, it holds
    no store, or the probe cannot tell; a command that issues a credential fails closed when it
    cannot tell, which is stricter than ``rotate-key``. A server store has no probe, so it proceeds
    and the caller prints a note; the audit append there is serialized by the chain's own lock."""
    from messagefoundry.config.settings import StoreBackend

    if settings.store.backend != StoreBackend.SQLITE:
        return None
    where = _shown_path(settings.store.path)
    probe = _sqlite_store_held_elsewhere(settings.store.path)
    if probe.held:
        return f"another connection holds the store at {where}; stop the engine and re-run"
    if not _starts_as_sqlite(settings.store.path):
        # The probe answers all-clear on a file SQLite cannot read as a database at all and leaves
        # it to the store open, which rotate-key relies on. Here it is refused first (A4).
        return f"{where} is not a SQLite database; check --db / [store].path"
    if probe.not_a_store:
        return (
            f"{where} holds no MessageFoundry store; refusing to create one and issue a code into "
            "it (check --db / [store].path)"
        )
    if probe.unchecked is not None:
        return (
            f"could not check whether an engine holds the store at {where}: {probe.unchecked}. "
            "Stop the engine, make the store readable and writable by this account in WAL mode, "
            "and re-run"
        )
    return None


def _issue_enrolment_code(args: argparse.Namespace) -> int:
    """Issue a directory account's single-use enrolment code from the host (ADR 0207 section 6).

    THE GATE IS ``admin-unlock``'s HOST GATE (ADR 0171): whoever holds the service config, the store
    and its key already holds the database. It issues for any directory account, not only an
    Administrator, since host access already grants everything. It refuses a local account, a
    disabled one and one that holds an engine factor, and its write is the same conditional sealed
    write the route makes, so a disable or a factor that lands meanwhile leaves no code. It writes
    the route's ``auth.enrolment_code_issued`` row, with ``via`` ``host``, the actor naming the OS
    user, and no issuer, so a spend of it notifies nobody. Never logs the code; prints it once."""
    import getpass

    from messagefoundry.auth.notifications import deadline_utc
    from messagefoundry.auth.service import (
        ENROLMENT_CODE_ISSUE_REFUSALS,
        enrolment_code_issue_refusal,
        enrolment_code_issued_detail,
        holds_engine_factor,
        write_enrolment_code,
    )
    from messagefoundry.config.settings import StoreBackend, keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        open_store,
    )
    from messagefoundry.store.row_seal import RowSealError

    settings = _host_gated_store_settings(args)
    if isinstance(settings, int):
        return settings
    refusal = _enrolment_code_host_refusal(settings)
    if refusal is not None:
        _emit_error(refusal, as_json=args.json)
        return 2
    if settings.store.backend != StoreBackend.SQLITE:
        print(
            f"note: a {settings.store.backend.value} store cannot be checked for a serving engine; "
            "run this with the engine stopped",
            file=sys.stderr,
        )
    posture = _command_hop_posture(settings)

    async def run() -> tuple[str, dict[str, Any]]:
        _warn_on_an_unrevoked_store_hop(settings)
        store = await _open_store_or_refuse(
            open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        )
        try:
            user = await store.get_user_by_username(args.username)
            if user is None:
                return ("no-such-user", {})
            reason = enrolment_code_issue_refusal(
                user, holds_factor=await holds_engine_factor(store, user)
            )
            if reason is not None:
                return (reason, {})
            _refuse_an_unauditable_write(store)  # before the issue's write, not after it
            issued = await write_enrolment_code(store, user, issuer_id=None)
            if issued is None:
                return ("changed", {})
            await store.record_audit(
                "auth.enrolment_code_issued",
                actor=f"cli:{getpass.getuser()}",
                detail=enrolment_code_issued_detail(user, issued, via="host"),
            )
            return (
                "issued",
                {"code": issued.code, "expires_at": issued.expires_at, "replaced": issued.replaced},
            )
        finally:
            await store.close()

    try:
        outcome, report = run_guarded(run())
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _UnauditableWrite,
        _StoreOpenRefused,
    ) as exc:
        _emit_error(str(exc), as_json=args.json)
        return 2
    except RowSealError:
        return _emit_error(
            _seal_refusal(args.username, "enrolment code issue") + ". Nothing was written",
            as_json=args.json,
        )
    except sqlite3.DatabaseError as exc:
        return _emit_store_open_error(exc, settings.store.path, as_json=args.json)
    if outcome == "no-such-user":
        return _emit_error(f"no account named {args.username!r}", as_json=args.json)
    if outcome != "issued":
        return _emit_error(
            f"no enrolment code issued for {args.username!r}: "
            f"{ENROLMENT_CODE_ISSUE_REFUSALS[outcome]}",
            as_json=args.json,
        )
    if args.json:
        print(json.dumps({"ok": True, "username": args.username, **report}))
    else:
        replaced = " It replaces the code issued before it." if report["replaced"] else ""
        print(
            f"Enrolment code for {args.username!r}, shown once: {report['code']}\n"
            f"It expires at {deadline_utc(report['expires_at']) or 'its 24-hour limit'}."
            f"{replaced} Hand it over "
            "after confirming who is asking, never through the account's own mail or chat."
        )
    return 0


class _PasswordEntryRefused(RuntimeError):
    """The interactive credential prompt declined. The message is operator-facing."""


#: How many wrong authenticator codes ``provision-admin`` accepts before it stops. Nothing is written
#: on a stop, so the operator simply runs it again.
_PROVISION_TOTP_ATTEMPTS = 5


def _controlling_terminal_path() -> str:
    """The device that IS the operator's console, whatever stdout and stderr were redirected to."""
    return "CONOUT$" if sys.platform == "win32" else "/dev/tty"


def _open_terminal() -> int:
    """Open the console device for writing, or raise :class:`OSError`. The controlling terminal
    first; on POSIX, the terminal on stdin when there is none. A session started under ``setsid``
    (for example ``su <user> -c``) has a tty on stdin but no controlling terminal, and ``/dev/tty``
    refuses it with ENXIO although the operator is sitting at that very tty.

    The fallback re-opens stdin's tty by path first, which gives a fresh blocking, write-only
    descriptor. Under ``su`` the tty still belongs to the operator (mode 620), so the target user
    cannot open it by name; then it DUPLICATES stdin's descriptor, which is already open to that
    tty (and shares stdin's access mode, so a read-only stdin fails at the write, which the caller
    turns into a refusal). Binary mode on Windows, so a newline is written as sent."""
    import contextlib
    import os

    try:
        return os.open(_controlling_terminal_path(), os.O_WRONLY | getattr(os, "O_BINARY", 0))
    except OSError:
        if sys.platform == "win32":
            raise
        stdin_fd: int | None = None
        # stdin may name no descriptor: ``fileno`` raises on a replaced stream.
        with contextlib.suppress(OSError, ValueError):
            stdin_fd = sys.stdin.fileno()
        if stdin_fd is None or not os.isatty(stdin_fd):
            raise  # the controlling-terminal failure, which is the one the operator can act on
        with contextlib.suppress(OSError):
            return os.open(os.ttyname(stdin_fd), os.O_WRONLY)
        return os.dup(stdin_fd)


def _show_on_terminal(text: str) -> None:
    """Write ``text`` to the controlling terminal itself, never to stdout or stderr (ADR 0197
    Amendment A, N-A; CodeQL alert 228, BACKLOG #1131).

    For what the operator must see and nothing may keep: the new TOTP key, its URI and the recovery
    codes. Stdout carries ``--json``, and either stream can be redirected into a file, a service
    wrapper's log or a CI capture, which is where the alert said the key could land. Opening the
    console device writes to the screen and nowhere else. Raises :class:`OSError` when the process
    has no console, or it goes away mid-write, so a caller can refuse rather than fall back to a
    stream."""
    import os

    data = text.encode("utf-8", "replace")
    fd = _open_terminal()
    try:
        # A terminal may take a write in pieces; loop until every byte is out, so a recovery code is
        # never silently cut short.
        while data:
            written = os.write(fd, data)
            if written <= 0:
                # A stalled or hung-up terminal can accept nothing without raising; never spin.
                raise OSError("the console accepted no bytes")
            data = data[written:]
    finally:
        os.close(fd)


def _show_during_enrolment(text: str, *, refusal: str) -> None:
    """Show the key, a prompt or a retry message on the console during enrolment, so an operator
    who redirected stderr still sees what the command is waiting for. Raises
    :class:`_PasswordEntryRefused` with ``refusal`` and the cause when the console cannot be written.
    The refusal does not say what was written: the caller knows whether a store open came first
    (BACKLOG #5067)."""
    try:
        _show_on_terminal(text)
    except OSError as exc:
        raise _PasswordEntryRefused(f"{refusal} ({exc})") from exc


def _show_recovery_codes_once(
    codes: Sequence[str], *, heading: str, which: str, without_them: str
) -> bool:
    """Show freshly issued recovery codes on the console device ONCE, and return whether they got
    there. Shared by ``provision-admin`` and ``admin-reset-totp``.

    Never stdout (the ``--json`` body) and never stderr, which can be redirected into a log (CodeQL
    alert 228, BACKLOG #1131). The codes are not printed anywhere else when the console fails, so
    the WARNING names ``which`` codes were lost and says, in ``without_them``, what the account
    still signs in with; a caller reading only the ``--json`` body learns it from the return
    value."""
    try:
        _show_on_terminal(
            f"\n{heading} Each signs in once in place of an authenticator code. Store them "
            "somewhere safe, then clear this terminal's scrollback:\n  " + "\n  ".join(codes) + "\n"
        )
    except OSError as exc:
        print(
            f"WARNING: {which} could not be shown on the console ({exc}), and they cannot be "
            f"shown again. {without_them}",
            file=sys.stderr,
        )
        return False
    return True


#: The first sentence ``provision-admin`` shows above the key, and its no-terminal refusal. The
#: defaults of :func:`_enrol_totp_at_terminal`; ``admin-reset-totp`` passes its own.
_PROVISION_ENROL_HEADING = "Enrol an authenticator app for this Administrator now (ADR 0197)."
_PROVISION_ENROL_NO_TERMINAL = "refusing to provision without a terminal"


def _enrol_totp_at_terminal(
    *,
    username: str,
    skew_steps: int,
    heading: str = _PROVISION_ENROL_HEADING,
    no_terminal: str = _PROVISION_ENROL_NO_TERMINAL,
    label: str | None = None,
) -> tuple[str, str, float]:
    """Generate a TOTP secret in memory, show it, and read back a code that proves it (ADR 0197
    Amendment A, N-A). Returns ``(enrolment, code, instant the code was read)``, the enrolment in
    its stored form (:func:`totp.new_enrolment`, BACKLOG #3422). ``heading`` is the
    first sentence shown above the key and ``no_terminal`` opens the no-terminal refusal, so
    ``admin-reset-totp`` (ADR 0171 Amendment B) can name what it is doing. ``label`` is the account
    name the URI gives the app, ``username`` when unset; a replacement passes its own, so the app
    lists the new entry apart from the old one.

    The key and its URI go to the console device through :func:`_show_on_terminal`, never to stdout
    or stderr: ``--json`` output is stdout, and either stream can be redirected. They are never in
    argv, a file or a log either. The prompts go there too, so they stay visible when stderr is
    redirected (:func:`_show_during_enrolment`); a refusal goes to stderr as every refusal does. The code
    is checked with the pure :func:`totp.verify_totp_step` at the configured skew and re-prompted on
    a mistake, all BEFORE the store is opened for writing, so a wrong code writes nothing. Raises
    :class:`_PasswordEntryRefused` with no terminal or no console to show the key on, on an empty
    code, or after :data:`_PROVISION_TOTP_ATTEMPTS` wrong codes."""
    import time as _time

    from messagefoundry.auth import totp

    if not sys.stdin.isatty():
        raise _PasswordEntryRefused(
            f"{no_terminal}: the authenticator app is enrolled "
            "interactively. Run this from a console."
        )
    secret = totp.generate_secret()
    # What the store records and every check computes with; the URI advertises its parameters, so
    # the app and the engine compute alike (BACKLOG #3422). The key line shows the bare secret.
    enrolment = totp.new_enrolment(secret)
    _show_during_enrolment(
        f"\n{heading} Add this account "
        "to the app by its URI, which names the algorithm, then type the 6-digit code it shows. "
        "The codes use SHA-256: an app that takes only the key must be set to SHA-256, or its "
        "codes will never match.\n"
        f"  key: {secret}\n"
        f"  URI: {totp.otpauth_uri(enrolment, username if label is None else label)}\n",
        refusal="could not open the console to show the authenticator key. Run this from a console",
    )
    went_away = "the console went away during enrolment"
    for attempt in range(1, _PROVISION_TOTP_ATTEMPTS + 1):
        _show_during_enrolment("Authenticator code: ", refusal=went_away)
        code = sys.stdin.readline().strip()
        read_at = _time.time()
        if not code:
            raise _PasswordEntryRefused("empty authenticator code")
        if totp.verify_totp_step(enrolment, code, now=read_at, window=skew_steps) is not None:
            return enrolment, code, read_at
        if attempt < _PROVISION_TOTP_ATTEMPTS:  # never "try again" when no attempt is left
            _show_during_enrolment(
                "That code did not match. Try the current one.\n", refusal=went_away
            )
    raise _PasswordEntryRefused(
        f"{_PROVISION_TOTP_ATTEMPTS} codes did not match. Check that the app "
        "uses SHA-256 (add the account by its URI) and that the device's clock is right, then run "
        "the command again."
    )


class _RecoveryKeyConsole:
    """The console ``provision-admin`` shows a new store's recovery key on and reads it back from
    (vault BACKLOG #3411): the console device itself for what is shown, never stdout, stderr or a
    log, and the entry read without echo. Either raises ``OSError`` when the console is gone."""

    def show(self, text: str) -> None:
        _show_on_terminal(text)

    def read(self) -> str:
        import getpass

        # Without echo, as the password is read, so the key typed back is not left on the screen.
        return getpass.getpass("")


#: The step a failed-mint warning gives for removing the key file this run minted, once the store
#: holds no data under it and no run can start a store under it (PR 2804 eleventh hold). It
#: promises no re-run: a store made at that address meanwhile refuses one (fourteenth hold).
_REMOVE_THE_VOID_KEY = "remove that file"


def _handoff_kept_step(store: StoreSettings, service_account: str) -> str:
    """The way on for a handoff kept over a store that may have been started under it: a run here
    cannot convert it, so a re-run over it never carries on (PR 2804 twelfth hold, item 2)."""
    from messagefoundry.store.custody_host import keep_the_key_step

    return (
        "The service converts it into its host blob when it first starts as its own account, but "
        "this command cannot provision the Administrator from a handoff under --service-account. "
        + keep_the_key_step(store, new_store=True, service_account=service_account)
    )


def _discard_minted_custody(
    path: Path,
    store: StoreSettings,
    failure: BaseException,
    *,
    service_account: str | None = None,
) -> Path | None:
    """Remove the host blob or handoff ``provision-admin`` minted when the store it was minted for
    could not be created, so a second run can mint again, but only where this run can prove the
    open wrote nothing under it: the store id pin refused before the open's first write
    (:class:`~messagefoundry.store.store.StoreIdPinRefusedBeforeWrite`; a pin refusal raised later,
    once the salt bind may have run, does not count), a server create batch that failed before its
    commit, or a server open that failed building its pool with a class only a failed dial raises
    (:class:`~messagefoundry.store.store.StoreCreateBatchFailedBeforeKeyUse`, PR 2804 hold 17 and
    vault BACKLOG #8119 item 2; any other failure before the pin check, a ``RuntimeError``
    included, keeps the key), or a SQLite store whose file was never made.

    Otherwise the file is kept, and the warning names it and says to keep it and the recovery key
    shown, deleting neither: the store may hold data sealed under it, and no check this run or an
    operator can make proves it does not (PR 2804 thirteenth and fourteenth holds). Returns the
    kept file's path, so the closing line names it rather than say nothing was written, or
    ``None`` when nothing is kept. Neither text carries the key."""
    from messagefoundry.config.settings import StoreBackend
    from messagefoundry.store.base import _absent_sqlite_store
    from messagefoundry.store.custody_host import keep_the_key_step
    from messagefoundry.store.store import (
        StoreCreateBatchFailedBeforeKeyUse,
        StoreIdPinRefusedBeforeWrite,
    )

    nothing_written = isinstance(
        failure, (StoreIdPinRefusedBeforeWrite, StoreCreateBatchFailedBeforeKeyUse)
    ) or (store.backend is StoreBackend.SQLITE and _absent_sqlite_store(store) is not None)
    if not nothing_written:
        if service_account is None:
            # A re-run with the host file in place carries on with a store started under it, and
            # otherwise names a way on that keeps the file.
            then = (
                "Run the command again with that file in place: if a store was started under it, "
                "the run carries on with it, and if not, it names a way on that keeps the file"
            )
        else:
            then = _handoff_kept_step(store, service_account)
        print(
            "WARNING: the store could not be created, and this run cannot prove that no store "
            f"was started under the store key minted for it, so that key is kept in {path}. No "
            "Administrator was provisioned into it. The store at that address may hold data "
            "sealed under that key, and that file and the recovery key shown may be its only "
            "keys. Keep both, and do not delete either: if a store was started under that key, "
            "either one opens it. A run here stops at that file rather than mint over it. "
            f"{then}",
            file=sys.stderr,
        )
        return path
    try:
        path.unlink()
        print(
            f"The store key minted for it was removed from {path}, so the recovery key shown is "
            "void; the next run mints a new one.",
            file=sys.stderr,
        )
    except FileNotFoundError:
        pass
    except OSError as exc:
        # Void: nothing was written under it, so the closing line's "nothing was written"
        # stays true, and it is not named there as a key to keep.
        # A new store location only where the pin refused: a store another key made is there.
        step = keep_the_key_step(
            store,
            new_store=isinstance(failure, StoreIdPinRefusedBeforeWrite),
            service_account=service_account,
        )
        print(
            f"WARNING: the store could not be created, and the store key minted for it in {path} "
            f"could not be removed ({exc.strerror or type(exc).__name__}). This run minted it and "
            "nothing was written under it, so it is no store's key and the recovery key shown "
            "opens nothing; while it is there, a run here stops at it rather than mint over it. "
            "No run can start a store under it, since only this run held its recovery wrap, so "
            f"once it can be, {_REMOVE_THE_VOID_KEY}. {step}",
            file=sys.stderr,
        )
    return None


def _read_new_password(prompt: str) -> str:
    """Read a new password twice from the controlling terminal, or raise with an explanation.

    TTY-ONLY, AND THE REFUSAL IS THE POINT RATHER THAN AN OVERSIGHT (BACKLOG #1136). An unattended
    MSI/Ansible/NSSM install has no terminal, so the pressure to add ``--password`` or
    ``--password-file`` is structural. Either one lands a standing Administrator credential in argv
    -- readable by every other process on the host -- or on disk, which is the shape the first-run
    redesign exists to remove. So unattended provisioning is refused in terms: an operator who needs
    it should provision interactively, or supply the credential from their own secret store by
    driving this command's prompt. Never a default, and never a fallback.
    """
    import getpass

    if not sys.stdin.isatty():
        raise _PasswordEntryRefused(
            "refusing to provision without a terminal: the password is read interactively and "
            "there is deliberately no --password or --password-file (either would put a standing "
            "Administrator credential in argv or on disk). Run this from a console."
        )
    first = getpass.getpass(prompt)
    if not first:
        raise _PasswordEntryRefused("empty password")
    if getpass.getpass("Confirm: ") != first:
        raise _PasswordEntryRefused("the two entries did not match")
    return first


def _store(args: argparse.Namespace) -> int:
    """`store` command group: `provision-schema` (BACKLOG #305), and the vault_transit bound
    attestation's `attest-transit-bound` and `withdraw-transit-bound` (BACKLOG #2337)."""
    if args.store_command == "provision-schema":
        return _store_provision_schema(args)
    return _store_transit_bound(args)


class _StoreConnectFailed(Exception):  # noqa: N818 -- a carrier, caught one frame up
    """A store error raised while OPENING the store, such as a path that is not a database or a
    server backend that cannot be reached, so ``_store_transit_bound`` reports exit 2 rather than a
    refused write. The same classes raised by the write are a refused write, except the defects
    ``_store_transit_bound`` names (BACKLOG #2337)."""

    def __init__(self, cause: Exception) -> None:
        super().__init__(str(cause))
        self.cause = cause


class _StoreDefect(Exception):  # noqa: N818 -- carries a defect to the dispatch floor
    """A store error the transit-bound write raised that names a defect in the code, not a refusal
    (BACKLOG #2337). Its text is the error's class and SQLSTATE as :func:`_store_error_text` renders
    them, so the dispatch floor reports the defect without the server's text."""


def _store_transit_bound(args: argparse.Namespace) -> int:
    """Record or withdraw the vault_transit AES-GCM bound attestation (BACKLOG #2337).

    Owner rulings 2026-10-07: the engine records who attested and when, in an audited store row
    that only this CLI writes, with the ``cli:<osuser>`` actor ``admin-unlock`` uses. The row binds
    to the Transit data-key name, read from the opened store's live cipher rather than typed, so the
    attestation names the key ``serve`` will check. Runs on ``admin-unlock``'s host gate.

    Exit codes: 0 done (including a withdraw with nothing recorded); 1 refused (a blank or
    too-long reason, a key name too long to record, a cipher that is not vault_transit, or a write
    the store refused, which then wrote nothing); 2 could not open the store. A SQLite error raised
    while OPENING is exit 2; the same class raised by the write, such as "database is locked" while
    the engine holds the file, is a refused write and exit 1."""
    import datetime
    import getpass
    import math

    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.config.tls_policy import InsecureHopRefused
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        open_store,
        store_driver_errors,
        store_open_errors,
    )
    from messagefoundry.store.crypto import CipherError, StoreKeylessError
    from messagefoundry.store.transit_attestation import (
        TRANSIT_BOUND_KEY_NAME_MAX,
        TRANSIT_BOUND_REASON_MAX,
        TransitBoundAttestation,
        TransitBoundAttestationStore,
        utf16_units,
    )

    attesting = args.store_command == "attest-transit-bound"
    reason = (args.reason or "").strip()
    if attesting and not reason:
        return _emit_error("--reason must not be blank", as_json=args.json)
    # UTF-16 code units, as SQL Server's NVARCHAR(1000) counts them, so a reason that passes here
    # fits every backend's column.
    if utf16_units(reason) > TRANSIT_BOUND_REASON_MAX:
        return _emit_error(
            f"--reason is longer than {TRANSIT_BOUND_REASON_MAX} UTF-16 code units",
            as_json=args.json,
        )
    false_finding = (
        "'OK: recorded' into a store serve never reads" if attesting else "'nothing recorded'"
    )
    settings = _host_gated_store_settings(args, false_finding=false_finding)
    if isinstance(settings, int):
        return settings
    # Only a vault_transit store has a bound to attest. A withdraw runs on any cipher, so a store
    # moved off vault_transit can still drop the row it left behind.
    if attesting and settings.store.cipher_provider != "vault_transit":
        return _emit_error(
            f"[store].cipher_provider is {settings.store.cipher_provider!r}: the engine counts the "
            "AES-GCM bound itself there, so there is nothing to attest. This command applies to "
            "'vault_transit' only",
            as_json=args.json,
        )
    actor = f"cli:{getpass.getuser()}"
    posture = _command_hop_posture(settings)
    # What a failure left in place, for the refusal lines below.
    unchanged = (
        "nothing was recorded"
        if attesting
        else "nothing was withdrawn, and any attestation on record still stands"
    )

    # What an OPEN that cannot reach or use its database raises, on any backend, at least: the
    # engine's own refusals (RuntimeError, such as SchemaNotProvisionedError), the drivers' errors
    # (SQLite's among them, for a path that is not a database, #1670), pyodbc's Error root and
    # InterfaceError (a missing driver, a failed login), OSError (vault BACKLOG #3054, item 10), and
    # UnicodeError, a driver decoding a row's text.
    store_errors: tuple[type[Exception], ...] = (RuntimeError, UnicodeError, *store_open_errors())
    # The same classes raised by the WRITE are a refused write (BACKLOG #1983): the row and its
    # audit row share one transaction, so a refusal leaves neither. Two carve-outs reach the
    # dispatch floor as defects instead, at least: pyodbc's bare Error root, which
    # store_driver_errors() leaves out, unless its SQLSTATE names a transient condition such as a
    # deadlock victim (40001), so a bind-count mismatch (07002) is a defect; and SQLite's
    # ProgrammingError and InterfaceError, its own bind-count and misuse errors.
    refused_writes: tuple[type[Exception], ...] = (
        RuntimeError,
        UnicodeError,
        OSError,
        *store_driver_errors(),
    )
    # A key that cannot be resolved at open, or a cipher refusal (Transit unreachable) at either end.
    key_errors: tuple[type[Exception], ...] = (
        *_key_unresolved(),
        StoreKeylessError,
        CipherError,
    )
    # Raised by the open, and each reported by its own clause below rather than as a failed open.
    open_refusals: tuple[type[Exception], ...] = (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        *key_errors,
    )

    async def run() -> tuple[str, TransitBoundAttestation | None, str]:
        """``(outcome, the row recorded or withdrawn, the store path)``."""
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        try:
            store = await open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        except open_refusals:
            raise  # each has its own message and exit code below
        except InsecureHopRefused as exc:
            # The posture refused the store hop at the OPEN (#2532): could not start, exit 2. Only
            # the open, so a hop refusal raised by the write is not reported as a failed open.
            raise _StoreOpenRefused(codec_safe_str(exc)) from exc
        except store_errors as exc:
            # A path that is not a database (#1670), or a server backend that cannot be reached or
            # refuses the login, fails here: "cannot open the store" (exit 2), not a refused write.
            raise _StoreConnectFailed(exc) from exc
        try:
            if not isinstance(store, TransitBoundAttestationStore):
                return ("unsupported", None, store.path)
            _refuse_an_unauditable_write(store)
            if not attesting:
                withdrawn = await store.withdraw_transit_bound_attestation(
                    actor=actor, reason=reason or None
                )
                return ("withdrawn" if withdrawn else "none", withdrawn, store.path)
            key_name = store.cipher_info().transit_key_name
            if key_name is None:  # cipher_provider said vault_transit; the open built another
                return ("no-transit-key", None, store.path)
            if utf16_units(key_name) > TRANSIT_BOUND_KEY_NAME_MAX:
                return ("key-name-too-long", None, store.path)
            recorded = await store.record_transit_bound_attestation(
                key_name=key_name, reason=reason, actor=actor
            )
            return ("attested", recorded, store.path)
        finally:
            # A close that fails after the write committed must not report that write as refused.
            await _close_store_quietly(store)

    try:
        outcome, row, path = run_guarded(run())
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _UnauditableWrite,
        _StoreOpenRefused,
    ) as exc:
        _emit_error(str(exc), as_json=args.json)
        return 2
    except key_errors as exc:
        # Through `codec_safe_str`: a key source's codec error quotes a byte of what it decoded.
        _emit_error(f"{unchanged}: {codec_safe_str(exc)}", as_json=args.json)
        return 2
    except _StoreConnectFailed as exc:
        return _emit_store_open_error(
            exc.cause,
            _store_label(settings.store),
            as_json=args.json,
            text=_transit_store_error_text(exc.cause),
        )
    except store_errors as exc:
        if isinstance(exc, (sqlite3.ProgrammingError, sqlite3.InterfaceError)) or (
            not isinstance(exc, refused_writes) and not _is_transient_driver_error(exc)
        ):
            # A defect, not a refusal: the dispatch floor reports it, by class and SQLSTATE only.
            raise _StoreDefect(_store_error_text(exc)) from exc
        text = _transit_store_error_text(exc)
        if _write_outcome_unknown(exc):
            # The link failed, possibly after the server applied the COMMIT, so nothing here can
            # say whether the write took effect. Re-running either command is safe.
            return _emit_error(
                f"the connection to the store failed during the write, so whether it took effect "
                f"is unknown ({text}). Re-run the command",
                as_json=args.json,
            )
        # Only a lock is fixed by stopping a SQLite engine, so only a lock gets that hint.
        hint = (
            ". If the engine is running on this SQLite store, stop it and re-run"
            if isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc)
            else ""
        )
        return _emit_error(
            f"the store refused the write, so {unchanged} ({text}){hint}", as_json=args.json
        )
    if outcome == "unsupported":
        return _emit_error("this store backend cannot hold the attestation", as_json=args.json)
    if outcome == "no-transit-key":
        return _emit_error(
            "the store opened without a Transit data key, so there is no key to attest",
            as_json=args.json,
        )
    if outcome == "key-name-too-long":
        return _emit_error(
            f"the Transit data key name is longer than {TRANSIT_BOUND_KEY_NAME_MAX} UTF-16 code "
            "units, which the attestation's key_name column cannot hold, so nothing was recorded",
            as_json=args.json,
        )
    if args.json:
        _print_json(
            {
                "ok": True,
                "action": outcome,
                "store": path,
                "attestation": None
                if row is None
                else {
                    "key_name": row.key_name,
                    "reason": row.reason,
                    "actor": row.actor,
                    # null for a corrupt, non-finite time: NaN is not JSON.
                    "attested_at": row.attested_at if math.isfinite(row.attested_at) else None,
                },
            },
            compact=True,
        )
        return 0
    if row is None:
        _safe_print(
            f"OK: no vault_transit bound attestation is recorded in {path}; nothing changed"
        )
        return 0
    try:
        when = datetime.datetime.fromtimestamp(row.attested_at, tz=datetime.UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        # A withdrawn row whose time is corrupt has already been deleted and audited; report that,
        # rather than a traceback and a failure exit for a write that succeeded.
        when = "an unreadable time"
    if outcome == "attested":
        _safe_print(
            f"OK: recorded the AES-GCM bound attestation for Transit data key {row.key_name!r} "
            f"as {row.actor} at {when} in {path}. serve reads it at its next start"
        )
    else:
        _safe_print(
            f"OK: withdrew the attestation for Transit data key {row.key_name!r} (recorded by "
            f"{row.actor!r} at {when}) from {path}. Under [security].enforcement=enforce, serve now "
            "refuses to start on vault_transit until one is recorded again"
        )
    return 0


def _store_provision_schema(args: argparse.Namespace) -> int:
    """Run the server-DB schema DDL as a provisioning principal (BACKLOG #305, ASVS 13.2.2).

    Under ``[store].schema_management = external`` — the server-DB default — ``serve`` only reads the
    ``schema_meta`` marker and refuses on a mismatch, so its login needs row access only. This command
    is where the DDL went. It does DDL and nothing else: no store key, no audit row (the audit log is
    one of the tables it may be creating). Safe to re-run: a current marker is a no-op.

    Exit codes: 0 done; 1 could not load settings, wrong backend, or the DDL failed; 3 the schema is
    applied but ``READ_COMMITTED_SNAPSHOT`` is still OFF. 3 is not 0 because the SQL Server store
    refuses to open while it is off, in every claim mode (BACKLOG #1628), so a job reading only the exit code must not see a success
    it would find out about at the next ``serve``. ``ALLOW_SNAPSHOT_ISOLATION`` off is reported with
    its statement but is not a partial result: nothing in the engine opens a SNAPSHOT transaction.
    """
    from messagefoundry.config.settings import SqlAuth, StoreBackend, hop_posture_from_ai
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import provision_store_schema
    from messagefoundry.support.redact import redact_log_line

    cli: dict[str, dict[str, object]] = {}
    if args.username is not None:
        cli.setdefault("store", {})["username"] = args.username
    # Rendered, never stringified: str(ValidationError) carries the section's input values, and the
    # DBA running this has the provisioning password in MEFOR_STORE_PASSWORD. See the helper's note.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    store = settings.store
    if store.backend is StoreBackend.SQLITE:
        # Checked here rather than caught from the call: a ValueError arm around the driver call would
        # also swallow the driver's own ValueErrors, unredacted and without the database named.
        return _emit_error(
            "the sqlite store builds its own schema when `python -P -X disable-remote-debug -m messagefoundry serve` first opens it; "
            "`messagefoundry store provision-schema` applies to the sqlserver and postgres "
            "backends only",
            as_json=args.json,
        )
    if (
        args.username is not None
        and store.backend is StoreBackend.SQLSERVER
        and store.auth is not SqlAuth.SQL
    ):
        # The ODBC string carries no UID under integrated/entra, so the name would be silently dropped
        # and the DDL would run, and its objects land, as whatever identity runs this process.
        return _emit_error(
            f"--username applies to [store].auth = 'sql' only, and this store uses "
            f"{store.auth.value!r}: run the command as the provisioning identity instead",
            as_json=args.json,
        )
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    try:
        result = run_guarded(provision_store_schema(store, posture=posture))
    except Exception as exc:  # noqa: BLE001 - a driver/DDL failure; report it redacted, never a traceback
        return _emit_error(
            f"provision-schema failed on the {store.backend.value} database "
            f"{store.database!r}: {type(exc).__name__}: {redact_log_line(str(exc))[:500]}",
            as_json=args.json,
        )
    mode = store.resolved_schema_management().value
    partial = "READ_COMMITTED_SNAPSHOT" in result.options_off
    if args.json:
        _print_json(
            {
                "ok": not partial,
                "backend": store.backend.value,
                "database": store.database,
                "schema": result.schema,
                "applied": result.applied,
                "options_off": list(result.options_off),
                "remedy": result.remedy,
                "schema_management": mode,
            },
            compact=True,
        )
    else:
        state = "applied" if result.applied else "already current"
        # _safe_print: a database or schema name outside cp1252 must not turn a committed
        # provisioning into a crash on a redirected Windows stdout.
        _safe_print(
            f"store schema {state}: {store.backend.value} database {store.database!r}, schema "
            f"{result.schema!r} ([store].schema_management = {mode!r}). The runtime login must "
            "resolve unqualified names in that schema"
        )
        if result.options_off:
            print(
                f"{'error' if partial else 'warning'}: {' and '.join(result.options_off)} is OFF "
                "after this run: this principal could not ALTER DATABASE. Have a DBA run: "
                f"{result.remedy}"
                + (
                    ". `serve` refuses to open the store while READ_COMMITTED_SNAPSHOT is off"
                    if partial
                    else ""
                ),
                file=sys.stderr,
            )
    return 3 if partial else 0


def _check_privileges(args: argparse.Namespace) -> int:
    """Read the privilege posture of the store and the other backend hops, and change nothing
    (BACKLOG #305).

    The store principal is PROBED, with the same probe the startup preflight runs, over a
    one-connection pool rather than a store open, so nothing is created, migrated or audited. Each
    configured Vault token is PROBED with a token self-lookup and a capabilities read, and the AD bind
    account with Who am I and a read of its own groups, each through the client the engine builds
    for that hop (:mod:`messagefoundry.privilege_probes`). SMTP and the IdP are printed with the
    identity the engine presents and the grant it needs, and marked not probed.

    Exit codes, which ``docs/DEPLOY-SERVER-DB.md`` §1.1 documents: 0 every probe that ran was clean;
    1 the settings did not load; 3 a probe observed a privilege beyond the documented grant; 4 a
    probe could not observe its principal. 3 wins when both apply.

    A last ``serve:`` line (the ``serve`` key under ``--json``) says what ``serve`` would do with the
    store and Vault observations under these settings (ADR 0199, ADR 0216). The store finding and a
    Vault grant in the refusing class gate a start; the line names a Vault finding that only warns
    and an LDAP over-grant, which do not, and a Vault probe failure that is not a network failure,
    a timeout or a 403, which gates serve's start only where serve's own probe meets it. The exit
    code does not follow it."""
    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import hop_posture_from_ai
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.privilege_check import (
        exit_code_for,
        render_text,
        serve_verdict,
        settings_hops,
        store_hop,
    )
    from messagefoundry.privilege_probes import probe_vault, read_ldap_bind
    from messagefoundry.store.base import probe_store_privileges

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    anchor_settings_store_path(settings, cwd=Path.cwd())  # the store serve opens (#5926)
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    report = run_guarded(probe_store_privileges(settings.store, posture=posture))
    others = settings_hops(
        settings,
        vault_probe=functools.partial(probe_vault, settings=settings, posture=posture),
        ldap_probe=lambda: read_ldap_bind(settings, posture),
    )
    hops = [store_hop(report, settings.store), *others]
    code = exit_code_for(hops)
    serve = serve_verdict(report, settings, hops)
    if args.json:
        _print_json(
            {"exit_code": code, "serve": serve, "hops": [h.as_dict() for h in hops]}, compact=True
        )
    else:
        for line in render_text(hops):
            _safe_print(line)
        _safe_print(f"serve: {serve}")
    return code


class _KeylessProvisionRefused(RuntimeError):
    """``provision-admin`` found its opened store keyless although a key is configured (#1905)."""


class _UnauditableWrite(RuntimeError):
    """A command's audit row would be refused, found before its first write (BACKLOG #1916)."""


def _refuse_an_unauditable_write(store: Store) -> None:
    """Raise :class:`_UnauditableWrite` when ``store`` would refuse this command's audit row.

    For a command that writes other rows BEFORE its audit row -- ``provision-admin`` writes the
    account. Without this, a refused audit append lands after those writes, so the change is made
    and nothing records who made it. The case that reaches it: a keyed chain opened from a shell
    with no key, under a stale audited opt-out that let the open through.

    ``admin-unlock`` and ``admin-reset-totp`` append their row in the write's own transaction, so a
    refused append rolls the write back (BACKLOG #5633, #2226); they call this first so the ordinary
    refusal exits 2, could not start, before any write is tried.

    ``admin-set-notify-email`` writes its audit row first, and calls this anyway: the refusal it
    raises exits 2, could not start, where the append's own refusal could not be told apart from a
    busy store, which exits 1 (BACKLOG #2124)."""
    refusal = store.audit_append_refusal()
    if refusal is not None:
        raise _UnauditableWrite(
            f"refusing to write anything: this command's audit row would be refused ({refusal})"
        )


def _key_file_access_gate(
    path: str,
    *,
    what: str,
    remedy: str | Callable[[], str],
    enforcing: bool,
    absent_ok: bool = False,
    engine_owned: bool = False,
) -> bool:
    """May ``serve`` use the key file at ``path``? ``False`` means refuse the start.

    The rule is :func:`~messagefoundry.config.key_file_access.key_file_problem`, which the registry
    preflight for connection key files applies too (BACKLOG #3402). Under
    ``[security].enforcement = enforce`` a problem is an error and the answer is ``False``; under
    ``warn`` it is a warning and the start goes on. ``what`` names the file for the operator and
    ``remedy`` says what to do about it, or is called for that text only when a problem is
    reported, under ``warn`` as under ``enforce``. With ``absent_ok`` a missing file passes, for the loader
    to fail on. ``engine_owned`` is :func:`key_file_problem`'s, for a file only the engine writes."""
    from messagefoundry.config.key_file_access import key_file_problem

    problem = key_file_problem(
        path, what=what, remedy=remedy, absent_ok=absent_ok, engine_owned=engine_owned
    )
    if problem is None:
        return True
    if enforcing:
        print(f"error: {problem}; refusing to start.", file=sys.stderr)
        return False
    print(f"warning: {problem}.", file=sys.stderr)
    return True


def _store_key_file_gate(settings: ServiceSettings, *, enforcing: bool) -> bool:
    """:func:`_key_file_access_gate` for the DPAPI store key file, when the provider loads one.

    Machine-scope DPAPI lets any account on the host unprotect the blob, so the file's access list
    is what keeps the key from the others. ``protect-key`` creates the file restricted; this
    catches one that was moved, copied or re-granted since. A file that is absent is left to the
    key provider, which fails closed on it at store open and says why."""
    from messagefoundry.secrets_dpapi import dpapi_available
    from messagefoundry.store.keyprovider import provider_key_file

    key_file = provider_key_file(settings.store)
    # Off Windows the file cannot be used at all: the key provider refuses it at store open and says
    # so, which is the fault the operator needs to hear about.
    if key_file is None or not dpapi_available():
        return True
    # absent_ok, not Path.exists(): a missing name is left to the key provider, but a link to a
    # missing file, a share that cannot be reached and a file whose status cannot be read are
    # judged, and refused (vault BACKLOG #5657).
    return _key_file_access_gate(
        key_file,
        absent_ok=True,
        what="the store key file named by [store].encryption_key_file",
        remedy=(
            "Restrict it to the account the engine runs as, SYSTEM and Administrators, or write "
            "the key again with `messagefoundry protect-key` to a new path in a folder no broad "
            "group may delete a file in, with no junction or link on its path, or folder holding or above one, that an account the check does not trust can change (it trusts at least SYSTEM and Administrators, and the engine's own account unless it is Local service or Network service, or cannot be read)"
        ),
        enforcing=enforcing,
    )


def _engine_account_name() -> str:
    """The POSIX account this process runs as, by name, or its uid when it has none. POSIX only."""
    if sys.platform == "win32":
        raise RuntimeError("an account name by uid is read on POSIX only")
    import os
    import pwd

    uid = os.geteuid()
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:  # a uid with no passwd entry, as in a container run with --user
        return str(uid)


def _generated_tls_key_remedy(state_dir: Path, *, file_backed_store: bool = True) -> str:
    """What :func:`_generated_tls_key_gate` tells the operator to do. It also covers the store
    directory the key sits in, which the check judges on every platform (vault BACKLOG #5636,
    #5657): on POSIX with the commands to fix its mode and owner, the path shell-quoted so they can
    be pasted as printed, and on Windows in words, since a new pair would land in it again.

    ``file_backed_store`` is ``False`` for a PostgreSQL or SQL Server store, which keeps no data
    in that directory: the pair is still minted beside ``[store].path``, unused for data there, so
    the remedy says which directory that is rather than calling it the store's (vault BACKLOG
    #5656)."""
    import shlex

    if file_backed_store:
        holder, place = "that is the store's directory", "the store"
    else:
        # The folder that holds the store path, as --db or [store].path names it, though such a
        # store keeps no data there (api.tls.generated_state_dir).
        holder = (
            "that is the directory the engine mints its own pair in, the folder that holds its "
            "store path (--db, or [store].path), which a PostgreSQL or SQL Server store keeps no "
            "data in"
        )
        place = "that store path"

    remedy = (
        "Where the refusal names who owns the key itself, rather than the directory that "
        "holds it, delete it and its certificate so the next start mints a pair the engine "
        "owns: restricting it does not change its owner. Otherwise "
        "restrict it to the account the engine runs as, or delete it and its certificate so "
        "the next start mints a new pair. "
    )
    if sys.platform != "win32":
        directory = shlex.quote(str(state_dir))
        remedy += (
            f"Where the refusal names the directory that holds it, {holder}. "
            f"Where it names the directory's mode, remove the write bits: chmod go-w {directory}. "
            "Where it names the directory's owner, give it to the account the engine runs as: "
            f"chown {shlex.quote(_engine_account_name())} {directory}. "
            f"Where it names a link on its path, keep {place} where no link above it, or folder "
            "holding or above one, is owned by an account other than root or the engine's own "
            "or may be written by a group or other without the sticky bit, since a new pair would be "
            "minted in the same place. Where it names a mount type, a part of the key's path is on that "
            "mount, and a new pair would be minted on it again: set [api].tls_cert_file and "
            "[api].tls_key_file to a pair of your own on a local file system. "
        )
    else:
        remedy += (
            f"Where the refusal names the directory that holds it, {holder}. In that "
            "directory, remove a broad group's right to delete files in it or change its access list, and "
            "give it an owner that is not such a group. Where it names a folder, junction or link "
            f"on its path, keep {place} "
            "where no junction or link above it, or folder holding or above one, can be "
            "changed by an account the check does not trust (it trusts at least SYSTEM and "
            "Administrators, and the engine's own account unless it is Local service or Network "
            "service, or cannot be read). A new pair would be minted in the same place again. "
        )
    return remedy + (
        "If the volume itself widens the file on every mount, "
        "set [api].tls_cert_file to a certificate of your own"
    )


def _generated_tls_key_gate(settings: ServiceSettings, state_dir: Path, *, enforcing: bool) -> bool:
    """:func:`_key_file_access_gate` for the TLS private key the engine minted into ``state_dir``.

    The key is created restricted, so this catches a pair that was copied into a broader directory
    or re-granted since. Only the generated pair, as the plan names it: an operator's own
    ``[api].tls_key_file`` is judged by :func:`_operator_tls_key_gate`."""
    from messagefoundry.api.tls import plan_api_tls_material
    from messagefoundry.config.settings import StoreBackend

    plan = plan_api_tls_material(settings.api, state_dir=state_dir)
    if plan.source != "generated" or plan.key_file is None:
        return True
    return _key_file_access_gate(
        plan.key_file,
        what=f"the generated TLS private key {plan.key_file}",
        # Built only for a refusal: the POSIX remedy reads the engine's account name, which a
        # passing start need not look up (vault BACKLOG #5656).
        remedy=lambda: _generated_tls_key_remedy(
            state_dir, file_backed_store=settings.store.backend == StoreBackend.SQLITE
        ),
        enforcing=enforcing,
        engine_owned=True,  # only the engine mints this key, so its owner is vetted
    )


def _operator_tls_key_gate(settings: ServiceSettings, state_dir: Path, *, enforcing: bool) -> bool:
    """:func:`_key_file_access_gate` for the TLS private key an operator supplied (BACKLOG #3402).

    That is ``[api].tls_key_file``, or ``[api].tls_cert_file`` when no key file is set, because
    the key is then in the certificate PEM and the loader reads it from there. A file that is
    absent is left to the loader at the TLS build, which fails the start on it."""
    from messagefoundry.api.tls import plan_api_tls_material
    from messagefoundry.config.key_file_access import KEY_FILE_REMEDY

    plan = plan_api_tls_material(settings.api, state_dir=state_dir)
    if plan.source != "operator" or plan.cert_file is None:
        return True
    if plan.key_file:
        key_file, what = plan.key_file, "the TLS private key named by [api].tls_key_file"
    else:
        key_file = plan.cert_file
        what = "the certificate named by [api].tls_cert_file, which holds the TLS private key"
    return _key_file_access_gate(
        key_file,
        what=what,
        remedy=KEY_FILE_REMEDY,
        enforcing=enforcing,
        absent_ok=True,
    )


def _store_key_configured(settings: ServiceSettings) -> bool:
    """Is a store key configured? The at-rest gate's one test for "keyed". A local key or a DPAPI key
    file counts when ``[store].key_provider`` reads it (BACKLOG #2077), and an external provider such
    as ``vault`` counts on its own (BACKLOG #1998). The rule is
    :func:`~messagefoundry.store.keyprovider.provider_reads_a_configured_key`. A
    ``MEFOR_STORE_ENCRYPTION_KEY`` of blanks only beside a retired key does not count
    (BACKLOG #5310, #5308), so the gate refuses it.

    The test reads what is CONFIGURED, not what resolves: the gate runs before ``open_store`` and must
    not need the network. That is safe because a source that cannot resolve fails closed at
    ``open_store`` -- an unreadable key file raises ``DpapiError``, and an external provider, or a
    pinned built-in one that ignores the key that is set, raises ``KeyProviderError`` -- rather than
    opening under the identity cipher. (Under ``vault_transit`` the store never resolves
    ``key_provider`` at all, and Transit encrypts.) It consults ``cipher_provider`` only for the
    carve-out below: Transit with no local key at all still reads as keyless -- the documented
    ``vault_transit`` precondition in ``docs/CONFIGURATION.md`` -- and keeping the test here means
    that gap, when it is closed, is closed once for every command that applies the gate.

    Under ``vault_transit`` a local key counts whichever provider is pinned, as it did before #2077:
    the store's cipher never resolves ``key_provider`` there, so an ignored local key cannot make the
    store open plaintext. The DR backup path DOES resolve it, and refuses an ignored key there
    through ``store.base._checked_active_key``. ``rotate-key`` refuses this mode before it resolves
    a key (BACKLOG #2109)."""
    from messagefoundry.store.base import blank_active_key, retired_without_active_refusal
    from messagefoundry.store.keyprovider import provider_reads_a_configured_key

    store = settings.store
    if blank_active_key(store) and retired_without_active_refusal(store) is not None:
        # A key of blanks only beside a retired key is no key (BACKLOG #5310, #5308). Answered
        # here, so ``serve``, which runs the gate only when this says unkeyed, refuses it too.
        return False
    if store.cipher_provider == "vault_transit" and (
        store.encryption_key or store.encryption_key_file
    ):
        return True
    return provider_reads_a_configured_key(store)


def _unread_key_text(settings: ServiceSettings) -> str:
    """The refusal text when the gate returns ``KEYLESS_REFUSED_BY_UNREAD_KEY``: which key source the
    pinned ``[store].key_provider`` reads, and that the one that is set would be ignored (#2077), or
    that a retired key is set with no active key (BACKLOG #5310, #5308)."""
    from messagefoundry.store.base import retired_without_active_refusal
    from messagefoundry.store.keyprovider import unread_key_refusal

    return (
        unread_key_refusal(settings.store)
        or retired_without_active_refusal(settings.store)
        or "[store].key_provider does not read the key that is set."
    )


def _chain_registry_guards(
    *guards: Callable[[Registry], None] | None,
) -> Callable[[Registry], None]:
    """One registry guard that runs each given guard in order; ``None`` entries are skipped.

    The engine takes a single guard. Each raises ``WiringError`` to refuse a graph, so the first
    refusal wins and the later guards do not run on that load."""
    live = [guard for guard in guards if guard is not None]

    def chained(registry: Registry) -> None:
        for guard in live:
            guard(registry)

    return chained


def _keyless_opt_out_switches(settings: ServiceSettings) -> str:
    """The at-rest opt-out as the operator wrote it, for the keyless messages (vault BACKLOG #2340).

    Two ``[security]`` switches set the one ``[store].allow_unencrypted_phi`` the gate reads:
    ``encrypt_stored_data = false`` and ``allow_unencrypted_phi = true``. The messages used to name
    the second whichever was set, so an operator who wrote only the first was told about a key that
    is not in their file. Both are named when both are set. With neither set, the store flag was set
    some other way, and the text falls back to the switch that would set it."""
    security = settings.security
    switches = []
    if not security.encrypt_stored_data:
        switches.append("[security].encrypt_stored_data=false")
    if security.allow_unencrypted_phi or not switches:
        switches.append("[security].allow_unencrypted_phi=true")
    return " and ".join(switches)


def _keyless_start_audit_line(
    opt_out_switches: str,
    *,
    env_name: str | None,
    production: bool,
    enforcing: bool,
    what: str = "starting keyless",
) -> str:
    """The AUDIT line for a start the at-rest opt-out lets run keyless (BACKLOG #5391).

    One text for ``serve`` and ``supervise``, which differ only in ``what``. ``opt_out_switches``
    is :func:`_keyless_opt_out_switches`, which ``serve`` has already computed for its warning, so
    the warning and the record name the same switches. Under strict enforcement the second
    acknowledgment was verified by the caller's gate, so the line names it too; the warn posture
    names the opt-out alone, as the operator wrote it (vault BACKLOG #2340)."""
    strict = (
        " + [security].allow_unencrypted_phi_under_strict_enforcement=true" if enforcing else ""
    )
    return (
        f"AUDIT: {what} on a {'production ' if production else ''}PHI instance "
        f"(environment {env_name!r}) because {opt_out_switches}{strict}"
        " — PHI is stored UNENCRYPTED at rest (at-rest encryption opt-out override)."
    )


def _keyless_store_gate(settings: ServiceSettings) -> str | None:
    """Which at-rest gate refuses opening this store for writing, or ``None`` when it may be opened.

    The DECISION, stated once for every command that opens a store for writing on a fresh install:
    ``serve``, and ``provision-admin`` since BACKLOG #1905. Before that item the decision lived inline in
    ``serve`` alone, so the documented install order -- ``provision-admin`` before the first ``serve``,
    with the key in the service environment rather than the operator's shell -- opened the store with
    no key, wrote the first audit row as keyless SHA-256, and left a chain that a later keyed open
    reports as broken: a store that holds a key requires every audit row keyed, and only an EMPTY
    ``audit_log`` gets a genesis row.

    ``None`` covers two cases: a key is configured, or one of the audited opt-outs applies (the caller
    then proceeds keyless and says so). The WORDING stays with each caller, because the remedy differs:
    ``serve`` may point at ``gen-key`` for a new install, while ``provision-admin`` must point at the key
    the service already holds -- a new key there keys the chain under a key the service does not have.

    The opt-out rule itself is :func:`~messagefoundry.config.settings.keyless_opt_out_refusal`, shared
    with ``open_store`` since BACKLOG #1916. This gate is the early, command-worded refusal for the two
    commands that create a store; ``open_store`` is the one no command can skip.

    A key that IS set but that a pinned ``[store].key_provider`` does not read returns
    ``KEYLESS_REFUSED_BY_UNREAD_KEY`` before the opt-out is consulted (BACKLOG #2077). No opt-out
    waives it: the settings name a key, so a keyless open is not what anyone configured.
    ``open_store`` refuses the same case, through ``store.base._checked_active_key``. So does a
    retired key with no active key, by the same return (BACKLOG #5310, #5308), an active key of
    blanks only counting as none. That sentinel's value names ``[store].key_provider``, which is
    not this case's setting, so no caller may print the value: each prints
    :func:`_unread_key_text`, which names the cause."""
    from messagefoundry.config.settings import (
        KEYLESS_REFUSED_BY_UNREAD_KEY,
        keyless_opt_out_refusal,
    )
    from messagefoundry.store.base import retired_without_active_refusal
    from messagefoundry.store.keyprovider import unread_key_refusal

    if _store_key_configured(settings):
        return None
    if (
        unread_key_refusal(settings.store) is not None
        or retired_without_active_refusal(settings.store) is not None
    ):
        return KEYLESS_REFUSED_BY_UNREAD_KEY
    return keyless_opt_out_refusal(settings.store, settings.security)


def _offline_security_notifier(
    settings: ServiceSettings,
    posture: HopPosture | None = None,
    *,
    audit: NoticeAuditSink | None = None,
) -> SecurityEventNotifier | None:
    """The per-user security notifier ``serve`` would wire, built for an offline command (#2019).

    ``audit`` is where a notice that never left is recorded, as
    ``auth.security_notice_undelivered`` with the recipient as actor (BACKLOG #5634), as the API
    lifespan records it. A send can fail, and be recorded, as soon as the notifier is started and
    fed, and at the latest during its :meth:`~SecurityEventNotifier.aclose` drain, so a store passed
    here must stay open until ``aclose`` returns: a row written to a closed store fails and is
    swallowed. A command whose store is already closed passes :class:`_ReopeningNoticeAudit`
    instead. ``None`` records nothing.

    ``posture`` is the caller's instance posture, for the Vault hop a ``[secrets]`` read can dial
    (vault BACKLOG #2983). ``None`` counts as enforcing there. The SMTP login's revocation guard
    (BACKLOG #2193) reads ``posture`` too, and where it is ``None`` it reads the instance's own,
    derived from ``settings``. That guard would count no posture as enforcing, so on a ``warn``
    instance the derived posture is what lets it warn rather than refuse. ``admin-reset-totp``
    passes :func:`_command_hop_posture`'s value (BACKLOG #2532): the instance's posture at
    ``enforce`` and ``None`` at ``warn``, so at ``warn`` its Vault read still refuses an unattested
    off-box Vault, where ``serve``'s would cross with a WARNING.

    Same conditions as the API lifespan: ``[auth].notify_security_events`` on, and an ``[alerts]``
    SMTP host and sender. ``None`` otherwise, and the caller's notice is then dropped with the
    WARNING ``AuthService`` logs for every notice with no channel. The host and sender are checked
    first, so a site with no relay never resolves a secret provider.

    **An SMTP hop that does not authenticate the relay is refused unless acknowledged**, whatever the
    instance's posture. ``serve`` refuses that hop only on a PHI instance under ``enforce``, and that
    posture is derived from more than this command reads. Refusing everywhere is the stricter of the
    two, and it costs one notice rather than putting the notice on an unauthenticated hop. A login
    never reaches this point on such a hop: settings refuse ``[alerts].email_username`` beside it
    at load (vault BACKLOG #3533 item 3).

    **A failure to build the channel here is WARNED and yields ``None`` rather than refusing.**
    This serves a recovery command, and losing the notice is the smaller harm than losing the
    recovery. A build error escaping here would also land after the store was created, leaving no
    administrator. The audit row then records that no channel was wired. That covers a relay CA the
    trust-anchor checks refuse (BACKLOG #3470): the CA is never loaded, and the notice is dropped.

    **One shape is refused earlier, and the command does not run.** An ``[alerts]`` SMTP login
    (``email_username`` set) beside ``email_use_tls = false`` or ``email_tls_verify = false`` is
    refused when settings load (vault BACKLOG #3533 item 3). That is before any store is opened or
    created, so at least ``provision-admin``, ``serve`` and ``supervise`` stop there and leave
    nothing half-written; ``check`` fails its required ``posture`` leg on it and runs the rest.
    The remedy is to verify the relay's TLS, or to remove
    ``email_username`` and the password and send unauthenticated.
    """
    from messagefoundry.config.secretprovider import resolve_secret_provider
    from messagefoundry.config.settings import hop_posture_from_ai
    from messagefoundry.pipeline.security_notify import security_notifier_from_settings

    alerts = settings.alerts
    if not (settings.auth.notify_security_events and alerts.email_smtp_host and alerts.email_from):
        return None
    if not _offline_smtp_hop_unauthenticated_permitted(settings, what="security notice"):
        return None
    try:
        # BACKLOG #3470: the relay's CA takes the trust-anchor checks `serve` gives it. A refusal
        # drops the notice, as any other failure here does; the recovery itself goes on.
        if not _offline_smtp_relay_ca_accepted(settings, what="security notice"):
            return None
        return security_notifier_from_settings(
            alerts,
            secret_provider=resolve_secret_provider(settings.secrets, posture=posture),
            trust_anchor_policy=settings.tls.policy(),
            audit=audit,
            # BACKLOG #2193: the SMTP login's revocation guard. A refusal is caught below, as
            # every build failure here is: the notice is dropped and the recovery goes on. A caller
            # with no posture, such as admin-reset-totp at warn (BACKLOG #2532), gets the instance's
            # own, derived from these settings, so a warn instance warns rather than taking the
            # guard's enforcing default for no posture. The Vault read above keeps the caller's
            # posture, where None counts as enforcing.
            posture=(
                posture
                if posture is not None
                else hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
            ),
        )
    except Exception as exc:  # noqa: BLE001 - best-effort channel; the recovery must not die here
        print(
            f"WARNING: the security-notice channel could not be built ({exc}), so no security "
            "notice is sent from this command.",
            file=sys.stderr,
        )
        return None


def _offline_smtp_hop_unauthenticated_permitted(settings: ServiceSettings, *, what: str) -> bool:
    """Whether an offline command may send a ``what`` over the ``[alerts]`` SMTP hop as configured.

    False, with a WARNING, for a hop that does not authenticate the relay (``email_use_tls`` or
    ``email_tls_verify`` false) unless ``[security].allow_unverified_alert_smtp_tls`` acknowledges
    it. :func:`_offline_security_notifier` says why an offline command refuses that hop at every
    posture. An acknowledged one is sent over, and said so, never silently."""
    alerts = settings.alerts
    unauthenticated = not alerts.email_use_tls or not alerts.email_tls_verify
    if unauthenticated and not settings.security.allow_unverified_alert_smtp_tls:
        print(
            "WARNING: the [alerts] SMTP hop does not authenticate the relay (email_use_tls or "
            f"email_tls_verify is false), so no {what} is sent from this command. Set "
            "[security].allow_unverified_alert_smtp_tls=true to accept that hop deliberately.",
            file=sys.stderr,
        )
        return False
    if unauthenticated:
        # Acknowledged, and never silent: `serve` logs the same acknowledgment as an AUDIT line.
        print(
            "WARNING: sending over an [alerts] SMTP hop that does not authenticate the relay, "
            f"permitted by [security].allow_unverified_alert_smtp_tls=true. The {what} can be read "
            "on that hop. No login crosses it: [alerts].email_username beside that hop is refused "
            "when settings load.",
            file=sys.stderr,
        )
    return True


def _offline_smtp_relay_ca_accepted(settings: ServiceSettings, *, what: str) -> bool:
    """Whether the ``[alerts]`` relay's CA passes the trust-anchor checks ``serve`` gives it
    (BACKLOG #3470). False, with a WARNING, when they refuse it: the command goes on and sends no
    ``what`` over that relay. May raise what the checks raise; the callers treat that as a channel
    that could not be built."""
    from messagefoundry.auth.trust_anchors import anchor_refusal, smtp_hop_anchor_spec
    from messagefoundry.config.settings import SecurityEnforcement
    from messagefoundry.controlchars import scrub_control_chars

    relay_ca = smtp_hop_anchor_spec(settings.alerts, settings.auth, settings.tls)
    enforcing = settings.security.enforcement is SecurityEnforcement.ENFORCE
    if relay_ca is not None and (refusal := anchor_refusal(relay_ca, enforcing=enforcing)):
        # The refusal's text is written for a start. This command does not stop on it.
        print(
            f"WARNING: {scrub_control_chars(str(refusal))}\nThis command goes on, but it "
            f"sends no {what} over that relay.",
            file=sys.stderr,
        )
        return False
    return True


#: ``via`` on the ``administrator_granted`` alert ``provision-admin`` raises (vault BACKLOG #3849 B5).
_PROVISION_ADMIN_GRANT_VIA = "provision_admin"
#: How long ``provision-admin``'s alert step waits, in all, for the alert's sends and its
#: open-instance write before it closes the store. The recovery codes are shown before the step
#: starts, so this bound protects the command's result and not the codes; the step as a whole is
#: bounded by :data:`_OFFLINE_ALERT_STEP_SECONDS`.
_OFFLINE_ALERT_WAIT_SECONDS = 15.0
#: How long the alert step waits for each of the store reopen its open-instance record needs and
#: that store's close. A store that does not open in time costs that record, not the page. It
#: bounds an await only: a synchronous hop inside the open, such as the key provider's, is bounded
#: by its own client's timeout and by :data:`_OFFLINE_ALERT_STEP_SECONDS`.
_OFFLINE_ALERT_REOPEN_SECONDS = 5.0
#: How long ``provision-admin`` waits for its whole alert step, the notifier build, the store
#: reopen, the sends, the open-instance write and the close, before it prints its result without
#: the step's answer. The build has no bound of its own, so a slow build can run a step past this
#: that would have answered True; the command then reports no confirmed delivery and logs the
#: fallback, the safe direction.
_OFFLINE_ALERT_STEP_SECONDS = 30.0


def _offline_alert_notifier(
    settings: ServiceSettings, posture: HopPosture | None
) -> NotifierAlertSink | None:
    """The ``[alerts]`` notifier ``serve`` would wire, built for an offline command (vault BACKLOG
    #3849 B5), or ``None`` when no transport is configured, as ``serve`` then falls back to its
    logging sink. Synchronous, and it may read anchor files and reach a secret provider, so an
    async caller runs it off the loop.

    The email transport is dropped, and any webhook kept, when the SMTP hop is one an offline command
    refuses (:func:`_offline_smtp_hop_unauthenticated_permitted`) or its relay CA is refused
    (:func:`_offline_smtp_relay_ca_accepted`), as the ``serve`` lifespan drops it for a refused CA.
    The checks run only when the email transport would be built at all. A build failure with both
    transports configured is WARNED and retried with each one alone, the webhook first, so a secret
    this shell cannot resolve for the relay does not also cost the webhook, nor a webhook refused at
    construction the relay. A failure with nothing left to drop yields ``None``, and the caller's
    alert reaches the log instead: the grant it reports has already been written, and a recovery
    command must not die on its page.

    ``posture`` keys the transports' revocation guards (BACKLOG #2193). Where it is ``None`` the
    guards get the instance's own, derived from ``settings``, as :func:`_offline_security_notifier`
    gives its guard, so a ``warn`` instance warns rather than taking the guards' enforcing default
    for no posture. The Vault read for the SMTP password keeps the caller's posture, where ``None``
    counts as enforcing, as there. ``provision-admin`` always passes one, so the split is reached
    only by a caller with none.

    A revocation guard's refusal, bare or as the cause of a ``SecretProviderError`` from the Vault
    hop, is printed in its own words, once: it names the hop, its host and the setting that clears
    it, and reads no secret, as ``_build_provision_auth_service`` shows one. Every other failure is
    named by its class only.
    """
    from messagefoundry.config.secretprovider import SecretProviderError, resolve_secret_provider
    from messagefoundry.config.settings import hop_posture_from_ai
    from messagefoundry.config.tls_policy import InsecureHopRefused
    from messagefoundry.controlchars import scrub_control_chars
    from messagefoundry.pipeline.alert_sinks import (
        alerts_without_email,
        alerts_without_webhook,
        configured_alert_transport_names,
        notifier_from_settings,
    )

    guard_posture = (
        posture
        if posture is not None
        else hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    )

    def build(alerts: AlertsSettings) -> NotifierAlertSink | None:
        # The provider is resolved only for a build that names a secret reference, which only the
        # email transport does: a provider this shell cannot reach must not cost the webhook.
        return notifier_from_settings(
            alerts,
            secret_provider=(
                resolve_secret_provider(settings.secrets, posture=posture)
                if alerts.email_password_secret
                else None
            ),
            trust_anchor_policy=settings.tls.policy(),
            posture=guard_posture,
        )

    # The class only, as `_build_provision_auth_service` names a secret failure: the text of a
    # provider's error can carry its address or a reference. A revocation guard's refusal is the
    # one exception, printed once in its own words.
    failures: list[str] = []
    shown: set[str] = set()

    def failed(exc: Exception) -> None:
        failures.append(type(exc).__name__)
        # The Vault provider raises its revocation refusal as the cause of its own type (#2317).
        hop = exc.__cause__ if isinstance(exc, SecretProviderError) else exc
        if isinstance(hop, InsecureHopRefused):
            refusal = scrub_control_chars(_sentence(hop))
            if refusal not in shown:
                shown.add(refusal)
                print(f"WARNING: {refusal}", file=sys.stderr)

    alerts = settings.alerts
    names = configured_alert_transport_names(alerts)
    if not names:
        # As `serve` with no transport: the logging sink. Nothing is resolved for it.
        return None
    emails = "email" in names
    if emails:
        try:
            hop_accepted = _offline_smtp_hop_unauthenticated_permitted(
                settings, what="alert email"
            ) and _offline_smtp_relay_ca_accepted(settings, what="alert email")
        except Exception as exc:  # noqa: BLE001 - a check that cannot decide costs the email only
            print(
                f"WARNING: the [alerts] SMTP hop could not be checked ({type(exc).__name__}), so "
                "no alert email is sent from this command.",
                file=sys.stderr,
            )
            hop_accepted = False
        if not hop_accepted:
            alerts, emails = alerts_without_email(alerts), False
    try:
        return build(alerts)
    except Exception as exc:  # noqa: BLE001 - best-effort channel; the grant is already written
        failed(exc)
    if emails and len(names) > 1:
        print(
            f"WARNING: the [alerts] notifier could not be built ({failures[0]}); this command "
            "tries again with the webhook alone, then with the email transport alone.",
            file=sys.stderr,
        )
        for alone, dropped in (
            (alerts_without_email(alerts), "email"),
            (alerts_without_webhook(alerts), "webhook"),
        ):
            try:
                built = build(alone)
            except Exception as retry:  # noqa: BLE001 - as above
                failed(retry)
                continue
            print(
                f"WARNING: the [alerts] notifier was built without the {dropped} transport, so "
                f"this command's alert is not sent by {dropped}.",
                file=sys.stderr,
            )
            return built
    print(
        f"WARNING: the [alerts] notifier could not be built ({', '.join(failures)}), so this "
        "command's alert goes to the log only.",
        file=sys.stderr,
    )
    return None


#: Tasks :func:`_within` stopped waiting for, held so the loop's weak task references cannot drop
#: one before it settles.
_LATE_TASKS: set[Any] = set()


async def _within[T](
    awaitable: Awaitable[T], timeout: float, on_late: Callable[[asyncio.Future[T]], None]
) -> T:
    """``awaitable``'s result, waited on for at most ``timeout`` seconds, else
    :class:`TimeoutError`; ``on_late`` gets the task once it settles, when this stopped waiting first.

    Not ``asyncio.timeout`` around the await (vault BACKLOG #3849, repair 3): a cancel that lands
    after the awaited call finished but before the awaiting coroutine resumed throws into it, and
    the result, an opened store, is discarded with nothing to close it. Nor is the task cancelled
    at the bound: a driver cancelled mid-open can drop a handle it already holds, and a close
    cancelled mid-way leaves one half closed. The work runs as its own task, left to finish while
    the loop runs, so a result that lands in that time is never thrown away. It does not outlive
    the loop: ``provision-admin``'s step loop ends once the step answers, and a task still running
    then is cancelled by that shutdown, its own cancel handling then owning the cleanup."""
    import asyncio

    task = asyncio.ensure_future(awaitable)
    try:
        await asyncio.wait({task}, timeout=timeout)
    except BaseException:
        _hold_late(task, on_late)
        raise
    if not task.done():
        _hold_late(task, on_late)
        raise TimeoutError
    return task.result()


def _hold_late[T](task: asyncio.Future[T], on_done: Callable[[asyncio.Future[T]], None]) -> None:
    """Hold ``task`` in :data:`_LATE_TASKS` until it settles, then hand it to ``on_done``."""
    _LATE_TASKS.add(task)
    task.add_done_callback(_LATE_TASKS.discard)
    task.add_done_callback(on_done)


def _close_late_store(opened: asyncio.Future[Store]) -> None:
    """``on_late`` for the alert's store open: close a store that opened after its bound, and name
    the class of an open that failed after it, which the caller logged only as a timeout."""
    import asyncio

    if opened.cancelled():
        return
    if (exc := opened.exception()) is not None:
        logging.getLogger(__name__).warning(
            "the alert's store reopen failed after its bound (%s)", type(exc).__name__
        )
        return
    _hold_late(asyncio.ensure_future(opened.result().close()), _log_late_close)


def _log_late_close(closing: asyncio.Future[None]) -> None:
    """``on_late`` for the alert's store close, and for a late store's: name a failure's class."""
    if not closing.cancelled() and (exc := closing.exception()) is not None:
        logging.getLogger(__name__).warning(
            "the alert's store did not close cleanly (%s)", type(exc).__name__
        )


#: How long ``admin-reset-totp`` waits for the record of a notice whose send failed: the store's
#: reopen and the one write, together (BACKLOG #5634). They run on their own loop in a daemon
#: thread, so a synchronous hop inside the open, such as the key provider's, is inside the bound
#: too. At the bound the command logs that the record's outcome is unknown and stops waiting; the
#: record may still land later, or not.
_OFFLINE_NOTICE_RECORD_SECONDS = 10.0


class _ReopeningNoticeAudit:
    """A :class:`NoticeAuditSink` that opens a store only to write the row, for a command whose own
    store has closed before its notice is drained, as ``admin-reset-totp``'s has (BACKLOG #5634).

    A notice that is sent opens nothing. The reopen, the write and the close run on their own
    event loop in a daemon thread, as :func:`_run_offline_alert_step` runs the alert step. The
    command waits for at most :data:`_OFFLINE_NOTICE_RECORD_SECONDS` for the answer, and no longer
    than that: the write's answer, a commit or a failure, is given before the close, and the close
    and the thread loop's teardown come after it. A failed open is answered as it fails. Nothing inside the command's own loop could bound the wait: the open's key-provider hop is
    synchronous, and a worker-thread call still running would hold that loop's executor shutdown.

    A record still running at the time limit is not guaranteed either way: the process exit may
    wait for it, or it may be lost with no log line.

    The row counts as written only when the write returned. A failed open or write, whatever its
    class, is a miss, and raises into :meth:`SecurityEventNotifier._record_undelivered`, which
    logs the class and swallows it: the notice was best effort, and so is its record. A committed
    row is reported as missed only where ``record_audit`` raised, which can happen after a
    server-side COMMIT; a failed close is logged in the thread and raises nothing. At the bound the
    outcome is unknown, not a miss, so it is logged as still running, and this returns without
    raising. What the record then does is logged when it does, by class only. One whose wait was
    cancelled instead, by an interrupt, is not logged."""

    def __init__(self, opener: Callable[[], Awaitable[Store]]) -> None:
        self._opener = opener

    async def record_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        channel_id: str | None = None,
        detail: str | None = None,
        client: str | None = None,
        now: float | None = None,
    ) -> None:
        import asyncio
        import threading
        import time

        from messagefoundry.last_resort import run_guarded

        log = logging.getLogger(__name__)
        # The answer, set inside the coroutine the moment it is known, so the waiter never waits for
        # the close or the loop's teardown. `lock` orders it against the waiter giving up, so a late
        # outcome is logged exactly when nobody is waiting for it.
        lock = threading.Lock()
        answered = threading.Event()
        state = {"recorded": False, "late": False}
        failure: list[BaseException] = []

        def answer(*, recorded: bool) -> None:
            with lock:
                if answered.is_set():
                    return
                state["recorded"] = recorded
                answered.set()
                late = state["late"]
            if late and recorded:
                log.warning("an undelivered security notice was recorded after its bound")
            elif late:
                log.warning(
                    "an undelivered security notice could not be recorded after its bound (%s)",
                    type(failure[0]).__name__ if failure else "no answer",
                )

        def missed(exc: BaseException) -> None:
            if not failure:
                failure.append(exc)
            answer(recorded=False)

        async def write() -> None:
            try:
                store = await self._opener()
            except BaseException as exc:
                missed(exc)
                raise
            try:
                await store.record_audit(
                    action,
                    actor=actor,
                    channel_id=channel_id,
                    detail=detail,
                    client=client,
                    now=now,
                )
                answer(recorded=True)
            except BaseException as exc:
                # Answered before the close, so a slow close cannot turn this miss into a timeout.
                missed(exc)
                raise
            finally:
                try:
                    await store.close()
                except Exception as exc:  # noqa: BLE001 - the row, or the write's own error, stands
                    log.warning(
                        "a store reopened for an offline notice did not close cleanly (%s)",
                        type(exc).__name__,
                    )

        def run() -> None:
            try:
                run_guarded(write())
            except BaseException as exc:  # noqa: BLE001 - any class is a miss, read by the waiter
                if not failure:
                    failure.append(exc)
            finally:
                # A no-op once the write answered; otherwise the record is a miss.
                answer(recorded=False)

        threading.Thread(target=run, name="offline-notice-record", daemon=True).start()
        deadline = time.monotonic() + _OFFLINE_NOTICE_RECORD_SECONDS
        while not answered.is_set():
            if time.monotonic() >= deadline:
                with lock:
                    still_running = not answered.is_set()
                    if still_running:
                        state["late"] = True
                if still_running:
                    log.warning(
                        "the record of an undelivered security notice is still running after its "
                        "bound, so whether it lands is unknown"
                    )
                    return
                break
            await asyncio.sleep(0.05)
        if state["recorded"]:
            return
        cause = failure[0] if failure else None
        if isinstance(cause, Exception):
            raise cause
        raise RuntimeError(
            "the record ended without writing"
            + ("" if cause is None else f" ({type(cause).__name__})")
        )


class _CountingNoticeAudit:
    """A :class:`NoticeAuditSink` that forwards to ``inner`` and counts the undelivered records the
    notifier asked for, so ``provision-admin`` can say that delivery of a notice it reported as
    dispatched is unconfirmed (BACKLOG #5634). For a dispatched notice the notifier records a send
    that raised, and, when its close is cut, the send it cut or the notice it left queued (BACKLOG
    #6832); at least an interrupt cuts this command's close, and it ends the run before the count
    is read. So a count above zero says delivery is unconfirmed, whether or not the forwarded write
    then succeeded. A send can raise after the relay queued the mail, so it is not proof the notice
    never left. A count of zero is not a delivery receipt: a send that returned says only that the
    relay took the mail."""

    def __init__(self, inner: NoticeAuditSink) -> None:
        self._inner = inner
        self.undelivered = 0

    async def record_audit(
        self,
        action: str,
        *,
        actor: str | None = None,
        channel_id: str | None = None,
        detail: str | None = None,
        client: str | None = None,
        now: float | None = None,
    ) -> None:
        self.undelivered += 1
        await self._inner.record_audit(
            action, actor=actor, channel_id=channel_id, detail=detail, client=client, now=now
        )


async def _raise_offline_administrator_granted(
    settings: ServiceSettings,
    posture: HopPosture | None,
    open_alert_store: Callable[[], Awaitable[Store]],
    *,
    username: str,
    granted_by: str,
) -> bool:
    """Raise ``administrator_granted`` for an Administrator ``provision-admin`` just granted (vault
    BACKLOG #3849 B5), and return whether an ``[alerts]`` transport confirmed delivering it.

    Every role grant the web console makes raises this alert. Since vault BACKLOG #2711 step 1 this
    command can add an Administrator beside directory ones that still sign in, and before this
    nobody was paged. It is raised on every successful run, a first install included, because the
    console pages every grant too and a "beside others" condition would be one more read that can
    race.

    The notifier is the one ``serve`` wires. When one is built, ``open_alert_store`` is called so
    the alert also lands as an open alert instance the web console lists once the engine runs (ADR
    0044), best effort: a store that does not open within :data:`_OFFLINE_ALERT_REOPEN_SECONDS`
    costs that record, not the page. With no notifier nothing would record one, so the store is
    not opened. The notifier is started, fed and drained here, because the loop ends with the
    step, within :data:`_OFFLINE_ALERT_WAIT_SECONDS`. No suspend window is primed: a muted key
    would page anyway, the safe direction for one alert.

    True only when a transport confirmed delivery in time (:func:`_feed_offline_alert`). False
    when no notifier was built, it raised, no transport confirmed, or nothing answered in time: the
    CALLER then writes the logging sink's line,
    so the line is written once whether or not this step answers at all. It never raises. Its own
    failure lines name the exception's class only, because a provider's or driver's text can carry
    an address; a revocation guard's refusal, which names its hop's host and reads no secret, is
    the one text :func:`_offline_alert_notifier` prints (BACKLOG #2193). The notifier's lines are not this step's: a failed send or open-instance write is
    logged inside :class:`NotifierAlertSink` as ``serve`` logs it, through the command's redacting
    handler."""
    import asyncio

    log = logging.getLogger(__name__)
    try:
        notifier = await asyncio.to_thread(_offline_alert_notifier, settings, posture)
    except Exception as exc:  # noqa: BLE001 - the grant is written; the log carries the alert
        log.warning(
            "the [alerts] notifier could not be built (%s), so the administrator_granted alert "
            "goes to the log only",
            type(exc).__name__,
        )
        return False
    if notifier is None:
        return False
    store: Store | None = None
    try:
        store = await _within(open_alert_store(), _OFFLINE_ALERT_REOPEN_SECONDS, _close_late_store)
    except Exception as exc:  # noqa: BLE001 - the page goes on without the open-instance record
        log.warning(
            "could not reopen the store for the administrator_granted open alert (%s); the alert "
            "is sent without it",
            type(exc).__name__,
        )
    try:
        return await _feed_offline_alert(notifier, store, username=username, granted_by=granted_by)
    finally:
        if store is not None:
            try:
                # Bounded: the answer is read only once this returns, and a close that waits on a
                # write still running would otherwise hold a True answer past the step's bound. A
                # close still running at the bound is not cancelled here; see `_within` for what
                # the loop's shutdown then does to it.
                await _within(store.close(), _OFFLINE_ALERT_REOPEN_SECONDS, _log_late_close)
            except Exception as exc:  # noqa: BLE001 - the alert's answer stands
                log.warning("the alert's store did not close cleanly (%s)", type(exc).__name__)


async def _feed_offline_alert(
    notifier: NotifierAlertSink, store: Store | None, *, username: str, granted_by: str
) -> bool:
    """Start ``notifier``, raise the one alert on it, and drain it within
    :data:`_OFFLINE_ALERT_WAIT_SECONDS`. Whether a transport confirmed delivery in that time.

    The open-instance write is scheduled at the emit, so it is drained BESIDE the close, on every
    path, each against the same deadline: a hung send cannot take the write's time, nor a slow
    write the sends'. A write still running at the deadline is left to fail as
    :meth:`NotifierAlertSink.drain_state` says. A send still running in a worker thread at the
    deadline cannot be recalled: it may yet page, after the caller has logged the fallback line.
    Both, never neither.

    The answer is whether at least one transport CONFIRMED delivery before the deadline: its send
    returned without raising, so the relay accepted every recipient or the webhook answered 2xx
    (vault BACKLOG #3849, repair 3). A notifier that only accepted the alert is not enough: a send
    the relay refuses, a rule that routes the alert to no transport, and a send still running at
    the deadline each answer False, and the caller then logs the fallback and warns."""
    import asyncio

    log = logging.getLogger(__name__)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _OFFLINE_ALERT_WAIT_SECONDS
    key = f"user:{username}"
    confirmed = False

    def observe(_transport: str, event: dict[str, Any]) -> None:
        nonlocal confirmed
        if event.get("type") == "administrator_granted" and event.get("connection") == key:
            confirmed = True

    try:
        notifier.set_store(store)
        notifier.set_delivery_observer(observe)
        notifier.start()
        notifier.administrator_granted(key, via=_PROVISION_ADMIN_GRANT_VIA, granted_by=granted_by)
    except Exception as exc:  # noqa: BLE001 - never raise past the caller's own output
        log.warning(
            "the [alerts] notifier failed on the administrator_granted alert (%s)",
            type(exc).__name__,
        )
    drained = asyncio.ensure_future(notifier.drain_state(timeout=max(0.0, deadline - loop.time())))
    try:
        async with asyncio.timeout_at(deadline):
            await notifier.aclose()
    except TimeoutError:
        log.warning(
            "the [alerts] notifier did not finish within %.0f s, so a send still running when it "
            "stopped waiting is not counted as delivered",
            _OFFLINE_ALERT_WAIT_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 - as above
        log.warning("the [alerts] notifier failed while closing (%s)", type(exc).__name__)
    await drained  # never raises, and ends by the deadline
    # A send the deadline cut off is not counted, even one the relay accepted just before it: the
    # cancel can land before the drain resumes to tell the observer. The safe direction.
    return confirmed


def _log_administrator_granted(username: str, granted_by: str) -> None:
    """The logging sink's ``administrator_granted`` line, ``serve``'s fallback when no notifier
    takes the alert. Builds the key and swallows a sink fault, as the reconciler's raise does."""
    from messagefoundry.pipeline.alerts import LoggingAlertSink, administrator_granted_alert

    administrator_granted_alert(LoggingAlertSink(), granted_by=granted_by)(
        username, _PROVISION_ADMIN_GRANT_VIA
    )


def _run_offline_alert_step(step: Callable[[], Awaitable[bool]]) -> bool:
    """Run ``provision-admin``'s alert step on its own event loop in a daemon thread, and wait for
    its answer for at most :data:`_OFFLINE_ALERT_STEP_SECONDS`. The step's answer, or False, with
    a WARNING naming why, when it did not answer in time, raised, or the wait was interrupted
    (Ctrl-C).

    In a thread because nothing inside a loop can bound the command: a send left running in a
    worker thread at the step's own deadline held ``asyncio.run`` at its executor shutdown, for up
    to 300 s, and a hung notifier build or store reopen held it with no bound at all. The answer is
    read when the step's coroutine finishes, not when its loop has shut down, so the command prints
    its result then. The process can still wait at EXIT for a call already in a worker thread, a
    send, the notifier build or a store driver's, until that call's own timeouts end it; the result
    is printed before that. Bounding exit too would need the process killed or the transports
    rewritten, which this step does not do.

    The wait polls, so a Ctrl-C is taken between polls on every platform. It ends the wait, not
    the command: the account is written and its codes shown, so the caller still prints its
    result. A thread that cannot be started is the same: no answer, and False."""
    import threading
    import time

    from messagefoundry.last_resort import run_guarded

    log = logging.getLogger(__name__)
    answered = threading.Event()
    answer: list[bool] = []

    async def answering() -> None:
        try:
            answer.append(await step())
        except Exception as exc:  # noqa: BLE001 - named now, before the loop's teardown can wait
            log.warning("the administrator_granted alert step failed (%s)", type(exc).__name__)
        finally:
            # Here, so the answer is read before the loop's executor shutdown.
            answered.set()

    def run() -> None:
        try:
            run_guarded(answering())
        except Exception as exc:  # noqa: BLE001 - the caller logs the fallback on False
            log.warning("the administrator_granted alert step failed (%s)", type(exc).__name__)
        finally:
            # And here, for a failure before the coroutine ran at all.
            answered.set()

    deadline = time.monotonic() + _OFFLINE_ALERT_STEP_SECONDS
    try:
        try:
            threading.Thread(target=run, name="provision-admin-alert", daemon=True).start()
        except RuntimeError as exc:  # "can't start new thread": the account is written regardless
            log.warning(
                "the administrator_granted alert step did not start (%s)", type(exc).__name__
            )
            return False
        while not answered.wait(min(0.25, max(0.0, deadline - time.monotonic()))):
            if time.monotonic() >= deadline:
                log.warning(
                    "the administrator_granted alert step did not finish within %.0f s, so the "
                    "alert may not have been sent",
                    _OFFLINE_ALERT_STEP_SECONDS,
                )
                return False
    except KeyboardInterrupt:
        log.warning(
            "the administrator_granted alert step was interrupted, so the alert may not have "
            "been sent"
        )
        return False
    return bool(answer) and answer[0]


class _ProvisionStore:
    """The store ``provision-admin``'s one :class:`AuthService` reaches, whichever handle is open.

    BACKLOG #2081. Why the command builds one service before any store is open is stated once, on
    :func:`_build_provision_auth_service`. The service answers "is there an Administrator" against
    the existing store, then makes the write against the store ``create=True`` opens.

    Attribute access is forwarded to :attr:`current`. With no store open it raises
    ``AttributeError``, so a service call outside the two windows the command opens fails loudly
    rather than reading a closed handle, and ``hasattr`` and ``getattr`` with a default still work.

    **The service spans two event loops**, one per ``run_guarded`` call, where the API lifespan's
    spans one. That holds because the pre-check leg awaits only store calls: the service's own
    asyncio primitives (the argon2 semaphore, the per-account locks) bind to a loop only when a
    waiter first needs one, and nothing waits on them before the write. Anything that makes
    ``provision_refusal`` contend on one of them would bind it to the first loop and break the write.
    """

    def __init__(self) -> None:
        self.current: Store | None = None

    def __getattr__(self, name: str) -> Any:
        current = self.__dict__.get("current")
        if current is None:
            raise AttributeError(f"provision-admin reached the store ({name}) with none open")
        return getattr(current, name)


class _ProvisionAuthRefused(RuntimeError):
    """Building ``provision-admin``'s :class:`AuthService` was refused (BACKLOG #2081).

    For a secret, directory or missing-file failure the text is fixed per cause and never the
    underlying exception's, because those come from resolving directory and IdP secrets and must not
    carry a secret or a provider's value to the terminal or to a ``--json`` body a script stores.
    :func:`_build_provision_auth_service` says which one cause keeps its own text, and why."""


#: The fixed refusal for each cause :func:`_build_provision_auth_service` names (BACKLOG #2081).
_PROVISION_AUTH_REFUSALS = {
    "provider": (
        "the [secrets].provider could not be loaded: check its name, and that its optional extra "
        "is installed in the environment that runs this command"
    ),
    "reference": (
        "a secret the [auth] settings reference (the AD bind password, or the OIDC client secret "
        "or signing key) could not be resolved: check [secrets].provider, that its optional extra "
        "is installed, and the reference, in the shell that runs this command"
    ),
    # BACKLOG #296. SigningError's own text names the setting and never the key, but this command
    # keeps to fixed texts, so it gets one.
    "client_key": (
        "the [auth] OIDC private_key_jwt credential could not be loaded: check "
        "oidc_client_private_key (or its _ref) and its passphrase, oidc_client_certificate, and "
        "oidc_client_assertion_algorithm, and that the account running this command can read them. "
        "`messagefoundry verify --section federation` names the failing part"
    ),
    "ldap": (
        "the [auth] Active Directory settings could not build the directory connection: check "
        "ad_server, ad_user_search_base and the service-account bind, and that ad_tls_verify is "
        "not turned off"
    ),
    "file": (
        "a file the [auth] settings name does not exist: check ad_tls_ca_cert_file, "
        "oidc_tls_ca_cert_file and oidc_tls_crl_file"
    ),
}


#: What every #2081 refusal ends with: each comes before the store is created or written.
_NOTHING_PROVISIONED = "Refusing to provision; nothing was written"


def _open_refusal_left_behind(
    exc: BaseException,
    store: StoreSettings,
    *,
    opener: str = "the open",
    after_an_earlier_open: bool = False,
) -> str | None:
    """What a refused store open left behind, when that is more than "nothing was written"
    (BACKLOG #5067), or ``None`` when nothing was.

    ``None`` for at least a key-resolution or hop refusal, and the caller decides: at least
    ``provision-admin``'s arms and ``admin-unlock``'s account read, raised after their open
    returned, then name what it may have changed (:func:`_opened_left_behind`, or over an existing
    store :func:`_two_opens_left_behind`), and other callers
    say "nothing was written", meaning no row. A server store whose live schema falls short of this build's DDL batch (``ServerSchemaMismatchError``, BACKLOG #1720), raised itself or as the cause
    of a :class:`_StoreOpenRefused`, is refused after the open has touched the database. The open
    rolls its batch back and writes no schema marker. But on SQL Server under
    ``[store].schema_management = auto`` a writable open first switches the database's
    READ_COMMITTED_SNAPSHOT and ALLOW_SNAPSHOT_ISOLATION options on
    (``SqlServerStore._ensure_database_options``), outside that batch, and the refusal does not
    switch them back. So for that refusal it says the batch was rolled back and, there, that those
    options may already have changed: sentences, the last with no full stop, so a caller can end
    it.

    For a key, cipher or after-open refusal it names what the open may have changed, from the
    refusal's class alone (:func:`_refused_open_keying`, :func:`_open_steps_left_behind`).

    ``opener`` names the open the text describes, "the open" unless a caller ran more than one.
    ``after_an_earlier_open`` says another open of this command returned before this one. Then
    this open is not the command's only one, so the text says nothing of the command's own rows,
    and this open found the one-time steps (the schema, the salt bind, the snapshot options, the
    genesis record) already run, so the text names none of them for it.

    Not every refusal it returns ``None`` for comes before the database is touched: at least a
    store pin refusal under the host key provider can come after the schema step, and this does
    not describe that."""
    from messagefoundry.store.server_schema_verify import ServerSchemaMismatchError

    if not any(isinstance(e, ServerSchemaMismatchError) for e in (exc, exc.__cause__)):
        keying = _refused_open_keying(exc)
        if keying is None:
            return None
        return _open_steps_left_behind(
            store,
            keyed=keying.keyed,
            returned=keying.returned,
            genesis=keying.genesis,
            opener=opener,
            after_an_earlier_open=after_an_earlier_open,
        )
    left = f"{_capitalized(opener)} rolled its schema batch back and wrote no schema marker"
    if after_an_earlier_open:
        return left
    left += ", and this command wrote no row"
    if _open_switches_snapshot_options(store):
        left += (
            f". Under [store].schema_management = auto {opener} may already have switched the "
            "database's READ_COMMITTED_SNAPSHOT and ALLOW_SNAPSHOT_ISOLATION options on, before "
            "that batch; the refusal does not switch them back"
        )
    return left


class _RefusedOpenKeying(NamedTuple):
    """What a refused open may have written, from the refusal's class (BACKLOG #5067): the
    arguments :func:`_open_steps_left_behind` takes for it."""

    keyed: bool
    genesis: bool
    returned: bool


def _refused_open_keying(exc: BaseException) -> _RefusedOpenKeying | None:
    """What an open refused with ``exc``, raised itself or as a cause, may have written, from the
    class alone (BACKLOG #5067), or ``None`` where the class says nothing.

    A key or cipher refusal (``StoreKeylessError``, ``CipherError``) can come before the open
    reached its own writing steps, after them, or from a read after a full open; this does not
    know which, so ``returned`` is false. A ``CipherError`` comes from a keyed open, which may
    bind a salt and write an empty chain's genesis record; a ``StoreKeylessError`` from a keyless
    one, which does neither.

    Three refusals are raised only after a full open (:func:`_raised_after_a_full_open`), so
    ``returned`` is true, and none names a salt record or a genesis record. A keyless-chain
    refusal (``KeylessAuditChainRefused``) and a keyless open the settings refuse
    (``_KeylessProvisionRefused``) follow a keyless open, which writes neither. The check that
    this command's audit row would be refused (``_UnauditableWrite``) does not refuse a keyed
    handle: one that does not hold the chain's current range key keys new audit rows under the
    active key instead (``settle_audit_ranges`` in ``store/store.py``, which every backend's
    chain load runs), so it follows a keyless open."""
    from messagefoundry.store.crypto import CipherError, StoreKeylessError

    if _raised_after_a_full_open(exc):
        return _RefusedOpenKeying(keyed=False, genesis=False, returned=True)
    raised = (exc, exc.__cause__)
    if any(isinstance(e, CipherError) for e in raised):
        return _RefusedOpenKeying(keyed=True, genesis=True, returned=False)
    if any(isinstance(e, StoreKeylessError) for e in raised):
        return _RefusedOpenKeying(keyed=False, genesis=False, returned=False)
    return None


def _raised_after_a_full_open(exc: BaseException) -> bool:
    """Whether ``exc``, raised itself or as a cause, is a refusal raised only after a full store
    open (BACKLOG #5067): a keyless-chain refusal (``KeylessAuditChainRefused``), a keyless open
    the settings refuse (``_KeylessProvisionRefused``), or the check that this command's audit
    row could not be written (``_UnauditableWrite``)."""
    from messagefoundry.store.base import KeylessAuditChainRefused

    after = (KeylessAuditChainRefused, _KeylessProvisionRefused, _UnauditableWrite)
    return any(isinstance(e, after) for e in (exc, exc.__cause__))


def _capitalized(text: str) -> str:
    """``text`` with its first character upper-cased, for a phrase that opens a sentence."""
    return text[:1].upper() + text[1:]


def _open_switches_snapshot_options(store: StoreSettings) -> bool:
    """Whether a writable open of ``store`` switches the database's snapshot options on, as
    :func:`_open_refusal_left_behind` describes."""
    from messagefoundry.config.settings import StoreBackend

    return store.backend is StoreBackend.SQLSERVER and _open_runs_schema_ddl(store)


def _open_runs_schema_ddl(store: StoreSettings) -> bool:
    """Whether a writable open of ``store`` runs schema DDL itself: ``[store].schema_management``
    resolves to ``auto``, as it always does on SQLite. Under ``external`` the open only verifies
    the schema (#305)."""
    from messagefoundry.config.settings import SchemaManagement

    return store.resolved_schema_management() is SchemaManagement.AUTO


def _open_changes(store: StoreSettings, *, salt: bool, genesis: bool = False) -> str:
    """What a writable open of ``store`` may change before a late refusal, as one phrase, or
    ``""`` when it names nothing: the schema where the open runs DDL
    (:func:`_open_runs_schema_ddl`), the store's salt record where ``salt`` says the cipher binds
    one, on SQL Server the snapshot options (:func:`_open_switches_snapshot_options`), and the
    audit chain's genesis record where ``genesis`` says a keyed open may write one. A caller says
    "at least" before it: a step this omits may also write."""
    changed = ["the store's salt record"] if salt else []
    if _open_runs_schema_ddl(store):
        changed.insert(0, "the schema, which the open creates or migrates")
    if _open_switches_snapshot_options(store):
        changed.append(
            "the database's READ_COMMITTED_SNAPSHOT and ALLOW_SNAPSHOT_ISOLATION options, which "
            "under [store].schema_management = auto the open switches on and does not switch back"
        )
    if genesis:
        changed.append(
            "the audit chain's genesis record, which a keyed open writes to an empty chain"
        )
    if len(changed) < 2:
        return "".join(changed)
    # Semicolons, since an item's own relative clause would swallow the next one after a comma.
    return f"{'; '.join(changed[:-1])}; and {changed[-1]}"


def _binds_salt(store: StoreSettings) -> bool:
    """Whether a keyed writable open of ``store`` binds a salt: the ``aesgcm`` cipher with
    ``aad_bind``, since the salt bind skips the ``vault_transit`` cipher and the v1 writer."""
    return store.cipher_provider == "aesgcm" and store.aad_bind


def _keyed_open_changes(store: StoreSettings, *, keyed: bool, genesis: bool | None = None) -> str:
    """:func:`_open_changes` for an open keyed as ``keyed`` says: a keyed open may bind a salt
    (:func:`_binds_salt`) and write an empty chain's genesis record, and a keyless one does
    neither. ``genesis`` overrides the genesis half where the caller knows better."""
    return _open_changes(
        store,
        salt=keyed and _binds_salt(store),
        genesis=keyed if genesis is None else keyed and genesis,
    )


def _open_steps_left_behind(
    store: StoreSettings,
    *,
    keyed: bool,
    returned: bool = False,
    genesis: bool | None = None,
    opener: str = "the open",
    after_an_earlier_open: bool = False,
) -> str:
    """What a refusal left behind when it can follow the open's own writing steps (BACKLOG
    #5067): sentences, the last with no full stop, as :func:`_open_refusal_left_behind` returns
    them. Never "nothing was written", since an open ran. ``keyed`` is whether the open was
    keyed, as far as the caller knows, and ``genesis`` as for :func:`_keyed_open_changes`. Where
    :func:`_open_changes` names nothing, it says the open may have written all the same.
    ``opener`` names the open, as for :func:`_open_refusal_left_behind`.

    ``returned`` says the caller knows the open had returned before the refusal. Otherwise the
    refusal may have come before the open reached its writing steps, at least from the cipher
    build, which runs before the open connects, so the text names what it may have changed only
    as a possibility and asserts no write.

    ``after_an_earlier_open`` says another open of this command returned first, as for
    :func:`_open_refusal_left_behind`: the caller has already said what that open may have
    changed and that the change did not land, so this names none of the one-time steps
    :func:`_open_changes` lists, and says only that ``opener`` may also have written."""
    if after_an_earlier_open:
        if returned:
            return (
                f"{_capitalized(opener)} may also have written to the database before this refusal"
            )
        return (
            f"{_capitalized(opener)} may or may not have reached its own writing steps before "
            "this refusal"
        )
    listed = _keyed_open_changes(store, keyed=keyed, genesis=genesis)
    if not returned:
        if not listed:
            return (
                f"The change this command makes did not land. {_capitalized(opener)} may or may "
                "not have reached its own writing steps before this refusal, so the database may "
                "or may not have changed"
            )
        return (
            f"The change this command makes did not land. {_capitalized(opener)} may or may not "
            "have reached its own writing steps before this refusal; if it did, it may have "
            f"changed at least {listed}"
        )
    if not listed:
        steps = "the open's own steps" if opener == "the open" else opener
        return (
            f"The change this command makes did not land, but {steps} may already have written "
            "to the database before this refusal"
        )
    return (
        f"The change this command makes did not land, but {opener} may already have changed the "
        f"database before this refusal: at least {listed}"
    )


def _open_is_keyed(settings: ServiceSettings) -> bool:
    """Whether a store open under ``settings`` is keyed, for what it may write
    (:func:`_open_steps_left_behind`): a configured store key (:func:`_store_key_configured`), or
    the ``vault_transit`` cipher, which keys the store in Vault with no local key (BACKLOG
    #5067)."""
    return _store_key_configured(settings) or settings.store.cipher_provider == "vault_transit"


def _opened_left_behind(exc: BaseException, store: StoreSettings, *, keyed: bool) -> str:
    """What a refusal raised after an open returned left behind (BACKLOG #5067): what
    :func:`_open_refusal_left_behind` says for ``exc``, else :func:`_open_steps_left_behind`, so
    it never says nothing was written. ``keyed`` is whether a store key is configured."""
    return _open_refusal_left_behind(exc, store) or _open_steps_left_behind(
        store, keyed=keyed, returned=True
    )


def _two_opens_left_behind(
    exc: BaseException,
    store: StoreSettings,
    *,
    keyed: bool,
    earlier_open: str,
    this_open: str,
    this_open_may_have_written: bool = False,
    settings_keying_counts: bool = False,
) -> str:
    """What a refusal at, or after, a command's second store open left behind, once its first
    open had returned (BACKLOG #5067, PR 3162 hold 3): sentences, the last with no full stop, as
    :func:`_open_refusal_left_behind` returns them. ``earlier_open`` and ``this_open`` name the two
    opens, as ``opener`` does there.

    The earlier open's sentence takes keyedness and the genesis record from the refused class
    where it says (:func:`_refused_open_keying`), since both opens ran under the same settings,
    and from ``keyed`` otherwise, except under ``settings_keying_counts`` (below). That open ran the one-time steps, so they are named once, for
    it, and ``this_open`` is described with none of them, and with no claim about this command's
    rows. ``this_open_may_have_written`` says the caller knows ``this_open`` reached its own
    writing steps before the refusal, whether or not it returned: then it may also have written,
    whatever the class says. Otherwise a refusal whose class says nothing names the earlier open
    alone: it may have come before ``this_open`` touched the database.

    ``settings_keying_counts`` says each open resolves the key itself, so the two can differ: a
    keyless refusal at ``this_open`` then does not show that the earlier open was keyless, and
    keyed settings still describe it as a keyed open, which may bind a salt and write the genesis
    record."""
    keying = _refused_open_keying(exc)
    if keying is None or (settings_keying_counts and keyed and not keying.keyed):
        earlier_keyed, earlier_genesis = keyed, None
    else:
        earlier_keyed, earlier_genesis = keying.keyed, keying.genesis
    left = _open_steps_left_behind(
        store,
        keyed=earlier_keyed,
        genesis=earlier_genesis,
        returned=True,
        opener=earlier_open,
    )
    if this_open_may_have_written:
        this_left: str | None = _open_steps_left_behind(
            store, keyed=keyed, returned=True, opener=this_open, after_an_earlier_open=True
        )
    else:
        this_left = _open_refusal_left_behind(
            exc, store, opener=this_open, after_an_earlier_open=True
        )
    return left if this_left is None else f"{_sentence(left)} {this_left}"


def _kept_key_sentence(kept: Path) -> str:
    """``provision-admin``'s words for the store key a failed create kept (PR 2804 fourteenth
    hold), with no full stop."""
    return (
        "No Administrator was provisioned, and the store key minted for it is kept at "
        f"{kept} (see the warning on stderr)"
    )


def _raised_by_the_invocation_bound(exc: BaseException) -> bool:
    """Whether ``exc`` is a store error the AES-GCM invocation bound's pass re-raised at the open.

    That pass re-raises a failed add as itself (BACKLOG #5608), where it once raised a
    ``CipherError``, so an open arm that reported the ``CipherError`` as "could not start" tests
    for the note to report this the same way."""
    from messagefoundry.store.gcm_bound import INVOCATION_BOUND_NOTE

    return INVOCATION_BOUND_NOTE in getattr(exc, "__notes__", ())


def _invocation_bound_open_errors() -> tuple[type[Exception], ...]:
    """What a store error the invocation bound's pass re-raised at the open can be, at least: the
    driver and connection errors (:func:`~messagefoundry.store.base.store_open_errors`), the
    engine's own ``RuntimeError`` refusals, and ``ValueError``, which aiosqlite raises for a closed
    connection. Built on each call, as ``store_driver_errors`` is, never cached; a command builds
    it once, before its event loop runs, since naming a server driver imports it. Each of its open
    arms catches this set, by where it arose, and hands it to :func:`_raise_if_bound_refused`."""
    from messagefoundry.store.base import store_open_errors

    return (RuntimeError, ValueError, *store_open_errors())


def _raise_if_bound_refused(exc: BaseException, errors: tuple[type[Exception], ...]) -> None:
    """Raise :class:`_InvocationBoundOpenRefused` from ``exc`` when it is a store error the AES-GCM
    invocation bound's pass re-raised at the open (BACKLOG #5608): one of ``errors``
    (:func:`_invocation_bound_open_errors`), carrying the bound's note, and no defect. A defect
    (``AUDIT_WRITE_DEFECTS``) is left to reach the dispatch floor as one, as every other open arm
    leaves it. Otherwise return, and the caller re-raises ``exc``."""
    from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS

    if (
        isinstance(exc, errors)
        and not isinstance(exc, AUDIT_WRITE_DEFECTS)
        and _raised_by_the_invocation_bound(exc)
    ):
        raise _InvocationBoundOpenRefused(exc) from exc


def _invocation_bound_left_behind(store: StoreSettings) -> str:
    """What an open the invocation bound's pass failed left behind (BACKLOG #5608): sentences, the
    last with no full stop, as :func:`_open_refusal_left_behind` returns them.

    The strict pass runs late in a writable open: after the schema step, the store pin's read and
    the salt bind, which commits a salt row on a store that had none. Under ``auto`` the schema
    step runs DDL (:func:`_open_runs_schema_ddl`), and on SQL Server the open first switches the
    snapshot options on (:func:`_open_switches_snapshot_options`). It runs before the open appends
    its audit genesis row, and the command writes no account or audit row until its open returns.
    So the text says no account or audit row was written, and never that nothing was: the open's
    own steps may have written, and a minting ``provision-admin`` run wrote its key file before
    the open, which its caller names."""
    listed = _open_changes(store, salt=_binds_salt(store))
    return (
        "The open stopped where the AES-GCM invocation bound reads the key's persisted total. No "
        "account or audit row was written, but the steps the open runs before that read may "
        f"already have changed the database{f': at least {listed}' if listed else ''}"
    )


class _InvocationBoundOpenRefused(Exception):
    """The carrier for an open refused by the invocation bound's pass, so one outer arm can report
    it as could not start. ``failure`` is the store's error, also its one argument, so a copy or an
    unpickle rebuilds it whole, as for ``StoreCreateBatchFailedBeforeKeyUse``."""

    def __init__(self, failure: Exception) -> None:
        super().__init__(failure)
        self.failure = failure


def _invocation_bound_refusal(
    failure: Exception, store: StoreSettings, *, refusing: str = "", left: str | None = None
) -> str:
    """The text for an open the invocation bound's pass failed (BACKLOG #5608): the store it names
    (:func:`_store_label`), the store's error as :func:`_transit_store_error_text` renders it, so
    a server's text, which can quote a stored value, shows as its class and SQLSTATE while an
    engine refusal keeps its remedy, then ``refusing``, then what the open left behind
    (:func:`_invocation_bound_left_behind`, or ``left`` where the caller gives it), with no full
    stop."""
    # The class stands in for an engine refusal raised with no text, so the line names a cause.
    rendered = _sentence(_transit_store_error_text(failure) or type(failure).__name__)
    return (
        f"cannot open the store at {_store_label(store)}: {rendered} "
        f"{refusing}{_invocation_bound_left_behind(store) if left is None else left}"
    )


def _invocation_bound_provision_refusal(
    failure: Exception,
    store: StoreSettings,
    *,
    kept: Path | None = None,
    after_the_pre_check: bool = False,
) -> str:
    """``provision-admin``'s :func:`_invocation_bound_refusal`. ``kept`` is the store key a failed
    create kept, as for :func:`_provision_open_refusal`. ``after_the_pre_check`` says the
    pre-check's open over an existing store returned before the write's open failed the bound's
    pass: that earlier open may have run the one-time steps, the genesis record included, so the
    text names it (:func:`_two_opens_left_behind`) and claims no audit row for the command. Only a
    keyed open reaches the bound's pass, so that earlier open is described as keyed, whatever the
    settings say (follow-up from PR 3162's review)."""
    left = None
    if after_the_pre_check:
        # The bound's pass runs late in the write's open, after steps that may write, so that open
        # is described as one that may also have written, whatever the failure's class says.
        both = _provision_two_opens(failure, store, keyed=True, this_open_may_have_written=True)
        left = (
            f"{_sentence(both)} The refusal came where the AES-GCM invocation bound reads the "
            "key's persisted total"
        )
    text = _invocation_bound_refusal(failure, store, refusing="Refusing to provision. ", left=left)
    return text if kept is None else f"{text}. {_kept_key_sentence(kept)}"


#: ``provision-admin``'s name for its pre-check's open, once the write's open came after it.
_PRE_CHECK_OPEN = "this command's earlier open, which ran the pre-check before the prompts,"
#: ``provision-admin``'s name for its write's open, once the pre-check's open came before it.
_WRITE_OPEN = "the write's own open"


def _provision_left_behind(
    exc: BaseException,
    store: StoreSettings,
    *,
    keyed: bool,
    opened: bool = False,
    after_the_pre_check: bool = False,
) -> str | None:
    """What a ``provision-admin`` refusal at, or after, one of its store opens left behind
    (BACKLOG #5067), or ``None`` where nothing was. ``opened`` says the open the refusal came at
    had returned before ``exc``, so a refusal :func:`_open_refusal_left_behind` says nothing for
    names what that open may have changed. ``keyed`` is :func:`_open_is_keyed` under the
    settings.

    ``after_the_pre_check`` says the refusal came at, or after, the write's open, once the
    pre-check's open over an existing store had returned. The command then ran two opens, and the
    text names each (:func:`_two_opens_left_behind`, follow-up from PR 3162's review). Each open
    resolves the key itself, so keyed settings describe the pre-check's open as a keyed open even
    after a keyless refusal at the write's."""
    if opened:
        return _provision_opened_left_behind(
            exc, store, keyed=keyed, after_the_pre_check=after_the_pre_check
        )
    if after_the_pre_check:
        return _provision_two_opens(exc, store, keyed=keyed)
    return _open_refusal_left_behind(exc, store)


def _provision_opened_left_behind(
    exc: BaseException, store: StoreSettings, *, keyed: bool, after_the_pre_check: bool
) -> str:
    """:func:`_provision_left_behind` for a refusal raised once the open it came at had returned,
    which never leaves nothing behind."""
    if after_the_pre_check:
        return _provision_two_opens(exc, store, keyed=keyed, this_open_may_have_written=True)
    return _opened_left_behind(exc, store, keyed=keyed)


def _provision_two_opens(
    exc: BaseException,
    store: StoreSettings,
    *,
    keyed: bool,
    this_open_may_have_written: bool = False,
) -> str:
    """:func:`_two_opens_left_behind` for ``provision-admin``'s two opens: the pre-check's, then
    the write's, each resolving the key itself."""
    return _two_opens_left_behind(
        exc,
        store,
        keyed=keyed,
        earlier_open=_PRE_CHECK_OPEN,
        this_open=_WRITE_OPEN,
        this_open_may_have_written=this_open_may_have_written,
        settings_keying_counts=True,
    )


def _provision_open_refusal(
    exc: BaseException,
    store: StoreSettings,
    *,
    kept: Path | None = None,
    opened: bool = False,
    after_the_pre_check: bool = False,
    keyed: bool = True,
) -> str:
    """``provision-admin``'s text for a refused store open: the refusal, then what it left
    behind (:func:`_provision_left_behind`, BACKLOG #5067). Through ``codec_safe_str``, as
    every other command prints an open refusal: a key source's codec error quotes a byte of what
    it decoded (BACKLOG #2532). ``kept`` is the store key a failed create kept: the text then
    names it, and never says nothing was written (PR 2804 fourteenth hold). ``opened``,
    ``after_the_pre_check`` and ``keyed`` are as for :func:`_provision_left_behind`."""
    from messagefoundry.redaction import codec_safe_str

    left = _provision_left_behind(
        exc, store, keyed=keyed, opened=opened, after_the_pre_check=after_the_pre_check
    )
    if kept is not None:
        held = _kept_key_sentence(kept)
        tail = (
            f"Refusing to provision. {held}"
            if left is None
            else (f"Refusing to provision. {_sentence(left)} {held}")
        )
    else:
        tail = _NOTHING_PROVISIONED if left is None else f"Refusing to provision. {left}"
    return f"{_sentence(codec_safe_str(exc))} {tail}"


def _never_started_refusal(store: StoreSettings, service_account: str | None) -> str:
    """``provision-admin``'s text when the host blob here opens a store whose audit chain was
    never started (PR 2804 hold 2 and fourth hold): a mint that failed before its genesis record,
    or a blob another store in a shared directory owns. The engine cannot tell which, so the text
    keeps the key and the store and gives the fallback way on. Names no key."""
    from messagefoundry.store.custody_host import keep_the_key_step

    step = keep_the_key_step(store, new_store=True, service_account=service_account)
    return (
        "the store's audit chain was never started, and only the run that minted this store's "
        "key, holding its recovery wrap, may start it. The engine cannot tell whose key the host "
        f"blob here holds, so it leaves it and the store in place. {step}"
    )


def _sentence(message: object) -> str:
    """``message`` as a sentence ending in one full stop, so a clause can follow it."""
    return str(message).rstrip().rstrip(".") + "."


def _build_provision_auth_service(
    settings: ServiceSettings, store: _ProvisionStore, *, posture: HopPosture
) -> AuthService:
    """Build ``provision-admin``'s :class:`AuthService` with the inputs ``serve``'s lifespan passes.

    BACKLOG #2081, and the one place that says why the command builds it this way. Building the
    service checks the OIDC and AD trust anchors (#2034), resolves the directory secrets and applies
    the OIDC and LDAPS revocation guards (#1887, #2193), so the command builds it ONCE, before the password prompt and before
    any store is opened or created (ADR 0183 AC-15). Before this, a fresh install built it only for
    the write, after the prompt and after ``open_store(create=True)``, so a refused anchor left an
    empty store behind; an existing store built it twice, which at ``warn`` printed each anchor
    warning twice; and only the enforcement dial was passed, so a secret held by a ``[secrets]``
    provider failed here although ``serve`` resolved it. Now it gets the ``[secrets]`` provider,
    the ``[security].enforcement`` dial and the instance hop ``posture``, as ``serve`` passes them.

    No security notifier is passed. Whether the command owes a takeover notice is decided at the
    write, against the store it writes to, and attached there.

    :class:`~messagefoundry.auth.trust_anchors.TrustAnchorError` passes through, for the command's
    existing anchor refusal. The others this function names become :class:`_ProvisionAuthRefused`,
    raised outside the handler so the original is not carried along as its context. A
    ``SecretProviderError`` loading the provider, a ``SecretProviderError`` resolving a reference,
    an ``LdapError``, a ``FileNotFoundError`` and a ``SigningError`` (the OIDC private_key_jwt key or
    certificate, BACKLOG #296) each get a fixed text. ``InsecureHopRefused``, a
    refusal ``serve`` also gives (an off-box OIDC IdP, or since BACKLOG #2193 an off-box LDAPS
    domain controller, with no revocation check, at ``enforce``),
    keeps its own text, which names the hop, its host and the setting that clears it, and reads no
    secret. Any other exception is not this function's to name and reaches the caller as it is.
    """
    from messagefoundry.auth.ldap import LdapError
    from messagefoundry.auth.service import AuthService
    from messagefoundry.auth.webauthn import configured_rp_id
    from messagefoundry.config.ai_policy import SecurityEnforcement
    from messagefoundry.config.secretprovider import (
        SecretProviderBuildError,
        SecretProviderError,
        resolve_secret_provider,
    )
    from messagefoundry.config.tls_policy import InsecureHopRefused, is_vault_hop_refusal
    from messagefoundry.transports.signing import SigningError

    refusal: str | None = None
    try:
        secret_provider = resolve_secret_provider(settings.secrets, posture=posture)
    except SecretProviderError:
        refusal = _PROVISION_AUTH_REFUSALS["provider"]
    if refusal is not None:
        raise _ProvisionAuthRefused(refusal)
    try:
        return AuthService(
            # The slot stands in for the store; it forwards every call the service makes.
            cast("AdminStore", store),
            settings.auth,
            secret_provider=secret_provider,
            enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
            hop_posture=posture,
            # BACKLOG #3937: as the serving engine passes it, so a gate here counts the same passkeys.
            way_past_rp_id=configured_rp_id(settings.api.public_origin),
        )
    except SecretProviderError as exc:
        # BACKLOG #2317: the Vault provider raises a cleartext-address refusal as its own type.
        # Its text is fixed and names no part of the address, so it is shown. Only for exactly
        # the Vault hop's marked refusal (BACKLOG #3471): any other hop refusal as the cause is
        # named by its type, as `vault_failure_text` keeps no other refusal's text.
        cause = exc.__cause__
        if is_vault_hop_refusal(cause):
            refusal = _sentence(cause)
        elif isinstance(cause, InsecureHopRefused):
            refusal = (
                f"the [secrets] Vault hop was refused ({type(cause).__name__}); its text is not "
                "shown, because it is not the Vault hop's own fixed refusal"
            )
        elif isinstance(exc, SecretProviderBuildError) and exc.missing_file:
            # Before the conversion a FileNotFoundError reached the arm below, whose fixed text
            # prints no path, --json included.
            refusal = _PROVISION_AUTH_REFUSALS["file"]
        elif isinstance(exc, SecretProviderBuildError):
            # BACKLOG #4881: before the build failure was converted it reached the dispatch floor,
            # which printed it as `safe_exc` renders it. `detail` is that rendering.
            refusal = f"{_sentence(exc)} {exc.detail}"
        else:
            refusal = _PROVISION_AUTH_REFUSALS["reference"]
    except LdapError:
        refusal = _PROVISION_AUTH_REFUSALS["ldap"]
    except FileNotFoundError:
        refusal = _PROVISION_AUTH_REFUSALS["file"]
    except InsecureHopRefused as exc:
        refusal = _sentence(exc)
    except SigningError:
        refusal = _PROVISION_AUTH_REFUSALS["client_key"]
    raise _ProvisionAuthRefused(refusal)


def _provision_admin(args: argparse.Namespace) -> int:
    """Create the first administrator offline (BACKLOG #1136, ASVS 6.3.2).

    The engine creates no account on its own since ADR 0183 Amendment A, Wave 2, so this is the "not
    present" arm of the verb and the way every install gets its first administrator. It works in
    either order: before the first ``serve``, or after a ``serve`` that was refused for want of one.

    The gate is host access, argued once on :func:`_admin_unlock` and in ADR 0171. What differs is
    the refusal: this one declines when an ENABLED ADMINISTRATOR exists rather than when the table is
    non-empty, because a directory sign-in can fill the table without producing an administrator.
    Since vault BACKLOG #2711 step 1 that Administrator must be a local one with a usable password
    (``AuthService.has_self_sufficient_administrator``, ADR 0183 Amendment E): a directory or
    federated Administrator does not block it, so a site can get back in while that service is down.

    **It refuses before it prompts wherever it can, and it creates the store last (ADR 0183 AC-15).**
    The length limits, the keyless gate, the store key's resolution, the trust-anchor and directory
    secret checks that building ``AuthService`` makes (BACKLOG #2081), and the "an Administrator
    exists" answer all come before the password prompt; the password policy comes before the store
    is created. Two reasons. A refusal
    that created the store first left a new store behind, and on a Windows service that store is
    secured to whoever opened it. And a scripted install step, like the IDE's Start flow, reads "an
    enabled Administrator exists" as go-ahead, which it can only do if no password is asked for first.
    Since vault BACKLOG #2711 step 1 that answer means a local Administrator with a usable password,
    so a store run only by directory Administrators is offered provisioning too.
    Answering that opens an EXISTING store the way ``serve`` does; an absent SQLite store is not
    created by asking. ``provision_first_administrator`` repeats at least the blank-name, address
    (:func:`~messagefoundry.auth.service.provision_notify_email`, BACKLOG #3391), Administrator and
    policy checks itself, so for those this ordering is a courtesy and not the control. The length
    limits are this command's alone: the service method does not apply them.
    """
    import getpass

    from messagefoundry.api.auth_models import _NAME_MAX
    from messagefoundry.auth.policy import BreachCorpusUnavailable, PasswordPolicy
    from messagefoundry.auth.service import (
        HOLDER_NOTICE_DISPATCHED,
        HOLDER_NOTICE_NO_CHANNEL,
        HOLDER_NOTICE_NO_PRIOR_ADDRESS,
        FirstAdministratorGrantedSessionsLive,
        FirstAdministratorRefused,
        ProvisionedAdministrator,
        _is_integrity_refusal,
        provision_notify_email,
    )
    from messagefoundry.auth.usernames import BLANK_USERNAME_REFUSAL
    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import (
        KEYLESS_REFUSED_BY_UNREAD_KEY,
        keyless_opt_out_refusal,
    )
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.base import KeylessAuditChainRefused, open_store

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    # This command CREATES the store, so a path left unanchored would mint one beside the working
    # directory that serve never opens (BACKLOG #5926).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    # AC-15: the argument checks, before the prompt and before any open. The length limits are the
    # web console's (`UserCreateRequest`), and the address limit is the one `admin-set-notify-email`
    # applies. The new-username rule (BACKLOG #5521, `auth/usernames.py`) is NOT applied here: this
    # trims the name rather than refusing white space at either end, and admits a control character
    # and the audit trail's synthetic actor forms, which `POST /users` refuses. `POST
    # /users/directory` and an AD sign-in that creates its mirror row do not apply it either.
    username = args.username.strip()
    if not username:
        return _emit_error(BLANK_USERNAME_REFUSAL, as_json=args.json)
    if len(username) > _NAME_MAX:
        return _emit_error(f"the username is longer than {_NAME_MAX} characters", as_json=args.json)
    # Read before the strip, as the console's bound reads the raw request body: stripped first, a
    # padded address the console refuses would pass here.
    if len(args.email) > _NAME_MAX:
        return _emit_error(
            f"the notification address is longer than {_NAME_MAX} characters", as_json=args.json
        )
    # A blank address is refused rather than read as none (BACKLOG #1138). The one-mailbox rule
    # admin-set-notify-email and the API apply (vault BACKLOG #2870) refuses it, and an address the
    # alert sender could never put on RCPT TO. The service checks it again with the same helper;
    # this is the early copy.
    try:
        email = provision_notify_email(args.email)
    except FirstAdministratorRefused as exc:
        return _emit_error(str(exc), as_json=args.json)
    if args.display_name is not None and len(args.display_name) > _NAME_MAX:
        return _emit_error(
            f"the display name is longer than {_NAME_MAX} characters", as_json=args.json
        )

    # BACKLOG #1905: the same at-rest gate `serve` applies, and BEFORE the password prompt and the
    # store open, so a refusal leaves no store behind. This command writes the store's FIRST audit row,
    # and a chain that starts keyless stays keyless: a later keyed open never re-keys existing rows. The
    # key has to be in the environment of the shell running THIS command -- the service's NSSM
    # environment is not visible here, which is how the documented order used to go wrong.
    keyless_gate = _keyless_store_gate(settings)
    if keyless_gate == KEYLESS_REFUSED_BY_UNREAD_KEY:
        _emit_error(
            f"{_unread_key_text(settings)} Refusing to provision: provision-admin writes the store's "
            "first audit row, and a chain that starts keyless stays keyless. Use the "
            "[store].key_provider and key the service runs with.",
            as_json=args.json,
        )
        return 2
    if keyless_gate is not None:
        # Exit 2, the same "could not start" as the three keyless checks after the open (#1916).
        _emit_error(
            "no store key is set in this shell (MEFOR_STORE_ENCRYPTION_KEY, "
            "[store].encryption_key_file in the service config, or an external "
            "[store].key_provider such as 'vault'); refusing to provision. "
            "provision-admin opens the store and writes its first audit row, and an audit chain that "
            "starts keyless stays keyless. Set the key the service runs with -- the one in its NSSM "
            "environment -- in this shell and re-run. Do not generate a new key for this command: the "
            "service would then hold a different key from the one the store was created under. If "
            "the service deliberately runs keyless, set the same audited opt-out here that it uses. "
            f"The deciding setting is {keyless_gate}, the same one that makes `serve` refuse to start.",
            as_json=args.json,
        )
        return 2
    if not _store_key_configured(settings):
        # An audited opt-out applies, so this proceeds keyless -- and must not do so quietly, because a
        # stale opt-out left in a shell is how a keyed production store would get a keyless first row.
        print(
            "WARNING: no store key is set in this shell and the audited at-rest opt-out applies, so "
            "the store is opened KEYLESS and its audit chain starts as plain SHA-256. It stays keyless if a key is added later. If the service "
            "runs with a key, stop now and set that key in this shell instead.",
            file=sys.stderr,
        )

    # BACKLOG #2081: one AuthService for the whole command, built here, before the prompt and
    # before any store is opened; `_build_provision_auth_service` says why.
    from messagefoundry.auth.policy import _common_passwords
    from messagefoundry.auth.trust_anchors import TrustAnchorError
    from messagefoundry.config.settings import SchemaManagement, StoreBackend, hop_posture_from_ai
    from messagefoundry.config.tls_policy import InsecureHopRefused
    from messagefoundry.store.base import StoreNotFoundError, build_store_cipher
    from messagefoundry.store.crypto import CipherError, StoreKeylessError
    from messagefoundry.store.server_schema_verify import ServerSchemaMismatchError

    store_slot = _ProvisionStore()
    # The instance hop posture, as `serve` derives it: the auth build takes it, and both store opens
    # below pass it, as `serve` passes it to its own store open (#200, #201).
    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    # Built here, off the event loop, since naming a server driver imports it. Both opens below
    # catch it to find a store error the invocation bound's pass re-raised (BACKLOG #5608).
    bound_open_errors = _invocation_bound_open_errors()

    # Set once the pre-check's open has returned, so a refusal from the reads after it says what
    # that open may have changed (BACKLOG #5067).
    precheck_opened = False

    def precheck_left() -> str:
        """What a refusal before the write's open left behind (BACKLOG #5067): what the
        pre-check's open may have changed, once it returned, or "Nothing was written" where the
        store did not exist yet, since then the pre-check opened nothing."""
        if not precheck_opened:
            return "Nothing was written"
        return _open_steps_left_behind(
            settings.store, keyed=_open_is_keyed(settings), returned=True
        )

    async def administrator_exists() -> tuple[bool, str | None]:
        """``(absent, refusal)``: whether no store exists yet, and what the service refuses."""
        # Opened WITHOUT create, so asking cannot make a SQLite store: an absent one holds no
        # Administrator, and the write below creates it. An EXISTING store is opened as `serve`
        # opens it, migrations and file permissions included. The answer is asked of AuthService,
        # the one definition `provision_first_administrator` itself refuses on. It comes before the
        # terminal check on purpose: a scripted re-run with no terminal still gets this answer.
        # BACKLOG #1916: the shared verdict, as the write below passes it. At the refusing default an
        # existing store with an empty audit log would be refused here even under the audited
        # opt-out, which the gate above has already accepted.
        try:
            store = await open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        except StoreNotFoundError:
            return True, None
        except bound_open_errors as exc:
            # An existing store's open runs the bound's strict pass too (BACKLOG #5608): could
            # not start, as at the write's open below. Any other error propagates as before.
            _raise_if_bound_refused(exc, bound_open_errors)
            raise
        nonlocal precheck_opened
        precheck_opened = True
        store_slot.current = store
        try:
            # ADR 0197 Amendment A: every refusal the store can answer, before the password prompt
            # and before an authenticator key is shown for an account that would then be refused.
            # With the address, so this pre-check agrees with the write (BACKLOG #1138).
            return False, await service.provision_refusal(username, notify_email=email)
        finally:
            store_slot.current = None
            await store.close()

    async def server_store_absent() -> bool:
        """Under the host key provider with no blob here: whether the server database holds no
        store yet (vault BACKLOG #3411): no store at all, or an empty audit chain over a store
        that holds no data either, is absent; a chain with a genesis record, or data under an empty
        chain, is a store this mint must not take. Connection and hop refusals surface here, before
        the prompts, as the ordinary pre-check's do."""
        return await server_store_found() != "held"

    async def no_store_anywhere(missing: StoreNotFoundError) -> Literal["none"]:
        """``none`` once the server database's catalog shows no table under a store table name in
        the schemas the open resolves (PR 2804 fourteenth and fifteenth holds). An open's "no
        store" is only what its login may see there, so a store it cannot see reads the same.
        Raises :class:`HostCustodyRefused` for at least such a table there, whoever made it, a
        catalog it cannot show, a search_path it cannot read included, and, after those, no store
        schema this login resolves under external schema management, which the create would not
        build, quoting ``missing``, the read-only open's refusal (vault BACKLOG #8119 item 1): none
        is minted over. What the catalog read cannot see, at least, is in
        :func:`~messagefoundry.store.base.server_store_schema_found_anywhere`."""
        from messagefoundry.store import base as store_base
        from messagefoundry.store.base import store_connect_errors, store_driver_errors
        from messagefoundry.store.custody_host import HostCustodyRefused

        try:
            anywhere = await store_base.server_store_schema_found_anywhere(
                settings.store, posture=posture
            )
        except (*store_driver_errors(), *store_connect_errors()) as unread:
            # The class only: a driver's text can quote a value.
            raise HostCustodyRefused(
                "whether the database holds a store this login cannot see could not be read "
                f"({type(unread).__name__}), so no key was minted. Check that this login can "
                "read the database's catalog and that the server answers, then run the command "
                "again"
            ) from unread
        if anywhere is None:
            if settings.store.backend is StoreBackend.POSTGRES:
                why = (
                    "the search_path names no schema, or a schema name this check does not read, "
                    "or the catalog returned no answer, so no key was minted. Set "
                    "[store].db_schema, or the role's search_path when it is not set, to a plain "
                    "lower-case schema name, then run the command again"
                )
            else:
                why = (
                    "the view definition permission on the login's default schema and on dbo is "
                    "not shown as held, or the catalog returned no answer, so no key was minted. "
                    "Grant this login that permission on both, or run with a login that holds "
                    "it, then run the command again"
                )
            raise HostCustodyRefused(
                "this login reads no store in the database, but cannot show that none is there: "
                f"{why}"
            )
        if anywhere:
            raise HostCustodyRefused(
                "the schemas this login resolves already hold objects under names this store "
                "creates, so no key was minted. Point [store] at a new database or schema, or "
                "grant this login the store's schema if they are a store it cannot reach, then "
                "run the command again"
            )
        if settings.store.resolved_schema_management() is SchemaManagement.EXTERNAL:
            # The create open runs no DDL under external schema management, so over a database
            # with no store schema it would refuse only after the recovery key was shown and
            # proved (vault BACKLOG #8119 item 1). Refused here instead, before the prompts.
            # The read-only open's own refusal is kept whole: it names the schema setting and the
            # grant that hide a store provisioned elsewhere, which provision-schema cannot fix.
            raise HostCustodyRefused(
                "this login resolves no store schema, and [store].schema_management is 'external' "
                "(the default on a server store), under which this command builds none, so no key "
                f"was minted. {_sentence(missing)} Under the host key provider, serve does not "
                "build a store before its key exists: under 'auto' this command builds it as it "
                "mints. Then run the command again"
            )
        return "none"

    async def server_store_found() -> Literal["none", "empty", "held"]:
        """What the server database holds, read as :func:`server_store_absent` reads it: ``none``,
        no store schema in the schemas the open resolves, read whole by
        :func:`no_store_anywhere`; ``empty``, an empty audit chain over a store that holds no data;
        ``held``, anything else. Opened read-only under a throwaway blob nothing is written with,
        so the store id pin answers. Raises what the open and the census raise, as
        :class:`HostCustodyRefused` for at least a census it cannot complete or read, and for what
        :func:`no_store_anywhere` refuses."""
        from messagefoundry.store.base import (
            TableCensusIncomplete,
            store_connect_errors,
            store_driver_errors,
        )
        from messagefoundry.store.custody import HostBlob, MasterKey, StoreId
        from messagefoundry.store.custody_host import HostCustodyRefused, store_holds_data
        from messagefoundry.store.store import StoreIdPinRefused

        throwaway = HostBlob(MasterKey.mint(), StoreId.mint())
        try:
            store = await open_store(
                settings.store,
                read_only=True,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
                custody=throwaway,
            )
        except StoreNotFoundError as missing:
            return await no_store_anywhere(missing)
        except (StoreIdPinRefused, CipherError):
            return "held"
        try:
            # An empty chain may be a store that ran keyless: one that holds data is not absent.
            return "held" if await store_holds_data(store) else "empty"
        except TableCensusIncomplete as incomplete:
            # Fail closed, and say why: "the store already holds data" would send the operator to
            # a new store when the store may hold nothing, and the fix is a grant.
            raise HostCustodyRefused(f"{incomplete}, then run the command again") from incomplete
        except (*store_driver_errors(), *store_connect_errors()) as unread:
            # A table the census listed could not be read, or the server stopped answering
            # mid-census: fail closed rather than end at the dispatch floor. The class only: a
            # driver's text can quote a cell value.
            raise HostCustodyRefused(
                f"whether the store already holds data could not be read ({type(unread).__name__}),"
                " so no key is minted over it. Check that this login can select every table in the"
                " store's schema and that the server answers, then run the command again"
            ) from unread
        finally:
            await store.close()

    # The store key could not be resolved. The texts of these classes name settings, environment
    # variables and files, never a key (see `_key_unresolved`). Exit 2, as `rotate-key` exits on
    # the same errors: the store could not be opened, so the command could not start. Before
    # BACKLOG #2081 they escaped to the dispatch floor, and a malformed key did until #3054.
    key_unresolved = _key_unresolved()
    # Vault BACKLOG #3411: under [store].key_provider = 'host' a new store's key is minted here.
    from messagefoundry.store.custody_host import (
        HOST_PROVIDER,
        HostCustodyMissing,
        HostCustodyRefused,
        keep_the_key_step,
        mint_target,
    )
    from messagefoundry.store.store import (
        StoreChainNeverStarted,
        StoreCreateBatchFailedBeforeKeyUse,
    )

    host_custody = settings.store.key_provider == HOST_PROVIDER
    if args.service_account is not None and not host_custody:
        return _emit_error(
            "--service-account mints a store key, which only [store].key_provider = 'host' does",
            as_json=args.json,
        )
    mint_custody = False

    try:
        service = _build_provision_auth_service(settings, store_slot, posture=posture)
        try:
            absent, exists = run_guarded(administrator_exists())
        except HostCustodyMissing as missing:
            # A SQLite store that exists has no key here, and minting one cannot open it. A server
            # database is asked, under a throwaway pin, whether it holds a store already.
            if settings.store.backend is StoreBackend.SQLITE or not run_guarded(
                server_store_absent()
            ):
                # On a server the probe refused only a store with a genesis record or with data.
                held = "exists" if settings.store.backend is StoreBackend.SQLITE else "holds data"
                step = keep_the_key_step(
                    settings.store,
                    new_store=True,
                    service_account=args.service_account,
                    key_file_left=False,
                )
                raise HostCustodyRefused(
                    f"the store already {held}, and {missing}. A new key cannot open a store "
                    "another key made: run with the custody directory that holds the store's host "
                    "blob, MEFOR_CUSTODY_DIRECTORY and MEFOR_SECRETS_DIRECTORY set as the store's "
                    "service has them, or both unset for a SQLite store whose blob sits beside "
                    "its file. If that blob is lost, the "
                    f"store stays in place. {step}"
                ) from missing
            absent, exists = True, None
        except StoreChainNeverStarted as unstarted:
            # A mint that failed before its genesis record kept its key file (PR 2804 hold 2), or
            # the blob here is another store's: the engine cannot tell, so the key is kept.
            raise HostCustodyRefused(
                _never_started_refusal(settings.store, args.service_account)
            ) from unstarted
        if host_custody and absent:
            # Checked before the prompts, so a refused or repeated mint asks for nothing. The mint
            # itself, and the recovery key it shows, come last, once nothing else can refuse.
            mint_custody = True
            if not sys.stdin.isatty():
                return _emit_error(
                    "refusing to provision without a terminal: the store's recovery key is shown "
                    "once and entered back interactively. Run this from a console.",
                    as_json=args.json,
                )
            mint_target(
                settings.store,
                service_account=args.service_account,
                enforcing=posture.enforcing,
            )
        elif args.service_account is not None:
            return _emit_error(
                "--service-account mints a new store's key, and this store already exists",
                as_json=args.json,
            )
        elif absent and settings.store.backend is StoreBackend.SQLITE:
            # `open_store` refuses an absent SQLite file before it resolves the key, so a key that
            # cannot be resolved (Vault with no Vault environment in this shell) would otherwise
            # first fail at the write, after the prompt. Resolved now and discarded; the write
            # resolves it again, which costs a second Vault round trip. Nothing is created. A
            # server backend resolved it inside the open, before it found no store.
            try:
                build_store_cipher(settings.store, posture=posture)
            except (StoreKeylessError, CipherError) as exc:
                # This probe opens nothing, so nothing was written (BACKLOG #5067).
                _emit_error(
                    f"{_sentence(codec_safe_str(exc))} Nothing was written", as_json=args.json
                )
                return 2
    except (StoreKeylessError, CipherError) as exc:
        # CipherError: a keyed open met a row it cannot read, or one that decrypted to something
        # that is not JSON (BACKLOG #2308). Its text names the table or key id, never the value.
        # Either way the store could not be opened, so exit 2, as the keyless checks beside it
        # exit (BACKLOG #2124, a seat decision under owner delegation 2026-10-08, not an owner
        # ruling).
        # Through codec_safe_str, as every open refusal this command prints (#2532, #5067). One
        # from the existing store's open, or a read after it, can follow the open's own writing
        # steps, so the text names them (#5067).
        left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
        _emit_error(f"{_sentence(codec_safe_str(exc))} {left}", as_json=args.json)
        return 2
    except _InvocationBoundOpenRefused as refused:
        # The pre-check's open failed at the invocation bound's strict pass (BACKLOG #5608),
        # before the prompt, so no key was shown: could not start, as at the write's open.
        _emit_error(
            _invocation_bound_provision_refusal(refused.failure, settings.store),
            as_json=args.json,
        )
        return 2
    except KeylessAuditChainRefused as exc:  # #1916: could not start, as the write below exits
        # It follows a full open, which may have changed the database (BACKLOG #5067).
        chain_left = _opened_left_behind(exc, settings.store, keyed=False)
        _emit_error(f"{exc} {chain_left}", as_json=args.json)
        return 2
    except key_unresolved + (InsecureHopRefused, ServerSchemaMismatchError) as exc:
        # A store key that could not be resolved (the comment above `key_unresolved`). Or the
        # store hop, refused at the open as `serve` refuses it now that the posture is passed: a
        # server store off-box with no revocation check at `enforce`, or a weakened-TLS store hop
        # at any posture (#5000, vault BACKLOG #3533 item 2). Its text names the hop and the setting that clears it. Or (BACKLOG #1720) a server
        # store's live schema falls short of this build's DDL batch: the open rolled the batch back
        # and wrote no marker, and the text lists the differences and the remedy, then says what
        # the open may have changed before it (#5067). Exit 2: could not start, never the
        # dispatch floor's 1, this command's refusal.
        _emit_error(
            _provision_open_refusal(
                exc,
                settings.store,
                opened=precheck_opened,
                keyed=_open_is_keyed(settings),
            ),
            as_json=args.json,
        )
        return 2
    except TrustAnchorError as exc:
        return _emit_trust_anchor_refusal(exc, as_json=args.json)
    except _ProvisionAuthRefused as exc:
        # Exit 1, as the anchor refusal beside it: the auth settings refused, and 1 is this
        # command's refusal code. 2 stays "the store could not be opened".
        return _emit_error(f"{_sentence(exc)} {_NOTHING_PROVISIONED}", as_json=args.json)
    except sqlite3.DatabaseError as exc:  # #1670: a path that is not a database
        if not precheck_opened:
            return _emit_store_open_error(exc, settings.store.path, as_json=args.json)
        # A read after the pre-check's open returned (BACKLOG #5067): no "cannot open", and no key
        # was shown yet. Exit 2, as the open's own error exits. The class only: a driver's message
        # can quote a stored value.
        left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
        _emit_error(
            f"the store failed after it opened ({type(exc).__name__}). Refusing to provision. "
            f"{left}",
            as_json=args.json,
        )
        return 2
    except FileExistsError as exc:
        # Vault BACKLOG #3411: a host blob or a handoff is already in the custody directory.
        _emit_error(f"{_sentence(exc)} {_NOTHING_PROVISIONED}", as_json=args.json)
        return 2
    if exists is not None:
        return _emit_error(exists, as_json=args.json)

    def corpus_refusal(exc: BreachCorpusUnavailable) -> int:
        return _emit_error(
            f"{exc}; the password cannot be screened, so it is refused (ASVS 6.2.4). Reinstall the "
            "messagefoundry wheel to repair the corpus, or set [auth].password_check_breached = "
            "false in the service config to accept unscreened passwords deliberately",
            as_json=args.json,
        )

    # BACKLOG #2081: an unusable bundled breach corpus refuses every password, so it is refused
    # here rather than after the operator has typed one. The policy check below still asks.
    if settings.auth.password_check_breached:
        try:
            _common_passwords()
        except BreachCorpusUnavailable as exc:
            return corpus_refusal(exc)

    try:
        password = _read_new_password("New administrator password: ")
    except _PasswordEntryRefused as exc:
        # Read BEFORE the store is opened for writing, so a refusal cannot create a SQLite file.
        return _emit_error(str(exc), as_json=args.json)
    # The policy `provision_first_administrator` applies, asked before the open (AC-15). An
    # unusable bundled corpus refuses here in words rather than as a traceback, since this is the
    # one command that can create an install's first administrator.
    try:
        violations = PasswordPolicy.from_settings(settings.auth).violations(
            password, username=username
        )
    except BreachCorpusUnavailable as exc:
        return corpus_refusal(exc)
    if violations:
        return _emit_error("; ".join(violations), as_json=args.json)

    try:
        # Before the key is shown, as `admin-reset-totp` names it: a shell whose OS user cannot be
        # named fails here, not after the operator has added an entry for a seed never stored.
        actor = f"cli:{getpass.getuser()}"
    except OSError as exc:
        return _emit_error(
            f"cannot name the OS user for the audit row ({exc}); refusing to provision. "
            f"{precheck_left()}",
            as_json=args.json,
        )

    # ADR 0197 Amendment A (N-A): the first Administrator is born with an authenticator app, so
    # option E's combined sign-in is its way past a lock anyone who knows the username can set.
    totp_secret: str | None = None
    totp_code: str | None = None
    totp_read_at: float | None = None
    if args.no_totp:
        if settings.auth.require_mfa:
            return _emit_error(
                "--no-totp is refused: MFA is required ([security].require_mfa), and the "
                "requirement always covers an Administrator",
                as_json=args.json,
            )
    else:
        try:
            totp_secret, totp_code, totp_read_at = _enrol_totp_at_terminal(
                username=username, skew_steps=settings.auth.totp_skew_steps
            )
        except _PasswordEntryRefused as exc:
            return _emit_error(f"{_sentence(exc)} {precheck_left()}", as_json=args.json)

    # Set by the service right before its first account write, after its own reads, so a refusal
    # from those reads is still one raised before any account write (BACKLOG #5067).
    write_started = False

    def mark_write_started() -> None:
        nonlocal write_started
        write_started = True

    # Vault BACKLOG #3411: the minted blob, held in memory for the store's creation, and the file
    # it was written to, removed if the store cannot be created.
    minted: MintedCustody | None = None

    def keep_the_entry() -> str:
        """Once the write has started under a shown key, the advice to keep its entry until a
        later run completes, with a leading space, or ``""`` (BACKLOG #5067 step 2)."""
        if totp_secret is None:
            return ""
        return (
            " If you added the entry this run showed to the authenticator app, keep it for now: "
            "its seed may be stored. Once a later run of this command completes, delete it: that "
            "run clears or replaces the seed."
        )

    def after_the_key(refusal: str, before_write: str) -> str:
        """The text for a refusal the write's arms catch, after the key was shown (BACKLOG #5067).
        ``refusal`` is the refusal alone; ``before_write`` is the arm's whole text for one raised
        before the service's write, which wrote nothing.

        Before the write, ``before_write``, and under a shown key it then names the entry the
        operator may have added, as ``admin-reset-totp`` does, or the app keeps an entry for a seed
        that was never stored; under ``--no-totp`` no key was shown. Once the write has started,
        whatever class reached the arm, the account and its seed may be stored, so it says so, as
        an integrity refusal does. Under a shown key it then says to keep the entry until a later
        run completes, never to delete it now, which could leave the Administrator without its
        factor: a later run that completes clears or replaces the seed (BACKLOG #5067 step 2)."""
        if write_started:
            text = (
                f"{_sentence(refusal)} The write had started, so the Administrator may be missing "
                "or incomplete. Once the refusal is cleared, run the command again: it completes a "
                "partly written account, or says why it cannot."
            )
            return text + keep_the_entry()
        if totp_secret is None:
            return before_write
        return (
            f"{_sentence(before_write)} If you added the entry this run showed to the "
            "authenticator app, delete it: its seed was never stored."
        )

    # The store key a failed create kept, for the closing line (PR 2804 fourteenth hold).
    kept_key: Path | None = None
    # A create batch that failed before its commit (PR 2804 hold 17): no write started, so its
    # error is never read as a refused write.
    batch_failed = False
    # Set once the write's open has returned, so a refusal raised after it says what the open may
    # have changed rather than that nothing was written (BACKLOG #5067).
    store_opened = False
    # The takeover notice's audit sink, which counts what the notifier could not deliver (#5634).
    notice_audit: list[_CountingNoticeAudit] = []

    async def run() -> tuple[ProvisionedAdministrator, str]:
        nonlocal kept_key, batch_failed, store_opened
        # create=True (BACKLOG #1780): this bootstrap runs before the first serve, see the note below.
        # Under the host key provider the store is created with the blob minted above, so its
        # genesis record carries that blob's store id (vault BACKLOG #3411).
        batch_failure: Exception | None = None
        try:
            store = await open_store(
                settings.store,
                create=True,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
                custody=None if minted is None else minted.blob,
                recovery_wrap=b"" if minted is None else minted.recovery_wrap,
            )
        except BaseException as exc:
            if minted is not None:
                kept_key = _discard_minted_custody(
                    minted.path, settings.store, exc, service_account=args.service_account
                )
            _raise_if_bound_refused(exc, bound_open_errors)  # BACKLOG #5608
            if not isinstance(exc, StoreCreateBatchFailedBeforeKeyUse):
                raise
            # The key is dealt with (PR 2804 hold 17); the batch's own error is what the operator
            # is told, raised outside this arm so its own cause is kept.
            batch_failure = exc.failure
            batch_failed = True
        if batch_failure is not None:
            raise batch_failure
        store_opened = True
        try:
            if _store_key_configured(settings) and not store.cipher_info().encrypts:
                # BACKLOG #1905: the settings name a key but the store opened keyless. Refuse before
                # the first audit row is written, rather than provision into a keyless chain. Since
                # #2077 a backstop only: the gate above refuses a pinned provider that ignores the
                # key that is set, and `open_store` refuses any provider that resolves no key.
                raise _KeylessProvisionRefused(
                    "a store key is configured, but [store].key_provider resolved no key in this "
                    "shell, so the store opened KEYLESS; refusing to provision. Make the key the "
                    "service runs with readable here and re-run."
                )
            # BACKLOG #1916: the account is written before its audit row, so a refused audit append
            # used to land AFTER the account existed -- an unaudited administrator and a traceback.
            _refuse_an_unauditable_write(store)
            # BACKLOG #2081: the service the pre-check built, now reaching this store.
            store_slot.current = store
            # BACKLOG #2019: a repair that takes over an existing account owes its earlier holder a
            # notice, so this command wires the same notifier `serve` does, from the same settings.
            # Started and drained here, because the loop ends when this command does. Built only when
            # a row with the name exists, so a fresh install prints nothing about a notice it does
            # not owe. Attached, not passed to the build (#2081). The [alerts] notifier for the
            # administrator_granted alert is built on every run, below (vault BACKLOG #3849 B5).
            existing = await store.get_user_by_username(username)
            # BACKLOG #5634: the store is the audit sink, so a send that fails, while the service
            # runs or in the drain below, writes its undelivered row. The store closes only after
            # that drain. Counted, so the result can say a dispatched notice was not delivered.
            notice_audit.append(_CountingNoticeAudit(store))
            security_notifier = (
                _offline_security_notifier(settings, posture, audit=notice_audit[0])
                if existing is not None
                else None
            )
            service.attach_security_notifier(security_notifier)
            if security_notifier is not None:
                security_notifier.start()
            try:
                outcome = await service.provision_first_administrator(
                    username=args.username,
                    password=password,
                    display_name=args.display_name,
                    notify_email=email,
                    actor=actor,
                    totp_secret=totp_secret,
                    totp_code=totp_code,
                    totp_code_read_at=totp_read_at,
                    on_first_write=mark_write_started,
                )
            finally:
                if security_notifier is not None:
                    await security_notifier.aclose()
            # NO M-31 "the store must already exist" guard here, and the difference from
            # `admin-unlock` is deliberate: the ordinary sequence is install, provision, serve, so on
            # a first run the SQLite store legitimately does NOT exist and creating it is correct.
            # The typo hazard M-31 covers is real all the same -- a mistyped --db provisions into a
            # store `serve` will never open, and `serve` then starts with no Administrator at all.
            # The substitute is naming the target below. It is read off the OPENED store rather than
            # off `[store].path`, which is the SQLite field and would name a file that was never
            # touched on the two server backends.
            return (outcome, store.path)
        finally:
            store_slot.current = None
            # A close that fails warns and never replaces the result: after a committed grant it
            # would lose the recovery codes and the administrator_granted page (BACKLOG #5067).
            await _close_store_quietly(store)

    def refused_write(exc: Exception) -> int:
        """An integrity refusal the service did not name (BACKLOG #2697). Exit 1, this command's
        refusal. Before the first account write landed it says no account was written;
        after it, any write can have raised it, so the text does not say how far the run
        got.

        Names the exception CLASS only, never its text. The driver's message carries the constraint,
        the table and the duplicate key value. ``safe_exc`` withholds the message of a driver's own
        error class, but it keeps all three, at least, where the error is raised as a builtin type
        or wrapped in another library's class: it redacts PHI shapes, not schema names or a
        username. This arm sits ahead of the CLI floor, which never
        formats the exception, so it must not print what that floor would not.

        Under a shown key it names the entry: keep it once the write has started, or, where the
        refusal came before any account write (a refused first INSERT), delete it, since no seed
        was stored (BACKLOG #5067)."""
        if not write_started:
            # Refused before the first account write landed, the INSERT itself included: no
            # account row and no seed (BACKLOG #5067).
            entry = (
                ""
                if totp_secret is None
                else " If you added the entry this run showed to the authenticator app, delete "
                "it: its seed was never stored."
            )
            return _emit_error(
                f"the store refused a write before this command's first account write landed "
                f"({type(exc).__name__}), so no account was written. Once no other provision-admin run is in progress, run "
                "the command again. If it is refused the same way again, the store has a fault "
                f"this command cannot repair.{entry}",
                as_json=args.json,
            )
        return _emit_error(
            f"the store refused one of this command's writes ({type(exc).__name__}), so the "
            "Administrator may be "
            "missing or incomplete. Once no other provision-admin run is in progress, run the "
            "command again: it completes a partly written account, or says why it cannot. If it "
            "is refused the same way again, the store has a fault this command cannot repair."
            + keep_the_entry(),
            as_json=args.json,
        )

    if mint_custody:
        # Vault BACKLOG #3411: last before the write, so nothing after it can refuse for want of
        # an answer the operator could have given first. The recovery key goes to the console
        # device only, and nothing is written until it has been entered back.
        from messagefoundry.store.custody_host import mint_host_custody

        try:
            minted = mint_host_custody(
                settings.store,
                service_account=args.service_account,
                enforcing=posture.enforcing,
                terminal=_RecoveryKeyConsole(),
            )
        except (HostCustodyRefused, FileExistsError, OSError) as exc:
            _emit_error(after_the_key(str(exc), str(exc)), as_json=args.json)
            return 2
        except EOFError:
            # getpass at end of input (Ctrl-D, Ctrl-Z): not an OSError, and no text of its own.
            gone = (
                "the input ended at the recovery key prompt, so the recovery key was not entered "
                "back; nothing was written. Run the command again from a console"
            )
            _emit_error(after_the_key(gone, gone), as_json=args.json)
            return 2
        print(
            "The recovery key was entered back and opens the store key. Keep that copy off this "
            "host: this engine never shows it again.",
            file=sys.stderr,
        )
        # Vault BACKLOG #8119 item 9: this shell's environment chose the custody directory, and
        # the service reads its own, so the line names what the service must see. The variable is
        # named as a literal: this text reaches stderr (keep_the_key_step says why).
        import os

        from messagefoundry.engine_secrets import (
            CUSTODY_DIRECTORY_VARIABLE,
            SECRETS_DIRECTORY_VARIABLE,
        )

        if os.environ.get(CUSTODY_DIRECTORY_VARIABLE, "").strip():
            where = f"MEFOR_CUSTODY_DIRECTORY set to {minted.path.parent}"
        elif os.environ.get(SECRETS_DIRECTORY_VARIABLE, "").strip():
            where = (
                f"MEFOR_SECRETS_DIRECTORY set to {minted.path.parent}, with "
                "MEFOR_CUSTODY_DIRECTORY unset"
            )
        else:
            where = (
                "MEFOR_CUSTODY_DIRECTORY and MEFOR_SECRETS_DIRECTORY unset, so that it looks "
                "beside the SQLite store file"
            )
        print(
            f"The store key was written to {minted.path}. The service looks for it in the custody "
            f"directory its own environment names; here that came from {where}. A service whose "
            "environment names another custody directory does not find it, and refuses to start.",
            file=sys.stderr,
        )

    # No TrustAnchorError arm: the anchors are checked at the build, before the prompt (#2081).
    def page_granted(granted: str) -> bool:
        """Vault BACKLOG #3849 B5: a grant that is written pages, as every console grant does;
        bounded, with an interrupt taken. Whether an [alerts] transport confirmed delivery."""

        async def reopen() -> Store:
            # The store opened again, as `serve` opens it, only so the alert's open instance lands
            # in it. Called only when a notifier was built.
            return await open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )

        async def alert() -> bool:
            return await _raise_offline_administrator_granted(
                settings, posture, reopen, username=granted, granted_by=actor
            )

        alerted = _run_offline_alert_step(alert)
        if not alerted:
            # Here, not in the step, so the line is written once, whether or not the step answered.
            _log_administrator_granted(granted, actor)
        return alerted

    try:
        outcome, store_path = run_guarded(run())
    except FirstAdministratorGrantedSessionsLive as exc:
        # Vault BACKLOG #3023 residual (4): the role is granted, so it pages as any grant does,
        # then the command exits non-zero with the text naming the host command that ends the
        # earlier holder's session. Whether the page was delivered is reported as a granted run
        # reports it: the JSON's administrator_granted_alerted, and the same line in text (vault
        # BACKLOG #3023 items 11 and 30).
        alerted = page_granted(exc.username)
        if not args.json:
            _safe_print(_administrator_granted_alert_line(alerted, exc.administrators_at_check))
        return _emit_error(
            str(exc),
            as_json=args.json,
            code="administrator_granted_sessions_live",
            extra={"administrator_granted_alerted": alerted},
        )
    except FirstAdministratorRefused as exc:
        # The service's own text says what to do with the entry it showed, where that is known: a
        # refusal can follow a grant that may have landed (#5067 leaves these as they are).
        return _emit_error(str(exc), as_json=args.json)
    except (_KeylessProvisionRefused, KeylessAuditChainRefused, _UnauditableWrite) as exc:
        # #1905, #1916: could not start -- exit 2 whichever of the three checks caught it: the
        # two keyless ones, or the audit row's check. Each is raised before the write, so the
        # shown key's entry has no seed (#5067). Each follows a full open, which may have changed
        # the database, so the text says so (#5067). Each follows a keyless write open,
        # `_UnauditableWrite` included (`_refused_open_keying`). Over an existing store the
        # pre-check's open came first, and the text names both, the pre-check's open keyed as
        # `keyed` says (#5067).
        left = _provision_opened_left_behind(
            exc,
            settings.store,
            keyed=_open_is_keyed(settings),
            after_the_pre_check=precheck_opened,
        )
        _emit_error(after_the_key(str(exc), f"{_sentence(exc)} {left}"), as_json=args.json)
        return 2
    except key_unresolved + (InsecureHopRefused, ServerSchemaMismatchError) as exc:
        # Refused before the prompt already; one that changed since is refused the same way. A
        # short server schema (#1720) can first arrive here: with no `schema_meta` table the
        # pre-check finds no store, and only this create=True open runs the DDL batch. The text
        # says what the open may have changed, and that the shown key's entry has no seed (#5067).
        text = after_the_key(
            codec_safe_str(exc),
            _provision_open_refusal(
                exc,
                settings.store,
                kept=kept_key,
                opened=store_opened,
                # The pre-check's open, over an existing store, came first (#5067).
                after_the_pre_check=precheck_opened,
                keyed=_open_is_keyed(settings),
            ),
        )
        _emit_error(text, as_json=args.json)
        return 2
    except (StoreKeylessError, CipherError) as exc:
        # A key or cipher refusal before the write, at its open or a read before it, which the
        # pre-check exits 2 on too: the shown key's entry has no seed (#5067). One from the
        # write itself may follow a row it wrote, so it reaches the floor as it did.
        if write_started:
            raise
        text = after_the_key(
            codec_safe_str(exc),
            _provision_open_refusal(
                exc,
                settings.store,
                kept=kept_key,
                opened=store_opened,
                # The pre-check's open, over an existing store, came first (#5067).
                after_the_pre_check=precheck_opened,
                keyed=_open_is_keyed(settings),
            ),
        )
        _emit_error(text, as_json=args.json)
        return 2
    except _InvocationBoundOpenRefused as refused:
        # A store error the open's invocation-bound pass re-raised (BACKLOG #5608), which once
        # arrived as the `CipherError` above: raised at the open, before the write, so the same
        # exit 2 and the same advice about the shown key's entry (#5067). The open had already
        # run steps that may write, so the text says what it left rather than "nothing".
        failure = refused.failure
        text = after_the_key(
            _transit_store_error_text(failure),
            _invocation_bound_provision_refusal(
                failure,
                settings.store,
                kept=kept_key,
                after_the_pre_check=precheck_opened,
            ),
        )
        _emit_error(text, as_json=args.json)
        return 2
    except sqlite3.IntegrityError as exc:
        # BACKLOG #2697. Ahead of the arm below, which it subclasses: a write the store refused is
        # not a path that is not a database. A lost username race arrives as the refusal above.
        return refused_write(exc)
    except sqlite3.DatabaseError as exc:  # #1670: a path that is not a database
        # Exit 2 either way, as before. The key was shown, so either way the text says what to do
        # with its entry (BACKLOG #5067).
        if not store_opened:
            # The create open's own error, such as a --db in a directory this shell cannot write.
            unopened = f"cannot open the store at {settings.store.path}: {_store_error_text(exc)}"
            before_write = unopened
            if precheck_opened:
                # The pre-check's open, over an existing store, came first and may have written
                # (follow-up from PR 3162's review).
                # A create open can fail partway, after its schema step, so the write's own
                # open is named as one that may or may not have reached its writing steps.
                keyed = _open_is_keyed(settings)
                earlier = _provision_two_opens(exc, settings.store, keyed=keyed)
                this_open = _open_steps_left_behind(
                    settings.store,
                    keyed=keyed,
                    opener=_WRITE_OPEN,
                    after_an_earlier_open=True,
                )
                before_write = (
                    f"{_sentence(unopened)} Refusing to provision. {_sentence(earlier)} {this_open}"
                )
            _emit_error(after_the_key(unopened, before_write), as_json=args.json)
            return 2
        # After the open returned, such as a lock during the writes: the store opened, so this is
        # no "cannot open". The class only: a driver's message can quote a stored value.
        refusal = f"the store failed after it opened ({type(exc).__name__})"
        left = _provision_opened_left_behind(
            exc,
            settings.store,
            keyed=_open_is_keyed(settings),
            after_the_pre_check=precheck_opened,
        )
        _emit_error(
            after_the_key(refusal, f"{refusal}. Refusing to provision. {left}"), as_json=args.json
        )
        return 2
    except Exception as exc:
        # The server backends' integrity refusals, which share no class with sqlite3's. Matched by
        # MRO name as the service matches them; anything else propagates as it did before.
        if not _is_integrity_refusal(exc):
            raise
        if batch_failed:
            # The create batch's integrity error (PR 2804 hold 17): no account write started, and
            # the driver's text can quote a colliding row's value, so the class alone is named.
            return _emit_error(
                f"the store could not be created: its create batch failed "
                f"({type(exc).__name__}) before any account was written, so no Administrator was "
                "provisioned",
                as_json=args.json,
            )
        return refused_write(exc)

    # BACKLOG #5634: the notifier drained before run() returned, so its count is final here. None
    # unless a notice was dispatched. False is not a delivery receipt: it says only that the
    # notifier recorded no undelivered notice, and a send that returned says only the relay took it.
    holder_send_failed: bool | None = (
        bool(notice_audit) and notice_audit[0].undelivered > 0
        if outcome.holder_notice == HOLDER_NOTICE_DISPATCHED
        else None
    )

    # True only once issued codes actually reached the console; ``recovery_codes_shown`` says so to
    # a caller reading only the --json body. The account is written either way.
    codes_shown = bool(outcome.recovery_codes) and _show_recovery_codes_once(
        outcome.recovery_codes,
        heading="Recovery codes, shown once.",
        which="the recovery codes",
        without_them="The Administrator signs in with its authenticator app. Without the codes, "
        "a lost authenticator is replaced by another Administrator, or at the host by "
        "`admin-reset-totp`, so create a second Administrator soon.",
    )

    # The name alone: the step's thread can outlive this function, and `outcome` holds the codes.
    # AFTER the codes are shown, so a slow relay or a Ctrl-C in the step costs neither the codes
    # nor the result printed below.
    alerted = page_granted(outcome.username)
    if args.json:
        _print_json(
            {
                "ok": True,
                # The account's own name, not the raw argv: the service strips it, and reporting a
                # name that differs from the one created is how an operator ends up unable to log in.
                "username": outcome.username,
                "user_id": outcome.user_id,
                "repaired": outcome.repaired,
                "store": store_path,
                # BACKLOG #2019: null on a fresh create; see ProvisionedAdministrator.holder_notice.
                "holder_notice": outcome.holder_notice,
                # BACKLOG #5634: true when the notifier requested to record a notice this run dispatched as
                # undelivered, because its send raised. Delivery is then unconfirmed,
                # not disproved: a send can raise after the relay queued the mail. False when it
                # requested none, which is not a delivery receipt; null when no notice was
                # dispatched. `holder_notice` keeps what the audit row records.
                "holder_notice_send_failed": holder_send_failed,
                # ADR 0197 Amendment A (N-A): whether TOTP was enrolled. Never the secret or codes.
                "totp_enrolled": totp_secret is not None,
                # True only when recovery codes were issued AND reached the console; false with
                # --no-totp (none issued) and when the console failed before showing them.
                "recovery_codes_shown": codes_shown,
                # Vault BACKLOG #3849 B5: true when an [alerts] transport confirmed delivery of the
                # administrator_granted alert, as `_feed_offline_alert` defines it; false when the
                # fallback went to the log.
                "administrator_granted_alerted": alerted,
            },
            compact=True,
        )
        return 0
    # BACKLOG #2019: "completed an incomplete provision" was true only of a row an earlier run left
    # half-written. The repair also takes over any roleless local account, so name both.
    verb = (
        "completed the existing roleless account (an earlier incomplete provision, or an account "
        "created with no roles) as"
        if outcome.repaired
        else "created"
    )
    # `_safe_print`, not `print`: both the username and the store path are operator-supplied, and a
    # UnicodeEncodeError on a legacy Windows console would traceback AFTER the account was created.
    _safe_print(f"OK: {verb} Administrator {outcome.username!r} in {store_path}")
    _safe_print(
        f"Sign in as {outcome.username!r} once the engine is running; it creates no account itself."
    )
    if outcome.holder_notice == HOLDER_NOTICE_DISPATCHED and holder_send_failed:
        _safe_print(
            "WARNING: the send of a takeover notice to the account's earlier notification address "
            "raised, so whether its earlier holder was told of this takeover is unconfirmed; a "
            "WARNING above says why, for example when this shell lacks the SMTP password the "
            "service runs with. Unless that write failed too, an auth.security_notice_undelivered "
            "audit row records it."
        )
    elif outcome.holder_notice == HOLDER_NOTICE_DISPATCHED:
        _safe_print(
            "Queued a takeover notice to the account's earlier notification address, and no failed "
            "send of it was reported before this command finished. Delivery is best effort."
        )
    elif outcome.holder_notice == HOLDER_NOTICE_NO_CHANNEL:
        _safe_print(
            "WARNING: the account had a notification address, but no notice was handed off, so its "
            "earlier holder was not told of this takeover. Either [auth].notify_security_events is "
            "off, no [alerts] relay is configured, or a WARNING above says why."
        )
    elif outcome.holder_notice == HOLDER_NOTICE_NO_PRIOR_ADDRESS:
        _safe_print("The account had no notification address, so there was nobody to tell.")
    # Vault BACKLOG #3849 B5.
    _safe_print(_administrator_granted_alert_line(alerted, outcome.administrators_at_check))
    return 0


def _administrator_granted_alert_line(alerted: bool, administrators: Sequence[str]) -> str:
    """What ``provision-admin`` says about its ``administrator_granted`` page (vault BACKLOG #3849
    B5), on a granted run and on one whose post-grant revoke was given up on (vault BACKLOG #3023
    items 11 and 30): accepted, a WARNING naming the other enabled Administrators the run's check
    found, or a plain note when there were none."""
    if alerted:
        return (
            "An [alerts] transport accepted the administrator_granted alert for this grant. A "
            "transport that failed shows as a WARNING above."
        )
    if administrators:
        return (
            "WARNING: no [alerts] transport confirmed delivery of the administrator_granted alert "
            "for this grant (none is configured, a rule routes it to none, or a WARNING or ERROR "
            "above says why), so it went to the log and nobody may have been paged. Tell the "
            "site's other Administrators yourself: "
            + ", ".join(repr(name) for name in administrators)
        )
    return (
        "No [alerts] transport confirmed delivery of the administrator_granted alert for this "
        "grant, so it went to the log."
    )


def _admin_set_notify_email(args: argparse.Namespace) -> int:
    """Set a missing notification address on an enabled Administrator from the host (#1136).

    ADR 0183 Amendment A, Wave 1c. The ADR 0167 gate refuses a PHI start under ``enforce`` unless some
    enabled Administrator carries ``notify_email``. ``provision-admin`` used to leave exactly that
    state when run without ``--email``; it requires the flag since BACKLOG #1138. A directory account
    granted the role with no address still leaves it, and so does a store an earlier build wrote.
    ``provision-admin`` then refuses when a local Administrator with a usable password exists
    (vault BACKLOG #2711), and the web console
    cannot be reached while the engine refuses. This is the exit that trades no control.

    **The gate is host access**, the one argued on :func:`_admin_unlock` and in ADR 0171, and it runs
    through the same :func:`_host_gated_store_settings`.

    **IT FILLS AN ABSENT ADDRESS AND NOTHING ELSE.** A blank value is refused by
    :func:`~messagefoundry.store.store.require_notify_email`, the check every write of the column
    uses, so there is no spelling of a clear. An account that already has an address is refused too:
    repointing it here would move where notices go without the ``EMAIL_CHANGED`` notice to the old
    address that :meth:`AuthService.update_user` sends, because this command wires no notifier. It
    is also refused on a non-Administrator or a disabled account, because neither counts at the gate,
    and a success there would leave the start refused while reporting OK.

    **THE AUDIT ROW IS APPENDED BEFORE THE ADDRESS IS WRITTEN.** The two are separate commits, so one
    order or the other can leave them disagreeing. A keyed store opened from a shell without its key
    (the key sits in the service's NSSM environment) opens fine and then refuses a keyless append;
    written the other way round, the address would land unaudited. That refusal is asked before the
    append and exits 2, could not start; a store that refuses the append for another reason, such
    as a busy one, exits 1 (BACKLOG #2124). This order can instead leave an
    audit row for a write that then failed; the command then appends a ``..._failed`` row and says
    so rather than reporting OK. An unaudited change to where security notices go is the worse of
    the two.

    **Run it with the engine stopped**, as ``admin-unlock`` is. The fill-only check is a read and
    then an unconditional write, so a live engine could change the address in between.

    Re-running with the address already in place is a success that writes nothing, so an automated
    install step can be repeated.
    """
    import getpass

    from messagefoundry.api.auth_models import _NAME_MAX
    from messagefoundry.auth.permissions import Role
    from messagefoundry.auth.service import InvalidNotifyEmail, _require_single_mailbox
    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        open_store,
        store_driver_errors,
    )
    from messagefoundry.store.crypto import CipherError, StoreKeylessError
    from messagefoundry.store.row_seal import RowSealError

    settings = _host_gated_store_settings(args)
    if isinstance(settings, int):
        return settings
    posture = _command_hop_posture(settings)
    # Validated before the store opens, so a refusal touches nothing. The web console's length
    # bound comes first. Then comes the one-mailbox check the console and POST /me/notify-email
    # apply (BACKLOG #1139). Since vault BACKLOG #2870 that check includes the rule the alert sender
    # applies to RCPT TO. It checks the address's shape only, not that a relay will take it.
    if len(args.email) > _NAME_MAX:
        return _emit_error(
            f"the notification address is longer than {_NAME_MAX} characters", as_json=args.json
        )
    try:
        address = _require_single_mailbox(args.email)
    except InvalidNotifyEmail as exc:
        return _emit_error(f"the notification address was refused: {exc}", as_json=args.json)
    # Stripped as `provision_first_administrator` strips it, so the argv that created the account
    # also finds it.
    wanted = args.username.strip()
    actor = f"cli:{getpass.getuser()}"
    # Store failures a refused write can raise on every backend (BACKLOG #1983). `RuntimeError` covers
    # at least the store's own acquire timeout. The chain's in-memory key check (no key in this
    # shell over a keyed chain) is asked before the append, so that refusal does
    # not arrive here (BACKLOG #2124); a failure the check cannot predict still can. `OSError` covers
    # a server backend's lost connection; the rest are the drivers' own bases, which subclass neither.
    # RowSealError (BACKLOG #3510): the account's record fails its seal, so the write helper refused.
    store_errors: tuple[type[Exception], ...] = (
        RuntimeError,
        OSError,
        RowSealError,
        *store_driver_errors(),
    )
    # Built here, off the event loop, as the set above is: the open's catch for a store error the
    # invocation bound's pass re-raised (BACKLOG #5608).
    bound_open_errors = _invocation_bound_open_errors()

    # Set once the open below has returned, so a store error after it is no "cannot open" (#5067).
    notify_opened = False

    async def run() -> tuple[str, str, str]:
        """``(outcome, username, extra)``: ``extra`` is the store for ``set``, else an error text."""
        try:
            # BACKLOG #1916: this command appends an audit row, so on a fresh store with no key it
            # would start a keyless chain. The shared verdict decides; a refusal exits 2 below, as
            # does a key that does not resolve (vault BACKLOG #3054, item 11).
            _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
            store = await _open_store_or_refuse(
                open_store(
                    settings.store,
                    posture=posture,
                    keyless_chain_refusal=keyless_opt_out_refusal(
                        settings.store, settings.security
                    ),
                )
            )
        except (StoreKeylessError, CipherError) as exc:
            # A keyed store with encrypted rows, opened from a shell without its key, refuses at
            # open. So does a keyed open that meets a row it cannot read or that is not JSON once
            # decrypted (BACKLOG #2308). The command has read and written nothing, but the open's
            # own steps may have, so the text names them (BACKLOG #5067). Through
            # `codec_safe_str`, as the sibling commands print it (BACKLOG #2532).
            from messagefoundry.redaction import codec_safe_str

            left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
            return ("open-refused", wanted, f"{_sentence(codec_safe_str(exc))} {left}")
        except bound_open_errors as exc:
            # A store error the open's invocation-bound pass re-raised (BACKLOG #5608), which once
            # arrived as the `CipherError` above: could not start, reported below. Any other
            # error propagates as before.
            _raise_if_bound_refused(exc, bound_open_errors)
            raise
        nonlocal notify_opened
        notify_opened = True
        try:
            user = await store.get_user_by_username(wanted)
            if user is None:
                return ("no-such-user", wanted, "")
            # The predicate the ADR 0167 gate applies, read the same way: holding the Administrator
            # role in `user_roles`, and enabled. Role first, so a disabled Viewer is named as what it
            # is rather than as a disabled Administrator.
            if Role.ADMINISTRATOR.value not in await store.get_user_role_ids(user.id):
                return ("not-admin", user.username, "")
            if user.disabled:
                return ("disabled", user.username, "")
            if user.notify_email == address:
                return ("unchanged", user.username, store.path)
            if user.notify_email:
                return ("has-address", user.username, "")
            # PHI-free, and the address itself is left out, as `provision-admin` records only
            # whether one was set. The actor names the OS user, as `admin-unlock` does.
            detail = json.dumps({"username": user.username})
            # The chain's key check, asked before the append: no key in this shell over a keyed
            # chain. Exit 2 below, as `admin-unlock` exits on it (BACKLOG #2124, a
            # seat decision under owner delegation 2026-10-08, not an owner ruling).
            _refuse_an_unauditable_write(store)
            try:
                await store.record_audit("auth.admin_notify_email_set", actor=actor, detail=detail)
            except store_errors as exc:
                # Any other refusal of the append, such as a running engine holding the write lock
                # or a pool acquire that timed out. A busy store is not "could not start", so it
                # keeps exit 1. The command has written nothing yet, but the open may have, so the
                # text names it (BACKLOG #5067).
                # A refusal the engine wrote, such as an acquire timeout, prints whole, since its
                # text names its fix. Any other error prints its class only: a driver's message can
                # quote a stored value (ASVS 16.5.4; vault BACKLOG #5067 added item B). The WARNING
                # names the class and the traceback goes to DEBUG, as admin-unlock logs a refusal.
                log = logging.getLogger(__name__)
                log.warning(
                    "admin-set-notify-email: the store refused the audit row for %r (%s)",
                    user.username,
                    type(exc).__name__,
                )
                log.debug("admin-set-notify-email: the refusal's traceback", exc_info=exc)
                left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
                # A blank engine refusal falls back to the class, so the text never ends empty.
                whole = _engine_refusal_text(exc) if _is_engine_refusal(exc) else ""
                refused = (
                    f"the store refused the audit row: {whole}"
                    if whole
                    else f"the store refused the audit row ({type(exc).__name__})"
                )
                return ("audit-refused", user.username, f"{_sentence(refused)} {left}")
            try:
                await store.set_user_notify_email(user.id, email=address)
            except BaseException as exc:
                # The row above now records a change that did not happen, so say so in the log too.
                # Whatever the failure was (BACKLOG #1983), Ctrl-C included: the compensating row
                # must not depend on this command recognising the error, since a missed class
                # leaves a false log.
                try:
                    await store.record_audit(
                        "auth.admin_notify_email_set_failed", actor=actor, detail=detail
                    )
                    logged = "a matching _failed audit row was appended"
                except store_errors as follow:
                    logged = f"appending the matching _failed audit row also failed ({follow})"
                if not isinstance(exc, store_errors):
                    raise  # not a store refusal but a defect: the dispatch floor reports it
                if isinstance(exc, RowSealError):  # BACKLOG #3510: re-running cannot help
                    return ("seal-refused", user.username, logged)
                return ("write-failed", user.username, f"{exc}; {logged}")
            return ("set", user.username, store.path)
        finally:
            # A close that fails warns and never replaces the result, as admin-unlock closes: after
            # a commit it would read as a change that did not land (BACKLOG #5067).
            await _close_store_quietly(store)

    try:
        outcome, username, extra = run_guarded(run())
    # #1916, #1780, #3054 (no key), #2532 (a store hop the posture refuses): could not start. And
    # #2124: the chain's key check refused the audit row, which `admin-unlock` exits 2 on with the
    # same text (a seat decision under owner delegation 2026-10-08, not an owner ruling).
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _StoreOpenRefused,
        _UnauditableWrite,
    ) as exc:
        # A keyless-chain or audit refusal follows a full open, which may have written (#5067).
        left = _open_refusal_left_behind(exc, settings.store)
        _emit_error(str(exc) if left is None else f"{_sentence(exc)} {left}", as_json=args.json)
        return 2
    except _InvocationBoundOpenRefused as bound:
        # Could not start, exit 2, under the store's name, as a SQLite error from this open was
        # reported before BACKLOG #5608 tagged it. The open had already run steps that may write,
        # so the text says what it left rather than "nothing was written".
        _emit_error(_invocation_bound_refusal(bound.failure, settings.store), as_json=args.json)
        return 2
    except sqlite3.DatabaseError as exc:  # #1670: a path that is not a database
        if not notify_opened:
            return _emit_store_open_error(exc, settings.store.path, as_json=args.json)
        # A read after the open returned, such as a lock while the engine runs: no "cannot open",
        # and the open may have written (BACKLOG #5067). Exit 2, as before. The class only.
        left = _opened_left_behind(exc, settings.store, keyed=_open_is_keyed(settings))
        _emit_error(
            f"the store failed after it opened ({type(exc).__name__}). {left}", as_json=args.json
        )
        return 2
    if outcome == "open-refused":
        # The store could not be opened, so the command could not start: exit 2, the code ADR 0171
        # Amendment C gives "could not start" (BACKLOG #2124, a seat decision under owner
        # delegation 2026-10-08, not an owner ruling). A `CipherError` here is raised by the open,
        # before the command reads an account, so it is the same "could not start" as a
        # `StoreKeylessError`. Exit 1 stays a refusal about the account.
        _emit_error(extra, as_json=args.json)
        return 2
    if outcome == "seal-refused":  # BACKLOG #3510; its own branch, since the text logs a warning
        refused = _seal_refusal(username, "address write")
        return _emit_error(
            f"{refused}. The audit row for the change was written first; the address is NOT set, "
            f"and {extra}",
            as_json=args.json,
        )
    refusals = {
        "no-such-user": f"no account named {username!r}",
        "not-admin": f"the account {username!r} is not an Administrator; the start gate asks only "
        "about enabled Administrators",
        "disabled": f"the Administrator {username!r} is disabled and does not count at the start "
        "gate. Address another enabled Administrator; if none is left, `provision-admin "
        "--username <name> --email <address>` creates one",
        "has-address": f"the account {username!r} already has a notification address; this command "
        "only fills a missing one -- change it from the web console, which notifies the old address",
        "audit-refused": f"{extra}. The audit row goes first, so the address is not set. If the "
        "engine is running, stop it and re-run",
        "write-failed": f"the audit row for {username!r} was written, but setting the address "
        f"failed ({extra}); the address is NOT set. Stop the engine and re-run",
    }
    if outcome in refusals:
        return _emit_error(refusals[outcome], as_json=args.json)
    changed = outcome == "set"
    if args.json:
        _print_json(
            {"ok": True, "username": username, "changed": changed, "store": extra}, compact=True
        )
    else:
        # `_safe_print`: both the username and the store path are operator-supplied. The path is
        # named, as `provision-admin` names it, so a mistyped --db or config shows on screen.
        verb = "set" if changed else "already had"
        _safe_print(
            f"OK: {verb} the notification address for Administrator {username!r} in {extra}"
        )
    return 0


#: The audit action ``admin-reset-totp`` writes (ADR 0171 Amendment B). Named like
#: ``auth.admin_unlocked``: the ``admin_`` prefix marks a host-run command, and the actor is the OS
#: user. Left visible to every audit reader, unlike the lock rows: it says a seed was replaced, which
#: is no password oracle.
ADMIN_TOTP_RESET_ACTION = "auth.admin_totp_reset"


class _ResetTarget(NamedTuple):
    """The account ``admin-reset-totp`` checked before the key was shown, pinned for its write. The
    write refuses a row whose id, enrolment instant or seed differs (ADR 0171 Amendment B, BACKLOG
    #3778). The seed is pinned by its digest, so the old seed is not held across the prompt."""

    user_id: str
    username: str
    enrolled_at: float | None
    secret_digest: str


class _SeedPin(NamedTuple):
    """An account's stored TOTP cell and the digest of the seed it opens to, read from one record
    (BACKLOG #3778). Named fields, since both are ``str`` and a swap would still type-check."""

    cell: str
    digest: str


def _admin_reset_totp(args: argparse.Namespace) -> int:
    """Replace the sole Administrator's TOTP seed from the host (BACKLOG #2226, ADR 0171
    Amendment B).

    **Why it exists.** The TOTP seed has no calendar lifetime (BACKLOG #1931), and the control that
    stands in for one is revocation. A sole Administrator whose only factor is TOTP had none: the
    admin reset refuses a self-target, and self-service removal refuses the last factor (AC-A3a). The
    owner ruled on 2026-10-06 to answer that with this command rather than with a second
    Administrator or with ``require_mfa`` turned off.

    **The gate is host access**, the one argued on :func:`_admin_unlock` and in ADR 0171, through the
    same :func:`_host_gated_store_settings`. Run it with the engine stopped.

    **ONLY THE SOLE ENABLED ADMINISTRATOR.** The ruling answers an account with nobody to ask.
    Where another enabled Administrator exists, that one resets this account's MFA from the web
    console, which is the ordinary route, so this refuses and names one. The predicate is the one
    ``AuthService.is_last_enabled_admin`` applies: enabled, and holding the role in ``user_roles``.

    **IT NEVER LEAVES THE ACCOUNT WITHOUT A FACTOR.** The new seed is generated in memory, shown on
    the console device and proved with a code BEFORE the store is written. One transaction,
    :meth:`replace_totp_enrolment`, then swaps the seed, the recovery codes and the step high-water
    mark while TOTP stays on, so no reader ever sees the account with TOTP off. Before the prompt it
    pins the account's id, enrolment instant and seed; after it, it refuses unless the account
    still holds them, and the write is a compare-and-set on the instant and the stored cell read
    then. So a removal or a re-enrolment that lands while the operator types is never overwritten,
    even one stamped with the same instant (BACKLOG #3778; ADR 0171's correction of 2026-10-29 says
    how). A wrong code, a lost console or a refusal writes nothing and the old seed still works. The proving code's step is recorded, so that code is
    spent.

    **It replaces the recovery codes too.** A leaked seed or a stolen device usually means the codes
    kept beside it are exposed as well, and a seed rotation that left them valid would revoke nothing
    for whoever holds them. Passkeys are left alone: they are a separate factor, not suspected here.
    The output says when the account has one, so the operator can remove it if it is suspect too.

    **It ends every session of the account** in the same transaction, because a session elevated
    with the old seed is what a seed leak buys.

    **THE AUDIT ROW COMMITS WITH THE SWAP, NOT AFTER IT.** A pre-check before the write and the row
    appended after it as a second write (:func:`_refuse_an_unauditable_write`) leaves a window: a
    failure between the two leaves the change made and unrecorded. ``admin-unlock`` shipped that
    shape until BACKLOG #5633 moved its row into the clear's transaction too. Here the change is a
    live credential, and the first build of this command hit that
    window: an append refused after the swap left the new seed in force with no audit row and no
    codes shown, reported as a store that could not be opened. So the row joins the swap's
    transaction, the shape ``create_user`` uses for BACKLOG #2100: both land, or neither does. The
    pre-check still runs before the key is shown, so the ordinary refusal costs no enrolment.

    **After the commit nothing can undo the swap, so nothing may hide it.** The codes are shown
    first, then the holder gets an ``mfa_enabled`` notice, best effort, after the audit row. A
    failure after the commit is reported as what it is: the seed WAS replaced, exit 3. An error
    from the swap itself is read back first, because on a server backend it can follow the COMMIT;
    the ADR's table gives the three outcomes.
    """
    import asyncio
    import getpass
    import time as _time

    from messagefoundry.auth import totp
    from messagefoundry.auth.notifications import MFA_ENABLED, SecurityEvent
    from messagefoundry.auth.passwords import hash_password
    from messagefoundry.auth.permissions import Role
    from messagefoundry.auth.tokens import hash_token
    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.credential import constant_time_equal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        open_store,
        store_driver_errors,
    )
    from messagefoundry.store.crypto import CipherError, StoreKeylessError
    from messagefoundry.store.row_seal import RowSealError
    from messagefoundry.store.store import AuditAppend

    settings = _host_gated_store_settings(args)
    if isinstance(settings, int):
        return settings
    posture = _command_hop_posture(settings)
    wanted = args.username.strip()
    # Could not start, so exit 2: as admin-unlock exits on the first four, and provision-admin on
    # a store key that cannot be resolved (BACKLOG #2081). Each is raised before this command's
    # own write; at least a keyless-chain refusal follows a full open (BACKLOG #5067).
    could_not_start: tuple[type[Exception], ...] = (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _UnauditableWrite,
        _StoreOpenRefused,  # the OPEN only: a refused hop (#2532), a key, a short schema (#1720)
        *_key_unresolved(),
    )
    open_refusals: tuple[type[Exception], ...] = (
        StoreKeylessError,
        CipherError,
        sqlite3.DatabaseError,
        *could_not_start,
    )
    # A refused write on every backend (BACKLOG #1983), as admin-set-notify-email names them, and a
    # record that fails its seal, which the write helper refuses (BACKLOG #3510).
    store_errors: tuple[type[Exception], ...] = (
        RuntimeError,
        OSError,
        RowSealError,
        *store_driver_errors(),
    )

    # Set once check()'s open has returned, so open_refused can tell a refusal from a store
    # that had opened, and may have written, at least once (BACKLOG #5067).
    store_returned = False

    def open_refused(exc: Exception, *, hint: str = "", after_check: bool = False) -> int:
        """The exit for a refusal raised while a store was opened or checked, before this
        command's own writes.
        ``hint`` follows the message once the key has been shown. The texts of the first two
        families are the engine's own and name settings, files, tables or key ids, never a value.
        Each goes through ``codec_safe_str``: a key source's codec error quotes a byte of what it
        decoded (BACKLOG #2532). A short server schema, a key or cipher refusal and a keyless-chain
        refusal say what the open may have changed before them (BACKLOG #5067). So does any refusal
        raised once an open returned (``store_returned``), never "nothing was written".
        ``after_check`` says the refusal came from the swap's open or a read after it, so check()'s
        open had returned before it: the sentence that says what an open may have changed names
        which open, the earlier one or the replacement's own, since "the open" would read as the
        one just refused (:func:`_two_opens_left_behind`, PR 3162 hold 3). A refusal the class
        says nothing about names the earlier open alone: it may have come before the
        replacement's open touched the database."""
        keyed = _open_is_keyed(settings)
        if after_check:
            left = _two_opens_left_behind(
                exc,
                settings.store,
                keyed=keyed,
                earlier_open=(
                    "this command's earlier open, which checked the account before the key was "
                    "shown,"
                ),
                this_open="the replacement's own open",
            )
        elif store_returned:
            left = _opened_left_behind(exc, settings.store, keyed=keyed)
        else:
            left = _open_refusal_left_behind(exc, settings.store) or "Nothing was written"
        if isinstance(exc, could_not_start):
            _emit_error(f"{_sentence(codec_safe_str(exc))} {left}.{hint}", as_json=args.json)
            return 2
        if isinstance(exc, (StoreKeylessError, CipherError)):
            return _emit_error(f"{_sentence(codec_safe_str(exc))} {left}.{hint}", as_json=args.json)
        if isinstance(exc, sqlite3.DatabaseError) and not hint and not store_returned:
            return _emit_store_open_error(exc, settings.store.path, as_json=args.json)  # #1670
        # The store had already opened once, so this is no "cannot open". The class only: a
        # driver's message can quote a stored value (ASVS 16.5.4).
        _emit_error(
            f"the store failed before the replacement ({type(exc).__name__}). {left}.{hint}",
            as_json=args.json,
        )
        return 2

    async def opened() -> Store:
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        # Could not start, exit 2, for a hop refusal (#2532) or a short server schema (#1720) the
        # OPEN raised; `store withdraw-transit-bound` scopes its hop refusal to the open the same
        # way. A hop refusal raised after the open would not be reported as a store that did not
        # open. None is known: the Transit
        # cipher raises its failures as CipherError, which `open_refused` reports as a refusal,
        # exit 1. A key the open cannot resolve arrives wrapped too, and `could_not_start` prints
        # it with the same text it printed unwrapped.
        return await _open_store_or_refuse(
            open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        )

    async def refusal_for(store: Store, user: UserRecord) -> str | None:
        """Why this account's seed cannot be replaced here, or ``None``. Asked twice: before the
        key is shown, and again inside the write's open, so a change during the prompt is caught.
        A role, disabled or peer change in the moment between the second ask and the UPDATE is
        not; the engine-stopped rule covers that (ADR 0171 Amendment B, Not addressed)."""
        if Role.ADMINISTRATOR.value not in await store.get_user_role_ids(user.id):
            return (
                f"the account {user.username!r} is not an Administrator; an Administrator resets "
                "another account's authenticator from the web console (Users, Reset MFA)"
            )
        if user.disabled:
            return f"the Administrator {user.username!r} is disabled; nothing was written"
        if not user.totp_enabled:
            return (
                f"the account {user.username!r} has no authenticator app enrolled, so there is no "
                "seed to replace; nothing was written. Enrol one from the web console"
            )
        # The record's own cell, the one seed_pin opens, not a second read (BACKLOG #3778). An
        # empty cell is no seed either: the store passes "" through as a blank value.
        if user.row is None or not user.row.totp_secret:
            return (
                f"the account {user.username!r} has TOTP turned on but no seed stored, a state no "
                "supported path leaves; nothing was written. This command replaces a seed and "
                "never creates one: restore the store from a backup, or have another "
                "Administrator reset this account's MFA from the web console"
            )
        for other in await store.list_users():
            if other.id == user.id:
                continue
            if other.unreadable:
                # BACKLOG #5505: its users fields are invented, but its role rows are read apart.
                # One holding no Administrator role cannot be another Administrator; one that does
                # may be enabled, which cannot be told, so refuse rather than read it as disabled.
                if Role.ADMINISTRATOR.value not in await store.get_user_role_ids(other.id):
                    continue
                return (
                    f"the account {other.id!r} has a record that fails its integrity check, so "
                    "whether it is another enabled Administrator cannot be told; nothing was "
                    "written. Restore that account's row from a backup first"
                )
            if other.disabled:
                continue
            if Role.ADMINISTRATOR.value in await store.get_user_role_ids(other.id):
                return (
                    f"the Administrator {user.username!r} is not the only enabled one, so another "
                    f"Administrator, for example {other.username!r}, resets its authenticator from "
                    "the web console (Users, Reset MFA). This command is for a sole "
                    "Administrator, who has nobody to ask; nothing was written"
                )
        return None

    async def seed_pin(store: Store, user: UserRecord) -> _SeedPin | None:
        """``user``'s :class:`_SeedPin`, from the record that gave the stamp, or ``None`` with no
        seed. ADR 0171's correction of 2026-10-29 says which half pins what. The decrypt runs off
        the event loop, as ``judge_totp``'s does: a Transit open is a blocking HTTP call. A cell
        that does not open raises ``CipherError``, a refusal with nothing written."""
        cell = None if user.row is None else user.row.totp_secret
        if not cell:
            return None
        held = await asyncio.to_thread(store.open_totp_secret, user.id, cell)
        return None if held is None else _SeedPin(cell, hash_token(held))

    async def check() -> _ResetTarget | str:
        """The account to replace, pinned, or why not. Read before any key is shown."""
        nonlocal store_returned
        store = await opened()
        store_returned = True
        try:
            user = await store.get_user_by_username(wanted)
            if user is None:
                return f"no account named {wanted!r}"
            refusal = await refusal_for(store, user)
            if refusal is not None:
                return refusal
            _refuse_an_unauditable_write(store)  # before the key is shown, not after the write
            pin = await seed_pin(store, user)
            if pin is None:
                return (
                    f"the authenticator of {user.username!r} changed while it was read; nothing "
                    "was written. Run the command again"
                )
            return _ResetTarget(user.id, user.username, user.totp_enrolled_at, pin.digest)
        finally:
            # A close that fails warns and never replaces the check's result (vault BACKLOG #5067
            # added item C), as admin-unlock closes.
            await _close_store_quietly(store)

    try:
        checked = run_guarded(check())
    except open_refusals as exc:
        return open_refused(exc)
    if isinstance(checked, str):
        return _emit_error(checked, as_json=args.json)
    target = checked
    username = target.username
    # What check()'s open, which returned, may have changed, for a refusal before the swap's open
    # (BACKLOG #5067).
    after_check_open = _open_steps_left_behind(
        settings.store, keyed=_open_is_keyed(settings), returned=True
    )
    try:
        # Before the key is shown: a shell whose OS user cannot be named fails here, not after the
        # operator has enrolled a seed that would never be stored.
        actor = f"cli:{getpass.getuser()}"
    except OSError as exc:
        # After check()'s open, which may have written (BACKLOG #5067).
        return _emit_error(
            f"cannot name the OS user for the audit row ({exc}). {after_check_open}",
            as_json=args.json,
        )

    # The app lists an entry by this name. The old entry carries the bare username (provision-admin
    # and the web console label it that way), and the time keeps a second run apart from the first.
    # No colon in it: the URI's label uses one to separate the issuer from the account.
    label = f"{username} (replaced {_time.strftime('%Y%m%d-%H%M%S')})"
    # Every refusal after the key was shown says so, or the app keeps an entry for a seed that was
    # never stored, under the name the next run's entry will resemble.
    unused_entry = (
        f" If you added the new {label!r} entry to the app, delete it: its seed was never stored."
    )
    no_terminal = "refusing to replace the authenticator seed without a terminal"
    try:
        secret, code, read_at = _enrol_totp_at_terminal(
            username=username,
            skew_steps=settings.auth.totp_skew_steps,
            heading=(
                f"Enrol a NEW authenticator entry for {username!r} now (ADR 0171). The app lists "
                f"it as {label!r}. The old entry, the one you sign in with today, keeps working "
                "until this command succeeds, then stops; delete it from the app afterwards."
            ),
            no_terminal=no_terminal,
            label=label,
        )
    except _PasswordEntryRefused as exc:
        # The two refusals that fire before the key reaches the console get no hint: there is no
        # entry to delete. Their openings are fixed texts, here and in _enrol_totp_at_terminal.
        before_key = str(exc).startswith((no_terminal, "could not open the console to show"))
        return _emit_error(
            f"{_sentence(exc)} {after_check_open}." + ("" if before_key else unused_entry),
            as_json=args.json,
        )
    # The prompt proved the code but returns no step (provision-admin hands the code to the service,
    # which derives the step the same way). The swap records this step, so the proving code is spent.
    step = totp.verify_totp_step(secret, code, now=read_at, window=settings.auth.totp_skew_steps)
    if step is None:  # reachable only through a stubbed prompt; refused rather than asserted
        return _emit_error(
            f"the authenticator code did not match. {after_check_open}." + unused_entry,
            as_json=args.json,
        )
    plain_codes = totp.generate_recovery_codes(settings.auth.mfa_recovery_code_count)
    code_hashes = [hash_password(c) for c in plain_codes]
    #: Filled the moment the swap is known to have committed. Anything that fails after that is
    #: reported as a seed that WAS replaced, never as a refusal, and the codes are still shown.
    swapped: list[tuple[UserRecord, dict[str, Any]]] = []
    #: Filled when the swap raised and the re-read that would say whether it landed failed too.
    unknown: list[UserRecord] = []

    async def swap_landed(store: Store, user_id: str) -> bool | None:
        """After an error from the swap, did its commit land anyway? On a server backend an
        error can follow the COMMIT, a lost acknowledgment or a failed pool release, so the error
        alone does not say. ``None`` when the re-read fails too, whatever it raised: its one job
        is to tell "landed" from "not landed", and anything else is "unknown"."""
        try:
            return await store.get_totp_secret(user_id) == secret
        except Exception:  # noqa: BLE001 - any failure here means only "unknown"
            return None

    async def run() -> str | None:
        """The swap, its session sweep and its audit row in one transaction, or why not."""
        # check()'s open returned, and may have written, before this one (BACKLOG #5067), so a
        # refusal from here is reported with after_check=True, which names both opens.
        store = await opened()
        try:
            user = await store.get_user_by_username(wanted)
            if user is None or user.id != target.user_id:
                return (
                    f"the account {wanted!r} was removed or replaced while this command ran; "
                    "nothing was written. Run the command again." + unused_entry
                )
            again = await refusal_for(store, user)
            if again is not None:
                return _sentence(again) + unused_entry
            pin = await seed_pin(store, user)
            if pin is None or not constant_time_equal(pin.digest, target.secret_digest):
                return (
                    f"the authenticator of {user.username!r} was removed or enrolled again while "
                    "this command ran, so nothing was replaced; nothing was written. Stop the "
                    "engine and run the command again." + unused_entry
                )
            _refuse_an_unauditable_write(store)
            report: dict[str, Any] = {
                "recovery_codes_issued": len(plain_codes),
                "passkeys_kept": await store.has_webauthn_credentials(user.id),
                "provider": user.auth_provider,
            }
            # Never the seed or a code: the username, the counts and the provider. The session
            # count is known only inside the transaction, so the row records that all were ended.
            detail = json.dumps({"username": user.username, **report, "sessions_ended": "all"})
            try:
                ended = await store.replace_totp_enrolment(
                    user.id,
                    secret=secret,
                    recovery_code_hashes=code_hashes,
                    step=step,
                    expected_enrolled_at=target.enrolled_at,
                    expected_secret_cell=pin.cell,
                    audit=AuditAppend(ADMIN_TOTP_RESET_ACTION, actor=actor, detail=detail),
                )
            except BaseException as exc:  # noqa: BLE001 - read back, then refused or re-raised
                # Any error may follow the commit, Ctrl-C included, so every one is read back.
                # Only a store refusal that the re-read confirms becomes a refusal; anything else
                # is re-raised, after the re-read has said whether the swap landed.
                landed = await swap_landed(store, user.id)
                if landed is False:
                    if not isinstance(exc, store_errors):
                        raise
                    if isinstance(exc, RowSealError):
                        return (
                            _seal_refusal(user.username, "seed replacement")
                            + ". Nothing was written."
                            + unused_entry
                        )
                    # One transaction: the seed, the session sweep and the audit row rolled back
                    # as one, and the re-read confirms the old seed is still there. The class
                    # only: a driver's message can quote a stored value (ASVS 16.5.4).
                    return (
                        f"the store refused the replacement ({type(exc).__name__}). The new seed, "
                        "its audit row and the session sweep are one write, and the account still "
                        "holds its old seed: nothing was written, and the old authenticator entry "
                        "still works. If the engine is running, stop it and run the command again."
                        + unused_entry
                    )
                if landed:
                    swapped.append((user, {**report, "sessions_ended": "unknown"}))
                else:
                    unknown.append(user)
                raise
            if ended is None:
                # The stored cell or the instant moved after the re-read just above: a removal, a
                # re-enrolment, or a store-key rotation re-encrypting the cell (BACKLOG #3778).
                return (
                    f"the authenticator of {user.username!r} changed in the moment before the "
                    "write (removed, enrolled again, or re-encrypted by a store-key rotation), so "
                    "nothing was replaced; nothing was written. Stop the engine and run the "
                    "command again." + unused_entry
                )
            swapped.append((user, {**report, "sessions_ended": ended}))
            return None
        finally:
            await store.close()

    failure: BaseException | None = None
    try:
        refused = run_guarded(run())
    except BaseException as exc:  # noqa: BLE001 - re-raised below unless the swap may have landed
        if not (swapped or unknown):
            # Before the swap, but after the key was shown: nothing written, and the new entry
            # in the app has no seed behind it, so the hint goes with every store failure here.
            if isinstance(exc, Exception) and isinstance(exc, (*open_refusals, *store_errors)):
                return open_refused(exc, hint=unused_entry, after_check=True)
            raise  # nothing written; not a store failure, so the dispatch floor reports it
        # The swap committed, or may have, before this failure: Ctrl-C included, the codes must
        # still reach the operator and the report must say what happened.
        failure, refused = exc, None
    if refused is not None:
        return _emit_error(refused, as_json=args.json)

    if unknown:
        # The error and the failed re-read leave the outcome open. The codes are shown, because a
        # swap that did land has no other copy of them anywhere.
        codes_shown = bool(plain_codes) and _show_recovery_codes_once(
            plain_codes,
            heading="Recovery codes for the NEW entry, shown once. They work only if the "
            "replacement landed, which this command could not confirm.",
            which="the new recovery codes",
            without_them="Run this command again from a console once the store answers.",
        )
        unsure = (
            f"the store reported an error during the replacement for {username!r} "
            f"({type(failure).__name__}). The account could not be re-read, so whether its seed "
            "was replaced is UNKNOWN. Keep both authenticator entries. Sign in with the new one: "
            "if it works the replacement landed, and if it does not the old one still works."
        )
        if args.json:
            _print_json(
                {
                    "error": unsure,
                    "code": "replacement_unknown",
                    "replaced": None,
                    "username": username,
                    "recovery_codes_shown": codes_shown,
                },
                compact=True,
            )
        else:
            print(f"error: {unsure}", file=sys.stderr)
        return 3

    user, report = swapped[0]
    codes_shown = bool(plain_codes) and _show_recovery_codes_once(
        plain_codes,
        heading="New recovery codes, shown once; the old ones no longer work.",
        which="the new recovery codes",
        without_them="The new authenticator entry works; run this command again from a console "
        "to get codes you can keep.",
    )

    async def notice() -> str:
        """Best effort, after the audit row: tell the holder a new authenticator was enrolled."""
        if not settings.auth.notify_security_events:
            return "notices_off"  # a documented choice, so no warning
        address = (user.notify_email or "").strip()
        if not address:
            return "no_address"
        # BACKLOG #5634: a send that fails is recorded as undelivered. run()'s store is closed by
        # now, and a row written to it would fail and be swallowed, so the sink opens the store
        # again for that one write. A notice that is sent opens nothing.
        notifier = _offline_security_notifier(
            settings, posture, audit=_ReopeningNoticeAudit(opened)
        )
        if notifier is None:
            return "no_channel"
        notifier.start()
        try:
            queued = await notifier.notify(
                SecurityEvent(event_type=MFA_ENABLED, username=user.username, email=address)
            )
        finally:
            await notifier.aclose()
        # What the notifier said it took (vault BACKLOG #3120), never a forecast.
        return "dispatched" if queued else "no_channel"

    try:
        report["holder_notice"] = run_guarded(notice())
    except BaseException as exc:  # noqa: BLE001 - best effort, after the commit; the swap stands
        # Ctrl-C on a slow relay included: the report below must still say the seed was replaced.
        # The class only, as AuthService._notify_security logs it: the text could name the address.
        print(
            f"WARNING: the security notice could not be queued ({type(exc).__name__}).",
            file=sys.stderr,
        )
        report["holder_notice"] = "no_channel"
    report["recovery_codes_shown"] = codes_shown
    # Diagnostics, so stderr in both modes (BACKLOG #1673): the --json body carries the same facts.
    if report["passkeys_kept"]:
        print(
            "WARNING: the account's passkeys were kept and still sign in. If a device holding one "
            "may be compromised too, remove that passkey from the web console.",
            file=sys.stderr,
        )
    if report["holder_notice"] == "no_channel":
        print(
            "WARNING: no security notice was sent to the account's notification address: no "
            "[alerts] relay is configured, or a WARNING above says why.",
            file=sys.stderr,
        )
    elif report["holder_notice"] == "no_address":
        print(
            "WARNING: the account has no notification address, so no security notice was sent.",
            file=sys.stderr,
        )
    if failure is not None:
        # EXIT 3, NOT 1: 1 is a refusal that wrote nothing, and a script reading only the code
        # must not take a replaced seed for one. 2 stays "could not start".
        message = (
            f"the authenticator seed of {username!r} WAS replaced, with its audit row, and its "
            f"sessions were ended, but the command then failed ({type(failure).__name__}). The "
            "new authenticator entry works and the old one does not; "
            + (
                "the new recovery codes were shown on the console"
                if codes_shown
                else "run the command again from a console to get recovery codes"
            )
        )
        if args.json:
            _print_json(
                {
                    "error": message,
                    "code": "replaced_then_failed",
                    "replaced": True,
                    "username": username,
                    **report,
                },
                compact=True,
            )
        else:
            print(f"error: {message}", file=sys.stderr)
        return 3
    if args.json:
        _print_json(
            {
                "ok": True,
                "username": username,
                **report,
                # Stated, so a script reading only this body knows where the secrets went.
                "secrets_in_output": False,
                "secrets_shown_on": "console device only (the new key, its URI and the codes)",
            },
            compact=True,
        )
        return 0
    _safe_print(
        f"OK: replaced the authenticator seed and the recovery codes of {username!r}; ended "
        f"{report['sessions_ended']} session(s). The old authenticator entry and the old recovery "
        "codes no longer work."
    )
    return 0


def _refuse_a_store_that_is_not_an_audit_log(
    *, is_sqlite: bool, path: str, refusal: str, as_json: bool
) -> int | None:
    """Exit code 2 when a SQLite ``--db`` cannot be a real audit log, else ``None`` (BACKLOG #1669).

    Two ways it cannot be one, and the second is the one that used to pass: the file is ABSENT (a
    typo'd path, which ``open_store`` created before #1780 and now refuses by default), or the file
    EXISTS but carries no ``audit_log`` table. A zero-byte file is the second case -- it is a valid,
    empty SQLite database, so every existence check says yes (the #1780 seam refusal included), and
    ``open_store`` then runs the schema migration INTO the file that was supposed to be the evidence
    and reports a clean chain of nothing.

    The probe opens a ``mode=ro`` URI on stdlib ``sqlite3``, which is load-bearing twice over: a
    read-only handle can neither create the file nor migrate it, so the check cannot write to the
    evidence it is checking, and it never reaches the engine's own store layer at all. Only SQLite
    is probed; a server backend's connection string is not a file and cannot be conjured by opening
    it. ``audit_log`` is the table the three callers actually read, so its absence is the exact
    question, not a proxy for it.

    This probe runs BEFORE the ``sqlite3.DatabaseError`` catch each caller inherits from #1670, and
    the two answer different questions -- "this is a database but not an audit log" here, "this is
    not a database at all" there -- so both stay. Where they overlap, on a path SQLite cannot read,
    the probe reaches it first and hands it to ``_emit_store_open_error`` so the operator sees one
    line for one condition, whichever guard happened to catch it.
    """
    import contextlib

    # `sqlite3` and `Path` are module-level (see the header imports) -- re-importing them here would
    # shadow the same objects for no gain.
    if not is_sqlite:
        return None

    def refuse(message: str) -> int:
        # `_emit_error` for the stream and the shape, so all three of this guard's refusals honour
        # `as_json` -- the unreadable-file one below already did through #1670's reporter; these
        # two printed text to stderr whatever it said (BACKLOG #1922). Its exit 1 is overridden:
        # 1 here would read as a BROKEN CHAIN, and this is "could not start", which is 2 (see
        # `_emit_store_open_error`).
        _emit_error(f"{message} — {refusal} (check --db / [store].path)", as_json=as_json)
        return 2

    if not Path(path).exists():
        return refuse(f"no audit database at {path}")

    try:
        # `as_uri()` percent-encodes, which SQLite decodes back -- a bare f-string would misread a
        # Windows path holding `?`, `#` or `%`. `resolve()` is safe here: the file exists.
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True)) as db:
            found = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_log'"
            ).fetchone()
    except sqlite3.DatabaseError as exc:
        # `OperationalError` subclasses this, so an unreadable path lands here too. #1670 owns the
        # general case of a non-database at `--db`; refusing it before the store opens is a side
        # effect of probing first, not this item's fix -- so it reports in #1670's words and with
        # #1670's exit code rather than minting a second message for one condition.
        return _emit_store_open_error(exc, path, as_json=as_json)

    if found is None:
        return refuse(f"{path} is a SQLite database with no audit_log table")
    return None


def _audit_verify(args: argparse.Namespace) -> int:
    from messagefoundry.config.settings import StoreBackend, keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        audit_chain_read_errors,
        is_store_shape_error,
        open_store,
    )
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.keyprovider import KeyProviderError
    from messagefoundry.store.store import AUDIT_CHAIN_READ_NOTE, AuditVerdict

    # Resolve the anchor FIRST: it is a pure argv/file error, so it should not depend on a config load
    # succeeding, and refusing it early keeps a typo from costing a store open.
    resolved = _resolve_expected_anchor(args)
    if isinstance(resolved, int):
        return resolved
    expected_anchor = resolved
    # vault BACKLOG #2612. An argv/file error, like the anchor's, so it is refused before the open too.
    expected_rows = _resolve_expected_rows(args)
    if isinstance(expected_rows, int):
        return expected_rows

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        # Through `_load_service_settings`, as `audit-anchor` loads them (vault BACKLOG #3054). It
        # RENDERS a `ValidationError` rather than stringifying it, whose `input_value=` would echo a
        # configured secret, and its catch covers the `OSError` of a directory named as the file,
        # which reached the dispatch floor and exited 1 before #2725. Exit 2: could not start.
        _emit_error(detail or "could not load the service settings", as_json=False)
        return 2
    from messagefoundry.config.anchor import anchor_settings_store_path

    # Before the refusal below tests the path, so it tests the store serve opens (BACKLOG #5926).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    # A SQLite store was once CREATED (or schema-migrated) on open: a compliance job pointed at a
    # typo'd path, or at the zero-byte file a touch/failed copy leaves behind, got a fresh empty DB
    # and reported "OK: verified 0 audit row(s)" forever (M-31, #1669). The read-only open below
    # (#1780) now does neither, but it would still read a zero-byte file as a database with an
    # unreadable log, so this names "no audit_log table" as the question it is.
    refused = _refuse_a_store_that_is_not_an_audit_log(
        is_sqlite=settings.store.backend == StoreBackend.SQLITE,
        path=settings.store.path,
        refusal="refusing to create one and report a false 'verified 0 rows'",
        as_json=False,  # audit-verify has no --json
    )
    if refused is not None:
        return refused
    posture = _command_hop_posture(settings)
    # Decides exit 4 against exit 1, and exit 5 against exit 0 for a keyless walk (#3054), below.
    # The open computes the same verdict inline, because the #1916 source guard reads that call's
    # argument, so the two cannot be one expression.
    keyless_refusal = keyless_opt_out_refusal(settings.store, settings.security)
    # Raised by the walk, after the open, at least: a Transit HMAC that failed for a row, a key
    # provider that failed part way, a connection lost part way, or a row the driver cannot read
    # (text that is not UTF-8, vault BACKLOG #3054 item 10). Its own tuple, not `_key_unresolved()`,
    # whose classes are raised before a row is read. Exit 1 below, with a FAIL line: rows were read.
    walk_errors: tuple[type[Exception], ...] = (
        CipherError,
        KeyProviderError,
        *audit_chain_read_errors(),
    )

    def stopped(exc: Exception) -> _AuditWalkStopped:
        """The class of ``exc`` and of its cause, never its text (vault BACKLOG #3054, item 8)."""
        cause = exc.__cause__
        return _AuditWalkStopped(
            type(exc).__name__ + (f" from {type(cause).__name__}" if cause else "")
        )

    async def run() -> AuditVerdict:
        # Read-only (BACKLOG #1780, #2101): the evidence is neither migrated nor refused for a schema
        # this build does not match, so a store an incompatible version wrote can still be verified.
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        try:
            store = await _open_store_or_refuse(
                _genesis_refusal_as_broken_chain(
                    open_store(
                        settings.store,
                        read_only=True,
                        posture=posture,
                        keyless_chain_refusal=keyless_opt_out_refusal(
                            settings.store, settings.security
                        ),
                    )
                )
            )
        except CipherError as exc:
            # The open MACs the genesis row under Transit, so a row's content reaches this too.
            raise stopped(exc) from exc
        except walk_errors as exc:
            # Split by WHERE the error arose, not by its class (vault BACKLOG #3054, item 10). The
            # store tags an error raised while it read the chain's rows, an outage part way
            # included. That gets the walk's FAIL line and exit 1. Any other such error at the open
            # is "could not start", exit 2. That covers at least a refused connection (asyncpg's
            # OSError), a failed login (pyodbc's InterfaceError), and a missing table, column or
            # grant. A key that does not resolve before a row is read is exit 2 by the wrapper.
            if AUDIT_CHAIN_READ_NOTE in getattr(exc, "__notes__", ()):
                raise stopped(exc) from exc
            raise _StoreUnreachable() from exc
        try:
            # The verdict carries the walk's own row count, which decides the empty-log exit
            # below: no second query, which could fail after a clean walk or see other rows.
            # Every expected row rides this ONE walk (vault BACKLOG #2612), never a walk per row.
            return await store.verify_audit_chain(
                expected_anchor=expected_anchor, expected_rows=expected_rows
            )
        except walk_errors as exc:
            if is_store_shape_error(exc):
                # A table, column or grant gone since the open: still not a row's evidence.
                raise _StoreUnreachable() from exc
            raise stopped(exc) from exc
        finally:
            await _close_store_quietly(store)

    try:
        verdict = run_guarded(run())
    except _AuditGenesisRefused as exc:
        # EXIT 1 WITH A FAIL LINE (vault BACKLOG #3411 added item 20), where it was 2. The text is
        # the engine's own refusal, which names no row's content and no key. The open stopped at
        # row 1, so the line says nothing after it was checked.
        print(
            f"FAIL: audit chain broken at its first row, which the host key provider's store id "
            f"pin refused ({exc}). The rest of the chain, and any expected anchor or rows, were "
            "not checked"
        )
        return 1
    # #1916; #1780: a server database with no store; #2725: no key; #2532: a store hop the posture
    # refuses; #5000: the hop's own TLS settings the open refuses (`StoreTlsRefused` lists them).
    # Could not start, never the broken chain's 1.
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _StoreOpenRefused,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except _AuditWalkStopped as exc:
        # EXIT 1 WITH A FAIL LINE (vault BACKLOG #3054, item 8). It reached the dispatch floor and
        # exited 1 with no line, so a job would see a broken chain's code with nothing to read. NOT a
        # softer code of its own: under Transit each row goes to the provider for its MAC, so a
        # planted row the provider refuses for its content, such as one too large for one request,
        # stops the walk, and a code that reads as "not checked" would let that row hide every
        # break the rest of the walk would have found. (A planted key VERSION does not stop the
        # walk; it is a reported break, BACKLOG #2337.) The line names
        # the error's class and its cause's class only, never its text. The walk reports a break only
        # once it finishes, so a break it had already met is lost too, and the line says so.
        print(
            f"FAIL: the audit chain check stopped part way on a store key, key-provider or "
            f"database error ({exc}). The rest of the chain was not checked, and a break found "
            "before it is not reported. Treat the chain as broken until a run that finishes says "
            "otherwise: an outage causes this, and so can a row the provider or driver refuses"
        )
        return 1
    except _StoreUnreachable as exc:  # #1670: a path that is not a database, or no server
        # The #1669 probe above already refuses a non-database at a SQLite `--db`, but it probes
        # ONLY SQLite; a server backend's open lands here, so both guards stay live. Only an error
        # the open raised outside its read of the chain's rows: see the split in `run`.
        return _emit_store_open_error(
            cast(Exception, exc.__cause__), _store_label(settings.store), as_json=False
        )
    ok, message = verdict
    if verdict.key_unavailable:
        if keyless_refusal is not None:
            # EXIT 4, NOT 1 (vault BACKLOG #2725). The chain is keyed, and this shell holds no key
            # while its settings do not run the store keyless, so it is a shell missing the key. No
            # row MAC was checked, and 1 would tell a job that reads only the code the chain is
            # broken. The flag decides, never the message, and only a process with no key sets it.
            print("NOT CHECKED: " + (message or ""))
            return 4
        # Under the audited keyless opt-out the store may run with no key, and then a chain whose
        # first row names one is the anomaly. Reading it as "not checked" would let a forged genesis
        # row turn every other edit into a 4, so it stays a broken chain. The cost: a store keyed
        # under the opt-out, verified from a shell missing its key, also exits 1, and the line says
        # that is the other explanation.
        message = (
            "audit chain broken: its first row names a store key, this shell holds no key, and its "
            "settings allow the store to run keyless (the audited opt-out), where a chain never "
            "names one. Either the chain was altered, or this shell lacks the key the store runs "
            "with"
        )
    if not ok:
        print("FAIL: " + (message or ""))
        return 1
    if verdict.keyless_walk and keyless_refusal is not None:
        # EXIT 5, NOT 0 (vault BACKLOG #3054). A clean walk by a shell that holds no key, whose
        # settings require one. They say verification is keyed, and this was a plain SHA-256 walk
        # anyone who can write the log can recompute, so it was not checked to their standard. A job
        # reading only the code never sees the WARNING, so 0 would hide that. NOT 4 EITHER: this is
        # the one setup where a rewritten first row turns later tampering from 1 into 4 (#2725). With
        # 5 as its steady state, that rewrite shows as a move from 5 to 4. Neither the exit nor the
        # text reads the row count, which only decides the empty-log exit,
        # and an empty log (no first row naming a key) is keyless-shaped too. Content-free.
        print(
            f"NOT CHECKED: this shell holds no store key and its settings require one, so the audit "
            f"chain was not checked against a key ({message}, as plain SHA-256)"
        )
        # "No first row naming a key" rather than "its first row names no key": the open refuses an
        # empty log here (#1916, exit 2), but one emptied after the open has no first row (#3054).
        # A MATCHED anchor rules a rewrite out only SINCE the anchor was taken: rewriting a keyed
        # chain as plain SHA-256 changes every row hash, the head included. `audit-anchor` verifies
        # nothing, so an anchor taken after a rewrite matches it, and the cause stays named, scoped
        # to before the anchor (vault BACKLOG #3110, item 2).
        # Matched expected rows rule a rewrite out the same way, for the rows they witness: the tee
        # captured each pair as the row was written (vault BACKLOG #2612).
        rewrite = (
            "Or the chain was rewritten as keyless before the expected anchor was taken: it "
            "matched, which rules out a rewrite since then and no earlier one."
            if expected_anchor is not None
            else "Or the chain was rewritten as keyless before the expected rows were captured: "
            "they matched, which rules out a rewrite since the earliest was captured and no "
            "earlier one."
            if expected_rows
            else "Or the chain was rewritten as keyless, which a keyless check cannot see."
        )
        print(
            "WARNING: the audit chain is keyless (it has no first row naming a key, and it was "
            "checked as plain SHA-256), but this shell's settings require a store key. Causes "
            "include at least: the store runs keyless under other settings, or the key is missing "
            f"here. {rewrite} Run this check with the settings and key the engine runs with; if "
            "the engine holds a key, that run decides it.",
            file=sys.stderr,
        )
        return 5
    print("OK: " + (message or ""))
    if verdict.rows > 0:  # -1, a verdict that does not say, takes the empty-log branch
        return 0

    # An empty log on a real audit database is legitimate, and at a glance indistinguishable from
    # having verified the wrong database (M-31). An operator who says so gets exit 0 -- either with
    # --allow-empty, or by passing an expected anchor, which on a chain that verified clean can only
    # have been `0:` and is therefore already an explicit assertion that the log holds nothing.
    expected_empty = args.allow_empty or expected_anchor is not None
    print(
        "warning: the audit log is empty — confirm this is the intended database."
        + ("" if expected_empty else " Exiting 3; pass --allow-empty if that is expected."),
        file=sys.stderr,
    )
    # EXIT 3, NOT 1. This command already spends 1 on a BROKEN CHAIN and 2 on "could not start", so
    # a compliance job keying on the exit code would otherwise read an empty log as detected tamper
    # or as its own misconfiguration. 3 says "ran, and found nothing to verify" (#1669).
    return 0 if expected_empty else 3


def _audit_anchor(args: argparse.Namespace) -> int:
    """Print ``COUNT:HEAD`` — the audit log's external anchor, to be held OUT-OF-BAND.

    The hash chain links each row to its predecessor, so deleting the NEWEST rows leaves a shorter
    chain that still verifies: ``audit-verify`` alone reports OK on a truncated log. Comparing against
    an anchor recorded elsewhere is what makes that visible, and this subcommand is how an operator
    gets one. The anchor is a row count plus a digest — no PHI, no secret — so it is safe to store in
    a ticket, an object store, or a compliance job's own database.
    """
    from messagefoundry.config.settings import StoreBackend, keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        audit_chain_read_errors,
        open_store,
    )

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        # Through `_emit_error` like every other refusal here, so a --json caller gets its JSON object
        # on stdout rather than an empty stdout and a text line on stderr (BACKLOG #2094). Loaded by
        # `_load_service_settings`, whose docstring says why: its catch includes `OSError` (a
        # directory named as the file), and it RENDERS a `ValidationError` rather than stringifying
        # its `input_value=`, which would put a configured secret into this command's stdout -- the
        # output its own docstring calls safe to keep in a ticket. Exit 2, not `_emit_error`'s 1:
        # the command could not start, and 1 is a broken chain's code in the audit family.
        _emit_error(detail or "could not load the service settings", as_json=args.json)
        return 2
    from messagefoundry.config.anchor import anchor_settings_store_path

    # Before the refusal below tests the path, so it tests the store serve opens (BACKLOG #5927).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    # The SAME guard as _audit_verify, and it matters MORE here: before the read-only open (#1780) a
    # typo'd path or a zero-byte file minted a fresh empty DB and printed `0:` — an anchor OF
    # NOTHING, which a later verify against the wrong database would happily confirm.
    # Unlike the verify twin this keeps exit 0 on a REAL store whose log is legitimately empty:
    # anchoring a fresh instance as `0:` is a supported workflow (#328), not a defect to refuse. On a
    # store with no key it needs the audited at-rest opt-out, as every command does (#1916).
    refused = _refuse_a_store_that_is_not_an_audit_log(
        is_sqlite=settings.store.backend == StoreBackend.SQLITE,
        path=settings.store.path,
        refusal="refusing to create one and print an anchor of an empty log",
        # Only this one of the three callers has --json, and #1670 routes its store-open error there.
        as_json=args.json,
    )
    if refused is not None:
        return refused
    posture = _command_hop_posture(settings)

    async def run() -> tuple[int, str]:
        # Read-only, as audit-verify opens it (BACKLOG #1780, #2101).
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        store = await _open_store_or_refuse(
            open_store(
                settings.store,
                read_only=True,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        )
        try:
            return await store.audit_anchor()
        finally:
            await _close_store_quietly(store)

    try:
        count, head = run_guarded(run())
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _StoreOpenRefused,
    ) as exc:  # #1916, #1780, #2725, #2532, as audit-verify
        _emit_error(str(exc), as_json=args.json)
        return 2
    except audit_chain_read_errors() as exc:  # #1670: not a database; #3054: no server
        # This command has no FAIL verdict, so every driver, connection or row-read error is
        # "could not start", exit 2. It reached the floor's exit 1 on a server backend.
        return _emit_store_open_error(exc, _store_label(settings.store), as_json=args.json)
    anchor = f"{count}:{head}"
    if args.json:
        _print_json({"count": count, "head": head, "anchor": anchor}, compact=True)
    else:
        print(anchor)
    if count == 0:
        # Same reasoning as the verify twin: an empty log on a real DB is legitimate, and at a glance
        # indistinguishable from having anchored the wrong database (M-31).
        print(
            "warning: the audit log is empty — confirm this is the intended database.",
            file=sys.stderr,
        )
    return 0


class _OfflineProbe(NamedTuple):
    """What :func:`_sqlite_store_held_elsewhere` found. ``unchecked`` names why it could not answer."""

    held: bool = False
    unchecked: str | None = None
    #: A readable SQLite file with no ``audit_log`` table, a zero-byte file included: opening it
    #: would build and key a new store in it rather than rotate one.
    not_a_store: bool = False


def _sqlite_store_held_elsewhere(path: str) -> _OfflineProbe:
    """Whether another connection has the SQLite store at ``path`` open (BACKLOG #1915).

    It reads the lock SQLite already keeps. In WAL mode a connection holds a SHARED lock on the
    database file from its first read until it closes, so a serving engine holds one for as long as
    it runs. A connection in EXCLUSIVE locking mode needs an EXCLUSIVE lock to read, and with
    ``timeout=0`` it fails at once with SQLITE_BUSY while any other is open. That holds only in WAL
    mode: in a rollback journal an idle connection holds no lock, so a store the open could not put
    in WAL is reported unchecked, not free.

    Opened ``mode=rw``, so it never creates a missing file. The URI has no authority part and carries
    the path percent-encoded, so a UNC or mapped-drive path reaches the file the store opens, which
    ``Path.as_uri()`` does not. A file SQLite cannot read as a database is left to the store open that
    follows, which reports it."""
    import urllib.parse

    uri = "file:" + urllib.parse.quote(path, safe="/\\:") + "?mode=rw"
    try:
        probe = sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)
    except sqlite3.Error as exc:
        return _OfflineProbe(unchecked=f"the probe could not open it ({exc})")
    try:
        probe.execute("PRAGMA locking_mode=EXCLUSIVE")
        found = probe.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_log'"
        ).fetchone()
        mode = str(probe.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    except sqlite3.Error as exc:
        # The low byte is the primary code, so an extended BUSY code counts as held too. A Python-side
        # error carries no code at all.
        code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
        if code == sqlite3.SQLITE_BUSY:
            return _OfflineProbe(held=True)
        if code == sqlite3.SQLITE_NOTADB:
            return _OfflineProbe()  # the store open reports it, and nothing is rotated
        return _OfflineProbe(unchecked=f"the probe could not read it ({exc})")
    finally:
        probe.close()
    if found is None:
        return _OfflineProbe(not_a_store=True)
    if mode != "wal":
        return _OfflineProbe(
            unchecked=f"it is in journal mode {mode!r}, where an idle engine holds no lock"
        )
    return _OfflineProbe()


def _shown_path(path: str) -> str:
    """``path`` made absolute for a message, or as configured when the working directory a relative
    path resolves against cannot be read, so printing a path never raises (BACKLOG #4940)."""
    try:
        return str(Path(path).absolute())
    except OSError:
        return path


class _UploadsRootLost(Exception):
    """``rotate-key``'s uploads pass could not list a root that passed :func:`_uploads_root_refusal`
    (BACKLOG #4940). Raised before the audit roll, so the run stops short of it."""


class _StrayDirectoryMapSeals(Exception):
    """``rotate-key``'s open found ``authority_set_seal`` rows under names no re-seal pass reaches,
    with a seal that is not under the active key (vault BACKLOG #5635, owner ruling 2026-11-28).
    Raised from the open's ``before_first_write`` hook, so before the rotation record opens."""

    def __init__(self, names: list[object]) -> None:
        super().__init__(len(names))
        self.names = names


class _SealsAppeared(Exception):
    """``rotate-key`` read more user, role, open approval or directory-map seals under another key
    than its re-seal passes refused (vault BACKLOG #5635, :attr:`ResealOutcome.appeared`), after
    the store pass or right before the audit roll. Raised before the roll, so the run stops short
    of it, as for :class:`_UploadsRootLost`."""

    def __init__(self, outcome: ResealOutcome) -> None:
        super().__init__(outcome.appeared)
        self.outcome = outcome


def _uploads_root_refusal(uploads_dir: str) -> str | None:
    """Why ``rotate-key`` refuses the configured uploads directory, or ``None`` (BACKLOG #4940).
    Checked before anything is written, so a refusal costs nothing, the audit roll included. Why a
    directory it cannot list is not zero uploads is on :attr:`ResealResult.root_missing`, which is
    the backstop for one that goes away after this check."""
    import os

    if "\0" in uploads_dir:
        # No filesystem call accepts one: it raises ValueError, not OSError.
        return (
            f"the uploads directory {uploads_dir!r} ([store].uploads_dir) contains a NUL "
            "character, which no path can hold, so rotate-key changed nothing. Correct "
            "uploads_dir and re-run."
        )
    try:
        # Resolving a relative path reads the working directory, which can itself be gone.
        root = Path(uploads_dir).absolute()
    except OSError as exc:
        cause = exc.strerror or type(exc).__name__
        return (
            f"the uploads directory {uploads_dir} ([store].uploads_dir) is relative, and the "
            f"directory this command runs in cannot be read ({cause}), "
            "so rotate-key changed nothing. Make uploads_dir absolute, or run from the directory "
            "serve uses, and re-run."
        )
    where = f"the uploads directory {root} ([store].uploads_dir)"
    try:
        with os.scandir(root):
            return None
    except (FileNotFoundError, NotADirectoryError):
        return (
            f"{where} does not exist or is not a directory, so rotate-key changed nothing. The "
            "causes include at least a volume that is not mounted, a path that is wrong or is "
            "relative (it is read from the directory this command runs in) and, since the "
            "directory is created on the first upload, a site that has never stored one. Create "
            "it, empty and readable only by the account the engine runs as, only in that last "
            "case: the engine does not tighten a directory that is already there, and anywhere "
            "else an empty directory hides the uploads this run must re-seal. Fix the cause and "
            "re-run."
        )
    except OSError as exc:
        # Not only a missing right: Windows raises PermissionError for a volume that is not ready
        # (ERROR_NOT_READY), and a stale network mount (ESTALE) lands here too, so the message must
        # not name one cause as the only one.
        return (
            f"{where} cannot be listed ({exc.strerror or type(exc).__name__}), so rotate-key "
            "changed nothing. The causes include at least an account that may not list it and a "
            "volume that is offline, not mounted or a stale network mount, whose uploads may "
            "still be under the prior key. Grant the account the right to list it, or bring the "
            "volume back, and re-run."
        )


#: The docs/SECURITY.md section ``rotate-key``'s vault_transit refusal cites, by its bold title.
_TRANSIT_AUDIT_RETIRE_SECTION = "Retiring an old version of the audit key breaks the chain"


def _rotate_key(args: argparse.Namespace) -> int:
    """Re-encrypt every cipher-covered value under the active key (WP-5 key rotation, ASVS 11.2.2).

    Run **offline** (engine stopped): set ``MEFOR_STORE_ENCRYPTION_KEY`` to the NEW active key and keep
    the prior key(s) in ``MEFOR_STORE_ENCRYPTION_KEYS_RETIRED`` so existing rows can be decrypted, then
    rotate. After it finishes the retired key can be removed. The store pass re-seals the
    secret-rotation fingerprint cells too, so no engine start needs the retired key to read them
    (BACKLOG #3472, ADR 0213). Under ``[store].cipher_provider = "vault_transit"`` it refuses right
    after the settings load, before it resolves or unwraps a key, dials Vault or opens the store,
    since no run there can finish (BACKLOG #2109).

    **Offline is checked on SQLite, once, before the store opens (BACKLOG #1915).** The command refuses
    a store another connection holds, which is how a serving engine holds it; see
    :func:`_sqlite_store_held_elsewhere`. At least these gaps remain. An engine started AFTER that
    check is not seen, since the command's own connections hold the same lock from then on; the audit
    roll's head check refuses an audit row that lands inside its read, and nothing refuses a data
    write. A store the probe cannot read, or one not in WAL mode, is not checked, and the command
    prints a note. And on PostgreSQL or SQL Server nothing is checked; the command prints a note
    there too. On any backend, the uploads pass and the engine's pair removals share a lock, so the
    pass does not re-create an upload a running engine removes while it runs; that upload is a skip
    (BACKLOG #3181 item 5). ``uploads._pair_lock`` names at least the cases it does not cover.

    **Invocation bound (ASVS 11.3.4).** A ``cipher_meta`` row is keyed on the one-way SHA-256
    fingerprint of the AES key values are sealed under. Since ADR 0196 that is the store's data
    sub-key, ``HKDF(DEK, info = label || store salt)``, so a NEW DEK derives a new sub-key with no row,
    and its persisted AES-GCM invocation count starts at zero for free — that IS the reset, and it is
    the only safe one: a "zero the active key's counter" operation would let an operator refresh the
    birthday budget of a key they never actually changed, so none is offered. The old sub-key's row is
    retained, so re-supplying that DEK to this store inherits its accumulated count. Rotation also
    re-seals any value left under an OLDER salt of the active DEK (one a restore carried in) onto the
    store's current sub-key. Rotation is also the single largest encrypt burst in the product — one
    per stored ciphered value — and it runs in THIS process on its own store handle, so those
    invocations are charged to the NEW sub-key: the first block is reserved at open, the reserve is
    topped up after **every committed batch** (so an interrupted rotation still accounts for
    everything it already re-encrypted — it cannot silently under-count the new key), and
    ``store.close()`` settles the remainder exactly. The key-age stamp below stays keyed on the DEK's
    own fingerprint (``active_key_id``, stored scheme-tagged, BACKLOG #3421), never the sub-key (ADR
    0196 AC-7).

    **What the order of the steps guarantees (BACKLOG #3737).** The rotation record opens inside
    the store open, before its first write under the key, on every store (BACKLOG #4936), so before
    either data pass too; the audit range rolls after both, and the stamp and the record's close come
    last, on a run with no skip, an uploads directory both its pre-check and its uploads pass could
    list (BACKLOG #4940; a listable directory that is not the one holding the uploads passes both,
    which docs/PHI.md states) and a good roll. One it cannot list at the start refuses before
    anything is written; one its uploads pass cannot list aborts the run before the roll, which is
    not a skip. A skip does not stop the roll (owner ruling 2026-10-30), so after a roll that succeeds an engine started on the new key alone keeps a chain
    that verifies. A refused roll rolls nothing. A roll that succeeds costs the way back to the prior
    key, which docs/PHI.md states. A re-run then finds the roll a verified no-op, and the stamp and
    the close follow. A run that stops
    short leaves the record open, so no ``serve`` start stamps its key, unless one already did before
    this run: that start's stamp stands and no record opens. On a keyed audit chain a start does not
    stamp a changed key the chain has not rolled to; it opens the record instead (BACKLOG #4942), so
    that exception needs a store with no keyed chain. A roll that refuses for good holds the record
    open for good; the refusal names the way out (BACKLOG #4934, #4935).
    """
    from pathlib import Path

    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import StoreBackend
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.store.base import StoreNotFoundError, open_store, resolve_active_key
    from messagefoundry.store.crypto import CipherError
    from messagefoundry.store.row_seal import RowSealer
    from messagefoundry.store.store import audit_roll_refused_for_good
    from messagefoundry.uploads import ResealResult, UploadStore

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        print(f"error: {detail}", file=sys.stderr)
        return 2
    # Before every check below that tests the path, so each tests the store serve opens (#5927).
    anchor_settings_store_path(settings, cwd=Path.cwd())
    if settings.store.cipher_provider == "vault_transit":
        # BACKLOG #2109. The re-encrypt pass refuses the Transit cipher (BACKLOG #1165), so no run
        # here can finish. Refuse before the key, the Vault hop and the writable open, which a run
        # with a local key reached first, and before the "needs an active key" refusal below,
        # which sends a run without one to set a key the Transit cipher never reads.
        print(
            'error: rotate-key does not run under [store].cipher_provider = "vault_transit". It '
            "re-encrypts only under the in-process aesgcm cipher, and no command moves values "
            "between that cipher and Transit, in either direction, or between two Transit keys "
            "(BACKLOG #2109). To rotate the Transit data key, rotate it in Vault: that makes a "
            "new version of the key named by MEFOR_STORE_TRANSIT_KEY, new values are sealed under "
            "it, and values under an older version still read. Nothing re-seals those older "
            "values, so rotating is safe and retiring a version that still seals a value or MACs "
            "an audit row is not. At least these retire one. Raising the data key's "
            "min_decryption_version above a version stops the values sealed under it from "
            "decrypting. Raising the audit key's min_decryption_version above a version breaks "
            "the audit chain at every row MACed under it; the audit key is the data key unless "
            "MEFOR_STORE_TRANSIT_AUDIT_KEY is set to the name of a different Transit key, and set "
            "empty or to the data key's own name it is still the data key. Trimming a version off "
            "either key does the same to what it sealed or MACed, and the engine cannot undo it; "
            "a restore of a Vault snapshot taken before the trim may bring the version back, "
            "and also returns everything else in Vault, every later key version included, to "
            "that point. "
            "docs/SECURITY.md, under "
            f"'{_TRANSIT_AUDIT_RETIRE_SECTION}', describes the audit chain break and what it "
            "does to the attestation. Nothing was changed.",
            file=sys.stderr,
        )
        return 2

    posture = _command_hop_posture(settings)
    try:
        active_key = resolve_active_key(settings.store, posture=posture)
    except _key_unresolved() + (ValueError,) as exc:
        # KeyProviderError: a non-default [store].key_provider that is unknown, or an external
        # provider that cannot load or resolve — fail closed with a clean exit-2, not a traceback
        # (ADR 0019).
        #
        # ValueError (vault BACKLOG #3247): under key_provider=vault the Vault client build can
        # refuse with a bare one, which reached the dispatch floor and exited 1, an aborted
        # rotation's code. Taken whole, subclasses too, as `build_store_cipher` takes the same
        # refusal when the open below meets it: it comes from the settings or the key provider, and
        # only the key is resolved here, so nothing a store holds can reach this arm.
        #
        # Printed through `codec_safe_str`, not as `{exc}`. A DPAPI key file that unprotects to
        # bytes that are not ASCII raised a UnicodeDecodeError here, whose own text quotes a byte
        # of the key; it is a DpapiError with fixed text since BACKLOG #3471, and this stays the
        # backstop for any other key source's codec error. Every other text is printed whole.
        from messagefoundry.redaction import codec_safe_str

        print(
            f"error: cannot load the active key for rotation: {codec_safe_str(exc)}",
            file=sys.stderr,
        )
        return 2
    if not active_key:
        print(
            "error: rotate-key needs an active key — set MEFOR_STORE_ENCRYPTION_KEY (or "
            "[store].encryption_key_file) to the new active key, with any prior key in "
            "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED; none is configured",
            file=sys.stderr,
        )
        return 2
    if settings.store.backend == StoreBackend.SQLITE:
        if not Path(settings.store.path).exists():
            print(
                f"error: no store at {settings.store.path} (check --db / [store].path)",
                file=sys.stderr,
            )
            return 2
        probe = _sqlite_store_held_elsewhere(settings.store.path)
        if probe.held:
            print(
                f"error: the store at {settings.store.path} is open in another process -- a running "
                "engine, or another command. rotate-key runs offline: stop the engine and anything "
                "else using the store, then re-run. Nothing was changed.",
                file=sys.stderr,
            )
            return 2
        if probe.not_a_store:
            print(
                f"error: {settings.store.path} is a SQLite database with no audit_log table, so it is "
                "not a MessageFoundry store; refusing to build and key a new one in it "
                "(check --db / [store].path)",
                file=sys.stderr,
            )
            return 2
        unchecked = probe.unchecked
    else:
        unchecked = f"it is a {settings.store.backend.value} store"
    uploads_shown = ""  # the uploads directory as checked, resolved once for every message
    if settings.store.uploads_dir:
        refusal = _uploads_root_refusal(settings.store.uploads_dir)
        if refusal is not None:
            print(f"error: {refusal}", file=sys.stderr)
            return 2
        uploads_shown = _shown_path(settings.store.uploads_dir)
        if not Path(settings.store.uploads_dir).is_absolute():
            # An empty directory of the same name where this command runs passes the check, and
            # serve, under NSSM, reads the path from its own AppDirectory.
            print(
                f"note: [store].uploads_dir is relative, so it was read here as "
                f"{uploads_shown}. Confirm that is the directory "
                "serve uses: an empty one elsewhere reads as no uploads.",
                file=sys.stderr,
            )
    if unchecked is not None:
        print(
            f"note: rotate-key could not check for a running engine: {unchecked}. Confirm every "
            "engine using this store is stopped: a live engine keeps writing under the old key.",
            file=sys.stderr,
        )

    async def run() -> tuple[int, ResealResult, tuple[bool, str], bool, ResealOutcome]:
        import datetime

        from messagefoundry.pipeline.secret_rotation import (
            close_rotation_record,
            dek_changed,
            dek_fingerprint,
            open_rotation_record,
        )
        from messagefoundry.store.store import SecretRotationMetaStore

        # A key the open cannot resolve, or a store hop the posture refuses, exits 2 as one at
        # resolve_active_key above does. vault_transit mode never gets here (BACKLOG #2109).
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        today = datetime.datetime.now(tz=datetime.UTC).date().isoformat()
        # Whether the record names this key: a run with the key already in use opens none.
        record_named = False

        async def open_record(opening: object) -> None:
            # BACKLOG #3737, #4936: inside the store open, before its first write under the key,
            # so a kill after it, the open's own writes and either data pass
            # included, leaves any record it opened open until a run closes it.
            nonlocal record_named
            # Vault BACKLOG #5635, owner ruling 2026-11-28 ("Refuse at pre-flight"): a directory-map
            # row no re-seal pass reaches, with a seal not under the active key, stops the run
            # here, before the rotation record opens.
            sealer_of = getattr(opening, "row_sealer", None)
            strays_of = getattr(opening, "stray_directory_map_seals", None)
            sealer = sealer_of() if callable(sealer_of) else None
            if isinstance(sealer, RowSealer) and callable(strays_of):
                stray = [name for name, seal in await strays_of() if not sealer.is_active(seal)]
                if stray:
                    raise _StrayDirectoryMapSeals(stray)
            # Every backend's store has cipher_info(); the hook is typed for any of them.
            info = getattr(opening, "cipher_info", None)
            key = info().active_key_id if callable(info) else None
            if isinstance(opening, SecretRotationMetaStore) and isinstance(key, str) and key:
                record_named = await open_rotation_record(opening, key, today)

        store = await _open_store_or_refuse(
            open_store(settings.store, posture=posture, before_first_write=open_record)
        )
        try:
            key_id = store.cipher_info().active_key_id
            count = await store.reencrypt_to_active()
            # Vault BACKLOG #5635: what the store pass left under a key it holds and could not
            # re-seal, for the note below. A record under a key it does not hold aborted the pass.
            seals = store.reseal_outcome()
            if seals.appeared:
                # One written during the run may be sound and under the prior key: stop before
                # the one-way audit roll, so nothing is rolled, stamped or closed.
                raise _SealsAppeared(seals)
            # BACKLOG #1169: the uploaded-file store is the OTHER surface this cipher covers, and it
            # had no rotation of any kind — a rotation re-sealed every database cell and left every
            # uploaded file under the retired key, so the operator's next step (dropping that key)
            # silently destroyed them. Re-seal it in the SAME command, on the store's own live cipher
            # instance so the AES-GCM invocation bound (ASVS 11.3.4) charges to the new key exactly
            # as the store's own pass does. A second cipher over the same DEK would charge nothing.
            uploads = (
                await UploadStore(
                    settings.store.uploads_dir,
                    store.cipher(),
                    max_bytes=settings.store.max_upload_bytes,
                ).reseal_to_active()
                if settings.store.uploads_dir
                else ResealResult()
            )
            if uploads.root_missing:
                # BACKLOG #4940: stop before the one-way audit roll, as a listing error the pass let
                # escape did before the pass caught it. The owner ruling of 2026-10-30 rolls on a
                # skip, and this is not one: the pass reached no upload at all. Nothing below runs,
                # so the chain stays on the prior key, nothing is stamped and a record this run
                # opened stays open.
                raise _UploadsRootLost
            # Vault BACKLOG #5635: read the seals again, so one written during the uploads pass
            # also stops the run before the roll.
            seals = await store.recheck_reseal_outcome()
            if seals.appeared:
                raise _SealsAppeared(seals)
            # BACKLOG #1904: the audit chain is the third surface the key covers. Its rows are never
            # re-MAC'd (the off-box tee and every recorded anchor hold those values); instead the chain
            # gets a range under the NEW key, whose first row commits to a digest of the old range, so
            # the old range stays provable once the retired key is dropped. Verified first, and after
            # both data passes, so a refusal leaves their work in place for a re-run to go on from.
            # A skip rolls too (owner ruling 2026-10-30, BACKLOG #3737): new rows land under the key
            # the engine will run with, so a start on that key alone keeps a chain that verifies.
            # It is one-way; docs/PHI.md says what that costs. A re-run finds the range already
            # under this key, and the roll is a verified no-op.
            rolled = await store.roll_audit_key_epoch()
            # ASVS 13.3.4: stamp the DEK rotation so the watcher's clock resets automatically (rotation
            # auto-detected). The store is open under the NEW active key, so its key-id is the new
            # fingerprint; preserve the tracked-since floor. NON-SECRET (key-id + dates only).
            # Only once the whole rotation is done, so after the audit step (BACKLOG #3181). After a
            # skipped upload, part of that file may still be under the prior key, and after a failed
            # audit step the newest range is; a stamp would tell the watcher the rotation finished.
            # The run that completes still sees the old fingerprint here and stamps then, because the
            # open rotation record keeps every engine start from stamping it first (BACKLOG #3737).
            if isinstance(store, SecretRotationMetaStore) and rolled[0] and not uploads.incomplete:
                if key_id:
                    meta = await store.get_secret_rotation_meta()
                    prior = meta.get("MEFOR_STORE_ENCRYPTION_KEY")
                    # Stamp only a key that CHANGED. BACKLOG #1169 made rotate-key the fix for
                    # plaintext uploads, which an operator runs with the SAME key; stamping then
                    # would reset the key-age clock for a key that was never rotated.
                    # Compared as the rotation watcher compares this same field (ASVS 11.2.4,
                    # BACKLOG #1167): constant-time, over its byte form, never a bare `!=`.
                    fingerprint = dek_fingerprint(key_id)
                    changed = dek_changed(prior, fingerprint)
                    if changed is None and prior is not None:
                        # BACKLOG #3421: refused. Nothing says whether this run changed the key, so
                        # it is re-stamped with its dates kept, as the watcher does: never a reset.
                        await store.upsert_secret_rotation_meta(
                            "MEFOR_STORE_ENCRYPTION_KEY",
                            fingerprint=fingerprint,
                            tracked_since=prior.tracked_since,
                            last_rotated=prior.last_rotated,
                        )
                        print(
                            "warning: the stored store-key fingerprint names a scheme this release"
                            " does not know, so this run could not tell whether the key changed."
                            " Its rotation dates were kept. If this run rotated the key, set"
                            " [secret_rotation].store_key_last_rotated to today's date.",
                            file=sys.stderr,
                        )
                    elif changed:
                        await store.upsert_secret_rotation_meta(
                            "MEFOR_STORE_ENCRYPTION_KEY",
                            fingerprint=fingerprint,
                            tracked_since=prior.tracked_since if prior is not None else today,
                            last_rotated=today,
                        )
                await close_rotation_record(store, today)
            # BACKLOG #4934, #4935: some chains no run can roll, under any key, a new one
            # included, and the rotation record then holds a changed key's stamp for good. Name a
            # way out only then: a run with the key already stamped opens no record, and a
            # refusal a re-run or a restored key clears has its own remedy in the roll's error.
            way_out = record_named and not rolled[0] and audit_roll_refused_for_good(rolled[1])
            return count, uploads, rolled, way_out, seals
        finally:
            await store.close()

    # #1780: no store there. #3054: a key error, a key that is not base64 of 32 bytes among them,
    # which `resolve_active_key` above does not decode. One the OPEN raises arrives wrapped as
    # `_StoreOpenRefused` (#2109, below). Nothing after the open is known to raise these classes;
    # they stay here so one that does still exits 2 rather than reaching the dispatch floor.
    could_not_start: tuple[type[Exception], ...] = (
        NotImplementedError,
        StoreNotFoundError,
        *_key_unresolved(),
    )
    try:
        count, uploads, (rolled_ok, rolled_msg), name_way_out, seals = run_guarded(run())
    except CipherError as exc:
        # A value couldn't be decrypted by any supplied key — the prior key is missing — or it was an
        # unmarked value the cipher refuses (#1169); the message names which, and the cell. Nothing is
        # corrupted: every pass is all-or-nothing per batch AND idempotent, so re-running with the
        # key supplied finishes the job. This arm is the store's pass, and an ENCRYPT refusal in the
        # uploaded-file pass, such as the AES-GCM invocation ceiling. That pass counts a value no key
        # opens as a skip and moves on (BACKLOG #3181), and the skip fails the command below. Either
        # way the ASVS 13.3.4 rotation stamp is unwritten, since it is written last, and the rotation
        # record stays open. That is safe precisely because both passes skip what is already under
        # the active key: a re-run with the key supplied goes on from here, and nothing rolls back.
        # One case no key finishes: a row whose tag verified but which is not UTF-8, or not JSON at
        # the open's cache warm-up, is corrupt, and its message says so (BACKLOG #2308). The store
        # pass also refuses here, from a pre-flight read before any of its writes, when a user, role,
        # open approval or directory-map seal names a key this run does not hold (#5635): going on
        # would report a finished rotation while such a record stays sealed under that key, which
        # dropping would strand. Its message names the tables and seal key ids.
        print(f"error: rotation aborted — {exc}", file=sys.stderr)
        return 1
    except could_not_start as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except _StoreOpenRefused as exc:  # #2109, #2532, #1720: the open refused; nothing re-encrypted
        print(f"error: cannot open the store for rotation: {exc}", file=sys.stderr)
        return 2
    except _UploadsRootLost:
        # BACKLOG #4940. Exit 1, not 2: the store pass has already re-encrypted under the active key
        # and any rotation record it opened stays open, so this run changed things. See
        # ResealResult.root_missing.
        print(
            f"error: rotation aborted -- the uploads directory {uploads_shown} "
            "([store].uploads_dir) could be listed when this run started and could not be by its "
            "uploads pass, so no uploaded file was re-sealed, and its uploads may still be under "
            "the prior key. The log names the cause. It was there at the start, so do not create "
            "an empty one. The causes include at least a volume that went offline or was "
            "unmounted, a directory that was moved and a right to list it that was taken away. "
            "The run stopped before its audit chain step, so the audit chain did not roll, the "
            "key's rotation date was not stamped, and a rotation record this run opened stays open. "
            "Fix the cause and "
            "re-run rotate-key BEFORE retiring any prior key "
            "(MEFOR_STORE_ENCRYPTION_KEYS_RETIRED).",
            file=sys.stderr,
        )
        return 1
    except _SealsAppeared as exc:
        # Vault BACKLOG #5635. Exit 1, as above: the store pass has re-encrypted under the active
        # key. A seal its re-seal passes refused is not counted, so a re-run with nothing else
        # writing does not meet this again on its account.
        found = exc.outcome
        unheld = (
            f" {found.unheld} of them name a seal key this run does not hold (seal key id(s) "
            f"{', '.join(found.unheld_key_ids)} in {', '.join(found.unheld_tables)}): supply "
            "that key in MEFOR_STORE_ENCRYPTION_KEYS_RETIRED for the re-run, or, where no key you "
            "hold opens the record, recreate or remove it."
            if found.unheld
            else ""
        )
        print(
            f"error: rotation aborted -- {found.appeared} user, role, open approval or "
            "directory-map record(s) were found sealed under a key other than the active one, "
            "more than the store pass's re-seal passes refused; each may still be sealed "
            "under a prior key." + unheld + " The run stopped before its audit chain step, so "
            "the audit chain did not roll and the key's rotation date was not stamped; uploaded "
            "files may not have been re-sealed, and a rotation record this run opened stays "
            "open. Stop every engine using this store and re-run rotate-key BEFORE retiring any "
            "prior key (MEFOR_STORE_ENCRYPTION_KEYS_RETIRED).",
            file=sys.stderr,
        )
        return 1
    except _StrayDirectoryMapSeals as exc:
        # Vault BACKLOG #5635, owner ruling 2026-11-28. Names are stored values, so each is shown
        # through repr, which escapes any control character.
        texts = [name for name in exc.names if isinstance(name, str)]
        others = [
            "NULL" if name is None else type(name).__name__
            for name in exc.names
            if not isinstance(name, str)
        ]
        shown = ", ".join([repr(name) for name in texts] + [f"a {kind} name" for kind in others])
        print(
            f"error: rotation refused -- the authority_set_seal table holds {len(exc.names)} "
            f"directory-map row(s) under a name no re-seal pass reaches (name {shown}), with a "
            "seal that is malformed or under a key other than the active one. rotate-key cannot "
            "re-seal such a row. Remove each such row from the authority_set_seal table with "
            "every engine stopped. Then re-run rotate-key.",
            file=sys.stderr,
        )
        return 1
    except sqlite3.DatabaseError as exc:  # #1670: a path that is not a database
        return _emit_store_open_error(exc, settings.store.path, as_json=False)
    done = (
        f"re-encrypted {count} value(s) under the active key"
        f" (+{uploads.resealed} uploaded-file value(s) re-sealed)"
    )
    # "OK:" only when the whole rotation, audit chain included, is done: a wrapper reading stdout must
    # not see OK and drop the retired key while the audit roll failed (BACKLOG #1904), or while an
    # uploaded file may still be under that key (BACKLOG #3181).
    complete = rolled_ok and not uploads.incomplete
    print(f"OK: {done}" if complete else f"PARTIAL: {done}")
    if uploads.sealed_plaintext:
        # BACKLOG #1169: these were plaintext uploads that a keyed store refused on read until now.
        # Sealing makes them readable, and it would seal a planted file just the same, so say how
        # many. The operator can check this against the count `serve` logged at startup. The
        # last sentence is BACKLOG #3240's double count; see ResealResult.sealed_plaintext.
        print(
            f"note: sealed {uploads.sealed_plaintext} plaintext uploaded file(s) under the active "
            "key. If serve logged a count of plaintext uploads at startup, check this number against "
            "it; an extra one may be a file that did not come through the engine. After a run that "
            "skipped files, an upload sealed partly in that run and partly in the next counts in "
            "both, so the total across runs can exceed that count with no such file."
        )
    if uploads.unsealable:
        # BACKLOG #2322: these are left as they were on purpose, and no re-run changes them. They hold
        # nothing under the prior key, so they do not block retiring it, and saying "skipped" here
        # sent the operator to re-run a command that can never seal them.
        print(
            f"note: {uploads.unsealable} uploaded file(s) have a plaintext sidecar over a body that "
            "is missing or is not text, and were left unsealed. rotate-key cannot seal them, and "
            "they hold nothing under the prior key. The retention prune removes them once they "
            "expire."
        )
    if uploads.body_lost:
        # BACKLOG #3181: a body no key reads is not a skip, or every re-run would fail on it. Its
        # sidecar was re-sealed, so nothing of it is left under the prior key.
        print(
            f"note: {uploads.body_lost} uploaded file(s) have a body that is missing or is not text. "
            "No key can read it, and nothing of them is left under the prior key. Delete them, or "
            "the retention prune removes them once they expire. If a missing body may come back, "
            "from a restore or a quarantine, keep the prior key until it does and re-run: a body "
            "that returns under a key you have retired can never be read."
        )
    if uploads.not_regular:
        # BACKLOG #3737: anything that is neither a regular file nor a symlink holds no value, so
        # like a missing body it is not a skip. A symlink can reach one, so it is a skip, counted there.
        print(
            f"note: {uploads.not_regular} uploaded file(s) have a body or sidecar that is not a "
            "file, such as a FIFO or a directory. rotate-key did not open it, and it holds nothing "
            "under the prior key. Remove it by hand."
        )
    if uploads.skipped:
        # Say it plainly and on stderr: a skipped file may STILL be under the old key, so retiring
        # that key now destroys it. So the command fails, and the rotation stamp was not written.
        print(
            f"error: {uploads.skipped} uploaded file(s) were NOT fully re-sealed -- part of each "
            "may still be under the prior key. It could not be read, written or decrypted, or it "
            "is a symlink, which rotate-key does not follow. The causes include at least a prior "
            "key that was not supplied, a damaged file, a value sealed by another cipher, a "
            "file larger than [store].max_upload_bytes allows, an upload a running engine removed "
            "or replaced during the run, which a re-run settles, an uploads pair lock still held "
            "when its wait ran out, so re-run once whatever holds it releases it, and an uploads "
            "pair lock this "
            "account could not take (BACKLOG #3181). The log names each file and its "
            "cause. Fix the cause and re-run rotate-key BEFORE retiring any prior key "
            "(MEFOR_STORE_ENCRYPTION_KEYS_RETIRED). "
            + (
                # BACKLOG #5387: never said when every skip is a refused sidecar, below.
                "No key will ever open a file the log names as damaged because a key did not open "
                "it, so restore that upload, or remove its two files from the uploads directory, "
                "before the re-run. "
                + (
                    "That does not apply to an upload with a sidecar every reader refuses, below. "
                    if uploads.refused_sidecars
                    else ""
                )
                if uploads.skipped > uploads.refused_sidecars
                else ""
            )
            + "This run did not stamp the key's rotation date, and no serve start does while the "
            "rotation stands open, though one that came before this run may have.",
            file=sys.stderr,
        )
        if uploads.refused_sidecars:
            # BACKLOG #5387: such a sidecar is neither decrypted nor looked inside, so nothing rules
            # out a value under the prior key in it. Deleting it could destroy that value, so this
            # never advises it.
            print(
                f"error: {uploads.refused_sidecars} of those uploaded file(s) have a sidecar that "
                "every reader refuses, as one larger than a sidecar can be, not UTF-8, or "
                "plaintext too long to seal. It may hold a value under the prior key. Do not "
                "retire the prior key until each such sidecar is fixed, for example by restoring "
                "it from a backup, or is deliberately removed. The log names each one.",
                file=sys.stderr,
            )
    if seals.refused:
        # Vault BACKLOG #5635: a seal that names a key this run holds other than the active one, or
        # is malformed, is left as it is. One that fails no key re-seals, so it must not fail the
        # run, or every later run would fail on it too (the BACKLOG #3181 precedent).
        # `ResealOutcome` says what else the count holds. Said here, not only logged.
        print(
            f"note: {seals.refused} user, role, open approval or directory-map record(s) were left "
            "as they are: their seal names a key this run holds other than the active one, or is "
            "malformed. The causes include at least a change made outside the store and, if an "
            "engine was still running, a write it made during this run. A record changed outside "
            "the store is refused on every read and no key re-seals it; recreate or remove it. "
            "A write an engine made during this run may be "
            "sound and still under the prior key: stop every engine using this store and re-run "
            "before dropping that key. A re-run may count such a record again; do not remove an "
            "account on this count alone."
        )
    if not rolled_ok:
        # The data is rotated but the audit chain is not settled: its current range is still under
        # the prior key, that range's key is missing, or the chain does not verify (BACKLOG #1945).
        # Dropping a key now could leave the newest range unverifiable. Say so, and fail.
        print(
            f"error: the audit chain step did not complete — {rolled_msg}. Do NOT remove "
            "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED until `messagefoundry rotate-key` completes "
            "without this error.",
            file=sys.stderr,
        )
        if name_way_out:  # BACKLOG #4934, #4935, decided in run()
            print(
                "note: no run will roll this audit chain, under any key, a new one included, "
                "because the roll verifies the whole chain first. A start on the new key alone "
                "before a roll is one way to break it. The rotation record stays open, so no serve "
                "start stamps this key, and its age runs from the prior rotation date, or from the "
                "date the record opened where there is none. The ways out include at least "
                "[secret_rotation].store_key_last_rotated, set to the date of a run that re-sealed "
                "the data with no skip, which then dates this key at every start until you change "
                "it, and [secret_rotation].enforce_store_key_expiry = false, which lifts only the "
                "start refusal and is a named security loosening.",
                file=sys.stderr,
            )
        return 1
    print(f"{'OK' if complete else 'note'}: {rolled_msg}")
    if uploads.skipped:
        # BACKLOG #3737, owner ruling 2026-10-30: a skip does not stop the roll, so an operator who
        # reads PARTIAL as "go back" must be told. Conditional, because this run cannot see whether
        # the key changed: a same-key run or a keyless chain rolled nothing. A new key is no remedy
        # here, because the file skips the same way under it. Removal is offered only for the skips
        # that are not a refused sidecar, which may hold a value under the prior key (BACKLOG #5387).
        removal = (
            "Fix the cause and re-run, or, for a skip that is not a sidecar every reader refuses, "
            "remove the two files of an upload that cannot be fixed and re-run. "
            if uploads.skipped > uploads.refused_sidecars
            else "Fix the cause and re-run. "
        )
        print(
            "note: this run did not complete. "
            + removal
            + "If this store is moving to a new key and "
            "its audit chain is keyed, the chain has rolled to that key, and a key opens one audit "
            "range, so you cannot go back to the prior key: keep it in "
            "MEFOR_STORE_ENCRYPTION_KEYS_RETIRED until a run completes."
        )
    return 0 if complete else 1


def _backup(args: argparse.Namespace) -> int:
    """Take an on-demand DR backup now (ADR 0049, #60): resolve settings + the store key, snapshot the
    store, bundle the config dir, encrypt to a ``.mfbak`` archive at the destination, restore-verify,
    and prune to keep-N. PHI-safe output (paths/counts/fingerprints only — never a body or key bytes).
    Run any time; it is read-only against the live store and writes one ``dr_backup`` audit row."""
    from messagefoundry import __version__
    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.dr_backup import BackupError, BackupResult
    from messagefoundry.pipeline.dr_backup import BackupRunner as _BackupRunner
    from messagefoundry.store.base import KeylessAuditChainRefused, StoreNotFoundError, open_store
    from messagefoundry.store.schema_verify import SchemaMismatchError

    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    if args.destination is not None:
        cli.setdefault("backup", {})["destination"] = args.destination
    # On-demand backup is opt-in by invocation, so enable it for this run regardless of [backup].enabled
    # (the file flag governs only the SCHEDULED loop). The destination must still resolve.
    cli.setdefault("backup", {})["enabled"] = True
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    anchor_settings_store_path(settings, cwd=Path.cwd())  # back up the store serve opens (#5927)
    if not settings.backup.destination.strip():
        return _emit_error(
            "no backup destination — pass --destination or set [backup].destination (a LOCAL/UNC path)",
            as_json=args.json,
        )

    backup_settings = settings.backup.model_copy(
        update={
            "verify_after_backup": not args.no_verify,
            "full_restore_verify": args.full_verify or settings.backup.full_restore_verify,
        }
    )
    posture = _command_hop_posture(settings)

    async def run() -> BackupResult | None:
        # #1916: a backup writes a `dr_backup` audit row, even on failure, so on a fresh store it
        # would start the chain.
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        store = await _open_store_or_refuse(
            open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        )
        try:
            _refuse_an_unauditable_write(store)  # its audit row is written even on failure
            runner = _BackupRunner(
                store,
                backup_settings,
                store_settings=settings.store,
                config_dir=args.config,
                engine_version=__version__,
                instance=settings.ai.environment or "",
                hop_posture=posture,
            )
            return await runner.run_once(force_config_only=args.config_only)
        finally:
            await store.close()

    try:
        result = run_guarded(run())
    except BackupError as exc:
        return _emit_error(f"backup failed ({exc.kind}): {exc}", as_json=args.json)
    except _key_unresolved() as exc:  # BACKLOG #3471: it reached the dispatch floor
        # A backstop only: the open's key error now arrives wrapped (below), and the runner turns
        # its own key resolution's error into a BackupError, exit 1.
        return _emit_key_unresolved(exc, as_json=args.json)
    except _StoreOpenRefused as exc:
        # The open's key error arrives wrapped (#2532). It prints as #3471 printed it before the
        # wrap, through `codec_safe_str`, so a key byte never reaches the line.
        if isinstance(exc.__cause__, _key_unresolved()):
            return _emit_key_unresolved(exc.__cause__, as_json=args.json)
        _emit_error(str(exc), as_json=args.json)
        return 2
    except (StoreNotFoundError, KeylessAuditChainRefused, _UnauditableWrite) as exc:
        # #1780, #1916: could not start, so exit 2 like #1670 below
        _emit_error(str(exc), as_json=args.json)
        return 2
    except SchemaMismatchError as exc:
        # BACKLOG #2101: refused, and by design. A backup opens the store WRITABLE because it
        # records a `dr_backup` audit row in it, even on failure, so it cannot take the read-only
        # open audit-verify and audit-anchor use. Say so, and name the copy that needs no open.
        _emit_error(
            f"{exc} backup refuses it because it opens the store writable to record its dr_backup"
            " audit row. To keep a copy first, stop the service and copy the store file with its"
            " -wal and -shm files; `audit-verify` and `audit-anchor` open it read-only.",
            as_json=args.json,
        )
        return 2
    except sqlite3.DatabaseError as exc:  # #1670: a path that is not a database
        return _emit_store_open_error(exc, settings.store.path, as_json=args.json)
    if result is None:  # leader-gated no-op (never on the single-node CLI path) — defensive
        return _emit_error("backup did not run (not leader)", as_json=args.json)
    payload = {
        "archive": result.archive_path,
        "archive_bytes": result.archive_bytes,
        "encrypted": result.encrypted,
        "config_only": result.config_only,
        "snapshot_method": result.snapshot_method,
        "key_id": result.key_id,
        "config_fingerprint": result.config_fingerprint,
        # With `config_skipped_files` below, what says whether the archive holds every config file
        # the walk listed (vault BACKLOG #5233).
        "config_bundled": result.config_bundled,
        "config_bundle_error": result.config_bundle_error,
        "snapshot_sha256": result.snapshot_sha256,
        "row_counts": result.row_counts,
        "verify": result.verify.status if result.verify is not None else "skipped",
        "pruned": result.pruned,
    }
    if result.staging_leftover is not None:  # BACKLOG #1174: a good archive, plaintext left behind
        payload["staging_leftover"] = result.staging_leftover
    if result.config_unreadable_files:  # vault BACKLOG #3765: the digest covers the rest
        payload["config_unreadable_files"] = list(result.config_unreadable_files)
    if result.config_skipped_files:  # vault BACKLOG #5233: what the archive does not carry
        payload["config_skipped_files"] = list(result.config_skipped_files)
        payload["config_skipped_count"] = result.config_skipped_count
    if args.json:
        _print_json(payload, compact=True)
    else:
        print(f"OK: wrote {result.archive_path} ({result.archive_bytes} bytes)")
        print(
            f"  encrypted={result.encrypted} config_only={result.config_only} key_id={result.key_id}"
        )
        print(f"  verify={payload['verify']} row_counts={result.row_counts} pruned={result.pruned}")
        print(
            f"  config_bundled={result.config_bundled} "
            f"config_bundle_error={result.config_bundle_error}"
        )
        if result.staging_leftover is not None:
            print(f"WARNING: {result.staging_leftover}", file=sys.stderr)
        from messagefoundry.config.fingerprint import describe_left_out
        from messagefoundry.controlchars import scrub_log_argument

        for what, files, total in (
            ("fingerprint", result.config_unreadable_files, len(result.config_unreadable_files)),
            ("bundle", result.config_skipped_files, result.config_skipped_count),
        ):
            if files:
                left_out = scrub_log_argument(describe_left_out(files))
                more = f" ({total} in all)" if total > len(files) else ""
                print(f"WARNING: the config {what} left out {left_out}{more}", file=sys.stderr)
    return 0


def _restore_verify(args: argparse.Namespace) -> int:
    """Verify an existing ``.mfbak`` archive WITHOUT activating it (ADR 0049, #60 — 0049's owned
    primitive that ADR 0048's cold-seed activation calls): key-fingerprint precheck (a clean
    ``KEY_MISMATCH`` before any decrypt) -> decrypt -> open the embedded store read-only ->
    ``integrity_check`` + per-table row-count vs the manifest. ``--full`` additionally re-opens the
    snapshot under THIS instance's real store settings (cipher, keyring, key provider) and decrypts +
    authenticates its cipher-covered cells. Reports ``PASS``/``FAIL``/``KEY_MISMATCH``; PHI-safe (counts
    + a reason only, never a body)."""
    from pathlib import Path

    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.dr_backup import run_restore_verify

    if not Path(args.archive).is_file():
        return _emit_error(f"no archive at {args.archive}", as_json=args.json)
    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    # The settings a --full check opens the snapshot under name the store serve opens (#5927).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    # No #1670 clause here on purpose: this one never opens `settings.store`. Its only open_store
    # call is inside `_full_open_check`, which catches broadly around that open and reports FAIL
    # with a reason -- and the leak that made that hang is fixed in `MessageStore.open` itself.
    # Its decrypt pass runs before that open and again after it; a RuntimeError, ValueError,
    # OSError or sqlite3.Error from either is reported as a FAIL too (BACKLOG #1719).
    try:
        result = run_guarded(
            run_restore_verify(args.archive, store_settings=settings.store, full=args.full)
        )
    except _key_unresolved() as exc:
        # The keyring is resolved before the archive is read, so this is "could not start", not a
        # FAIL (BACKLOG #3471). A --full verify builds the cipher again, for each of its two decrypt
        # passes and its open, and reports a key error there as that check's FAIL, after the archive
        # was read.
        return _emit_key_unresolved(exc, as_json=args.json)
    payload = {
        "status": result.status,
        "integrity_ok": result.integrity_ok,
        "row_counts": result.row_counts,
        "manifest_counts": result.manifest_counts,
        # A count of the cipher-covered cells --full decrypted AND authenticated (0 on a lightweight
        # verify, and on an unencrypted store). It is what separates "the snapshot opened" from "its
        # PHI was readable", so an operator can see which claim a PASS is making.
        "decrypted_cells": result.decrypted_cells,
        "reason": result.reason,
    }
    if args.json:
        _print_json(payload, compact=True)
    else:
        print(f"{result.status}: {result.reason or 'archive verified'}")
        if result.row_counts:
            print(f"  row_counts={result.row_counts}")
        if result.decrypted_cells:
            print(f"  decrypted_cells={result.decrypted_cells}")
    # exit 0 only on PASS; FAIL/KEY_MISMATCH are non-zero so a script/cold-seed activation can gate on it.
    return 0 if result.ok else 1


def _cipher_audit(args: argparse.Namespace) -> int:
    """Read every sealed value in the LIVE store back through the store cipher (BACKLOG #1719).

    ``PRAGMA quick_check``, row counts and ``audit-verify`` all pass a store whose AEAD tag no longer
    authenticates a cell, so without this a damaged value surfaces only when something next reads
    it. This walks the same cell inventory the full restore-verify does
    (:data:`~messagefoundry.store.cipher_cells.SQLITE_CIPHER_CELLS`) on a read-only connection, in
    short chunks, so it can run beside the service. It reports per-cell counts and each cell's first
    failing row by its locator, never a value. In a keyed store it also counts the non-blank text
    values that carry no marker, which a walk selecting by the marker never reads: a FAIL on a
    surface the store has sealed, which refuses them at read, and reported only on one no keyed
    open has sealed yet. A BLOB in a cipher-covered cell fails as one, under any cipher. A VACUUM
    part way, or the key service going unreachable, stops it with a FAIL rather than a count over
    a subset.

    A PostgreSQL or SQL Server store is opened read-only and walked by the same rules, through
    :data:`~messagefoundry.store.cipher_cells.POSTGRES_CIPHER_CELLS` or
    :data:`~messagefoundry.store.cipher_cells.SQLSERVER_CIPHER_CELLS`, each cell paged by its
    primary key; a cell whose key can be PHI is located by its position there.

    A server store's schema is the build's, so every cell of the inventory asked for must be
    visible in its catalog read. One that is not, a table or a column, was not read, at least
    because the login lacks a grant on it: that is NOT_COVERED, never a PASS over the rest. So is
    at least a PostgreSQL table whose row-level security may hide rows from the login, or one
    whose row-security catalog read failed; it is read, and may not be read whole (BACKLOG #1719
    item 35). ``--json`` names those tables in ``row_filtered``: a list where the row filter was
    read, empty when none applies, and ``null`` where no row filter was read, at least on SQLite,
    on SQL Server, whose security policies are not read, and on an open refused before any
    catalog read. ``hidden`` lists the cells the catalog did not show.

    Exit 0 PASS, 1 FAIL, 2 could not start, 3 NOT_COVERED (at least a server store whose catalog
    hides an expected cell, or whose rows a row filter may hide), 4 KEY_MISMATCH (a sealed value and
    no key resolved, the usual cause being a shell without the service's key). A FAIL or
    KEY_MISMATCH the visible cells earn leads 3. A keyless open of a server store whose audit log
    is empty is refused as one that would start a keyless audit chain; where a read-only probe
    then finds the store holds keyed cells, that is KEY_MISMATCH, as on SQLite, and otherwise the
    refusal is could not start."""
    from messagefoundry.config.settings import StoreBackend, keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.redaction import safe_exc
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        audit_chain_read_errors,
        build_store_cipher,
        is_store_shape_error,
        open_cipher_walk_probe,
        open_store,
    )
    from messagefoundry.store.cipher_cells import (
        DEFAULT_CHUNK_ROWS,
        POSTGRES_CIPHER_CELLS,
        SQLITE_CIPHER_CELLS,
        SQLSERVER_CIPHER_CELLS,
        CipherAudit,
        CipherCellSource,
        CipherWalkInterrupted,
        audit_cipher_cells,
        audit_server_cipher_cells,
        cell_present,
        connect_readonly,
        server_cell_present,
        server_row_filtered,
        server_walk_tables,
        store_tables,
    )
    from messagefoundry.store.crypto import CipherError, IdentityCipher, StoreKeylessError

    as_json = bool(args.json)
    cli: dict[str, dict[str, object]] = {}
    if args.db is not None:
        cli.setdefault("store", {})["path"] = args.db
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config, cli=cli)
    if settings is None:
        _emit_error(detail or "could not load the service settings", as_json=as_json)
        return 2
    from messagefoundry.config.anchor import anchor_settings_store_path

    anchor_settings_store_path(settings, cwd=Path.cwd())  # audit the store serve opens (#5926)
    store = settings.store
    if args.db is not None and store.backend != StoreBackend.SQLITE:
        # --db names a SQLite file. Under a server backend it would be ignored, and the audit would
        # read the server store the operator did not name.
        _emit_error(
            f"--db names a SQLite store, but [store].backend is {store.backend.value!r}; "
            "drop --db, or use a service config whose backend is sqlite",
            as_json=as_json,
        )
        return 2
    chunk_rows = DEFAULT_CHUNK_ROWS if args.chunk_rows is None else args.chunk_rows
    if chunk_rows < 1 or args.busy_timeout < 0:
        _emit_error(
            "--chunk-rows must be at least 1 and --busy-timeout not negative", as_json=as_json
        )
        return 2
    inventory = {
        StoreBackend.SQLITE: SQLITE_CIPHER_CELLS,
        StoreBackend.POSTGRES: POSTGRES_CIPHER_CELLS,
        StoreBackend.SQLSERVER: SQLSERVER_CIPHER_CELLS,
    }[store.backend]
    cells = inventory
    if args.table:
        known = sorted({c.table for c in inventory})
        unknown = sorted(set(args.table) - set(known))
        if unknown:
            _emit_error(
                f"no cipher-covered table named {', '.join(unknown)}; the tables are "
                f"{', '.join(known)}",
                as_json=as_json,
            )
            return 2
        cells = tuple(c for c in inventory if c.table in set(args.table))
    stopped: str | None = None
    # A VACUUM or other schema change stopped the SQLite walk, so a rowid locator may have moved.
    interrupted = False
    audit = CipherAudit()
    server = store.backend != StoreBackend.SQLITE
    # How a cell the walk did not read is named: a server schema is the build's own, so one there is
    # hidden from this login rather than missing (see NOT_COVERED below).
    unread = "not visible to this login" if server else "not in this store"
    key_service_down: tuple[type[Exception], ...] = (CipherError, *_key_unresolved())

    def stopped_by_key_service(exc: Exception) -> str:
        # The key service failing part way: unreachable Transit (the walk raises that rather than
        # count every later value as damaged), or a key provider. Its classes only: under Transit
        # the error is raised for one value, and its text is not this command's to print.
        cause = exc.__cause__
        return type(exc).__name__ + (f" from {type(cause).__name__}" if cause else "")

    def failing_value(found: CipherAudit) -> tuple[str, str] | None:
        # The FAIL reason the values read earn and the first failing value's line: a value that
        # did not open or a BLOB before an unmarked value the store refuses at read; None when
        # every value read passes. The one ranking: the verdict below and a walk stopped part
        # way both read it.
        if found.failed or found.blob:
            first = next(t.first_failure for t in found.tallies if t.first_failure)
            return (
                f"{found.failed} sealed value(s) did not open, and {found.blob} BLOB(s) sit where "
                f"the store writes only text; the first: {first}"
            ), first
        if found.unmarked and not store.allow_unmarked_ciphertext:
            first = next(t.first_unmarked for t in found.tallies if t.first_unmarked)
            return (
                f"{found.unmarked} non-blank value(s) on surfaces this keyed store has sealed "
                "carry no at-rest marker, so the store refuses each at read: a damaged or "
                f"stripped marker, or a planted row (BACKLOG #1169); the first: {first}"
            ), first
        return None

    if server:
        # A server store: opened read-only through `open_store`, which runs no DDL and none of the
        # at-open writes, then walked through the backend's own read-only chunk reads. The open's
        # refusals are "could not start", as `audit-verify` reports them; --busy-timeout is
        # SQLite's, and a server statement runs under [store].command_timeout instead.
        label = _store_label(store)
        walk_errors = audit_chain_read_errors()

        async def keyed_behind_the_refusal(
            posture: HopPosture | None, refusal: KeylessAuditChainRefused
        ) -> CipherAudit | None:
            # A read-only walk under the identity cipher, on the probe handle, which writes
            # nothing and starts no chain (`open_cipher_walk_probe`): its audit when its
            # `keyed_surface` row or first sealed value found the key mismatch, with the cells
            # and tables its catalog read could not cover, or None. A probe that fails before
            # finding one says nothing, so the refusal is reported as it is. A close that fails
            # after the walk found one keeps it, as `check-privileges` keeps an observed grant.
            found: CipherAudit | None = None
            try:
                async with open_cipher_walk_probe(store, posture=posture) as probe:
                    found = await audit_server_cipher_cells(
                        probe, IdentityCipher(), cells=cells, chunk_rows=chunk_rows
                    )
            except Exception as exc:  # noqa: BLE001 -- the probe only names why; never exit 1
                # Whatever it is, a link, a refusal or a defect, the refusal stands as exit 2,
                # the probe's one other answer, and the class is logged for whoever looks.
                logging.getLogger(__name__).warning(
                    "cipher-audit: could not read whether the refused store holds keyed cells (%s)",
                    type(exc).__name__,
                )
            if found is None or found.key_mismatch is None:
                return None
            found.key_mismatch = _keyed_refusal_mismatch(
                found.key_mismatch, key_named=refusal.key_named
            )
            return found

        async def run_server() -> tuple[bool, CipherAudit, str | None] | None:
            _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
            # Bound, as `audit-verify` binds it, so the posture census reads the name it passes.
            posture = _command_hop_posture(settings)
            try:
                handle = await _open_store_or_refuse(
                    open_store(
                        store,
                        read_only=True,
                        posture=posture,
                        # The shared verdict, as every CLI opener passes it (BACKLOG #1916).
                        keyless_chain_refusal=keyless_opt_out_refusal(
                            settings.store, settings.security
                        ),
                    )
                )
            except walk_errors as exc:
                raise _StoreUnreachable() from exc
            except StoreKeylessError as exc:
                # A keyless open of a keyed store refused by the open itself: the key, not the
                # store, so KEY_MISMATCH as the SQLite branch and the full restore-verify say it.
                return False, CipherAudit(key_mismatch=safe_exc(exc)), None
            except KeylessAuditChainRefused as refusal:
                # The #1916 guard refused, and stands. Only why is asked: a store holding keyed
                # cells is the key's mistake, KEY_MISMATCH as SQLite says it, and a fresh one
                # stays could not start (BACKLOG #1719 item 22).
                keyed_audit = await keyed_behind_the_refusal(posture, refusal)
                if keyed_audit is None:
                    raise
                return False, keyed_audit, None
            except (RuntimeError, ValueError) as exc:
                # Nothing was read, so never the FAIL a dispatch floor's exit 1 would read as: at
                # least a missing driver extra, or an engine refusal of this open. Could not start.
                if isinstance(exc, (_StoreOpenRefused, StoreNotFoundError)):
                    raise
                raise _StoreUnreachable() from exc
            try:
                source = cast(CipherCellSource, handle)
                server_cipher = handle.cipher()
                try:
                    columns = await source.cipher_walk_columns(server_walk_tables(cells))
                except walk_errors as exc:
                    raise _StoreUnreachable() from exc
                if not any(server_cell_present(c, columns) for c in cells):
                    return None
                # After the visible-table check, so a store with nothing to audit says so. A read
                # that fails names every table, so the run can still end NOT_COVERED, never PASS.
                filtered = await server_row_filtered(source, cells, columns)
                # Filled in place, so a walk that raises part way keeps what it had tallied, and
                # the cells its catalog read hid (`CipherAudit.hidden`), and a failure found
                # before the stop is still reported (BACKLOG #1719 items 1 and 9).
                found = CipherAudit()
                try:
                    await audit_server_cipher_cells(
                        source,
                        server_cipher,
                        cells=cells,
                        chunk_rows=chunk_rows,
                        columns=columns,
                        row_filtered=filtered,
                        into=found,
                    )
                except walk_errors as exc:
                    error: Exception = exc
                except key_service_down as exc:
                    return server_cipher.encrypts, found, stopped_by_key_service(exc)
                else:
                    return server_cipher.encrypts, found, None
                if is_store_shape_error(error) and failing_value(found) is None:
                    # A table, column or grant the read needs, as `audit-verify` splits it:
                    # nothing about a row, so could not start rather than FAIL.
                    raise _StoreUnreachable() from error
                # Part way: a lost connection, a timeout, a value the driver cannot read, or a
                # grant the walk met after it had found a failing value. The rendering is the
                # error's class and SQLSTATE, never a row's content.
                return server_cipher.encrypts, found, _store_error_text(error)
            finally:
                await _close_store_quietly(handle)

        try:
            outcome = run_guarded(run_server())
        except (KeylessAuditChainRefused, StoreNotFoundError, _StoreOpenRefused) as exc:
            _emit_error(str(exc), as_json=as_json)
            return 2
        except _StoreUnreachable as exc:
            return _emit_store_open_error(cast(Exception, exc.__cause__), label, as_json=as_json)
        except CipherError as exc:
            # The open itself failed on the store cipher, before any cell was read.
            _emit_error(
                f"cannot open the store at {label}: {stopped_by_key_service(exc)}", as_json=as_json
            )
            return 2
        if outcome is None:
            _emit_error(
                f"{label} shows this login none of the cipher-covered tables asked for, so there "
                "is nothing here this command can audit (check [store].database, and the login's "
                "read grants on the store's tables)",
                as_json=as_json,
            )
            return 2
        keyed, audit, stopped = outcome
    else:
        path = store.path
        if not Path(path).is_file():
            # Checked first so the message names the cause; the read-only open would refuse it
            # too, and neither creates a file.
            _emit_error(f"no store at {path} (check --db / [store].path)", as_json=as_json)
            return 2
        # The posture the server branch opens on, for the Vault hops the cipher build can dial
        # (vault BACKLOG #2983); `_command_hop_posture` says what it is (BACKLOG #1719 item 11).
        posture = _command_hop_posture(settings)
        try:
            cipher = build_store_cipher(store, posture=posture)
        except _key_unresolved() as exc:
            return _emit_key_unresolved(exc, as_json=as_json)
        keyed = cipher.encrypts
        try:
            conn = connect_readonly(path, busy_timeout=args.busy_timeout)
        except sqlite3.Error as exc:
            return _emit_store_open_error(exc, path, as_json=as_json)
        try:
            try:
                # A file that is not a database fails here, before any cell is read: could not
                # start.
                tables = store_tables(conn)
            except sqlite3.Error as exc:
                return _emit_store_open_error(exc, path, as_json=as_json)
            if not any(cell_present(conn, c, tables) for c in cells):
                # An empty file is a valid SQLite database, so a typo'd --db or a failed copy would
                # otherwise read every cell as absent and PASS: a store this command cannot read.
                _emit_error(
                    f"{path} holds none of the cipher-covered tables asked for, so it is not a "
                    "MessageFoundry store this command can audit (check --db / [store].path)",
                    as_json=as_json,
                )
                return 2
            # Filled in place, so a stop part way keeps what was counted (BACKLOG #1719 item 1).
            audit_cipher_cells(conn, cipher, cells=cells, chunk_rows=chunk_rows, into=audit)
        except sqlite3.Error as exc:
            # Part way: a lock held past --busy-timeout, a disk error, a value the driver cannot
            # read. The rendering quotes no row's content.
            stopped = _store_error_text(exc)
        except CipherWalkInterrupted as exc:
            stopped = str(exc)
            interrupted = True
        except key_service_down as exc:
            stopped = stopped_by_key_service(exc)
        finally:
            conn.close()

    failing = failing_value(audit)
    if audit.key_mismatch is not None:
        status, code = "KEY_MISMATCH", 4
        reason = (
            f"{audit.key_mismatch}. Run cipher-audit with the key the service runs with; a shell "
            "without it resolves keyless"
        )
    elif stopped is not None:
        status, code = "FAIL", 1
        reason = (
            f"the audit stopped part way on an error ({stopped}). The values after it were not "
            "read, and no counts are reported: treat the store as unaudited until a run that "
            "finishes says otherwise"
        )
        if failing is not None:
            # The first failing line only: a count over the values read before the stop would
            # read as the store's.
            reason += f". Before it stopped, a value it read already fails: {failing[1]}"
            if interrupted:
                reason += (
                    ". The change that stopped the walk may have renumbered the rowid that line "
                    "names"
                )
    elif failing is not None:
        status, code = "FAIL", 1
        reason = failing[0]
    elif audit.not_whole:
        # Not audited whole, so never a PASS: `CipherAudit.hidden` and `.row_filtered` say why.
        status, code = "NOT_COVERED", 3
        reason = (
            f"{audit.opened} sealed value(s) in the visible cells decrypted and authenticated, but "
            "the store is not audited whole"
        )
        if audit.unmarked:
            reason += (
                f"; {audit.unmarked} unmarked value(s) are read as plaintext under "
                "[store].allow_unmarked_ciphertext"
            )
    else:
        status, code = "PASS", 0
        reason = f"{audit.opened} sealed value(s) decrypted and authenticated"
        if not keyed:
            reason += "; the store settings resolved no key, and no cell read holds a sealed value"
        elif audit.unmarked:
            reason += (
                f"; {audit.unmarked} unmarked value(s) are read as plaintext under "
                "[store].allow_unmarked_ciphertext"
            )
    if code in (0, 1, 3) and stopped is None:
        if audit.legacy:
            reason += (
                f"; {audit.legacy} plaintext value(s) on surfaces no keyed open has sealed yet, "
                "which the service's next keyed open seals"
            )
        if audit.absent and not server:
            reason += f"; {unread}, so not read: {', '.join(audit.absent)}"
    if audit.hidden:
        # On every verdict whose run read the catalog, so a key or a lost connection fixed first
        # does not hide a grant gap until a second run. An open the store refused as keyless
        # read no catalog, so that KEY_MISMATCH names none; the probe behind the keyless-chain
        # refusal read one, so its KEY_MISMATCH names what it saw.
        reason += (
            f"; {len(audit.hidden)} expected cipher table(s) or cell(s) are not visible in the "
            f"catalog of {_store_label(store)} and were not read: {', '.join(audit.hidden)}. At "
            "least a missing grant on the table or one of its columns, or a schema behind this "
            "build, hides one: grant the login read on it, or let the service's open migrate the store, and run again"
        )
    if audit.row_filtered and audit.row_filter == "failed":
        # Beside the hidden cells, on every verdict whose run read the catalog, for the same
        # reason. The read failed, so no role flag was learned: BYPASSRLS is not the fix.
        reason += (
            f"; the row-security catalog read of {_store_label(store)} failed, so every one of "
            f"its {len(audit.row_filtered)} visible table(s) may hide rows from this login, and "
            f"values in them may not have been read: {', '.join(audit.row_filtered)}. Grant the "
            "login read on pg_catalog.pg_class and pg_catalog.pg_roles, check the link to the "
            "store, and run again"
        )
    else:
        # Named by the read, on every verdict whose run read the catalog: by the row-security
        # rule, which a role can clear, or as unseen, which no role clears. Both where both.
        by_rule = [t for t in audit.row_filtered if t not in audit.row_unseen]
        if by_rule:
            reason += (
                f"; {len(by_rule)} table(s) of {_store_label(store)} may hide rows from this "
                "login through row-level security, so values in them may not have been read: "
                f"{', '.join(by_rule)}. Run it as a role that reads every row: a role with "
                "BYPASSRLS, or the role that directly owns the table where the table does not "
                "force row-level security; a superuser also does, but is not needed"
            )
        if audit.row_unseen:
            reason += (
                f"; {len(audit.row_unseen)} name(s) in {_store_label(store)} are a view, a "
                "foreign table or another relation that is not an ordinary table, or have no "
                "catalog row, so cipher-audit cannot see whether every row of them is read: "
                f"{', '.join(audit.row_unseen)}. Audit the underlying tables instead"
            )

    # A walk that stopped, on an error or on the key mismatch, prints no counts: what it counted
    # before the stop would read as the whole store's.
    counted = stopped is None and audit.key_mismatch is None
    cell_rows = audit.tallies if counted else []
    if as_json:
        _print_json(
            {
                "status": status,
                "reason": reason,
                "keyed": keyed,
                "opened": audit.opened if counted else None,
                "failed": audit.failed if counted else None,
                "blob": audit.blob if counted else None,
                "unmarked": audit.unmarked if counted else None,
                "legacy": audit.legacy if counted else None,
                # What the run could not cover, by name, so a script need not parse the reason.
                "hidden": list(audit.hidden),
                # null where no row filter was read, so an empty list always means "read, none".
                "row_filtered": (
                    None if audit.row_filter == "unread" else list(audit.row_filtered)
                ),
                "cells": [
                    {
                        "cell": t.name,
                        "present": t.present,
                        "opened": t.opened,
                        "failed": t.failed,
                        "blob": t.blob,
                        "unmarked": t.unmarked,
                        "legacy": t.legacy,
                        "first_failure": t.first_failure,
                        "first_unmarked": t.first_unmarked,
                    }
                    for t in cell_rows
                ],
            },
            compact=True,
        )
    else:
        print(f"{status}: {reason}")
        for t in cell_rows:
            if not t.present:
                print(f"  {t.name} {unread}, not read")
                continue
            print(
                f"  {t.name} opened={t.opened} failed={t.failed} blob={t.blob} "
                f"unmarked={t.unmarked} legacy={t.legacy}"
            )
            for line in (t.first_failure, t.first_unmarked):
                if line:
                    print(f"    {line}")
    return code


def _admin_revoke_sessions(args: argparse.Namespace) -> int:
    """End the sessions it finds, of any account, from the host (BACKLOG #2614).

    ``DELETE /sessions`` does the same through the API, and this exists for when the API is the
    thing not trusted, such as a suspected compromise of the engine's own host process. The gate
    is host access, as for ``admin-unlock``, whose docstring says why that gate is a real one.
    It keeps no session: the shell that runs it holds none.

    The audit row is written after the revoke, and the audit append is checked for a refusal
    before the revoke, so a key-check refusal of the row cannot follow a change that already
    landed; a store that refuses the append itself still can, and the command then says so.
    ``admin-unlock`` no longer works this way: its row commits in the clear's own transaction
    (BACKLOG #5633).

    A revoke whose link to a server store failed may have committed, so it is reported as
    unknown (BACKLOG #5093), and its own row records the attempt with ``"outcome": "unknown"`` and
    no count, where the store accepts that row; :func:`_revoke_link_lost` says which failures
    count. A failure of the report the store runs after the revoke committed is reported as a
    revoke that landed, with ``"outcome": "committed"`` and no count, since the count is lost."""
    import getpass

    from messagefoundry.audit_write import AUDIT_WRITE_DEFECTS
    from messagefoundry.config.settings import keyless_opt_out_refusal
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.alerts import LoggingAlertSink, authority_seal_page
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.base import (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        audit_write_errors,
        open_store,
        store_call_errors,
        store_connect_errors,
    )
    from messagefoundry.store.store import REVOKE_COMMITTED_NOTE

    settings = _host_gated_store_settings(args, false_finding="'no sessions revoked'")
    if isinstance(settings, int):
        return settings
    posture = _command_hop_posture(settings)
    try:
        # Before the store opens, as admin-unlock names it: a shell whose OS user cannot be named
        # must not end the sessions and then fail to write the row that says who did.
        actor = f"cli:{getpass.getuser()}"
    except OSError as exc:
        return _emit_error(
            f"cannot name the OS user for the audit row ({codec_safe_str(exc)}); nothing was "
            "revoked",
            as_json=args.json,
        )

    network = _store_on_network(settings)

    async def run() -> tuple[
        Literal["revoked", "committed", "refused", "unknown"], int | None, str | None, str | None
    ]:
        """``(outcome, count, problem, audit_problem)``. ``revoked`` carries the count;
        ``committed`` the failure of the report after a revoke that landed, whose count is lost;
        ``refused`` the store's refusal, which rolled the revoke back; ``unknown`` the link
        failure, after which the revoke may have committed. ``audit_problem`` is the refusal of
        this command's row, or ``None`` once it is written."""
        _warn_on_an_unrevoked_store_hop(settings)  # serve's WARNING at warn (#2532)
        store = await _open_store_or_refuse(
            open_store(
                settings.store,
                posture=posture,
                keyless_chain_refusal=keyless_opt_out_refusal(settings.store, settings.security),
            )
        )

        async def audit(detail: dict[str, object]) -> str | None:
            """Append the row once the revoke has run. A refusal ``audit_write_errors()`` names,
            a Transit MAC failure among them, is returned as text rather than raised, so it does
            not replace what the command says about the revoke. The audit-write defects are
            raised, as on main: a bug is not a refusal. The class goes to ERROR and the traceback
            to DEBUG: a driver's message can quote a stored value."""
            try:
                await store.record_audit(
                    "auth.session_revoked", actor=actor, detail=json.dumps(detail)
                )
            except AUDIT_WRITE_DEFECTS:
                raise  # a bug, not a refused write
            except audit_write_errors() as exc:
                log = logging.getLogger(__name__)
                log.error(
                    "admin-revoke-sessions: the auth.session_revoked row was refused (%s)",
                    type(exc).__name__,
                )
                log.debug("admin-revoke-sessions: the refusal's traceback", exc_info=exc)
                return _store_error_text(exc)
            return None

        try:
            # Decision d20261109T200352805-599b24 on ADR 0217, item 5: this revoke pages through
            # the store's own pager, on the logging sink, serve's fallback, since the CLI holds no
            # notifier. Inside the try, so a raise here still closes the store.
            seal_pager = getattr(store, "seal_pager", None)
            if callable(seal_pager):
                seal_pager().arm(authority_seal_page(LoggingAlertSink()))
            _refuse_an_unauditable_write(store)
            try:
                revoked = (await store.revoke_all_sessions()).count
            except Exception as exc:
                if REVOKE_COMMITTED_NOTE in getattr(exc, "__notes__", ()):
                    # The revoke committed and the store's report after it failed, so the
                    # sessions are ended and only the count is lost. The row records the act.
                    committed: dict[str, object] = {
                        "scope": "all",
                        "count": None,
                        "outcome": "committed",
                    }
                    return "committed", None, _store_error_text(exc), await audit(committed)
                if isinstance(exc, AUDIT_WRITE_DEFECTS):
                    raise  # a bug, not a refused write
                if not isinstance(exc, (*store_call_errors(), *store_connect_errors())):
                    raise
                lost = _revoke_link_lost(exc, network=network)
                # pyodbc's bare Error root on a SQLSTATE that is not transient, such as a
                # bind-count mismatch, is a defect, as the transit-bound commands treat it, which
                # the dispatch floor reports by class and SQLSTATE only. Unless a lost link sits
                # in its implicit context: a rollback on a dead connection after a COMMIT whose
                # link failed raises such a root, and the sessions may have ended, so the outcome
                # is unknown and the row must record it (BACKLOG #5093).
                defect = not isinstance(exc, store_call_errors()) and not (
                    _is_transient_driver_error(exc)
                )
                if defect and not lost:
                    raise _StoreDefect(_store_error_text(exc)) from exc
                if lost:
                    # The link failed, possibly after the server applied the COMMIT, so nothing
                    # here can say whether the sessions ended. The row records the attempt.
                    detail: dict[str, object] = {
                        "scope": "all",
                        "count": None,
                        "outcome": "unknown",
                    }
                    return "unknown", None, _store_error_text(exc), await audit(detail)
                # The store opened; the revoke itself was refused and rolled back. Not the open
                # error the arm below words, which would read as a wrong --db path. Only a lock
                # is fixed by stopping a SQLite engine, so only a lock gets that hint, as the
                # transit-bound commands give it.
                hint = (
                    "; if the engine is running on this SQLite store, stop it and re-run"
                    if isinstance(exc, sqlite3.OperationalError) and "locked" in str(exc)
                    else ""
                )
                return "refused", None, f"{_store_error_text(exc)}. Retry{hint}", None
            # The revoke has committed. A failed audit append (a running engine holding the
            # write lock past the busy timeout, say) must not read as "nothing happened".
            return "revoked", revoked, None, await audit({"scope": "all", "count": revoked})
        finally:
            # A close that fails after the commit must not report the revoke as refused.
            await _close_store_quietly(store)

    try:
        outcome, revoked, problem, audit_problem = run_guarded(run())
    except (
        KeylessAuditChainRefused,
        StoreNotFoundError,
        _UnauditableWrite,
        _StoreOpenRefused,
    ) as exc:
        # Through `codec_safe_str`: a key source's codec error quotes a byte of what it decoded.
        _emit_error(codec_safe_str(exc), as_json=args.json)
        return 2
    except sqlite3.DatabaseError as exc:
        return _emit_store_open_error(exc, settings.store.path, as_json=args.json)
    if outcome == "refused":
        return _emit_error(f"nothing was revoked: {problem}", as_json=args.json)
    if outcome == "committed":
        recorded = (
            "An auth.session_revoked row with the outcome committed and no count records it"
            if audit_problem is None
            else f"The audit row could not be written either ({audit_problem}); record the act "
            "by hand"
        )
        return _emit_error(
            "the revoke committed, so the sessions it found are ended, but the report the store "
            f"runs after it failed ({problem}), so its count is not known. {recorded}",
            as_json=args.json,
        )
    if outcome == "unknown":
        recorded = (
            "An auth.session_revoked row with the outcome unknown records the attempt"
            if audit_problem is None
            else "The audit row that would record the attempt could not be written either "
            f"({audit_problem}); record the attempt by hand"
        )
        return _emit_error(
            "the store connection failed or timed out during the revoke, so whether it took "
            "effect is "
            f"unknown ({problem}). {recorded}. Re-run the command: a second revoke ends what "
            "this one would have, within the limits docs/SECURITY.md, Limits of the session "
            "sweep, names, and also every session signed in since this attempt",
            as_json=args.json,
        )
    if audit_problem is not None:
        return _emit_error(
            f"ended {revoked} unrevoked session row(s), but the audit row could not be written: "
            f"{audit_problem}. The sessions are ended; record the act by hand",
            as_json=args.json,
        )
    if args.json:
        print(json.dumps({"ok": True, "revoked": revoked}))
    else:
        # The count is the rows the sweep ended, expired ones never purged among them; the global
        # session epoch the revoke raised is what ends the rest (BACKLOG #5091, #5095). The row is
        # not sealed, so the claim is scoped to the documented limit rather than stated whole.
        print(
            f"OK: ended {revoked} unrevoked session row(s), expired ones included, and raised the "
            "global session epoch, which refuses the sessions signed in before it unless someone "
            "with write access to the database lowers or deletes its row; docs/SECURITY.md, "
            "Limits of the session sweep, says what else it may miss"
        )
    return 0


def _restore(args: argparse.Namespace) -> int:
    """Restore a ``.mfbak`` archive's store to a NEW path (ADR 0049, #60 — the other half of ``backup``),
    or with ``--config-to`` and no ``--to`` the config bundle of a CONFIG-ONLY archive (vault BACKLOG
    #5233).

    The engine could write an archive and verify one, and had no way to restore one; ADR 0048's cold seed
    is the consumer (restore here, then activate onto the restored store). Verifies the archive first and
    refuses anything but a ``PASS``, then decrypts it and writes the store to ``--to``. A config-only
    archive carries no store, so ``--to`` refuses one, and ``--config-to`` alone writes its config
    bundle instead. **Never overwrites:** an existing destination is refused rather than clobbered.
    It also refuses, before the store or bundle is placed, an archive older than
    ``--max-age-days`` and one whose age is unknown or that says it was taken more than an hour
    after this host's clock (``_ARCHIVE_CLOCK_SKEW_SECONDS``), unless
    ``--allow-old-archive`` is given (BACKLOG #2614).
    PHI-safe output (paths, counts, fingerprints — never a body or key bytes).

    Exit 0 on a whole restore. A restore that completed but whose staging teardown left a file it
    could neither remove nor empty still prints what it restored and the re-apply notice, then the
    leftover, and exits 1, or 120 where the interpreter's exit flush of stdout fails
    (BACKLOG #5097).
    A refusal, a failure and an OS error exit 1; a store key or cipher that cannot be resolved
    exits 2."""
    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.dr_backup import (
        RESTORE_NEEDS_A_DESTINATION,
        BackupError,
        RestoreCleanupError,
        join_before_checks,
        run_restore,
    )
    from messagefoundry.redaction import safe_exc

    # Before the settings load, so a broken service config cannot hide this usage error.
    if args.to is None and args.config_to is None:
        return _emit_error(
            f"restore failed (destination): {RESTORE_NEEDS_A_DESTINATION}", as_json=args.json
        )
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    from messagefoundry.config.anchor import anchor_settings_store_path

    # The key custody directory sits beside the store serve opens, so resolve the path the way
    # serve does before the keys are looked up there (BACKLOG #5927).
    anchor_settings_store_path(settings, cwd=Path.cwd())

    try:
        # `run_restore` carries no `allow_unencrypted` knob at all, nor since #5818 does
        # `run_restore_verify`: the downgrade guard (a plaintext archive on a box that has a store
        # key) has no opt-out. It used to carry one this call withheld, and the refusal then
        # prescribed a setting this path never read.
        result = run_guarded(
            run_restore(
                args.archive,
                dest_store_path=args.to,
                store_settings=settings.store,
                config_dest=args.config_to,
                max_age_seconds=None if args.allow_old_archive else args.max_age_days * 86400,
            )
        )
    except RestoreCleanupError as exc:
        # BACKLOG #5097: the restore is in place, so this is not "restore failed". What it restored
        # and what to re-apply print as on success; the leftover follows, and the command exits 1,
        # or 120 where the interpreter's exit flush of stdout fails.
        return _report_restore_cleanup_failure(exc, as_json=args.json)
    except BackupError as exc:
        # BACKLOG #2614: the primitive states the age; the override is this command's to name.
        hint = ""
        if exc.kind in ("age", "age_undated"):
            # An archive of unknown age passes no limit, so only the flag restores it.
            larger = " (or a larger --max-age-days)" if exc.kind == "age" else ""
            hint = (
                f" Choose a newer archive, or pass --allow-old-archive{larger} to restore this one."
            )
        # The hint goes before any check a staging leftover ends in (BACKLOG #5617).
        return _emit_error(
            join_before_checks(f"restore failed ({exc.kind}): {exc}", "", hint), as_json=args.json
        )
    except _key_unresolved() as exc:  # BACKLOG #3471: it reached the dispatch floor
        return _emit_key_unresolved(exc, as_json=args.json)
    except OSError as exc:
        # BACKLOG #5097: one the primitive does not translate, such as a --config-to directory
        # it may not list, met before the staging starts. A refusal line naming the restore,
        # rather than the dispatch floor's uncaught-exception line.
        return _emit_error(f"restore failed (os): {safe_exc(exc)}", as_json=args.json)

    if args.json:
        _print_json(_restore_payload(result), compact=True)
    else:
        _print_restore_summary(result)
    return 0


def _report_restore_cleanup_failure(exc: RestoreCleanupError, *, as_json: bool) -> int:
    """Report a restore that completed but whose staging teardown failed (BACKLOG #5097): what was
    restored and what to re-apply, as on success, then the leftover as an error. Exit 1, because
    the leftover needs the operator, or 120 where the interpreter's exit flush of stdout
    fails; and never as "restore failed", because the restore did not."""
    message = f"restore cleanup failed (cleanup): {exc}"
    # The leftover names a directory that can hold decrypted data, and the notice names what to
    # re-apply, so when a write to stdout, or the text arm's flush, fails here (a closed pipe, a full
    # volume, a closed stream) the notice and the leftover still go to stderr. The --json arm does
    # not flush: its error object, leftover included, is stdout's, and where only the interpreter's
    # exit flush fails, this report puts neither on stderr. Bytes still buffered for stdout are left
    # to that flush.
    try:
        if as_json:
            return _emit_error(
                message,
                as_json=True,
                code="cleanup",
                extra={"restored": _restore_payload(exc.result)},
            )
        _print_restore_summary(exc.result, lead="RESTORED, CLEANUP FAILED")
        # Flushed first, so a redirect of both streams to one file reads summary, then leftover.
        if sys.stdout is not None:
            sys.stdout.flush()
    except (OSError, ValueError) as write_exc:
        from messagefoundry.redaction import safe_exc
        from messagefoundry.restore_notice import RESTORE_ROLLBACK_NOTICE

        logging.getLogger(__name__).warning(
            "restore: the summary and the re-apply notice did not reach stdout: %s",
            safe_exc(write_exc),
        )
        if sys.stderr is not None:
            print(RESTORE_ROLLBACK_NOTICE, file=sys.stderr)
    return _emit_error(message, as_json=False)


def _restore_payload(result: RestoreResult) -> dict[str, object]:
    """The ``restore`` command's JSON summary of what it restored (PHI-free)."""
    from messagefoundry.pipeline.alerts import utc_or_unknown
    from messagefoundry.restore_notice import RESTORE_ROLLBACK_NOTICE

    return {
        "archive": result.archive_path,
        "archive_sha256": result.archive_sha256,
        "archive_created_at": utc_or_unknown(result.archive_created_at),
        "last_audit_at": utc_or_unknown(result.last_audit_at),
        "sessions_revoked": result.sessions_revoked,
        # BACKLOG #5094: a scripted restore reads what to re-apply here, as the text summary
        # prints it.
        # Carried on the config-only route too (vault BACKLOG #5233): it places no store, but the
        # store it sends the operator to restore by other means rolls back the same changes.
        "rollback_notice": RESTORE_ROLLBACK_NOTICE,
        "store": result.store_path,
        "store_bytes": result.store_bytes,
        "encrypted": result.encrypted,
        "key_id": result.key_id,
        "row_counts": result.row_counts,
        "config_dir": result.config_dir,
        "config_files": result.config_files,
    }


def _print_restore_summary(result: RestoreResult, *, lead: str = "OK") -> None:
    """Print the ``restore`` command's text summary: what was restored, the archive's age and,
    on the store route, its newest audit time, and what to re-apply by hand. ``lead`` starts its
    first line, so a restore whose cleanup failed does not open with ``OK``."""
    archive = result.archive_path
    from messagefoundry.pipeline.alerts import utc_or_unknown
    from messagefoundry.pipeline.dr_backup import restored_accounts_notice
    from messagefoundry.restore_notice import RESTORE_ROLLBACK_NOTICE

    taken = utc_or_unknown(result.archive_created_at)

    if result.store_path is None:
        print(
            f"{lead}: restored the config bundle of the CONFIG-ONLY archive {archive}: "
            f"{result.config_files} file(s) into {result.config_dir}"
        )
        print(f"  encrypted={result.encrypted} key_id={result.key_id}")
        print(f"  archive taken {taken}")
        print(
            "  It carries no store. Restore the store by other means: a whole-store archive with "
            "--to, or on a server-DB store the DBA's own backup. That restore rolls back the store: "
            f"{RESTORE_ROLLBACK_NOTICE}"
        )
    else:
        print(f"{lead}: restored {result.store_path} ({result.store_bytes} bytes) from {archive}")
        print(
            f"  encrypted={result.encrypted} key_id={result.key_id} row_counts={result.row_counts}"
        )
        if result.config_dir is not None:
            print(f"  config: {result.config_files} file(s) into {result.config_dir}")
        print(
            f"  archive taken {taken}; newest audit row in it "
            f"{utc_or_unknown(result.last_audit_at)}"
        )
        print(f"  {restored_accounts_notice(result.sessions_revoked)}")


def _ai_policy(args: argparse.Namespace) -> int:
    """Print the effective AI-assistance policy resolved from local service settings.

    Offline mirror of ``GET /ai/policy`` for the IDE's fallback path: it reads the same [ai] config
    and runs the same clamp, but ``assist_permitted`` is always ``null`` because RBAC can't be
    evaluated without the engine.

    WHAT IT GUARANTEES, stated as what it is rather than as what it is not. This docstring said
    "Prints config only -- never message data (PHI-safe)" and nothing else. That sentence is TRUE --
    no HL7 reaches this function -- and it is what let a disclosure through review, because the value
    that leaked was CONFIG, which the sentence says nothing about. So: ON STDOUT, NO MESSAGE DATA,
    and config only as follows. On the success path that is the [ai] fields named in ``payload``
    below; on the failure path it is the text
    :func:`~messagefoundry.config.settings.settings_error_detail` returns, which drops pydantic's
    ``input`` but not a value an error's own message quotes. That function's docstring names at
    least some messages that quote one, and carries the argument for not printing ``str(exc)``.
    Stderr is not covered: the load's warnings go there, and some quote a configured value. Measured
    at ``19c98e023``: this subcommand, on a ``[store]`` missing ``server`` with
    ``MEFOR_STORE_PASSWORD`` set as it is on any server-DB node, printed that password to the stdout
    the IDE's ``runJson`` bridge reads.
    ``tests/test_cli_ai_policy.py`` pins the absence with a planted secret and a control.

    ``OSError`` is in the catch for the reason ``_cluster_vip`` states at length: a
    ``--service-config`` naming a DIRECTORY passes ``Path.exists()`` and then raises at the open, as
    ``IsADirectoryError`` on POSIX and ``PermissionError`` on Windows. Without it the exception
    escaped, stdout stayed empty, and the bridge's ``parseJsonResult`` threw "produced no output"
    instead of the reason.

    THE COPY WENT THIS WAY ROUND: ``_cluster_vip`` was written to mirror this function and inherited
    both defects with the shape. BACKLOG #1523 fixed the copy; this is the original."""
    from pydantic import ValidationError

    from messagefoundry.config.ai_policy import resolve_effective_policy
    from messagefoundry.config.settings import load_settings, settings_error_detail

    try:
        settings = load_settings(config_path=args.service_config)
    except (FileNotFoundError, ValueError, ValidationError, OSError) as exc:
        # Surface via stdout so the IDE's runJson bridge sees it (mirrors the wire-error shape).
        print(json.dumps({"error": settings_error_detail(exc)}))
        return 2

    ai = settings.ai
    prod = ai.derived_posture()
    production = True if prod is None else prod  # unresolved tier -> strictest ceiling
    eff = resolve_effective_policy(mode=ai.mode, data_scope=ai.data_scope, production=production)
    payload = {
        "mode": eff.mode.value,
        "data_scope": eff.data_scope.value,
        "environment": ai.environment,
        "production": production,
        "assist_permitted": None,  # RBAC is not evaluable offline
        "reason": eff.reason,
    }
    _print_json(payload, compact=args.json)
    return 0


def _cluster_vip(args: argparse.Namespace) -> int:
    """Print the ``[cluster.vip]`` block resolved from local service settings (BACKLOG #1523).

    THE ONE READ OF THAT BLOCK OUTSIDE PYTHON, and the reason it exists at all.
    ``scripts/service/install-net-helper.ps1`` writes ``address``, ``interface`` and ``mask`` into
    ``mefor-net-helper.conf``, and the helper refuses any request naming values other than the ones
    in that file (ADR 0056). So the installer's three values and the engine's three values must be
    the same three values, and a TOML parser in PowerShell would be a SECOND DEFINITION of the
    block rather than a second reader of it: it would not resolve ``prefix``/``netmask`` down to the
    one wire ``mask``, and it would not refuse the switched-on-but-unusable block
    :class:`~messagefoundry.config.settings.ClusterVipSettings` refuses at load. This projects what
    the loader already resolved, so there is one parser and one definition.

    ``mask`` is the dotted-decimal netmask whichever of ``prefix`` and ``netmask`` was written, and
    is ``null`` when neither is (which an enabled block cannot be -- the loader refuses it).
    ``cluster_enabled`` is carried because ``[cluster.vip].enabled`` additionally requires
    ``[cluster].enabled``: a caller that reported "the VIP is off" without it would name the wrong
    switch to an operator who set only one of the two. ``gratuitous_arp`` and
    ``release_grace_seconds`` complete the block for an operator reading the human form -- no
    installer reads them, so ``test_cli_cluster_vip`` asserts them rather than leaving two fields in
    a machine contract with no reader at all.

    What it prints, and what that does not cover, is what :func:`_ai_policy` states for itself, with
    ``payload`` below as the success path's fields. Exit 2 and a ``{"error": ...}`` line on a
    config that will not load, mirroring ``ai-policy``, so a caller parsing stdout as JSON sees the
    reason rather than an empty read. ``OSError`` is in the catch, and ``OSError`` is what the catch
    has to name: a ``--service-config`` that names a DIRECTORY passes ``Path.exists()`` and then
    raises on open, as ``IsADirectoryError`` on POSIX and as ``PermissionError`` on Windows (measured
    2026-09-20: ``[Errno 13] Permission denied``) -- which is the platform this installer runs on, so
    narrowing this to the POSIX spelling would put the traceback back on every node that has one. It
    is an easy typo for the file inside the directory, and a traceback there would leave stdout empty
    and the caller reporting "printed nothing" instead of the reason.

    A VALIDATION ERROR IS RENDERED, NEVER STRINGIFIED. ``str(ValidationError)`` carries
    ``input_value=`` for each failing field, and an ``after``-mode section validator's input is the
    whole section mapping -- so a ``[store]`` missing ``server`` renders the env-supplied
    ``MEFOR_STORE_PASSWORD`` into this line. The installer then puts that line in a ``throw``
    (``Get-VipSettings``: "Could not read [cluster.vip]: ..."), which lands in the operator's
    transcript and in whatever captured the install.
    :func:`~messagefoundry.config.settings.settings_error_detail` drops pydantic's ``input`` but not
    a value an error's own message quotes, and its docstring names at least some messages that quote
    one. ``tests/test_cli_settings_error_render.py`` pins the renderer on this
    arm; ``tests/test_cli_cluster_vip.py`` pins the absence of a planted env secret."""
    from pydantic import ValidationError

    from messagefoundry.config.settings import load_settings, settings_error_detail

    try:
        settings = load_settings(config_path=args.service_config)
    except (FileNotFoundError, ValueError, ValidationError, OSError) as exc:
        print(json.dumps({"error": settings_error_detail(exc)}))
        return 2

    vip = settings.cluster.vip
    payload = {
        "enabled": vip.enabled,
        "cluster_enabled": settings.cluster.enabled,
        "address": vip.address,
        "interface": vip.interface,
        "mask": vip.mask,
        "gratuitous_arp": vip.gratuitous_arp,
        "release_grace_seconds": vip.release_grace_seconds,
    }
    _print_json(payload, compact=args.json)
    return 0


def _check(args: argparse.Namespace) -> int:
    """Commit/CI gate: exit 0 iff every *required* check passed (advisory failures only print)."""
    from messagefoundry.checks import run_checks

    resolved = _resolve_offline_anchor(args, defer_missing_service_config=True)
    if isinstance(resolved, int):
        return resolved
    config_dir, service_config = resolved
    # ADR 0050 §3 / AC-6: when --service-config or --project-root is supplied, the explicit service
    # config takes precedence and check's messagefoundry.toml upward-walk is suppressed; with neither,
    # service_config is None and _find_service_toml keeps its legacy walk (no regression for the
    # documented `messagefoundry check --config config` invocation).
    report = run_checks(
        config_dir,
        messages_dir=args.messages,
        run_lint=not args.no_lint,
        strict_handler_security=args.strict_handler_security,
        handler_security_allow=frozenset(args.handler_security_allow or ()),
        service_config=service_config,
        suppress_service_toml_search=args.project_root is not None,
        # The root was already used to anchor --config/--service-config and to REQUIRE that
        # <root>/<env_dir>/<env>.toml exists; pass it on so the build check READS the values from there
        # too, rather than from wherever the shell happens to be (BACKLOG #1062).
        project_root=args.project_root,
        allow_empty_config=args.allow_empty_config,
        # BACKLOG #3063 item 2: _resolve_offline_anchor picked the project root's file, which serve
        # with the same flags may not read; run_checks names the difference on each settings line.
        service_config_from_root=args.service_config is None and service_config is not None,
        # Vault BACKLOG #2355: the settings legs read --env as serve reads its own.
        env=args.env,
    )
    if args.json:
        _print_json(report.to_json(), compact=True)
    else:
        for r in report.results:
            status = "skip" if r.skipped else ("ok" if r.ok else "FAIL")
            tag = "" if r.required else " (advisory)"
            line = f"{status:>4}  {r.name}{tag}"
            print(f"{line}: {r.detail}" if r.detail else line)
        print("PASS" if report.ok else "FAIL: a required check failed")
    return 0 if report.ok else 1


def _connection(args: argparse.Namespace) -> int:
    """Manage the data-authored ``connections.toml`` (ADR 0007): ``list`` to populate the VS Code
    editor, ``upsert``/``remove`` to save (a developer can also hand-edit the file). ``upsert``/
    ``remove`` validate the whole config dir (structure + connector/egress build-check) BEFORE
    persisting, so a refused edit never touches the file. Offline: touches no network, starts no
    server."""
    import os
    from pathlib import Path

    from messagefoundry.checks import INSECURE_BIND_FLAG, insecure_bind_note
    from messagefoundry.config import connections_edit
    from messagefoundry.config.ai_policy import SecurityEnforcement
    from messagefoundry.config.environments import (
        load_environment_values,
        resolve_values_base_dir,
    )
    from messagefoundry.config.retention_classification import (
        BODY_ACKNOWLEDGEMENT_SETTING,
        judge_keep_forever_overrides,
    )
    from messagefoundry.config.settings import (
        BLOCK_UNLISTED_OUTBOUND_IN_FORCE,
        hop_posture_from_ai,
        insecure_bind_escape,
        settings_file_path,
    )
    from messagefoundry.config.wiring import API_LISTENER_LABEL, WiringError, load_config
    from messagefoundry.pipeline.wiring_runner import build_check_registry

    if args.direction is not None and args.action != "remove":
        # Only `remove` reads it; an upsert takes its direction from the connection JSON.
        return _emit_error("--direction applies only to `connection remove`", as_json=args.json)

    if args.action == "schema":
        # Describes the ENGINE, not a workspace: no --config, no load_config. A schema fetch must not
        # fail because some unrelated module in the user's config dir does not import, and it must
        # not trip the Windows config-source trust check (ADR 0036) merely to draw a form.
        from messagefoundry.config.connection_schema import build_schema

        _print_json(build_schema(), compact=args.json)
        return 0

    if args.action == "list":
        try:
            entries = connections_edit.list_connections(args.config)
        except (OSError, WiringError) as exc:
            return _emit_error(str(exc), as_json=args.json)
        _print_json(entries, compact=args.json)
        return 0

    # upsert / remove: validate the candidate dir against this instance's [egress] allowlist + active
    # environment before persisting, so a GUI edit pointing at a non-allowlisted host fails at edit
    # time exactly as it would at reload.
    # A blank --service-config would name the working directory itself, and the open then fails
    # with an OS error that does not say the name was blank. The IDE passes a blank
    # messagefoundry.serviceConfig setting through (vault BACKLOG #2908), so refuse it by name.
    if args.service_config is not None and not args.service_config.strip():
        return _emit_error(
            "--service-config is blank; name the instance's settings file "
            "(in the VS Code extension, the messagefoundry.serviceConfig setting)",
            as_json=args.json,
        )
    # Rendered, never stringified (vault BACKLOG #2760): see `_load_service_settings`.
    settings, detail = _load_service_settings(args.service_config)
    if settings is None:
        return _emit_error(detail or "could not load the service settings", as_json=args.json)
    env_name = settings.ai.environment
    # Anchor environments/<env>.toml the same way serve does (honor [environments].base_dir), so a
    # GUI/CLI edit validates against the same env() values the running instance will resolve.
    from messagefoundry.engine_secrets import SecretsDirectoryError

    try:
        env_values = (
            load_environment_values(
                base_dir=resolve_values_base_dir(settings.environments.base_dir, cwd=Path.cwd()),
                dir_name=settings.environments.dir,
                environment=env_name,
                environ=os.environ,
            )
            if env_name is not None
            else {}
        )
    except (ValueError, RecursionError, OSError) as exc:
        # Vault BACKLOG #2595: a MEFOR_VALUE_* file the secrets directory cannot supply names the
        # file and never a value, so it is printed as the refusal it is. Anything else from the read
        # is a malformed or unreadable value file, reported the way serve's reader reports it,
        # through safe_exc, rather than as a traceback the IDE bridge sees as no output.
        if isinstance(exc, SecretsDirectoryError):
            return _emit_error(str(exc), as_json=args.json)
        from messagefoundry.redaction import safe_exc

        return _emit_error(f"could not read environment values: {safe_exc(exc)}", as_json=args.json)

    def validate(config_dir: Path) -> None:
        # allow_empty: this is an AUTHORING surface, and removing the last connection is a legitimate
        # editing step, not an invalid edit (BACKLOG #1648). Refusing here would leave an operator
        # unable to clear connections.toml through the CLI/GUI at all — they would have to hand-edit
        # the file the tool exists to own. The empty-graph refusal stays where the graph is RUN or
        # GATED: load_config's default, the engine reload, and `messagefoundry check`.
        registry = load_config(config_dir, allow_empty=True)
        build_check_registry(
            registry,
            inbound_bind_host=settings.inbound.bind_host,
            env_values=env_values,
            egress=settings.egress,
            # Reserve the configured API listener so an edit that puts an inbound on the API's port is
            # rejected here, before it persists — same check the running engine applies.
            reserved_bindings=((API_LISTENER_LABEL, settings.api.host, settings.api.port),),
            # #200 (ADR 0092): key the posture-keyed insecure-hop refusal on THIS instance's derived
            # posture, so an edit adding a cleartext-egress hop is refused at edit time exactly as at
            # reload — rather than defaulting wrong (strictest) and failing an otherwise-valid non-prod edit.
            posture=hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement),
            # #190 (ADR 0093): resolve internal-outbound TLS hops against the [tls] internal-CA anchor at
            # edit-time build-check exactly as at reload (None-safe: default system policy = no-op).
            trust_anchor_policy=settings.tls.policy(),
            # Vault BACKLOG #2622 item 1: the inbound exposure gates read serve's cleartext escape,
            # so pass the settings half serve folds in. This command takes no
            # --allow-insecure-bind, for the reason `_check_build` in checks.py gives for `check`
            # (BACKLOG #3063 item 1, a Manager ruling).
            allow_insecure_bind=insecure_bind_escape(settings),
        )
        # Vault BACKLOG #2368: a connection's own keep-forever retention override is refused here
        # as the engine's registry guard refuses it, so an edit a reload would reject is not
        # written. Refusal only: the guard's AUDIT line belongs to a graph load.
        verdict = judge_keep_forever_overrides(
            registry,
            acknowledged=settings.retention.allow_unbounded_phi,
            enforcing=settings.security.enforcement is SecurityEnforcement.ENFORCE,
            env_name=env_name,
        )
        if verdict.refusal is not None:
            raise WiringError(verdict.refusal)

    try:
        if args.action == "upsert":
            raw = args.data if args.data is not None else sys.stdin.read()
            obj = _load_operator_json(raw, "connection JSON")
            result = connections_edit.upsert_connection(args.config, obj, validate=validate)
        else:  # remove
            if not args.name:
                return _emit_error("--name is required for `connection remove`", as_json=args.json)
            result = connections_edit.remove_connection(
                args.config, args.name, validate=validate, direction=args.direction
            )
    except _OperatorJsonError as exc:
        return _emit_error(str(exc), as_json=args.json)
    except WiringError as exc:
        message = str(exc)
        if connections_edit.SHARED_NAME_REFUSAL in message:
            message += ": pass --direction inbound or --direction outbound"
        # At least these three refusals say which settings file the edit was checked against and
        # what to change there: the deny default's unlisted outbound (vault BACKLOG #2605), the
        # keep-forever retention refusal (vault BACKLOG #2368) and the exposure refusal. They say it
        # whether or not --service-config named the file (vault BACKLOG #2908).
        advice = None
        if BLOCK_UNLISTED_OUTBOUND_IN_FORCE in message:
            advice = "list the refused destination's host in that file's [egress] allowed_* list for its transport"
        elif BODY_ACKNOWLEDGEMENT_SETTING in message:
            advice = (
                f"{BODY_ACKNOWLEDGEMENT_SETTING} and [security].enforcement are read from that file"
            )
        elif INSECURE_BIND_FLAG in message:
            # BACKLOG #3063 item 7: the exposure refusal names serve's flag, which this command
            # does not take (item 1), so say which escape it does read and where it was read from.
            message = insecure_bind_note(message, "connection")
            advice = "the cleartext escape is read from that file's [security] settings"
        if advice is not None:
            # The path load_settings read, made absolute but not resolved: resolve() follows links
            # and can turn a mapped drive into a UNC name the operator never typed.
            read_from = settings_file_path(args.service_config).absolute()
            if args.service_config is None:
                # load_settings falls back to ./messagefoundry.toml, so say which case this was.
                read = (
                    f"against {read_from}, the settings file in the working directory"
                    if read_from.is_file()
                    else "with no instance settings file, since none was found"
                )
                message += (
                    f". No --service-config was given, so this edit was checked {read}. Pass "
                    f"--service-config <path to the instance's messagefoundry.toml>, and {advice}"
                )
            else:
                message += (
                    f". This edit was checked against {read_from}, the file --service-config "
                    f"named, with any MEFOR_* environment override applied over it; {advice}"
                )
        return _emit_error(message, as_json=args.json)
    except OSError as exc:
        return _emit_error(str(exc), as_json=args.json)
    _print_json(result, compact=args.json)
    return 0


def _codeset(args: argparse.Namespace) -> int:
    """Manage ``codesets/*.csv`` translation tables: ``list`` / ``show`` to populate the VS Code grid,
    ``upsert`` / ``rename`` / ``remove`` to save (a developer can also hand-edit the files). Offline:
    touches no network, starts no server, loads no config modules — validating a code set means
    "does this file load as a CodeSet", done by re-running the code_sets.py loader on the candidate.
    ``upsert`` loads an owner-only candidate ``.csv`` and replaces the live file only if it loads."""
    from messagefoundry.config import codeset_edit
    from messagefoundry.config.code_sets import CodeSetError, load_code_set
    from messagefoundry.config.wiring import WiringError

    # The pre-replace check is the REAL loader on the candidate (no egress/env build-check — a code
    # set is standalone data): if the candidate .csv doesn't load, the live file is never touched.
    def validate(path: Path) -> None:
        load_code_set(path)

    try:
        if args.action == "list":
            entries = codeset_edit.list_code_sets(args.config)
            _print_json(entries, compact=args.json)
            return 0
        if args.action == "show":
            if not args.name:
                return _emit_error("--name is required for `codeset show`", as_json=args.json)
            detail = codeset_edit.show_code_set(args.config, args.name)
            _print_json(detail, compact=args.json)
            return 0
        if args.action == "upsert":
            raw = args.data if args.data is not None else sys.stdin.read()
            detail = _load_operator_json(raw, "code set JSON")
            if not isinstance(detail, dict):
                return _emit_error("code set: input must be a JSON object", as_json=args.json)
            fmt = detail.get("format")
            if fmt is not None and fmt != "csv":
                return _emit_error(
                    f"code set: only CSV code sets are editable here (got format {fmt!r})",
                    as_json=args.json,
                )
            result = codeset_edit.upsert_code_set(
                args.config,
                detail.get("name"),
                detail.get("columns"),
                detail.get("rows", []),
                validate=validate,
                # Create-intent (#240) from the editName signal: the grid editor passes `--name
                # <editName>` on an EDIT of an existing stem (overwrite is the intent) and OMITS it when
                # CREATING a new table — so an absent `--name` is a create and refuses to silently
                # overwrite an existing code set (mirrors the wizard/form collision refusal, PR #1081).
                create=args.name is None,
            )
        elif args.action == "rename":
            if not args.name:
                return _emit_error("--name is required for `codeset rename`", as_json=args.json)
            if not args.to:
                return _emit_error("--to is required for `codeset rename`", as_json=args.json)
            result = codeset_edit.rename_code_set(
                args.config, args.name, args.to, validate=validate
            )
        else:  # remove
            if not args.name:
                return _emit_error("--name is required for `codeset remove`", as_json=args.json)
            result = codeset_edit.remove_code_set(args.config, args.name, validate=validate)
    except _OperatorJsonError as exc:
        return _emit_error(str(exc), as_json=args.json)
    except (WiringError, CodeSetError, OSError) as exc:
        # codeset_edit raises WiringError for its own (pre-write) validation, but the post-write
        # reload callback calls load_code_set() directly, which raises the loader's own CodeSetError
        # (a sibling of WiringError, not a subclass). Catch both so a post-write reload rejection is
        # surfaced as {"error": ...} for the IDE rather than crashing with no JSON on stdout.
        return _emit_error(str(exc), as_json=args.json)
    _print_json(result, compact=args.json)
    return 0


def _verify(args: argparse.Namespace) -> int:
    """On-box deployment acceptance (ADR: wheel-only verifier). Host/store/smoke/manual checks; exits
    0 iff none FAIL/ERROR (MANUAL/SKIP don't fail). The self smoke is side-effect-free (dry-run); the
    live smoke MLLP-sends one synthetic message to a running engine."""
    from pathlib import Path

    from messagefoundry.verify.report import (
        exit_code,
        render_console,
        render_json,
        render_markdown,
    )
    from messagefoundry.verify.runner import ALL_SECTIONS, run_verify

    sections = None
    if args.section:
        sections = [s.strip().lower() for s in args.section.split(",") if s.strip()]
        unknown = [s for s in sections if s not in ALL_SECTIONS]
        if unknown:
            print(
                f"unknown section(s): {', '.join(unknown)}; choices: {', '.join(ALL_SECTIONS)}",
                file=sys.stderr,
            )
            return 2

    results = run_verify(
        config_dir=args.config,
        service_config=args.service_config,
        sections=sections,
        smoke_mode=args.smoke,
        engine_host=args.engine_host,
        mllp_port=args.mllp_port,
        inbound=args.inbound,
        check_disposition=args.check_disposition,
        disposition_timeout=args.disposition_timeout,
        smoke_tls=args.smoke_tls,
        smoke_tls_ca=args.smoke_tls_ca,
        fed_id_token=args.fed_id_token,
        fed_jwks=args.fed_jwks,
        fed_nonce=args.fed_nonce,
    )
    print(render_console(results))
    if args.report_md:
        Path(args.report_md).write_text(render_markdown(results), encoding="utf-8")
    if args.report_json:
        Path(args.report_json).write_text(render_json(results), encoding="utf-8")
    return exit_code(results)


def _support_bundle(args: argparse.Namespace) -> int:
    """Write a support zip (#49) with :func:`messagefoundry.support.build_bundle`. The argparse
    help above names the members, the manifest's ``phi_contract`` states the log-tail residual, and
    ``docs/PHI.md`` stream 14 is the record (BACKLOG #1475, #5385). The status
    snapshot + log tail come from the service settings, the config summary from ``--config``."""
    from pydantic import ValidationError

    from messagefoundry.config.anchor import anchor_settings_store_path
    from messagefoundry.config.settings import load_settings, settings_error_detail
    from messagefoundry.support import build_bundle

    settings = None
    try:
        settings = load_settings(config_path=args.service_config)
    except FileNotFoundError:
        # An explicit --service-config that doesn't exist is a user error; a default (None) just means
        # "no settings" — the bundle then carries version + config summary only.
        if args.service_config is not None:
            print(f"error: service config not found: {args.service_config}", file=sys.stderr)
            return 2
    except OSError as exc:
        # An explicit --service-config that cannot be read (a directory named as the file: see
        # `_load_service_settings`) is the same user error as one that does not exist.
        if args.service_config is not None:
            print(
                f"error: cannot read --service-config: {settings_error_detail(exc)}",
                file=sys.stderr,
            )
            return 2
        print(
            f"warning: could not load service settings ({settings_error_detail(exc)}); "
            "status/log omitted",
            file=sys.stderr,
        )
    except (ValueError, ValidationError) as exc:
        # A broken settings file shouldn't block the bundle, but warn so the operator knows the status
        # snapshot/log tail are absent because of it. Rendered, never stringified (vault BACKLOG
        # #2760): see `_load_service_settings`.
        print(
            f"warning: could not load service settings ({settings_error_detail(exc)}); "
            "status/log omitted",
            file=sys.stderr,
        )

    # The status snapshot reads the store serve opens, not one beside the working directory
    # (BACKLOG #5927). A no-op when the settings did not load.
    anchor_settings_store_path(settings, cwd=Path.cwd())
    kwargs: dict[str, Any] = {"config_dir": args.config, "settings": settings}
    if args.log_tail_lines is not None:
        kwargs["log_tail_lines"] = args.log_tail_lines
    try:
        result = build_bundle(args.out, **kwargs)
    except OSError as exc:
        print(f"error: could not write support bundle: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote support bundle to {result.path} ({len(result.members)} members):")
    for name in result.members:
        print(f"  {name}")
    return 0


def _alert(args: argparse.Namespace) -> int:
    """Manage the operator-authored ``[[alerts.rules]]`` in the service-settings TOML (ADR 0014):
    ``list`` to populate the VS Code editor, ``add``/``remove`` to save (a developer can also hand-
    edit the file). ``add``/``remove`` re-load the whole settings file BEFORE persisting and roll
    back on failure. Offline: touches no network, starts no server. Rules apply on engine restart
    (the settings TOML is read at startup, not by ``POST /config/reload``)."""
    from pydantic import ValidationError

    from messagefoundry.config import alerts_edit
    from messagefoundry.config.settings import AlertRule, SectionNameEnvError, load_settings
    from messagefoundry.pipeline.alert_sinks import (
        check_rule_recipients,
        configured_alert_transport_names,
    )
    from messagefoundry.transports.email import checked_sender

    path = args.service_config

    if args.action == "list":
        try:
            rules = alerts_edit.list_rules(path)
        except (OSError, alerts_edit.AlertRuleError) as exc:
            return _emit_error(str(exc), as_json=args.json)
        _print_json(rules, compact=args.json)
        return 0

    validate = _post_write_settings_check(alerts_edit.AlertRuleError)

    try:
        if args.action == "add":
            raw = args.data if args.data is not None else sys.stdin.read()
            obj = _load_operator_json(raw, "alert rule JSON")
            try:
                new_rule = AlertRule.model_validate(obj)
            except ValidationError as exc:
                return _emit_error(f"invalid alert rule: {exc}", as_json=args.json)
            # Routing cross-check at AUTHORING time. notifier_from_settings refuses a rule that routes to
            # an unconfigured transport, but that fires at the next START — so without this the editor
            # happily writes a rule that bricks the following boot with no diagnostic here. Scoped to the
            # rule being ADDED (not every rule in the file) so a file that already contains a bad rule can
            # still be repaired with `alert remove` instead of being wedged shut.
            routed = set(new_rule.transports or [])
            for step in new_rule.escalate:
                routed |= set(step.transports or [])
            if routed:
                # Only a rule that NAMES a transport can be refused, so only that case needs the settings
                # file — which keeps `alert add` working against a file that does not exist yet (the
                # from-scratch create path, where a rule routing nowhere is still perfectly valid).
                try:
                    configured = configured_alert_transport_names(
                        load_settings(config_path=path).alerts
                    )
                except SectionNameEnvError:
                    raise  # to the handler below; why: SectionNameEnvError's docstring
                except (OSError, ValueError):
                    configured = (
                        set()
                    )  # unreadable/absent settings file → nothing is configured yet
                unknown = sorted(routed - configured)
                if unknown:
                    return _emit_error(
                        f"alert rule routes to unconfigured transport(s) {unknown}; this instance "
                        f"configures {sorted(configured) or 'none'}. Configure [alerts].webhook_url, or "
                        "email_smtp_host + email_from + email_to (all three), before adding the rule — "
                        "otherwise the engine refuses to start.",
                        as_json=args.json,
                    )
            # The same reason for a recipient override: notifier_from_settings checks it against the
            # email address rule at the next start (vault BACKLOG #2870).
            if new_rule.recipients or any(step.recipients for step in new_rule.escalate):
                try:
                    alerts = load_settings(config_path=path).alerts
                except SectionNameEnvError:
                    raise  # to the handler below; why: SectionNameEnvError's docstring
                except (OSError, ValueError):
                    alerts = None  # no settings yet, so no email transport sends the override
                if (
                    alerts is not None
                    and alerts.email_from
                    and "email" in configured_alert_transport_names(alerts)
                ):
                    try:
                        # The sender first, so a bad email_from is named as such, not as the rule.
                        checked_sender("[alerts].email_from", alerts.email_from)
                        check_rule_recipients(new_rule, alerts.email_from, "alert rule")
                    except ValueError as exc:
                        return _emit_error(
                            f"{exc}; otherwise the engine refuses to start.", as_json=args.json
                        )
            result = alerts_edit.add_rule(path, obj, validate=validate)
        else:  # remove
            if args.index is None:
                return _emit_error("--index is required for `alert remove`", as_json=args.json)
            result = alerts_edit.remove_rule(path, args.index, validate=validate)
    except _OperatorJsonError as exc:
        return _emit_error(str(exc), as_json=args.json)
    except (alerts_edit.AlertRuleError, FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(str(exc), as_json=args.json)
    _print_json(result, compact=args.json)
    return 0


def _security(args: argparse.Namespace) -> int:
    """Show / set the ``[security]`` posture in the service-settings TOML (ADR 0118): ``show`` populates
    the VS Code ``[security]`` editor (resolved values + which are explicitly set + the secure defaults +
    the active loosenings); ``set`` saves an update JSON (a ``null`` value resets a switch to its secure
    default). ``set`` re-loads the whole settings file BEFORE persisting — which also **rejects the
    relocated legacy keys** — so a refused edit never touches the file. Offline; applies on the next
    engine restart."""
    from pydantic import ValidationError

    from messagefoundry.config import security_edit
    from messagefoundry.config.settings import (
        _SECURITY_PASSTHROUGH,
        AuthSettings,
        SecuritySettings,
        ServiceSettings,
        _auth_default,
        _auth_limit_loosenings,
        _env_overrides,
        security_loosenings,
    )

    path = args.service_config

    def _posture(
        sec: SecuritySettings, saved: ServiceSettings | None = None, *, degraded: str | None = None
    ) -> dict[str, object]:
        """The loosening list for ``sec`` and its scope marker.

        This subcommand edits [security], but security_loosenings() also reports the other sections'
        deviations (ADR 0148: one posture), so they are resolved from the whole file: ``saved``, the
        candidate `set` validated and wrote, or else a load of the file as it is now. If the file
        will not load -- it may be invalid OUTSIDE [security], which must not break `security show`
        -- they fall back to the shipped defaults and the `loosenings_partial` marker SAYS SO, with
        WHY (vault BACKLOG #2600): a stray MEFOR_<SECTION>_<KEY> variable in this shell refuses the
        load, and a bare `true` sent the reader to a file that was fine. The reason is rendered by
        settings_error_detail, which hides the refused input but prints each validator's message;
        its docstring says which messages quote a value.

        The [auth] copies of the [security] switches are taken from ``sec`` (vault BACKLOG #2600).
        The registry reads the two session limits off those copies, and the load fills them from
        the file AND the environment, while ``sec`` is an authored [security] with no environment
        layer: the file's for `show`, the saved candidate's for `set` (or, when ``degraded`` is
        set, the [security] checked before the edit). Unmatched, a shell variable
        named a limit `values` did not show with nothing saying where it came from, a shell variable
        or the shipped-default fallback hid one `values` did show, and
        a `set` preview paired with the pre-edit load missed a new loosening. A switch ``sec``
        leaves unset takes the [auth] field's shipped default, as a load with no MEFOR_SECURITY_*
        variable leaves it, not ``sec``'s default: the two are separate literals, which
        tests/test_security_cli.py pins equal for the session limits.

        The two session limits are also read off the load, and a loosening only the load sees is
        named after the authored entries (vault BACKLOG #2600). docs/SECURITY-LOOSENING.md, the
        idle-limit entry, says when one is named and how it is labelled.

        ``degraded`` is why ``sec`` is not the [security] the caller meant to report, as when `set`
        could not re-read the [security] it saved. It marks the report partial, and is the reason
        given; `set` passes ``saved`` with it, so the load below does not run."""
        full: ServiceSettings | None = saved
        partial_reason: str | None = degraded
        # An ABSENT file is not a degraded read -- the shipped defaults ARE the effective posture
        # there, and `security show` is expected to work offline before any config exists.
        if full is None and Path(path).exists():
            # The shared load: its catch is the specific ways a settings file fails to resolve, and
            # anything else is a programming error that surfaces.
            full, partial_reason = _load_service_settings(path)
        # Only a real load carries the environment layer; the fallback below is shipped defaults.
        loaded = full is not None
        if full is None:
            full = ServiceSettings()
        auth = full.auth.model_copy(
            update={
                field: (
                    getattr(sec, switch) if switch in sec.model_fields_set else _auth_default(field)
                )
                for switch, section, field in _SECURITY_PASSTHROUGH
                if section == "auth"
            }
        )

        # This CLI reads a SETTINGS file and never loads the connection graph — nor does it open the
        # store — so it can see NEITHER the per-connection declarations NOR the two store
        # observations (#1008 privilege, #1905 audit-chain keying). It passes empty lists and None and
        # declares BOTH gaps
        # in `loosenings_scope` below, instead of reporting a settings-only view as if it were the whole
        # posture. GET /security/posture is the complete surface; `messagefoundry check` adds the
        # connection-scoped entries but opens no store either. The remote-debugging reading (vault
        # BACKLOG #2700), the start-up reading (vault BACKLOG #2701) and the service-environment
        # reading (vault BACKLOG #2595) are facts about the ENGINE process, and this command is
        # another process, so it passes None for those too.
        def registry(auth_view: AuthSettings) -> list[tuple[str, str]]:
            return security_loosenings(
                sec,
                full.store,
                auth_view,
                full.alerts,
                full.secret_rotation,
                cleartext_hops=(),
                expiry_relaxed_hops=(),
                hostname_unchecked_hops=(),
                query_credential_hops=(),
                unverified_db_hops=(),
                attested_hops=(),
                revocation_attested_hops=(),
                path_form_fhir_hops=(),
                ech_cleartext_sidecar_hops=(),
                listener_trusted_proxy_hops=(),
                api=full.api,
                approvals=full.approvals,
                cert_monitor=full.cert_monitor,
                backup=full.backup,
                secrets=full.secrets,
                ai=full.ai,
                store_privilege=None,
                audit_chain_unkeyed=None,
                remote_debug=None,
                startup=None,
                service_env=None,
            )

        loosenings = [{"switch": s, "risk": r} for s, r in registry(auth)]
        # The registry reads only the two session limits off their [auth] copies, so those are the
        # switches a loaded value can loosen behind the authored one. Where the load read a limit
        # differently, name what the loaded value loosens too, beside any authored entry, so a
        # variable in this shell is disclosed rather than silently dropped. The label names the
        # variable only when it is set; otherwise the two reads disagreed, as a concurrent edit
        # between them leaves them.
        differs = {
            switch
            for switch, section, field in _SECURITY_PASSTHROUGH
            if section == "auth"
            and switch in ("sign_out_after_idle_minutes", "max_session_hours")
            and loaded
            and getattr(full.auth, field) != getattr(auth, field)
        }
        if differs:
            import os

            for s, r in _auth_limit_loosenings(full.auth):
                if s not in differs:
                    continue
                # The names the load reads as this switch, asked of _env_overrides itself so the
                # rule cannot drift from the loader's. It folds them in environ order, later
                # winning, so the last is the one that took effect.
                variables = [
                    name
                    for name in os.environ
                    if s in _env_overrides({name: ""}).get("security", {})
                ]
                source = (
                    f"set by {variables[-1]} in this command's environment, which the whole-file "
                    "load reads over the file's [security], and which may not be the service's"
                    if variables
                    else "read differently by the whole-file load than by the [security] read "
                    "this report shows, as a concurrent edit between the two leaves it"
                )
                loosenings.append({"switch": s, "risk": f"{source}: {r}"})
        # Emitted alongside every loosening list this subcommand prints, so a reader can never mistake a
        # degraded or settings-only report for a complete one. `partial` means the sections outside
        # [security] could not be read at all (the file did not load), so they report shipped
        # defaults, or that `set` could not re-read the [security] it saved (``degraded``); the
        # scope string is the standing limitation above. It names
        # ALL the connection-scoped deviations (#333, ADR 0173) — naming only cleartext_accepted made the DECLARED
        # scope itself incomplete, which is the same defect one level up.
        #
        # BACKLOG #1852 added a FOURTH gap and it is named for that same reason. This command reads the
        # AUTHORED file; `serve --host` is a CLI override that `load_settings` folds into the [security]
        # view at load, so an engine started with an off-box --host reports `local_access_only = false` on
        # GET /security/posture while this command still shows the file's `true`. Both readings are right
        # for what they describe, and a scope marker that did not say so would send an auditor comparing
        # the two surfaces looking for a defect in one of them.
        #
        # Vault BACKLOG #2599 added a FIFTH, named for the same reason: the config-source escape is an
        # environment variable, and security_loosenings() reads it from the process that calls it. Here
        # that is the operator's shell, not the service.
        return {
            "loosenings": loosenings,
            "loosenings_partial": partial_reason is not None,
            # None unless the report is partial. Then: why it is.
            "loosenings_partial_reason": partial_reason,
            "loosenings_scope": (
                "settings only ([security]/[store]/[auth]/[alerts]/[secret_rotation]/[api]/[approvals]/"
                "[cert_monitor]/[backup]/[secrets]/[ai]); the "
                "per-connection "
                "cleartext_accepted, tls_allow_expired, tls_check_hostname, url_query_credential, "
                "generic-ODBC database TLS, "
                "tls_hop_attested, "
                "tls_revocation_attested, FHIR update_url_form, http ECH sidecar and HTTP listener "
                "trusted_proxies declarations are "
                "NOT included, and neither are the store-principal privilege and audit-chain keying "
                "observations (#1008, #1905 — this command opens no store, and neither does `check`; "
                "GET /security/posture reports both). Nor are the engine process's remote-debugging "
                "reading, its start-up reading (launch flags, start-up code, writable site "
                "directories), its Windows service-environment reading and its key custody reading "
                "(recovery_key_unproved, key_custody_non_local_account): this command is a separate "
                "process (GET /security/posture reports them). "
                "The [security] switches are the AUTHORED values, so a MEFOR_SECURITY_* "
                "variable the service carries is NOT reflected here, and neither is a "
                "`serve --host` bind override on a running engine — see `messagefoundry check` or "
                "GET /security/posture. Of the MEFOR_SECURITY_* variables in THIS command's "
                "environment, only the two session limits' are disclosed: one that sets a limit to "
                "a value other than the file's [security] value, where that value is itself a "
                "loosening, is named after the authored entries, labelled with the variable. One "
                "equal to the file's value, or one whose value is no loosening, adds no entry, and "
                "at least the require_mfa and block_unlisted_outbound variables are never named. "
                "That needs a whole-file load that ran and succeeded: `show` on an absent file runs "
                "none and names none, and neither does a `set` that changed no key where no file "
                "exists, since it writes none, while `set` on a new file loads what it wrote and "
                "names it. "
                "The other sections are read as the whole-file load "
                "resolves them, so a MEFOR_<SECTION>_<KEY> variable in THIS command's environment "
                "counts there, which may not be the service's. One entry is not read from the "
                "file at all: "
                "MEFOR_ALLOW_INSECURE_CONFIG_SOURCE is reported from the environment of THIS command, "
                "which may not be the service's, so it can appear here beside an `enforce` file, or be "
                "absent here while the service carries it — GET /security/posture reads the engine's own"
            ),
        }

    if args.action == "show":
        try:
            raw = security_edit.read_security(path)
            resolved = SecuritySettings.model_validate(raw)
        except (OSError, security_edit.SecurityEditError) as exc:
            return _emit_error(str(exc), as_json=args.json)
        except ValidationError as exc:
            return _emit_error(f"invalid [security] in {path}: {exc}", as_json=args.json)
        _print_json(
            {
                "values": resolved.model_dump(),
                "set": sorted(raw.keys()),
                "defaults": SecuritySettings().model_dump(),
                **_posture(resolved),
            },
            compact=args.json,
        )
        return 0

    # Also how a relocated legacy key is refused at edit time rather than at the next start.
    saved: list[ServiceSettings] = []
    saved_sec: list[SecuritySettings] = []
    reread_failed: list[str] = []
    check_candidate = _post_write_settings_check(security_edit.SecurityEditError, keep=saved)

    def validate(candidate: Path) -> None:
        # Only the last run counts, so a second run cannot pair a stale outcome with a fresh one.
        saved_sec.clear()
        reread_failed.clear()
        check_candidate(candidate)
        # The [security] of the very text that was validated, read under the edit lock, so a
        # concurrent edit between the pre-check read below and the lock cannot pair a stale
        # [security] with this candidate's other sections. This read is for the report only and
        # must not refuse an edit the whole-file load accepted, so a [security] that fails alone
        # (a MEFOR_SECURITY_* variable overrides its bad value), or a read of the candidate that
        # raises, falls back to the pre-check view, and the report says it is partial and why.
        try:
            saved_sec.append(
                SecuritySettings.model_validate(security_edit.read_security(candidate))
            )
        except (ValueError, OSError) as exc:  # ValidationError, SecurityEditError are ValueErrors
            # The type only: a validation or read error's text can quote the file's values.
            reason = (
                f"the saved [security] could not be re-read for the report ({type(exc).__name__}), "
                "so the loosenings are reported from the [security] checked before the edit"
            )
            logging.getLogger(__name__).warning("security set: %s", reason)
            reread_failed.append(reason)

    try:
        data = args.data if args.data is not None else sys.stdin.read()
        updates = _load_operator_json(data, "security update JSON")
        if not isinstance(updates, dict):
            return _emit_error(
                "security updates must be a JSON object {key: value}", as_json=args.json
            )
        # Precise per-field error before we touch the file: validate the merged [security] view.
        merged = dict(security_edit.read_security(path))
        for key, value in updates.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        try:
            sec = SecuritySettings.model_validate(merged)
        except ValidationError as exc:
            return _emit_error(f"invalid [security] value: {exc}", as_json=args.json)
        result = security_edit.set_security(
            path, updates, validate=validate, check_resets=_refuse_unknown_security_resets
        )
        # The candidate the write validated, so the preview reports the posture the edit left.
        view = saved_sec[-1] if saved_sec else sec
        degraded = reread_failed[-1] if reread_failed else None
        result.update(_posture(view, saved[-1] if saved else None, degraded=degraded))
    except _OperatorJsonError as exc:
        return _emit_error(str(exc), as_json=args.json)
    except (security_edit.SecurityEditError, FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(str(exc), as_json=args.json)
    _print_json(result, compact=args.json)
    return 0


def _refuse_unknown_security_resets(keys: list[str]) -> None:
    """The ``check_resets`` the ``security set`` CLI gives :func:`security_edit.set_security`: refuse
    a null reset of a key [security] does not define (BACKLOG #5327). The editor calls it with the
    null-reset keys the file does not carry, before its edit lock and again under it, so another
    edit taking the same lock cannot let a misspelled reset through as unchanged. Such a reset would change nothing, and reporting
    it as done would leave the loosening the operator meant to reset in place. A non-null unknown
    key is refused by the whole-file load; a null one never reaches it."""
    from messagefoundry.config.security_edit import SecurityEditError
    from messagefoundry.config.settings import (
        SecuritySettings,
        _removed_keys_for,
        _unknown_key_report,
        _unknown_keys,
    )

    unknown = list(_unknown_keys("security", SecuritySettings, dict.fromkeys(keys)))
    if not unknown:
        return
    # A removed key is named with the loader's own refusal for it, never a nearest spelling: for
    # require_sign_in that would be require_mfa, another switch. It is built directly from the
    # arguments, so the refusal names no environment variable.
    refusals = _removed_keys_for(SecuritySettings)
    removed = [refusals[key] for _table, key, _near in unknown if key in refusals]
    typos = [item for item in unknown if item[1] not in refusals]
    parts = [
        "refused, nothing written: a null value resets a [security] key, and resetting a key "
        "that is neither a [security] key nor set in the file would change nothing."
    ]
    if typos:
        parts.append(
            f"Not a [security] key: {_unknown_key_report(typos)}. Check the spelling against "
            "docs/CONFIGURATION.md."
        )
    parts.extend(removed)
    raise SecurityEditError(" ".join(parts))


def _key_unresolved() -> tuple[type[Exception], ...]:
    """What ``open_store`` raises when the store key the settings name cannot be resolved: an
    unreadable key file, or a key provider (Vault, Transit) that refuses or cannot be reached.

    Each is raised while the key is resolved, before the store reads a row, so nothing a database
    holds can cause one. Their texts name settings, environment variables and files, never a key.
    So is a cipher the settings cannot build, a key that is not base64 of 32 bytes among them
    (``StoreCipherConfigError``, vault BACKLOG #3054, item 8).
    Imported here, not at module level, so the CLI's import cost stays where it is."""
    from messagefoundry.secrets_dpapi import DpapiError, DpapiUnavailable
    from messagefoundry.store.base import StoreCipherConfigError
    from messagefoundry.store.keyprovider import KeyProviderError

    return (KeyProviderError, DpapiError, DpapiUnavailable, StoreCipherConfigError)


def _emit_key_unresolved(exc: Exception, *, as_json: bool) -> int:
    """Report one of :func:`_key_unresolved`'s errors and return 2, could not start: for
    ``cipher-audit``, ``backup``, ``restore-verify`` and ``restore`` (BACKLOG #3471; the last
    three reached the dispatch floor and exited 1, which ``restore-verify`` gives a FAIL).

    Through ``codec_safe_str``, as rotate-key prints it, so a codec error from a key source names
    no byte of what it decoded."""
    from messagefoundry.redaction import codec_safe_str

    _emit_error(
        f"the store key or cipher could not be resolved: {codec_safe_str(exc)}", as_json=as_json
    )
    return 2


class _StoreOpenRefused(RuntimeError):
    """The store open refused, so the command could not start: the key the settings name could not
    be resolved (vault BACKLOG #2725), the posture refused the store hop (BACKLOG #2532) or the
    hop's own TLS settings refused it (BACKLOG #5000), or a server store's live schema falls short
    of this build's DDL batch (BACKLOG #1720). Its text is
    the refusal's, which names settings, variables, files, the hop's host, or the tables, columns
    and indexes that differ."""


def _command_hop_posture(settings: ServiceSettings) -> HopPosture | None:
    """The posture a command that opens the store passes, and hands to every hop it builds
    (BACKLOG #2532). It is never looser than the no posture these commands passed before, and never
    looser than ``serve`` at the instance's posture: each hop gets the stricter of the two.

    At ``enforce`` it is the instance's own posture, as ``serve`` derives it. Every hop check that
    reads a posture refuses there, as each did with none, and the PostgreSQL store's revocation
    guard, which does nothing with none, refuses an unrevoked off-box hop as ``serve`` does.

    At ``warn`` it is ``None``, as these commands passed before. At least these read ``None`` as
    enforcing: the Vault hops, and the SQL Server pin's anchor checks, which read the ambient
    posture for ``None`` and find none stamped on any CLI path. So an unattested off-box Vault
    stays refused, and a SQL Server pin keeps its enforcing anchor checks. Passing the ``warn``
    posture would relax each of them, and no command may loosen (Manager decision 2026-10-31, under
    the owner's delegation of 2026-10-22). A weakened store is refused whatever posture is passed,
    even with ``MEFOR_ALLOW_INSECURE_TLS`` set on an instance at ``[security].enforcement = warn``
    (vault BACKLOG #3533 item 2). The revocation guard then does nothing, so each command calls
    :func:`_warn_on_an_unrevoked_store_hop` before its open, which says when that logs. Imported here, not at module
    level, so the CLI's import cost stays where it is."""
    from messagefoundry.config.settings import hop_posture_from_ai

    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    return posture if posture.enforcing else None


def _warn_on_an_unrevoked_store_hop(settings: ServiceSettings) -> None:
    """At ``warn``, run the PostgreSQL store's revocation guard at the instance's posture, as the
    store's open runs it for ``serve``, so the command logs the same WARNING (BACKLOG #2532). At
    ``enforce`` it does nothing: the open's own guard refuses there.

    Called just before each open, and so BEFORE it: the WARNING is logged even when that open then
    refuses for its key, its cipher or its driver, and no connection is made. ``serve`` runs the
    guard inside the open, after the cipher, so it logs nothing in that case. Only a refusal of the
    command's input or arguments, before this call, logs nothing. A command that opens more than once,
    as ``admin-reset-totp`` does (twice, and a third time to record a notice whose send failed,
    BACKLOG #5634), logs it once per open. Only a verifying PostgreSQL hop has that guard. A weakened one is refused by the
    open before the guard would run, so it is skipped here. A context that cannot be built is
    skipped too: the open builds the same context and reports the error itself. At a non-enforcing
    posture the guard warns or allows and does not refuse."""
    from messagefoundry.config.settings import StoreBackend, hop_posture_from_ai

    posture = hop_posture_from_ai(settings.ai, enforcement=settings.security.enforcement)
    store = settings.store
    if (
        posture.enforcing
        or store.backend != StoreBackend.POSTGRES
        or store.trust_server_certificate
        or not store.encrypt
    ):
        return
    from messagefoundry.store.postgres import _refuse_store_revocation, _verifying_context

    try:
        context = _verifying_context(store)
    except (ValueError, OSError):
        return
    _refuse_store_revocation(host=store.server, posture=posture, context=context)


async def _open_store_or_refuse(opening: Awaitable[Store]) -> Store:
    """Await a store open, turning a key that cannot be resolved, a store hop the posture refuses
    (BACKLOG #2532), or a server store whose live schema falls short of this build's DDL batch
    (``ServerSchemaMismatchError``, BACKLOG #1720), into :class:`_StoreOpenRefused`.

    For ``audit-verify`` and ``audit-anchor``, where the dispatch floor's exit 1 is a broken chain's
    code, for ``admin-unlock``, ``admin-set-notify-email`` (vault BACKLOG #3054, item 11),
    ``admin-reset-totp``, ``admin-revoke-sessions`` (BACKLOG #2614) and ``backup``, and for
    ``rotate-key``, where it is an aborted rotation's (BACKLOG #2109). The schema refusal rolls the
    open's DDL batch back and writes no schema marker, and the command has written no store row,
    so it could not start, exit 2. Not "changed
    nothing": a SQL Server open under ``auto`` may already have switched database options on,
    before the batch; :func:`_open_refusal_left_behind` names them, and at least
    ``provision-admin`` and ``admin-reset-totp`` print it, not every caller. Its text lists the tables, columns and indexes that differ and
    the remedy, and names no row's content. ``audit-verify`` and ``audit-anchor`` open read-only,
    which runs no DDL batch and so never raises it. Only the
    OPEN is wrapped. ``open_store`` resolves the key, builds the cipher and judges the store hop
    before the backend reads a row, and a Vault hop refused there arrives as a
    ``KeyProviderError``. Under a ``vault_transit`` cipher the open also makes Transit calls after
    it has read rows, at least its at-open sweep and the audit chain's genesis MAC. The Transit
    cipher raises each of their failures as ``CipherError``, which this does not catch. Whether
    one can raise a class caught here was not traced, so read "before a row" as the intent for at
    least the key and the store hop. A malformed key is
    caught as ``StoreCipherConfigError`` and an unrevoked hop as ``InsecureHopRefused``, never as
    the bare ``ValueError`` the open raises for other reasons too. A refusal of the hop's own TLS
    settings, at least a weakened hop and a SQL Server pin (``StoreTlsRefused`` lists them), is an
    ``InsecureHopRefused``, so it is caught here too (BACKLOG #5000). Each was bare, and reached
    the dispatch floor's 1.

    The text goes through ``codec_safe_str``, never ``str(exc)``: a key source's codec error quotes
    a byte of what it decoded, and every caller prints this text.
    """
    from messagefoundry.config.tls_policy import InsecureHopRefused
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.server_schema_verify import ServerSchemaMismatchError

    try:
        return await opening
    except _key_unresolved() + (InsecureHopRefused, ServerSchemaMismatchError) as exc:
        raise _StoreOpenRefused(codec_safe_str(exc)) from exc


async def _close_store_quietly(store: Store) -> None:
    """Close ``store`` once a command has its result, at least ``audit-verify``,
    ``audit-anchor``, ``admin-unlock``, ``cipher-audit``, ``store attest-transit-bound``,
    ``store withdraw-transit-bound``, ``provision-admin``, ``admin-set-notify-email`` and
    ``admin-reset-totp``'s pre-write check. A close that fails prints a warning naming its
    class, and never replaces that result (vault BACKLOG #3054; BACKLOG #2337)."""
    try:
        await store.close()
    except Exception as exc:
        print(f"warning: closing the store failed ({type(exc).__name__})", file=sys.stderr)


def _store_label(settings: StoreSettings) -> str:
    """How a could-not-start line names the store: its path, or for a server backend, which has
    no file, ``server/database`` as the store names itself."""
    from messagefoundry.config.settings import StoreBackend

    if settings.backend == StoreBackend.SQLITE:
        return settings.path
    return f"{settings.server}/{settings.database}"


class _StoreUnreachable(RuntimeError):
    """A driver or connection error ``audit-verify``'s open raised outside its read of the chain's
    rows: "could not start", exit 2 (vault BACKLOG #3054, item 10). The error is its cause."""


class _AuditGenesisRefused(RuntimeError):
    """``audit-verify``'s open was refused by the host key provider's store id pin for the row at
    the start of the audit chain itself (``StoreGenesisRecordRefused``): a broken chain, exit 1
    (vault BACKLOG #3411 added item 20). Its text is the open's refusal, which the engine wrote."""


async def _genesis_refusal_as_broken_chain(opening: Awaitable[Store]) -> Store:
    """Await ``audit-verify``'s store open, turning a ``StoreGenesisRecordRefused`` into
    :class:`_AuditGenesisRefused` before :func:`_open_store_or_refuse` would read it, as the
    ``KeyProviderError`` it also is, as "could not start" (vault BACKLOG #3411 added item 20). Every
    other pin refusal, one over which store id the record names among them, passes through."""
    from messagefoundry.redaction import codec_safe_str
    from messagefoundry.store.store import StoreGenesisRecordRefused

    try:
        return await opening
    except StoreGenesisRecordRefused as exc:
        raise _AuditGenesisRefused(codec_safe_str(exc)) from exc


class _AuditWalkStopped(RuntimeError):
    """A key, key-provider or driver error raised while ``audit-verify`` read the chain's rows: in
    the walk, or in the open's own read of them (vault BACKLOG #3054, items 8 and 10). It does not
    mean the store finished opening. Its text is the class names of the error and its cause
    only: under Transit the error is raised for a row's MAC, and its own text is not this command's
    to print."""


def _store_error_text(exc: Exception) -> str:
    """A store error as one line that quotes no row's content: the rendering
    :func:`_emit_store_open_error` documents. The two transit-bound commands use it too, for a
    driver error at the open or at the write (BACKLOG #2337); an engine refusal goes to
    :func:`_engine_refusal_text` instead."""
    import re

    from messagefoundry.redaction import safe_exc
    from messagefoundry.store.base import driver_sqlstate

    state = driver_sqlstate(exc)
    if isinstance(exc, sqlite3.DatabaseError):
        return re.sub(r" with text '.*\Z", " (its text is not shown)", str(exc), flags=re.DOTALL)
    if state is not None:
        # The native number, read by the anchored pattern the database connector uses; never text.
        native = re.findall(r"\((\d{1,6})\)\s*\(SQL[A-Za-z]+\)", str(exc))
        return f"{type(exc).__name__} [SQLSTATE {state}]" + (
            f" native error {native[-1]}" if native else ""
        )
    return safe_exc(exc)


def _is_engine_refusal(exc: BaseException) -> bool:
    """Whether ``exc`` is a refusal the engine wrote itself (BACKLOG #2337): a ``RuntimeError``
    subclass the engine defines, such as ``SchemaNotProvisionedError``, or a plain ``RuntimeError``
    raised from engine code, as the store's refusal sites raise it. A plain one raised by a library,
    or a subclass from elsewhere such as ``NotImplementedError``, is not one. A refusal's text names
    its fix, so it is printed whole."""
    if not isinstance(exc, RuntimeError):
        return False
    if type(exc) is not RuntimeError:
        return type(exc).__module__.split(".")[0] == "messagefoundry"
    return raised_by_the_engine(exc)


def _engine_refusal_text(exc: BaseException) -> str:
    """An engine refusal's whole text, with any error it quotes from its cause chain rendered by
    :func:`_store_error_text` in place of that error's own text (BACKLOG #2337).

    A refusal such as the SQL Server open's READ_COMMITTED_SNAPSHOT check embeds the driver error
    it was raised from, and a server's text can quote a stored value. The chain is followed through
    ``__cause__``, or ``__context__`` where no cause was set. Each link that is not itself an engine
    refusal has its ``repr``, its ``str``, that ``str`` as :func:`redact_log_line` renders it, and
    each of its string arguments replaced wherever the refusal quotes them. The redacted form is
    there because the SQL Server options check quotes its driver errors that way (BACKLOG #5666).
    Every occurrence is replaced: a short cause text that also appears in the refusal's own prose
    costs that prose, which is the cheaper failure. A quotation in any other shape is not caught;
    the refusal sites themselves are unchanged."""
    from messagefoundry.support.redact import redact_log_line

    text = str(exc)
    renderings: list[str] = []
    link = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
    seen: set[int] = set()
    while isinstance(link, Exception) and id(link) not in seen:
        seen.add(id(link))
        if not _is_engine_refusal(link):
            # Longest first, so a repr is replaced before the str inside it; a placeholder keeps a
            # rendering from being matched again by a later, shorter quotation.
            quotations = {
                repr(link),
                str(link),
                redact_log_line(str(link)),
                *(a for a in link.args if isinstance(a, str)),
            }
            for quoted in sorted((q for q in quotations if len(q) > 5), key=len, reverse=True):
                if quoted in text:
                    text = text.replace(quoted, f"\x00{len(renderings)}\x00")
                    renderings.append(_store_error_text(link))
        link = link.__cause__ or (None if link.__suppress_context__ else link.__context__)
    for n, rendered in enumerate(renderings):
        text = text.replace(f"\x00{n}\x00", rendered)
    return text


def _transit_store_error_text(exc: Exception) -> str:
    """How the transit-bound commands render a store error at the open or the write (BACKLOG
    #2337): an engine refusal whole, through :func:`_engine_refusal_text`, so its remedy survives;
    anything else as :func:`_store_error_text` renders it."""
    return _engine_refusal_text(exc) if _is_engine_refusal(exc) else _store_error_text(exc)


def _is_transient_driver_error(exc: BaseException) -> bool:
    """Whether a server driver's error carries a SQLSTATE the database connector counts as
    transient, such as a deadlock victim (40001) (BACKLOG #2337)."""
    from messagefoundry.store.base import driver_sqlstate
    from messagefoundry.transports.database import _is_transient

    state = driver_sqlstate(exc)
    return state is not None and _is_transient(state)


def _write_outcome_unknown(exc: BaseException) -> bool:
    """Whether a failed write may still have committed: a lost connection (OSError, or SQLSTATE
    class 08), or 40003, "statement completion unknown" (BACKLOG #2337)."""
    from messagefoundry.store.base import driver_sqlstate

    if isinstance(exc, OSError):
        return True
    state = driver_sqlstate(exc)
    return state is not None and (state.startswith("08") or state == "40003")


def _store_on_network(settings: ServiceSettings) -> bool:
    """Whether the store is a server database reached over a connection, not a SQLite file."""
    from messagefoundry.config.settings import StoreBackend

    return settings.store.backend != StoreBackend.SQLITE


def _revoke_link_lost(exc: BaseException, *, network: bool) -> bool:
    """Whether ``admin-revoke-sessions``' failed revoke may have committed (BACKLOG #5093).

    Never on SQLite: the file has no link to lose, and a revoke that raised there rolled back.
    On a server store, an ``OSError`` raised by the revoke itself, a ``TimeoutError`` among them,
    as :func:`_write_outcome_unknown` reads one for the transit-bound commands, or a SQLSTATE of
    class 08, or 40003, "statement completion unknown", on the error or in its implicit
    ``__context__`` chain. asyncpg's command timeout covers the COMMIT too, so its
    ``TimeoutError`` can fire after the server committed. pyodbc's query timeout, SQLSTATE
    ``HYT00``, is not a ``TimeoutError`` and reads as a refusal. The chain is read for a SQLSTATE only: a rollback on a dead
    connection after a COMMIT whose link failed raises its own error with the lost link as its
    context, while a refusal raised inside an ``except OSError`` block names no lost COMMIT. An
    explicit cause or a suppressed context ends the chain: the raiser chose what it means. The
    reading is an approximation from the outside; the store does not say whether its COMMIT was
    sent."""
    from messagefoundry.store.base import driver_sqlstate

    if not network:
        return False
    if isinstance(exc, OSError):
        return True
    link: BaseException | None = exc
    seen: set[int] = set()
    while link is not None and id(link) not in seen:
        seen.add(id(link))
        state = driver_sqlstate(link)
        if state is not None and (state.startswith("08") or state == "40003"):
            return True
        # Setting a cause, by `raise ... from` or by assignment, also suppresses the context.
        link = None if link.__suppress_context__ else link.__context__
    return False


def _keyed_refusal_mismatch(mismatch: str, *, key_named: bool) -> str:
    """``cipher-audit``'s KEY_MISMATCH line behind the keyless-chain refusal (BACKLOG #1719 item
    22): the refusal's configured-key cause first where it named one, then ``mismatch``'s own
    line with what the refusal saw, an empty audit log, attached to it, and then any failure
    line :func:`~messagefoundry.store.cipher_cells.with_first_failure` added after it."""
    from messagefoundry.store.base import KEY_NAMED_UNRESOLVED
    from messagefoundry.store.cipher_cells import FIRST_FAILURE_SEPARATOR

    head, sep, tail = mismatch.partition(FIRST_FAILURE_SEPARATOR)
    cause = f"{KEY_NAMED_UNRESOLVED}: " if key_named else ""
    return (
        f"{cause}{head}. The store's audit log also reads as empty to this login, though a keyed "
        "store's holds at least its genesis row: the log may have been emptied, or its rows "
        f"hidden from this login{sep}{tail}"
    )


def _emit_store_open_error(
    exc: Exception, path: str, *, as_json: bool, text: str | None = None
) -> int:
    """One line and exit 2 for a store that could not be opened (BACKLOG #1670).

    EXIT 2 AND NOT 1, DELIBERATELY. These subcommands already spend 1 on a negative *finding* --
    ``audit-verify`` returns it for a BROKEN CHAIN -- so a compliance job keying on exit codes would
    otherwise read "the path is not a database" as "tamper detected". 2 keeps "could not start"
    separate from "ran and reported a problem", which is the split the rest of the file already uses
    for a bad ``--db`` / unreadable ``--expected-anchor-file``.

    ``sqlite3.OperationalError`` needs no separate clause: it subclasses ``DatabaseError``. That
    catches the typo'd path too (a directory at ``--db`` raises "unable to open database file"),
    which used to print a raw traceback.

    ``as_json`` HAS NO DEFAULT, on purpose (BACKLOG #2094). A ``False`` default let a ``--json``
    caller forget to pass it and print text to stderr with no type error, which is the #1922 shape;
    each caller now says which mode it is in. The same holds for
    :func:`_refuse_a_store_that_is_not_an_audit_log`.

    A ROW'S TEXT IS CUT FROM THE MESSAGE. SQLite's decode error quotes the column's bytes, "Could
    not decode to UTF-8 column 'detail' with text '...'", and those bytes are a row's content, which
    a job keeps in its log (vault BACKLOG #3054, item 10). The column name stays. A server driver's
    error that carries a SQLSTATE renders as its class, SQLSTATE and native error number, never its
    text: a server message can quote a stored value, such as SQL Server's "The duplicate key value
    is (...)", and ``safe_exc``'s pattern redaction keeps that (measured in BACKLOG #1661). A
    SQLite error (a ``sqlite3.DatabaseError``) prints its own text, apart from that decode tail,
    and never goes through ``safe_exc``, as before vault BACKLOG #8153. Any other error with no
    SQLSTATE goes through ``safe_exc``: another driver's own error class, at least one of
    asyncpg's client errors, renders as its class and a withheld message (vault BACKLOG #8153);
    any other, at least asyncpg's refused connection and an OSError, keeps its text, redacted by
    pattern only.

    ``text``, when given, replaces that rendering, for a caller that has already rendered the error
    its own way: the transit-bound commands print an engine refusal whole (BACKLOG #2337), and
    ``admin-unlock`` a refusal class the engine defines (BACKLOG #5633).
    """
    message = f"cannot open the store at {path}: {_store_error_text(exc) if text is None else text}"
    if as_json:
        print(json.dumps({"error": message}))
    else:
        print(f"error: {message}", file=sys.stderr)
    return 2


def _emit_trust_anchor_refusal(exc: TrustAnchorError, *, as_json: bool) -> int:
    """Report a trust anchor ``provision-admin`` refused, and return exit 1 (BACKLOG #2034).

    ``AuthService`` checks the OIDC and AD anchors when it is built, so a command that builds one
    refuses an anchor ``serve`` would refuse. The anchor's own text is kept whole: its later lines are
    the commands that fix the file. Without this arm ``main``'s dispatch floor would report only the
    exception type and a redacted message (BACKLOG #1863)."""
    return _emit_error(
        f"{exc}\nThis command applies the trust-anchor check `serve` applies, so it provisioned "
        "nothing. Fix the anchor and re-run.",
        as_json=as_json,
    )


#: The subcommands the CLI shell (`run_cli`, which main() calls) does NOT give a stderr log sink,
#: because each installs its own root handler with the PHI filter chain (`configure_logging`). Every
#: other entry in `_DISPATCH` gets the sink by default, so a new subcommand is covered without anyone
#: remembering to add it (BACKLOG #1441).
#: Adding a name here takes a subcommand OUT of that default. `tests/test_cli.py` pins this set and
#: checks that each member really calls `configure_logging`.
#:
#: Neither has a handler before its own `configure_logging` call: `serve` makes it only after its
#: settings, key and egress gates run, and `supervise` after its remote-debug guard and imports.
#: For that window main() calls `install_filtered_last_resort` before parsing (BACKLOG #3768); its
#: docstring says what it covers, and docs/PHI.md section 7 row 1 what it misses.
_CONFIGURES_OWN_LOGGING = frozenset({"serve", "supervise"})

#: The subcommands `run_cli` does NOT mark as carrying a result on stdout, so a print() in a config
#: module, Router or Handler they run stays on stdout (`messagefoundry.author_output`, vault BACKLOG
#: #3474). Every other entry in `_DISPATCH` sends such a print to stderr by default, so a new
#: subcommand, or a new config load in an old one, is covered without anyone wrapping it.
#: `tests/test_cli_author_prints.py` pins this set.
#:
#: Both run for as long as the service does, print no result, and log to the stdout NSSM captures.
#: The redirect swaps the process's `sys.stdout`, and a `/config/reload` loads the graph in a worker
#: thread while the engine runs, so under `serve` it would move other threads' output too.
_AUTHOR_PRINTS_KEEP_STDOUT = frozenset({"serve", "supervise"})

_DISPATCH = {
    "serve": _serve,
    "supervise": _supervise,
    "validate": _validate,
    "graph": _graph,
    "dryrun": _dryrun,
    "check": _check,
    "connection": _connection,
    "codeset": _codeset,
    "alert": _alert,
    "security": _security,
    "gen-key": _gen_key,
    "cert": _cert,
    "protect-key": _protect_key,
    "admin-unlock": _admin_unlock,
    "issue-enrolment-code": _issue_enrolment_code,
    "provision-admin": _provision_admin,
    "store": _store,
    "check-privileges": _check_privileges,
    "audit-verify": _audit_verify,
    "audit-anchor": _audit_anchor,
    "rotate-key": _rotate_key,
    "backup": _backup,
    "restore-verify": _restore_verify,
    "cipher-audit": _cipher_audit,
    "restore": _restore,
    "ai-policy": _ai_policy,
    "cluster-vip": _cluster_vip,
    "verify": _verify,
    "support-bundle": _support_bundle,
    "service": _service,
    "admin-set-notify-email": _admin_set_notify_email,
    "admin-reset-totp": _admin_reset_totp,
    "admin-revoke-sessions": _admin_revoke_sessions,
}


if __name__ == "__main__":
    raise SystemExit(main())
