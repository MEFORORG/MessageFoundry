# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``python -m tee`` — run the MLLP tee relay, or read back logged NAKs.

Examples::

    # Repoint Epic at :6661; fan out to Corepoint and a shadow MEFOR; log to ./tee.db
    python -m tee run --listen-epic :6661 --corepoint corehost:5000 --mefor meforhost:2575 --db ./tee.db

    # Also receive the Corepoint -> Epic copy feed (add a matching outbound send in Corepoint)
    python -m tee run --listen-epic :6661 --corepoint corehost:5000 --mefor meforhost:2575 \
        --listen-corepoint-copy :6662 --db ./tee.db

    # Parity/compare run: capture Corepoint's OUTPUT only (minimal PHI; test data only)
    python -m tee run --listen-epic :6661 --corepoint corehost:5000 --mefor meforhost:2575 \
        --listen-corepoint-copy :6662 --capture-corepoint-copy --db ./tee.db

    # Show the most recent NAKs / transport errors (PHI: each detail can name a patient)
    python -m tee naks --db ./tee.db

    # Export the log as JSON for review (never message bodies, but NOT PHI-safe: each row's
    # detail can carry partner ACK text or an error string naming a patient; check before sharing)
    python -m tee export --db ./tee.db --naks-only --out ./tee-review.json

    # Purge the log DB (everything, or older than an age; --captures-only drops just the bodies)
    python -m tee purge --db ./tee.db --before 7d -y

    # Parity-compare MEFOR's transformed output vs Corepoint's (counts are PHI-safe; --show-diffs is PHI)
    python -m tee compare --db ./tee.db --mefor-api http://127.0.0.1:8000 --token TOKEN --since 24h
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import logging
import math
import os
import re
import ssl
import stat
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from tee import __version__, mefor_api, mllp
from tee.anon import anonymize_checked
from tee.anon.hl7 import (
    CONTROL_ESCAPE_REMEDY,
    HEADER_LINE_REMEDY,
    ControlEscapeRefused,
    HeaderDelimitersRefused,
)
from tee.anon.keying import Keyer
from tee.anon.leak import (
    MALFORMED_LINE_ADVICE,
    MALFORMED_LINE_HIT,
    CoverageTally,
    LeakReport,
    has_other_cause,
    mapped_field_advice,
)
from tee.anon.rules import (
    RETARGET_ACKNOWLEDGED,
    AnonError,
    RuleError,
    kept_defaults,
    load_rules,
    retargeted_defaults,
)
from tee.anon.surrogates import (
    SiteCodeSeparatorRefused,
    SurrogateSeparatorRefused,
    site_prefixes_loaded,
)
from tee.controlchars import scrub_control_chars
from tee.correlate import CorepointOutput, CorrelateConfig
from tee.relay import Endpoint, RelayConfig, TeeRelay
from tee.report import build_report
from tee.store import PurgeIncompleteError, RelayStore

# Shown prominently at every start. ASCII-only so it renders on legacy Windows consoles (cp1252).
_STARTUP_WARNING = """\
================================================================================
  WARNING: TEE RELAY -- FOR TEST DATA ONLY
  This is a parallel-run VALIDATION tool. Do NOT route production PHI through it.
  Point it only at TEST / synthetic feeds and endpoints.
================================================================================"""


def _confirm_test_only(assume_yes: bool) -> bool:
    """Show the test-data-only warning at start and (when interactive) require acknowledgement.

    Returns True to proceed. ``--yes`` skips the prompt; a non-interactive start (service / piped
    stdin) can't prompt, so the printed banner stands as the warning and the start proceeds.
    """
    print(_STARTUP_WARNING, file=sys.stderr, flush=True)
    if assume_yes:
        print("(--yes given; proceeding)\n", file=sys.stderr, flush=True)
        return True
    if sys.stdin is None or not sys.stdin.isatty():
        print("(non-interactive start; banner shown, proceeding)\n", file=sys.stderr, flush=True)
        return True
    try:
        reply = input("Type 'yes' to confirm this feed carries TEST data only: ").strip().lower()
    except EOFError:
        return False
    return reply in ("y", "yes")


def _configure_logging(level: str) -> None:
    """stdlib logging to stderr. The relay never logs message bodies (PHI stays out of the log)."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)sZ %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )
    logging.Formatter.converter = __import__("time").gmtime  # UTC timestamps


def _parse_endpoint(value: str) -> Endpoint:
    """Parse ``host:port`` (host optional → all interfaces). Raises for the CLI on a bad value."""
    if ":" not in value:
        raise argparse.ArgumentTypeError(
            f"expected host:port (host optional, e.g. ':6661' or 'corehost:5000'), got {value!r}"
        )
    host, _, port = value.rpartition(":")
    try:
        port_num = int(port)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be an integer in {value!r}") from None
    if not 1 <= port_num <= 65535:
        raise argparse.ArgumentTypeError(f"port {port_num} out of range (1-65535) in {value!r}")
    return (host, port_num)


def _positive_seconds(value: str) -> float:
    """A finite, positive number of seconds (refuses 0, negatives, ``nan`` and ``inf``)."""
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number of seconds, got {value!r}") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError(f"expected a finite positive number, got {value!r}")
    return seconds


def _positive_int(value: str) -> int:
    """A positive integer (refuses 0, negatives and non-integers)."""
    # The message names the rule, not the raw input, so a value pasted into the wrong flag is not
    # echoed to stderr or a captured log.
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a positive integer") from None
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def _parse_age(spec: str) -> float:
    """A time cutoff (epoch seconds) for purge/export: a relative age ``Nd``/``Nh``/``Nm`` (days/hours/
    minutes ago) or an absolute UTC date ``YYYY-MM-DD``."""
    match = re.fullmatch(r"(\d+)([dhm])", spec)
    if match:
        seconds = int(match.group(1)) * {"d": 86400, "h": 3600, "m": 60}[match.group(2)]
        return time.time() - seconds
    try:
        day = datetime.strptime(spec, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"expected an age like '7d'/'12h'/'30m' or a UTC date 'YYYY-MM-DD', got {spec!r}"
        ) from None
    return day.timestamp()


# The --out help text, stated where an operator reads it (vault BACKLOG #3166 step 4).
# :func:`_write_owner_only` is the source of record, and docs/TEE-RELAY.md the long form. The
# POSIX open-in-place sentence is shared by all three commands' --out help.
_OUT_POSIX_OPEN_IN_PLACE = (
    "On POSIX, a target that resolves, through any link, to a character device, or to anything "
    "else that is neither a regular file nor a directory and that this account owns, such as a "
    "pipe, is opened for writing in place instead of replaced; the open can be refused, for "
    "example for a socket."
)
_OUT_EXPORT_AND_ANONYMIZE = (
    "Lines end in LF on every OS, Windows included. On POSIX a new file's mode is never wider "
    "than 0600, and an existing FILE is replaced rather than written into: a read-only (0444) "
    "FILE is overwritten, a hard link at FILE is broken, and a symbolic link at FILE is "
    f"replaced. {_OUT_POSIX_OPEN_IN_PLACE} On Windows an existing FILE is written in place, "
    "through any link, and keeps its access list and owner; one it cannot write is an error, "
    "never replaced."
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tee", description="Standalone MLLP tee relay (backlog #14)"
    )
    parser.add_argument("--version", action="version", version=f"tee {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the relay")
    run.add_argument(
        "--listen-epic",
        required=True,
        type=_parse_endpoint,
        metavar="HOST:PORT",
        help="bind address for the Epic -> Corepoint feed (the tee inbound)",
    )
    run.add_argument(
        "--corepoint",
        required=True,
        type=_parse_endpoint,
        metavar="HOST:PORT",
        help="Corepoint MLLP endpoint (the live production leg)",
    )
    run.add_argument(
        "--mefor",
        required=True,
        type=_parse_endpoint,
        metavar="HOST:PORT",
        help="shadow MessageFoundry MLLP endpoint",
    )
    run.add_argument(
        "--listen-corepoint-copy",
        type=_parse_endpoint,
        metavar="HOST:PORT",
        default=None,
        help="optional bind address for the Corepoint -> Epic copy feed (forwarded to MEFOR)",
    )
    run.add_argument("--db", required=True, metavar="PATH", help="SQLite log database path")
    run.add_argument("--max-frame-bytes", type=int, default=16 * 1024 * 1024)
    run.add_argument("--receive-timeout", type=float, default=60.0)
    run.add_argument("--connect-timeout", type=float, default=10.0)
    run.add_argument("--send-timeout", type=float, default=30.0)
    run.add_argument(
        "--corepoint-attempts",
        type=_positive_int,
        default=3,
        help="tries on the Corepoint leg, counting the first, before tripping fail-closed"
        " (a positive integer; 1 means no retry)",
    )
    run.add_argument("--corepoint-retry-delay", type=float, default=1.0)
    run.add_argument(
        "--mefor-queue-max",
        type=_positive_int,
        default=1000,
        help="bound on the shadow MEFOR queue (a positive integer); the oldest copy is dropped when full",
    )
    run.add_argument(
        "--stop-grace",
        type=_positive_seconds,
        default=30.0,
        help="seconds a shutdown lets in-flight messages finish, then the MEFOR queue drain,"
        " before cancelling what is left",
    )
    run.add_argument(
        "--capture-bodies",
        action="store_true",
        help="persist full message bodies for ALL feeds to the DB (test data only — off by default)",
    )
    run.add_argument(
        "--capture-corepoint-copy",
        action="store_true",
        help="persist ONLY the Corepoint-copy feed bodies (Corepoint's output) — the minimal-PHI"
        " posture for a parity/compare run (#14, test data only). Implied by --capture-bodies.",
    )
    run.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="skip the test-data-only confirmation prompt (for unattended/service starts)",
    )
    run.add_argument("--log-level", default="INFO")

    naks = sub.add_parser(
        "naks",
        help="show recently logged NAKs / transport errors (PHI: a detail can name a patient)",
    )
    naks.add_argument("--db", required=True, metavar="PATH", help="SQLite log database path")
    naks.add_argument("--limit", type=int, default=50)

    export = sub.add_parser(
        "export",
        help="export the relay log as JSON for review; NOT PHI-safe: a row's detail can carry"
        " partner ACK text or an error string naming a patient, so check it before sharing",
    )
    export.add_argument("--db", required=True, metavar="PATH", help="SQLite log database path")
    export.add_argument(
        "--since",
        type=_parse_age,
        default=None,
        metavar="AGE|DATE",
        help="only rows at/after this (e.g. '24h', '2026-06-01')",
    )
    export.add_argument(
        "--before", type=_parse_age, default=None, metavar="AGE|DATE", help="only rows before this"
    )
    export.add_argument("--naks-only", action="store_true", help="only NAK / transport-error rows")
    export.add_argument(
        "--limit", type=int, default=None, metavar="N", help="cap to the most recent N rows"
    )
    export.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help=f"write to FILE instead of stdout. {_OUT_EXPORT_AND_ANONYMIZE}",
    )

    purge = sub.add_parser("purge", help="delete logged rows (and captured bodies) from the DB")
    purge.add_argument("--db", required=True, metavar="PATH", help="SQLite log database path")
    purge.add_argument(
        "--before",
        type=_parse_age,
        default=None,
        metavar="AGE|DATE",
        help="only purge rows older than this (e.g. '7d', '2026-06-01'); omit to purge EVERYTHING",
    )
    purge.add_argument(
        "--captures-only",
        action="store_true",
        help="drop only the captured message bodies; keep the NAK/leg log, whose detail can still"
        " name a patient",
    )
    purge.add_argument(
        "--scrub-only",
        action="store_true",
        help="delete nothing; only re-run the scrub a failed purge left unfinished",
    )
    purge.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")

    compare = sub.add_parser(
        "compare",
        help="parity-compare MEFOR's transformed output against Corepoint's (#14)",
    )
    compare.add_argument(
        "--db", required=True, metavar="PATH", help="tee SQLite DB (captured bodies)"
    )
    compare.add_argument(
        "--mefor-api",
        required=True,
        metavar="URL",
        help="MEFOR engine API base URL (e.g. http://127.0.0.1:8000)",
    )
    compare.add_argument(
        "--token",
        required=True,
        metavar="TOKEN",
        help="bearer token (needs messages:view_raw and messages:view_summary)",
    )
    compare.add_argument(
        "--since",
        type=_parse_age,
        default=None,
        metavar="AGE|DATE",
        help="only outputs at/after this (e.g. '24h', '2026-06-01')",
    )
    compare.add_argument(
        "--limit", type=int, default=500, metavar="N", help="max MEFOR messages to scan"
    )
    compare.add_argument("--timeout", type=float, default=30.0, metavar="SEC", help="HTTP timeout")
    compare.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help=(
            "write the JSON report to FILE instead of stdout. On POSIX a new file's mode is never "
            "wider than 0600. compare replaces an existing regular file; the replace can be refused, "
            "for example for a read-only file on Windows. On Windows the replaced report takes its "
            "folder's access list, so an access list hardened on the old file is not kept. "
            f"{_OUT_POSIX_OPEN_IN_PLACE} On Windows compare opens a target that resolves, through "
            "any link, to anything that is neither a regular file nor a directory, such as NUL or "
            "CON, for writing in place instead of replacing it; the open can be refused, for "
            "example for a named pipe."
        ),
    )
    compare.add_argument(
        "--show-diffs",
        action="store_true",
        help="include per-message field diffs (PHI — TEST DATA ONLY; never commit or send to CI)",
    )
    compare.add_argument(
        "--cacert", metavar="FILE", default=None, help="CA bundle to verify an https engine"
    )
    compare.add_argument(
        "--insecure", action="store_true", help="skip TLS verification (discouraged)"
    )
    compare.add_argument(
        "--dest-alias",
        action="append",
        metavar="COREAPP/COREFAC=MEFAPP/MEFFAC",
        help="canonicalise a Corepoint destination (MSH-5/6) to its MEFOR equivalent; repeatable",
    )

    anon = sub.add_parser(
        "anonymize-captures",
        help="write a de-identified dataset from captured bodies (#36); read the coverage log first",
    )
    anon.add_argument("--db", required=True, metavar="PATH", help="tee SQLite DB (captured bodies)")
    anon.add_argument(
        "--out",
        required=True,
        metavar="FILE",
        help=f"output JSONL of de-identified messages. {_OUT_EXPORT_AND_ANONYMIZE}",
    )
    anon.add_argument(
        "--direction",
        default="corepoint_copy",
        metavar="DIR",
        help="which capture direction to read (default: corepoint_copy)",
    )
    anon.add_argument(
        "--salt-env",
        default="MEFOR_ANON_SALT",
        metavar="VAR",
        help="env var holding the secret per-dataset salt (never committed; ADR 0030 §4)",
    )
    anon.add_argument(
        "--overlay", default=None, metavar="FILE", help="optional anon.toml rule overlay"
    )
    anon.add_argument(
        "--since", type=_parse_age, default=None, metavar="AGE|DATE", help="only captures at/after"
    )
    anon.add_argument(
        "--before", type=_parse_age, default=None, metavar="AGE|DATE", help="only captures before"
    )
    anon.add_argument(
        "--limit", type=int, default=None, metavar="N", help="cap to the most recent N"
    )
    anon.add_argument(
        "--require-full-coverage",
        action="store_true",
        help="refuse any field no rule scrubs and no anon.toml keep names (set ids, PID-8 and "
        "PV1-2 excepted), and any line holding only a segment id unless a rule or a keep names "
        "a field of that segment; off by default",
    )
    anon.add_argument(
        "--log-level",
        default="INFO",
        type=str.upper,
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        help="log level for this run (default INFO). The unmapped-field coverage report is always "
        "written to stderr: as an INFO log line, or as a plain line at a quieter level",
    )

    return parser


async def _run(args: argparse.Namespace) -> int:
    config = RelayConfig(
        listen_epic=args.listen_epic,
        corepoint=args.corepoint,
        mefor=args.mefor,
        db_path=args.db,
        listen_corepoint_copy=args.listen_corepoint_copy,
        max_frame_bytes=args.max_frame_bytes,
        receive_timeout=args.receive_timeout,
        connect_timeout=args.connect_timeout,
        send_timeout=args.send_timeout,
        corepoint_attempts=args.corepoint_attempts,
        corepoint_retry_delay=args.corepoint_retry_delay,
        mefor_queue_max=args.mefor_queue_max,
        stop_grace=args.stop_grace,
        capture_bodies=args.capture_bodies,
        capture_corepoint_copy=args.capture_corepoint_copy,
    )
    relay = TeeRelay(config)
    with contextlib.suppress(asyncio.CancelledError):
        await relay.serve_forever()
    return 0


async def _naks(args: argparse.Namespace) -> int:
    store = await RelayStore.open(args.db)
    try:
        rows = await store.recent_naks(args.limit)
    finally:
        await store.close()
    if not rows:
        print("no NAKs or transport errors logged")
        return 0
    # Escaping keeps printable non-ASCII text, which a narrow console encoding such as cp1252 may
    # not hold, so write anything it cannot encode as a backslash escape rather than fail.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    for row in rows:
        when = datetime.fromtimestamp(row.at, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Identifiers come from partner bytes, so escape them like the stored detail: a control
        # character could otherwise drive the terminal.
        code = scrub_control_chars(row.ack_code or row.outcome)
        control_id = scrub_control_chars(row.control_id or "-")
        message_type = scrub_control_chars(row.message_type or "-")
        print(
            f"{when}  {row.direction:<17}  {row.leg:<9}  {code:<6}  "
            f"control_id={control_id}  type={message_type}  {row.detail or ''}"
        )
    return 0


async def _export(args: argparse.Namespace) -> int:
    store = await RelayStore.open(args.db)
    try:
        data = await store.export(
            since=args.since, before=args.before, naks_only=args.naks_only, limit=args.limit
        )
    finally:
        await store.close()
    text = json.dumps(data, indent=2)
    if args.out:
        try:
            _write_owner_only(args.out, text + "\n", in_place_on_windows=True)
        except OSError as exc:
            print(f"error: could not write the export to {args.out}: {exc}", file=sys.stderr)
            return 1
        print(f"wrote {len(data['rows'])} row(s) to {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


async def _scrub_only(args: argparse.Namespace) -> int:
    if args.before is not None or args.captures_only:
        print(
            "error: --scrub-only deletes nothing; drop --before and --captures-only",
            file=sys.stderr,
        )
        return 2
    if not os.path.isfile(args.db):
        # RelayStore.open would create it, and a scrub of a new empty file would read as success.
        print(f"error: {args.db} does not exist; nothing to scrub", file=sys.stderr)
        return 2
    store = await RelayStore.open(args.db)
    try:
        await store.scrub()
    except PurgeIncompleteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        await store.close()
    print(f"scrubbed {args.db}")
    return 0


async def _purge(args: argparse.Namespace) -> int:
    if args.scrub_only:
        return await _scrub_only(args)
    if not os.path.isfile(args.db):
        # RelayStore.open would create it, and a purge of a new empty file would read as success,
        # so a mistyped --db would report a clean purge while the real DB kept every row.
        print(f"error: {args.db} does not exist; nothing to purge", file=sys.stderr)
        return 2
    scope = "captured bodies only" if args.captures_only else "all logged rows + captured bodies"
    window = "older than the cutoff" if args.before is not None else "EVERYTHING"
    target = f"{scope} ({window}) in {args.db}"
    if not args.yes:
        if sys.stdin is None or not sys.stdin.isatty():
            print(
                f"refusing to purge {target} without confirmation — re-run with -y", file=sys.stderr
            )
            return 1
        try:
            reply = input(f"Purge {target}? Type 'yes' to confirm: ").strip().lower()
        except EOFError:
            reply = ""
        if reply not in ("y", "yes"):
            print("aborted")
            return 0
    store = await RelayStore.open(args.db)
    try:
        log_n, cap_n = await store.purge(before=args.before, captures_only=args.captures_only)
    except PurgeIncompleteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        await store.close()
    print(f"purged {log_n} log row(s) and {cap_n} capture row(s)")
    return 0


def _dest_key(spec: str) -> tuple[str, str]:
    parts = spec.split("/")
    return (parts[0], parts[1] if len(parts) > 1 else "")


def _parse_aliases(items: list[str] | None) -> dict[tuple[str, str], tuple[str, str]]:
    aliases: dict[tuple[str, str], tuple[str, str]] = {}
    for item in items or []:
        src, sep, dst = item.partition("=")
        if not sep:
            raise SystemExit(
                f"--dest-alias expects FROM=TO (e.g. COREAPP/COREFAC=MEFAPP/MEFFAC), got {item!r}"
            )
        aliases[_dest_key(src)] = _dest_key(dst)
    return aliases


def _ssl_context_for(args: argparse.Namespace) -> ssl.SSLContext | None:
    """A TLS context for an https engine: default verification, ``--cacert`` to pin a CA, or
    ``--insecure`` to skip verification (discouraged). ``None`` for a plain-http (localhost) engine."""
    if args.insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if args.cacert:
        return ssl.create_default_context(cafile=args.cacert)
    return None


async def _load_captures(db: str, since: float | None) -> list[CorepointOutput]:
    """Corepoint outputs (the ``corepoint_copy`` captures) decoded for comparison."""
    store = await RelayStore.open(db)
    try:
        rows = await store.captures(direction="corepoint_copy", since=since)
    finally:
        await store.close()
    return [
        CorepointOutput(control_id=row.control_id, raw=row.raw.decode("utf-8", errors="replace"))
        for row in rows
    ]


def _write_owner_only(path: str, text: str, *, in_place_on_windows: bool) -> None:
    """Write ``text`` to ``path`` so that, on POSIX, only its owner can read it (vault BACKLOG #2792).

    Every ``--out`` the tee writes goes through here (vault BACKLOG #3166). A ``compare
    --show-diffs`` report holds field values from both engines; an ``anonymize-captures`` dataset
    holds surrogates and every value a rule kept; an ``export`` carries control ids, message types
    and NAK details from the capture DB. ``write_text`` would create any of them at the process
    umask, world-readable under 022, beside a capture DB that :mod:`tee.store` keeps at 0600 on
    POSIX.

    ``in_place_on_windows`` is True for ``export`` and ``anonymize-captures``, and False for
    ``compare``. False keeps ``compare``'s writer on main, unchanged on every OS: newlines are the
    platform's (CRLF on Windows), a target :func:`_is_named_stream` accepts is opened for writing
    in place, and anything else goes to a ``mkstemp`` file and ``os.replace``, which replaces an
    existing regular file on Windows too. There the report takes the folder's access list,
    whatever list the old file had, even one that denied this account writing; a link to a
    regular file is replaced rather than followed; and the write is atomic.
    A folder's list can itself let another account read the report, and the replace does not stop
    that. The POSIX paragraph below applies to both values; the paragraphs on Windows describe
    True.

    With True, newlines are written as LF on every platform. The text layer's default would write
    CRLF on Windows, and the dataset is JSONL that the harness corpus reads back line by line.

    A ``path`` naming nothing, on any platform -- no file and no link, not even a dangling one --
    is created as a NEW file that ``mkstemp`` creates exclusively at 0600 in the same directory,
    flushed to disk, then renamed to ``path``. A write that raises tries to remove its temp file. At least
    a failed removal, a killed process or a crash leaves the ``.<name>.*.tmp`` file beside
    ``path`` (vault BACKLOG #3166, PR 2390 note 18). On Windows the
    0600 mode means nothing and the new file takes its directory's access list. :mod:`tee.store`
    gives the capture DB an owner-only access list on open, but this writer does not; the tee
    imports nothing from ``messagefoundry``, so the engine's ``restricted_file`` is out of reach.
    There the rename refuses a name that appeared since the check, and that name is then written
    in place as below rather than replaced.

    On POSIX an existing ``path`` gets the same treatment: a regular file, or a link, is replaced
    rather than written into, so neither its owner nor its mode carries over, and a reader holding
    the old file open keeps the old contents. On POSIX, a target :func:`_is_named_stream` accepts
    is opened for writing in place instead of replaced.

    On Windows an existing ``path`` of any kind -- a regular file, one with a second hard link, a
    symlink, even a dangling one -- is opened for writing through ``Path(path)``, as
    ``Path.write_text`` did for ``export`` and ``anonymize-captures`` on main before #3166, so a
    link's target is the file written (or created, for a dangling link). A renamed-in file would
    take the folder's access list, so a hardened export, dataset or report in a looser folder would
    lose its hardening; written in place, the file keeps its access list and owner. A target the
    open refuses raises, and the command prints its error line and exits 1; it never falls back to
    a replace. The open refuses at least a file this account may not write, a read-only one, one
    with the Hidden or System attribute, a directory, and one another process holds open without
    write sharing.

    For ``export`` and ``anonymize-captures`` these known properties, at least, match ``write_text``
    on main and are not new: the list is kept whatever it holds, so a target another account
    pre-created stays that account's; the write is not atomic and not fsynced, so an OSError or an
    interruption part way, or a crash after it, would leave the file truncated or partly written;
    and the refusals above.
    """
    target = Path(path)
    windows_in_place = in_place_on_windows and os.name == "nt"
    newline = "\n" if in_place_on_windows else None
    in_place = os.path.lexists(target) if windows_in_place else _is_named_stream(path)
    if in_place:
        _write_through(target, text, newline)
        return
    fd, temp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline=newline)
        except BaseException:
            os.close(fd)  # nothing owns the descriptor yet, and Windows cannot unlink an open file
            raise
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if not windows_in_place:
            os.replace(temp, target)
            return
        try:
            os.rename(temp, target)  # on Windows it refuses an existing name; os.replace would not
        except FileExistsError:
            Path(temp).unlink()
            _write_through(target, text, newline)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def _write_through(target: Path, text: str, newline: str | None) -> None:
    """Open ``target`` for writing in place, as ``Path.write_text`` does, and write ``text`` with
    ``newline``: None is the platform's, CRLF on Windows."""
    with target.open("w", encoding="utf-8", newline=newline) as stream:
        stream.write(text)


def _is_named_stream(path: str) -> bool:
    """Whether ``path`` resolves, through any link, to a character device, or to anything else that
    is neither a regular file nor a directory and that this account owns.

    Such a target is a stream the caller named on purpose, such as ``/dev/stdout`` or a shell's
    ``>(...)``, and replacing it would break it. The owner check refuses a pipe another account
    planted at the name. Where ``os`` has no ``geteuid``, as on Windows, the owner is not checked,
    so there anything that is neither a regular file nor a directory counts."""
    try:
        status = os.stat(path)
    except OSError:
        return False
    if stat.S_ISREG(status.st_mode) or stat.S_ISDIR(status.st_mode):
        return False
    if stat.S_ISCHR(status.st_mode):
        return True
    return not hasattr(os, "geteuid") or status.st_uid == os.geteuid()


def _compare(args: argparse.Namespace) -> int:
    if args.show_diffs:
        print(
            "WARNING: --show-diffs includes message field values (PHI) — TEST DATA ONLY; "
            "do not commit the report or send it to CI.",
            file=sys.stderr,
        )
    corepoint = asyncio.run(_load_captures(args.db, args.since))
    try:
        get = mefor_api.make_getter(
            args.mefor_api, args.token, timeout=args.timeout, ssl_context=_ssl_context_for(args)
        )
        mefor = mefor_api.fetch_mefor_outputs(get, since=args.since, limit=args.limit)
    except mefor_api.MeforApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    config = CorrelateConfig(destination_aliases=_parse_aliases(args.dest_alias))
    report = build_report(mefor, corepoint, correlate_config=config, include_diffs=args.show_diffs)
    text = json.dumps(report, indent=2)
    if args.out:
        try:
            _write_owner_only(args.out, text + "\n", in_place_on_windows=False)
        except OSError as exc:
            print(f"error: could not write the report to {args.out}: {exc}", file=sys.stderr)
            return 1
        s = report["summary"]
        print(
            f"wrote parity report to {args.out}: {s['matched']} matched "
            f"({s['exact']} exact, {s['semantic']} semantic, {s['mismatch']} mismatch), "
            f"{s['missing_on_corepoint']}+{s['missing_on_mefor']} missing",
            file=sys.stderr,
        )
    else:
        print(text)
    return 0


_ANON_LOG = logging.getLogger("tee.anonymize")


async def _anonymize_captures(args: argparse.Namespace) -> int:
    """Read captured bodies, de-identify them, and write a de-identified JSONL dataset (#36, ADR 0030).

    Fail-closed: the salt must come from the environment (never a flag/commit), and if ANY message
    still carries a forbidden token after anonymization the whole dataset is refused — a dataset
    holding a message that failed is never written, though an existing target on Windows can be
    left truncated or partly written (:func:`_write_owner_only` says when). Never echoes a body to stdout/stderr
    (only counts).
    """
    salt = os.environ.get(args.salt_env, "")
    if not salt:
        print(
            f"error: set {args.salt_env} to a secret per-dataset salt (env-supplied, never "
            "committed; ADR 0030 §4)",
            file=sys.stderr,
        )
        return 2

    overlay = Path(args.overlay) if args.overlay else None

    # VALIDATE THE SALT ONCE, HERE, BEFORE THE LOOP. The per-message `except Exception` below is
    # deliberately total -- it must never let an anonymizer failure surface a body -- but that also
    # swallows a CONFIGURATION error and reports it as N failed messages. A weak salt would then
    # steer the operator to extend their rule map, which is the wrong file, while the message
    # naming the actual problem was discarded. The salt is a property of the RUN, not of any
    # message, so it belongs outside the loop; checking it here also means a bad salt costs one
    # check instead of one per message.
    try:
        Keyer(salt)
    except ValueError as exc:
        # Names the setting the salt came from; the keyer's message withholds the salt itself.
        print(f"error: {args.salt_env}: {exc}", file=sys.stderr)
        return 1

    # LOAD THE RULES ONCE, HERE, FOR THE SAME REASON: the overlay is a property of the run, and a
    # bad one read inside the loop comes out as N failed messages (BACKLOG #2267).
    try:
        rules = load_rules(overlay)
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    # Printed whatever the cause, and before the store is read, so every run that passes the salt
    # and overlay checks says it, one with no captured bodies too. With no prefix the site-code
    # scrub matches nothing, and the leak-check's live-tables field does not name the prefix. A
    # warning, not a refusal: a token-less public build loads none (BACKLOG #3516).
    if not site_prefixes_loaded():
        print(
            "warning: no site prefix loaded, so no site code is scrubbed. The token source "
            "(MEFOR_FORBIDDEN_TOKENS, or else scripts/security/scan-tokens.local.txt in the "
            "checkout that holds the tee) is unset, missing or unreadable, or has no two-digit "
            "entry under [site_prefix]",
            file=sys.stderr,
        )

    # The store is read AFTER the salt and overlay checks above. Read before them, a run with no
    # captured bodies returned here and never read the overlay, so a bad one stayed hidden until
    # a run that had bodies (BACKLOG #3003).
    store = await RelayStore.open(args.db)
    try:
        rows = await store.captures(
            direction=args.direction, since=args.since, before=args.before, limit=args.limit
        )
    finally:
        await store.close()
    if not rows:
        print(
            f"error: no captured bodies for direction={args.direction!r} in {args.db} — run the "
            "relay with --capture-bodies or --capture-corepoint-copy",
            file=sys.stderr,
        )
        return 1

    # Printed, not only logged by load_rules: --log-level ERROR hides that WARNING, and a keep
    # that turns off a default scrub must not be hidden. Addresses and kinds only (BACKLOG #2268).
    kept = kept_defaults(rules)
    if kept:
        print(
            "warning: the overlay keeps "
            + ", ".join(f"{rule.path} ({rule.kind.value})" for rule in kept)
            + ", which turns off the default scrub of each: those fields are not rewritten",
            file=sys.stderr,
        )
    # Printed for the same reason. load_rules refused every retarget the overlay did not list under
    # [hl7].retarget_acknowledged, so each one here was listed. A different kind can still leave
    # part of a field in the dataset, and the leak-check scans what is left only for a dashed SSN
    # or a punctuated phone (BACKLOG #3000, #3493).
    retargeted = retargeted_defaults(rules)
    if retargeted:
        print(
            "warning: the overlay retargets "
            + ", ".join(
                f"{default.path} ({default.kind.value} to {now.kind.value})"
                for default, now in retargeted
            )
            + f", which replaces the default scrub of each, as [hl7].{RETARGET_ACKNOWLEDGED} "
            "allows: a different kind can leave part of the field as captured",
            file=sys.stderr,
        )

    lines: list[str] = []
    coverage = CoverageTally(full_coverage=args.require_full_coverage)
    failed = 0
    # Reports with a shape in a mapped field: one a retarget left (BACKLOG #3493), or one an
    # identifier rule kept (BACKLOG #5533, #5534). A keep is the wrong advice for one: it would
    # leave the whole field. The row's own refusal text is never printed, so the run line below
    # is the only place to say so.
    residue_reports = 0
    residue_advice: dict[str, None] = {}
    # Whether such a report also had another cause, which needs the general advice as well.
    residue_mixed = False
    # Messages refused because a rule's surrogate would hold the field separator, a control byte
    # or a delimiter MSH-2 declares (BACKLOG #5540). A keep is the wrong advice for one: it would
    # emit the captured value.
    separator_refused = 0
    separator_paths: dict[str, None] = {}
    # Messages refused because no site-code surrogate could avoid a declared separator digit. A
    # keep does not help: the site-code pass reads a kept field too.
    site_code_refused = 0
    # Messages refused because a header line names other delimiters than the first MSH, and
    # because an MSH-2 declares a C0 escape or truncation character (BACKLOG #5540). Neither a
    # rule nor a keep helps: the header line is the cause.
    delimiter_refused = 0
    escape_refused = 0

    def _tally(report: LeakReport) -> None:
        nonlocal residue_reports, residue_mixed
        coverage.add(report)
        advice = mapped_field_advice(report)
        if advice:
            residue_reports += 1
            residue_advice.update(dict.fromkeys(advice))
            undecided = args.require_full_coverage and bool(report.undecided_fields)
            residue_mixed = residue_mixed or has_other_cause(report) or undecided

    for row in rows:
        text = row.raw.decode("latin-1")  # lossless byte<->char, matches the capture sink
        try:
            anon = anonymize_checked(
                text,
                salt=salt,
                rules=rules,
                require_full_coverage=args.require_full_coverage,
                on_report=_tally,
            )
        except AnonError as exc:
            # Counted apart from the rest: anonymize refused the message before the leak-check
            # built a report, so the coverage line would not show it at all (BACKLOG #3004).
            # The error's text is not printed; the summary names the count and fixed causes.
            coverage.refuse()
            failed += 1
            if isinstance(exc, SurrogateSeparatorRefused):
                separator_refused += 1
                separator_paths[exc.path] = None
            elif isinstance(exc, SiteCodeSeparatorRefused):
                site_code_refused += 1
            elif isinstance(exc, HeaderDelimitersRefused):
                delimiter_refused += 1
            elif isinstance(exc, ControlEscapeRefused):
                escape_refused += 1
            continue
        except Exception:  # fail closed on ANY anonymizer error — never surface/emit the body
            failed += 1  # it is a count, not a leak (LeakError, or anything else)
            continue
        # The id is read from the anonymized body, with the reader the relay used for row.control_id,
        # so it follows the rules (the store then cuts an over-long row.control_id to
        # `_MAX_IDENTIFIER`, tee/store.py, and this id is not cut); it is None when that body has
        # no MSH-10. received_at is the relay's real receive time, which no MSH-7 rule touches
        # (BACKLOG #2994). The text was decoded from latin-1, so this encode fails only on a
        # character an anonymizer pass wrote that latin-1 cannot hold, and no pass is known to
        # write one. It runs outside the catch above, so if one ever did, the id would be None
        # rather than the run ending.
        try:
            control_id, _ = mllp.peek_fields(anon.encode("latin-1"))
        except UnicodeEncodeError:
            control_id = None
        lines.append(
            json.dumps(
                {"control_id": control_id, "raw": anon, "received_at": row.at},
                ensure_ascii=False,
            )
        )
    # On BOTH paths: a clean run is exactly where an unmapped field holding a name or a date goes
    # unnoticed, because the leak-check does not look for either (BACKLOG #1710).
    # It is the only record of what passed, so a quieter --log-level must not lose it (BACKLOG #2247).
    if _ANON_LOG.isEnabledFor(logging.INFO):
        _ANON_LOG.info("%s", coverage.summary())
    else:
        print(coverage.summary(), file=sys.stderr)
    header_refused = delimiter_refused + escape_refused
    if failed:
        before_check = (
            f"{coverage.refused} of them were refused before the leak-check, as the coverage "
            "line says. "
            if coverage.refused
            else ""
        )
        steps = [
            "Extend the rule map or add a keep in an anon.toml overlay, or repair each "
            f"{MALFORMED_LINE_HIT}, then retry. A keep does not clear such a line. "
            f"{MALFORMED_LINE_ADVICE}"
        ]
        if residue_reports:
            # A keep is the wrong advice here: it would leave the whole field.
            if residue_reports < failed - separator_refused - site_code_refused - header_refused:
                rest = ["For the others:", *steps]
            elif residue_mixed:
                rest = ["At least one of them also had another cause:", *steps]
            else:
                rest = ["Then retry."]
            steps = [
                f"{residue_reports} of them carried a PHI shape in a field a rule maps, past its "
                "first component, where a retarget or an identifier rule left it as captured. "
                f"{' '.join(residue_advice)} A keep would leave the whole field.",
                *rest,
            ]
        if separator_refused:
            # A keep is the wrong advice here too: it would emit the captured value whole.
            steps = [
                f"{separator_refused} of them were refused because the surrogate a rule wrote "
                "would hold the message's field separator, a control byte or a delimiter MSH-2 "
                "declares, in "
                f"{', '.join(separator_paths)}. A keep on such a field would emit the captured "
                "value: point the field at drop in an overlay.",
                *(
                    ["For the others:", *steps]
                    if separator_refused < failed - site_code_refused - header_refused
                    else ["Then retry."]
                ),
            ]
        if site_code_refused:
            # A keep is the wrong advice here too: the site-code pass reads a kept field.
            steps = [
                f"{site_code_refused} of them held a site code that no surrogate could replace "
                "without a digit the message declares as a separator or escape character. A keep "
                "does not help: the site-code pass reads a kept field too. Point each field that "
                "holds a site code at drop in an overlay.",
                *(
                    ["For the others:", *steps]
                    if site_code_refused < failed - header_refused
                    else ["Then retry."]
                ),
            ]
        if header_refused:
            # Neither a rule nor a keep helps here: the header line is the cause.
            steps = [
                *(
                    [
                        f"{delimiter_refused} of them had a header line that names other "
                        f"delimiters than the first MSH. {HEADER_LINE_REMEDY}"
                    ]
                    if delimiter_refused
                    else []
                ),
                *(
                    [
                        f"{escape_refused} of them declared a C0 control character as the escape "
                        f"or truncation character in MSH-2. {CONTROL_ESCAPE_REMEDY}"
                    ]
                    if escape_refused
                    else []
                ),
                *(["For the others:", *steps] if header_refused < failed else []),
            ]
        print(
            f"error: {failed} of {len(rows)} message(s) failed anonymization, still carried a "
            "forbidden token or had a field nobody decided — refusing to write a dataset (fail "
            f"closed). {before_check}{' '.join(steps)}",
            file=sys.stderr,
        )
        return 1
    try:
        _write_owner_only(args.out, "\n".join(lines) + "\n", in_place_on_windows=True)
    except OSError as exc:
        print(f"error: could not write the dataset to {args.out}: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {len(lines)} de-identified message(s) to {args.out}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "run":
        _configure_logging(args.log_level)
        if not _confirm_test_only(args.yes):
            print("aborted: test-data-only confirmation declined", file=sys.stderr)
            return 1
        try:
            return asyncio.run(_run(args))
        except KeyboardInterrupt:
            return 0
    if args.command == "naks":
        return asyncio.run(_naks(args))
    if args.command == "export":
        return asyncio.run(_export(args))
    if args.command == "purge":
        return asyncio.run(_purge(args))
    if args.command == "compare":
        return _compare(args)
    if args.command == "anonymize-captures":
        _configure_logging(args.log_level)
        return asyncio.run(_anonymize_captures(args))
    return 2  # unreachable: subparsers are required


if __name__ == "__main__":
    raise SystemExit(main())
