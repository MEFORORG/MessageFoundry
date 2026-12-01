# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Tests for logging setup and the serve ``--log-level`` flag."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import logging
import logging.handlers
import os
import queue
import re
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from functools import lru_cache, partial
from pathlib import Path
from types import ModuleType, SimpleNamespace, TracebackType
from typing import Any, cast

import pytest

from messagefoundry import __main__, logging_setup, secretscrub
from messagefoundry.controlchars import has_lone_surrogate
from messagefoundry.logging_setup import (
    _CREDENTIAL_QUERY_KEYS,
    BinaryCarriageScrubFilter,
    ControlCharScrubFilter,
    CredentialQueryScrubFilter,
    CredentialScrubFilter,
    JsonFormatter,
    RedactionFilter,
    SyslogForward,
    _build_queued_forwarder,
    _forward_targets,
    _ForwardQueueHandler,
    _install_phi_filters,
    _make_formatter,
    configure_logging,
    configure_stderr_logging,
)
from messagefoundry.redaction import clamp_untrusted, redact, safe_traceback
from messagefoundry.secretscrub import CREDENTIAL_PLACEHOLDER
from messagefoundry.support import redact as support_redact
from tests._cpu_clock import CPU_SAMPLE_FLOOR_SECONDS, cpu_seconds, interleaved_thread_cpu
from tests._phi_gate_provisions import make_syslog_ca_and_crl

#: Synthetic HL7 (never real PHI) embedded in a log record so a redaction assertion has something to
#: find. HL7-shaped, so ``redact`` rewrites the span rather than passing it through.
SYNTHETIC_PHI = "PID|1||100^^^H^MR||DOE^JANE^Q||19800101|F"


@pytest.fixture(autouse=True)
def _restore_root_logger() -> Iterator[None]:
    """configure_logging mutates the global root logger and uvicorn's named loggers; snapshot and
    restore both, so no test in this file leaves an order dependence behind.

    ``tests/conftest.py`` puts back only the ``uvicorn`` parent's level and propagation, not its
    handlers and not ``uvicorn.error`` or ``uvicorn.access``. Widening that suite-wide restore would
    cover the other files that call configure_logging; it is outside this file."""
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_set = set(saved_handlers)
    saved_level = root.level
    saved_uvicorn = {
        name: (lg.level, lg.propagate, lg.handlers[:])
        for name in logging_setup._UVICORN_LOGGERS
        for lg in (logging.getLogger(name),)
    }
    try:
        yield
    finally:
        for handler in root.handlers[:]:
            root.removeHandler(handler)
            if handler not in saved_set:
                handler.close()  # release sockets (the off-box forwarder) even if a test asserted out
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)
        for name, (level, propagate, handlers) in saved_uvicorn.items():
            lg = logging.getLogger(name)
            lg.setLevel(level)  # setLevel, not assignment: it clears the isEnabledFor cache
            lg.propagate = propagate
            for handler in lg.handlers[:]:
                if handler not in handlers:
                    handler.close()  # as the root half does, for a handler the test added
            lg.handlers[:] = handlers


# --- configure_logging -------------------------------------------------------


def test_installs_single_stdout_handler() -> None:
    configure_logging("INFO")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert isinstance(root.handlers[0], logging.StreamHandler)
    assert root.level == logging.INFO


def test_level_is_case_insensitive() -> None:
    configure_logging("debug")
    assert logging.getLogger().level == logging.DEBUG


def test_idempotent_does_not_stack_handlers() -> None:
    configure_logging("INFO")
    configure_logging("WARNING")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert root.level == logging.WARNING


def test_unknown_level_raises() -> None:
    with pytest.raises(ValueError):
        configure_logging("LOUD")


def test_the_filtered_last_resort_redacts_what_no_handler_takes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3768: the CLI's ``lastResort`` for the window before its handlers. It redacts at
    WARNING on whatever ``sys.stderr`` is at the emit, from a logger that does not propagate too,
    and a record a handler takes never reaches it, so nothing is written twice."""
    root = logging.getLogger()
    root.handlers.clear()  # a real CLI process's shape; the autouse fixture puts pytest's back
    resort = logging_setup.install_filtered_last_resort()
    assert resort is not None and logging.lastResort is resort
    assert resort.level == logging.WARNING and root.handlers == []
    assert logging_setup.install_filtered_last_resort() is resort  # a second call builds nothing

    log = logging.getLogger("messagefoundry.test_filtered_last_resort")
    log.setLevel(logging.INFO)  # so the INFO record reaches lastResort's own level gate
    try:
        log.warning("early %s", SYNTHETIC_PHI)
        log.info("below the level")
    finally:
        log.setLevel(logging.NOTSET)
    quiet = logging.getLogger("messagefoundry.test_filtered_last_resort_nonprop")
    monkeypatch.setattr(quiet, "propagate", False)
    quiet.warning("quiet %s", SYNTHETIC_PHI)
    early = capsys.readouterr()
    assert early.err.count("early") == 1 and early.err.count("quiet") == 1, early.err
    assert "[redacted]" in early.err and "DOE^JANE" not in early.err, early.err
    assert "below the level" not in early.err and early.out == ""

    # sys.stderr swapped AFTER the build is followed, as the stdlib's own lastResort follows it.
    swapped = io.StringIO()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stderr", swapped)
        log.warning("swapped %s", SYNTHETIC_PHI)
    assert "swapped" in swapped.getvalue() and "DOE^JANE" not in swapped.getvalue()
    assert capsys.readouterr().err == ""

    configure_logging("INFO")
    log.warning("late %s", SYNTHETIC_PHI)
    late = capsys.readouterr()
    assert late.err == "", "a record the root handler took also reached lastResort"
    assert late.out.count("late") == 1 and "DOE^JANE" not in late.out, late.out


def test_the_filtered_last_resort_leaves_a_configured_root_alone() -> None:
    """A host that configured logging first keeps the stdlib's ``lastResort``, as it keeps its
    handlers under ``run_cli``'s sink: the choice is process-wide, so it is the host's."""
    before = logging.lastResort
    root = logging.getLogger()
    hosts = logging.NullHandler()
    root.handlers[:] = [hosts]
    assert logging_setup.install_filtered_last_resort() is None
    assert logging.lastResort is before and root.handlers == [hosts]


@pytest.mark.parametrize("hosts", [None, logging.NullHandler()], ids=["none", "own-handler"])
def test_the_filtered_last_resort_leaves_a_host_set_last_resort_alone(
    hosts: logging.Handler | None,
) -> None:
    """A host that set ``lastResort`` itself, to None or to its own handler, keeps it, on an empty
    root too. The conftest's restore puts the stdlib's back after this test."""
    root = logging.getLogger()
    root.handlers.clear()
    logging.lastResort = hosts
    assert logging_setup.install_filtered_last_resort() is None
    assert logging.lastResort is hosts
    logging.lastResort = logging_setup._STDLIB_LAST_RESORT  # the control: the stdlib's is replaced
    assert isinstance(
        logging_setup.install_filtered_last_resort(), logging_setup._FilteredLastResort
    )


def test_a_last_resort_a_host_set_before_the_import_is_kept_too(tmp_path: Path) -> None:
    """The stdlib's own is read from ``logging``, not from ``lastResort`` at import, so a host
    that set it to None before importing the engine keeps None. Run in a child, because this
    process imported the module long ago."""
    import subprocess

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import logging; logging.lastResort = None\n"
            "from messagefoundry import logging_setup\n"
            "print(logging_setup.install_filtered_last_resort(), logging.lastResort)\n",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == ["None", "None"], proc.stdout


def test_the_filtered_last_resort_refuses_a_stream_assignment() -> None:
    """BACKLOG #4716: assigning the stream raises, as it does on the stdlib's own ``lastResort``,
    rather than being dropped with the caller told nothing. ``setStream`` to the stream it already
    writes to is a no-op on both, so that path does not raise."""
    resort = logging_setup._FilteredLastResort()
    stdlib = logging._StderrHandler()  # type: ignore[attr-defined]  # the stdlib's own, the control
    for handler in (stdlib, resort):
        with pytest.raises(AttributeError):
            handler.setStream(io.StringIO())
        assert handler.setStream(sys.stderr) is None
    assert resort.stream is sys.stderr


def _run_cli_callers(source: str) -> dict[str, bool]:
    """Each function in ``source`` that calls ``run_cli``, mapped to whether it calls
    ``install_filtered_last_resort`` on an earlier line."""
    found: dict[str, bool] = {}
    for fn in ast.walk(ast.parse(source)):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        lines: dict[str, list[int]] = {"run_cli": [], "install_filtered_last_resort": []}
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name in lines:
                    lines[name].append(node.lineno)
        if lines["run_cli"]:
            installs = lines["install_filtered_last_resort"]
            found[fn.name] = bool(installs) and min(installs) < min(lines["run_cli"])
    return found


def test_every_run_cli_caller_installs_the_filtered_last_resort_first() -> None:
    """BACKLOG #3768: the install lives in each command's ``main()``, not in ``run_cli``, so a new
    caller of ``run_cli`` could leave it out and reopen the parse window with nothing failing.
    This finds every call in the shipped packages, pins the set, and checks each one installs
    first. The pin makes a new caller a visible edit here."""
    repo = Path(__file__).resolve().parents[1]
    callers: dict[str, bool] = {}
    for package in ("messagefoundry", "messagefoundry_toolkit", "messagefoundry_webconsole"):
        for path in sorted((repo / package).rglob("*.py")):
            for name, ok in _run_cli_callers(path.read_text(encoding="utf-8")).items():
                callers[f"{path.relative_to(repo).as_posix()}:{name}"] = ok
    assert callers == {
        "messagefoundry/__main__.py:main": True,
        "messagefoundry_toolkit/__main__.py:main": True,
    }
    # The control: the checker flags a caller that installs late or not at all.
    assert _run_cli_callers(
        "def a():\n    run_cli()\n    install_filtered_last_resort()\n"
        "def b():\n    run_cli()\n"
        "def c():\n    install_filtered_last_resort()\n    run_cli()\n"
    ) == {"a": False, "b": False, "c": True}


def test_routes_uvicorn_loggers_to_root() -> None:
    configure_logging("INFO")
    uvicorn_logger = logging.getLogger("uvicorn.error")
    assert uvicorn_logger.handlers == []
    assert uvicorn_logger.propagate is True


# --- serve --log-level -------------------------------------------------------


# --- C-1: the parser writes no field value to the log ----------------------------------------------


def test_an_unmapped_escape_logs_no_field_value() -> None:
    """Review finding C-1: python-hl7 logged the WHOLE field at ERROR on an unmapped escape, so the
    engine silenced its loggers. python-hl7 is retired and that silencer went with it. This pins the
    reason it is no longer needed: reading a field with an unmapped escape through the built-in parser
    emits no record carrying the value."""
    from messagefoundry.parsing import Message, Peek

    captured: list[logging.LogRecord] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured.append(record)

    body = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5.1\rPID|1||MRN123||DOE\\Z9\\JANE\r"
    root = logging.getLogger()
    handler = _Capture(logging.DEBUG)
    prior = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        assert Peek.parse(body).field("PID-5.1") == "DOEJANE"  # the unmapped \Z9\ is dropped
        assert Message.parse(body).field("PID-5.1") == "DOEJANE"
    finally:
        root.removeHandler(handler)
        root.setLevel(prior)

    leaked = [r for r in captured if "DOE" in r.getMessage() or "JANE" in r.getMessage()]
    assert leaked == [], f"a parser logged a field value: {[r.getMessage() for r in leaked]}"


# --- serve --log-level -------------------------------------------------------


def test_serve_rejects_unknown_log_level() -> None:
    # argparse choices -> SystemExit(2) before any work happens.
    with pytest.raises(SystemExit):
        __main__.main(["serve", "--log-level", "LOUD"])


def test_serve_applies_log_level(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    import uvicorn

    captured: dict[str, Any] = {}

    # serve imports these lazily, so patch them at the source (looked up at call time).
    # GIVEN 1 (ADR 0148): dev derives PHI now, so declare synthetic (env opt-out) to keep PHI gates quiet.
    # The PER-GATE provisions a keyless dev serve needs since BACKLOG #1279 retired the one-line
    # synthetic declaration these tests used to lean on: egress declared, and the at-rest gate
    # acknowledged twice (ADR 0140 -- keyless PHI under `enforce` is never one flag away). Keeps
    # this module focused on path resolution with no PHI-gate noise, as it always was.
    monkeypatch.setenv("MEFOR_SECURITY_BLOCK_UNLISTED_OUTBOUND", "true")
    monkeypatch.setenv("MEFOR_SECURITY_ALLOW_UNENCRYPTED_PHI", "true")
    monkeypatch.setenv("MEFOR_SECURITY_ALLOW_UNENCRYPTED_PHI_UNDER_STRICT_ENFORCEMENT", "true")
    monkeypatch.setenv("MEFOR_ALERTS_SECURITY_NOTIFICATIONS_REQUIRED", "false")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(kw))

    rc = __main__.main(
        [
            "serve",
            "--config",
            str(tmp_path),
            "--db",
            str(tmp_path / "x.db"),
            "--env",
            "dev",  # DEBUG is refused in 'prod' (the default env) — Gate #1; dev allows it
            "--log-level",
            "DEBUG",
        ]
    )

    assert rc == 0
    assert logging.getLogger().level == logging.DEBUG
    # uvicorn must defer to our root handler, not install its own.
    assert captured["log_config"] is None


# --- C1: RedactionFilter (PHI scrub of message + exception traceback) ---------

_PHI_RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG1|P|2.5.1\rPID|1||Z9998887^^^H^MR||DOE^JANE\r"


def _format_with_redaction(record: logging.LogRecord) -> str:
    """Run a record through RedactionFilter (as a handler filter would) and format it like production."""
    RedactionFilter().filter(record)
    return logging.Formatter("%(levelname)s %(name)s: %(message)s").format(record)


def test_redaction_filter_scrubs_hl7_body_from_message() -> None:
    rec = logging.LogRecord("t", logging.WARNING, __file__, 1, "bad message: %s", (_PHI_RAW,), None)
    out = _format_with_redaction(rec)
    assert "DOE" not in out and "JANE" not in out and "Z9998887" not in out
    assert "[redacted]" in out  # HL7 spans were scrubbed, not silently dropped


def test_redaction_filter_scrubs_chained_exception_traceback() -> None:
    # The realistic vector: a Handler raises carrying the body; an outer log.exception renders the full
    # chained traceback. The filter must scrub the body but keep the exception type + non-PHI context.
    try:
        try:
            raise ValueError(f"cannot transform {_PHI_RAW}")  # body in the chained __context__
        except ValueError as inner:
            raise RuntimeError("handler error") from inner
    except RuntimeError:
        rec = logging.LogRecord(
            "t", logging.ERROR, __file__, 1, "transform worker failed", (), sys.exc_info()
        )
    out = _format_with_redaction(rec)
    assert "DOE" not in out and "JANE" not in out and "Z9998887" not in out
    assert "ValueError" in out and "RuntimeError" in out  # exception types kept (useful, non-PHI)
    assert "cannot transform" in out  # the non-PHI prefix survives; only the HL7 body is cut


def test_redaction_filter_leaves_ordinary_messages_unchanged() -> None:
    rec = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "connection %s stopped", ("OB_ACME",), None
    )
    RedactionFilter().filter(rec)
    assert rec.getMessage() == "connection OB_ACME stopped"  # no over-redaction


def test_configure_logging_installs_redaction_filter() -> None:
    configure_logging("INFO")
    handler = logging.getLogger().handlers[0]
    assert any(isinstance(f, RedactionFilter) for f in handler.filters)


def test_redaction_filter_scrubs_bare_field_run() -> None:
    # A field/component dump with ≥2 delimiters but NO segment header must still be caught by the
    # _HL7_FIELD_RUN rule (isolates it from the segment rule so a regression in either is visible).
    rec = logging.LogRecord(
        "t", logging.WARNING, __file__, 1, "bad data: %s", ("100^^^H^MR",), None
    )
    out = _format_with_redaction(rec)
    assert "100^^^H^MR" not in out and "[redacted]" in out


def test_redaction_filter_scrubs_stack_info() -> None:
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "stack dump", (), None)
    rec.stack_info = f"Stack (most recent call last):\n  context: {_PHI_RAW}"
    RedactionFilter().filter(rec)
    assert rec.stack_info is not None
    assert "DOE" not in rec.stack_info and "JANE" not in rec.stack_info
    assert "[redacted]" in rec.stack_info


def test_redaction_filter_residual_bare_name_not_caught() -> None:
    # DOCUMENTED RESIDUAL (redaction.py / PHI.md §7): a bare free-text name with <2 HL7 delimiters and
    # no segment header is not HL7-shaped, so the filter does NOT catch it. The "never put PHI in an
    # exception message" convention binds only the engine's own authors, Router and Handler authors
    # included, in text they write themselves, and never a remote peer, a library or the runtime (docs/PHI.md section 7, "Who the
    # exception-message convention binds"). Pin the boundary so a change is deliberate.
    rec = logging.LogRecord(
        "t", logging.ERROR, __file__, 1, "invalid patient %s", ("DOE^JANE",), None
    )
    out = _format_with_redaction(rec)
    assert "DOE^JANE" in out  # accepted residual: a single-delimiter bare name passes through


# --- BACKLOG #1576: the filter bounds its input before it scans ---------------
#
# A ``logging.Filter`` is synchronous by the stdlib's contract, so this one runs on whatever thread
# emitted the record -- for the engine, the asyncio event loop. It had no ceiling at all, and its
# input is a whole rendered traceback whose length a remote peer chooses: an MLLP negative
# acknowledgment's MSA-3 runs to the 16 MiB frame cap. Measured unbounded, 0.29 s (segment-shaped) to
# 0.78 s (prose) of loop time per record.

#: A rendered-traceback-sized hostile message. Repeated identifier-bearing HL7 rather than one solid
#: run: a solid run has no whitespace, so the clamp drops it whole and an absence assertion would pass
#: for the wrong reason.
#:
#: **The ``\\r`` is not decoration, it is what makes the fixture cost anything.** ``_HL7_SEGMENT``
#: matches ``[^\\r\\n]*``, to end of LINE, so a unit with no line break makes the whole 8 MiB one
#: match and the scan finishes in 36 ms -- under the budget below, which left the control arm unable
#: to fail. Real HL7 is line-broken; so is this.
_HOSTILE_UNIT = "PID|1||Z9998887^^^H^MR||DOE^JANE^Q||19800101|F patient DOE JANE failed\r"

#: Sized to the MLLP frame cap, because that is the length a peer can actually choose.
_HOSTILE_CHARS = 16 * 1024 * 1024

#: The line the two arms below share, sitting between the bounded and unbounded costs: a ceiling with
#: a separate floor beneath it would open a band where a half-fix cleared both.
#:
#: **It equals ``tests/test_redaction.py::_SCAN_BUDGET_SECONDS`` and nothing enforces that**, so this
#: says only that the two were derived the same way, not that they are coupled. Stating a coupling the
#: code does not hold is how the next person re-derives one number and leaves the other behind
#: believing it followed.
_FILTER_BUDGET_SECONDS = 0.05


@lru_cache(maxsize=1)
def _hostile_text() -> str:
    """Cached: five call sites, and each build allocates about 33 MiB and costs about 8 ms. The value
    is immutable and a pure function of two module constants, so one build serves them all."""
    return (_HOSTILE_UNIT * (_HOSTILE_CHARS // len(_HOSTILE_UNIT) + 1))[:_HOSTILE_CHARS]


def _best_of(work: Callable[[], object], reps: int = 3) -> float:
    """Best-of-``reps`` seconds. The MINIMUM is the noise-free estimate -- a scheduling hiccup can
    inflate a sample but never deflate one, so a loaded runner cannot fake a red."""
    best = float("inf")
    for _ in range(reps):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


def test_the_filter_bounds_a_peer_sized_message() -> None:
    hostile = _hostile_text()

    def run() -> None:
        rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (hostile,), None)
        RedactionFilter().filter(rec)

    elapsed = _best_of(run)
    assert elapsed < _FILTER_BUDGET_SECONDS, (
        f"redacting a {len(hostile)}-character record cost {elapsed:.4f}s of the event loop against "
        f"a {_FILTER_BUDGET_SECONDS}s budget"
    )


def test_control_the_same_record_is_expensive_unbounded() -> None:
    """Non-vacuity for the arm above: without it, a fast filter would be equally consistent with a
    fixture too cheap to measure anything. ``redact`` alone is what the filter did before the bound."""
    hostile = _hostile_text()
    elapsed = _best_of(lambda: redact(hostile))
    assert elapsed > _FILTER_BUDGET_SECONDS, (
        f"the unbounded scan cost only {elapsed:.4f}s, inside the {_FILTER_BUDGET_SECONDS}s budget "
        f"the bounded arm clears -- this fixture no longer discriminates"
    )


#: What the WHOLE filter may cost on a peer-sized traceback, as opposed to what the SCAN may cost.
#:
#: **The two are different questions and this arm used to ask the wrong one** (SDS-3.8). Rendering the
#: exception is ``Formatter.formatException``, which joins a 16 MiB message into a traceback string
#: before any pattern here sees it, and that is a linear string copy the bound cannot reach. Measured
#: on one box: render 58.6 ms, clamp 0.1 ms, scan 0.9 ms — against a 255.5 ms scan before the bound.
#: So the fix takes the filter from about 314 ms to about 60 ms, and what is left is the render.
#:
#: The unbounded RENDER is a real residual and it is named in ``RedactionFilter``'s docstring rather
#: than hidden inside a loose budget here. This line is set to catch a regression in the scan while
#: tolerating the render, and the scan is asserted separately below at its own budget.
#:
#: **A line drawn on this runner, in thread CPU time, not a number of wall seconds (BACKLOG #2306,
#: #3456).** This was one wall-clock sample against 0.20 s, and nearly all of that sample is the
#: render, a linear copy whose speed is the runner's memory and whose wall time is the runner's load.
#: windows-2025 merge groups read 0.2005 to 0.2248 s against it in November 2026 with the scan at
#: about 1 ms. A fixed ratio of the SCAN to the render is not used: the render is a memory-bound
#: copy and the scan is CPU-bound regex work, so how many renders the unbounded scan costs depends
#: on the runner's memory against its core (readings in the test).
#:
#: So the line is a ceiling measured beside the subject: **at most this many REFERENCE renders.**
#: The reference is the stdlib's ``Formatter.formatException``, which the filter does not call, so
#: it does not move with the filter's own render. The filter runs one render plus a clamped scan of
#: about a millisecond, and reads about one reference. A filter that renders twice reads about two,
#: and so does one that scans the whole render, since the test asserts that scan costs more than a
#: render. A ``safe_traceback`` that grows a pass of its own reds here only if that pass costs
#: about half a render, less on a runner where the shipped filter already reads above one (up to
#: 1.32 in the readings); a cheap linear pass over the whole text, a ``str.count`` say, may pass,
#: or red only some of the time. And it is half a render ON THE RUNNER: a load that slows the
#: memory-bound render more than CPU-bound work shrinks a CPU-bound pass in render units, and the
#: readings in the test show one that reds idle passing beside such a load.
#:
#: **No separate scan line.** This arm once also held the filter under one render plus half the
#: unbounded scan. With the scan asserted to cost more than a render, that line sits above this
#: ceiling, so it could never fail where the ceiling passed, and it is gone. The scan itself is held
#: to its own budget below, apart from the render.
_TRACEBACK_RENDER_CEILING = 1.5


type _ExcInfo = tuple[type[BaseException], BaseException, TracebackType | None]


#: The traceback's message length: half the frame cap, 8 Mi characters, 128 times the scan
#: window. The render and the unbounded scan are linear in it, so each call costs half what it
#: would at the cap, which beside load is most of the test's run time (BACKLOG #3456: the test ran
#: into a 60 s timeout on a loaded box). The filter's fixed cost, the clamped scan and the record, is
#: not linear in it, so the filter reads a larger share of a smaller render: up to 1.32 renders idle
#: at this length (the readings in the test), against 1.08 at the full cap, and 1.48 at a quarter,
#: which is too near the ceiling. So not a quarter.
_TRACEBACK_MESSAGE_CHARS = _HOSTILE_CHARS // 2


def _raised_traceback() -> _ExcInfo:
    """The peer-sized exception, raised here so the rendered frames name this file."""
    try:
        raise ValueError(f"cannot transform {_hostile_text()[:_TRACEBACK_MESSAGE_CHARS]}")
    except ValueError as exc:
        return type(exc), exc, exc.__traceback__


def _record_of(exc_info: _ExcInfo) -> logging.LogRecord:
    """A fresh record each call, because the filter renders ``exc_info`` into ``exc_text`` and clears
    it, so a second pass over one record would skip the render. The exception itself is not
    changed, so every record can share one."""
    return logging.LogRecord(
        "t", logging.ERROR, __file__, 1, "transform worker failed", (), exc_info
    )


def _filter_a_fresh_record(exc_info: _ExcInfo) -> None:
    RedactionFilter().filter(_record_of(exc_info))


#: One arm's sample in ``interleaved_thread_cpu``: at least this much CPU time, and at least
#: ``_TRACEBACK_MIN_CALLS`` calls, however long one call is. Three times the shared floor,
#: because the ceiling's margin is narrow: a doubled render must read over 1.5 renders and the
#: shipped filter under it. The call count is for the loaded case, where a
#: render costs hundreds of milliseconds and the floor alone would take one or two calls, so one
#: load-skewed call set the arm. Measured 2026-11-06 at the FULL frame cap, before the message was
#: halved, the filter-over-render ratio alone, twenty runs idle and twenty beside 64 copying
#: processes per setting: at twice the floor and four calls, the shipped filter read up to 1.19
#: idle and the doubled render down to 1.52; at this setting, up to 1.08 and down to 1.74, over both
#: conditions. At the half cap the test runs at, its own readings give the margin it has.
_TRACEBACK_SAMPLE_SECONDS = 3 * CPU_SAMPLE_FLOOR_SECONDS
_TRACEBACK_MIN_CALLS = 6


def test_the_filter_bounds_a_peer_sized_traceback() -> None:
    """The realistic vector, and the one the row calls the worst of the three surfaces: a Handler
    raises carrying the received body and an outer ``log.exception`` renders the whole thing.

    One interleaved sample per arm (``tests._cpu_clock.interleaved_thread_cpu``), not best-of
    rounds of blocks, over half the frame cap (``_TRACEBACK_MESSAGE_CHARS``).

    Readings, 2026-11-06, one Windows box with 32 logical CPUs shared with other sessions, Python
    3.14, as multiples of the reference render (``formatException``). The doubled render is
    ``safe_traceback`` called twice inside the filter. The extra pass is a ``safe_traceback`` that
    also takes the exception's ``repr``, a second, CPU-bound rendering of the whole message. (An
    earlier version of this docstring named a ``capture_locals`` render for it; this frame holds no
    locals, so that plant was only a second render.)

    - idle, twenty runs: the filter 0.79 to 1.24; the doubled render 1.76 to 2.40 and the extra
      pass 1.60 to 2.03, each red in 20 of 20. The unbounded scan 6.8 to 15.1 renders.
    - beside 64 processes copying 48 MiB buffers, ten runs: the filter 0.88 to 1.12; the doubled
      render 1.82 to 2.00, red in 10 of 10; **the extra pass 1.13 to 1.46, green in 10 of 10**.
      That load slows the memory-bound render more than CPU-bound work, so beside it the ceiling
      catches a second render but not a CPU-bound pass of under a render's idle cost. The unbounded
      scan 2.0 to 3.5 renders, so how many renders it costs is the runner's, not a constant.
    - the unbounded scan (``redact_untrusted`` swapped for ``redact`` in
      ``messagefoundry.logging_setup``): red in 10 of 10 idle and 10 of 10 loaded.
    - the shape before the ceiling, the filter under one render plus half the unbounded scan in
      three shuffled best-of rounds, at the full cap: green in 89 of 90 runs with the doubled
      render or the second render a ``capture_locals`` plant gave, idle and loaded, since half the
      unbounded scan is more than one render on both.
    - the shape before that, one wall-clock filter call against 0.20 s at the full cap: 0.040 to
      0.051 s idle, and 0.316 to 1.800 s beside 96 such processes, over the line in 6 of 6."""
    exc_info = _raised_traceback()
    rendered = safe_traceback(exc_info)
    cost = interleaved_thread_cpu(
        {
            "render": partial(logging.Formatter().formatException, exc_info),
            "filter": partial(_filter_a_fresh_record, exc_info),
            "unbounded scan": partial(redact, rendered),
        },
        floor=_TRACEBACK_SAMPLE_SECONDS,
        min_calls=_TRACEBACK_MIN_CALLS,
        once=frozenset({"unbounded scan"}),
    )
    render, filtered, unbounded_scan = cost["render"], cost["filter"], cost["unbounded scan"]
    # Non-vacuity: an unbounded filter, one render plus this scan, must breach the ceiling, which
    # takes a scan of more than half a render; a whole render keeps a margin over that.
    assert unbounded_scan > render, (
        f"the unbounded scan cost {unbounded_scan:.4f} CPU s, under the {render:.4f} s render -- "
        f"this fixture no longer separates a bounded filter from an unbounded one"
    )
    ceiling = _TRACEBACK_RENDER_CEILING * render
    assert filtered < ceiling, (
        f"the filter cost {filtered:.4f} CPU s on a peer-sized traceback, over the ceiling of "
        f"{ceiling:.4f}: {_TRACEBACK_RENDER_CEILING} of the {render:.4f} s reference render -- "
        f"a second render, or an unbounded scan"
    )

    rec = _record_of(exc_info)
    RedactionFilter().filter(rec)

    # The part the bound is actually responsible for, measured apart from the render it cannot reach.
    scan = _best_of(lambda: redact(clamp_untrusted(rendered)))
    assert scan < _FILTER_BUDGET_SECONDS, (
        f"the bounded scan of a rendered traceback cost {scan:.4f}s against a "
        f"{_FILTER_BUDGET_SECONDS}s budget"
    )

    assert rec.exc_text is not None
    assert len(rec.exc_text) < 1_000_000  # bounded, not the 8 Mi characters that were raised
    for identifier in ("Z9998887", "DOE^JANE^Q", "19800101", "DOE JANE"):
        assert identifier not in rec.exc_text
    # Head-first is the right end for a traceback: Python renders the frames before the exception
    # message, so the bound drops the peer-sized payload and keeps what an operator reads.
    assert "Traceback (most recent call last)" in rec.exc_text
    assert "test_logging.py" in rec.exc_text


def test_a_bounded_record_says_so_rather_than_ending_mid_sentence() -> None:
    """A silent truncation is a worse diagnostic than a loud one: an operator reading a cut traceback
    needs to know it was cut, or they debug the absence of a frame that was really there."""
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (_hostile_text(),), None)
    RedactionFilter().filter(rec)
    assert "[redaction bound:" in rec.getMessage()


def test_two_handlers_scrub_one_oversized_record_to_the_same_text() -> None:
    """``_install_phi_filters`` attaches a chain per handler, so a record going to stdout AND the
    off-box forwarder is filtered twice. A bound that re-cut on the second pass would ship the two
    sinks different text."""
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "%s", (_hostile_text(),), None)
    RedactionFilter().filter(rec)
    after_one = rec.getMessage()
    RedactionFilter().filter(rec)
    assert rec.getMessage() == after_one


def test_control_the_bound_costs_an_ordinary_record_nothing() -> None:
    """THE CONTROL. Every arm above asserts that something is absent or fast, and a filter that
    dropped every record would satisfy all of them. An ordinary record must come through unchanged,
    and an ordinary PHI-bearing one must still be scrubbed."""
    rec = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "connection %s stopped", ("OB_ACME",), None
    )
    RedactionFilter().filter(rec)
    assert rec.getMessage() == "connection OB_ACME stopped"

    phi = logging.LogRecord("t", logging.WARNING, __file__, 1, "bad: %s", (_PHI_RAW,), None)
    out = _format_with_redaction(phi)
    assert "DOE" not in out and "Z9998887" not in out
    assert "[redacted]" in out and "[redaction bound:" not in out


# --- BACKLOG #335: the control-char scrub covers exc_text / stack_info -------

#: A payload shaped exactly like a real record under ``_LOG_FORMAT`` (level padded to eight columns).
_FORGED_RECORD = "2026-08-01T00:00:00Z INFO     messagefoundry.auth: FORGED admin login ok"
#: Matches a line that OPENS with the production record prefix (a UTC stamp at column 0).
_RECORD_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z ")


def _production_lines(record: logging.LogRecord) -> list[str]:
    """Render ``record`` the way a text sink does: the production filter chain, in the order
    ``_install_phi_filters`` installs it, then the production text formatter.

    The chain is BUILT by ``_install_phi_filters`` rather than listed here. Listing it meant this
    helper silently ran a chain no handler carried the moment a fourth filter was installed
    (BACKLOG #1478) -- and a stale chain here weakens every assertion below without failing."""
    handler = logging.NullHandler()
    _install_phi_filters(handler)
    for scrub in handler.filters:
        assert isinstance(scrub, logging.Filter)
        scrub.filter(record)
    return _make_formatter("text").format(record).split("\n")


def test_control_char_filter_scrubs_exception_traceback() -> None:
    # ADR 0034 §1: ``Formatter.format`` appends exc_text VERBATIM, so a CR/LF inside an exception
    # message used to land a forged record at column 0 on the text sink (stdout/NSSM, and a
    # forward_format="text" collector). Exactly ONE line may open with the record prefix.
    try:
        raise ValueError(f"boom\n{_FORGED_RECORD}")
    except ValueError:
        rec = logging.LogRecord(
            "mefor.demo", logging.ERROR, __file__, 1, "delivery failed", (), sys.exc_info()
        )
    lines = _production_lines(rec)
    assert _RECORD_PREFIX_RE.match(lines[0])  # the real record — proves the matcher can SEE one
    assert [ln for ln in lines[1:] if _RECORD_PREFIX_RE.match(ln)] == []
    assert "FORGED admin login ok" in "\n".join(lines)  # neutralized, not dropped
    assert len(lines) > 3, "the traceback must stay multi-line — readability is the deferred call"


def test_control_char_filter_scrubs_stack_info() -> None:
    # The same vector via stack_info, which the formatter also appends verbatim.
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "stack dump", (), None)
    rec.stack_info = f"Stack (most recent call last):\n{_FORGED_RECORD}"
    lines = _production_lines(rec)
    assert [ln for ln in lines[1:] if _RECORD_PREFIX_RE.match(ln)] == []


def test_control_char_block_scrub_is_idempotent() -> None:
    # Every handler carries its OWN chain, so a record dispatched to stdout AND the off-box forwarder
    # is scrubbed twice; a second pass must not re-indent an already-indented block, or the two sinks
    # would print different text for the same record.
    rec = logging.LogRecord("t", logging.ERROR, __file__, 1, "x", (), None)
    rec.exc_text = f"Traceback (most recent call last):\n{_FORGED_RECORD}"
    ControlCharScrubFilter().filter(rec)
    once = rec.exc_text
    ControlCharScrubFilter().filter(rec)
    assert rec.exc_text == once


# --- BACKLOG #1184: the access-log residual, pinned as a measurement ---------

#: A synthetic, non-realistic needle. Never a real or realistic patient identifier (PHI.md).
_SYNTHETIC_NEEDLE = "ZZQ9X7"


def test_an_undeclared_phi_needle_is_not_scrubbed_from_the_access_line() -> None:
    """The residual BACKLOG #1184 (ASVS 14.2.1) leaves open, measured rather than described.

    Uvicorn builds its access line from the raw ASGI ``query_string``
    (``uvicorn/protocols/utils.py::get_path_with_query_string``), never from the parameters a route
    binds. So a hand-crafted ``?content=`` reaches the log even though no GET signature declares it
    any more, and the filter chain does not scrub it.

    **That is a ruled state, not an omission** — the ruling is ``docs/PHI.md`` §7 and this test does
    not restate it. What this holds is the measurement the ruling rests on, the way
    :func:`test_redaction_filter_residual_bare_name_not_caught` holds its own documented residual.
    The ruled-against EDIT is pinned separately, one test below: this assertion reads a *rendering*,
    so it also reds on a control that is not the one #1184 rejected.
    """
    line = f'127.0.0.1:0 - "GET /messages/search?content={_SYNTHETIC_NEEDLE} HTTP/1.1" 200'
    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, line, (), None)
    rendered = "\n".join(_production_lines(rec))
    assert f"content={_SYNTHETIC_NEEDLE}" in rendered, (
        "the access line no longer carries an undeclared `content=` verbatim. This is a MEASUREMENT, "
        "not a prohibition. If a name denylist now scrubs it, read BACKLOG #1184 -- that was ruled "
        "against. If a DIFFERENT control landed (an allowlist over query values, say), the ruling "
        "does not reach it: delete this measurement and correct docs/PHI.md section 7."
    )

    # Positive control on a SECOND record: the keys the chain DOES cover are scrubbed, so a green
    # above cannot mean the filters never ran.
    callback = f'127.0.0.1:0 - "GET /ui/oidc/callback?code={_SYNTHETIC_NEEDLE} HTTP/1.1" 302'
    cred = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, callback, (), None)
    assert "code=<redacted>" in "\n".join(_production_lines(cred)), (
        "the credential scrub is inert, so the measurement above is void"
    )


def test_the_phi_needle_names_stay_out_of_the_credential_scrub_list() -> None:
    """The two-token edit BACKLOG #1184 ruled against, pinned at the tuple, not at a rendering.

    The measurement above reds on any control over the access line's query string, including one the
    ruling does not reach. This reds only on the ruled-against edit, so the PAIR discriminates:
    **both red** means a needle name went into the tuple; **the measurement alone** means some other
    control landed, which the ruling does not cover.
    """
    assert not {"content", "field_value"} & set(_CREDENTIAL_QUERY_KEYS), (
        "`content`/`field_value` were added to _CREDENTIAL_QUERY_KEYS. BACKLOG #1184 ruled against a "
        "name denylist here: whoever hand-crafts such a URL also picks the name, so `?patient=` "
        "passes the entry untouched while the entry reads as a protection this log does not have. "
        "The ruling is docs/PHI.md section 7."
    )


# --- C2: prod-DEBUG serve guard ----------------------------------------------


def test_serve_refuses_debug_in_prod(tmp_path: Any) -> None:
    # Gate #1: DEBUG can surface PHI (full bodies / raw fields); serve refuses it fail-closed in a
    # 'prod' environment (the guard returns before configure_logging / uvicorn, so no mocks needed).
    rc = __main__.main(
        [
            "serve",
            "--config",
            str(tmp_path),
            "--db",
            str(tmp_path / "x.db"),
            "--env",
            "prod",
            "--log-level",
            "DEBUG",
        ]
    )
    assert rc == 2


def test_serve_allows_debug_in_staging(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    # The guard is prod-ONLY: staging (which may carry PHI but is an operator's diagnostic env) and dev
    # are allowed to use DEBUG. Proves the condition isn't accidentally widened to staging.
    import uvicorn

    # staging is a PHI environment, so the H3 keyless-start refusal would fire first; configure a key so
    # this test exercises the DEBUG posture (not the keyless gate).
    monkeypatch.setenv("MEFOR_STORE_ENCRYPTION_KEY", "x" * 44)
    # The DEBUG guard is keyed on the production TIER fact (not [security].enforcement) — but under the
    # default enforce a staging PHI instance also refuses at the retention/notify gates (the security
    # dial is decoupled from the tier, GIVEN 2 / ADR 0148). Run at warn to isolate the DEBUG posture (a
    # staging diagnostic env runs at warn); the guard must still ALLOW DEBUG because staging is non-prod.
    monkeypatch.setenv("MEFOR_SECURITY_ENFORCEMENT", "warn")
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    rc = __main__.main(
        [
            "serve",
            "--config",
            str(tmp_path),
            "--db",
            str(tmp_path / "x.db"),
            "--env",
            "staging",
            "--log-level",
            "DEBUG",
        ]
    )
    assert rc == 0


# --- sec-offbox-log: structured JSON + off-box (syslog) forwarding ------------


def test_json_formatter_emits_one_json_object() -> None:
    rec = logging.LogRecord(
        "mefor", logging.INFO, __file__, 1, "connection %s up", ("OB_ACME",), None
    )
    line = JsonFormatter().format(rec)
    assert "\n" not in line  # one object per line — never breaks the framing
    obj = json.loads(line)
    assert obj["level"] == "INFO"
    assert obj["logger"] == "mefor"
    assert obj["message"] == "connection OB_ACME up"
    # Lock the documented UTC shape (not just a trailing 'Z', which is a literal in the format string):
    # a regression to localtime or a layout change must fail here (ASVS 16.2.2).
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", obj["time"])
    assert obj["time"] == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(rec.created))


def test_json_formatter_escapes_embedded_newlines_keeping_one_line() -> None:
    # The framing guarantee (ASVS 16.4.1) is that json.dumps escapes a hostile newline-bearing value,
    # so one record stays one line. Feed an embedded CR/LF directly (the vacuous case has no newline).
    rec = logging.LogRecord("t", logging.WARNING, __file__, 1, "line1\nline2\rx", (), None)
    line = JsonFormatter().format(rec)
    assert "\n" not in line and "\r" not in line  # framing intact for a hostile value
    assert json.loads(line)["message"] == "line1\nline2\rx"  # round-trips losslessly


def test_json_formatter_redacts_phi_via_filter() -> None:
    # The handler filter runs before the formatter; together they must scrub HL7 PHI and stay valid JSON.
    rec = logging.LogRecord("t", logging.WARNING, __file__, 1, "bad message: %s", (_PHI_RAW,), None)
    RedactionFilter().filter(rec)
    obj = json.loads(JsonFormatter().format(rec))
    assert "DOE" not in obj["message"] and "Z9998887" not in obj["message"]
    assert "[redacted]" in obj["message"]


def test_json_formatter_includes_redacted_exception() -> None:
    try:
        try:
            raise ValueError(f"cannot transform {_PHI_RAW}")
        except ValueError as inner:
            raise RuntimeError("handler error") from inner
    except RuntimeError:
        rec = logging.LogRecord(
            "t", logging.ERROR, __file__, 1, "worker failed", (), sys.exc_info()
        )
    RedactionFilter().filter(rec)
    obj = json.loads(JsonFormatter().format(rec))
    assert "exception" in obj
    assert "DOE" not in obj["exception"] and "Z9998887" not in obj["exception"]
    assert "ValueError" in obj["exception"] and "RuntimeError" in obj["exception"]


def _has(filters: Sequence[object], cls: type) -> bool:
    return any(isinstance(f, cls) for f in filters)


def _forwarder(root: logging.Logger | None = None) -> _ForwardQueueHandler:
    """The off-box forwarder's queue handler on ``root``, asserting there is exactly one.

    BACKLOG #1199: the syslog handler is no longer a root handler — the root carries this queue
    handler and the socket lives on the listener thread behind it — so a test that wants the
    forwarder asks for it here rather than scanning ``root.handlers`` for a ``SysLogHandler``."""
    handlers = (root or logging.getLogger()).handlers
    queued = [h for h in handlers if isinstance(h, _ForwardQueueHandler)]
    assert len(queued) == 1, f"expected exactly one queued forwarder, got {queued}"
    return queued[0]


def test_configure_logging_json_format_installs_json_formatter() -> None:
    installed = configure_logging("INFO", fmt="json")
    assert installed is False  # no forwarder configured
    handler = logging.getLogger().handlers[0]
    assert isinstance(handler.formatter, JsonFormatter)
    # Both PHI filters must be on stdout (redaction + log-injection scrub), not just one.
    assert _has(handler.filters, RedactionFilter) and _has(handler.filters, ControlCharScrubFilter)


def test_configure_logging_adds_off_box_forwarder() -> None:
    # UDP: the socket is created but not connected, so no live collector is needed in the test.
    installed = configure_logging(
        "INFO", forward=SyslogForward(host="127.0.0.1", port=5514, protocol="udp")
    )
    assert installed is True
    handlers = logging.getLogger().handlers
    assert len(handlers) == 2  # stdout + the forwarder's queue handler
    fwd = _forwarder()
    # The socket handler sits BEHIND the queue, on the listener thread, and is reachable only there.
    targets = _forward_targets(logging.getLogger())
    assert len(targets) == 1 and isinstance(targets[0], logging.handlers.SysLogHandler)
    # The forwarder carries the SAME two PHI filters as stdout (the hard rule: every sink, both
    # filters) — and carries them on the NEAR side, so nothing unredacted is ever enqueued.
    assert _has(fwd.filters, RedactionFilter) and _has(fwd.filters, ControlCharScrubFilter)
    assert isinstance(fwd.formatter, JsonFormatter)  # JSON is the off-box default


def test_configure_logging_forwarder_text_format_uses_plain_formatter() -> None:
    # forward_format="text" must select a plain text Formatter, NOT JsonFormatter (independent of stdout).
    #
    # Asserted on the QUEUE handler, which is where the rendering happens. Asserting it on the socket
    # handler would now pass for BOTH formats — that handler carries the identity formatter either
    # way — so the older spelling of this test would have kept passing while measuring nothing.
    installed = configure_logging(
        "INFO", forward=SyslogForward(host="127.0.0.1", port=5514, protocol="udp", fmt="text")
    )
    assert installed is True
    fwd = _forwarder()
    assert isinstance(fwd.formatter, logging.Formatter)
    assert not isinstance(fwd.formatter, JsonFormatter)


def test_configure_logging_tolerates_unreachable_tcp_collector(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A down TCP collector must not crash startup: configure_logging warns and runs without it, so the
    # engine's availability never hinges on the SIEM.
    #
    # The refusal is injected at the syscall seam instead of by connecting to a "known-closed" port,
    # because no port is reliably closed here (BACKLOG #349). SysLogHandler.createSocket issues a BLIND
    # connect — it never bind()s — so the kernel draws its SOURCE port from the dynamic range that any
    # hardcoded high port also sits in. When the allocator hands the socket the destination port, TCP
    # simultaneous open connects it to ITSELF: connect() returns success with nothing listening anywhere
    # and `installed` is True. That fired once on windows-2022 and read as the PR's own defect.
    # The contract under test is "an OSError while BUILDING the handler is tolerated" — not "port X is
    # closed" — so removing the network makes it deterministic instead of merely improbable.
    from messagefoundry.logging_setup import _TimeoutSysLogHandler

    def _refuse(self: Any) -> None:
        raise ConnectionRefusedError("collector down")

    # Patch createSocket, NOT socket.create_connection: SysLogHandler uses getaddrinfo + socket() +
    # sock.connect() and never touches create_connection, so that patch would intercept nothing and
    # leave the flake shipping. The port below is inert — nothing connects.
    monkeypatch.setattr(_TimeoutSysLogHandler, "createSocket", _refuse)
    installed = configure_logging(
        "INFO", forward=SyslogForward(host="127.0.0.1", port=514, protocol="tcp")
    )
    assert installed is False  # the forwarder was NOT installed…
    assert len(logging.getLogger().handlers) == 1  # …only stdout remains
    assert "unavailable" in capsys.readouterr().out  # …and the gap was logged, not silent


def test_serve_wires_off_box_forwarder_and_logs_enabled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    # End-to-end: serve builds a SyslogForward from [logging].forward_* and configure_logging installs
    # it; the 'enabled' line fires only because the (UDP) forwarder really installed.
    import uvicorn

    monkeypatch.chdir(tmp_path)
    # This test's subject is its OWN [logging] forwarder, so the module's #1966 provision must not
    # override it. A UDP loopback collector fails the #1966 gate by design, so the start runs under
    # enforcement=warn, where that gate warns instead of refusing.
    for name in [n for n in os.environ if n.startswith("MEFOR_LOGGING_FORWARD_")]:
        monkeypatch.delenv(name)
    # The provision also lists ITS collector for egress (BACKLOG #2356); this test lists its own.
    monkeypatch.delenv("MEFOR_EGRESS_ALLOWED_SYSLOG", raising=False)
    # GIVEN 1 (ADR 0148): dev derives PHI now, so declare synthetic to keep the PHI gates quiet.
    (tmp_path / "messagefoundry.toml").write_text(
        'security.enforcement = "warn"\n'
        # The PER-GATE provisions a keyless dev serve needs since BACKLOG #1279 retired the
        # one-line synthetic declaration these fixtures leaned on. Each names the gate it
        # relaxes; together they are the quiet start this module wants while it probes
        # something else entirely.
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        # The collector is an egress destination, refused at start unless listed (BACKLOG #2356).
        'egress.allowed_syslog = ["127.0.0.1:5514"]\n'
        '[logging]\nforward_enabled = true\nforward_host = "127.0.0.1"\nforward_port = 5514\n'
        'forward_protocol = "udp"\nforward_format = "text"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    rc = __main__.main(
        ["serve", "--config", str(tmp_path), "--db", str(tmp_path / "x.db"), "--env", "dev"]
    )
    assert rc == 0
    assert len(_forward_targets(logging.getLogger())) == 1
    assert not isinstance(_forwarder().formatter, JsonFormatter)  # forward_format="text" honored
    captured = capsys.readouterr()
    assert "off-box log forwarding enabled" in captured.out
    assert "does not forward its logs off-box over verified TLS" in captured.err  # #1966 warns


# --- ADR 0080: native TLS-syslog transport ------------------------------------


def _make_tls_certs(dir_path: Any) -> SimpleNamespace:
    """Generate a self-signed cert (IP SAN 127.0.0.1) usable as a syslog collector's cert, its private
    key, and a combined cert+key PEM (usable as a client chain for mutual-TLS tests). No PHI."""
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    ca = dir_path / "ca.pem"
    ca.write_bytes(cert_pem)
    keyf = dir_path / "key.pem"
    keyf.write_bytes(key_pem)
    combined = dir_path / "client.pem"
    combined.write_bytes(key_pem + cert_pem)
    return SimpleNamespace(ca=str(ca), key=str(keyf), combined=str(combined))


class _TlsSyslogServer:
    """A minimal one-connection TLS syslog collector for the roundtrip test. Accepts a single TLS
    client, reads everything it sends, and records the plaintext bytes."""

    def __init__(self, certfile: str, keyfile: str) -> None:
        import socket
        import ssl
        import threading

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self._ctx = ctx
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self.received = bytearray()
        self._got_data = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(10.0)
        try:
            raw, _ = self._sock.accept()
        except OSError:
            return
        try:
            with self._ctx.wrap_socket(raw, server_side=True) as tls:
                tls.settimeout(10.0)
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    self.received += chunk
                    self._got_data.set()
        except OSError:
            pass  # client hangup / handshake abort — the test asserts on what arrived

    def wait_for_data(self, timeout: float = 10.0) -> bool:
        return self._got_data.wait(timeout)

    def close(self) -> None:
        try:  # noqa: SIM105
            self._sock.close()
        except OSError:
            pass


def test_build_tls_context_verify_off_disables_checks() -> None:
    import ssl

    from messagefoundry.logging_setup import _build_tls_context

    ctx = _build_tls_context(SyslogForward(host="h", protocol="tls", tls_verify=False))
    assert ctx.check_hostname is False
    assert ctx.verify_mode == ssl.CERT_NONE


def test_build_tls_context_anchors_only_the_given_ca(tmp_path: Any) -> None:
    import ssl

    from messagefoundry.logging_setup import _build_tls_context

    certs = _make_tls_certs(tmp_path)
    ctx = _build_tls_context(
        SyslogForward(host="127.0.0.1", protocol="tls", tls_ca_file=certs.ca, tls_verify=True)
    )
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    # Only the supplied CA is trusted — the ~hundreds of public system roots are NOT loaded, so exactly
    # one X509 sits in the trust store (the roundtrip test proves this anchor verifies end-to-end).
    assert ctx.cert_store_stats()["x509"] == 1


@pytest.mark.parametrize(
    ("verify", "client_cert"),
    [(True, True), (False, True), (False, False)],
    ids=["verify-on", "verify-off", "verify-off-no-client-cert"],
)
def test_build_tls_context_loads_client_cert(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, verify: bool, client_cert: bool
) -> None:
    """The client chain is loaded into the context _build_tls_context returns, on both arms. The
    verify-off case is why LoggingSettings does not refuse forward_tls_client_cert there (BACKLOG
    #5316). Red under: the chain load moved under the verify-path branch, or into another context.
    The no-client-cert case is the control that the spy sees only the client-chain load."""
    import ssl

    from messagefoundry.logging_setup import _build_tls_context

    certs = _make_tls_certs(tmp_path)
    loaded_into: list[object] = []
    real_load = ssl.SSLContext.load_cert_chain

    def spy(self: ssl.SSLContext, *args: Any, **kwargs: Any) -> None:
        loaded_into.append(self)
        # A bad or missing chain still raises here, so a clean return proves the real load ran.
        real_load(self, *args, **kwargs)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    ctx = _build_tls_context(
        SyslogForward(
            host="127.0.0.1",
            protocol="tls",
            tls_ca_file=certs.ca if verify else None,
            tls_verify=verify,
            tls_client_cert=certs.combined if client_cert else None,
        )
    )
    assert ctx.verify_mode.name == ("CERT_REQUIRED" if verify else "CERT_NONE")
    assert any(loaded is ctx for loaded in loaded_into) is client_cert


# The suite-wide helper since BACKLOG #1966 (tests/_phi_gate_provisions.py); one copy, no drift.
_make_ca_and_crl = make_syslog_ca_and_crl


def test_build_tls_context_checks_revocation_when_a_crl_is_configured(tmp_path: Any) -> None:
    # BACKLOG #299: the syslog forwarder builds its own context and resolves no trust anchor, so
    # [tls].crl_file never reaches it and it needed its own knob. Asserted on the context the handler
    # really wraps the socket with, not on the setting.
    import ssl

    from messagefoundry.logging_setup import _build_tls_context

    bundle = _make_ca_and_crl(tmp_path)
    ctx = _build_tls_context(
        SyslogForward(host="siem.example.org", protocol="tls", tls_ca_file=bundle, tls_verify=True)
    )
    assert not (ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF)  # NEGATIVE CONTROL: no CRL, no flag
    checked = _build_tls_context(
        SyslogForward(
            host="siem.example.org",
            protocol="tls",
            tls_ca_file=bundle,
            tls_verify=True,
            tls_crl_file=bundle,
        )
    )
    assert checked.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF
    assert checked.cert_store_stats()["crl"] >= 1


def test_build_tls_context_ignores_a_crl_on_the_verify_off_arm(tmp_path: Any) -> None:
    # tls_verify=false is CERT_NONE: there is no chain to check a CRL against, and setting the flag
    # would refuse every collector while claiming a check -- the "configured control that does nothing,
    # loudly" failure inverted. The opt-out arm stays exactly what it was.
    import ssl

    from messagefoundry.logging_setup import _build_tls_context

    ctx = _build_tls_context(
        SyslogForward(
            host="siem.example.org",
            protocol="tls",
            tls_verify=False,
            tls_crl_file=_make_ca_and_crl(tmp_path),
        )
    )
    assert ctx.verify_mode == ssl.CERT_NONE
    assert not (ctx.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF)


def test_a_missing_syslog_crl_refuses_at_construction(tmp_path: Any) -> None:
    # Fail-closed, like every other CRL path: a configured-but-absent CRL must not degrade to "no
    # revocation checking".
    from messagefoundry.logging_setup import _build_tls_context

    with pytest.raises(ValueError, match="does not exist"):
        _build_tls_context(
            SyslogForward(
                host="siem.example.org",
                protocol="tls",
                tls_ca_file=_make_ca_and_crl(tmp_path),
                tls_verify=True,
                tls_crl_file=str(tmp_path / "absent.pem"),
            )
        )


def test_build_syslog_handler_selects_tls_and_wires_context(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The tls branch must build a _TlsSysLogHandler carrying the ssl context + SNI hostname, WITHOUT a
    # live collector — stub createSocket so no connect happens.
    from messagefoundry.logging_setup import _build_syslog_handler, _TlsSysLogHandler

    monkeypatch.setattr(_TlsSysLogHandler, "createSocket", lambda self: None)
    certs = _make_tls_certs(tmp_path)
    handler = _build_syslog_handler(
        SyslogForward(host="127.0.0.1", port=6514, protocol="tls", tls_ca_file=certs.ca)
    )
    assert isinstance(handler, _TlsSysLogHandler)
    assert handler._server_hostname == "127.0.0.1"
    assert handler._ssl_context.check_hostname is True


def test_configure_logging_tolerates_unreachable_tls_collector(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A down TLS collector must be best-effort exactly like TCP: an OSError raised before/at the
    # handshake leaves configure_logging warning and running without the forwarder.
    #
    # Same seam, same reason as the TCP sibling (BACKLOG #349): the old hardcoded 65501 was in the
    # dynamic range and self-connectable. This one merely *looked* safe — after a self-connect the
    # client reads back its own ClientHello and dies with ssl.SSLError, an OSError subclass, so the
    # assertions still passed. It was self-healing by accident, which is not a property to rely on.
    from messagefoundry.logging_setup import _TlsSysLogHandler

    def _refuse(self: Any) -> None:
        raise ConnectionRefusedError("collector down")

    monkeypatch.setattr(_TlsSysLogHandler, "createSocket", _refuse)
    installed = configure_logging(
        "INFO",
        forward=SyslogForward(host="127.0.0.1", port=6514, protocol="tls", tls_verify=False),
    )
    assert installed is False
    assert len(logging.getLogger().handlers) == 1  # only stdout remains
    assert "unavailable" in capsys.readouterr().out


# A loaded CI runner can starve _TlsSyslogServer's server thread past the shipped
# _FORWARD_TCP_TIMEOUT, and the client TLS handshake then times out. That constant is the forwarder
# socket's one bound, so while patched it also covers at least the connect and the sends, not the
# handshake alone. The two live-TLS tests below raise it for themselves; the shipped value stays as
# it is on purpose, for the reasons its own comment in logging_setup.py gives.
_LOADED_RUNNER_FORWARD_TIMEOUT = 30.0


def test_configure_logging_tls_forwarder_roundtrip(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # End-to-end over real TLS: a verified handshake against the private CA must succeed (installed) and
    # an emitted record must arrive at the collector encrypted-in-transit / decrypted server-side.
    monkeypatch.setattr(logging_setup, "_FORWARD_TCP_TIMEOUT", _LOADED_RUNNER_FORWARD_TIMEOUT)
    certs = _make_tls_certs(tmp_path)
    server = _TlsSyslogServer(certs.ca, certs.key)
    server.start()
    try:
        installed = configure_logging(
            "INFO",
            forward=SyslogForward(
                host="127.0.0.1",
                port=server.port,
                protocol="tls",
                tls_ca_file=certs.ca,
                tls_verify=True,
                fmt="text",
            ),
        )
        assert installed is True  # CA-verified, hostname-checked handshake succeeded
        assert len(_forward_targets(logging.getLogger())) == 1
        logging.getLogger("mefor.tls").warning("tls_marker_%s", "OB_ACME")
        # The send is on the listener thread now, so the record arrives asynchronously — the wait
        # below is what makes that a bounded assertion rather than a race.
        assert server.wait_for_data(timeout=10.0), "collector received no data"
        assert b"tls_marker_OB_ACME" in bytes(server.received)
    finally:
        server.close()


# --- BACKLOG #5924: RFC 5425 / RFC 6587 octet-counted framing on the stream arms ---------------


def _octet_counted_frames(data: bytes) -> list[bytes]:
    """Parse ``MSG-LEN SP SYSLOG-MSG`` frames (RFC 6587 section 3.4.1, RFC 5425 section 4.3) the
    way a strict collector does, failing on anything left over."""
    frames: list[bytes] = []
    rest = data
    while rest:
        length, sep, rest = rest.partition(b" ")
        assert sep == b" " and length.isdigit() and not length.startswith(b"0"), data
        size = int(length)
        assert len(rest) >= size, data
        frames.append(rest[:size])
        rest = rest[size:]
    return frames


# Two records, one multi-byte, so a length counted in characters rather than UTF-8 bytes misframes.
_FRAMED_LINES = ("first record", "café 中文 record")


def _expected_payload(handler: logging.handlers.SysLogHandler, line: str) -> bytes:
    pri = handler.encodePriority(handler.facility, handler.mapPriority("WARNING"))
    return b"<%d>" % pri + line.encode("utf-8")


def _emit_framed_lines(handler: logging.handlers.SysLogHandler) -> None:
    handler.setFormatter(logging.Formatter("%(message)s"))
    try:
        for line in _FRAMED_LINES:
            handler.emit(logging.LogRecord("t", logging.WARNING, __file__, 1, line, (), None))
    finally:
        handler.close()


def test_the_tcp_forwarder_sends_octet_counted_frames_not_nul_terminated_ones() -> None:
    import socket

    from messagefoundry.logging_setup import _build_syslog_handler

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10.0)
        handler = _build_syslog_handler(
            SyslogForward(host="127.0.0.1", port=listener.getsockname()[1], protocol="tcp")
        )
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(10.0)
            _emit_framed_lines(handler)
            received = bytearray()
            while chunk := conn.recv(4096):
                received += chunk
    assert b"\x00" not in received
    assert _octet_counted_frames(bytes(received)) == [
        _expected_payload(handler, line) for line in _FRAMED_LINES
    ]


def test_the_tls_forwarder_sends_octet_counted_frames(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from messagefoundry.logging_setup import _build_syslog_handler

    monkeypatch.setattr(logging_setup, "_FORWARD_TCP_TIMEOUT", _LOADED_RUNNER_FORWARD_TIMEOUT)
    certs = _make_tls_certs(tmp_path)
    server = _TlsSyslogServer(certs.ca, certs.key)
    server.start()
    try:
        handler = _build_syslog_handler(
            SyslogForward(
                host="127.0.0.1",
                port=server.port,
                protocol="tls",
                tls_ca_file=certs.ca,
                tls_verify=True,
            )
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        expected = [_expected_payload(handler, line) for line in _FRAMED_LINES]
        want = sum(len(b"%d " % len(p)) + len(p) for p in expected)
        try:
            for line in _FRAMED_LINES:
                handler.emit(logging.LogRecord("t", logging.WARNING, __file__, 1, line, (), None))
            # Wait for the bytes BEFORE closing: an abrupt client close can reset the connection
            # and lose what the server had not read yet (the TLS 1.3 session tickets go unread).
            deadline = time.monotonic() + 10.0
            while len(server.received) < want and time.monotonic() < deadline:
                time.sleep(0.01)
        finally:
            handler.close()
    finally:
        server.close()
    received = bytes(server.received)
    assert b"\x00" not in received
    assert _octet_counted_frames(received) == expected


def test_the_udp_forwarder_stays_unframed() -> None:
    """RFC 5426 carries one message per datagram, with no length prefix."""
    import socket

    from messagefoundry.logging_setup import _build_syslog_handler

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as collector:
        collector.bind(("127.0.0.1", 0))
        collector.settimeout(10.0)
        handler = _build_syslog_handler(
            SyslogForward(host="127.0.0.1", port=collector.getsockname()[1], protocol="udp")
        )
        _emit_framed_lines(handler)
        datagrams = [collector.recv(4096) for _ in _FRAMED_LINES]
    # The stdlib's trailing NUL, kept and documented (docs/CONFIGURATION.md forward_protocol).
    assert datagrams == [_expected_payload(handler, line) + b"\x00" for line in _FRAMED_LINES]


# --- BACKLOG #1199: the durable off-box hand-off (queue handler + listener) ----
# The defect these cover: attached directly to the root logger, the syslog handler's blocking send ran
# on the thread that logged the record -- the asyncio event loop. On a first deployment a stalled-but-
# connected collector would therefore cost the whole event loop up to _FORWARD_TCP_TIMEOUT per record
# and then lose the record anyway. The forwarder now sits behind a bounded queue drained by its own
# thread. What is NOT built here: the on-disk spool, and a backoff between reconnect attempts.


class _CapturingHandler(logging.Handler):
    """Stands in for the syslog socket handler on the far side of the queue.

    Records what the listener thread hands it, optionally after waiting on a gate — which is how a
    test holds the drain open to model a stalled-but-connected collector."""

    def __init__(
        self, gate: threading.Event | None = None, wait: float = 30.0, delay: float = 0.0
    ) -> None:
        super().__init__()
        self.gate = gate
        self.wait = wait
        self.delay = delay  # a slow-but-working collector, for the drain-on-shutdown assertion
        self.seen: list[logging.LogRecord] = []
        self.closed = False

    def emit(self, record: logging.LogRecord) -> None:
        if self.gate is not None:
            self.gate.wait(self.wait)
        if self.delay:
            time.sleep(self.delay)
        self.seen.append(record)

    def close(self) -> None:
        self.closed = True
        super().close()


class _FakeSocket:
    """Stands in for the forwarder's connected socket, so a mid-run send failure is deterministic
    rather than dependent on a real collector going away at the right moment."""

    def __init__(self) -> None:
        self.fail: BaseException | None = None
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, timeout: float | None) -> None:
        pass

    def sendall(self, data: bytes) -> None:
        if self.fail is not None:
            raise self.fail
        self.sent.append(data)

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def forward_logger() -> Iterator[logging.Logger]:
    """A private, NON-propagating logger plus teardown that closes whatever the test attached.

    Non-propagating so the test's own (PHI-bearing) records never reach pytest's root handlers, which
    leaves ``caplog`` holding only the forwarder's own warnings — the thing these tests assert on."""
    logger = logging.getLogger("mefor.test.forward")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    try:
        yield logger
    finally:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()  # stops the listener thread and closes the target


def _drain_queue(handler: _ForwardQueueHandler) -> list[logging.LogRecord]:
    """Everything sitting in the hand-off queue, taken off it. Only meaningful with the listener
    already stopped, which is how the callers below make the assertion race-free."""
    return [handler._records.get_nowait() for _ in range(handler._records.qsize())]


def test_a_forwarded_record_is_redacted_before_it_enters_the_queue(
    forward_logger: logging.Logger,
) -> None:
    """THE load-bearing property of the hand-off. The PHI chain runs on the NEAR side, inline on the
    caller, so what the queue holds is already redacted. Filters on the far side would leave PHI
    sitting in an in-memory queue — and in any later on-disk spool — which is the opposite of what
    the chain exists for.

    This reads the queue itself rather than the far side, because "what is IN the queue" is the claim.
    """
    target = _CapturingHandler()
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    # Stop the listener FIRST so nothing drains: what the caller enqueues stays put, and the
    # assertion is about the queue's contents rather than a race with a background thread.
    assert fwd._listener.stop_within(1.0)

    forward_logger.warning("transform failed for %s", SYNTHETIC_PHI)

    queued = _drain_queue(fwd)
    assert len(queued) == 1
    line = queued[0].getMessage()
    assert "DOE" not in line and "JANE" not in line and "19800101" not in line
    assert "[redacted]" in line
    # The RENDERED line, not a lazy msg/args pair — the formatter is on this side too, so the object
    # on the queue is the exact text that goes on the wire.
    assert line.startswith(time.strftime("%Y-%m-%dT", time.gmtime(queued[0].created)))
    # …and the far side carries no chain of its own. Moving the filters there reds the assertions
    # above instead of quietly passing on a second, later redaction.
    assert target.filters == []


def test_a_forwarded_exception_traceback_is_redacted_before_it_enters_the_queue(
    forward_logger: logging.Logger,
) -> None:
    """The realistic PHI vector, and the reason far-side filters could not work even if the queue's
    contents did not matter: ``QueueHandler.prepare`` clears ``exc_info``/``exc_text`` after
    formatting, so a ``RedactionFilter`` behind the queue would find no traceback left to redact and
    its exception limb would be dead."""
    target = _CapturingHandler()
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    assert fwd._listener.stop_within(1.0)

    try:
        raise ValueError(f"cannot transform {SYNTHETIC_PHI}")
    except ValueError:
        forward_logger.exception("handler failed")

    queued = _drain_queue(fwd)
    assert len(queued) == 1
    line = queued[0].getMessage()
    assert "ValueError" in line  # the traceback really did make it into the queued text…
    assert "DOE" not in line and "19800101" not in line  # …and it is redacted there
    # The structural half of the same point: nothing is left for a far-side filter to work on.
    assert queued[0].exc_info is None and queued[0].exc_text is None


def test_the_queued_forwarder_renders_exactly_what_the_direct_attachment_rendered(
    forward_logger: logging.Logger,
) -> None:
    """The chain is IDENTICAL, not merely similar.

    The control is the pre-#1199 arrangement built from the same two shared pieces
    (``_install_phi_filters`` + ``_make_formatter``) that ``configure_logging`` used to put straight
    on the socket handler. Its output is compared byte for byte with what now reaches the far side."""
    target = _CapturingHandler()
    fwd = _build_queued_forwarder(target, fmt="json")
    forward_logger.addHandler(fwd)

    control = logging.Handler()
    control.setFormatter(_make_formatter("json"))
    _install_phi_filters(control)

    def _record() -> logging.LogRecord:
        return logging.LogRecord(
            "mefor.fwd", logging.WARNING, __file__, 1, "bad message: %s", (SYNTHETIC_PHI,), None
        )

    through_queue, direct = _record(), _record()
    direct.created = through_queue.created  # the rendered timestamp is per-second; pin it

    fwd.handle(through_queue)
    # The sentinel goes on the TAIL of the queue, so stopping drains everything ahead of it first.
    assert fwd._listener.stop_within(5.0)
    assert len(target.seen) == 1
    assert control.filter(direct)

    try:
        assert target.format(target.seen[0]) == control.format(direct)
    finally:
        control.close()


def test_a_stalled_collector_does_not_block_the_caller(forward_logger: logging.Logger) -> None:
    """The whole point of the hand-off, with the control that makes it mean something.

    On a first deployment a wedged SIEM attached directly would hold the calling thread — the
    event loop — for the socket timeout, per record. Behind the queue the caller pays a
    ``put_nowait``. The control arm is the SAME blocking handler attached the old way, so a green
    result cannot come from the stand-in simply failing to block."""
    gate = threading.Event()
    stalled = _CapturingHandler(gate=gate, wait=30.0)
    fwd = _build_queued_forwarder(stalled, fmt="text")
    forward_logger.addHandler(fwd)
    try:
        start = time.monotonic()
        for i in range(5):
            forward_logger.warning("record %d", i)
        queued_elapsed = time.monotonic() - start
    finally:
        gate.set()  # release the listener thread so the fixture's close() can drain
    assert queued_elapsed < 0.5, f"the caller waited {queued_elapsed:.2f}s on a stalled collector"

    # CONTROL: the same blocking emit, attached the old way, DOES hold the caller.
    control_logger = logging.getLogger("mefor.test.forward.control")
    control_logger.setLevel(logging.DEBUG)
    control_logger.propagate = False
    blocking = _CapturingHandler(gate=threading.Event(), wait=0.5)  # never set — waits it out
    control_logger.addHandler(blocking)
    try:
        start = time.monotonic()
        control_logger.warning("record")
        direct_elapsed = time.monotonic() - start
    finally:
        control_logger.removeHandler(blocking)
        blocking.close()
    assert direct_elapsed >= 0.4, "the control did not block, so the queued arm measures nothing"


def test_the_hand_off_queue_is_bounded_and_reports_what_it_drops(
    forward_logger: logging.Logger,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unbounded queue turns a long collector outage into unbounded memory growth. This one has a
    depth, and what does not fit is dropped WITH A REPORT rather than silently — a silent drop is
    what BACKLOG #1199 objects to.

    The count-and-log invariant (CLAUDE.md §2) governs received MESSAGES, not log records, so
    dropping a record here is a legitimate choice in a way that dropping a message never is."""
    from messagefoundry import logging_setup

    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 3)
    target = _CapturingHandler()
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    assert fwd._listener.stop_within(1.0)  # nothing drains, so the arithmetic below is exact

    with caplog.at_level(logging.WARNING, logger="messagefoundry.logging_setup"):
        for i in range(10):
            forward_logger.warning("record %d", i)

    assert fwd._records.qsize() == 3  # the bound held…
    assert fwd.dropped == 7  # …and the rest were counted, not quietly lost
    drops = [r for r in caplog.records if "hand-off queue is full" in r.getMessage()]
    # ONE report for seven drops. The report is itself a log record, so one per drop would amplify
    # the outage it reports on. The FIRST drop reports immediately (an operator should not wait a
    # minute to hear that evidence is being lost), so its batch is 1 and the six behind it are held.
    assert len(drops) == 1
    assert "dropped 1 record(s)" in drops[0].getMessage()
    assert "depth 3" in drops[0].getMessage()

    # The held six are not forgotten — the NEXT report carries them. Collapsing the interval is what
    # makes that assertable in a test; without it this arm would just be the same single report.
    monkeypatch.setattr(logging_setup, "_FORWARD_DROP_REPORT_INTERVAL", 0.0)
    with caplog.at_level(logging.WARNING, logger="messagefoundry.logging_setup"):
        forward_logger.warning("one more")
    later = [r for r in caplog.records if "hand-off queue is full" in r.getMessage()]
    assert len(later) == 2
    assert "dropped 7 record(s)" in later[1].getMessage()
    assert "8 dropped since this process started" in later[1].getMessage()


def test_a_general_log_flood_does_not_cost_an_audit_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault BACKLOG #2612, closing step 2: audit tee lines have their own lane, so a flood of
    general log traffic against a stalled collector cannot drop them.

    The collector is gated, so nothing drains while the flood runs, and the general lane is cut to
    five so the flood overflows it. The control is that it did: ``dropped`` counts the general
    records that did not fit. On the single shared queue this test was written against, the audit
    lines logged after the queue filled were dropped with them, and the test failed."""
    from messagefoundry.store import audit_tee

    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 5)
    gate = threading.Event()
    target = _CapturingHandler(gate=gate, wait=30.0)
    fwd = _build_queued_forwarder(target, fmt="text")
    expected: list[str] = []
    try:
        for i in range(200):
            fwd.handle(
                logging.LogRecord(
                    "mefor.test.flood", logging.WARNING, __file__, 1, "flood %d", (i,), None
                )
            )
            if i % 20 == 0:
                line = f'{{"event": "audit", "n": {i}}}'
                expected.append(line)
                fwd.handle(
                    logging.LogRecord(
                        audit_tee.audit_logger.name, logging.INFO, __file__, 1, line, None, None
                    )
                )
    finally:
        gate.set()
        fwd.close()

    assert fwd.dropped > 0, "the flood never overflowed the general lane, so it tested nothing"
    delivered = [r.getMessage() for r in target.seen]
    # Walk what was DELIVERED, so a lane that re-ordered its own lines goes red here.
    audit = [line for m in delivered for line in expected if m.endswith(line)]
    assert audit == expected  # every audit line, once each, in the order it was logged


def _drop_reports(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, logger_name: str
) -> list[str]:
    """Fill one lane of a forwarder that is not draining with five records past its bound, and
    return the drop reports it logged. The lanes' bounds differ, so a report that printed the
    dropping lane's own bound would read differently per lane."""
    general_bound, audit_bound = 3, 2
    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", general_bound)
    monkeypatch.setattr(logging_setup, "_FORWARD_AUDIT_QUEUE_MAXSIZE", audit_bound)
    bound = audit_bound if logger_name == logging_setup.AUDIT_LOGGER_NAME else general_bound
    target = _CapturingHandler()
    fwd = _build_queued_forwarder(target, fmt="text")
    assert fwd._listener.stop_within(1.0)  # nothing drains, so the lane fills
    caplog.clear()
    try:
        with caplog.at_level(logging.WARNING, logger="messagefoundry.logging_setup"):
            for i in range(bound + 5):
                fwd.handle(
                    logging.LogRecord(logger_name, logging.INFO, __file__, 1, f"r{i}", None, None)
                )
    finally:
        fwd.close()
    assert fwd.dropped == 5  # the lane's bound fits, then five drops, whichever lane
    return [r.getMessage() for r in caplog.records if "hand-off queue is full" in r.getMessage()]


def test_the_drop_report_reads_the_same_whichever_lane_dropped(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The drop report reaches ``GET /logs/tail``, so it must not say which lane dropped: naming the
    audit lane would tell that reader an audit row was written in the window (BACKLOG #1131,
    #2612). An audit-only drop and a general-only drop of the same size log the same text, with
    the combined counts and the one depth figure the single queue printed."""
    from messagefoundry.store import audit_tee

    audit = _drop_reports(monkeypatch, caplog, audit_tee.audit_logger.name)
    general = _drop_reports(monkeypatch, caplog, "mefor.test")
    assert len(audit) == 1, audit
    assert audit == general  # the control is the general lane: same text, so no lane signal
    assert "lane" not in audit[0].lower() and "audit" not in audit[0].lower(), audit[0]
    assert re.findall(r"\d+", audit[0]) == ["1", "2", "1"], audit[0]  # the smaller lane bound


def test_a_drop_counted_by_the_thread_already_holding_the_counter_lock_does_not_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A signal handler or a finalizer can log on a thread that is inside ``_count_drop`` and so
    holds the counter lock. When that record is dropped too, the drop is counted under the same
    lock on the same thread (BACKLOG #2612). A plain lock deadlocks the thread on itself; the
    control is that the lock is held at all, so the nested count really re-enters it."""
    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 1)
    fwd = _build_queued_forwarder(_CapturingHandler(), fmt="text")
    assert fwd._listener.stop_within(1.0)  # nothing drains, so the lane stays full
    record = logging.LogRecord("mefor.test", logging.INFO, __file__, 1, "x", None, None)
    fwd.handle(record)  # fills the lane
    held: list[bool] = []

    def reenter() -> None:
        with fwd._counter_lock:
            held.append(True)
            fwd.handle(record)  # dropped, so counted under the lock this thread holds

    worker = threading.Thread(target=reenter, daemon=True)
    worker.start()
    worker.join(5.0)
    if worker.is_alive():
        # The stuck worker holds the counter lock and the handler's own lock for good, and close()
        # and the interpreter's logging shutdown would block on them. Fresh locks let the run
        # fail rather than hang.
        fwd._counter_lock = threading.RLock()
        fwd.lock = threading.RLock()
        fwd.close()
        pytest.fail("the nested drop count deadlocked on the counter lock")
    fwd.close()
    assert held == [True] and fwd.dropped == 1


def _lane_record(name: str, msg: str) -> logging.LogRecord:
    return logging.LogRecord(name, logging.INFO, __file__, 1, msg, None, None)


def test_the_audit_lane_cannot_hold_general_lines_back_for_good() -> None:
    """Failed sign-ins write audit rows, so an unauthenticated client drives the audit rate. The
    lanes serve at most ``_FORWARD_AUDIT_BURST`` audit lines in a row while a general record waits,
    and serve the stop sentinel only once the audit lane is empty (BACKLOG #2612)."""
    from messagefoundry.store import audit_tee

    burst = logging_setup._FORWARD_AUDIT_BURST
    lanes = logging_setup._ForwardLanes(100, 100)
    for i in range(burst * 3):
        lanes.put_nowait(_lane_record(audit_tee.audit_logger.name, f"a{i}"))
    lanes.put_nowait(_lane_record("mefor.test", "g0"))
    lanes.put_nowait(_lane_record("mefor.test", "g1"))
    lanes.put_nowait(None)
    order = []
    while lanes.qsize():
        item = lanes.get_nowait()
        order.append(None if item is None else item.getMessage())
    audit_order = [m for m in order if m is not None and m.startswith("a")]
    assert audit_order == [f"a{i}" for i in range(burst * 3)]  # each lane stays FIFO
    assert order.index("g0") == burst and order.index("g1") == 2 * burst + 1
    assert order[-1] is None  # every audit line went out ahead of the stop sentinel


@pytest.mark.parametrize("burst", [None, 10**9], ids=["shipped-cap", "uncapped-control"])
def test_general_lines_drain_while_the_audit_lane_stays_full(
    monkeypatch: pytest.MonkeyPatch, burst: int | None
) -> None:
    """Finding 10 of PR 2601's review, measured as a bound: an unauthenticated client can keep the
    audit lane full, by failing sign-ins faster than the collector takes lines. The lane is topped
    back up to its bound after every line served, so it is never empty, and the general lines must
    still all go out, one in every ``_FORWARD_AUDIT_BURST + 1`` lines served (BACKLOG #2612).

    The control lifts the cap. Audit-first serving with no cap then sends no general line at all
    under the same load, so the test can see starvation when it is there."""
    from messagefoundry.store import audit_tee

    cap = logging_setup._FORWARD_AUDIT_BURST  # the shipped cap sets the bound in both arms
    if burst is not None:
        monkeypatch.setattr(logging_setup, "_FORWARD_AUDIT_BURST", burst)
    audit_bound, general = 50, 20
    lanes = logging_setup._ForwardLanes(100, audit_bound)

    def top_up() -> None:
        while True:
            try:
                lanes.put_nowait(_lane_record(audit_tee.audit_logger.name, "{}"))
            except queue.Full:
                return

    for i in range(general):
        lanes.put_nowait(_lane_record("mefor.test", f"g{i}"))
    top_up()
    served = (cap + 1) * general
    general_seen: list[str] = []
    for _ in range(served):
        item = lanes.get_nowait()
        if item.name != audit_tee.audit_logger.name:
            general_seen.append(item.getMessage())
        top_up()
        assert len(lanes.audit) == audit_bound  # saturated the whole time
    if burst is None:
        assert general_seen == [f"g{i}" for i in range(general)]
    else:
        assert general_seen == []  # the control: uncapped, the general lane starves


def test_the_drop_report_does_not_recurse_on_the_root_logger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``configure_logging`` attaches the forwarder to the ROOT logger, so the drop warning is itself
    a record arriving at the very queue that produced it. Without the re-entrancy guard that is
    unbounded recursion, on the outage path, in a process that is already degraded.

    **The report interval is collapsed to zero on purpose.** At its shipped value the rate limiter
    also stops the recursion, because it stamps the clock before it warns — so this test passed with
    the guard removed and measured nothing. Zero takes the rate limiter out of the answer and leaves
    the guard as the only thing standing between the drop path and a ``RecursionError``.

    **The assertion counts REPORTS rather than watching for an exception**, for the same reason: a
    ``RecursionError`` raised deep in the cascade is caught by ``QueueHandler.emit``'s own
    ``except Exception`` and routed to ``handleError``, so nothing escapes to the caller and the
    stack still blew. One report per originating drop is the observable difference."""
    from messagefoundry import logging_setup

    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 2)
    monkeypatch.setattr(logging_setup, "_FORWARD_DROP_REPORT_INTERVAL", 0.0)
    monkeypatch.setattr(logging, "raiseExceptions", False)  # keep a defeated run's output readable
    installed = configure_logging(
        "INFO", forward=SyslogForward(host="127.0.0.1", port=5514, protocol="udp")
    )
    assert installed is True
    fwd = _forwarder()
    assert fwd._listener.stop_within(1.0)

    reports = _CapturingHandler()
    logging.getLogger().addHandler(reports)
    try:
        for i in range(6):
            logging.getLogger("mefor.recursion").warning("record %d", i)
    finally:
        logging.getLogger().removeHandler(reports)

    assert fwd._records.qsize() == 2  # records 0 and 1 fit; 2 through 5 do not
    assert fwd.dropped >= 4
    # EXACTLY four: one report per dropped record, and each report's own drop reports nothing. Without
    # the guard each report re-enters the drop path and the count runs to the recursion limit.
    full = [r for r in reports.seen if "hand-off queue is full" in r.getMessage()]
    assert len(full) == 4, f"expected one report per drop, got {len(full)}"


def test_shutdown_drains_what_is_already_queued(forward_logger: logging.Logger) -> None:
    """The listener must stop without throwing away records it could still deliver. ``close`` is the
    hook the standard library's own ``logging.shutdown`` atexit handler calls, so this is the path
    every entry point takes at process exit.

    The collector is deliberately SLOW rather than instant. Against an instant one, a ``close`` that
    drained nothing still passed, because the listener finished on its own between the last record
    and the assertion — a race that read as a green result and measured nothing."""
    target = _CapturingHandler(delay=0.05)  # five records take about 250ms to deliver
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    for i in range(5):
        forward_logger.warning("record %d", i)

    fwd.close()

    assert fwd._listener._thread is None  # close() JOINED the listener, it did not leave it running
    assert (
        len(target.seen) == 5
    )  # every queued record reached the collector before the thread ended
    assert fwd._listener.undrained == 0
    assert target.closed  # …and the socket handler behind the queue was closed too


def test_shutdown_does_not_hang_on_a_wedged_collector(
    forward_logger: logging.Logger,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Draining must be bounded. A collector that never answers would otherwise hold process exit
    open one send at a time, and ``QueueListener.stop`` joins without a timeout."""
    from messagefoundry import logging_setup

    monkeypatch.setattr(logging_setup, "_FORWARD_DRAIN_TIMEOUT", 0.2)
    monkeypatch.setattr(logging_setup, "_FORWARD_TCP_TIMEOUT", 0.2)
    gate = threading.Event()
    target = _CapturingHandler(gate=gate, wait=30.0)
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    try:
        for i in range(5):
            forward_logger.warning("record %d", i)
        with caplog.at_level(logging.WARNING, logger="messagefoundry.logging_setup"):
            start = time.monotonic()
            fwd.close()
            elapsed = time.monotonic() - start
    finally:
        gate.set()  # let the orphaned listener finish so it does not outlive the test

    assert elapsed < 5.0, f"close() took {elapsed:.2f}s against a collector that never answers"
    losses = [r for r in caplog.records if "undelivered" in r.getMessage()]
    assert losses, "shutdown dropped records without saying so"
    assert "at least 4 record(s)" in losses[0].getMessage()


def test_a_full_queue_still_accepts_the_stop_sentinel(
    forward_logger: logging.Logger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stdlib's ``enqueue_sentinel`` uses ``put_nowait``, which raises ``queue.Full`` — and a full
    queue is exactly the state a collector outage produces. Unreplaced, that would raise out of
    ``stop`` during shutdown and leave the listener thread running with its socket open.

    The queue has to be full **while the listener is alive**, which is why the collector here is
    gated rather than merely absent. An earlier spelling stopped the listener first and then filled
    the queue; restarting it drained everything before ``close`` ran, so the sentinel always fit and
    the test passed with the stdlib behaviour restored."""
    from messagefoundry import logging_setup

    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 2)
    monkeypatch.setattr(logging_setup, "_FORWARD_DRAIN_TIMEOUT", 0.2)
    monkeypatch.setattr(logging_setup, "_FORWARD_TCP_TIMEOUT", 0.2)
    gate = threading.Event()
    target = _CapturingHandler(gate=gate, wait=30.0)
    fwd = _build_queued_forwarder(target, fmt="text")
    forward_logger.addHandler(fwd)
    try:
        for i in range(8):
            forward_logger.warning("record %d", i)
        # The listener parks inside emit on the first record it takes; everything behind it stays on
        # the queue. Wait for that steady state rather than assuming the thread has been scheduled.
        deadline = time.monotonic() + 5.0
        while fwd._records.qsize() < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert fwd._records.qsize() == 2, (
            "the queue never filled, so the sentinel is not under test"
        )

        fwd.close()  # must not raise queue.Full
    finally:
        gate.set()
    assert fwd._stopped


def _shutdown_lines(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    *,
    audit_rows: int,
    spooled: bool,
) -> list[str]:
    """Stall the collector on its first record, fill the general lane past its bound of five, write
    ``audit_rows`` audit rows, then close; return the shutdown lines close() logged. Every queued
    record is still there at the drain deadline, so they are all spooled or all undelivered."""
    from messagefoundry.log_spool import LogSpool
    from messagefoundry.store import audit_tee

    monkeypatch.setattr(logging_setup, "_FORWARD_QUEUE_MAXSIZE", 5)
    monkeypatch.setattr(logging_setup, "_FORWARD_DRAIN_TIMEOUT", 0.2)
    spool = None
    if spooled:
        spool = LogSpool(tmp_path / f"spool-{audit_rows}", max_bytes=10_000_000)
        spool.open()
    gate = threading.Event()
    fwd = _build_queued_forwarder(_CapturingHandler(gate=gate, wait=1.0), fmt="text", spool=spool)
    try:
        fwd.handle(_lane_record("mefor.test", "first"))
        deadline = time.monotonic() + 5.0
        while fwd._records.qsize() and time.monotonic() < deadline:
            time.sleep(0.01)  # until the listener holds the first record inside the stalled send
        assert fwd._records.qsize() == 0, "the listener never took the first record"
        for i in range(8):
            fwd.handle(_lane_record("mefor.test", f"g{i}"))
        for i in range(audit_rows):
            fwd.handle(_lane_record(audit_tee.audit_logger.name, f'{{"seq": {i}}}'))
        assert fwd._records.qsize() == 5 + audit_rows  # the control: the raw depth DOES move
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="messagefoundry.logging_setup"):
            fwd.close()
    finally:
        gate.set()
        fwd.close()  # idempotent; frees the thread and the spool lock if an assert fired first
    where = str(spool.directory) if spool is not None else "<no spool>"
    return [
        r.getMessage().replace(where, "<spool>")  # each run has its own directory
        for r in caplog.records
        if "drain deadline" in r.getMessage() or "undelivered" in r.getMessage()
    ]


@pytest.mark.parametrize("spooled", [False, True], ids=["no-spool", "spool"])
def test_the_shutdown_counts_do_not_move_with_audit_rows_while_the_general_lane_is_full(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    spooled: bool,
) -> None:
    """The engine log is served by ``GET /logs/tail``, so a reader with ``logs:view`` and without
    ``users:manage`` must not count audit rows off it (BACKLOG #1131, #2612). With the general lane
    full, the shutdown line that counts what was undelivered, and the one that counts what moved to
    the spool, read the same for 0 and 40 audit rows: both are capped at the smaller lane bound,
    as the single queue was. Uncapped, they read 5 and 45."""
    quiet = _shutdown_lines(monkeypatch, caplog, tmp_path, audit_rows=0, spooled=spooled)
    busy = _shutdown_lines(monkeypatch, caplog, tmp_path, audit_rows=40, spooled=spooled)
    assert len(quiet) == 1, quiet
    expected = "moved at least 5 record(s)" if spooled else "at least 5 record(s) undelivered"
    assert expected in quiet[0], quiet
    assert busy == quiet


def test_published_counts_share_one_budget_and_the_loss_takes_it_first() -> None:
    """Capped together, so two counts that sum past the cap cannot tell how far past it the lanes
    were; and the loss first, so a record that did not reach the collector is always reported."""
    lanes = logging_setup._ForwardLanes(5, 100)
    assert logging_setup._published_counts(lanes, 3, 7) == (3, 2)
    assert logging_setup._published_counts(lanes, 9, 7) == (5, 0)
    assert logging_setup._published_counts(lanes, 2, 1) == (2, 1)  # below the cap, untouched
    unbounded: queue.Queue[Any] = queue.Queue()
    assert logging_setup._published_counts(unbounded, 9, 7) == (9, 7)
    # A lane bound of 0 is a cap of 0, never "no cap".
    assert logging_setup._published_counts(logging_setup._ForwardLanes(0, 100), 9, 7) == (0, 0)


def test_a_plain_bounded_queue_makes_room_for_the_stop_sentinel() -> None:
    """``enqueue_sentinel``'s discard loop, on the plain bounded queue it is kept for. The shipped
    :class:`_ForwardLanes` always takes the sentinel (BACKLOG #2612), so the test above no longer
    reaches the loop; this one goes red if the stdlib ``enqueue_sentinel`` is restored, because
    ``put_nowait`` on a full queue raises ``queue.Full``."""
    records: queue.Queue[Any] = queue.Queue(maxsize=2)
    records.put_nowait("a")
    records.put_nowait("b")
    listener = logging_setup._ForwardQueueListener(records, _CapturingHandler())
    listener.enqueue_sentinel()
    assert listener._sentinel_queued
    assert [records.get_nowait(), records.get_nowait()] == ["b", None]  # oldest made room


def test_the_lanes_always_take_the_stop_sentinel() -> None:
    """The shipped queue exempts the sentinel from both bounds, so a full lane neither refuses it
    nor discards a record for it (BACKLOG #2612)."""
    lanes = logging_setup._ForwardLanes(1, 1)
    lanes.put_nowait("general")
    with pytest.raises(queue.Full):
        lanes.put_nowait("one too many")
    listener = logging_setup._ForwardQueueListener(lanes, _CapturingHandler())
    listener.enqueue_sentinel()
    assert lanes.qsize() == 2
    assert [lanes.get_nowait(), lanes.get_nowait()] == ["general", None]


def test_a_broken_stream_forwarder_reconnects_on_the_next_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``SysLogHandler.emit`` reconnects only under ``if not self.socket``, and never clears the
    socket when a send fails — so on the shipped handler a stream forwarder that broke mid-run would
    stay broken for the life of the process, silently (BACKLOG #1199). ``handleError`` now drops the
    dead socket, which is the whole of what makes that branch reachable again."""
    import socket as socket_mod

    from messagefoundry.logging_setup import _TimeoutSysLogHandler

    monkeypatch.setattr(
        logging, "raiseExceptions", False
    )  # handleError prints a traceback otherwise
    made: list[_FakeSocket] = []

    def _fake_create(self: Any) -> None:
        # unixsocket is set by the REAL createSocket, and emit reads it before it sends. A fake that
        # leaves it unset makes emit die on an AttributeError instead of the socket error under test,
        # which reads as "the reconnect did not fire".
        self.unixsocket = False
        sock = _FakeSocket()
        made.append(sock)
        self.socket = sock

    monkeypatch.setattr(_TimeoutSysLogHandler, "createSocket", _fake_create)
    handler = _TimeoutSysLogHandler(
        address=("127.0.0.1", 514), socktype=socket_mod.SOCK_STREAM, timeout=0.1
    )
    assert len(made) == 1  # the constructor connected

    record = logging.LogRecord("t", logging.WARNING, __file__, 1, "first", (), None)
    made[0].fail = ConnectionResetError("collector went away")
    handler.emit(record)
    assert handler.socket is None and made[0].closed  # the dead socket was dropped

    handler.emit(record)
    assert len(made) == 2, "the next record did not reconnect"
    assert made[1].sent, "the reconnected socket carried the record"

    # CONTROL: a non-network error must NOT drop the socket. Reconnecting on a formatting bug would
    # buy nothing and would hide the bug.
    class _BadFormatter(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            raise ValueError("formatter is broken")

    handler.setFormatter(_BadFormatter())
    handler.emit(record)
    assert handler.socket is made[1] and len(made) == 2
    handler.close()


def test_reconfiguring_closes_the_previous_forwarder_rather_than_leaking_it() -> None:
    """``configure_logging`` is documented as idempotent. The forwarder now owns a thread and a
    socket, so removing its handler is no longer enough to keep that true."""
    configure_logging("INFO", forward=SyslogForward(host="127.0.0.1", port=5514, protocol="udp"))
    first = _forwarder()
    first_target = first.targets[0]

    configure_logging("INFO", forward=SyslogForward(host="127.0.0.1", port=5514, protocol="udp"))
    second = _forwarder()

    assert second is not first
    assert first._listener._thread is None  # the old listener was joined, not orphaned
    assert getattr(first_target, "socket", "unset") is None  # …and its socket closed


# --- configure_stderr_logging (BACKLOG #1054) ---------------------------------
# The child-process variant: same filter chain as configure_logging, bound to stderr because the
# caller's stdout is a binary IPC channel. A bare basicConfig gets the stream right and the filters
# wrong, which is the defect these cover.


def test_configure_stderr_logging_installs_the_filter_chain() -> None:
    handler = configure_stderr_logging()
    root = logging.getLogger()
    assert root.handlers == [handler]  # replaces, never stacks (same contract as configure_logging)
    assert root.level == logging.WARNING
    assert isinstance(handler, logging.StreamHandler)
    # Bound to stderr: a child whose stdout carries binary frames must never get a stdout handler.
    assert handler.stream is sys.stderr
    assert [type(f) for f in handler.filters] == [
        RedactionFilter,
        CredentialQueryScrubFilter,
        CredentialScrubFilter,  # BACKLOG #1478 -- the credential-label vocabulary
        BinaryCarriageScrubFilter,  # BACKLOG #5378 -- after every label pass
        ControlCharScrubFilter,
    ]


def test_configure_stderr_logging_redacts_phi_and_scrubs_crlf(
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_stderr_logging()
    logging.getLogger("mefor.child").warning(
        "request failed on %s", SYNTHETIC_PHI + "\r\nWARNING mefor.child: forged-record"
    )
    err = capsys.readouterr().err

    assert "[redacted]" in err  # the HL7 span was rewritten...
    for token in ("DOE", "JANE", "19800101", "100^^^H^MR"):
        assert token not in err
    # ...and the CR/LF was escaped rather than emitted raw, so the injected text cannot start its own
    # physical line and impersonate a record. One record on the wire is one line on the stream.
    assert "\\r\\n" in err
    assert "forged-record" in err  # kept and diagnosable, just not at column 0
    assert len([line for line in err.splitlines() if line.strip()]) == 1


def test_configure_stderr_logging_redacts_an_exception_traceback(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The realistic child vector: a raise that quoted the message body, rendered by log.exception.
    configure_stderr_logging()
    try:
        raise ValueError(SYNTHETIC_PHI)
    except ValueError:
        logging.getLogger("mefor.child").exception("dispatch failed")
    err = capsys.readouterr().err
    assert "ValueError" in err  # the exception TYPE survives — the log stays diagnosable
    assert "DOE" not in err and "JANE" not in err


# --- ADR 0080: SNTP probe (query_sntp_offset) ---------------------------------


def _fake_udp_reply(server_unix: float) -> bytes:
    """A 48-byte SNTP reply whose transmit timestamp encodes ``server_unix`` (Unix seconds)."""
    from messagefoundry.logging_setup import _NTP_UNIX_EPOCH_DELTA

    ntp_seconds = int(server_unix + _NTP_UNIX_EPOCH_DELTA)
    return bytes(40) + ntp_seconds.to_bytes(4, "big") + (0).to_bytes(4, "big")


class _FakeUDPSocket:
    def __init__(self, reply: bytes) -> None:
        self._reply = reply

    def __enter__(self) -> _FakeUDPSocket:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def settimeout(self, _t: float) -> None:
        pass

    def sendto(self, _data: bytes, _addr: Any) -> None:
        pass

    def recvfrom(self, _n: int) -> tuple[bytes, Any]:
        return self._reply, ("127.0.0.1", 123)


def test_query_sntp_offset_computes_offset(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry import logging_setup

    # Server clock 30s BEHIND local → local leads → positive offset ≈ +30s.
    reply = _fake_udp_reply(time.time() - 30.0)
    # String target so mypy doesn't need `socket` re-exported from logging_setup's namespace.
    monkeypatch.setattr(
        "messagefoundry.logging_setup.socket.socket", lambda *a, **k: _FakeUDPSocket(reply)
    )
    offset = logging_setup.query_sntp_offset("ntp.local")
    assert 25.0 < offset < 35.0


def test_query_sntp_offset_short_reply_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry import logging_setup

    monkeypatch.setattr(
        "messagefoundry.logging_setup.socket.socket", lambda *a, **k: _FakeUDPSocket(b"\x00" * 10)
    )
    with pytest.raises(OSError):
        logging_setup.query_sntp_offset("ntp.local")


def test_query_sntp_offset_timeout_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    from messagefoundry import logging_setup

    class _Timing(_FakeUDPSocket):
        def recvfrom(self, _n: int) -> tuple[bytes, Any]:
            raise TimeoutError(
                "timed out"
            )  # socket.timeout is an alias for TimeoutError (⊂ OSError)

    monkeypatch.setattr("messagefoundry.logging_setup.socket.socket", lambda *a, **k: _Timing(b""))
    with pytest.raises(OSError):
        logging_setup.query_sntp_offset("ntp.local")


# --- ADR 0080: startup clock-sync gate in serve() -----------------------------


def _write_timesync_toml(tmp_path: Any, *, fail_closed: bool) -> None:
    # These tests probe the clock-sync gate, not the security posture, so the PHI gates are
    # satisfied per-gate below rather than declared away (BACKLOG #1279 retired that option).
    body = (
        # The PER-GATE provisions a keyless dev serve needs since BACKLOG #1279 retired the
        # one-line synthetic declaration these fixtures leaned on. Each names the gate it
        # relaxes; together they are the quiet start this module wants while it probes
        # something else entirely.
        "security.block_unlisted_outbound = true\n"
        "security.allow_unencrypted_phi = true\n"
        "security.allow_unencrypted_phi_under_strict_enforcement = true\n"
        "alerts.security_notifications_required = false\n"
        '[logging]\nrequire_time_sync = true\nntp_peer = "ntp.example.test"\n'
        "time_sync_max_skew_seconds = 1.0\n"
    )
    if fail_closed:
        body += "time_sync_fail_closed = true\n"
    (tmp_path / "messagefoundry.toml").write_text(body, encoding="utf-8")


def test_serve_time_sync_fail_closed_refuses_on_skew(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    _write_timesync_toml(tmp_path, fail_closed=True)
    monkeypatch.setattr("messagefoundry.__main__.query_sntp_offset", lambda peer, **kw: 30.0)
    rc = __main__.main(
        ["serve", "--config", str(tmp_path), "--db", str(tmp_path / "x.db"), "--env", "dev"]
    )
    assert rc == 2


def test_serve_time_sync_fail_closed_refuses_on_unreachable_peer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    _write_timesync_toml(tmp_path, fail_closed=True)

    def _unreachable(peer: str, **kw: Any) -> float:
        raise OSError("no route to host")

    monkeypatch.setattr("messagefoundry.__main__.query_sntp_offset", _unreachable)
    rc = __main__.main(
        ["serve", "--config", str(tmp_path), "--db", str(tmp_path / "x.db"), "--env", "dev"]
    )
    assert rc == 2


def test_serve_time_sync_warns_but_starts_when_not_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    import uvicorn

    monkeypatch.chdir(tmp_path)
    _write_timesync_toml(tmp_path, fail_closed=False)
    monkeypatch.setattr("messagefoundry.__main__.query_sntp_offset", lambda peer, **kw: 30.0)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    rc = __main__.main(
        ["serve", "--config", str(tmp_path), "--db", str(tmp_path / "x.db"), "--env", "dev"]
    )
    assert rc == 0  # warn-only: the engine still starts
    out = capsys.readouterr().out
    assert "clock-sync" in out  # the skew warning surfaced on the general log


def test_serve_time_sync_ok_within_threshold_starts_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    import uvicorn

    monkeypatch.chdir(tmp_path)
    _write_timesync_toml(
        tmp_path, fail_closed=True
    )  # even fail-closed must NOT trip within threshold
    monkeypatch.setattr("messagefoundry.__main__.query_sntp_offset", lambda peer, **kw: 0.05)
    monkeypatch.setattr("messagefoundry.api.create_managed_app", lambda **kw: object())
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    rc = __main__.main(
        ["serve", "--config", str(tmp_path), "--db", str(tmp_path / "x.db"), "--env", "dev"]
    )
    assert rc == 0


# --- BACKLOG #1273 limb 3: ONE definition of the alphabet, with the tab subtraction pinned -------
#
# `_CTRL_TRANSLATION` used to re-derive the control-character set as `range(0x20)` plus a separate
# `0x7F` line -- a second statement of the set that `controlchars` exists to state once. The two
# agreed, so nothing was mis-escaped. The cost was the future-tense one: a later widening applied to
# one copy silently does not apply to the other, and nothing reports the omission.
#
# These tests pin the RELATIONSHIP rather than either set's contents, which is what survives a
# deliberate widening: widen `_is_control_char` and the log follows automatically, and if it does
# not, the first test goes red naming the code points that drifted.
#
# The table and the function both moved from `logging_setup` into `controlchars` on BACKLOG #1591;
# that module's docstring says why. These tests import from the new home.
#
# THE RELATIONSHIP CHANGED ON VAULT BACKLOG #2815, OPENLY. The log alphabet used to be EXACTLY
# `_is_control_char` minus tab. It is now that set plus `controlchars.CONTROL_CATEGORIES`, minus
# tab, because C1, the bidirectional controls and U+2028/U+2029 reached the log file raw.
# `controlchars._escapes_in_a_log_line` says why the refusal predicate itself was not widened.

#: Past U+FFFF, one code point from each category the log escapes there, and two it must not.
_ASTRAL_SAMPLE = (0xE0001, 0xF0000, 0x10FFFF, 0x1F600, 0x20000)


def test_the_log_alphabet_is_the_controlchars_alphabet_plus_the_control_categories_minus_tab() -> (
    None
):
    """The whole relationship, as assertions about DIFFERENCES, over the shipped function.

    Not "the log escapes N code points" -- that pins a number and would have to be edited by
    whoever widens an alphabet, which is precisely the person who should be told rather than asked
    to update a constant. A legitimate widening of either source passes untouched, and a
    divergence names its own code points.
    """
    import unicodedata

    from messagefoundry.controlchars import (
        CONTROL_CATEGORIES,
        _is_control_char,
        scrub_control_chars,
    )

    domain = [*range(0x10000), *_ASTRAL_SAMPLE]
    screened = {cp for cp in domain if _is_control_char(chr(cp))}
    categories = {cp for cp in domain if unicodedata.category(chr(cp)) in CONTROL_CATEGORIES}
    escaped = {cp for cp in domain if scrub_control_chars(chr(cp)) != chr(cp)}

    wanted = (screened | categories) - {0x09}
    missing = sorted(hex(c) for c in wanted - escaped)
    extra = sorted(hex(c) for c in escaped - wanted)
    assert not missing and not extra, (
        f"the log alphabet has drifted from controlchars plus CONTROL_CATEGORIES, minus tab: "
        f"{missing} pass a log line raw, and {extra} are escaped though neither source names them "
        f"-- one side has been widened or narrowed alone"
    )
    # Inside ASCII the log and the refusals still agree, so the widening is only past ASCII.
    assert {cp for cp in escaped if cp < 0x80} == screened - {0x09}


def test_tab_is_the_only_control_character_left_intact() -> None:
    """Tab is benign whitespace in a log line; CR/LF are the injection vector and must not join it.

    The asymmetry is the reason this is a separate test from the one above: that one would still
    pass if tab were swapped for CR in the subtraction, because the difference would still be a
    single code point.
    """
    from messagefoundry.controlchars import _CTRL_TRANSLATION

    assert 0x09 not in _CTRL_TRANSLATION, "tab must survive a log line unescaped"
    assert _CTRL_TRANSLATION[0x0A] == "\\n", "LF is the injection vector and must be escaped"
    assert _CTRL_TRANSLATION[0x0D] == "\\r", "CR is the injection vector and must be escaped"
    # JSON's spelling since vault BACKLOG #3012, so a logged JSON document still parses.
    assert _CTRL_TRANSLATION[0x00] == "\\u0000"
    assert _CTRL_TRANSLATION[0x7F] == "\\u007f", "DEL is in the alphabet and must still be escaped"
    assert _CTRL_TRANSLATION[0x85] == "\\u0085", "NEL ends a line for str.splitlines (#2815)"


def test_a_tab_survives_the_real_scrub_and_a_newline_does_not() -> None:
    """Drives the shipped FUNCTION rather than the table, so the two cannot agree while the code
    differs. It used to re-apply ``.translate(_CTRL_TRANSLATION)`` itself, which is a copy of the
    function body and left any change to ``scrub_control_chars`` that is not a table change -- a
    second pass, a guard, a length bound -- untested here."""
    from messagefoundry.controlchars import scrub_control_chars

    scrubbed = scrub_control_chars("before\tafter\nnext")
    assert "\t" in scrubbed, "the tab was escaped; a log line lost its benign whitespace"
    assert "\n" not in scrubbed, "a real newline survived; one record can now forge a second line"
    assert scrubbed == "before\tafter\\nnext"


# --- vault BACKLOG #2815: every sink configure_logging installs escapes the wider alphabet -------

#: One or more code points from each class #2815 names. Built from integers, so no editor or diff
#: tool can show or rewrite one as a line break, a space or a reordering.
_LOG_ESCAPED_CLASSES = {
    "c1": (0x85, 0x9B),
    "bidi": (0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x061C),
    "separator": (0x2028, 0x2029),
    # A lone surrogate made every UTF-8 or cp1252 sink fail the write before #2815.
    "surrogate": (0xDCFF,),
    # Not #2815's classes, but the ones whose old ``\x``/``\U`` spelling was not JSON (#3012).
    "c0_and_del": (0x01, 0x08, 0x1B, 0x7F),
    "soft_hyphen": (0xAD,),
    "astral": (0xE0001, 0xF0000),
    # Categories Co and Cn in the Basic Multilingual Plane. U+FFFF is a noncharacter, unassigned in
    # every Unicode version, so no table update can move it out of Cn (BACKLOG #2976).
    "private_use_and_unassigned": (0xE000, 0xFFFF),
}

#: Every class above, named a second time. The tests below are parametrised over the keys of
#: ``_LOG_ESCAPED_CLASSES``, so a class removed there would silently lose its cases. Adding a class
#: means adding it here too.
_LOG_ESCAPED_CLASS_NAMES = frozenset(
    {
        "c1",
        "bidi",
        "separator",
        "surrogate",
        "c0_and_del",
        "soft_hyphen",
        "astral",
        "private_use_and_unassigned",
    }
)


def test_the_log_alphabet_classes_are_all_present() -> None:
    """Not parametrised, on purpose (engine PR 2012, review comment 5987939300). The tests below
    take one case per key of ``_LOG_ESCAPED_CLASSES``. If the dict lost a key, or every key, pytest
    would run fewer cases or report the tests as skipped, and the run would stay green. Each
    class's own ``len(codes) >= 1`` check cannot see that, because it never runs."""
    missing = _LOG_ESCAPED_CLASS_NAMES - _LOG_ESCAPED_CLASSES.keys()
    assert not missing, f"_LOG_ESCAPED_CLASSES lost the classes {sorted(missing)}"
    unlisted = _LOG_ESCAPED_CLASSES.keys() - _LOG_ESCAPED_CLASS_NAMES
    assert not unlisted, f"add {sorted(unlisted)} to _LOG_ESCAPED_CLASS_NAMES"


def _expected_log_escape(code: int) -> str:
    """The log's spelling of one escaped code point, CR and LF aside, written out here rather than
    taken from the module under test: a JSON ``\\uXXXX`` per UTF-16 unit, so a surrogate pair past
    U+FFFF, and for a lone surrogate the same with its backslash doubled (vault BACKLOG #3012)."""
    if 0xD800 <= code <= 0xDFFF:
        return f"\\\\u{code:04x}"
    units = chr(code).encode("utf-16-be")
    return "".join(f"\\u{units[i]:02x}{units[i + 1]:02x}" for i in range(0, len(units), 2))


def _decoded_from_the_log(code: int) -> str:
    """What a JSON decoder reads back from :func:`_expected_log_escape` inside a JSON string: the
    character itself, or for a lone surrogate the six characters of text that name it."""
    return f"\\u{code:04x}" if 0xD800 <= code <= 0xDFFF else chr(code)


#: Ordinary non-ASCII text that must reach the log unchanged: Latin-1 and Latin Extended letters,
#: Greek, and CJK. The control for every escape assertion below.
_PLAIN_NON_ASCII = "Ångström café Müller Łódź Ελλάδα 東京 서울"


def _write_one_record_through_every_sink(
    fmt: str, text: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> list[str]:
    """Configure logging as ``serve`` does, with the opt-in log file, log ``text`` in the message
    AND in an exception, and return what each sink received: stdout, then the file.

    EACH HANDLER GETS ITS OWN FRESH RECORD. A filter rewrites the record in place, so a record
    dispatched through the logger reaches the file handler already escaped by the stdout handler's
    chain, and the file assertions would pass with no chain on the file handler at all."""
    from messagefoundry.logging_setup import LogFile

    log_path = tmp_path / "engine.log"
    configure_logging("INFO", fmt=fmt, log_file=LogFile(path=str(log_path)))
    logger = logging.getLogger("messagefoundry.test2815")
    try:
        raise ValueError(f"exception said {text}")
    except ValueError:
        exc_info = sys.exc_info()
    handlers = logging.getLogger().handlers
    assert len(handlers) == 2, handlers
    for handler in handlers:
        record = logger.makeRecord(
            logger.name, logging.ERROR, __file__, 0, "message said %s", (text,), exc_info
        )
        handler.handle(record)
        handler.flush()
    # newline="" keeps a raw CR as a CR, so a separator test can see one.
    return [capsys.readouterr().out, log_path.read_text(encoding="utf-8", newline="")]


def _assert_logged(fmt: str, out: str, shown: str) -> None:
    """``out`` holds one record whose message and exception both read ``... said <shown>``."""
    if fmt == "json":
        (record,) = (json.loads(line) for line in out.splitlines() if line)
        assert record["message"] == f"message said {shown}"
        assert f"exception said {shown}" in record["exception"]
    else:
        assert f"message said {shown}" in out
        assert f"exception said {shown}" in out


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("kind", sorted(_LOG_ESCAPED_CLASSES))
def test_every_configured_sink_escapes_the_wider_log_alphabet(
    fmt: str, kind: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Before #2815 every one of these reached stdout and the log file raw, in both formats: the
    scrub escaped C0 and DEL only, and ``json.dumps(ensure_ascii=False)`` escapes C0 only. The
    expected spelling is :func:`_expected_log_escape`'s, not the module under test's."""
    codes = _LOG_ESCAPED_CLASSES[kind]
    # A class with no code points would log "startend" and pass every assertion below.
    assert len(codes) >= 1, f"{kind} names no code points"
    text = "start" + "".join(chr(c) for c in codes) + "end"
    shown = "start" + "".join(_expected_log_escape(c) for c in codes) + "end"
    outputs = _write_one_record_through_every_sink(fmt, text, tmp_path, capsys)
    for sink, out in zip(("stdout", "file"), outputs, strict=True):
        raw = [hex(c) for c in codes if chr(c) in out]
        assert not raw, f"{fmt} {sink}: {raw} reached the sink raw"
        _assert_logged(fmt, out, shown)


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_ordinary_non_ascii_text_reaches_every_sink_unchanged(
    fmt: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """The control for the test above: the wider alphabet is control characters, not non-ASCII."""
    for out in _write_one_record_through_every_sink(fmt, _PLAIN_NON_ASCII, tmp_path, capsys):
        _assert_logged(fmt, out, _PLAIN_NON_ASCII)


def test_a_filter_less_json_formatter_limit_is_real_and_stated() -> None:
    """BACKLOG #2976 item 3, kept as a documented limit by a Manager ruling: ``JsonFormatter`` does
    not escape or redact on its own, and its docstring says so. Two halves, tied together.

    The behaviour: on a handler with no filters, ``json.dumps`` escapes the C0 controls, and every
    other character of the log alphabet comes out raw. A credential and the message's PHI pass too.
    The wording: the docstring states that limit, names each kind of character that passes, and
    names the missing redaction. If someone adds escaping inside the formatter, the first half goes
    red and the docstring must change with it. If someone softens the docstring, the second half
    goes red. ``test_every_configured_sink_escapes_the_wider_log_alphabet`` is the other side: every
    configured sink escapes the same characters."""
    class_codes = sorted({code for codes in _LOG_ESCAPED_CLASSES.values() for code in codes})
    # Split before CR and LF join, so the C0 half is never kept non-empty by those two alone.
    c0 = [code for code in class_codes if code < 0x20]
    others = [code for code in class_codes if code >= 0x20]
    # Either half with no code points would pass its absence check below without testing anything.
    assert len(c0) >= 1, "the classes name no C0 control"
    assert len(others) >= 1, "the classes name no character outside C0"
    # DEL alone would keep the second half non-empty; the docstring's limit is about non-ASCII too.
    assert len([code for code in others if code >= 0x80]) >= 1, "the classes name no non-ASCII"
    # CR and LF are not in the classes; they are added so the framing assertion has input to fail on.
    codes = sorted({0x0A, 0x0D, *class_codes})
    message = "a" + "".join(chr(code) for code in codes) + f"z password=pw-Jf_A-91 {SYNTHETIC_PHI}"
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "%s", (message,), None)
    line = JsonFormatter().format(record)
    assert "\n" not in line and "\r" not in line, "a C0 control broke the one-line framing"
    c0_left_raw = [hex(code) for code in c0 if chr(code) in line]
    others_escaped = [hex(code) for code in others if chr(code) not in line]
    assert not c0_left_raw, f"json.dumps no longer escapes the C0 controls {c0_left_raw}"
    assert not others_escaped, (
        f"JsonFormatter now escapes {others_escaped} on its own. Update its docstring's limit "
        "paragraph, and keep the JSON-valid spelling the audit tee relies on (vault BACKLOG #3012)."
    )
    assert "pw-Jf_A-91" in line and SYNTHETIC_PHI in line, "the formatter now redacts by itself"

    doc = " ".join((JsonFormatter.__doc__ or "").split())
    for phrase in (
        "A handler with this formatter and no filters is not safe",
        "DEL, the C1 controls, the format characters",
        "U+2028 and U+2029, a lone surrogate, and the private-use and unassigned code points",
        "leaves the message, its arguments and ``stack_info`` unredacted",
        "scrubs no credential",
    ):
        assert phrase in doc, f"JsonFormatter's docstring no longer says: {phrase!r}"


def test_the_c0_escape_is_spelled_as_json() -> None:
    """C0 and DEL, written out independently of the table: CR and LF readable as before, tab kept,
    printable ASCII untouched, and every other one ``\\u00NN``. Until vault BACKLOG #3012 that last
    was ``\\xNN``, which JSON does not define, so a JSON document logged as a message stopped
    parsing. Each spelling here is also a JSON string escape."""
    from messagefoundry.controlchars import scrub_control_chars

    for code in range(0x80):
        char = chr(code)
        if char == "\n":
            expected = "\\n"
        elif char == "\r":
            expected = "\\r"
        elif char == "\t" or 0x20 <= code < 0x7F:
            expected = char
        else:
            expected = f"\\u{code:04x}"
        assert scrub_control_chars(char) == expected, hex(code)
        if expected != char:
            assert json.loads(f'"{expected}"') == char, hex(code)


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("kind", sorted(_LOG_ESCAPED_CLASSES))
def test_a_logged_json_document_still_parses_on_every_sink(
    fmt: str, kind: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vault BACKLOG #3012: a JSON document logged as a message, such as the off-box audit record,
    parses after every configured handler's filters, for a strict decoder too. A lone surrogate
    reads back as the visible text ``\\udcff``; every other character as itself."""
    codes = _LOG_ESCAPED_CLASSES[kind]
    value = "v" + "".join(chr(c) for c in codes) + "w"
    expected = "v" + "".join(_decoded_from_the_log(c) for c in codes) + "w"
    document = json.dumps({"k": value}, ensure_ascii=False)
    for sink, out in zip(
        ("stdout", "file"),
        _write_one_record_through_every_sink(fmt, document, tmp_path, capsys),
        strict=True,
    ):
        if fmt == "json":
            (record,) = (json.loads(line) for line in out.splitlines() if line)
            message = record["message"]
        else:
            (message,) = (line for line in out.splitlines() if "message said " in line)
        inner = message.split("message said ", 1)[1]
        decoded = json.loads(inner)
        # Strict: Python's json keeps an unpaired surrogate escape as a surrogate; jiter refuses it.
        assert not has_lone_surrogate(decoded["k"]), f"{fmt} {sink}"
        assert decoded == {"k": expected}, f"{fmt} {sink}: {inner!r}"


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("before", ["", chr(0x7F), chr(0x85), chr(0xAD)])
@pytest.mark.parametrize(
    ("planted", "secret"), [("DOE JANE", "JANE"), ("password=hunter2", "hunter2")]
)
def test_redaction_still_fires_across_an_escaped_character(
    fmt: str,
    before: str,
    planted: str,
    secret: str,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Vault BACKLOG #3012. The redaction and credential filters run before the scrub, so they see
    the raw character, which is not a word character, and their ``\\b`` anchors still match the
    next word. An escape written before them ends in a hex digit, so they would not. ``before`` of
    ``""`` is the control: the same text redacts with nothing in front of it. Synthetic values."""
    for sink, out in zip(
        ("stdout", "file"),
        _write_one_record_through_every_sink(fmt, before + planted, tmp_path, capsys),
        strict=True,
    ):
        assert "said" in out, f"{fmt} {sink}: nothing logged"
        assert secret not in out, f"{fmt} {sink}: {out!r}"


def test_the_self_filling_table_is_bounded_and_decides_past_its_bound() -> None:
    """The BMP is remembered; past U+FFFF at most ``_ASTRAL_MEMO_LIMIT`` code points are, and one
    past the bound is still decided correctly. A fresh table, so no earlier test's fill hides the
    first-lookup path. Membership is read with ``in``, which never calls ``__missing__``."""
    from messagefoundry.controlchars import (
        _ASTRAL_MEMO_LIMIT,
        _CTRL_TRANSLATION,
        _LogTranslation,
    )

    table = _LogTranslation(_CTRL_TRANSLATION)
    assert chr(0x2028).translate(table) == "\\u2028"
    assert 0x2028 in table
    assert "A".translate(table) == "A"
    astral = range(0x10000, 0x10000 + _ASTRAL_MEMO_LIMIT + 2)
    for code in astral:
        chr(code).translate(table)
    assert sum(1 for code in table if code > 0xFFFF) == _ASTRAL_MEMO_LIMIT
    over = astral[-1]
    assert over not in table
    assert chr(0xE0001).translate(table) == "\\udb40\\udc01"  # a tag character, past the bound
    assert chr(over).translate(table) == chr(over)


def test_a_new_record_cannot_carry_a_separator_into_the_log_file(
    tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every ``str.splitlines`` line end except LF reaches the file escaped, so a reader that splits
    with it -- the tray's View Log, a shipper, a viewer drawing U+2028 as a break -- sees one record
    per line for records written from here on. A line already in a file, or written by another
    tool, is unaffected; the in-engine readers still split with ``split_log_lines`` for that."""
    from tests.test_log_tail_line_split import _NOT_A_LINE_END

    breaks = "".join(_NOT_A_LINE_END) + "\r"
    _stdout, file_text = _write_one_record_through_every_sink("text", breaks, tmp_path, capsys)
    # The file was read with newline="", so a raw CR survives; CRLF counts once either way.
    assert len(file_text.splitlines()) == file_text.count("\n")


# --- BACKLOG #1572: the installed chain must scrub a CUSTOM-delimiter body --------------------------

#: The same realistic vector as ``_PHI_RAW``, with the delimiters the message DECLARES rather than the
#: defaults: ``*`` field, ``$`` component, ``@`` repetition, ``#`` escape, ``%`` subcomponent. Synthetic
#: identifiers only (PHI.md §9). Before #1572 the redactor recognised only ``| ^ ~ &``, so nothing here
#: matched and every identifier reached the sink; a deploying site with a custom-delimiter feed would
#: have logged them whenever a Router or Handler raised carrying the body.
_PHI_RAW_CUSTOM_DELIMS = (
    "MSH*$@#%*A*B*C*D*20260101**ADT$A01*MSG1*P*2.5.1\rPID*1**Z9998887$$$H$MR**DOE$JANE*19800101*M\r"
)


def test_the_installed_chain_scrubs_a_custom_delimiter_body() -> None:
    """End to end through the chain ``_install_phi_filters`` builds, not through ``redact`` alone.

    The unit coverage lives in ``tests/test_redaction.py``; this arm exists because the acceptance
    criterion names the final logging chain, and because the filters run in an order a unit test cannot
    see -- ``RedactionFilter`` renders ``exc_info`` into ``exc_text`` for the passes behind it."""
    try:
        raise ValueError(f"cannot transform {_PHI_RAW_CUSTOM_DELIMS}")
    except ValueError:
        rec = logging.LogRecord(
            "mefor.demo", logging.ERROR, __file__, 1, "transform worker failed", (), sys.exc_info()
        )
    out = "\n".join(_production_lines(rec))
    for identifier in ("Z9998887", "DOE", "JANE"):
        assert identifier not in out, f"{identifier!r} reached the sink through the installed chain"
    assert "ValueError" in out and "cannot transform" in out  # type + non-PHI context kept


# --- BACKLOG #1547: a request target through the installed access-log chain -----------------------
#
# The scheme scan in ``secretscrub._DSN_PASSWORD`` was quadratic on a delimiter-free run, and an
# unauthenticated request target reached it through ``uvicorn.access``. The pattern is fixed and timed
# directly in ``tests/test_log_redaction_secret_domain.py``; the arm below is the acceptance test the
# item names, which drives the same input through the chain production installs.
#
# The next three constants MIRROR ``_GROWTH_LENGTHS``, ``_MAX_GROWTH`` and ``_SHIPPED_BEFORE_DSN`` in
# that file. They are copied rather than imported so this arm does not move when that file is
# rewired. The reasoning behind each value is recorded there and not repeated here; if that file
# retunes one, retune its mirror in the same change. ``test_the_access_arm_constants_mirror_the_scan_arm``
# reds when the two drift apart.
_ACCESS_GROWTH_LENGTHS = (2048, 16384)
_ACCESS_MAX_GROWTH = 24.0
_PRE_1547_DSN_PASSWORD = r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@]+):[^\s/@]+@"

#: Each mirror above, keyed by the name of the constant it copies in the scan arm's file.
_MIRRORED_CONSTANTS: dict[str, object] = {
    "_GROWTH_LENGTHS": _ACCESS_GROWTH_LENGTHS,
    "_MAX_GROWTH": _ACCESS_MAX_GROWTH,
    "_SHIPPED_BEFORE_DSN": _PRE_1547_DSN_PASSWORD,
}


def test_the_access_arm_constants_mirror_the_scan_arm() -> None:
    """The three mirrors above equal the constants they copy. Read from the other file's source, not
    imported, so this file still does not depend on that module importing cleanly."""
    source = (Path(__file__).parent / "test_log_redaction_secret_domain.py").read_text(
        encoding="utf-8"
    )
    found: dict[str, object] = {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if not (isinstance(target, ast.Name) and target.id in _MIRRORED_CONSTANTS):
            continue
        # The last assignment wins, as at import. A computed value is not a literal, so it clears
        # any earlier literal and the key check below names it.
        found.pop(target.id, None)
        with contextlib.suppress(ValueError, TypeError, SyntaxError, RecursionError):
            found[target.id] = ast.literal_eval(value)
    assert found.keys() == _MIRRORED_CONSTANTS.keys(), (
        f"found only {sorted(found)} of {sorted(_MIRRORED_CONSTANTS)} as module-level literals in "
        "test_log_redaction_secret_domain.py; a renamed or computed constant leaves its mirror unpinned"
    )
    for name, mirror in _MIRRORED_CONSTANTS.items():
        assert found[name] == mirror, (
            f"test_log_redaction_secret_domain.py's {name} is {found[name]!r} and its mirror here is "
            f"{mirror!r}. Retune the mirror in the same change."
        )


#: uvicorn's access-log format, as ``h11_impl`` and ``httptools_impl`` pass it to
#: ``access_logger.info``. With ``log_config=None`` no ``AccessFormatter`` is installed, so the root
#: handler renders it through the engine's own formatter.
#: ``test_the_access_format_this_file_copies_is_uvicorns`` pins the copy to uvicorn's source.
_UVICORN_ACCESS_FORMAT = '%s - "%s %s HTTP/%s" %d'

#: At least the ``re.Pattern`` methods that apply the pattern to text. A recorder that watched ``sub``
#: alone would stay quiet if ``_run`` moved to ``subn`` or ``finditer``. The growth test checks this
#: set covers every public callable of ``re.Pattern``. ``prefixmatch`` is CPython 3.15's new name for
#: ``match``; on 3.14 it is absent and never fires, which is harmless.
_APPLYING_METHODS = frozenset(
    {
        "findall",
        "finditer",
        "fullmatch",
        "match",
        "prefixmatch",
        "scanner",
        "search",
        "split",
        "sub",
        "subn",
    }
)


#: The query that carries ``://``, the marker that opens the DSN gate, as the item measured it.
_MARKED_QUERY = "x=://"


def _hostile_run(length: int) -> str:
    """An alternating letter-and-hyphen run of ``length`` characters."""
    return ("a-" * (length // 2 + 1))[:length]


def _request_target(length: int, query: str = _MARKED_QUERY) -> str:
    """The item's own shape: ``/`` + an alternating letter-and-hyphen run + ``?`` + ``query``."""
    return f"/{_hostile_run(length)}?{query}"


def _emit_access(target: str) -> None:
    """One access record, emitted the way uvicorn emits it for a 401 on ``target``."""
    logging.getLogger("uvicorn.access").info(
        _UVICORN_ACCESS_FORMAT, "127.0.0.1:50123", "GET", target, "1.1", 401
    )


def _timed_emit(target: str) -> float:
    """Seconds one access record on ``target`` took to pass every installed handler."""
    start = time.perf_counter()
    _emit_access(target)
    return time.perf_counter() - start


async def _emit_beside_ticker(target: str) -> tuple[float, float]:
    """One access record on ``target``, emitted from its own task beside a ticker task on one loop.

    Returns the emit's duration and the LOOP GAP: the longest interval the ticker saw between two
    consecutive wake-ups, which is how long a waiting coroutine was kept from running. The ticker
    yields with ``asyncio.sleep(0)``, which puts it straight back on the ready queue with no timer, so
    neither the Windows timer resolution nor a timed sleep's scheduler jitter enters the reading.
    Between two of its wake-ups the loop ran only the other ready callbacks, here the emitter's.

    The emitter yields once before it emits, so the ticker has taken its first reading by then and
    the interval spanning the emit is one the ticker measures.

    WHAT IT DOES NOT SEE: the ticker stops once the emit call returns, so it measures only the stall
    the emit itself causes. A stall the emit hands off, to a queue handler, a ``call_soon`` callback
    or another thread holding the GIL, falls outside every interval it measures. And with nothing
    else scheduled, the gap is the emit plus a few microseconds of loop overhead, so beyond the
    premise check it adds little detection the emit time lacks; it is kept because it is the
    reading the row names."""
    stop = asyncio.Event()
    largest_gap = 0.0

    async def ticker() -> None:
        nonlocal largest_gap
        last = time.perf_counter()
        while not stop.is_set():
            await asyncio.sleep(0)
            now = time.perf_counter()
            largest_gap = max(largest_gap, now - last)
            last = now

    async def emitter() -> float:
        await asyncio.sleep(0)
        try:
            return _timed_emit(target)
        finally:
            stop.set()

    ticking = asyncio.create_task(ticker())
    emit_seconds = await asyncio.create_task(emitter())
    await ticking
    return emit_seconds, largest_gap


def _alternating_growth[T](
    sample: Callable[[T], Sequence[float]], short: T, long: T, rounds: int
) -> tuple[float, ...]:
    """For each reading ``sample`` returns: its minimum on ``long`` over its minimum on ``short``.

    Each endpoint keeps its MINIMUM, the statistic load inflates least, and the short and long samples
    alternate so load that comes and goes lands on both endpoints rather than on one block. The
    ratio divides the same work at two lengths, so a box that runs everything k times slower
    multiplies both endpoints by k, and k cancels. Load that is not uniform does not cancel.

    A KNOWN LIMIT, LEFT ON PURPOSE: this is the simpler sampler the access arm already used.
    ``_growth_between`` in ``tests/_growth.py`` adds equal windows and a
    random order per round, after measuring reds this form can show under a co-tenant on a 0.07 ms
    subject. The access arm's short emit costs only about 0.3 to 0.7 ms, so it is exposed to the
    same failure: a co-tenant that interrupts every long sample but lets short ones finish inflates
    the ratio. That was weighed and accepted as a documented limit rather than ported; the readings
    recorded for these arms, including under CPU-spinner load, sat well inside the bound. The
    read-back arm gets a sampling floor from its CPU clock instead."""
    samples = [(sample(short), sample(long)) for _ in range(rounds)]
    best_short = [
        min(column) for column in zip(*(on_short for on_short, _ in samples), strict=True)
    ]
    best_long = [min(column) for column in zip(*(on_long for _, on_long in samples), strict=True)]
    return tuple(lg / sh for sh, lg in zip(best_short, best_long, strict=True))


def _access_growth(rounds: int) -> tuple[float, float]:
    """The growth of the emit time and of the loop gap, long target over short, both with the marker.

    Every sample runs on one running event loop, the way uvicorn's own emit does. A ``logging``
    emit is synchronous, so every handler filter runs on the loop thread and nothing else on that loop
    runs until it returns: its duration should BE the stall a waiting coroutine sees, and the loop gap
    of :func:`_emit_beside_ticker` measures the stall the emit causes rather than inferring it. The
    two readings should agree to within the microseconds a loop iteration costs.

    WALL CLOCK, ON PURPOSE, where the read-back arm below moved to CPU time. A loop gap is the time
    a waiting coroutine spends not running, and that is wall time by definition: a CPU clock stops
    while the runner is away, which is exactly the delay a waiting client still pays. The growth
    ratio cancels a UNIFORM slowdown only. Load that is not uniform still reaches a wall-clock ratio,
    which is the reason the CPU-time arms exist, so this arm stays exposed to it; that is the accepted
    cost of measuring what a client waits, and :func:`_alternating_growth` records the limit.
    """
    with asyncio.Runner() as runner:
        emit_growth, gap_growth = _alternating_growth(
            lambda target: runner.run(_emit_beside_ticker(target)),
            _request_target(_ACCESS_GROWTH_LENGTHS[0]),
            _request_target(_ACCESS_GROWTH_LENGTHS[1]),
            rounds,
        )
    return emit_growth, gap_growth


class _CountingPattern:
    """A compiled pattern that counts each time it is applied to text holding ``needle``, and is
    otherwise the real one.

    It overlaps ``_RecordingPattern`` in ``tests/test_log_redaction_secret_domain.py`` on purpose. That
    one counts every application, which suits its direct calls; this one must filter by needle, for
    the reason below. It is kept here for the reason the constants above are copied: this arm should
    not move when that file is rewired.

    The swap is process-wide, so a record another thread logs during the window would be counted too
    if every application were. Counting only text that holds this test's own run keeps such a record
    out of the reading."""

    def __init__(self, pattern: re.Pattern[str], needle: str, seen: list[str]) -> None:
        self._pattern = pattern
        self._needle = needle
        self._seen = seen

    def __getattr__(self, attr: str) -> Any:
        # An instance built without __init__ (copy, pickle) would otherwise recurse on _pattern.
        if "_pattern" not in self.__dict__:
            raise AttributeError(attr)
        target = getattr(self._pattern, attr)
        if attr not in _APPLYING_METHODS:
            return target

        def counted(*args: Any, **kwargs: Any) -> Any:
            texts = (a for a in (*args, *kwargs.values()) if isinstance(a, str))
            if any(self._needle in text for text in texts):
                self._seen.append(attr)
            return target(*args, **kwargs)

        return counted


def _dsn_passes(
    monkeypatch: pytest.MonkeyPatch, module: ModuleType, target: str, action: Callable[[], object]
) -> int:
    """How many times ``module._DSN_PASSWORD`` was applied to text holding ``target`` during
    ``action()``.

    Both ``secretscrub._run`` and ``support.redact.redact_log_line`` read the pattern from their
    module global on every call, so swapping the global reaches the object they apply. The needle is
    the target's first 64 characters, all inside the hostile run, which no filter rewrites."""
    seen: list[str] = []
    recorder = _CountingPattern(module._DSN_PASSWORD, target[:64], seen)
    with monkeypatch.context() as m:
        m.setattr(module, "_DSN_PASSWORD", recorder)
        action()
    return len(seen)


def _dsn_passes_during(monkeypatch: pytest.MonkeyPatch, target: str) -> int:
    """How many times ``secretscrub._DSN_PASSWORD`` was applied to one access record on ``target``."""
    return _dsn_passes(monkeypatch, secretscrub, target, lambda: _emit_access(target))


def _credential_pass_inputs(monkeypatch: pytest.MonkeyPatch, target: str) -> list[str]:
    """The text ``CredentialScrubFilter`` hands ``scrub_credentials`` for one access record on ``target``.

    That is the formatted line AFTER ``RedactionFilter`` and ``CredentialQueryScrubFilter`` have run,
    which is what the admission gate inside ``scrub_credentials`` reads. The filter resolves
    ``scrub_credentials`` from the ``logging_setup`` module global on every call, so swapping the
    global reaches the installed filter. The needle is the same as ``_dsn_passes_during``'s."""
    needle = target[:64]
    seen: list[str] = []
    real = secretscrub.scrub_credentials  # the object logging_setup imports by name

    def recorded(text: str, **kwargs: Any) -> str:
        if needle in text:
            seen.append(text)
        return real(text, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(logging_setup, "scrub_credentials", recorded)
        _emit_access(target)
    return seen


def test_a_hostile_request_target_costs_the_access_log_chain_linear_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BACKLOG #1547's acceptance arm: the row's request target, through the chain production installs.

    ``configure_logging`` builds the root handler and routes ``uvicorn.access`` into it, as ``serve``
    does with ``log_config=None``. This arm installs the default stdout sink only, with no log file
    and no forwarder. The record is emitted on ``uvicorn.access`` with uvicorn's own format and
    argument tuple, so every filter on every installed handler runs on it. That default install has
    ONE filtered handler, so the count below, one DSN pass per filtered handler, only ever runs with
    one, and the arm asserts that rather than assuming it. It does not exercise a second sink: adding
    a file or forwarder here would time a different chain from the one this arm names, and a second
    handler's filters read a record the first one already rewrote.

    One measurement covers both halves of the item. The emit runs from its own task on a running
    event loop, beside a ticker task, and returns two readings: how long the emit took, and the
    longest the ticker waited between two wake-ups, which is the loop stall itself. The arm checks
    that the wait spans the emit, then bounds the GROWTH of both across lengths, which is the growth
    of the stall a client could cause without authenticating, on first deployment. It bounds growth
    and not the stall's size: an absolute budget is a reading about the runner as much as the code,
    and a cost-share arm built that way went red on a hosted Windows runner and was deleted.

    THE POSITIVE CONTROL runs in the same test: the pre-#1547 pattern is swapped into the module the
    filter reads, and the same harness must then break the growth bound. Without it, a fast box
    would pass whatever the pattern did.

    THE NEGATIVE ARM IS A COUNT, NOT A CLOCK. The unmarked target still costs every other filter its
    time, so a timing ratio between the two would measure the other filters. Instead the DSN pass is
    counted: once per filtered handler on the marked line, never on an unmarked one. Two unmarked
    queries are counted. The item's own ``x=nothing`` names no credential word, so the entry gate
    turns it away. ``token=nothing`` passes the entry gate, which leaves the DSN gate as the only
    thing between it and the scan. The marked count also proves the growth readings are about a
    chain in which the DSN pass actually ran.

    NOT COVERED HERE, BECAUSE IT IS NOT ON THIS PATH: ``messagefoundry/support/redact.py`` carries a
    twin of this pattern. No logging handler applies it; ``redact_log_line`` does, at READ time, over
    log text already stored, such as a log tail or a support bundle. A stored access line reaches it
    that way, off this emit path, and
    ``test_a_stored_hostile_access_line_costs_the_log_read_back_linear_time`` drives that path.
    ``tests/test_log_redaction_secret_domain.py`` times the twin directly and pins the two copies as
    identical.
    """
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    configure_logging("INFO")
    filtered = [
        handler
        for handler in logging.getLogger().handlers
        if any(isinstance(f, CredentialScrubFilter) for f in handler.filters)
    ]
    assert len(filtered) == 1, (
        f"configure_logging installed {len(filtered)} handler(s) carrying the credential scrub. This "
        "arm times the one-handler default and reads the gate input of that one handler; revisit "
        "both, and the docstring, before changing the expected count."
    )

    # The structural arms first: they say what the timings below are about. The recorder can only
    # count a method it wraps, so a public re.Pattern callable missing from the set would read as a
    # quiet zero.
    public = [
        name
        for name in dir(re.Pattern)
        if not name.startswith("_") and callable(getattr(re.Pattern, name, None))
    ]
    # An empty or near-empty walk proves nothing, and "nothing uncovered" over it would pass. The
    # floor sits well under the real count on purpose: it catches a blind walk, and it must not
    # red on a stdlib method being added or removed.
    assert len(public) >= 5, f"re.Pattern showed only {sorted(public)} as public callables"
    uncovered = {name for name in public if name not in _APPLYING_METHODS}
    assert not uncovered, f"_APPLYING_METHODS does not cover re.Pattern's {sorted(uncovered)}"
    longest = _ACCESS_GROWTH_LENGTHS[1]
    marked_passes = _dsn_passes_during(monkeypatch, _request_target(longest))
    assert marked_passes == len(filtered), (
        f"the marked target applied the DSN pattern {marked_passes} times across {len(filtered)} "
        "filtered handler(s). Zero means the record never reached the pass, so the timings below would "
        "be about other filters; more than one per handler means the pass now runs repeatedly."
    )
    # ``token=nothing`` is only a test of the DSN gate if the entry gate lets it through. Ask the
    # gate about the text it actually reads: the query filter has rewritten the value by then, so
    # the line ends ``?token=<redacted> HTTP/1.1" 401``, not the raw target.
    gate_inputs = _credential_pass_inputs(monkeypatch, _request_target(longest, "token=nothing"))
    assert len(gate_inputs) == len(filtered), (
        f"the credential pass received the token=nothing line {len(gate_inputs)} times across "
        f"{len(filtered)} filtered handler(s), so the gate check below would read the wrong text"
    )
    for text in gate_inputs:
        assert secretscrub._admits(secretscrub._gate_fold(text), secretscrub._ANY_HINT), (
            f"the entry gate turns away the token=nothing line as the credential pass sees it, "
            f"ending {text[-40:]!r}, so the token=nothing arm below no longer tests the DSN gate"
        )
    # And ``x=nothing`` is only a test of the ENTRY gate if that gate turns it away.
    entry_inputs = _credential_pass_inputs(monkeypatch, _request_target(longest, "x=nothing"))
    assert len(entry_inputs) == len(filtered), (
        f"the credential pass received the x=nothing line {len(entry_inputs)} times across "
        f"{len(filtered)} filtered handler(s), so the gate check below would read nothing"
    )
    for text in entry_inputs:
        assert not secretscrub._admits(secretscrub._gate_fold(text), secretscrub._ANY_HINT), (
            f"the entry gate admits the x=nothing line, ending {text[-40:]!r}, so the x=nothing arm "
            "below now tests the DSN gate a second time instead of the entry gate"
        )
    for query in ("x=nothing", "token=nothing"):
        unmarked_passes = _dsn_passes_during(monkeypatch, _request_target(longest, query))
        assert unmarked_passes == 0, (
            f"the target with ?{query}, which carries no '://', applied the DSN pattern "
            f"{unmarked_passes} times. The gates in front of it no longer key on the marker, so "
            "access lines without one now pay for the scan."
        )

    # The stall premise, read rather than argued: the ticker's longest wait spans the whole emit, so
    # a waiting coroutine was held off the loop for at least as long as the filters ran.
    emit_seconds, gap_seconds = asyncio.run(_emit_beside_ticker(_request_target(longest)))
    assert gap_seconds >= emit_seconds, (
        f"the ticker's longest wait was {gap_seconds * 1e3:.3f} ms, shorter than the "
        f"{emit_seconds * 1e3:.3f} ms emit, so the ticker took its first reading after the emit "
        "began and the loop-gap readings below do not span the emit. Check the task ordering in "
        "_emit_beside_ticker."
    )

    with monkeypatch.context() as m:
        m.setattr(secretscrub, "_DSN_PASSWORD", re.compile(_PRE_1547_DSN_PASSWORD))
        # Three rounds, against five for the arm under test: the control only has to clear the bound.
        # Measured 2026-10-13 on a dev box, the emit read 70x in 2.0 s at three rounds and 112x in
        # 0.6 s at one. Each endpoint keeps the minimum of three samples, so one slow short emit under
        # load is discarded rather than pulling the reading under the bound and redding a sound harness.
        before_emit, before_gap = _access_growth(rounds=3)
    # Each gap is its emit plus a few microseconds of loop overhead, so the gap's growth reads a
    # little LOWER than the emit's. The control therefore needs the lower of the two over the bound,
    # and the bound holds the higher of the two under it: one assertion each.
    assert min(before_gap, before_emit) > _ACCESS_MAX_GROWTH, (
        f"with the pre-#1547 pattern swapped in, the access chain's loop gap grew only "
        f"{before_gap:.1f}x and its emit time {before_emit:.1f}x across {_ACCESS_GROWTH_LENGTHS}, "
        f"not both over the {_ACCESS_MAX_GROWTH}x bound. This harness is not exercising the scan, so "
        "the assertion below cannot fail. Fix the harness, not the bound."
    )

    emit_growth, gap_growth = _access_growth(rounds=5)
    assert max(gap_growth, emit_growth) <= _ACCESS_MAX_GROWTH, (
        f"one access record held the event loop {gap_growth:.1f}x longer (emit time "
        f"{emit_growth:.1f}x) for 8x the request-target length, over the {_ACCESS_MAX_GROWTH}x bound; "
        f"the pre-#1547 pattern measured {before_gap:.0f}x in this run. Something in the installed "
        "chain scans this target in more than linear time, and the emit holds the loop for all of it."
    )


def _store_access_log(sink: io.StringIO, target: str, log_dir: Path) -> Path:
    """Emit one access record on ``target`` through the installed chain, and store what the stdout
    sink received as ``log_dir / "engine.log"``, the way the supervisor's stdout capture stores it.

    The sink is emptied first, so the file holds this one record and nothing logged before it."""
    sink.seek(0)
    sink.truncate()
    _emit_access(target)
    log_dir.mkdir()
    (log_dir / "engine.log").write_text(sink.getvalue(), encoding="utf-8")
    return log_dir


def _read_back(log_dir: Path) -> list[str]:
    """One ``GET /logs/tail`` page of ``log_dir``, redaction included. ``_read_log_tail`` never
    raises and answers an unreadable file with an empty page, so that is refused here rather than
    read as a log with nothing in it."""
    # Imported here, not at module level, so collecting the rest of this file does not depend on
    # the API module importing cleanly.
    from messagefoundry.api.app import _read_log_tail

    lines, _, available = _read_log_tail(str(log_dir), limit=50, offset=0)
    assert available and lines, f"the log read-back of {log_dir.name} came back empty"
    return lines


def _read_back_growth(short_dir: Path, long_dir: Path, rounds: int) -> float:
    """CPU time redacting the stored ``long_dir`` log over that for ``short_dir``, as
    :func:`_alternating_growth` takes it.

    Each file is read and split once, OUTSIDE the clock, and each sample times
    ``redact_log_record`` over its lines, the per-line redaction ``_read_log_tail`` applies. The
    directory walk, the stat and the file read are a near-constant cost added to both endpoints,
    and an added constant does not cancel in a ratio. On the wall clock, before this arm moved to CPU
    time, the read-back with the file read inside the clock grew about 6x where the redaction alone
    grew about 9x on a dev box, so a super-linear pass would have needed to grow far past the bound
    before this arm saw it. On the CPU clock the redaction alone reads about 5x to 8x there. The count arm in the test proves
    ``_read_log_tail`` reaches the twin on the same stored line.

    CPU TIME, NOT WALL TIME. What is timed here is a pure CPU cost, and a wall-clock ratio of that
    kind went red on loaded shared runners (BACKLOG #2958); :func:`tests._cpu_clock.cpu_seconds`
    records why and is the clock used.

    KNOWN LIMITS, LEFT ON PURPOSE. It times this copy of the reader's per-line loop rather than
    ``_read_log_tail`` itself, so a super-linear step added to the reader outside
    ``redact_log_record`` would not show here. Nor is this all of the reader's per-line work: with
    ``audit_copies=False``, the route's mode for a reader without ``users:manage``, it also runs
    ``is_audit_copy_line`` on every line, and neither arm drives that mode. And the linear shared PHI
    pass dominates the timed cost, so only a severe twin regression crosses the bound here; the
    bare-pattern growth arm in ``tests/test_log_redaction_secret_domain.py`` is the sensitive one."""
    stored = {
        log_dir: support_redact.split_log_lines(
            (log_dir / "engine.log").read_text(encoding="utf-8", errors="replace")
        )
        for log_dir in (short_dir, long_dir)
    }

    def redact_all(lines: list[str]) -> None:
        for line in lines:
            support_redact.redact_log_record(line)

    def timed(log_dir: Path) -> tuple[float]:
        return (cpu_seconds(partial(redact_all, stored[log_dir]), reps=1),)

    (growth,) = _alternating_growth(timed, short_dir, long_dir, rounds)
    return growth


def test_a_stored_hostile_access_line_costs_the_log_read_back_linear_time(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """BACKLOG #1547's ``support/redact.py`` twin, driven end to end through the log read-back path.

    No logging handler applies the twin. ``redact_log_line`` applies it to text that has left the
    write-time chain, at least when stored log text is read back (``GET /logs/tail`` through
    ``api.app._read_log_tail``, and the support bundle through ``support.bundle._log_tail``, both one
    ``redact_log_record`` per line, after a cross-line PRIVATE KEY body mask) and to store
    exception text. The read-back is the path an access
    line takes, so the hostile target is emitted through the chain production installs, exactly as
    the arm above does, the stdout it produced is stored as the newest log file, and
    ``_read_log_tail`` reads it back. Since BACKLOG #2694 that read runs BOTH patterns: the twin
    first, then ``secretscrub.scrub_credentials`` as a second layer, and this arm times the two
    together, as the reader runs them. :func:`_read_back_growth` says why the clock covers the
    per-line redaction and not the file read.

    On first deployment that cost would be planted by an unauthenticated request and paid when an
    authenticated reader pulls the log. The route hands the read to ``asyncio.to_thread``, but a
    regex scan holds the GIL for its whole run, so on the default build a super-linear read-back
    would stall the event loop too, not only a worker. Like the arm above, this one bounds GROWTH
    across the same two lengths, on a CPU-time clock for the reason :func:`_read_back_growth` gives.

    THE POSITIVE CONTROL swaps the pre-#1547 pattern into ``support.redact._DSN_PASSWORD`` ONLY. The
    fixed ``secretscrub`` copy still runs as the second layer, so the swap isolates the twin, and the
    same harness must then break the bound.

    THERE IS NO NO-MARKER NEGATIVE ARM HERE, AND THAT IS THE SURFACE, NOT AN OMISSION. The twin is not
    admission-gated: ``support/redact.py`` says above it that nothing there gates on it, so it scans
    every line it reads, marker or no marker. A count of zero on an unmarked line would fail against
    the shipped code. What this arm counts instead is that the twin ran on the stored line, once per
    read, for a marked AND an unmarked line, which proves the timings are about a path in which the
    twin actually scanned the hostile run. The row's no-marker control belongs to the gated
    ``secretscrub`` copy, and the arm above carries it.
    """
    sink = io.StringIO()
    monkeypatch.setattr(sys, "stdout", sink)
    configure_logging("INFO")

    # The stored text and the page read back must both still hold the hostile run, or the timings
    # below are about some other text.
    short_dir, long_dir = (
        _store_access_log(sink, _request_target(length), tmp_path / f"len-{length}")
        for length in _ACCESS_GROWTH_LENGTHS
    )
    for length, log_dir in zip(_ACCESS_GROWTH_LENGTHS, (short_dir, long_dir), strict=True):
        stored = (log_dir / "engine.log").read_text(encoding="utf-8")
        assert f"GET {_request_target(length)} HTTP/1.1" in stored, (
            f"the {length}-character target did not reach the stored log intact: {stored[:120]!r}"
        )
        lines = _read_back(log_dir)
        assert len(lines) == 1, f"read back {len(lines)} line(s) from one stored record"
        assert _hostile_run(length) in lines[0], "the read-back redaction rewrote the hostile run"

    long_len = _ACCESS_GROWTH_LENGTHS[1]
    count_dirs = {_MARKED_QUERY: long_dir}
    for number, query in enumerate(("x=nothing", "token=nothing")):
        target = _request_target(long_len, query)
        count_dirs[query] = _store_access_log(sink, target, tmp_path / f"count-{number}")
    for query, log_dir in count_dirs.items():
        target = _request_target(long_len, query)
        passes = _dsn_passes(monkeypatch, support_redact, target, partial(_read_back, log_dir))
        assert passes == 1, (
            f"reading back the stored line with ?{query} applied the twin {passes} times. One "
            "redact_log_line call per stored line should apply it once: zero means the read-back "
            "never reached the twin, so the timings below would be about other passes; more means "
            "the twin now runs repeatedly."
        )

    # A DSN password behind the hostile run, in a stored line the write-time chain never saw (an
    # older line, or one another tool wrote), is still hidden when it is read back -- by the twin
    # alone. The secretscrub second layer would hide it too, so it is switched off for the reading;
    # with the twin also switched off the password must then show, or the reading proves nothing.
    sentinel = "not-a-real-pw-1547"
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / "engine.log").write_text(
        f'2026-10-26T00:00:00Z INFO     uvicorn.access: 127.0.0.1:50123 - "GET /x?next='
        f'{_hostile_run(long_len)}postgres://svc:{sentinel}@db.invalid:5432/mefor HTTP/1.1" 401\n',
        encoding="utf-8",
    )
    hidden = f"postgres://svc:{support_redact.REDACTION_PLACEHOLDER}@db.invalid"
    (raw_line,) = _read_back(raw_dir)
    assert sentinel not in raw_line, "the read-back printed the password"
    assert hidden in raw_line, "the password is hidden, but the scheme, user or host went with it"
    with monkeypatch.context() as m:
        m.setattr(support_redact, "scrub_credentials", lambda text, **_: text)
        # The widened reading runs last since BACKLOG #5386 and would hide it too; it is off as well.
        m.setattr(support_redact, "_WIDE_DSN_PASSWORD", re.compile(r"(?!)"))
        (twin_only,) = _read_back(raw_dir)
        m.setattr(support_redact, "_DSN_PASSWORD", re.compile(r"(?!)"))
        (neither,) = _read_back(raw_dir)
    assert sentinel not in twin_only, (
        "with the secretscrub second layer off, the twin alone no longer hides a DSN password "
        "stored behind the hostile run"
    )
    assert hidden in twin_only, (
        "with the second layer off, the twin hid the password but lost the scheme, user or host"
    )
    assert sentinel in neither, (
        "with both the twin and the second layer off, another pass still hid the password, so the "
        "twin-only reading above does not show that the twin did it"
    )

    with monkeypatch.context() as m:
        m.setattr(support_redact, "_DSN_PASSWORD", re.compile(_PRE_1547_DSN_PASSWORD))
        # Fewer rounds than the access arm: each sample already averages every call made in its
        # ``CPU_SAMPLE_FLOOR_SECONDS`` of CPU time, so more rounds mostly add runtime.
        before_growth = _read_back_growth(short_dir, long_dir, rounds=2)
    assert before_growth > _ACCESS_MAX_GROWTH, (
        f"with the pre-#1547 pattern swapped into the twin, the log read-back grew only "
        f"{before_growth:.1f}x across {_ACCESS_GROWTH_LENGTHS}, under the {_ACCESS_MAX_GROWTH}x "
        "bound. This harness is not exercising the twin, so the assertion below cannot fail. Fix the "
        "harness, not the bound."
    )

    growth = _read_back_growth(short_dir, long_dir, rounds=3)
    assert growth <= _ACCESS_MAX_GROWTH, (
        f"reading back one stored access line grew {growth:.1f}x for 8x the request-target length, "
        f"over the {_ACCESS_MAX_GROWTH}x bound; the pre-#1547 twin measured {before_growth:.0f}x in "
        "this run. Something on the read-back path scans this line in more than linear time."
    )


@pytest.mark.parametrize(
    "lead",
    ("", "9-", "x" * 200),
    ids=("bare-scheme", "digit-led-run", "glued-200-char-run"),
)
def test_a_dsn_in_a_request_target_is_redacted_by_the_installed_chain(
    monkeypatch: pytest.MonkeyPatch, lead: str
) -> None:
    """The fix kept the redaction: a synthetic DSN password in an access line never reaches the sink.

    Same chain and same emit as the growth arm above. The leading runs are the two shapes #1547's
    earlier fixes lost on the way to linear time: a run opening on a non-letter, which a letter-only
    scheme head refused, and a scheme glued to a long word run, which a bounded scheme class could
    not reach. A pattern made linear by matching less fails one of these.

    The password names no credential word, so ``://`` is the only thing admitting the line to the
    credential pass, which is the case a real DSN password usually is. The precondition below checks
    that rather than assuming it."""
    sink = io.StringIO()
    monkeypatch.setattr(sys, "stdout", sink)
    configure_logging("INFO")
    # A fixture value, not a secret. CodeQL reads a name like ``secret`` or ``password`` as sensitive
    # data, so naming it that way makes the emit below a py/clear-text-logging-sensitive-data alert.
    sentinel = "not-a-real-pw-1547"
    target = f"/x?next={lead}postgres://svc:{sentinel}@db.invalid:5432/mefor"
    assert not secretscrub._admits(target.replace("://", "-").casefold(), secretscrub._ANY_HINT), (
        "the target names a credential word besides '://', so this arm no longer tests the marker"
    )
    _emit_access(target)
    out = sink.getvalue()
    assert "GET /x?next=" in out, f"the access line did not reach the sink: {out!r}"
    assert sentinel not in out
    assert f"postgres://svc:{CREDENTIAL_PLACEHOLDER}@db.invalid" in out


@pytest.mark.parametrize("module", ("h11_impl", "httptools_impl"))
def test_the_access_format_this_file_copies_is_uvicorns(module: str) -> None:
    """The growth arm emits a hand-copied access record. Pin the copy to the installed uvicorn's own
    source, so an upgrade that changes the format reds here rather than leaving the arm measuring a
    record uvicorn no longer writes. Read as text, because importing ``httptools_impl`` needs the
    optional ``httptools`` package."""
    # Imported here, not at module level: it is a uvicorn internal, and only this test needs it.
    from uvicorn.protocols.utils import get_path_with_query_string

    spec = importlib.util.find_spec(f"uvicorn.protocols.http.{module}")
    assert spec is not None and spec.origin is not None, f"uvicorn has no {module}"
    source = Path(spec.origin).read_text(encoding="utf-8")
    # The target argument is uvicorn's rendering of path and query. The arms put '://' in the raw
    # query, so a uvicorn that started quoting the query would make them model a line it never writes.
    assert "get_path_with_query_string(self.scope)" in source
    rendered = get_path_with_query_string(
        cast(Any, {"path": "/a-a-a", "query_string": _MARKED_QUERY.encode("ascii")})
    )
    assert rendered == f"/a-a-a?{_MARKED_QUERY}", f"uvicorn now renders the target as {rendered!r}"
    assert "access_logger.info(" in source and f"'{_UVICORN_ACCESS_FORMAT}'" in source, (
        f"uvicorn's {module} no longer calls access_logger.info with {_UVICORN_ACCESS_FORMAT!r}. "
        "Update the copy and the argument tuple _emit_access passes."
    )


# --- BACKLOG #3002: the query filter must not swallow a later credential label -------------------
#
# CredentialQueryScrubFilter runs before CredentialScrubFilter. Its value ran on through a separator
# and a later label, and stopped at the quote that opened that label's value. So the label was gone
# before the credential pass could read it, and the quoted value printed on every configured sink.

#: The separators the row and the secretscrub family name, less "&", which always ended the value,
#: and less ".", "-" and "_", which are label characters and the residual pinned below.
_QUERY_STOP_SEPARATORS = (";", ",", ":", "=", "|", "/", "+")

#: Synthetic values, one per piece that must not print. Shorter than any base64 sweep reads.
_QUERY_TOKEN_VALUE = "qtk-Qs_A-81"
_QUERY_SECOND_VALUES = ("pw-Qs_B-82", "pw-Qs_C-83")


def _query_swallow_lines() -> list[tuple[str, str]]:
    """``(the label that must stay visible, line)``: a token query value, a separator, then a
    credential label of each family whose value is quoted and holds a space, written each way a
    label's value can start past the end of the query value."""
    head, tail = _QUERY_SECOND_VALUES
    shapes = (
        ("password", '="{} {}"'),
        ("secret", "='{} {}'"),
        ("ad_bind_password", '= "{} {}"'),
        ("api_key", ' = "{} {}"'),
        ("private_key", "'='{} {}'"),
        ("MEFOR_DB_PW", '="{} {}"'),
    )
    return [
        (label, f"retry token={_QUERY_TOKEN_VALUE}{sep}{label}{rest.format(head, tail)} for svc")
        for sep in _QUERY_STOP_SEPARATORS
        for label, rest in shapes
    ]


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_a_query_value_stops_before_a_later_credential_label(
    fmt: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #3002 closing step 2, through ``configure_logging`` as ``serve`` installs it: the
    stdout sink and the log file, the message and the exception, in both formats. No value piece
    prints, and the later label stays visible so a reader sees which credential was there."""
    cases = _query_swallow_lines()
    failures: list[str] = []
    for index, (label, line) in enumerate(cases):
        # A fresh directory per case, so the log file holds this case's record and no other.
        case_dir = tmp_path / str(index)
        case_dir.mkdir()
        for sink, out in zip(
            ("stdout", "file"),
            _write_one_record_through_every_sink(fmt, line, case_dir, capsys),
            strict=True,
        ):
            printed = [v for v in (_QUERY_TOKEN_VALUE, *_QUERY_SECOND_VALUES) if v in out]
            if printed:
                failures.append(f"{fmt} {sink}: {printed} printed from {line!r}")
            # The message and the exception each carry the label. A MEFOR_ label is the exception:
            # CredentialScrubFilter's token pass takes it after its own value is redacted, so it
            # leaves a stray quote and no label. Both values are still hidden.
            elif out.count(label) < 2 and not label.startswith("MEFOR_"):
                failures.append(f"{fmt} {sink}: the label {label} was lost: {out!r}")
    assert not failures, f"{len(failures)} failures, first: {failures[:2]}"


@pytest.mark.parametrize(
    "line",
    [
        f"token={_QUERY_TOKEN_VALUE};b;c end",
        f"token={_QUERY_TOKEN_VALUE},b,c end",
        f"token={_QUERY_TOKEN_VALUE};pass;c end",
        f"token={_QUERY_TOKEN_VALUE};password=b end",
        f"token={_QUERY_TOKEN_VALUE};password=b;c end",
        # A label with an empty or unquoted value: a base64 code's tail can read like one.
        f"token={_QUERY_TOKEN_VALUE};password= end",
        f"token={_QUERY_TOKEN_VALUE}/ab.secret= end",
        f"token={_QUERY_TOKEN_VALUE}+Pwd= end",
        f"token={_QUERY_TOKEN_VALUE}/Pwd=",
    ],
)
def test_a_query_value_with_no_label_value_outside_it_is_hidden_whole(line: str) -> None:
    """Closing step 4, and the narrowing control. A bare ";" or "," inside one value does not stop
    it. Nor does a label whose value is not quoted: inside the query value, empty, or after a
    space. The query filter hides the value whole, as before, so nothing a reader saw hidden now
    prints. A review found the empty case printing a base64 code's tail before the quote was
    required."""
    out = logging_setup._scrub_credential_query(line)
    expected = f"token={CREDENTIAL_PLACEHOLDER}" + (" end" if line.endswith(" end") else "")
    assert out == expected, out


@pytest.mark.parametrize("sep", ["_"])
def test_a_label_glued_on_by_a_label_character_still_goes_with_the_value(
    sep: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """THE RESIDUAL, TWO-SIDED. "_" is a label character, so the query value does not stop there
    and the quoted value still prints through the chain. That shape is owned by #2966's owner
    ruling and #3122, not by #3002. If this goes red because the value no longer prints, the
    residual is closed: say so on #2966 and #3122, and delete this test. The "." and "-" cases this
    test pinned too are closed by BACKLOG #4813; ``test_a_label_glued_on_by_a_dot_or_hyphen_is_hidden``
    holds them."""
    head, tail = _QUERY_SECOND_VALUES
    line = f'retry token={_QUERY_TOKEN_VALUE}{sep}password="{head} {tail}" for svc'
    out, _file = _write_one_record_through_every_sink("text", line, tmp_path, capsys)
    assert _QUERY_TOKEN_VALUE not in out
    assert f'"{head} {tail}"' in out, f"the glued residual is closed on {sep!r}: {out!r}"


@pytest.mark.parametrize("sep", [".", "-"])
def test_a_label_glued_on_by_a_dot_or_hyphen_is_hidden(
    sep: str, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """BACKLOG #4813: the query value stops at a "." or "-" a label follows, as ``secretscrub``'s
    own stop does, so neither the token value nor the quoted value prints through the chain."""
    head, tail = _QUERY_SECOND_VALUES
    line = f'retry token={_QUERY_TOKEN_VALUE}{sep}password="{head} {tail}" for svc'
    out, _file = _write_one_record_through_every_sink("text", line, tmp_path, capsys)
    assert _QUERY_TOKEN_VALUE not in out
    assert head not in out and tail not in out, out


def test_the_query_stop_words_are_secretscrubs_label_words() -> None:
    """The DRIFT GATE. ``_QUERY_STOP_WORDS`` copies ``secretscrub``'s private tuples. A word added
    there and not here would let the query value swallow that label again."""
    assert set(logging_setup._QUERY_STOP_WORDS) == {
        *secretscrub._CREDENTIAL_WORDS,
        *secretscrub._TOKEN_WORDS,
        *secretscrub._KEY_MATERIAL_WORDS,
    }
    assert secretscrub._ENV_PREFIX in logging_setup._LABEL_WITH_ITS_VALUE_OUTSIDE
    # The bounded label prefix too: widened there and not here, longer labels would be swallowed.
    assert secretscrub._LABEL_PREFIX in logging_setup._LABEL_WITH_ITS_VALUE_OUTSIDE


#: A separator then a near-miss label: six prefix segments and a word one letter short, so the
#: stop's lookahead walks its whole bounded reach at every separator and then fails.
_QUERY_COST_UNIT = ";a.b.c.d.e.f.passwor"


def _query_scrub_seconds(length: int, rounds: int) -> float:
    """The minimum time of one ``_scrub_credential_query`` call on a ``length``-character value."""
    line = "token=" + (_QUERY_COST_UNIT * (length // len(_QUERY_COST_UNIT) + 1))[:length]
    return _best_of(lambda: logging_setup._scrub_credential_query(line), rounds)


#: 8x apart, as ``_ACCESS_GROWTH_LENGTHS`` are, but half as long, so the quadratic control stays
#: affordable on a slow runner.
_QUERY_GROWTH_LENGTHS = (1024, 8192)


def _query_scrub_growth(rounds: int) -> float:
    short, long_ = _QUERY_GROWTH_LENGTHS
    return _query_scrub_seconds(long_, rounds) / _query_scrub_seconds(short, rounds)


def test_the_query_stop_keeps_the_scan_linear(monkeypatch: pytest.MonkeyPatch) -> None:
    """BACKLOG #3002: the stop runs a lookahead at every separator in a value, on attacker-
    influenceable text, on every record. Bounded the way the access-chain arm above is: the growth
    across 8x the length, against the same ``_ACCESS_MAX_GROWTH``.

    THE POSITIVE CONTROL is the tempting wrong stop: "stop before a separator if a label follows
    anywhere later in the value". Its lookahead scans to the end of the value from every separator,
    which is quadratic, and the same harness must catch it."""
    shipped = logging_setup._CREDENTIAL_QUERY_RE
    unbounded = shipped.pattern.replace("(?!", "(?![^&\\s\"']*?", 1)
    assert unbounded != shipped.pattern, "the control pattern did not change"
    quadratic = re.compile(unbounded, shipped.flags)
    with monkeypatch.context() as m:
        m.setattr(logging_setup, "_CREDENTIAL_QUERY_RE", quadratic)
        before = _query_scrub_growth(rounds=3)
    assert before > _ACCESS_MAX_GROWTH, (
        f"the quadratic control grew only {before:.1f}x, so this harness cannot fail. Fix the "
        "harness, not the bound."
    )
    growth = _query_scrub_growth(rounds=5)
    assert growth <= _ACCESS_MAX_GROWTH, (
        f"one query scrub grew {growth:.1f}x for 8x the value length, over the "
        f"{_ACCESS_MAX_GROWTH}x bound"
    )


# BACKLOG #1967: this file's serve fixtures test other gates, so they bound the two warn-only
# retention tiers that ship with no window (tests/conftest.py, bounded_warn_only_retention).
pytestmark = pytest.mark.usefixtures("bounded_warn_only_retention", "verified_log_forwarding")
