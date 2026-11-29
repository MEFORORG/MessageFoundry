# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A JSON line whose JDBC member tail holds a JSON escape must still parse after every redaction
pass that read it on ``origin/main``, through public entry points only (BACKLOG #5386, batch
20010).

Synthetic values only. This file imports no private name, so it collects and runs on every commit
of the change. At ``cdf126d7e4e`` the member-tail pass's run took a backslash, so its mask
rewrote the escape's letters: ``\\t`` became ``\\x`` and ``\\u000b`` became ``\\x000x``, which is
not JSON (the Lander's hold on engine PR 3397 at that head, and finding 4 of code review round
e96f93a2d0, which found ``\\u0007`` broken the same way, as ``\\x0000``). The reviewer's own line
is not in the hold or the PR, so these lines are built from the escapes those name, and a newline
and a non-ASCII letter, each inside a member tail. The parse test fails on ``cdf126d7e4e`` for
every line and passes on ``origin/main``; the carriage test fails on the hold's candidate, a
tail that ends at any
backslash with no refusal of an escaped separator after it, and passes on both heads. The tee
cases put the same text, and that line, in an audit tee field; they pass on both heads, so they
guard that the tee line still parses on every modelled sink rather than reproduce the defect.
The mixed-case carriage tests pass on ``origin/main``, and all but the raw "/" and "+" cases, which
are controls, fail on ``d7765f8eed1``. The member-tail pass is gone since (the Lander's hold on
engine PR 3397 at ``d7765f8eed1``), so a member tail reads as on ``origin/main``, and the tail
test pins as printed the tail before the escape, which a mask hid at ``d7765f8eed1``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator

import pytest

from messagefoundry.logging_setup import AUDIT_LOGGER_NAME, scrub_log_text, sink_readings
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.store.audit_tee import emit_audit_tee
from messagefoundry.support.redact import redact_log_line

_DSN = "jdbc:sqlserver://db.invalid:1433;user=svc;sslpassword=P@ss"

#: Member tails holding a tab, a vertical tab, a BEL, a newline and a non-ASCII letter, which
#: ``json.dumps`` writes as ``\t``, ``\u000b``, ``\u0007``, ``\n`` and, with ``ensure_ascii``,
#: ``\u00e9``.
_TEXTS = (
    pytest.param(_DSN + "\tSec9;", False, id="tab"),
    pytest.param(_DSN + "\x0bSec9;", False, id="vertical tab"),
    pytest.param(_DSN + "\x07Sec9;", False, id="bel"),
    pytest.param(_DSN + "\nSec9;", False, id="newline"),
    pytest.param(_DSN + "\xe9Sec9;", True, id="non-ascii"),
)


def _line(text: str, ascii_only: bool) -> str:
    return json.dumps({"event": "x", "msg": text, "seq": 1}, ensure_ascii=ascii_only)


def _parses(text: str) -> bool:
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _readings(line: str) -> dict[str, str]:
    first, second, third = sink_readings(line)
    once = scrub_credentials(line)
    return {
        "scrub_credentials": once,
        "scrub twice": scrub_credentials(once),
        "first handler": first,
        "second handler": second,
        "third handler": third,
        "support bundle": redact_log_line(line),
        "chain then bundle": redact_log_line(scrub_log_text(line)),
    }


@pytest.mark.parametrize(("text", "ascii_only"), _TEXTS)
def test_a_json_line_with_an_escape_in_a_member_tail_still_parses(
    text: str, ascii_only: bool
) -> None:
    line = _line(text, ascii_only)
    assert _parses(line)
    readings = _readings(line)
    assert len(readings) >= 7
    unparsed = {name: out for name, out in readings.items() if not _parses(out)}
    assert not unparsed


@pytest.mark.parametrize(("text", "ascii_only"), _TEXTS)
def test_known_residual_the_tail_before_the_escape_prints(text: str, ascii_only: bool) -> None:
    # Pinned as printed, as on ``origin/main``: no pass reads a JDBC no-user member tail.
    readings = _readings(_line(text, ascii_only))
    assert all("@ss\\" in out for out in readings.values()), readings


#: A binary carriage marker after a member tail, its colons JSON-escaped with the backslash single
#: or doubled. The carriage pass reads ``mfb64\u003Av1\u003A`` as a marker, so a member-tail
#: pass whose tail ended at the backslash masked ``mfb64`` and the pass found no marker, and the
#: body printed on every handler where ``origin/main`` hid it (code review round dd16d69266, of
#: the hold's candidate).
#: The doubled spelling in a JSON line, four backslashes, prints its body on ``origin/main`` too,
#: so it is not here.
_CARRIAGE_BODY = "QUJDREVGR0hJ"
_ESCAPED_MARKER = _DSN[:-2] + "mfb64\\u003Av1\\u003A" + _CARRIAGE_BODY + ";"
_DOUBLED_MARKER = _DSN[:-2] + "mfb64\\\\u003av1\\\\u003a" + _CARRIAGE_BODY + ";"


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(_ESCAPED_MARKER, id="escaped"),
        pytest.param(_DOUBLED_MARKER, id="doubled"),
        pytest.param(_line(_ESCAPED_MARKER, False), id="escaped in a json line"),
    ],
)
def test_a_carriage_marker_after_a_member_tail_keeps_its_body_hidden(line: str) -> None:
    first, second, third = sink_readings(line)
    shown = {
        "first handler": first,
        "second handler": second,
        "third handler": third,
        "chain then bundle": redact_log_line(scrub_log_text(line)),
    }
    assert not {name: out for name, out in shown.items() if _CARRIAGE_BODY in out}


#: A carriage marker not all in lower case, then an escaped or raw "/" or "+" inside its body. The
#: carriage pass reads the marker in any case and the escape as part of the body, so
#: ``origin/main`` hides the whole body. At ``d7765f8eed1`` the member-tail pass's run ended at the
#: backslash and its mask, which kept only a lower case marker, wrote ``V1`` as ``x0``, so the
#: carriage pass found no marker and the body after the escape printed on every handler (the
#: Lander's hold on engine PR 3397 at that head). A raw "/" or "+" is a control: it printed no
#: body there either. The doubled ``\\/`` in a JSON line, four
#: backslashes, prints its body on ``origin/main`` too, so only its plain form is here.
_MIXED_CASE_MARKERS = ("MFB64:V1:", "Mfb64:v1:", "mfb64:V1:", "mFb64:V1:")
_BODY_AFTER_ESCAPE = "R0hJSktMTU5PUFFSU1RVVldYWVo"
_MIXED_CASE_ESCAPES = ("\\/", "\\\\/", "\\u002F", "\\u002f", "\\u002B", "\\u002b", "/", "+")


def _mixed_case_lines() -> list[object]:
    params: list[object] = []
    for marker in _MIXED_CASE_MARKERS:
        for escape in _MIXED_CASE_ESCAPES:
            text = f"{_DSN[:-2]}{marker}QUJDREVG{escape}{_BODY_AFTER_ESCAPE};"
            params.append(pytest.param(text, id=f"{marker}{escape}"))
            if escape != "\\\\/":
                line = _line(text, False)
                params.append(pytest.param(line, id=f"{marker}{escape} in a json line"))
    return params


@pytest.mark.parametrize("line", _mixed_case_lines())
def test_a_mixed_case_carriage_marker_before_an_escape_keeps_its_body_hidden(line: str) -> None:
    first, second, third = sink_readings(line)
    shown = {
        "first handler": first,
        "second handler": second,
        "third handler": third,
        "chain then bundle": redact_log_line(scrub_log_text(line)),
    }
    assert not {name: out for name, out in shown.items() if _BODY_AFTER_ESCAPE in out}
    if _parses(line):
        assert all(_parses(out) for out in shown.values()), shown


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@pytest.fixture
def audit_lines() -> Iterator[list[str]]:
    handler = _Capture()
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.addHandler(handler)
    try:
        yield handler.messages
    finally:
        logger.removeHandler(handler)


@pytest.mark.parametrize(("text", "ascii_only"), _TEXTS)
@pytest.mark.parametrize("as_line", [False, True], ids=("text", "json line"))
def test_the_same_text_as_a_tee_actor_parses_on_every_sink(
    text: str, ascii_only: bool, as_line: bool, audit_lines: list[str]
) -> None:
    emit_audit_tee(
        action="auth.login",
        actor=_line(text, ascii_only) if as_line else text,
        channel_id=None,
        detail=None,
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="a" * 64,
    )
    (line,) = audit_lines
    assert all(_parses(reading) for reading in sink_readings(line))


@pytest.mark.parametrize("marker", _MIXED_CASE_MARKERS)
@pytest.mark.parametrize("escape", ("\\/", "\\u002F", "\\u002b"))
def test_a_mixed_case_carriage_marker_in_a_tee_actor_keeps_its_body_hidden(
    marker: str, escape: str, audit_lines: list[str]
) -> None:
    emit_audit_tee(
        action="auth.login",
        actor=f"{_DSN[:-2]}{marker}QUJDREVG{escape}{_BODY_AFTER_ESCAPE};",
        channel_id=None,
        detail=None,
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="a" * 64,
    )
    (line,) = audit_lines
    readings = sink_readings(line)
    assert not [reading for reading in readings if _BODY_AFTER_ESCAPE in reading], readings
    assert all(_parses(reading) for reading in readings)
