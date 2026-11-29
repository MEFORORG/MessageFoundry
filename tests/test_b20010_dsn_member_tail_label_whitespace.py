# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5386's DSN readings (batch 20010) must not print what ``origin/main`` hid where a C0
control or a whitespace other than a space or a tab sits in a DSN password run, through public
entry points only.

Synthetic values only. This file imports no private name, so it collects and runs on every commit
of the change. The three lines of the Lander's second hold on engine PR 3397, the first three
tests, fail on ``00c2eb227fe``, the head it held, and so does the last ``_TEE_FIELDS`` line; the
expected values were read from ``origin/main`` (``f5ceefae45b``), whose modules give them. The
lines hold a control or such a whitespace:

* before a label's "=", where the member-tail mask took the label word as a password word and
  masked it, so the pass after it that reads that label found none, and the value printed;
* inside a member key the password span crossed, where the member-tail pass masked a tail the
  plain reading of an audit tee field and its every-control-as-a-space reading then agreed on, so
  the tee's fail-closed fallback, which ``origin/main`` took, did not fire, and the field shipped a
  password ``Login Password:`` labels;
* in a field the tee withheld where ``origin/main`` did not, or the reverse (``_TEE_FIELDS``).

The member-tail pass is gone since (the Lander's hold on engine PR 3397 at ``d7765f8eed1``), so
these lines read as on ``origin/main``; the docstring of
``secretscrub.dsn_readings_as_before_batch_20010`` says why the tee still reads the widened pass
as before the batch.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator

import pytest

from messagefoundry.logging_setup import scrub_log_text, sink_readings
from messagefoundry.secretscrub import scrub_credentials
from messagefoundry.store.audit_tee import emit_audit_tee
from messagefoundry.support.redact import redact_log_line

_LABEL_AFTER_A_VERTICAL_TAB = (
    "jdbc:sqlserver://db.invalid:1433;sslpassword=P@accessToken\x0b=Kv9Sec failed"
)
_LABEL_AFTER_A_SEPARATOR_CONTROL = "x redis://db.invalid:x;Pwd2=P@myPassphrase\x1c='b'Kv9';Server=h"
_CONTROL_INSIDE_A_CROSSED_KEY = (
    "Login Password: Ab9x http://db.invalid:;Pass\x1bword_old=;Pwd2=Kv8@Sec_77;UID=u;"
)


def test_a_label_after_a_vertical_tab_keeps_its_value_hidden_on_redact_log_line() -> None:
    # support.redact.redact_log_record still prints Kv9Sec on this line, as origin/main does.
    assert redact_log_line(_LABEL_AFTER_A_VERTICAL_TAB) == (
        "jdbc:sqlserver://db.invalid:[REDACTED]@accessToken=[REDACTED] failed"
    )


@pytest.mark.parametrize(
    "reading",
    [
        pytest.param(lambda s: scrub_credentials(scrub_credentials(s)), id="scrub twice"),
        pytest.param(lambda s: redact_log_line(scrub_log_text(s)), id="chain then bundle"),
        pytest.param(lambda s: sink_readings(s)[1], id="second handler"),
        pytest.param(lambda s: sink_readings(s)[2], id="third handler"),
    ],
)
def test_a_label_after_a_separator_control_keeps_its_value_hidden(reading) -> None:
    # The first handler prints Kv9 on origin/main too: its camelCase label pass ends the quoted
    # value at the first quote. Every reading after it hides it there.
    assert "Kv9" not in reading(_LABEL_AFTER_A_SEPARATOR_CONTROL)


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@pytest.fixture
def audit_lines() -> Iterator[list[str]]:
    handler = _Capture()
    logger = logging.getLogger("messagefoundry.audit")
    logger.addHandler(handler)
    try:
        yield handler.messages
    finally:
        logger.removeHandler(handler)


def test_a_control_inside_a_crossed_member_key_still_withholds_the_tee_field(
    audit_lines: list[str],
) -> None:
    emit_audit_tee(
        action="auth.login",
        actor=_CONTROL_INSIDE_A_CROSSED_KEY,
        channel_id=None,
        detail=None,
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="a" * 64,
    )
    (line,) = audit_lines
    assert json.loads(line)["actor"] == "[redacted]"


#: Audit tee fields where a DSN reading batch 20010 added read one of the tee's readings of the
#: field (written, controls as spaces, controls removed, JSON-escaped) and not another, so the
#: field was withheld where ``origin/main`` did not withhold it, or kept where it did; with the
#: ``PID|`` run hiding words of the other fields in the line from before the field scrub, the tee
#: then shipped that line, and the sinks printed the password after it (code review). The last
#: fails on ``00c2eb227fe`` too; the others failed on a first draft of the repair.
_TEE_FIELDS = (
    (
        "jdbc:sqlserver://db.invalid:1433;sslpassword=P@name\x0b x\x0bpassword: Kv9Sec7"
        " PID|1||12345678 failed",
        "Kv9Sec7",
    ),
    (
        "x postgres://a@b@srv:Kv9\x07Zq@db.invalid x\x0bpassword: Kv5Sec7 PID|1||12345678 failed",
        "Kv5Sec7",
    ),
    (
        "x postgres://ops@srv:@Kv9\x07Zq@db.invalid x\x0bpassword: Kv5Sec7 PID|1||12345678 failed",
        "Kv5Sec7",
    ),
    (
        "jdbc:sqlserver://db.invalid:1433;sslpassword=P@ss\x07Sec9; x\x0bpassword: Kv5Sec7"
        " PID|1||12345678 failed",
        "Kv5Sec7",
    ),
)


@pytest.mark.parametrize(("actor", "secret"), _TEE_FIELDS)
def test_the_tee_line_hides_what_origin_main_hid_on_every_sink(
    actor: str, secret: str, audit_lines: list[str]
) -> None:
    emit_audit_tee(
        action="auth.login",
        actor=actor,
        channel_id=None,
        detail=None,
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="a" * 64,
    )
    (line,) = audit_lines
    for reading in sink_readings(line):
        assert secret not in reading


#: The tee actors ``secretscrub.dsn_readings_as_before_batch_20010``'s docstring cites, each id
#: naming the reading that ships ``Kv5Sec7`` without the switch. The first is the one the
#: Lander's hold on engine PR 3397 names; code review found the second.
_TEE_ACTORS_THE_SWITCH_HIDES = (
    pytest.param(
        "x postgres://ops@srv:@Kv9\x0cZq@db.invalid x\x1cpassword: Kv5Sec7 PID|1||12345678 failed",
        id="host_lead",
    ),
    pytest.param(
        "x postgres://a@b@srv:Kv9\x0cZq@db.invalid x\x07password: Kv5Sec7 PID|1||12345678 failed",
        id="more_at",
    ),
)


@pytest.mark.parametrize("actor", _TEE_ACTORS_THE_SWITCH_HIDES)
def test_the_tee_keeps_hidden_what_the_switch_keeps_hidden(
    actor: str, audit_lines: list[str]
) -> None:
    emit_audit_tee(
        action="auth.login",
        actor=actor,
        channel_id=None,
        detail=None,
        ts=1.0,
        row_id=1,
        seq=1,
        row_hash="a" * 64,
    )
    (line,) = audit_lines
    assert "Kv5Sec7" not in line
    for reading in sink_readings(line):
        assert "Kv5Sec7" not in reading
