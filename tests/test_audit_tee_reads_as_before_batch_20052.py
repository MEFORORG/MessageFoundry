# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The audit tee ships, for each record here, the line the code at ``fc6df4db774`` shipped.
Below, "main" names that code.

Batch 20052 widened what the secret scrub reads (BACKLOG #3038 step 5, #6131, #6297). The tee's
field scrub and line choice compare readings of a field and hide it whole where they disagree, and
the new readings made some of them agree, so the tee shipped scrubbed fields main hid whole, with
words main hid on every sink (Lander hold on PR 3543). The tee now makes those choices under
``secretscrub.readings_as_before_batch_20052``. Each line below is what main's ``emit_audit_tee``
handed the audit logger for the record, measured by loading main's package; the handlers then run
this branch's chain over it. Without a fault, ``path-escaped-quote``, ``secret-after-segment``
and ``digest-text-after`` shipped another line at ``749c8a43af3``, each showing a value main hid.
Every value is synthetic.
"""

from __future__ import annotations

import pytest

from messagefoundry.store import audit_tee

_DIGEST = 'Authorization: Digest username="u", response="Rq7Kp2", nonce="Nz8Wd3"'
_ESCAPED = 'pwd="Ab3\\"Cd4";' + _DIGEST

#: Each record's text fields; the rest are ``actor="alice"``, ``detail="ok"`` and two ``None``.
#: The first is the hold's shape: a Windows path, a C0 control, ``password=<value>`` and an HL7
#: segment token.
_CASES: dict[str, dict[str, str]] = {
    "named-shape": {"actor": "C:\\Users\\Jq4Wn8\\x\x01password=Hv5Tz2 NK1|1|DOE^JANE"},
    "path-escaped-quote": {
        "actor": 'pwd="Mk3Pz7\\"Lw2Rt6"\'C:\\Users\\Bd8Yx3\\AppData\\Fz6Kc1.txt\x0b'
    },
    "secret-after-segment": {"actor": 'secret\\\x01"=Gt5Vb9"NK1|1|DOE^JANE\\secret: Wc4Hn7;'},
    "digest-control-last": {"actor": _ESCAPED + "\x01"},
    "digest-control-first": {"detail": "\x01" + _ESCAPED},
    "digest-text-after": {"actor": "\x01" + _ESCAPED + ", trailing Yp3Ds8"},
    # Guards the switch on _tee_line: without it, this one alone ships the actor hidden whole.
    "line-choice": {"actor": "session=\"token\"=b'v w'Server=h;\x00"},
}

#: ``(fault, case)`` to main's line. The fault names the tee global that raises: none, the field
#: scrub's text pass, or the word check the field scrub and the line choice both use.
# fmt: off
_MAIN_LINES: dict[tuple[str, str], str] = {
    ('none', 'named-shape'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "C:\\\\Users\\\\Jq4Wn8\\\\x\\u0001password=<redacted> NK1|[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('none', 'path-escaped-quote'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('none', 'secret-after-segment'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "secret\\\\\\u0001\\"=Gt5Vb9\\"NK1|[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('none', 'digest-control-last'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('none', 'digest-control-first'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "alice", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "[redacted]"}',
    ('none', 'digest-text-after'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'named-shape'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "C:\\\\Users\\\\Jq4Wn8\\\\x\\u0001password=Hv5Tz2 NK1|1|DOE^JANE", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'path-escaped-quote'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'secret-after-segment'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "secret\\\\\\u0001\\"=Gt5Vb9\\"NK1|1|DOE^JANE\\\\secret: Wc4Hn7;", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'digest-control-last'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'digest-control-first'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "alice", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "[redacted]"}',
    ('scrub_log_text', 'digest-text-after'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'named-shape'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "C:\\\\Users\\\\Jq4Wn8\\\\x\\u0001password=Hv5Tz2 NK1|1|DOE^JANE", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'path-escaped-quote'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "pwd=\\"Mk3Pz7\\\\\\"Lw2Rt6\\"\'C:\\\\Users\\\\Bd8Yx3\\\\AppData\\\\Fz6Kc1.txt\\u000b", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'secret-after-segment'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "secret\\\\\\u0001\\"=Gt5Vb9\\"NK1|1|DOE^JANE\\\\secret: Wc4Hn7;", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'digest-control-last'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "pwd=\\"Ab3\\\\\\"Cd4\\";Authorization: Digest username=\\"u\\", response=\\"Rq7Kp2\\", nonce=\\"Nz8Wd3\\"\\u0001", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'digest-control-first'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "alice", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "\\u0001pwd=\\"Ab3\\\\\\"Cd4\\";Authorization: Digest username=\\"u\\", response=\\"Rq7Kp2\\", nonce=\\"Nz8Wd3\\""}',
    ('_shows_no_more', 'digest-text-after'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "\\u0001pwd=\\"Ab3\\\\\\"Cd4\\";Authorization: Digest username=\\"u\\", response=\\"Rq7Kp2\\", nonce=\\"Nz8Wd3\\", trailing Yp3Ds8", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('none', 'line-choice'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "session=<redacted>\\"=b\'v w\'Server=h;\\u0000", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('scrub_log_text', 'line-choice'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "[redacted]", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
    ('_shows_no_more', 'line-choice'): '{"event": "audit", "ts": 1.0, "action": "auth.login_failed", "actor": "session=\\"token\\"=b\'v w\'Server=h;\\u0000", "channel_id": null, "client": null, "row_id": 1, "seq": 1, "row_hash": "0000000000000000000000000000000000000000000000000000000000000000", "detail": "ok"}',
}
# fmt: on


class _Injected(RuntimeError):
    pass


def _raise(*_args: object, **_kwargs: object) -> str:
    raise _Injected("injected")


@pytest.mark.parametrize(("fault", "case"), list(_MAIN_LINES))
def test_the_tee_ships_the_line_main_shipped(
    fault: str, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines: list[str] = []

    class _Capture:
        def info(self, line: str) -> None:
            lines.append(line)

    monkeypatch.setattr(audit_tee, "audit_logger", _Capture())
    monkeypatch.setattr(audit_tee, "ensure_logger_sink", lambda _logger: None)
    # A fault sets the once-per-process warning flags; restore them for the tests after this one.
    monkeypatch.setattr(audit_tee, "_FIELD_SCRUB_FAULT_LOGGED", audit_tee._FIELD_SCRUB_FAULT_LOGGED)
    monkeypatch.setattr(audit_tee, "_LINE_SCRUB_FAULT_LOGGED", audit_tee._LINE_SCRUB_FAULT_LOGGED)
    monkeypatch.setattr(
        audit_tee, "_OLD_LINE_REASONS_LOGGED", set(audit_tee._OLD_LINE_REASONS_LOGGED)
    )
    if fault != "none":
        monkeypatch.setattr(audit_tee, fault, _raise)
    record: dict[str, str | None] = {
        "actor": "alice",
        "detail": "ok",
        "client": None,
        "channel_id": None,
        **_CASES[case],
    }
    audit_tee.emit_audit_tee(
        action="auth.login_failed", ts=1.0, row_id=1, seq=1, row_hash="0" * 64, **record
    )
    assert lines == [_MAIN_LINES[fault, case]]
