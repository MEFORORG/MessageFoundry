# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""docs/SECURITY.md states the off-box audit tee's real guarantee (vault BACKLOG #5234).

It said every audit row ``serve`` or ``supervise`` commits ships off-box. A write that raises after
its commit tees nothing, and a tee line that fails to log is caught, so the record now says the tee
is best-effort and names those cases. This pins the two code facts the sentence rests on, so a
change that makes either untrue fails here and sends its author to the record.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from messagefoundry.store import audit_tee, store

_SECURITY = Path(__file__).resolve().parents[1] / "docs" / "SECURITY.md"


def _text() -> str:
    return re.sub(r"\s+", " ", _SECURITY.read_text(encoding="utf-8"))


def test_the_record_no_longer_says_every_committed_row_ships() -> None:
    text = _text()
    assert "every audit row `serve` or `supervise` commits ships" not in text
    assert "tee writes every audit row" not in text
    assert "**The tee is best-effort: not every committed audit row reaches it" in text
    for name in ("`record_audit`", "`AuditedWrite`", "`emit_audit_tee`"):
        assert name in text, name


def test_an_audited_write_that_raises_tees_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first case the record names: a write whose exception comes after its commit."""
    teed: list[int] = []
    monkeypatch.setattr(store, "tee_audits", lambda audits, rows, ts: teed.append(len(rows)))

    async def _run(fail: bool) -> None:
        async with store.AuditedWrite(now=0.0) as audited:
            audited.add([], [])
            if fail:
                raise asyncio.CancelledError

    asyncio.run(_run(fail=False))
    assert teed == [0]  # control: a clean exit tees
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(_run(fail=True))
    assert teed == [0]


def test_a_tee_line_that_fails_to_log_is_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The second case: the line's failure is caught, so nothing raises and nothing ships."""

    tried: list[object] = []

    class _BrokenLogger:
        """Stands in for the module's audit logger, so no Logger instance is patched."""

        def info(self, msg: object, *_a: object, **_k: object) -> None:
            tried.append(msg)
            raise OSError("a sink that fails")

    monkeypatch.setattr(audit_tee, "audit_logger", _BrokenLogger())
    monkeypatch.setattr(audit_tee, "ensure_logger_sink", lambda _logger: None)
    monkeypatch.setattr(audit_tee, "_TEE_FAILURE_LOGGED", True)  # keep the once-per-process line
    audit_tee.emit_audit_tee(
        action="synthetic.action",
        actor="system",
        channel_id=None,
        detail=None,
        ts=0.0,
        row_id=1,
        seq=1,
        row_hash="0" * 64,
    )
    assert len(tried) == 1  # the line was tried, failed, and the failure did not escape
