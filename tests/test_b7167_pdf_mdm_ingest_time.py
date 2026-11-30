# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7167: the sample ``build_mdm_from_pdf`` helper must never read the wall clock.

It used to default ``ingest_time`` to ``None`` and fall back to ``time.time()``, so a Handler on a
deploying site that copied or imported it without passing ``ingest_time`` would have stamped MSH-7,
EVN-2 and TXA-4 from a live clock, and an at-least-once re-run would have re-derived a different
message (CLAUDE.md section 2: transforms must be pure). ``ingest_time`` is now a required keyword, and
a ``None`` leaves the timestamp fields empty rather than reading the clock or raising. A Handler sees
``None`` outside a run, and, before the store fix that came with this row, inside one on a SQL Server
store with ``claim_mode = "per_lane"`` and ``fifo_claim_batch`` above 1, whose batched claim did not
project ``created_at`` (``tests/test_b7167_sqlserver_batch_created_at.py`` pins the fix). Raising would
make every PDF a transform ERROR wherever ``None`` reaches it, where origin/main stamped it from the
clock. The empty fields are not free: a receiver that enforces MSH-7 or EVN-2 would refuse the message.
Synthetic bytes only.
"""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, NoReturn

import pytest

_HELPER = Path(__file__).resolve().parents[1] / "samples" / "config" / "_pdf_mdm_transforms.py"
_PDF = b"%PDF-1.4\n% synthetic test document\n%%EOF\n"


def _helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_b7167_pdf_mdm_transforms", _HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _without_clock(monkeypatch: pytest.MonkeyPatch, module: ModuleType) -> None:
    # Replace only the helper's own `time` binding, so no other code in the worker loses the clock.
    # gmtime() and gmtime(None) read the clock in C, as does a one-argument strftime, so those refuse too.
    def no_clock() -> NoReturn:
        raise AssertionError("build_mdm_from_pdf read the wall clock")

    def gmtime(secs: float | None = None) -> time.struct_time:
        if secs is None:
            no_clock()
        return time.gmtime(secs)

    def strftime(fmt: str, t: time.struct_time | None = None) -> str:
        if t is None:
            no_clock()
        return time.strftime(fmt, t)

    fake = SimpleNamespace(strftime=strftime, gmtime=gmtime, time=no_clock)
    monkeypatch.setattr(module, "time", fake)


def test_ingest_time_is_a_required_keyword() -> None:
    build: Any = _helper().build_mdm_from_pdf
    with pytest.raises(TypeError, match="ingest_time"):
        build(_PDF)


def test_a_none_ingest_time_leaves_the_timestamps_empty_without_the_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = _helper()
    _without_clock(monkeypatch, helper)
    mdm = helper.build_mdm_from_pdf(_PDF, ingest_time=None)
    for field in ("MSH-7", "EVN-2", "TXA-4"):
        assert not mdm.field(field), field
    # Still a whole message, and re-run-stable: a rebuild from the same inputs is byte-identical.
    # Positive controls: an absent segment would also read as an empty field.
    assert mdm.field("MSH-9") == "MDM^T02"
    assert mdm.field("EVN-1") == "T02"
    assert mdm.field("TXA-3") == "AP^application/pdf"
    assert helper.build_mdm_from_pdf(_PDF, ingest_time=None).encode() == mdm.encode()


def test_ingest_time_stamps_the_message(monkeypatch: pytest.MonkeyPatch) -> None:
    # A positive control: the pre-fix helper passed this too. It pins that the timestamp comes from
    # ingest_time, and that a rebuild from the same inputs is identical.
    helper = _helper()
    _without_clock(monkeypatch, helper)
    first = helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0).encode()
    assert helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0).encode() == first
    assert "|20260528" in first.split("\r", 1)[0]
