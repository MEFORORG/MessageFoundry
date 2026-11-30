# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7167: the sample ``build_mdm_from_pdf`` helper must never read the wall clock.

It used to default ``ingest_time`` to ``None`` and fall back to ``time.time()``, so a Handler on a
deploying site that copied or imported it without passing ``ingest_time`` would have stamped MSH-7,
EVN-2 and TXA-4 from a live clock, and an at-least-once re-run would have re-derived a different
message (CLAUDE.md section 2: transforms must be pure). ``ingest_time`` is now a required keyword, and
a ``None`` (no run active) is refused rather than replaced by the clock. Synthetic bytes only.
"""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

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
    def no_clock() -> float:
        raise AssertionError("build_mdm_from_pdf read the wall clock")

    fake = SimpleNamespace(strftime=time.strftime, gmtime=time.gmtime, time=no_clock)
    monkeypatch.setattr(module, "time", fake)


def test_ingest_time_is_a_required_keyword() -> None:
    build: Any = _helper().build_mdm_from_pdf
    with pytest.raises(TypeError):
        build(_PDF)


def test_a_missing_ingest_time_is_refused_not_read_from_the_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    helper = _helper()
    _without_clock(monkeypatch, helper)
    with pytest.raises(ValueError, match="ingest_time"):
        helper.build_mdm_from_pdf(_PDF, ingest_time=None)


def test_ingest_time_stamps_the_message(monkeypatch: pytest.MonkeyPatch) -> None:
    # A positive control: the pre-fix helper passed this too. It pins that the timestamp comes from
    # ingest_time, and that a rebuild from the same inputs is identical.
    helper = _helper()
    _without_clock(monkeypatch, helper)
    first = helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0).encode()
    assert helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0).encode() == first
    assert "|20260528" in first.split("\r", 1)[0]
