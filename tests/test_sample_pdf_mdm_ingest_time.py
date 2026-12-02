# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The PDF -> MDM sample helper must never read the wall clock.

``build_mdm_from_pdf`` used to fall back to ``time.time()`` when called without ``ingest_time``. A
Handler that copied or imported it that way stamped MSH-7, EVN-2 and TXA-4 with the time of each
pass, so an at-least-once re-run produced a different message (CLAUDE.md section 2: transforms must
be pure). The timestamp now comes only from the engine's re-run-stable ingest time.
"""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

_HELPER = Path(__file__).resolve().parents[1] / "samples" / "config" / "_pdf_mdm_transforms.py"
_PDF = b"%PDF-1.4 synthetic test document"


def _helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_pdf_mdm_transforms_under_test", _HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_missing_ingest_time_is_refused_not_replaced_by_the_wall_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_clock() -> float:
        raise AssertionError("the helper read the wall clock")

    helper = _helper()
    # Patch only the helper's own view of the time module, so no other thread loses its clock.
    clockless = SimpleNamespace(strftime=time.strftime, gmtime=time.gmtime, time=no_clock)
    monkeypatch.setattr(helper, "time", clockless)
    with pytest.raises(ValueError, match="no ingest time"):
        helper.build_mdm_from_pdf(_PDF, ingest_time=None)


def test_the_same_inputs_rebuild_the_same_message() -> None:
    helper = _helper()
    first = helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0)
    second = helper.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0)
    assert first.encode() == second.encode()
    assert first["MSH-7"] == first["EVN-2"] == first["TXA-4"] == "20260528202640"
