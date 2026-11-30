# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7167: the PDF-to-MDM sample helper never reads the wall clock.

``build_mdm_from_pdf`` used to fall back to ``time.time()`` when ``ingest_time`` was left out or was
``None``. A Handler on a deploying site that copied the helper without passing the ingest time would
then have stamped MSH-7, EVN-2 and TXA-4 from the clock, so an at-least-once re-run would have built
a different message (CLAUDE.md section 2). The parameter is now a required keyword, and ``None``
leaves those three fields empty instead of reading a clock.
"""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from messagefoundry.parsing.message import Message

_HELPER = Path(__file__).resolve().parents[1] / "samples" / "config" / "_pdf_mdm_transforms.py"
_PDF = b"%PDF-1.4 synthetic test document\n%%EOF\n"
_STAMPED = ("MSH-7", "EVN-2", "TXA-4")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_pdf_mdm_transforms_b7167", _HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _no_clock(module: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    # Replace the helper's own ``time`` with one whose clock reads raise, keeping the pure
    # formatters, so a clock read through that module fails the test. A read by another route,
    # such as ``datetime.now()`` or ``from time import time``, is not caught here.
    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("build_mdm_from_pdf read the clock")

    stub = SimpleNamespace(
        strftime=time.strftime,
        gmtime=lambda secs=None: refuse() if secs is None else time.gmtime(secs),
        time=refuse,
        time_ns=refuse,
        monotonic=refuse,
        localtime=refuse,
    )
    monkeypatch.setattr(module, "time", stub)


def test_ingest_time_is_a_required_keyword() -> None:
    build = _load().build_mdm_from_pdf
    with pytest.raises(TypeError):
        build(_PDF)
    with pytest.raises(TypeError):
        build(_PDF, 1_780_000_000.0)


def test_none_leaves_the_stamped_fields_empty_and_reads_no_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load()
    _no_clock(module, monkeypatch)
    mdm = module.build_mdm_from_pdf(_PDF, ingest_time=None)
    assert isinstance(mdm, Message)
    assert [mdm.field(f) for f in _STAMPED] == [None, None, None]  # an empty field reads as None
    # The rest of the message is still built: the content-addressed control id and the document.
    assert mdm.field("MSH-9") == "MDM^T02"
    control_id = mdm.field("MSH-10")
    assert control_id is not None and len(control_id) == 16
    assert mdm.field("OBX-2") == "ED"
    assert mdm.encode() == module.build_mdm_from_pdf(_PDF, ingest_time=None).encode()


def test_a_given_ingest_time_stamps_every_field_and_is_pure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load()
    _no_clock(module, monkeypatch)
    first = module.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0)
    assert [first.field(f) for f in _STAMPED] == ["20260528202640"] * 3
    again = module.build_mdm_from_pdf(_PDF, ingest_time=1_780_000_000.0)
    assert again.encode() == first.encode()
