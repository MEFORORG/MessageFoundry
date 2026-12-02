# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The results_relay template's PID-3 collapse must survive an empty first repetition.

``msg.repetitions("PID-3")`` gives ``None`` for an empty repetition. With no MR identifier the
template fell back to ``identifiers[0]``, so ``PID|1||~123^^^X^PI`` passed ``None`` to
``msg.set("PID-3", ...)`` and the message failed with ``TypeError``. Only a repetition with an ID
number (PID-3.1) is now chosen, MR first, and a repeating PID-3 with none is refused (ERROR path).
"""

from __future__ import annotations

import functools
from pathlib import Path

import pytest

from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.pipeline.dryrun import DryRunResult, dry_run

RESULTS_RELAY = Path(__file__).resolve().parents[1] / "samples" / "results_relay"
_REST = "OBR|1|ORD1\rOBX|1|NM|GLU^Glucose^L||95||||||F"


@functools.cache
def _registry() -> Registry:
    return load_config(RESULTS_RELAY)


def _relay(pid3: str) -> DryRunResult:
    raw = (
        "MSH|^~\\&|LABCO|LAB|EHR|HOSP|20260613130000||ORU^R01|MSG9|P|2.5.1\r"
        f"PID|1||{pid3}||DOE^JANE\r{_REST}"
    )
    return dry_run(_registry(), raw)


@pytest.mark.parametrize(
    ("pid3", "expected"),
    [
        pytest.param("~123^^^X^PI", "123^^^X^PI", id="empty-first"),
        pytest.param("~~123^^^X^PI~456^^^X^PI", "123^^^X^PI", id="two-empty-first"),
        pytest.param("~123^^^X^PI~789^^^H^MR", "789^^^H^MR", id="mr-after-empty"),
        pytest.param("^^^^~123^^^X^PI", "123^^^X^PI", id="placeholder-first"),
        pytest.param("^^^H^MR~123^^^X^PI", "123^^^X^PI", id="mr-without-id"),
        pytest.param("123^^^X^PI~456^^^Y^PI", "123^^^X^PI", id="no-mr-keeps-first"),
    ],
)
def test_pid3_collapses_past_empty_repetitions(pid3: str, expected: str) -> None:
    result = _relay(pid3)
    assert result.error is None
    assert [d.to for d in result.deliveries] == ["OB_EHR_ORU", "FILE-OUT_LABCO_ORU"]
    payload = result.deliveries[0].payload
    assert isinstance(payload, str)
    pid = next(line for line in payload.split("\r") if line.startswith("PID|"))
    assert pid == f"PID|1||{expected}||DOE^JANE"


@pytest.mark.parametrize("pid3", ["~", "~~", "^^^^~^^^H^MR"], ids=["one", "two", "placeholders"])
def test_a_pid3_with_no_id_number_is_refused(pid3: str) -> None:
    result = _relay(pid3)
    assert result.deliveries == []
    assert result.error is not None and "PID-3" in result.error
