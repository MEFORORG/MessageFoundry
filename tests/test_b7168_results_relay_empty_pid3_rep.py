# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7168: the results_relay template must survive an empty first PID-3 repetition.

``Message.repetitions`` returns ``None`` for an empty repetition. With no MR identifier in PID-3 the
template fell back to ``identifiers[0]``, so a PID-3 that opens with ``~`` would have handed ``None``
to ``msg.set("PID-3", ...)`` and failed the message with a TypeError on a deploying site that copied
the template. It now falls back to the first repetition that carries an ID (PID-3.1). Synthetic HL7
only.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.dryrun import dry_run
from messagefoundry.store.store import MessageStatus

RESULTS_RELAY = Path(__file__).resolve().parents[1] / "samples" / "results_relay"


@pytest.fixture(scope="module")
def registry() -> Registry:
    return load_config(RESULTS_RELAY)


def _relayed_pid3(registry: Registry, pid3: str) -> str | None:
    raw = (
        "MSH|^~\\&|LABCO|LAB|EHR|HOSP|20260613130000||ORU^R01|MSG7168|P|2.5.1\r"
        f"PID|1||{pid3}||DOE^JANE\r"
        "OBR|1|ORD1\r"
        "OBX|1|NM|GLU^Glucose^L||95||||||F"
    )
    result = dry_run(registry, raw)
    assert result.disposition is not MessageStatus.ERROR, result.error
    payload = result.deliveries[0].payload
    assert isinstance(payload, str)
    return Message.parse(payload).field("PID-3")


@pytest.mark.parametrize(
    ("pid3", "expected"),
    [
        ("~SYNTH1^^^FAC^PI~SYNTH2^^^FAC^SS", "SYNTH1^^^FAC^PI"),
        ("^~SYNTH2^^^FAC^SS", "SYNTH2^^^FAC^SS"),
        ("^^^FAC^PI~SYNTH3^^^FAC^SS", "SYNTH3^^^FAC^SS"),
    ],
    ids=["empty-first", "separator-only-first", "no-id-first"],
)
def test_without_mr_the_first_repetition_with_an_id_is_kept(
    registry: Registry, pid3: str, expected: str
) -> None:
    assert _relayed_pid3(registry, pid3) == expected


def test_an_empty_first_repetition_with_mr_still_collapses_to_mr(registry: Registry) -> None:
    assert _relayed_pid3(registry, "~SYNTH1^^^FAC^PI~SYNTH9^^^FAC^MR") == "SYNTH9^^^FAC^MR"


def test_a_pid3_with_no_id_is_left_alone(registry: Registry) -> None:
    assert _relayed_pid3(registry, "~") == "~"
