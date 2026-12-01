# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7168: the results_relay template survives a PID-3 that starts with an empty repetition.

The handler collapses PID-3 to its MR identifier, falling back to the first repetition when none is
MR. ``Message.repetitions`` reads an empty repetition as ``None``, so a PID-3 such as
``~P2^^^LAB^PI`` handed ``None`` to ``msg.set``, and the message would have failed with a TypeError
on a deploying site that copied the template. Only a repetition carrying an ID number (PID-3.1, not
the explicit null) is now a candidate, MR first. With none, the pick is origin/main's (MR, else the
first repetition) wherever origin/main gave a result; where it failed, the first non-empty
repetition is kept, and with no non-empty repetition the field is left as it arrived.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.wiring import load_config
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.dryrun import dry_run

RESULTS_RELAY = Path(__file__).resolve().parents[1] / "samples" / "results_relay"

_MSH = "MSH|^~\\&|LABCO|LAB|EHR|HOSP|20260613130000||ORU^R01|MSG9|P|2.5.1\r"
_ORDER = "OBR|1|ORD1\rOBX|1|NM|GLU^Glucose^L||95||||||F"


def _relayed_pid3(pid3: str) -> str | None:
    result = dry_run(load_config(RESULTS_RELAY), _MSH + f"PID|1||{pid3}\r" + _ORDER)
    assert result.error is None
    assert [d.to for d in result.deliveries] == ["OB_EHR_ORU", "FILE-OUT_LABCO_ORU"]
    payload = result.deliveries[0].payload
    assert isinstance(payload, str)
    return Message.parse(payload).field("PID-3")


@pytest.mark.parametrize(
    ("pid3", "expected"),
    [
        # The case the row names: an empty first repetition and no MR identifier.
        ("~P2^^^LAB^PI", "P2^^^LAB^PI"),
        ("~~P3^^^LAB^PI~P4^^^LAB^PI", "P3^^^LAB^PI"),
        # A placeholder repetition with no ID number is passed over too.
        ("^^^^~P2^^^LAB^PI", "P2^^^LAB^PI"),
        ("^^^LAB^PI~P2^^^LAB^PI", "P2^^^LAB^PI"),
        (" ~P2^^^LAB^PI", "P2^^^LAB^PI"),
        # An MR-typed repetition with no ID number does not beat a real identifier.
        ("^^^LAB^MR~P2^^^LAB^PI", "P2^^^LAB^PI"),
        (" ^^^LAB^MR~P2^^^LAB^PI", "P2^^^LAB^PI"),
        # An HL7 explicit null is no ID number, so a null MR does not beat a real identifier.
        ('""^^^LAB^MR~P2^^^LAB^PI', "P2^^^LAB^PI"),
        # With no ID number anywhere, the pick is origin/main's: the MR repetition, else the first.
        ("^^^LAB^PI~^^^LAB^XX", "^^^LAB^PI"),
        ("^^^LAB^PI~^^^LAB^MR", "^^^LAB^MR"),
        ('""^^^LAB^PI~""^^^LAB^MR', '""^^^LAB^MR'),
        # The controls: an MR identifier still wins, wherever it sits.
        ("~P2^^^LAB^PI~P5^^^LAB^MR", "P5^^^LAB^MR"),
        ("P1^^^LAB^PI~P2^^^LAB^PI", "P1^^^LAB^PI"),
    ],
)
def test_pid3_collapses_to_mr_or_the_first_non_empty_repetition(pid3: str, expected: str) -> None:
    assert _relayed_pid3(pid3) == expected


def test_a_pid3_of_only_empty_repetitions_is_left_as_it_arrived() -> None:
    result = dry_run(load_config(RESULTS_RELAY), _MSH + "PID|1||~\r" + _ORDER)
    assert result.error is None
    payload = result.deliveries[0].payload
    assert isinstance(payload, str)
    assert "\rPID|1||~\r" in payload
