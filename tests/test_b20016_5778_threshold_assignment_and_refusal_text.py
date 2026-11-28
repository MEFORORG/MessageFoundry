# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5778 added item 1: the alert threshold models validate on assignment, and a
``connections.toml`` policy table's refusal names the key and the reason without echoing the
value it refused.

Before the fix ``BuildupThreshold``, ``StallThreshold`` and ``SaturationThreshold`` validated only
at construction, so a code-first ``threshold.max_oldest_seconds = 0`` stepped around the bounds the
constructor holds, and a bad value in ``[outbound.buildup]`` and its sibling tables reached the
load error as pydantic's ``input_value=...``. The third clause of the item, a boolean refused on
``RetryPolicy`` and ``SaturationThreshold``, is already pinned on main by
``tests/test_policy_models_refuse_bool.py``. Synthetic config only."""

from __future__ import annotations

import math
import textwrap
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from messagefoundry.config.connections_file import load_connections_data
from messagefoundry.config.models import BuildupThreshold, SaturationThreshold, StallThreshold
from messagefoundry.config.wiring import Registry, WiringError

#: A field, a value each model refuses at construction, and the bound it breaks.
_BAD_ASSIGNMENTS: list[tuple[type[BaseModel], str, object]] = [
    (BuildupThreshold, "max_depth", 0),
    (BuildupThreshold, "max_depth", -3),
    (BuildupThreshold, "max_depth", True),
    (BuildupThreshold, "max_oldest_seconds", 0.0),
    (BuildupThreshold, "max_oldest_seconds", -1.0),
    (BuildupThreshold, "max_oldest_seconds", math.nan),
    (BuildupThreshold, "max_oldest_seconds", -math.inf),
    (StallThreshold, "max_oldest_seconds", 0),
    (StallThreshold, "max_oldest_seconds", math.nan),
    (StallThreshold, "max_oldest_seconds", True),
    (SaturationThreshold, "sustain_samples", 1),
    (SaturationThreshold, "sustain_samples", True),
    (SaturationThreshold, "min_growth", 0),
]


@pytest.mark.parametrize(
    ("model", "name", "value"),
    _BAD_ASSIGNMENTS,
    ids=[f"{m.__name__}.{n}={v!r}" for m, n, v in _BAD_ASSIGNMENTS],
)
def test_a_bad_assignment_is_refused_and_leaves_the_field(
    model: type[BaseModel], name: str, value: object
) -> None:
    threshold = model()
    before = getattr(threshold, name)
    # The same value is refused at construction, so assignment is held to the constructor's rule.
    with pytest.raises(ValidationError):
        model(**{name: value})
    with pytest.raises(ValidationError):
        setattr(threshold, name, value)
    assert getattr(threshold, name) == before


@pytest.mark.parametrize("model", [BuildupThreshold, StallThreshold])
def test_an_assigned_infinite_age_reads_as_off(model: type[BaseModel]) -> None:
    """Assignment runs the field's own validators too: ``inf`` reads as ``None``, as it does at
    construction (BACKLOG #5778)."""
    threshold = model(max_oldest_seconds=60.0)
    threshold.max_oldest_seconds = math.inf  # type: ignore[attr-defined]
    assert threshold.max_oldest_seconds is None  # type: ignore[attr-defined]


def test_a_good_assignment_still_lands() -> None:
    """Positive control: a value inside the bounds is assigned, an int widened to float."""
    buildup = BuildupThreshold()
    buildup.max_depth = 25
    buildup.max_oldest_seconds = 90
    assert (buildup.max_depth, buildup.max_oldest_seconds) == (25, 90.0)
    stall = StallThreshold()
    stall.max_oldest_seconds = 600
    assert stall.max_oldest_seconds == 600.0
    saturation = SaturationThreshold()
    saturation.sustain_samples = 3
    assert saturation.sustain_samples == 3


def _load(sub_table: str) -> Registry:
    text = textwrap.dedent(
        """
        [[outbound]]
        name = "OB"
        transport = "mllp"
          [outbound.settings]
          host = "partner.example"
          port = 2700
        """
    ) + textwrap.dedent(sub_table)
    registry = Registry()
    load_connections_data(text.encode("utf-8"), Path("connections.toml"), registry)
    return registry


#: A table, a refused value, the key the error must name, a word of the reason, and the value's
#: own text, which the error must not repeat.
_REFUSED: list[tuple[str, str, str, str, str]] = [
    ("buildup", "max_oldest_seconds = -57781.25", "max_oldest_seconds", "greater than 0", "57781"),
    ("buildup", "max_depth = -57782", "max_depth", "greater than or equal to 1", "57782"),
    ("buildup", 'max_depth = "SYNTH-57783"', "max_depth", "valid integer", "SYNTH-57783"),
    ("stall", "max_oldest_seconds = -57784.5", "max_oldest_seconds", "greater than 0", "57784"),
    ("retry", "backoff_seconds = -57785.5", "backoff_seconds", "greater than 0", "57785"),
    ("retry", 'max_attempts = "SYNTH-57786"', "max_attempts", "valid integer", "SYNTH-57786"),
    ("batch", "max_count = -57787\nmax_wait_ms = 500", "max_count", "greater than", "57787"),
    (
        "schedule",
        '[[outbound.schedule.windows]]\ndays = [0]\nstart = "SYNTH-57788"\nend = "17:00"',
        "windows.0.start",
        "time",
        "SYNTH-57788",
    ),
    (
        "schedule",
        '[[outbound.schedule.windows]]\ndays = [0]\nstart = "08:00"\nend = "17:00"\n'
        'SYNTH_57789 = "SYNTH-57789-VALUE"',
        "SYNTH_57789",
        "Extra inputs",
        "SYNTH-57789-VALUE",
    ),
]


@pytest.mark.parametrize(
    ("table", "body", "key", "reason", "value"),
    _REFUSED,
    ids=[f"{t}-{k}-{v}" for t, _, k, _, v in _REFUSED],
)
def test_a_policy_refusal_names_the_key_and_reason_without_the_value(
    table: str, body: str, key: str, reason: str, value: str
) -> None:
    with pytest.raises(WiringError) as caught:
        _load(f"[outbound.{table}]\n{body}\n")
    text = str(caught.value)
    assert f"invalid {table}" in text
    assert key in text
    assert reason in text
    assert "input_value" not in text
    assert value not in text, text
    # Not chained to the pydantic error either, whose own text carries the value.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
