# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5778 added item 1: the connection policy models validate on assignment, and a
``connections.toml`` policy table's refusal names the key and the reason without echoing the
value it refused.

Before the fix the threshold models, ``BatchConfig``, ``ActiveWindow`` and ``Schedule`` validated
only at construction, so a code-first ``threshold.max_oldest_seconds = 0`` stepped around the bounds
the constructor holds. A bad value in ``[outbound.buildup]`` and its sibling tables reached the load
error as pydantic's ``input_value=...``, and the active-window ``days`` and ``timezone`` refusals
quoted the value themselves. The item's clause that ``RetryPolicy`` and ``SaturationThreshold``
refuse a boolean is already pinned on main by ``tests/test_policy_models_refuse_bool.py``.
Synthetic config only."""

from __future__ import annotations

import errno
import math
import textwrap
from collections.abc import Callable
from datetime import time
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError, field_validator

from messagefoundry.config import models
from messagefoundry.config.connections_file import _policy, load_connections_data
from messagefoundry.config.models import (
    ActiveWindow,
    BatchConfig,
    BuildupThreshold,
    SaturationThreshold,
    Schedule,
    StallThreshold,
)
from messagefoundry.config.wiring import Registry, WiringError


def _window() -> ActiveWindow:
    return ActiveWindow(days=[0], start="08:00", end="17:00")  # type: ignore[arg-type]


def _batch() -> BatchConfig:
    return BatchConfig(max_count=10, max_wait_ms=500)


def _schedule() -> Schedule:
    return Schedule(windows=[_window()])


#: A valid instance, a field, and a value the model refuses on that field.
_BAD_ASSIGNMENTS: list[tuple[Callable[[], BaseModel], str, object]] = [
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
    (_batch, "max_count", 1),
    (_batch, "max_count", 10**9),
    (_batch, "max_wait_ms", 0),
    (_window, "days", [9]),
    (_window, "timezone", "Not/AZone"),
    # The span check reads the other end on assignment too: start == end is refused.
    (_window, "end", time(8, 0)),
    (_schedule, "windows", []),
]


@pytest.mark.parametrize(
    ("build", "name", "value"),
    _BAD_ASSIGNMENTS,
    ids=[f"{getattr(b, '__name__', b)}.{n}={v!r}" for b, n, v in _BAD_ASSIGNMENTS],
)
def test_a_bad_assignment_is_refused_and_leaves_the_field(
    build: Callable[[], BaseModel], name: str, value: object
) -> None:
    model = build()
    before = getattr(model, name)
    with pytest.raises(ValidationError):
        setattr(model, name, value)
    assert getattr(model, name) == before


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
    assert type(buildup.max_oldest_seconds) is float
    stall = StallThreshold()
    stall.max_oldest_seconds = 600
    assert stall.max_oldest_seconds == 600.0
    assert type(stall.max_oldest_seconds) is float
    saturation = SaturationThreshold()
    saturation.sustain_samples = 3
    assert saturation.sustain_samples == 3
    batch = _batch()
    batch.max_count = 1000
    assert batch.max_count == 1000
    window = _window()
    window.end = time(18, 0)
    window.timezone = "America/Chicago"
    assert (window.end, window.timezone) == (time(18, 0), "America/Chicago")


def _load(sub_table: str, *, direction: str = "outbound") -> Registry:
    endpoint = (
        '[[outbound]]\nname = "OB"\ntransport = "mllp"\n'
        '  [outbound.settings]\n  host = "partner.example"\n  port = 2700\n'
        if direction == "outbound"
        else '[[inbound]]\nname = "IB"\ntransport = "mllp"\nrouter = "r"\n'
        "  [inbound.settings]\n  port = 2600\n"
    )
    text = endpoint + textwrap.dedent(sub_table)
    registry = Registry()
    load_connections_data(text.encode("utf-8"), Path("connections.toml"), registry)
    return registry


def _window_table(direction: str, **keys: str) -> str:
    fields = {"days": "[0]", "start": '"08:00"', "end": '"17:00"', **keys}
    return f"[[{direction}.schedule.windows]]\n" + "".join(
        f"{k} = {v}\n" for k, v in fields.items()
    )


#: A direction, a table, a refused value, the key the error must name, a word of the reason, and
#: the value's own text, which the error must not repeat.
_REFUSED: list[tuple[str, str, str, str, str, str]] = [
    (
        "outbound",
        "buildup",
        "max_oldest_seconds = -57781.25",
        "max_oldest_seconds",
        "than 0",
        "57781",
    ),
    ("outbound", "buildup", "max_depth = -57782", "max_depth", "equal to 1", "57782"),
    ("outbound", "buildup", 'max_depth = "SYNTH-57783"', "max_depth", "valid integer", "SYNTH"),
    ("outbound", "stall", "max_oldest_seconds = -57784.5", "max_oldest_seconds", "than 0", "57784"),
    ("outbound", "retry", "backoff_seconds = -57785.5", "backoff_seconds", "than 0", "57785"),
    ("outbound", "retry", 'max_attempts = "SYNTH-57786"', "max_attempts", "integer", "SYNTH"),
    ("outbound", "batch", "max_count = -57787\nmax_wait_ms = 500", "max_count", "than", "57787"),
    (
        "outbound",
        "schedule",
        _window_table("outbound", start='"SYNTH-57788"'),
        "windows.0.start",
        "time",
        "SYNTH",
    ),
    (
        "outbound",
        "schedule",
        _window_table("outbound", SYNTH_57789='"SYNTH-57789-VALUE"'),
        "SYNTH_57789",
        "Extra inputs",
        "SYNTH-57789-VALUE",
    ),
    (
        "outbound",
        "schedule",
        _window_table("outbound", timezone='"SYNTH/Zone57790"'),
        "windows.0.timezone",
        "IANA zone",
        "SYNTH",
    ),
    ("outbound", "schedule", _window_table("outbound", days="[57791]"), "days", "0..6", "57791"),
    (
        "inbound",
        "schedule",
        _window_table("inbound", start='"SYNTH-57792"'),
        "windows.0.start",
        "time",
        "SYNTH",
    ),
]


@pytest.mark.parametrize(
    ("direction", "table", "body", "key", "reason", "value"),
    _REFUSED,
    ids=[f"{d}-{t}-{k}-{v}" for d, t, _, k, _, v in _REFUSED],
)
def test_a_policy_refusal_names_the_key_and_reason_without_the_value(
    direction: str, table: str, body: str, key: str, reason: str, value: str
) -> None:
    with pytest.raises(WiringError) as caught:
        _load(f"[{direction}.{table}]\n{body}\n", direction=direction)
    text = str(caught.value)
    assert f"invalid {table}" in text
    assert key in text
    assert reason in text
    assert "input_value" not in text
    assert value not in text.replace(key, ""), text
    # Not chained to the pydantic error either, whose own text carries the value.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_the_tables_still_load_when_valid() -> None:
    """Positive control for the loader: well-formed tables on both directions load."""
    out = _load(
        "[outbound.buildup]\nmax_depth = 5\n[outbound.schedule]\n" + _window_table("outbound")
    )
    assert out.outbound["OB"].buildup == BuildupThreshold(max_depth=5)
    inb = _load("[inbound.schedule]\n" + _window_table("inbound"), direction="inbound")
    assert inb.inbound["IB"].schedule == Schedule(windows=[_window()])


@pytest.mark.parametrize("field", ["start", "end"])
def test_a_collapsed_span_is_refused_from_either_end(field: str) -> None:
    window = _window()
    other = window.end if field == "start" else window.start
    with pytest.raises(ValidationError, match="start and end must differ"):
        setattr(window, field, other)
    assert (window.start, window.end) == (time(8, 0), time(17, 0))
    with pytest.raises(ValidationError, match="start and end must differ"):
        ActiveWindow(days=[0], start="08:00", end="08:00")  # type: ignore[arg-type]


def test_an_overlong_timezone_is_refused_without_the_value() -> None:
    """ZoneInfo hands an over-long name to the filesystem, which raises OSError, not the
    ValueError the validator caught, so the load error quoted the value and an install path."""
    value = "SYNTH" + "x" * 300
    with pytest.raises(WiringError) as caught:
        _load("[outbound.schedule]\n" + _window_table("outbound", timezone=f'"{value}"'))
    text = str(caught.value)
    assert "invalid schedule" in text
    assert "IANA zone" in text
    assert "SYNTH" not in text
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


class _TypeErrorInValidator(BuildupThreshold):
    """pydantic does not convert a TypeError a validator raises into a ValidationError."""

    @field_validator("max_depth", mode="before")
    @classmethod
    def _explode(cls, value: object) -> object:
        raise TypeError("SYNTH-SECRET-57793")


class _ValueErrorOutsidePydantic(BuildupThreshold):
    """A ValueError that is not a ValidationError, from the model's own validate entry point."""

    @classmethod
    def model_validate(cls, obj: object, **kwargs: object) -> _ValueErrorOutsidePydantic:
        raise ValueError("SYNTH-SECRET-57794")


@pytest.mark.parametrize(
    ("model", "error"),
    [(_TypeErrorInValidator, "TypeError"), (_ValueErrorOutsidePydantic, "ValueError")],
)
def test_a_non_pydantic_error_is_a_wiring_error_naming_only_its_type(
    model: type[BuildupThreshold], error: str
) -> None:
    with pytest.raises(WiringError) as caught:
        _policy(model, {"max_depth": 5}, "buildup", "outbound connection 'OB'")
    text = str(caught.value)
    assert "invalid buildup" in text
    assert error in text
    assert "SYNTH" not in text
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_an_unreadable_timezone_database_is_not_called_an_unknown_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OSError other than an over-long or malformed name (EMFILE here) is the database failing
    to read: the refusal says so, with the error's strerror, and does not call a valid zone
    unknown or repeat the filename."""

    def unreadable(name: str) -> object:
        raise OSError(errno.EMFILE, "Too many open files", f"/usr/share/zoneinfo/{name}")

    monkeypatch.setattr(models, "ZoneInfo", unreadable)
    with pytest.raises(ValidationError) as caught:
        ActiveWindow(days=[0], start="08:00", end="17:00", timezone="America/Chicago")  # type: ignore[arg-type]
    text = str(caught.value.errors(include_input=False))
    assert "timezone database could not be read: Too many open files" in text
    assert "not a known IANA zone" not in text
    assert "zoneinfo/" not in text


def test_einval_on_a_well_formed_name_is_a_database_read_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Windows UCRT maps Win32 errors it has no entry for to EINVAL, so EINVAL on a
    well-formed name is a read fault in the database, not an unknown zone."""

    def unreadable(name: str) -> object:
        raise OSError(errno.EINVAL, "Invalid argument", f"C:/tzdata/zoneinfo/{name}")

    monkeypatch.setattr(models, "ZoneInfo", unreadable)
    with pytest.raises(ValidationError) as caught:
        ActiveWindow(days=[0], start="08:00", end="17:00", timezone="America/Chicago")  # type: ignore[arg-type]
    text = str(caught.value.errors(include_input=False))
    assert "timezone database could not be read: Invalid argument" in text
    assert "not a known IANA zone" not in text
    assert "zoneinfo/" not in text
