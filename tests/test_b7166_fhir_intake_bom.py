# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7166: the IB_FHIR_INTAKE sample routes a UTF-8-BOM JSON resource like a plain one.

A non-HL7 body is decoded verbatim, so a file saved with a UTF-8 byte order mark reaches the Router
as text starting with U+FEFF. ``str.lstrip()`` does not strip it, so the Router's JSON-object test
would have marked the resource UNROUTED on a deploying site adapting the sample, although
``FhirPeek`` and ``FhirResource`` both accept the mark.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline.dryrun import dry_run

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "config"

_PATIENT = b'{"resourceType": "Patient", "id": "p1"}'
_BOM = b"\xef\xbb\xbf"


@pytest.mark.parametrize(
    "body",
    [_PATIENT, _BOM + _PATIENT, _BOM + b"\n  " + _PATIENT],
    ids=["plain", "bom", "bom-then-whitespace"],
)
def test_a_fhir_object_routes_to_the_handler_with_or_without_a_bom(body: bytes) -> None:
    result = dry_run(load_config(SAMPLES), body, inbound="IB_FHIR_INTAKE")
    assert result.handlers == ["fhir_handler"]


def test_a_body_that_is_not_a_json_object_stays_unrouted() -> None:
    # The control: the BOM strip does not make the Router accept a non-object body.
    result = dry_run(load_config(SAMPLES), _BOM + b"[1, 2]", inbound="IB_FHIR_INTAKE")
    assert result.handlers == []
    assert result.disposition.value == "unrouted"


@pytest.mark.parametrize(
    "lead",
    [b"\x0c", b"\x0b", b"\xc2\xa0", _BOM + b"\x0c"],
    ids=["form-feed", "vertical-tab", "no-break-space", "bom-then-form-feed"],
)
def test_an_object_led_by_non_json_whitespace_is_an_error(lead: bytes) -> None:
    # As on origin/main: the Router takes it for a JSON object and FhirPeek.parse refuses the
    # whitespace JSON does not allow, so it is malformed JSON and goes to ERROR, not UNROUTED.
    result = dry_run(load_config(SAMPLES), lead + _PATIENT, inbound="IB_FHIR_INTAKE")
    assert result.disposition.value == "error"
