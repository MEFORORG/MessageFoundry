# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The FHIR intake sample's Router must route a JSON body that starts with a UTF-8 BOM.

A non-HL7 body is decoded verbatim, so a BOM survives into ``msg.raw``. ``str.lstrip()`` does not
strip U+FEFF, so the sample's "is this a JSON object" gate used to send a BOM-led Patient to
UNROUTED, though ``FhirPeek.parse`` and ``FhirResource.parse`` both accept the BOM.
"""

from __future__ import annotations

import functools
from pathlib import Path

import pytest

from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.parsing.fhir import FhirPeekError
from messagefoundry.pipeline.dryrun import route_only

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "config"
_PATIENT = b'{"resourceType": "Patient", "id": "synthetic-1"}'
_OBSERVATION = b'{"resourceType": "Observation", "id": "synthetic-2"}'
_BUNDLE = b'{"resourceType": "Bundle", "type": "batch"}'
_BOM = b"\xef\xbb\xbf"


@functools.cache
def _registry() -> Registry:
    return load_config(SAMPLES)


def _route(body: bytes) -> list[str]:
    # route_only decodes a bytes body as the listener does, so a BOM reaches the Router as it would
    # from the File inbound. It runs the Router alone, so the handler's [fhir] extra is not needed.
    registry = _registry()
    return route_only(registry, registry.inbound["IB_FHIR_INTAKE"], body)


@pytest.mark.parametrize(
    "body",
    [_PATIENT, _BOM + _PATIENT, _BOM + b" \r\n" + _PATIENT, _BOM + _OBSERVATION],
    ids=["plain", "bom", "bom-then-whitespace", "bom-observation"],
)
def test_a_patient_or_observation_routes_to_the_fhir_handler(body: bytes) -> None:
    assert _route(body) == ["fhir_handler"]


@pytest.mark.parametrize("body", [_BOM + _BUNDLE, _BOM + b"[]"], ids=["bundle", "array"])
def test_a_bom_led_body_the_router_does_not_take_is_unrouted(body: bytes) -> None:
    assert _route(body) == []


def test_bom_led_malformed_json_reaches_the_peek_and_raises() -> None:
    # Past the gate, a truncated body is an ERROR/dead-letter (the peek raises), not UNROUTED.
    with pytest.raises(FhirPeekError):
        _route(_BOM + b'{"resourceType": "Pat')
