# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7166: the IB_FHIR_INTAKE sample router must route a UTF-8-BOM FHIR JSON file.

A non-HL7 body is decoded verbatim, so a file saved with a UTF-8 BOM reaches the Router with a
leading U+FEFF. ``str.lstrip()`` does not strip it (it is not whitespace), so the old
``startswith("{")`` test would have marked such a Patient UNROUTED on a deploying site that copied
the sample, although ``FhirPeek``/``FhirResource`` both accept the BOM. Synthetic data only.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline.dryrun import dry_run

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "config"
_PATIENT = b'{"resourceType": "Patient", "id": "synth-1"}'


def _routed(raw: bytes) -> list[str]:
    result = dry_run(load_config(SAMPLES), raw, inbound="IB_FHIR_INTAKE")
    return list(result.handlers)


@pytest.mark.parametrize(
    "raw",
    [_PATIENT, b"\xef\xbb\xbf" + _PATIENT, b"\xef\xbb\xbf  \n" + _PATIENT],
    ids=["plain", "bom", "bom-then-whitespace"],
)
def test_a_fhir_patient_routes_with_or_without_a_bom(raw: bytes) -> None:
    assert _routed(raw) == ["fhir_handler"]


def test_a_non_json_body_after_a_bom_stays_unrouted() -> None:
    assert _routed(b"\xef\xbb\xbfnot json") == []
