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

from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.pipeline.dryrun import dry_run
from messagefoundry.store.store import MessageStatus

SAMPLES = Path(__file__).resolve().parents[1] / "samples" / "config"
_PATIENT = b'{"resourceType": "Patient", "id": "synth-1"}'
_BOM = b"\xef\xbb\xbf"
_NBSP = b"\xc2\xa0"  # U+00A0 in UTF-8: Unicode whitespace, but not JSON whitespace


@pytest.fixture(scope="module")
def registry() -> Registry:
    return load_config(SAMPLES)


@pytest.mark.parametrize(
    "raw",
    [_PATIENT, _BOM + _PATIENT, _BOM + b"  \n" + _PATIENT],
    ids=["plain", "bom", "bom-then-whitespace"],
)
def test_a_fhir_patient_routes_with_or_without_a_bom(registry: Registry, raw: bytes) -> None:
    # The Handler validates with the optional [fhir] extra; without it the dry-run ERRORs after
    # routing and lists no handler, which would read as a routing failure (as test_fhir_resource.py).
    pytest.importorskip("fhir.resources")
    result = dry_run(registry, raw, inbound="IB_FHIR_INTAKE")
    assert list(result.handlers) == ["fhir_handler"], result.error


@pytest.mark.parametrize(
    "raw",
    [_BOM + b"not json", _NBSP + _PATIENT],
    ids=["bom-then-text", "non-json-whitespace"],
)
def test_a_body_fhirpeek_would_refuse_stays_unrouted(registry: Registry, raw: bytes) -> None:
    # UNROUTED, not ERROR: the sniff must turn such a body away before FhirPeek.parse raises on it.
    result = dry_run(registry, raw, inbound="IB_FHIR_INTAKE")
    assert result.disposition is MessageStatus.UNROUTED, result.error
