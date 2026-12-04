# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Three shipped samples a deploying site copies, on inputs their happy paths never sent.

- ``samples/config/IB_FHIR_INTAKE.py``: a JSON file that leads with a UTF-8 BOM routes to the
  handler, as the FHIR codec it hands the body to already accepts one (BACKLOG #7166).
- ``samples/config/_pdf_mdm_transforms.py``: ``build_mdm_from_pdf`` called without ``ingest_time``
  inside a run stamps the run's re-run-stable ingest time, not the wall clock (BACKLOG #7167).
- ``samples/results_relay/results_relay.py``: a PID-3 that starts with an empty repetition and has
  no MR identifier collapses to its first identifier with an ID, not to the empty one (BACKLOG
  #7168).

Synthetic data only (CLAUDE.md section 9).
"""

from __future__ import annotations

import calendar
import importlib.util
import json
import time
from pathlib import Path
from types import ModuleType

import pytest

from messagefoundry.config.ingest_time import activated
from messagefoundry.config.wiring import Registry, load_config
from messagefoundry.parsing.message import Message
from messagefoundry.pipeline.dryrun import dry_run
from messagefoundry.store import MessageStatus

_SAMPLES = Path(__file__).resolve().parents[1] / "samples"
_CONFIG = _SAMPLES / "config"
_RESULTS_RELAY = _SAMPLES / "results_relay"

_PATIENT = json.dumps({"resourceType": "Patient", "id": "synthetic-1"}).encode("utf-8")
_BOM = b"\xef\xbb\xbf"


@pytest.fixture(scope="module")
def samples_graph() -> Registry:
    return load_config(_CONFIG)


@pytest.fixture(scope="module")
def relay_graph() -> Registry:
    return load_config(_RESULTS_RELAY)


# --- IB_FHIR_INTAKE: a BOM-led JSON body is routed, not UNROUTED ---------------------------------


@pytest.mark.parametrize(
    "body",
    [_BOM + _PATIENT, _BOM + b"  \r\n" + _PATIENT],
    ids=["bom", "bom-then-whitespace"],
)
def test_fhir_intake_routes_a_bom_led_resource(samples_graph: Registry, body: bytes) -> None:
    pytest.importorskip("fhir.resources")  # the handler's R4B validation needs the [fhir] extra
    result = dry_run(samples_graph, body, inbound="IB_FHIR_INTAKE")
    assert result.disposition is not MessageStatus.UNROUTED
    assert result.handlers == ["fhir_handler"]


@pytest.mark.parametrize(
    "body",
    [b"\x0c{not json", _BOM + b"\x0c{not json", b"\xc2\xa0{not json"],
    ids=["form-feed", "bom-then-form-feed", "nbsp"],
)
def test_fhir_intake_sends_a_json_like_body_led_by_other_whitespace_to_error(
    samples_graph: Registry, body: bytes
) -> None:
    # The Router's not-JSON test skips every whitespace str.lstrip() skips, so a body that looks like
    # JSON after a form feed or NBSP reaches FhirPeek.parse and is recorded as ERROR, not UNROUTED.
    # The NBSP case is dry-run only: on a live File inbound the ingress sniff moves an NBSP-led body
    # to .error before routing, and dry_run does not mirror that sniff.
    result = dry_run(samples_graph, body, inbound="IB_FHIR_INTAKE")
    assert result.disposition is MessageStatus.ERROR


def test_fhir_intake_still_leaves_a_non_json_body_unrouted(samples_graph: Registry) -> None:
    result = dry_run(samples_graph, _BOM + b"not json", inbound="IB_FHIR_INTAKE")
    assert result.disposition is MessageStatus.UNROUTED
    assert result.handlers == []


# --- _pdf_mdm_transforms: the run's ingest time, not the wall clock -------------------------------


def _pdf_mdm_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "_pdf_mdm_transforms_under_test", _CONFIG / "_pdf_mdm_transforms.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_PDF = b"%PDF-1.4\n% synthetic\n%%EOF\n"


def test_build_mdm_without_ingest_time_uses_the_runs_ingest_time() -> None:
    build = _pdf_mdm_module().build_mdm_from_pdf
    with activated(1234.5):
        mdm = build(_PDF)
    assert mdm["MSH-7"] == "19700101002034"
    assert mdm["EVN-2"] == "19700101002034"
    assert mdm["TXA-4"] == "19700101002034"


def test_build_mdm_an_explicit_ingest_time_wins_over_the_runs() -> None:
    build = _pdf_mdm_module().build_mdm_from_pdf
    with activated(1234.5):
        mdm = build(_PDF, ingest_time=0.0)
    assert mdm["MSH-7"] == "19700101000000"


def test_build_mdm_with_no_ingest_time_anywhere_stamps_the_current_time() -> None:
    # The fallback the ingest_time contract asks for: outside a run there is no stable time to read.
    before = time.time()
    mdm = _pdf_mdm_module().build_mdm_from_pdf(_PDF)
    after = time.time()
    stamped = calendar.timegm(time.strptime(mdm["MSH-7"], "%Y%m%d%H%M%S"))
    assert int(before) <= stamped <= int(after)


# --- results_relay: an empty first PID-3 repetition ------------------------------------------------

_ORU = (
    "MSH|^~\\&|LABCO|LAB|EHR|HOSP|20260613130000||ORU^R01|MSG7168|P|2.5.1\r"
    "PID|1||{pid3}||DOE^JANE\r"
    "OBR|1|ORD1\r"
    "OBX|1|NM|GLU^Glucose^L||95||||||F"
)


def _relayed_pid3(graph: Registry, pid3: str) -> str | None:
    result = dry_run(graph, _ORU.format(pid3=pid3))
    assert result.disposition is not MessageStatus.ERROR, result.error
    assert [d.to for d in result.deliveries] == ["OB_EHR_ORU", "FILE-OUT_LABCO_ORU"]
    payload = result.deliveries[0].payload
    assert isinstance(payload, str)
    return Message.parse(payload)["PID-3"]


@pytest.mark.parametrize(
    ("pid3", "relayed"),
    [
        ("~123^^^X^PI~456^^^Y^PI", "123^^^X^PI"),
        ("^^^^~456^^^Y^PI", "456^^^Y^PI"),
        ("~123^^^X^PI~789^^^H^MR", "789^^^H^MR"),
        ("123^^^X^PI~^^^H^MR", "123^^^X^PI"),
        ("~", "~"),
    ],
    ids=[
        "empty-first-no-mr",
        "no-id-first-no-mr",
        "empty-first-with-mr",
        "mr-without-id",
        "no-identifier-at-all",
    ],
)
def test_pid3_collapse_never_picks_an_empty_identifier(
    relay_graph: Registry, pid3: str, relayed: str
) -> None:
    assert _relayed_pid3(relay_graph, pid3) == relayed
