# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The shared redactor's label-anchored passes for FHIR JSON, DICOM tag dumps and XML (BACKLOG #1711).

Before these passes, ``messagefoundry.redaction`` only knew HL7 shapes: segments, field runs, date runs
and multi-token name runs. A structured payload hands it single tokens by construction, so a family
name in ``"family": "..."``, an MRN in ``<value value="..."/>`` or a patient id in a DICOM tag dump
walked through every pattern. The bundle and ``GET /logs/tail`` delegate to the same function, so they
leaked it too.

Each shape below is one fixture in the pattern ``tests/test_log_redaction_secret_domain.py`` uses:

* the planted values must be gone after the shared redactor, ``safe_text`` and the bundle's
  ``redact_log_line``;
* **a positive control**: with the shape's own pass disabled, the values it alone owns must LEAK.
  That is the only assertion that tells "this pass works" apart from "a neighbouring pass happened to
  cover it", which is how the bundle's bearer pattern once shipped redacting nothing (BACKLOG #1183);
* the label an operator needs to read (the key, the tag, the element name, an identifier's
  ``system``) must survive.

Negative controls pin ordinary operator text byte-identical, because a structural pass that eats
prose is a regression in every log line the engine writes. Every value is synthetic and invented here.
"""

from __future__ import annotations

import gc
import random
import re
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from messagefoundry import redaction
from messagefoundry.redaction import redact, safe_text
from messagefoundry.support.redact import redact_log_line
from tests._cpu_clock import interleaved_thread_cpu

#: Synthetic stand-ins. None is name-shaped to ``_NAME_RUN`` (no two adjacent capitalized tokens),
#: none is date-shaped and none carries two HL7 delimiters, so no HL7-era pass can reach any of them.
#: That is what makes each one a value only the new passes can earn.
FAMILY = "Zqxdoe"
GIVEN = "Janex"
MRN = "MRN4455667"
PHONE = "555-201-3344"
STREET = "4411 qorvelway"
CITY = "Zendaport"
DICOM_NAME = "Zqxdoe^Janex"
DICOM_ID = "PID9988776"
ISSUER = "Qorvelhosp"
#: Group 0010 values above element ``00xx`` (BACKLOG #2079): Other Patient IDs, Other and Birth and
#: Mother's Birth names, Address, Telephone Numbers.
OTHER_ID = "PIDX7766554"
OTHER_NAME = "Vornb^Qorv"
BIRTH_NAME = "Zqxborn^Ula"
MOTHER_NAME = "Qorvmom^Ilse"


@dataclass(frozen=True)
class Shape:
    """One structured shape: a text carrying PHI, the pass that must earn it, and what must survive."""

    name: str
    text: str
    #: Values the pass must remove, and which leak with the pass disabled (the positive control).
    owned: tuple[str, ...]
    #: The module function implementing the pass, disabled by the positive control.
    pass_name: str
    #: Substrings an operator needs that must survive the redaction.
    kept: tuple[str, ...] = ()


SHAPES = (
    Shape(
        "fhir-json-patient",
        '{"resourceType":"Patient","name":[{"use":"official","family":"Zqxdoe",'
        '"given":["Janex"]}],"identifier":[{"system":"urn:oid:2.16.840.1.113883.19.5",'
        '"value":"MRN4455667"}],"telecom":[{"system":"phone","value":"555-201-3344"}],'
        '"address":[{"line":["4411 qorvelway"],"city":"Zendaport"}]}',
        (FAMILY, GIVEN, MRN, PHONE, STREET, CITY),
        "_redact_json_fields",
        kept=('"resourceType":"Patient"', '"system":"urn:oid:2.16.840.1.113883.19.5"', '"family"'),
    ),
    Shape(
        "fhir-json-spaced",
        '{"resourceType": "Patient", "name": [{"family": "Zqxdoe", "given": ["Janex"]}], '
        '"identifier": [{"type": {"coding": [{"code": "MR"}]}, "value": "MRN4455667"}]}',
        (FAMILY, GIVEN, MRN),
        "_redact_json_fields",
        kept=('"code": "MR"', '"given"'),
    ),
    Shape(
        # A Router that raises with a parsed resource renders Python's repr, not JSON.
        "python-repr-resource",
        "ValueError: bad resource {'resourceType': 'Patient', 'name': [{'family': 'Zqxdoe', "
        "'given': ['Janex']}], 'identifier': [{'value': 'MRN4455667'}]}",
        (FAMILY, GIVEN, MRN),
        "_redact_json_fields",
        kept=("ValueError: bad resource", "'resourceType': 'Patient'"),
    ),
    Shape(
        # A scalar identifier, the shape a non-FHIR JSON payload uses.
        "json-scalar-identifier",
        '{"identifier": "MRN4455667", "status": "active"}',
        (MRN,),
        "_redact_json_fields",
        kept=('"status": "active"',),
    ),
    Shape(
        # The DICOM JSON model (PS3.18 F.2) keys an attribute by its tag.
        "dicom-json-model",
        '{"00100010": {"vr": "PN", "Value": [{"Alphabetic": "Zqxdoe^Janex"}]}, '
        '"00100020": {"vr": "LO", "Value": ["PID9988776"]}, '
        '"00080060": {"vr": "CS", "Value": ["CT"]}}',
        (DICOM_NAME, DICOM_ID),
        "_redact_json_fields",
        kept=('"00080060": {"vr": "CS", "Value": ["CT"]}',),
    ),
    Shape(
        "dcmdump-lines",
        "(0010,0010) PN [Zqxdoe^Janex]                          #  12, 1 PatientName\n"
        "(0010,0020) LO [PID9988776]                            #  10, 1 PatientID\n"
        "(0010,0021) LO [Qorvelhosp]                            #  10, 1 IssuerOfPatientID\n"
        "(0008,0060) CS [CT]                                    #   2, 1 Modality",
        (DICOM_NAME, DICOM_ID, ISSUER),
        "_redact_dicom_tags",
        kept=("(0010,0010)", "(0010,0020)", "(0008,0060) CS [CT]"),
    ),
    Shape(
        "pydicom-dataset-str",
        "(0010,0010) Patient's Name                      PN: 'Zqxdoe^Janex'\n"
        "(0010,0020) Patient ID                          LO: 'PID9988776'",
        (DICOM_NAME, DICOM_ID),
        "_redact_dicom_tags",
        kept=("(0010,0010)", "(0010,0020)"),
    ),
    Shape(
        # Several tags on one line, as a joined diagnostic renders them.
        "dicom-tags-one-line",
        "C-STORE rejected: (0010,0010) PN [Zqxdoe^Janex] (0010,0020) LO [PID9988776] "
        "(0008,0060) CS [CT]",
        (DICOM_NAME, DICOM_ID),
        "_redact_dicom_tags",
        kept=("C-STORE rejected:", "(0008,0060) CS [CT]"),
    ),
    Shape(
        "dicom-keyword-labels",
        "no match for PatientName=Zqxdoe^Janex PatientID=PID9988776 Modality=CT",
        (DICOM_NAME, DICOM_ID),
        "_redact_dicom_labels",
        kept=("no match for PatientName=", "PatientID=", "Modality=CT"),
    ),
    Shape(
        # The rest of group 0010: the tag pass used to stop at element 00xx.
        "dcmdump-group-0010-beyond-00xx",
        "(0010,1000) LO [PIDX7766554]                           #  12, 1 OtherPatientIDs\n"
        "(0010,1001) PN [Vornb^Qorv]                            #  10, 1 OtherPatientNames\n"
        "(0010,1005) PN [Zqxborn^Ula]                           #  12, 1 PatientBirthName\n"
        "(0010,1040) LO [4411 qorvelway]                        #  14, 1 PatientAddress\n"
        "(0010,1060) PN [Qorvmom^Ilse]                          #  12, 1 PatientMotherBirthName\n"
        "(0010,2154) SH [555-201-3344]                          #  12, 1 PatientTelephoneNumbers\n"
        "(0008,0060) CS [CT]                                    #   2, 1 Modality",
        (OTHER_ID, OTHER_NAME, BIRTH_NAME, STREET, MOTHER_NAME, PHONE),
        "_redact_dicom_tags",
        kept=("(0010,1000)", "(0010,2154)", "(0008,0060) CS [CT]"),
    ),
    Shape(
        "dicom-json-model-beyond-00xx",
        '{"00101000": {"vr": "LO", "Value": ["PIDX7766554"]}, '
        '"00101040": {"vr": "LO", "Value": ["4411 qorvelway"]}, '
        '"00102154": {"vr": "SH", "Value": ["555-201-3344"]}, '
        '"00080060": {"vr": "CS", "Value": ["CT"]}}',
        (OTHER_ID, STREET, PHONE),
        "_redact_json_fields",
        kept=('"00080060": {"vr": "CS", "Value": ["CT"]}', '"00101040"'),
    ),
    Shape(
        "dicom-keyword-labels-beyond-00xx",
        "no match for OtherPatientIDs=PIDX7766554 PatientAddress='4411 qorvelway' "
        "PatientTelephoneNumbers=555-201-3344 OtherPatientNames=Vornb^Qorv "
        # The `;` keeps `Ilse Modality` from reading as a two-token name run, which would cover the
        # value for another pass and blind this fixture's positive control.
        "PatientBirthName: Zqxborn^Ula; PatientMotherBirthName=Qorvmom^Ilse; Modality=CT",
        (OTHER_ID, STREET, PHONE, OTHER_NAME, BIRTH_NAME, MOTHER_NAME),
        "_redact_dicom_labels",
        kept=("no match for OtherPatientIDs=", "PatientAddress=", "Modality=CT"),
    ),
    Shape(
        "dicom-keyword-dict-repr",
        "query {'PatientName': 'Zqxdoe^Janex', 'PatientID': 'PID9988776', 'Modality': 'CT'}",
        (DICOM_NAME, DICOM_ID),
        "_redact_dicom_labels",
        kept=("'Modality': 'CT'",),
    ),
    Shape(
        "fhir-xml-patient",
        '<Patient xmlns="http://hl7.org/fhir"><name><use value="official"/>'
        '<family value="Zqxdoe"/><given value="Janex"/></name>'
        '<identifier><system value="urn:oid:2.16.840.1.113883.19.5"/>'
        '<value value="MRN4455667"/></identifier>'
        '<telecom><system value="phone"/><value value="555-201-3344"/></telecom>'
        '<address><line value="4411 qorvelway"/><city value="Zendaport"/></address></Patient>',
        (FAMILY, GIVEN, MRN, PHONE, STREET, CITY),
        "_redact_xml_elements",
        kept=('<system value="urn:oid:2.16.840.1.113883.19.5"/>', "<family value=", "</Patient>"),
    ),
    Shape(
        # Text content and a namespace prefix, the shape a non-FHIR or CDA-like payload uses.
        "xml-text-content",
        "<pt:Patient><pt:name>\n  <pt:family>Zqxdoe</pt:family>\n  <pt:given>Janex</pt:given>\n"
        "</pt:name><pt:identifier>MRN4455667</pt:identifier></pt:Patient>",
        (FAMILY, GIVEN, MRN),
        "_redact_xml_elements",
        kept=("<pt:family>", "</pt:identifier>"),
    ),
)

#: Ordinary operator text each pass must leave byte-identical. Every entry carries a word from the
#: vocabulary in a shape that is NOT a structured payload, so a pass too greedy to tell the two apart
#: fails here. The first two are real engine strings: the provision-admin refusal hint in
#: ``api/app.py`` and the environments lookup error in ``ai`` policy loading.
NEGATIVE_CONTROLS = (
    "Create one at the host with `messagefoundry provision-admin --username <name> --email "
    "<address>`, pointed at this store (./messagefoundry.db) and the service's own config, "
    "then start again",
    "environment file environments/<name>.toml was not found",
    "the account's <name>@<domain> principal did not resolve",
    '{"logger": "messagefoundry.pipeline", "level": "INFO", "message": "delivered 3 rows"}',
    '{"connection": "IB_ACME_ADT", "status": "running", "queued": 4}',
    "(0008,0060) CS [CT]  # 2, 1 Modality",
    "(0020,000D) UI [1.2.840.10008.5.1.4.1.1.2]",
    "    name = ds.PatientName",
    "set the identifier and telecom mappings in the address book",
    # `name` and `address` are operator vocabulary too; a plain STRING an operator configured -- a
    # connection name, an address -- is kept in JSON by its shape (BACKLOG #2079).
    "validation error input_value={'name': 'IB_ACME_ADT', 'type': 'mllp'}",
    "connect failed {'address': '10.1.2.3', 'port': 2575}",
    '{"name": "IB_ACME_ADT", "address": "mllp.example.org:2575", "port": 2575}',
    # Two placeholders side by side: a child tag after a SPACE is not markup evidence.
    "Usage: tool <name> <address> then more words here",
    # A label that ends its line has no value; the next line is not its value.
    "PatientName:\nConnection IB_ACME_ADT started",
    '{"name":\nConnection IB_ACME_ADT started',
)


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_every_planted_value_is_gone_after_the_shared_redactor(shape: Shape) -> None:
    out = redact(shape.text)
    leaked = [value for value in shape.owned if value in out]
    assert not leaked, f"{shape.name}: {leaked} survived redact(): {out!r}"


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_every_planted_value_is_gone_from_a_stored_error(shape: Shape) -> None:
    out = safe_text(shape.text, limit=100_000)
    leaked = [value for value in shape.owned if value in out]
    assert not leaked, f"{shape.name}: {leaked} survived safe_text(): {out!r}"


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_every_planted_value_is_gone_from_the_bundle_and_log_tail(shape: Shape) -> None:
    """``redact_log_line`` is per LINE, so a multi-line shape is fed a line at a time, which is how
    the support bundle and ``GET /logs/tail`` see it."""
    out = "\n".join(redact_log_line(line) for line in shape.text.splitlines())
    leaked = [value for value in shape.owned if value in out]
    assert not leaked, f"{shape.name}: {leaked} survived redact_log_line(): {out!r}"


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_each_shape_leaks_when_its_own_pass_is_disabled(
    shape: Shape, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROL. Every owned value must survive with the shape's own pass switched off,
    so the green above is this pass's work and not a neighbour's."""
    monkeypatch.setattr(redaction, shape.pass_name, lambda text, *_, **__: text)
    out = redact(shape.text)
    covered = [value for value in shape.owned if value not in out]
    assert not covered, (
        f"{shape.name}: {covered} were redacted with {shape.pass_name} disabled, so another pass "
        f"covers them and this fixture cannot tell whether {shape.pass_name} works"
    )


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_the_labels_an_operator_reads_survive(shape: Shape) -> None:
    out = redact(shape.text)
    lost = [label for label in shape.kept if label not in out]
    assert not lost, f"{shape.name}: {lost} were eaten: {out!r}"


@pytest.mark.parametrize("shape", SHAPES, ids=lambda s: s.name)
def test_redact_stays_a_fixed_point_on_every_shape(shape: Shape) -> None:
    """``safe_text`` re-applies the redactor at the store chokepoint, and a record sent to two handlers
    is filtered twice, so a second pass must change nothing."""
    once = redact(shape.text)
    assert redact(once) == once


@pytest.mark.parametrize("line", NEGATIVE_CONTROLS)
def test_ordinary_operator_text_survives_byte_identical(line: str) -> None:
    assert redact(line) == line


def test_the_trailing_bound_note_survives_an_unterminated_structure() -> None:
    """A clamped string ends in the bound note on its own line. An unterminated structure runs to the
    end of the text by design (a cut inside it must not strand a fragment), and that must not take the
    note with it: the note is how a reader knows the text was cut."""
    note = redaction._clamp_marker(1234)
    for head in ('{"name": [{"family": "zqxa', "<family>zqxa", "(0010,0010) PN [zqxa"):
        out = redact(f"{head}\n{note}")
        assert out.endswith(f"\n{note}"), out
        assert "zqxa" not in out, out


def test_the_note_the_structured_passes_spare_is_the_note_the_clamp_writes() -> None:
    """The passes recognise the note by shape. If the note's wording moves, this reds rather than the
    note silently becoming redactable."""
    for dropped in (0, 7, 12_345_678, 2**63 - 1):
        note = redaction._clamp_marker(dropped)
        assert redaction._TRAILING_NOTES.search(f"head\n{note}") is not None


def test_a_note_lookalike_mid_text_ends_nothing() -> None:
    """Only a note at the very END is spared, so a peer that writes the literal into its payload
    cannot end a region early and walk the values after it through."""
    note = redaction._clamp_marker(5)
    out = redact(f'{{"given": [\n{note}\n"zqxa", "vornb"]}}')
    assert "zqxa" not in out and "vornb" not in out, out


# --- cost: each pass is linear in its input ---------------------------------

#: Inputs shaped to make each pass do the most work per character. The first two for each pass are
#: the ones a naive implementation is quadratic on: a region that runs to the end of the text from
#: every match, and a search that restarts from every match.
#: Each entry is ``(prefix, repeated unit)``; the prefix is what lets a unit that only matters inside
#: a region (``[``) enter one.
_HOSTILE = {
    "json-many-keys": ("", '"family": "a", '),
    "json-unterminated-keys": ("", '"name": ['),
    "json-deep": ('"name": ', '["a",'),
    "xml-prose-placeholders": ("", "<name> x "),
    "xml-prefixed-placeholders": ("", "<a:name> x "),
    "xml-open-evidenced": ("", "<name><a>b"),
    "xml-closed-elements": ("", "<family>a</family> "),
    "dicom-tags-one-line": ("", "(0010,0010) PN [a] "),
    "dicom-tags-beyond-00xx": ("", "(0010,1040) LO [a] "),
    "dicom-labels": ("", "PatientName=a "),
    "dicom-labels-unterminated-quote": ("", "PatientName='a "),
    # A start tag with a long run that is not a quoted attribute. The first draft stepped one
    # character at a time through it and re-read the run on every step: about 10 s per window.
    "xml-attribute-run": ("<name ", "a"),
    "xml-unquoted-attribute-run": ("<name data=", "Q"),
    "xml-child-attribute-run": ("<name>\n<b ", "a"),
    # End tags whose rest the #5925 mask reads: inside a walked element, and outside one. A draft
    # scanned the whole text for the credential backstop's opener once per end tag (code review).
    # Each unit carries most of the opener, so such a scan cannot skip ahead over it. Measured at
    # about 25x for 8x the input with that scan, close to the ceiling below, so the deterministic pin
    # is ``test_the_backstop_opener_is_tested_once_per_text`` in test_redaction_xml_end_tag.py.
    "xml-malformed-end-tags": ("<name><a>b", "</b Zq> nonnumeric port: "),
    "xml-stray-end-tags": ("", "</name Zq>nonnumeric port: x"),
}


def _hostile(shape: tuple[str, str], chars: int) -> str:
    prefix, unit = shape
    return (prefix + unit * (chars // len(unit) + 1))[:chars]


#: Hostile fixtures that carry nothing a pass should scrub, by design.
_NOTHING_TO_SCRUB = frozenset(
    {
        "xml-prose-placeholders",
        "xml-prefixed-placeholders",
        "xml-attribute-run",
        "xml-child-attribute-run",
    }
)


@pytest.mark.parametrize(("name", "shape"), list(_HOSTILE.items()), ids=list(_HOSTILE))
def test_every_hostile_fixture_reaches_a_structured_pass(
    name: str, shape: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-vacuity for the two cost arms. A fixture no structured pass enters times the HL7 passes
    and nothing else: an earlier draft of this table prefixed every unit with a JSON key, and the
    XML units then became one bare JSON token that the XML pass never saw.

    Most fixtures must be CHANGED by a pass. The XML ones that carry nothing to scrub (placeholders,
    attribute runs) must change nothing, so for them the proof is that the tag walk ran at all."""
    text = _hostile(shape, 8 * 1024)
    if name not in _NOTHING_TO_SCRUB:
        assert redaction._redact_structured(text, widened=True) != text
        return
    calls = 0
    walk = redaction._walk_xml_tag

    def counting(*args: Any) -> tuple[int, int, bool]:
        nonlocal calls
        calls += 1
        return walk(*args)

    monkeypatch.setattr(redaction, "_walk_xml_tag", counting)
    assert redaction._redact_structured(text, widened=True) == text
    assert calls > 0, "the XML walk never ran, so this fixture times nothing of the XML pass"


def _best_of(work: Callable[[], object], reps: int = 3) -> float:
    best = float("inf")
    for _ in range(reps):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


@pytest.mark.parametrize("shape", list(_HOSTILE.values()), ids=list(_HOSTILE))
def test_each_pass_grows_linearly_in_its_input(shape: tuple[str, str]) -> None:
    """8x the input must cost well under 64x the time. A quadratic pass shows ~64x; a linear one ~8x.
    The ceiling of 24 is the one ``tests/test_log_redaction_secret_domain.py`` uses for the same
    question, and a ratio rather than an absolute budget keeps a slow runner from faking a red."""
    small, large = _hostile(shape, 8 * 1024), _hostile(shape, 64 * 1024)
    t_small = max(_best_of(lambda: redact(small)), 1e-4)
    t_large = _best_of(lambda: redact(large))
    assert t_large / t_small < 24, f"{t_large / t_small:.1f}x for 8x the input on {shape!r}"


#: A window of ordinary log text, the yardstick the window arm below measures hostile structure by.
_ORDINARY_LINE = "delivered 3 rows to IB_ACME_ADT in 41ms\n"
_ORDINARY_WINDOW = (_ORDINARY_LINE * (redaction._REDACT_WINDOW // len(_ORDINARY_LINE) + 1))[
    : redaction._REDACT_WINDOW
]
#: Ordinary windows per call of the yardstick arm. One call then costs about 150 ms, long beside the
#: 15.6 ms tick a Windows thread clock moves in, since each call's charge can be a tick off.
_ORDINARY_PER_CALL = 24
#: The most one hostile window may cost, as a multiple of one ordinary window.
_WINDOW_RATIO_CEILING = 40
#: The most one hostile window may cost, in CPU seconds. The ratio cannot see a slowdown the ordinary
#: path shares; this sees one that lifts a hostile window past it. The readings filed on BACKLOG
#: #4899 put ``json-deep`` at 0.51 s to 0.59 s of WALL time on hosted runners, and CPU time is at
#: most wall time; the author's box read 0.1 s to 0.22 s of CPU time.
_WINDOW_CEILING_CPU_SECONDS = 1.0


def _ordinary_windows() -> None:
    for _ in range(_ORDINARY_PER_CALL):
        redact(_ORDINARY_WINDOW)


#: The token pattern of the reference workload below: a word, or one punctuation character.
_REFERENCE_TOKEN = re.compile(r"[^\s\"'\[\](){}<>,=:]+|\S")
#: Ordinary windows per call of the reference arm, about 150 ms, for the same reason.
_REFERENCE_PER_CALL = 40


def _reference_work() -> None:
    """A fixed workload that never calls the redactor: a regex scan of the ordinary window's words
    and a Python step per word. It is the yardstick the ratio to the redactor's own ordinary path
    cannot be, because a slowdown the redactor shares does not move it. Its mix of C and Python work
    is not the structured passes' mix, which is one reason a hosted runner may read it differently."""
    for _ in range(_REFERENCE_PER_CALL):
        out = []
        for token in _REFERENCE_TOKEN.finditer(_ORDINARY_WINDOW):
            word = token.group()
            out.append(word.upper() if word[0].isdigit() else word)
        "".join(out)


#: The most one hostile window may cost, as a multiple of one window of ``_reference_work``, per
#: shape: ``_REFERENCE_MARGIN`` times ``_REFERENCE_HIGHEST``, the highest single reading of each in
#: 800 runs (50 a shape) beside 32 CPU burners on the author's Windows box, 2026-11-30. The margin is
#: thin on purpose: running the JSON pass twice reads about 1.6x on ``json-deep`` and must read red.
#: How these readings move on a hosted runner is unmeasured.
_REFERENCE_MARGIN = 1.05
_REFERENCE_HIGHEST = {
    "json-many-keys": 18.00,
    "json-unterminated-keys": 38.12,
    "json-deep": 58.50,
    "xml-prose-placeholders": 9.08,
    "xml-prefixed-placeholders": 8.91,
    "xml-open-evidenced": 24.00,
    "xml-closed-elements": 19.38,
    "dicom-tags-one-line": 11.70,
    "dicom-tags-beyond-00xx": 16.88,
    "dicom-labels": 14.62,
    "dicom-labels-unterminated-quote": 9.18,
    "xml-attribute-run": 2.93,
    "xml-unquoted-attribute-run": 3.12,
    "xml-child-attribute-run": 2.79,
    "xml-malformed-end-tags": 13.76,
    "xml-stray-end-tags": 7.00,
}
assert _REFERENCE_HIGHEST.keys() == _HOSTILE.keys(), "every hostile shape needs a calibration row"
_REFERENCE_CEILINGS = {
    name: highest * _REFERENCE_MARGIN for name, highest in _REFERENCE_HIGHEST.items()
}
#: Readings taken of each window; the median is judged.
_WINDOW_READINGS = 3


#: Windows per call of each arm, to turn a per-call reading into a per-window one.
_WINDOWS_PER_CALL = {"hostile": 1, "ordinary": _ORDINARY_PER_CALL, "reference": _REFERENCE_PER_CALL}


def _window_reading_with_wall(
    text: str,
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    """``(hostile, ordinary, reference)`` CPU seconds for one window of each, from one interleaved
    sample, and beside it the WALL seconds for one window of each over the same calls. Wall time is
    read for the record only (BACKLOG #4899: hosted readings); no bound reads it. Reading it adds two
    ``perf_counter`` calls to each timed call."""
    wall = dict.fromkeys(_WINDOWS_PER_CALL, 0.0)
    calls = dict.fromkeys(_WINDOWS_PER_CALL, 0)

    def timed(arm: str, work: Callable[[], object]) -> Callable[[], None]:
        def call() -> None:
            start = time.perf_counter()
            work()
            wall[arm] += time.perf_counter() - start
            calls[arm] += 1

        return call

    per = interleaved_thread_cpu(
        {
            "hostile": timed("hostile", lambda: redact(text)),
            "ordinary": timed("ordinary", _ordinary_windows),
            "reference": timed("reference", _reference_work),
        },
        min_calls=2,
    )
    arms = ("hostile", "ordinary", "reference")
    cpu = tuple(per[arm] / _WINDOWS_PER_CALL[arm] for arm in arms)
    wall_per = tuple(wall[arm] / calls[arm] / _WINDOWS_PER_CALL[arm] for arm in arms)
    return (cpu[0], cpu[1], cpu[2]), (wall_per[0], wall_per[1], wall_per[2])


@pytest.mark.parametrize(("name", "shape"), list(_HOSTILE.items()), ids=list(_HOSTILE))
def test_a_full_window_of_hostile_structure_stays_affordable(
    name: str, shape: tuple[str, str], record_property: Callable[[str, object], None]
) -> None:
    """One window (the most any clamped caller hands the redactor) of each hostile shape, in thread CPU
    time and the median of ``_WINDOW_READINGS`` readings, must cost under:

    * ``_REFERENCE_CEILINGS[name]`` times a window of ``_reference_work``, which does not call the
      redactor, so a slowdown the whole redactor shares reads here;
    * ``_WINDOW_RATIO_CEILING`` times a window of ordinary log text through the redactor;
    * ``_WINDOW_CEILING_CPU_SECONDS``.

    It was an absolute 0.5 s of wall time, which hosted runners crossed on changes that did not touch
    the redactor (BACKLOG #4899). CPU time does not count the time the thread waits preempted, and
    the ratios cancel most of a runner's speed; how far they cancel on a hosted runner is unmeasured.
    ``test_each_pass_grows_linearly_in_its_input`` is the growth arm."""
    text = _hostile(shape, redaction._REDACT_WINDOW)
    # What the junit report carries for each shape, passing or failing, so hosted readings can be
    # collected (BACKLOG #4899). Recorded before each bound is read.
    record_property("window_chars", redaction._REDACT_WINDOW)
    record_property("window_ordinary_windows_per_call", _ORDINARY_PER_CALL)
    record_property("window_reference_windows_per_call", _REFERENCE_PER_CALL)
    record_property("window_reference_ceiling", round(_REFERENCE_CEILINGS[name], 4))
    # A first call of each arm outside the samples, so a cold cache is not charged to the few hostile
    # calls. The hostile one is held to the ceiling, so a ruinous window fails here at once.
    _ordinary_windows()
    _reference_work()
    wall_start = time.perf_counter()
    start = time.thread_time()
    redact(text)
    first = time.thread_time() - start
    record_property("window_first_call_cpu_s", round(first, 6))
    record_property("window_first_call_wall_s", round(time.perf_counter() - wall_start, 6))
    assert first < _WINDOW_CEILING_CPU_SECONDS, f"first call {first:.4f} CPU s on {name}"
    # Collected now, and left running, so a collection is unlikely to land in one hostile call while
    # the collections the redactor itself causes are still charged to it.
    gc.collect()
    # The MEDIAN of _WINDOW_READINGS readings is judged, so one burst of load cannot red the test and
    # one quiet reading cannot green a regression: either needs a majority of the readings.
    readings = []
    for index in range(_WINDOW_READINGS):
        (h, o, r), (h_wall, o_wall, r_wall) = _window_reading_with_wall(text)
        readings.append((h, o, r))
        for key, value in (
            ("hostile_cpu_s", h),
            ("ordinary_cpu_s", o),
            ("reference_cpu_s", r),
            ("hostile_wall_s", h_wall),
            ("ordinary_wall_s", o_wall),
            ("reference_wall_s", r_wall),
            ("to_reference", h / r),
            ("to_ordinary", h / o),
        ):
            record_property(f"window_reading{index}_{key}", round(value, 6))
    shown = "; ".join(f"hostile {h:.4f} ordinary {o:.4f} reference {r:.4f}" for h, o, r in readings)
    to_reference = statistics.median(h / r for h, _, r in readings)
    to_ordinary = statistics.median(h / o for h, o, _ in readings)
    hostile = statistics.median(h for h, _, _ in readings)
    record_property("window_median_to_reference", round(to_reference, 6))
    record_property("window_median_to_ordinary", round(to_ordinary, 6))
    record_property("window_median_hostile_cpu_s", round(hostile, 6))
    assert to_reference < _REFERENCE_CEILINGS[name], (
        f"{name}: {to_reference:.1f}x the reference, over {_REFERENCE_CEILINGS[name]:.2f} ({shown} CPU s)"
    )
    assert to_ordinary < _WINDOW_RATIO_CEILING, (
        f"{name}: {to_ordinary:.1f}x an ordinary window ({shown} CPU s)"
    )
    assert hostile < _WINDOW_CEILING_CPU_SECONDS, f"{name}: {shown} CPU s"


def _alternation(pattern: re.Pattern[str]) -> set[str]:
    """The literal vocabulary alternation spelled inside ``pattern``."""
    match = re.search(r"\((family\|[A-Za-z|]+)", pattern.pattern)
    assert match is not None, f"no vocabulary alternation in {pattern.pattern!r}"
    return set(match.group(1).split("|")) - {""}


@pytest.mark.parametrize(
    "name", ["_JSON_PHI_KEY", "_XML_PHI_ELEMENT", "_XML_PHI_END"], ids=lambda n: n
)
def test_each_spelled_out_vocabulary_matches_the_named_sets(name: str) -> None:
    """The patterns spell the vocabulary out as literals so the static ReDoS scan can read them
    (``tests/test_security_static.py``). This is what stops a spelling drifting from the sets the
    walks consult."""
    vocabulary = redaction._PHI_LEAF_KEYS | redaction._PHI_VALUE_KEYS
    assert _alternation(getattr(redaction, name)) == vocabulary


# --- what running the passes FIRST cost, and other findings from the first draft's review ---------

#: Inputs the HL7-era redactor already scrubbed. The first draft ran the structured passes before the
#: HL7 ones and each of these regressed: scrubbing a labelled value took away the delimiter or the
#: second name token an HL7 pass needed. Every value must stay gone.
_NEVER_LESS_THAN_BEFORE = (
    ('{"mrn":"MRN4455667^H","name":[{"family":"ZQX^D"}]}', "MRN4455667"),
    ('{"pid5":"ZQXDOE^JANEX","given":"J^K"}', "ZQXDOE"),
    ('Unexpected value for "name": Jane Doe', "Doe"),
    ('{"msg": "field \'name\': Jane Doe was invalid"}', "Doe"),
    ("PatientName=Doe Jane: no match found", "Jane"),
)


@pytest.mark.parametrize(("text", "value"), _NEVER_LESS_THAN_BEFORE)
def test_the_structured_passes_never_take_redaction_away(text: str, value: str) -> None:
    assert value not in redact(text), redact(text)


def test_a_bare_scrubbed_token_injects_no_quotes() -> None:
    """A scrubbed number or bare word becomes the bare placeholder, not a quoted one, so a JSON string
    holding a repr is not given stray quotes."""
    assert redact('{"birthDate": 19800505}') == '{"birthDate": [redacted]}'


def test_a_python_bytes_value_is_scrubbed_with_its_prefix_kept() -> None:
    out = redact("bad {'family': b'Zqxdoe', 'given': [b'Janex']}")
    assert FAMILY not in out and GIVEN not in out, out
    assert "b'[redacted]'" in out


def test_safe_text_is_idempotent_on_its_own_bound_note() -> None:
    """``safe_text`` is re-applied to its own output at the store chokepoint. When the answer ends
    inside an unterminated region, a second pass must not eat the note saying the text was cut."""
    once = safe_text('bad {"family": "zqxa ' + "q" * (redaction._REDACT_WINDOW + 10))
    assert "[redaction bound: dropped" in once, once
    assert safe_text(once) == once


def test_redact_is_a_fixed_point_over_random_structure() -> None:
    """A fuzz over the fragments the passes key on. The first draft broke the fixed point on an
    unterminated string ending in a lone backslash, which a second pass re-read as a different token
    stream; a reviewer found it in 200,000 random inputs. Seeded, so a red reproduces.

    The HL7 passes are not a fixed point on every input this alphabet builds -- a name run scrubbed
    on the first pass can leave a token carrying two delimiters for the second -- and that predates
    BACKLOG #1711. So the arm asks only about inputs the HL7 passes alone ARE a fixed point on, which
    is the property these passes must not take away. It is also why :func:`redact` repeats the
    structured passes: without the repeat this arm failed on its first run. Measured over 200,000
    inputs from this alphabet, no input needed more than 3 of the ``_STRUCTURED_ROUNDS`` rounds."""
    fragments = (
        '"name":',
        "'name':",
        '"value":',
        '"identifier":',
        "{",
        "}",
        "[",
        "]",
        ",",
        '"',
        "'",
        "\\",
        "\n",
        " ",
        "zq",
        "Zq Jx",
        "19800505",
        "<name>",
        "</name>",
        '<value value="',
        '"/>',
        "<identifier>",
        "</identifier>",
        "(0010,0010)",
        "(0008,0060)",
        " PN [",
        "PatientName=",
        "PatientID: ",
        "^",
        "|",
        "[redacted]",
        "b'",
        " [redaction bound: dropped 5 more chars unscanned]",
    )
    rng = random.Random(1711)
    known = "PN [: <\"'name':{'name'</identifier>\"[redacted]\\"
    checked = 0
    for case in [
        known,
        *("".join(rng.choices(fragments, k=rng.randint(1, 14))) for _ in range(20_000)),
    ]:
        baseline = redaction._redact_flat(case, widened=True, credentials=True)
        if redaction._redact_flat(baseline, widened=True, credentials=True) != baseline:
            continue
        once = redact(case)
        assert redact(once) == once, repr(case)
        checked += 1
    assert checked > 15_000, f"only {checked} inputs were eligible, so the fuzz measured little"


# --- second review round: shapes the first draft still let through ---------------------------------

#: Each is ``(text, a value that must be gone)``. All were measured leaking on the first revision.
_SECOND_ROUND_LEAKS = (
    # A tuple, a set and a date call are Python values the walk must enter, not end at.
    ("bad {'given': ('Janex', 'Qorv')}", GIVEN),
    ("bad {'given': frozenset({'Janex'})}", GIVEN),
    ("{'birthDate': datetime.date(1980, 5, 5)}", "1980"),
    # Prose running on after a key-shaped label.
    ('invalid "birthDate": 5 May 1980', "May"),
    # A comma inside an unquoted label value, and a multi-valued keyword.
    ("PatientName: Zqxdoe, Janex", GIVEN),
    ("{'PatientName': ['Zqxdoe^Janex', 'Qorv^Mil'], 'x': 1}", "Qorv^Mil"),
    # The f-string debug form and a logged attribute value.
    ("bad ds.PatientID='PID9988776'", DICOM_ID),
    ("query.PatientID: PID9988776", DICOM_ID),
    # An unquoted attribute value on a leaf element.
    ("<given value=Janex/>", GIVEN),
    # A KEPT attribute with no closer swallowed the next tag and its value.
    ('<identifier><system value="urn:x/><value value="MRN4455667"/></identifier>', MRN),
)


@pytest.mark.parametrize(("text", "value"), _SECOND_ROUND_LEAKS)
def test_second_round_shapes_do_not_leak(text: str, value: str) -> None:
    out = redact(text)
    assert value not in out, out
    assert redact(out) == out


# --- a plain string under JSON `name` / `address` (BACKLOG #2079) -----------------------------------
#
# BACKLOG #1711 kept every plain string under these two keys, so a one-word patient name walked
# through. The choice now: scrub it unless its shape says an operator configured it. Both halves are
# pinned here so a change to the trade is deliberate.

#: ``(text, value)``: a person-shaped plain string, which must be gone.
_PERSON_SHAPED_STRINGS = (
    ('{"name": "Zqxdoe"}', FAMILY),
    ("bad {'name': 'Zqxdoe'}", FAMILY),
    ('{"name": "zqxdoe janex"}', "zqxdoe"),
    ('{"name": "O\'Zqxdoe-Janex"}', "Zqxdoe"),
    ('{"address": "4411 qorvelway"}', "qorvelway"),
    ('{"address": "Zendaport"}', CITY),
    # Followed by text, so the shape rule and not the ends-the-text rule decides it.
    ('invalid "name": Zqxdoe, retrying', FAMILY),
    # LAST/FIRST, as lab and pharmacy systems write a name.
    ('{"name": "ZQXDOE/JANEX"}', "ZQXDOE"),
    # JSON escapes a non-ASCII letter, and the escape's hex digits must not read as an operator mark.
    ('{"name": "Zqxdo\\u00e9"}', "Zqxdo"),
    ('{"address": "zqxdoe.janex@example.org"}', "zqxdoe.janex"),
)

#: Plain strings an operator configured, each kept byte-identical.
_OPERATOR_SHAPED_STRINGS = (
    '{"name": "IB_ACME_ADT"}',
    "{'address': '10.1.2.3', 'port': 2575}",
    '{"address": "mllp.example.org:2575"}',
    '{"name": "ob-lab-results_2"}',
)


@pytest.mark.parametrize(("text", "value"), _PERSON_SHAPED_STRINGS)
def test_a_person_shaped_plain_string_under_name_or_address_is_scrubbed(
    text: str, value: str
) -> None:
    out = redact(text)
    assert value not in out, out
    assert redact(out) == out


@pytest.mark.parametrize(("text", "value"), _PERSON_SHAPED_STRINGS)
def test_the_shape_rule_is_what_scrubs_it(
    text: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROL: with the rule answering "keep" -- the pre-#2079 behaviour -- each value
    leaks, so the green above is the rule's work."""
    monkeypatch.setattr(redaction, "_kept_under_structure_only", lambda value: True)
    assert value in redact(text)


@pytest.mark.parametrize("text", [*_OPERATOR_SHAPED_STRINGS, '{"name": ""}'])
def test_an_operator_shaped_plain_string_is_kept(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize("text", _OPERATOR_SHAPED_STRINGS)
def test_the_shape_rule_is_what_keeps_it(text: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The mirror control: with the rule answering "scrub", each operator value is lost, so the arm
    above is the rule's work and not a pass that never looked."""
    monkeypatch.setattr(redaction, "_kept_under_structure_only", lambda value: False)
    assert redact(text) != text


def test_a_typed_preset_name_in_the_audit_detail_is_over_redacted_by_decision() -> None:
    """The measured cost of closing the leak: the ``preset.create`` audit detail carries a name a user
    typed, and the off-box tee runs it through ``safe_text``. A person-shaped name there is scrubbed in
    that copy; the stored audit row is untouched and the other fields survive."""
    detail = '{"id": "p1", "name": "ED triage view", "replaced": false, "needle_shape": "mrn"}'
    out = safe_text(detail)
    assert "ED triage view" not in out
    assert '"id": "p1"' in out and '"replaced": false' in out and '"needle_shape": "mrn"' in out


@pytest.mark.parametrize(
    ("text", "value"),
    [
        # A run after the key goes whole, even when it opens with an operator-shaped token.
        ('"address": 4411 qorvelway', "qorvelway"),
        ("{'address': 4411 qorvelway}", "4411"),
        # A full stop is sentence punctuation, never the `.` of a host name.
        ('invalid "name": Zqxdoe.', FAMILY),
        ('invalid "name": Zqxdoe. Retrying', FAMILY),
        ("unexpected 'address': qorvelway.", "qorvelway"),
    ],
)
def test_a_bare_value_after_the_key_is_scrubbed(text: str, value: str) -> None:
    out = redact(text)
    assert value not in out, out
    assert redact(out) == out


def test_an_unterminated_name_or_address_string_is_never_kept() -> None:
    """A head a cut left can look like an operator value: ``"4411 qorvelway"`` cut at its space leaves
    ``"4411``. So an unterminated string there is scrubbed, whatever its shape."""
    assert redact('{"address": "4411') == '{"address": "[redacted]'
    assert redact('{"name": "IB_ACME_ADT') == '{"name": "[redacted]'


def test_a_cut_inside_an_address_strands_no_street_number() -> None:
    # Filler, then the value ending ON the cut, then a solid run past the window: the cut lands at the
    # value's inner space (the shape `_over_window` in tests/test_redaction.py builds).
    tail = ' {"address": "4411 qorvelway'
    cut = redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    text = ("filler " * cut)[: cut - len(tail)] + tail + "Q" * redaction._REDACT_WINDOW
    head = redaction.clamp_untrusted(text)
    assert "4411" in head and "qorvelway" not in head, "the cut did not land inside the value"
    for out in (redaction.redact_untrusted(text), safe_text(text, limit=100_000)):
        assert "4411" not in out, out[-200:]


def test_safe_text_over_a_long_kept_name_only_ever_adds_redaction() -> None:
    """One stated exception to ``safe_text`` idempotence: a ``name`` key the limit leaves last has the
    count read as its value by a second pass, which scrubs it. Pinned so it stays over-redaction and
    never a leak.

    Before BACKLOG #1797 the limit cut the kept string in half and a second pass scrubbed the
    unterminated head. The limit now drops a token it would split, so the string goes whole on the
    first pass and only the count is left for the second to eat."""
    once = safe_text('{"name": "IB_ACME_ADT_' + "X" * 300 + '"}')
    assert once == '{"name":…(+316 chars)'
    assert safe_text(once) == '{"name":…([redacted] [redacted])'


# --- nothing the BACKLOG #1711 redactor removed may survive (BACKLOG #2079) ---------------------------
#
# A differential run of the #1711 redactor against the first #2079 revision, over 54,280 generated
# inputs, found 341 in one pass (342 through safe_exc then safe_text) where a widened scrub swallowed
# the label a DIFFERENT pass needed, and that label's value walked through. These are four of them.

_SWALLOWED_LABELS = (
    # A JSON name value took the next DICOM keyword with it.
    ('{"name": PatientID= "4411 zendway"', "zendway"),
    # ... or the next XML attribute opener.
    ('invalid "name": <given value="Zqxdoe^Janex', FAMILY),
    # A widened DICOM keyword, and a widened DICOM JSON key, did the same.
    ('ResponsiblePerson: <given value="Zqxdoe', FAMILY),
    ('{"00101040": <given value="Zqxdoe', FAMILY),
)


@pytest.mark.parametrize(("text", "value"), _SWALLOWED_LABELS)
def test_a_widened_scrub_never_swallows_a_label_the_old_passes_used(text: str, value: str) -> None:
    """One pass and two, as the store and the support bundle run them."""
    assert value not in redact(text)
    assert value not in redact(redact(text))
    assert value not in safe_text(
        redaction.safe_exc(ValueError(text), limit=100_000), limit=100_000
    )


@pytest.mark.parametrize(("text", "value"), _SWALLOWED_LABELS)
def test_the_first_stage_is_what_keeps_the_label(
    text: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE POSITIVE CONTROL: the widened stage alone, with no first stage in front of it, leaks each."""
    del monkeypatch
    assert value in redaction._redact_rounds(text, widened=True)


@pytest.mark.parametrize(
    "text",
    [
        "PatientName: Zqxdoe PatientAge: 'x' Vandtsecret",
        "PatientName: Zqxdoe OtherPatientIDs: y Vandtsecret",
    ],
)
def test_a_widened_keyword_does_not_end_a_1711_value_early(text: str) -> None:
    """The first stage ends a #1711 label's value where #1711 did. With the widened terminator it
    stopped at ``PatientAge:`` and left the rest of the value for no pass to read."""
    out = redact(text)
    assert "Vandtsecret" not in out and "Zqxdoe" not in out, out


def test_the_first_stage_terminator_spells_the_1711_keywords() -> None:
    assert (
        _keyword_alternation(redaction._DICOM_LABEL_VALUE_END_1711)
        == redaction._DICOM_KEYWORDS_1711
    )


def test_a_widened_label_swallowed_by_another_widened_scrub_is_a_stated_residual() -> None:
    """The stages protect #1711's labels, not each other's. #1711 read neither label, so this is no
    worse than it; pinned so a fix is noticed."""
    assert "4411 zendway" in redact('{"name": OtherPatientIDs= "4411 zendway"')


def test_a_clamp_inside_a_bare_address_strands_no_street_number() -> None:
    """A bare run after the key, cut at its inner space, leaves ``4411`` ending the text. A bare token
    that ends the text is judged like an unterminated string: scrubbed, whatever its shape."""
    tail = ' "address": 4411 qorvelway'
    cut = redaction._REDACT_WINDOW - redaction._CLAMP_MARKER_BUDGET
    text = ("filler " * cut)[: cut - len(tail)] + tail + "Q" * redaction._REDACT_WINDOW
    head = redaction.clamp_untrusted(text)
    assert "4411" in head and "qorvelway" not in head, "the cut did not land inside the value"
    for out in (redaction.redact_untrusted(text), safe_text(text, limit=100_000)):
        assert "4411" not in out, out[-200:]


@pytest.mark.parametrize(
    "text",
    [
        "delivered 3 rows to IB_ACME_ADT in 41ms",
        # Ordinary traceback text that a bare-word screen fired on: every NameError holds `name`.
        "NameError: name 'rows' is not defined",
        "AttributeError: 'Message' object has no attribute 'address'",
        "the patient MRN field is missing",
        "(0010,0010) PN [x]",  # a tag the first stage already reads
        "PatientName=x",  # a #1711 keyword
    ],
)
def test_the_widened_stage_is_skipped_where_no_widened_rule_can_match(text: str) -> None:
    assert not redaction._needs_widened_stage(text)


@pytest.mark.parametrize(
    "text",
    [
        "mRn 1",
        "(0010,1000) LO [x]",
        "(0010, 2154) SH [x]",
        '{"name": 1}',
        "{'address': 1}",
        '{"00101040": 1}',
        "PatientAge=4",
        "ResponsiblePerson: x",
    ],
)
def test_the_widened_stage_runs_where_a_widened_rule_can_match(text: str) -> None:
    assert redaction._needs_widened_stage(text)


def _structured_or_mismatch(text: str, *, widened: bool) -> str | None:
    """The structured passes' output, or ``None`` where a mismatched JSON closer makes
    :func:`redact` return the placeholder alone (BACKLOG #5814)."""
    try:
        return redaction._redact_structured(text, widened=widened)
    except redaction._MismatchedJsonCloser:
        return None


def test_skipping_the_widened_stage_never_skips_a_widened_rule() -> None:
    """THE SCREEN'S SAFETY PROPERTY, over a seeded corpus of near-misses and real triggers: wherever
    the screen says skip, every pass gives the same output in both stages, so no widened rule could
    have fired. The control half proves the comparison can fail: where the screen fires, the two
    stages differ on at least some inputs."""
    fragments = (
        "name",
        '"name"',
        "'name': ",
        '"name": ',
        "address",
        '"address": ',
        "NameError: name 'x' is not defined",
        "0010",
        "(0010,",
        "(0010,0010)",
        "(0010,1000)",
        '"0010',
        '"00101040": ',
        "Patient",
        "PatientName=",
        "PatientAge=",
        "OtherPatientIDs: ",
        "ResponsiblePerson=",
        "mrn",
        "MRN ",
        "mrn: ",
        "Mrn",
        " ",
        "\n",
        ":",
        "=",
        '"',
        "'",
        "{",
        "}",
        "[",
        "]",
        "Zqxdoe",
        "7391",
        "4411 zendway",
        "IB_ACME_ADT",
    )
    rng = random.Random(2079)
    skipped = fired_and_differed = 0
    for _ in range(20_000):
        text = "".join(rng.choices(fragments, k=rng.randint(1, 12)))
        both = (
            (
                redaction._redact_flat(text, widened=True, credentials=True),
                redaction._redact_flat(text, widened=False, credentials=True),
            ),
            (
                _structured_or_mismatch(text, widened=True),
                _structured_or_mismatch(text, widened=False),
            ),
        )
        if not redaction._needs_widened_stage(text):
            skipped += 1
            assert all(wide == narrow for wide, narrow in both), repr(text)
        elif any(wide != narrow for wide, narrow in both):
            fired_and_differed += 1
    assert skipped > 2_000, f"only {skipped} inputs were skipped, so the property measured little"
    assert fired_and_differed > 2_000, "the stages never differed, so the comparison cannot fail"


def test_a_two_token_string_name_is_still_caught_either_way() -> None:
    """The name run catches a two-token string whatever the shape rule says."""
    assert "Zqxdoe Janex" not in redact('{"name": "Zqxdoe Janex"}')


def test_every_dicom_keyword_holds_a_prefilter_word_so_none_is_skipped() -> None:
    """``_redact_dicom_labels`` skips a line holding none of ``_DICOM_LABEL_WORDS``. A keyword without
    one would be skipped whenever it stood alone on its line."""
    keywords = _keyword_alternation(redaction._DICOM_PHI_LABEL)
    assert {"OtherPatientIDs", "MedicalRecordLocator", "ResponsiblePerson"} <= keywords
    missing = [k for k in keywords if not any(w in k for w in redaction._DICOM_LABEL_WORDS)]
    assert not missing, missing


@pytest.mark.parametrize(
    "text",
    ["MedicalRecordLocator=MRLOCZQX here", "ResponsiblePerson: Zqxdoe^Janex; Modality=CT"],
)
def test_a_keyword_without_patient_in_it_is_still_scrubbed(text: str) -> None:
    out = redact(text)
    assert "MRLOCZQX" not in out and "Zqxdoe" not in out, out


def _keyword_alternation(pattern: re.Pattern[str]) -> set[str]:
    match = re.search(r"\((?:\?:)?(PatientName\|[A-Za-z|]+)\)", pattern.pattern)
    assert match is not None, f"no keyword alternation in {pattern.pattern!r}"
    return set(match.group(1).split("|"))


def test_the_dicom_keyword_spellings_agree() -> None:
    """The keyword list is spelled in the label pattern and again in the value-end lookahead. If one
    gains a keyword the other lacks, a value runs over the next label or stops short of it."""
    assert _keyword_alternation(redaction._DICOM_PHI_LABEL) == _keyword_alternation(
        redaction._DICOM_LABEL_VALUE_END
    )


def test_the_dicom_json_tag_spellings_agree() -> None:
    tag = redaction._DICOM_JSON_PHI_TAG.pattern
    assert tag in redaction._JSON_PHI_KEY.pattern
